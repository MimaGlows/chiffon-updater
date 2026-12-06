package dev.chiffonupdater.neoforge.client.runtime;

import dev.chiffonupdater.core.config.UserPreferences;
import dev.chiffonupdater.core.config.UserPreferencesStore;
import dev.chiffonupdater.core.ffmpeg.PlatformDetector;
import dev.chiffonupdater.core.ffmpeg.RuntimePlatform;
import dev.chiffonupdater.core.mcef.McefPlatformSpec;
import dev.chiffonupdater.core.mcef.McefPropertiesEditor;
import dev.chiffonupdater.core.security.PathSafetyPolicy;
import dev.chiffonupdater.core.security.SecurityPolicyException;
import dev.chiffonupdater.core.state.InstalledMcefRuntimeRecord;
import dev.chiffonupdater.core.state.StateLoadResult;
import dev.chiffonupdater.core.state.StateStore;
import net.neoforged.fml.loading.LoadingModList;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.io.IOException;
import java.net.URI;
import java.nio.file.FileVisitResult;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.Path;
import java.nio.file.SimpleFileVisitor;
import java.nio.file.attribute.BasicFileAttributes;
import java.util.ArrayList;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Objects;
import java.util.Optional;
import java.util.Set;
import java.util.function.BooleanSupplier;
import java.util.function.Supplier;

/**
 * Earliest-stage local-only MCEF native runtime preflight &amp; crash-loop self-healer invoked from
 * {@code ChiffonMixinConfigPlugin.onLoad()} (strictly BEFORE {@code Main.main}, {@code Minecraft.<init>},
 * MCEF's download decision, and {@code CefInitMixin}), with an idempotent fallback call in
 * {@code ChiffonUpdaterMod}'s constructor.
 *
 * <p>Strict isolation invariant: this class and all classes it transitively loads must have ZERO
 * references to {@code net.minecraft.*} or {@code com.mojang.*} classes so it is 100% safe to execute
 * inside {@code IMixinConfigPlugin.onLoad()}.
 *
 * <p>Performs zero network I/O and returns immediately with zero overhead if MCEF is not installed.
 * <ul>
 *   <li><b>Chiffon-managed mode</b> (when {@code config/chiffon-updater.json} exists, a custom source override
 *       is active, or {@code .chiffon-state.json} records {@code mcef_runtime}): if native libraries are missing
 *       (fresh bootstrap first launch) or corrupt (e.g. antivirus quarantined {@code d3dcompiler_47.dll}),
 *       cleans any corrupt cache and {@code .sha256} marker, writes {@code skip-download=true} so MCEF does not
 *       contact {@code cinemamod.com} while still letting {@code MCEFDownloadListener.INSTANCE.setDone(true)} run,
 *       and marks this session as {@link Outcome#MANAGED_RECOVERY_SUPPRESSED} so early Mixin guards skip
 *       {@code MCEF.initialize()} / {@code CefApp.startup()}. The client then enters Chiffon's update screen
 *       normally, where {@code SyncPlanner} fetches and verifies the signed {@code mcef_runtime} from CDN/mirror.</li>
 *   <li><b>Unmanaged mode</b> (no Chiffon update source configured): cleans corrupt cache + {@code .sha256}
 *       marker and resets {@code skip-download=false} (preserving/applying {@code fallback_mirror}) to break
 *       crash loops cleanly.</li>
 * </ul>
 */
public final class McefStartupPreflight {
    private static final Logger LOGGER = LoggerFactory.getLogger(McefStartupPreflight.class);
    private static final Object SESSION_LOCK = new Object();
    private static volatile boolean sessionExecuted = false;
    private static volatile boolean managedRecoveryActive = false;
    private static volatile PreflightReport lastSessionReport = null;

    public enum Outcome {
        MCEF_NOT_INSTALLED,
        UNSUPPORTED_PLATFORM,
        NOT_PRESENT_CLEAN,
        HEALTHY,
        MANAGED_RECOVERY_SUPPRESSED,
        HEALED_CORRUPT_CACHE,
        ABORTED_SYMLINK_DETECTED,
        FAILED_IO
    }

    public record PreflightReport(
            Outcome outcome,
            List<String> missingOrEmptyFiles,
            boolean propertiesReset,
            String detail
    ) {
        public PreflightReport {
            Objects.requireNonNull(outcome, "outcome");
            missingOrEmptyFiles = List.copyOf(Objects.requireNonNullElse(missingOrEmptyFiles, List.of()));
        }

        public boolean managedRecoveryActive() {
            return outcome == Outcome.MANAGED_RECOVERY_SUPPRESSED;
        }
    }

    private McefStartupPreflight() {
    }

    /**
     * Runs preflight at most once per JVM session (idempotent across {@code ChiffonMixinConfigPlugin.onLoad()}
     * and {@code ChiffonUpdaterMod.<init>}) and records whether MCEF native initialization should be suppressed
     * for managed recovery during this launch.
     */
    public static PreflightReport ensureExecuted(Path instanceRoot) {
        return ensureExecuted(
                instanceRoot,
                McefStartupPreflight::isMcefInstalledInLoadingModList,
                PlatformDetector::detectCurrent,
                new PathSafetyPolicy()
        );
    }

    public static PreflightReport ensureExecuted(
            Path instanceRoot,
            BooleanSupplier mcefInstalledProbe,
            Supplier<RuntimePlatform> platformSupplier,
            PathSafetyPolicy pathPolicy
    ) {
        synchronized (SESSION_LOCK) {
            if (sessionExecuted && lastSessionReport != null) {
                return lastSessionReport;
            }
            PreflightReport report = run(instanceRoot, mcefInstalledProbe, platformSupplier, pathPolicy);
            lastSessionReport = report;
            managedRecoveryActive = report.managedRecoveryActive();
            sessionExecuted = true;
            return report;
        }
    }

    public static boolean isManagedRecoveryActive() {
        return managedRecoveryActive;
    }

    public static Optional<PreflightReport> lastSessionReport() {
        return Optional.ofNullable(lastSessionReport);
    }

    public static void resetSessionStateForTesting() {
        synchronized (SESSION_LOCK) {
            sessionExecuted = false;
            managedRecoveryActive = false;
            lastSessionReport = null;
        }
    }

    public static PreflightReport runIfMcefPresent(Path instanceRoot) {
        return run(
                instanceRoot,
                McefStartupPreflight::isMcefInstalledInLoadingModList,
                PlatformDetector::detectCurrent,
                new PathSafetyPolicy()
        );
    }

    public static PreflightReport run(
            Path instanceRoot,
            BooleanSupplier mcefInstalledProbe,
            Supplier<RuntimePlatform> platformSupplier,
            PathSafetyPolicy pathPolicy
    ) {
        Objects.requireNonNull(instanceRoot, "instanceRoot");
        Objects.requireNonNull(mcefInstalledProbe, "mcefInstalledProbe");
        Objects.requireNonNull(platformSupplier, "platformSupplier");
        Objects.requireNonNull(pathPolicy, "pathPolicy");

        boolean mcefInstalled;
        try {
            mcefInstalled = mcefInstalledProbe.getAsBoolean();
        } catch (Throwable ignored) {
            mcefInstalled = false;
        }
        if (!mcefInstalled) {
            return new PreflightReport(Outcome.MCEF_NOT_INSTALLED, List.of(), false, "MCEF mod not installed");
        }

        RuntimePlatform platform;
        try {
            platform = platformSupplier.get();
        } catch (RuntimeException e) {
            return new PreflightReport(Outcome.UNSUPPORTED_PLATFORM, List.of(), false, e.getMessage());
        }
        if (platform == null) {
            return new PreflightReport(Outcome.UNSUPPORTED_PLATFORM, List.of(), false, "Platform detection returned null");
        }

        Path normalizedRoot = instanceRoot.toAbsolutePath().normalize();

        // Best-effort read of Chiffon's local state to pick up custom target_dir / required_files / fallback_mirror
        Optional<InstalledMcefRuntimeRecord> stateRecord = Optional.empty();
        try {
            StateLoadResult loaded = StateStore.load(normalizedRoot);
            if (loaded.state().mcefRuntime().isPresent()
                    && platform.manifestKey().equals(loaded.state().mcefRuntime().get().platform())) {
                stateRecord = loaded.state().mcefRuntime();
            }
        } catch (Throwable ignored) {
        }

        String targetDirRel = stateRecord.map(InstalledMcefRuntimeRecord::targetDir)
                .orElseGet(() -> McefPlatformSpec.defaultTargetDir(platform));
        String checksumFileRel = stateRecord.map(InstalledMcefRuntimeRecord::checksumFile)
                .filter(s -> s != null && !s.isBlank())
                .orElseGet(() -> McefPlatformSpec.defaultChecksumFile(platform));

        // 1. Validate paths strictly under mods/mcef-libraries/ and reject symlinks/junctions segment-by-segment
        Path targetDir;
        Path checksumFile;
        try {
            String validatedTargetRel = pathPolicy.validateMcefLibraryPath(targetDirRel);
            String validatedChecksumRel = pathPolicy.validateMcefLibraryPath(checksumFileRel);
            PathSafetyPolicy.resolveInsideDirectoryNoSymlinks(normalizedRoot, McefPlatformSpec.MCEF_LIBRARIES_ROOT);
            targetDir = PathSafetyPolicy.resolveInsideDirectoryNoSymlinks(normalizedRoot, validatedTargetRel);
            checksumFile = PathSafetyPolicy.resolveInsideDirectoryNoSymlinks(normalizedRoot, validatedChecksumRel);
        } catch (SecurityPolicyException e) {
            String msg = "McefStartupPreflight aborted without deleting anything because a symlink/unsafe path "
                    + "was detected under mods/mcef-libraries: " + e.getMessage();
            logWarn(normalizedRoot, msg);
            return new PreflightReport(Outcome.ABORTED_SYMLINK_DETECTED, List.of(), false, msg);
        }

        boolean managedSourceConfigured = hasConfiguredChiffonSource(normalizedRoot, stateRecord);
        Optional<URI> fallbackMirror = stateRecord
                .map(InstalledMcefRuntimeRecord::fallbackMirror)
                .filter(s -> s != null && !s.isBlank())
                .map(s -> {
                    try {
                        return URI.create(s);
                    } catch (IllegalArgumentException ignored) {
                        return null;
                    }
                });

        Set<String> allRequired = new LinkedHashSet<>(McefPlatformSpec.requiredCoreFiles(platform));
        stateRecord.ifPresent(rec -> allRequired.addAll(rec.requiredFiles().keySet()));

        boolean dirExists = Files.exists(targetDir, LinkOption.NOFOLLOW_LINKS);
        boolean checksumExists = Files.exists(checksumFile, LinkOption.NOFOLLOW_LINKS);
        if (!dirExists && !checksumExists) {
            if (!managedSourceConfigured) {
                return new PreflightReport(Outcome.NOT_PRESENT_CLEAN, List.of(), false, "No MCEF native library cache present");
            }
            // Fresh bootstrap first launch with Chiffon source configured: suppress MCEF self-download/init
            // so MCEF never contacts cinemamod.com and Chiffon downloads the signed mcef_runtime cleanly.
            boolean propsUpdated = false;
            try {
                propsUpdated = McefPropertiesEditor.ensureSkipDownloadForRecoveryAtomically(
                        normalizedRoot,
                        pathPolicy,
                        fallbackMirror
                );
            } catch (SecurityPolicyException | IOException e) {
                logWarn(normalizedRoot, "McefStartupPreflight could not write recovery skip-download=true: " + e.getMessage());
            }
            List<String> missing = new ArrayList<>(allRequired);
            if (missing.isEmpty()) {
                missing.add(targetDirRel);
            }
            String infoMsg = "检测到 Chiffon 受管实例首次启动且尚未安装 MCEF 原生运行库 (" + targetDirRel + ")。"
                    + "已暂缓本次启动的 MCEF 原生初始化并保持 skip-download=true，跳过 cinemamod.com 回源；"
                    + "进入 Chiffon 更新界面后将自动从服主签名源拉取校验并提示重启生效。";
            logWarn(normalizedRoot, infoMsg);
            return new PreflightReport(Outcome.MANAGED_RECOVERY_SUPPRESSED, missing, propsUpdated, infoMsg);
        }

        // Verify no symlinks lurk anywhere inside targetDir before inspecting or deleting
        if (dirExists) {
            if (!Files.isDirectory(targetDir, LinkOption.NOFOLLOW_LINKS)) {
                String msg = "McefStartupPreflight aborted: expected directory at " + targetDir + " is not a regular directory";
                logWarn(normalizedRoot, msg);
                return new PreflightReport(Outcome.ABORTED_SYMLINK_DETECTED, List.of(), false, msg);
            }
            try {
                if (containsAnySymlinkOrEscape(normalizedRoot, targetDir)) {
                    String msg = "McefStartupPreflight aborted without deleting anything: symlink or junction detected inside " + targetDir;
                    logWarn(normalizedRoot, msg);
                    return new PreflightReport(Outcome.ABORTED_SYMLINK_DETECTED, List.of(), false, msg);
                }
            } catch (IOException e) {
                logWarn(normalizedRoot, "McefStartupPreflight I/O error scanning " + targetDir + ": " + e.getMessage());
                return new PreflightReport(Outcome.FAILED_IO, List.of(), false, e.getMessage());
            }
        }
        if (checksumExists && Files.isSymbolicLink(checksumFile)) {
            String msg = "McefStartupPreflight aborted: checksum marker is a symbolic link: " + checksumFile;
            logWarn(normalizedRoot, msg);
            return new PreflightReport(Outcome.ABORTED_SYMLINK_DETECTED, List.of(), false, msg);
        }

        // 2. Check platform core native libraries + any Chiffon state required_files
        List<String> missingOrEmpty = new ArrayList<>();
        try {
            for (String relFile : allRequired) {
                if (!isRegularNonEmptyFileNoSymlinks(targetDir, relFile)) {
                    missingOrEmpty.add(relFile);
                }
            }
            // On macOS without explicit Chiffon state required_files, verify at least one standard JCEF binary exists
            List<String> anyOfAlts = McefPlatformSpec.coreAnyOfAlternatives(platform);
            if (!anyOfAlts.isEmpty() && stateRecord.map(r -> r.requiredFiles().isEmpty()).orElse(true)) {
                boolean anyPresent = false;
                for (String alt : anyOfAlts) {
                    if (isRegularNonEmptyFileNoSymlinks(targetDir, alt)) {
                        anyPresent = true;
                        break;
                    }
                }
                if (!anyPresent) {
                    missingOrEmpty.add(String.join(" | ", anyOfAlts));
                }
            }
        } catch (SecurityPolicyException e) {
            String msg = "McefStartupPreflight aborted due to symlink/unsafe required file path: " + e.getMessage();
            logWarn(normalizedRoot, msg);
            return new PreflightReport(Outcome.ABORTED_SYMLINK_DETECTED, List.of(), false, msg);
        } catch (IOException e) {
            logWarn(normalizedRoot, "McefStartupPreflight I/O error verifying native libraries: " + e.getMessage());
            return new PreflightReport(Outcome.FAILED_IO, List.of(), false, e.getMessage());
        }

        if (missingOrEmpty.isEmpty()) {
            return new PreflightReport(Outcome.HEALTHY, List.of(), false, "MCEF native libraries intact");
        }

        // 3. Self-heal corrupt/half-installed cache to break CefInitMixin crash loop
        try {
            if (dirExists) {
                safeDeleteDirectoryNoSymlinks(targetDir);
            }
            if (checksumExists && !Files.isSymbolicLink(checksumFile)) {
                Files.deleteIfExists(checksumFile);
            }
        } catch (SecurityPolicyException e) {
            String msg = "McefStartupPreflight aborted during cleanup due to symlink detection: " + e.getMessage();
            logWarn(normalizedRoot, msg);
            return new PreflightReport(Outcome.ABORTED_SYMLINK_DETECTED, missingOrEmpty, false, msg);
        } catch (IOException e) {
            logWarn(normalizedRoot, "McefStartupPreflight failed to delete corrupted MCEF cache: " + e.getMessage());
            return new PreflightReport(Outcome.FAILED_IO, missingOrEmpty, false, e.getMessage());
        }

        if (managedSourceConfigured) {
            boolean propsUpdated = false;
            try {
                propsUpdated = McefPropertiesEditor.ensureSkipDownloadForRecoveryAtomically(
                        normalizedRoot,
                        pathPolicy,
                        fallbackMirror
                );
            } catch (SecurityPolicyException | IOException e) {
                logWarn(normalizedRoot, "McefStartupPreflight could not write recovery skip-download=true: " + e.getMessage());
            }
            String warnMsg = "检测到受管 MCEF 原生库残缺（缺失或为 0 字节：" + String.join(", ", missingOrEmpty)
                    + "；常见原因为杀毒软件隔离 d3dcompiler_47.dll 等核心文件）。"
                    + "已安全清理受损缓存目录 (" + targetDirRel + ") 与校验标记 (" + checksumFileRel + ")，"
                    + "并保持 skip-download=true 且暂缓本次 MCEF 原生初始化（不回落 cinemamod.com、避免当次启动崩溃）。"
                    + "进入 Chiffon 更新界面后将自动从服主签名镜像重新拉取并提示重启生效。建议将游戏目录加入杀毒软件白名单。";
            logWarn(normalizedRoot, warnMsg);
            return new PreflightReport(Outcome.MANAGED_RECOVERY_SUPPRESSED, missingOrEmpty, propsUpdated, warnMsg);
        }

        boolean propsReset = false;
        try {
            propsReset = McefPropertiesEditor.resetSkipDownloadAtomically(normalizedRoot, pathPolicy, fallbackMirror);
        } catch (SecurityPolicyException | IOException e) {
            logWarn(normalizedRoot, "McefStartupPreflight could not update config/mcef/mcef.properties: " + e.getMessage());
        }

        String warnMsg = "检测到 MCEF 原生库残缺（缺失或为 0 字节：" + String.join(", ", missingOrEmpty)
                + "；常见原因为杀毒软件隔离 d3dcompiler_47.dll 等核心文件）。"
                + "已自动安全清理受损缓存目录 (" + targetDirRel + ") 与校验标记 (" + checksumFileRel + ")"
                + (propsReset ? "，并将 config/mcef/mcef.properties 中的 skip-download 复位为 false" : "")
                + "，以防止启动死循环崩溃。建议将游戏目录加入杀毒软件白名单。";
        logWarn(normalizedRoot, warnMsg);

        return new PreflightReport(Outcome.HEALED_CORRUPT_CACHE, missingOrEmpty, propsReset, warnMsg);
    }

    private static boolean hasConfiguredChiffonSource(
            Path normalizedRoot,
            Optional<InstalledMcefRuntimeRecord> stateRecord
    ) {
        if (stateRecord != null && stateRecord.isPresent()) {
            return true;
        }
        Path bundledConfig = normalizedRoot.resolve("config").resolve("chiffon-updater.json");
        if (Files.exists(bundledConfig, LinkOption.NOFOLLOW_LINKS)
                && Files.isRegularFile(bundledConfig, LinkOption.NOFOLLOW_LINKS)) {
            return true;
        }
        try {
            UserPreferences prefs = UserPreferencesStore.load(normalizedRoot).preferences();
            if (prefs != null && prefs.sourceOverride() != null && prefs.sourceOverride().enabled()) {
                return true;
            }
        } catch (Throwable ignored) {
        }
        return false;
    }

    private static boolean isMcefInstalledInLoadingModList() {
        LoadingModList list = LoadingModList.get();
        return list != null && list.getModFileById("mcef") != null;
    }

    private static boolean isRegularNonEmptyFileNoSymlinks(Path targetDir, String relativeFile) throws IOException {
        if (!Files.isDirectory(targetDir, LinkOption.NOFOLLOW_LINKS)) {
            return false;
        }
        Path resolved = PathSafetyPolicy.resolveInsideDirectoryNoSymlinks(targetDir, relativeFile);
        if (!Files.exists(resolved, LinkOption.NOFOLLOW_LINKS)
                || !Files.isRegularFile(resolved, LinkOption.NOFOLLOW_LINKS)) {
            return false;
        }
        return Files.size(resolved) > 0L;
    }

    private static boolean containsAnySymlinkOrEscape(Path instanceRoot, Path dir) throws IOException {
        Path realRoot = instanceRoot.toRealPath();
        final boolean[] unsafe = {false};
        Files.walkFileTree(dir, new SimpleFileVisitor<>() {
            @Override
            public FileVisitResult preVisitDirectory(Path d, BasicFileAttributes attrs) throws IOException {
                if (Files.isSymbolicLink(d) || attrs.isSymbolicLink()) {
                    unsafe[0] = true;
                    return FileVisitResult.TERMINATE;
                }
                if (!d.toRealPath().startsWith(realRoot)) {
                    unsafe[0] = true;
                    return FileVisitResult.TERMINATE;
                }
                return FileVisitResult.CONTINUE;
            }

            @Override
            public FileVisitResult visitFile(Path file, BasicFileAttributes attrs) throws IOException {
                if (Files.isSymbolicLink(file) || attrs.isSymbolicLink()) {
                    unsafe[0] = true;
                    return FileVisitResult.TERMINATE;
                }
                if (!file.toRealPath().startsWith(realRoot)) {
                    unsafe[0] = true;
                    return FileVisitResult.TERMINATE;
                }
                return FileVisitResult.CONTINUE;
            }
        });
        return unsafe[0];
    }

    private static void safeDeleteDirectoryNoSymlinks(Path dir) throws IOException {
        if (!Files.exists(dir, LinkOption.NOFOLLOW_LINKS)) {
            return;
        }
        if (Files.isSymbolicLink(dir)) {
            throw new SecurityPolicyException(
                    dev.chiffonupdater.core.security.SecurityErrorCode.SYMLINK_DETECTED,
                    dir.toString(),
                    "Refusing to delete symbolic link directory: " + dir
            );
        }
        Files.walkFileTree(dir, new SimpleFileVisitor<>() {
            @Override
            public FileVisitResult preVisitDirectory(Path d, BasicFileAttributes attrs) {
                if (Files.isSymbolicLink(d) || attrs.isSymbolicLink()) {
                    throw new SecurityPolicyException(
                            dev.chiffonupdater.core.security.SecurityErrorCode.SYMLINK_DETECTED,
                            d.toString(),
                            "Refusing to traverse symbolic link directory: " + d
                    );
                }
                return FileVisitResult.CONTINUE;
            }

            @Override
            public FileVisitResult visitFile(Path file, BasicFileAttributes attrs) throws IOException {
                if (Files.isSymbolicLink(file) || attrs.isSymbolicLink()) {
                    throw new SecurityPolicyException(
                            dev.chiffonupdater.core.security.SecurityErrorCode.SYMLINK_DETECTED,
                            file.toString(),
                            "Refusing to delete symbolic link file: " + file
                    );
                }
                Files.deleteIfExists(file);
                return FileVisitResult.CONTINUE;
            }

            @Override
            public FileVisitResult postVisitDirectory(Path d, IOException exc) throws IOException {
                if (exc != null) {
                    throw exc;
                }
                Files.deleteIfExists(d);
                return FileVisitResult.CONTINUE;
            }
        });
    }

    private static void logWarn(Path instanceRoot, String message) {
        LOGGER.warn("[Chiffon Updater] {}", message);
        try {
            new UpdaterFileLogger(instanceRoot).warn(message);
        } catch (Throwable ignored) {
        }
    }
}
