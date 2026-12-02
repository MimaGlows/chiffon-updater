package dev.chiffonupdater.core.migration;

import dev.chiffonupdater.core.packwiz.PackFileSpec;
import dev.chiffonupdater.core.state.StateLoadResult;
import dev.chiffonupdater.core.tx.BackupMove;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.Path;
import java.text.Normalizer;
import java.time.Instant;
import java.time.ZoneId;
import java.time.format.DateTimeFormatter;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.HashSet;
import java.util.List;
import java.util.Locale;
import java.util.Objects;
import java.util.Set;

/**
 * First-takeover legacy mod conflict detector (Stage 11).
 *
 * <p>Triggers ONLY when {@code .chiffon-state.json} does not exist yet (first takeover of a pre-existing
 * modpack instance) and scans direct {@code .jar} regular files under {@code <instance>/mods/}.
 *
 * <p>Strict exclusions (NEVER moved):
 * <ul>
 *   <li>Any {@code mods/*.jar} declared in the target client manifest</li>
 *   <li>Chiffon Updater's own JAR file (identified by live mod file path, even if renamed)</li>
 *   <li>Non-{@code .jar} files and all subdirectories (e.g. {@code mods/mcef-libraries/}, {@code mods/mcef-cache/})</li>
 *   <li>Symbolic links</li>
 * </ul>
 */
public final class LegacyModDetector {
    public static final String BACKUP_ROOT_DIR = BackupMove.BACKUP_ROOT_DIR;
    private static final DateTimeFormatter TIMESTAMP_FORMATTER =
            DateTimeFormatter.ofPattern("yyyyMMdd-HHmmss", Locale.ROOT).withZone(ZoneId.systemDefault());

    public record DetectionResult(
            List<String> legacyUnmanagedMods,
            String backupTimestamp,
            List<BackupMove> backupMoves
    ) {
        public static final DetectionResult EMPTY = new DetectionResult(List.of(), "", List.of());

        public DetectionResult {
            legacyUnmanagedMods = List.copyOf(Objects.requireNonNull(legacyUnmanagedMods, "legacyUnmanagedMods"));
            backupTimestamp = backupTimestamp != null ? backupTimestamp : "";
            backupMoves = List.copyOf(Objects.requireNonNull(backupMoves, "backupMoves"));
        }

        public boolean isEmpty() {
            return legacyUnmanagedMods.isEmpty();
        }

        public String backupDirectoryRelativePath() {
            return backupTimestamp.isEmpty() ? BACKUP_ROOT_DIR : (BACKUP_ROOT_DIR + "/" + backupTimestamp);
        }
    }

    private LegacyModDetector() {
    }

    /**
     * Detects unmanaged legacy mod JARs ONLY when {@code stateLoad.status() == StateLoadResult.Status.MISSING}.
     * If {@code .chiffon-state.json} already exists (whether loaded or corrupt), returns {@link DetectionResult#EMPTY}.
     */
    public static DetectionResult detect(
            Path instanceRoot,
            StateLoadResult stateLoad,
            List<PackFileSpec> targetManifestFiles,
            Path selfModJarPath
    ) throws IOException {
        return detect(instanceRoot, stateLoad, targetManifestFiles, selfModJarPath, Instant.now());
    }

    public static DetectionResult detect(
            Path instanceRoot,
            StateLoadResult stateLoad,
            List<PackFileSpec> targetManifestFiles,
            Path selfModJarPath,
            Instant timestamp
    ) throws IOException {
        Objects.requireNonNull(stateLoad, "stateLoad");
        if (stateLoad.status() != StateLoadResult.Status.MISSING) {
            return DetectionResult.EMPTY;
        }
        return detectForFirstTakeover(instanceRoot, targetManifestFiles, selfModJarPath, timestamp);
    }

    /**
     * Scans {@code <instanceRoot>/mods/} for unmanaged legacy {@code .jar} files when the caller has
     * already verified that {@code .chiffon-state.json} did not exist at startup.
     */
    public static DetectionResult detectForFirstTakeover(
            Path instanceRoot,
            List<PackFileSpec> targetManifestFiles,
            Path selfModJarPath,
            Instant timestamp
    ) throws IOException {
        Objects.requireNonNull(instanceRoot, "instanceRoot");
        Objects.requireNonNull(targetManifestFiles, "targetManifestFiles");

        Path normalizedRoot = instanceRoot.toAbsolutePath().normalize();
        Path modsDir = normalizedRoot.resolve("mods");
        if (!Files.isDirectory(modsDir, LinkOption.NOFOLLOW_LINKS) || Files.isSymbolicLink(modsDir)) {
            return DetectionResult.EMPTY;
        }

        // Collect all mods/*.jar filenames declared in target client manifest (case-insensitive for cross-OS safety)
        Set<String> manifestModNamesLower = new HashSet<>();
        for (PackFileSpec spec : targetManifestFiles) {
            String rel = Normalizer.normalize(spec.relativePath().replace('\\', '/'), Normalizer.Form.NFC);
            if (rel.toLowerCase(Locale.ROOT).startsWith("mods/")) {
                String rest = rel.substring("mods/".length());
                if (!rest.contains("/") && rest.toLowerCase(Locale.ROOT).endsWith(".jar")) {
                    manifestModNamesLower.add(rest.toLowerCase(Locale.ROOT));
                }
            }
        }

        Path normalizedSelfJar = normalizePathQuietly(selfModJarPath);

        List<String> legacyRelPaths = new ArrayList<>();
        try (var stream = Files.list(modsDir)) {
            List<Path> children = stream.toList();
            for (Path child : children) {
                // Strictly ignore symlinks and directories (e.g. mods/mcef-libraries/, mods/mcef-cache/)
                if (Files.isSymbolicLink(child) || !Files.isRegularFile(child, LinkOption.NOFOLLOW_LINKS)) {
                    continue;
                }
                String fileName = Normalizer.normalize(child.getFileName().toString(), Normalizer.Form.NFC);
                String lowerName = fileName.toLowerCase(Locale.ROOT);
                // Strictly ignore non-.jar files
                if (!lowerName.endsWith(".jar")) {
                    continue;
                }
                // Strictly exempt target manifest mods/*.jar
                if (manifestModNamesLower.contains(lowerName)) {
                    continue;
                }
                // Strictly exempt Chiffon Updater's own JAR file (even if renamed)
                if (isSameFileOrPath(child, normalizedSelfJar)) {
                    continue;
                }
                legacyRelPaths.add("mods/" + fileName);
            }
        }

        if (legacyRelPaths.isEmpty()) {
            return DetectionResult.EMPTY;
        }

        legacyRelPaths.sort(Comparator.comparing(s -> s.toLowerCase(Locale.ROOT)));
        String ts = formatTimestamp(timestamp != null ? timestamp : Instant.now());
        List<BackupMove> moves = new ArrayList<>(legacyRelPaths.size());
        for (String srcRel : legacyRelPaths) {
            String fileName = srcRel.substring("mods/".length());
            String dstRel = BACKUP_ROOT_DIR + "/" + ts + "/" + fileName;
            moves.add(new BackupMove(srcRel, dstRel));
        }

        return new DetectionResult(legacyRelPaths, ts, moves);
    }

    public static String formatTimestamp(Instant instant) {
        return TIMESTAMP_FORMATTER.format(Objects.requireNonNull(instant, "instant"));
    }

    private static Path normalizePathQuietly(Path path) {
        if (path == null) {
            return null;
        }
        try {
            return path.toAbsolutePath().normalize();
        } catch (Exception ignored) {
            return path;
        }
    }

    private static boolean isSameFileOrPath(Path candidate, Path selfModJar) {
        if (selfModJar == null) {
            return false;
        }
        try {
            if (Files.exists(selfModJar, LinkOption.NOFOLLOW_LINKS) && Files.isSameFile(candidate, selfModJar)) {
                return true;
            }
        } catch (IOException ignored) {
        }
        Path normCandidate = candidate.toAbsolutePath().normalize();
        if (normCandidate.equals(selfModJar)) {
            return true;
        }
        // Fallback case-insensitive comparison on Windows filesystems
        String os = System.getProperty("os.name", "").toLowerCase(Locale.ROOT);
        if (os.contains("win")) {
            return normCandidate.toString().equalsIgnoreCase(selfModJar.toString());
        }
        return false;
    }
}
