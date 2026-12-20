package dev.chiffonupdater.client.platform;

import dev.chiffonupdater.client.port.PlatformEnvironment;
import dev.chiffonupdater.core.crypto.HashUtil;
import dev.chiffonupdater.core.download.AtomicFileOps;
import dev.chiffonupdater.core.tx.HelperLaunchSpec;
import dev.chiffonupdater.core.tx.JournalStore;
import dev.chiffonupdater.core.tx.TransactionJournal;
import dev.chiffonupdater.core.tx.TransactionStager;

import java.io.File;
import java.io.IOException;
import java.io.InputStream;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.Path;
import java.util.List;
import java.util.Optional;
import java.util.UUID;
import java.util.function.Supplier;

/**
 * Extracts {@code META-INF/chiffon/chiffon-helper.jar} from the Mod JAR into an immutable digest-named file under
 * {@code <instance>/.chiffon-staging/} (preventing Windows file locks on {@code mods/} and avoiding overwriting an
 * active helper JAR) and spawns the standalone helper process for post-exit transaction commit (FR-7.9, FR-7.11, FR-7.12).
 */
public final class HelperDispatcher {
    public static final String EMBEDDED_HELPER_RESOURCE = "/META-INF/chiffon/chiffon-helper.jar";

    private HelperDispatcher() {
    }

    public record DispatchResult(boolean launched, boolean willAutoRelaunch, String detail) {
    }

    @FunctionalInterface
    interface ProcessLauncher {
        void start(List<String> argv, Path workingDirectory) throws IOException;
    }

    public static DispatchResult dispatchWindowsCommit(Path instanceRoot, Path journalPath) {
        return dispatchWindowsCommit(instanceRoot, journalPath, true, null);
    }

    public static DispatchResult dispatchWindowsCommit(Path instanceRoot, Path journalPath, boolean autoRestart) {
        return dispatchWindowsCommit(instanceRoot, journalPath, autoRestart, null);
    }

    public static DispatchResult dispatchWindowsCommit(
            Path instanceRoot,
            Path journalPath,
            boolean autoRestart,
            PlatformEnvironment platform
    ) {
        return dispatchWindowsCommit(
                instanceRoot,
                journalPath,
                autoRestart,
                platform,
                ProcessRelauncher::captureCurrentCommand,
                (argv, workingDir) -> {
                    ProcessBuilder pb = new ProcessBuilder(argv);
                    pb.directory(workingDir.toFile());
                    pb.redirectInput(ProcessBuilder.Redirect.from(new File("NUL")));
                    pb.redirectOutput(ProcessBuilder.Redirect.DISCARD);
                    pb.redirectError(ProcessBuilder.Redirect.DISCARD);
                    pb.start();
                }
        );
    }

    static DispatchResult dispatchWindowsCommit(
            Path instanceRoot,
            Path journalPath,
            boolean autoRestart,
            PlatformEnvironment platform,
            Supplier<Optional<List<String>>> commandCapturer,
            ProcessLauncher processLauncher
    ) {
        Path normalizedRoot = instanceRoot.toAbsolutePath().normalize();
        Path stagingRoot = normalizedRoot.resolve(TransactionStager.STAGING_ROOT_DIR);
        try {
            Path extractedHelperJar = extractHelperJar(stagingRoot, platform);
            Optional<Path> javaBinOpt = ProcessRelauncher.resolveCurrentJavaBinary(true);
            if (javaBinOpt.isEmpty()) {
                return new DispatchResult(false, false, "Unable to locate current JVM binary under java.home");
            }

            Path relaunchFile = null;
            boolean suppressedSensitiveRelaunch = false;
            if (autoRestart) {
                Optional<List<String>> relaunchCmd = commandCapturer.get();
                if (relaunchCmd.isPresent()) {
                    if (ProcessRelauncher.containsSensitiveArguments(relaunchCmd.get())) {
                        // F-06: Never persist Minecraft session credentials (--accessToken/--uuid/--xuid/--clientId) to disk.
                        // Commit via helper in commit-and-exit mode and ask the player to relaunch from their launcher instead.
                        suppressedSensitiveRelaunch = true;
                    } else {
                        String txId = resolveTransactionIdForRelaunch(normalizedRoot);
                        relaunchFile = ProcessRelauncher.writeRelaunchCommandFile(
                                stagingRoot,
                                normalizedRoot,
                                relaunchCmd.get(),
                                "relaunch-command-" + txId + ".json"
                        );
                    }
                }
            }

            List<String> argv = HelperLaunchSpec.buildArgv(
                    javaBinOpt.get(),
                    extractedHelperJar,
                    journalPath,
                    ProcessHandle.current().pid(),
                    relaunchFile,
                    autoRestart && !suppressedSensitiveRelaunch
            );

            processLauncher.start(argv, normalizedRoot);

            boolean willRelaunch = autoRestart && relaunchFile != null;
            return new DispatchResult(
                    true,
                    willRelaunch,
                    formatCommitDispatchDetail(willRelaunch, suppressedSensitiveRelaunch, autoRestart)
            );
        } catch (IOException | SecurityException e) {
            return new DispatchResult(false, false, "Failed to dispatch helper: " + e.getMessage());
        }
    }

    private static String formatCommitDispatchDetail(
            boolean willRelaunch,
            boolean suppressedSensitiveRelaunch,
            boolean autoRestart
    ) {
        if (willRelaunch) {
            return "Helper dispatched with relaunch command";
        }
        if (suppressedSensitiveRelaunch) {
            return "Helper dispatched in commit-and-exit mode (F-06 session credential protection: skipped auto-restart and omitted relaunch file; update will apply in background after exit, please relaunch from your launcher)";
        }
        if (!autoRestart) {
            return "Helper dispatched in commit-and-exit mode (auto-restart disabled by user/pack config; update will apply in background after exit, please relaunch from your launcher)";
        }
        return "Helper dispatched in commit-and-exit mode (launch command unavailable; update will apply in background after exit, please relaunch from your launcher)";
    }

    public static Path extractHelperJar(Path stagingRoot) throws IOException {
        return extractHelperJar(stagingRoot, null);
    }

    public static Path extractHelperJar(Path stagingRoot, PlatformEnvironment platform) throws IOException {
        Files.createDirectories(stagingRoot);
        byte[] bytes = readEmbeddedHelperBytes(platform);
        if (bytes.length == 0) {
            throw new IOException("Embedded helper JAR is empty: " + EMBEDDED_HELPER_RESOURCE);
        }
        String expectedSha256 = HashUtil.sha256Hex(bytes);
        String immutableFilename = "chiffon-helper-" + expectedSha256.substring(0, 16) + ".jar";
        Path target = stagingRoot.resolve(immutableFilename).toAbsolutePath().normalize();

        boolean alreadyValid = false;
        if (Files.isRegularFile(target, LinkOption.NOFOLLOW_LINKS) && Files.size(target) == bytes.length) {
            String existingSha = HashUtil.sha256Hex(target);
            alreadyValid = HashUtil.constantTimeEqualsHex(expectedSha256, existingSha);
        }
        if (!alreadyValid) {
            AtomicFileOps.writeAtomically(target, bytes);
        }

        // Verify extracted file is non-empty and matches expected SHA-256 digest.
        if (!Files.isRegularFile(target, LinkOption.NOFOLLOW_LINKS) || Files.size(target) <= 0L) {
            throw new IOException("Extracted helper JAR is missing or empty: " + target);
        }
        String verifiedSha = HashUtil.sha256Hex(target);
        if (!HashUtil.constantTimeEqualsHex(expectedSha256, verifiedSha)) {
            throw new IOException("Extracted helper JAR SHA-256 mismatch at " + target
                    + ": expected " + expectedSha256 + " but got " + verifiedSha);
        }
        return target;
    }

    private static byte[] readEmbeddedHelperBytes(PlatformEnvironment platform) throws IOException {
        try (InputStream in = HelperDispatcher.class.getResourceAsStream(EMBEDDED_HELPER_RESOURCE)) {
            if (in != null) {
                return in.readAllBytes();
            }
        }
        if (platform != null) {
            Optional<InputStream> outer = platform.openEmbeddedModResource(EMBEDDED_HELPER_RESOURCE);
            if (outer.isPresent()) {
                try (InputStream in = outer.get()) {
                    return in.readAllBytes();
                }
            }
        }
        throw new IOException("Embedded resource missing: " + EMBEDDED_HELPER_RESOURCE);
    }

    private static String resolveTransactionIdForRelaunch(Path normalizedRoot) {
        try {
            Optional<TransactionJournal> journal = JournalStore.load(normalizedRoot);
            if (journal.isPresent() && journal.get().transactionId() != null && !journal.get().transactionId().isBlank()) {
                return journal.get().transactionId().replaceAll("[^A-Za-z0-9._-]", "_");
            }
        } catch (IOException ignored) {
        }
        return UUID.randomUUID().toString();
    }
}
