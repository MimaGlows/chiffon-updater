package dev.chiffonupdater.neoforge.client.platform;

import dev.chiffonupdater.core.download.AtomicFileOps;
import dev.chiffonupdater.core.tx.HelperLaunchSpec;
import dev.chiffonupdater.core.tx.TransactionStager;

import java.io.File;
import java.io.IOException;
import java.io.InputStream;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;
import java.util.Optional;

/**
 * Extracts {@code META-INF/chiffon/chiffon-helper.jar} from the Mod JAR into
 * {@code <instance>/.chiffon-staging/chiffon-helper.jar} (preventing Windows file locks on {@code mods/})
 * and spawns the standalone helper process for post-exit transaction commit (FR-7.9, FR-7.11, FR-7.12).
 */
public final class HelperDispatcher {
    public static final String EMBEDDED_HELPER_RESOURCE = "/META-INF/chiffon/chiffon-helper.jar";

    private HelperDispatcher() {
    }

    public record DispatchResult(boolean launched, boolean willAutoRelaunch, String detail) {
    }

    public static DispatchResult dispatchWindowsCommit(Path instanceRoot, Path journalPath) {
        return dispatchWindowsCommit(instanceRoot, journalPath, true);
    }

    public static DispatchResult dispatchWindowsCommit(Path instanceRoot, Path journalPath, boolean autoRestart) {
        Path normalizedRoot = instanceRoot.toAbsolutePath().normalize();
        Path stagingRoot = normalizedRoot.resolve(TransactionStager.STAGING_ROOT_DIR);
        try {
            Path extractedHelperJar = extractHelperJar(stagingRoot);
            Optional<Path> javaBinOpt = ProcessRelauncher.resolveCurrentJavaBinary(true);
            if (javaBinOpt.isEmpty()) {
                return new DispatchResult(false, false, "Unable to locate current JVM binary under java.home");
            }

            Path relaunchFile = null;
            boolean suppressedSensitiveRelaunch = false;
            if (autoRestart) {
                Optional<List<String>> relaunchCmd = ProcessRelauncher.captureCurrentCommand();
                if (relaunchCmd.isPresent()) {
                    if (ProcessRelauncher.containsSensitiveArguments(relaunchCmd.get())) {
                        // F-06: Never persist Minecraft session credentials (--accessToken/--uuid/--xuid) to disk.
                        // Commit via helper and ask the player to reopen via their launcher instead.
                        suppressedSensitiveRelaunch = true;
                    } else {
                        relaunchFile = ProcessRelauncher.writeRelaunchCommandFile(
                                stagingRoot,
                                normalizedRoot,
                                relaunchCmd.get()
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

            ProcessBuilder pb = new ProcessBuilder(argv);
            pb.directory(normalizedRoot.toFile());
            pb.redirectInput(ProcessBuilder.Redirect.from(new File("NUL")));
            pb.redirectOutput(ProcessBuilder.Redirect.DISCARD);
            pb.redirectError(ProcessBuilder.Redirect.DISCARD);
            pb.start();

            boolean willRelaunch = autoRestart && relaunchFile != null;
            return new DispatchResult(
                    true,
                    willRelaunch,
                    willRelaunch
                            ? "Helper dispatched with relaunch command"
                            : (suppressedSensitiveRelaunch
                                    ? "Helper dispatched in commit-and-exit mode (omitted relaunch file to protect session credentials)"
                                    : (autoRestart
                                            ? "Helper dispatched without relaunch command (manual restart required after exit)"
                                            : "Helper dispatched in commit-and-exit mode (auto_restart_after_update=false)"))
            );
        } catch (IOException | SecurityException e) {
            return new DispatchResult(false, false, "Failed to dispatch helper: " + e.getMessage());
        }
    }

    public static Path extractHelperJar(Path stagingRoot) throws IOException {
        Files.createDirectories(stagingRoot);
        byte[] bytes;
        try (InputStream in = HelperDispatcher.class.getResourceAsStream(EMBEDDED_HELPER_RESOURCE)) {
            if (in == null) {
                throw new IOException("Embedded resource missing: " + EMBEDDED_HELPER_RESOURCE);
            }
            bytes = in.readAllBytes();
        }
        if (bytes.length == 0) {
            throw new IOException("Embedded helper JAR is empty: " + EMBEDDED_HELPER_RESOURCE);
        }
        Path target = stagingRoot.resolve("chiffon-helper.jar");
        AtomicFileOps.writeAtomically(target, bytes);
        return target.toAbsolutePath().normalize();
    }
}
