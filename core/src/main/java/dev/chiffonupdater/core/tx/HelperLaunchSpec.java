package dev.chiffonupdater.core.tx;

import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.Objects;

/**
 * Pure Java builder for standalone {@code chiffon-helper.jar} process invocation arguments.
 *
 * <p>When {@code autoRestartAfterUpdate == false}, {@code --relaunch} is intentionally omitted so
 * the helper commits all staged operations after the game exits and then terminates cleanly without
 * re-launching the game process.
 */
public final class HelperLaunchSpec {
    public static final String HELPER_MAIN_CLASS = "dev.chiffonupdater.helper.Main";

    private HelperLaunchSpec() {
    }

    public static List<String> buildArgv(
            Path javaBinary,
            Path extractedHelperJar,
            Path journalPath,
            long gamePid,
            Path relaunchCommandFile,
            boolean autoRestartAfterUpdate
    ) {
        Objects.requireNonNull(javaBinary, "javaBinary");
        Objects.requireNonNull(extractedHelperJar, "extractedHelperJar");
        Objects.requireNonNull(journalPath, "journalPath");
        if (gamePid <= 0L) {
            throw new IllegalArgumentException("gamePid must be positive, got " + gamePid);
        }

        List<String> argv = new ArrayList<>(10);
        argv.add(javaBinary.toAbsolutePath().normalize().toString());
        argv.add("-cp");
        argv.add(extractedHelperJar.toAbsolutePath().normalize().toString());
        argv.add(HELPER_MAIN_CLASS);
        argv.add("--journal");
        argv.add(journalPath.toAbsolutePath().normalize().toString());
        argv.add("--pid");
        argv.add(Long.toString(gamePid));
        if (autoRestartAfterUpdate && relaunchCommandFile != null) {
            argv.add("--relaunch");
            argv.add(relaunchCommandFile.toAbsolutePath().normalize().toString());
        }
        return List.copyOf(argv);
    }
}
