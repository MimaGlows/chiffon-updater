package dev.chiffonupdater.helper;

import dev.chiffonupdater.core.ChiffonCore;
import dev.chiffonupdater.core.tx.TransactionCommitter;

import java.time.Clock;

/**
 * Standalone commit helper process entry point (§2, FR-5.3~5.11, FR-7.7, FR-7.9~7.12).
 *
 * <p>Runnable via:
 * <pre>
 *   java -cp chiffon-helper.jar dev.chiffonupdater.helper.Main --journal &lt;path&gt; [--pid &lt;pid&gt;] [--relaunch &lt;commandFile&gt;]
 * </pre>
 * or {@code java -jar chiffon-helper.jar ...}, with zero Minecraft or NeoForge dependencies.
 */
public final class Main {
    private Main() {
    }

    public static String displayName() {
        return ChiffonCore.DISPLAY_NAME;
    }

    /**
     * Parses CLI arguments and runs the commit helper without calling {@link System#exit(int)}.
     */
    public static int run(String[] args) {
        HelperArgs parsed;
        try {
            parsed = HelperArgs.parse(args);
        } catch (IllegalArgumentException e) {
            System.err.println("[Chiffon Helper] " + e.getMessage());
            System.err.println(HelperArgs.usage());
            return HelperExecutionResult.EXIT_USAGE_ERROR;
        }
        HelperProgressUi ui = parsed.noUi() ? HelperProgressUi.NO_OP : HelperProgressUi.createIfSupported();
        HelperExecutionResult result;
        try (ui) {
            result = new HelperRunner(
                    new TransactionCommitter(),
                    new ProcessExitWaiter(),
                    HelperRunner.RelaunchLauncher.DEFAULT,
                    Clock.systemUTC(),
                    ui
            ).execute(parsed);
        }
        if (result.exitCode() != HelperExecutionResult.EXIT_OK) {
            System.err.println("[Chiffon Helper] " + result.status()
                    + " (exit=" + result.exitCode() + "): " + result.message()
                    + " (log: " + parsed.instanceRoot().resolve("logs").resolve("chiffon-commit.log") + ")");
        }
        return result.exitCode();
    }

    public static void main(String[] args) {
        int code = run(args);
        if (code != HelperExecutionResult.EXIT_OK) {
            System.exit(code);
        }
    }
}
