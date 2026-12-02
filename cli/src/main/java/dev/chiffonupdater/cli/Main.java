package dev.chiffonupdater.cli;

import dev.chiffonupdater.core.ChiffonCore;

/**
 * Standalone maintainer CLI entry point for {@code chiffon-updater-cli}.
 * Never packaged into the player-facing NeoForge Mod JAR.
 */
public final class Main {
    private Main() {
    }

    public static String cliName() {
        return ChiffonCore.CLI_NAME;
    }

    public static void main(String[] args) {
        int exitCode = CliApp.run(args, System.out, System.err);
        if (exitCode != 0) {
            System.exit(exitCode);
        }
    }
}
