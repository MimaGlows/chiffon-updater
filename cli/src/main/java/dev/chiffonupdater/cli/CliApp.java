package dev.chiffonupdater.cli;

import dev.chiffonupdater.cli.cmd.BuildCommand;
import dev.chiffonupdater.cli.cmd.ExportBootstrapCommand;
import dev.chiffonupdater.cli.cmd.ExportMrpackCommand;
import dev.chiffonupdater.cli.cmd.KeygenCommand;
import dev.chiffonupdater.cli.cmd.PruneCommand;
import dev.chiffonupdater.cli.cmd.PushCommand;
import dev.chiffonupdater.cli.cmd.ServeCommand;
import dev.chiffonupdater.cli.cmd.SignCommand;
import dev.chiffonupdater.cli.cmd.StatusProbeCommand;
import dev.chiffonupdater.cli.cmd.SyncServerCommand;
import dev.chiffonupdater.cli.cmd.VerifyCommand;
import dev.chiffonupdater.cli.cmd.VerifyLauncherCommand;

import java.io.PrintStream;
import java.util.Arrays;
import java.util.Objects;

/**
 * Top-level subcommand dispatcher for {@code chiffon-updater-tools}.
 * Returns numeric exit codes without calling {@link System#exit(int)} so tests can invoke it directly.
 */
public final class CliApp {
    private static final String TOOLS_BINARY_NAME = "chiffon-updater-tools";

    private CliApp() {
    }

    public static int run(String[] args, PrintStream out, PrintStream err) {
        Objects.requireNonNull(out, "out");
        Objects.requireNonNull(err, "err");
        if (args == null || args.length == 0) {
            out.println(rootUsage());
            return 0;
        }

        String command = args[0];
        String[] subArgs = Arrays.copyOfRange(args, 1, args.length);

        try {
            switch (command) {
                case "-h", "--help", "help" -> {
                    out.println(rootUsage());
                    return 0;
                }
                case "-v", "--version", "version" -> {
                    String implVersion = CliApp.class.getPackage().getImplementationVersion();
                    out.println(TOOLS_BINARY_NAME + " " + (implVersion != null ? implVersion : "dev"));
                    return 0;
                }
                case "keygen" -> KeygenCommand.execute(subArgs, out);
                case "build" -> BuildCommand.execute(subArgs, out, err);
                case "sign" -> SignCommand.execute(subArgs, out);
                case "export-bootstrap", "export-uri" -> ExportBootstrapCommand.execute(subArgs, out);
                case "export-mrpack" -> ExportMrpackCommand.execute(subArgs, out, err);
                case "verify" -> VerifyCommand.execute(subArgs, out);
                case "verify-launcher" -> VerifyLauncherCommand.execute(subArgs, out);
                case "status-probe" -> StatusProbeCommand.execute(subArgs, out);
                case "sync-server" -> SyncServerCommand.execute(subArgs, out);
                case "prune" -> PruneCommand.execute(subArgs, out);
                case "push" -> PushCommand.execute(subArgs, out);
                case "serve" -> ServeCommand.execute(subArgs, out);
                default -> {
                    err.println("Unknown command: " + command);
                    err.println();
                    err.println(rootUsage());
                    return CliException.EXIT_USAGE;
                }
            }
            return 0;
        } catch (CliException e) {
            err.println("ERROR: " + e.getMessage());
            return e.exitCode();
        } catch (Exception e) {
            err.println("ERROR: " + e.getMessage());
            return CliException.EXIT_FAILURE;
        }
    }

    public static String rootUsage() {
        return """
                chiffon-updater-tools - Maintainer CLI & Handshake Server for Chiffon Updater

                Commands:
                  keygen           Generate an offline Ed25519 signing key pair (Key A)
                  build            Run pre-flight checks and build content-addressed release + release.json
                  sign             Sign release.json or chiffon-launcher.json raw bytes with Key A (.sig)
                  export-bootstrap Generate & offline-sign chiffon.json + .sig and print shareable chiffon:// URI
                  export-mrpack    Export a .mrpack bootstrap archive referencing the official Modrinth Updater release
                  verify           Verify remote HTTPS or local HTTP release signature chain, CDN auth, and file hashes
                  verify-launcher  Verify offline Key A signature and schema of L0 chiffon-launcher.json
                  status-probe     Probe a Minecraft server via pure-Java TCP SLP for operator diagnostics
                  sync-server      Verify signed release and synchronize a dedicated server directory via server_index
                  prune            Safely preview or delete unreferenced artifacts and empty directories from pack/
                  push             Push signed release/notice/auth-config to HandshakeServer or export static handshake.json
                  serve            Run the embeddable Java 21 HandshakeServer (Key B + pluggable CDN auth)

                Run 'chiffon-updater-tools <command> --help' for command-specific options.""";
    }
}
