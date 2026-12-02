package dev.chiffonupdater.server;

import java.io.IOException;
import java.io.PrintStream;
import java.nio.file.Path;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.atomic.AtomicBoolean;

/**
 * Standalone entry point for {@code chiffon-server.jar} (P0-2).
 *
 * <p>Strictly zero dependency on {@code :cli}, Minecraft, or NeoForge.
 * Parses {@code --config <path>}, starts {@link HandshakeServer}, and registers a {@code SIGTERM}
 * shutdown hook that cleanly stops the player HTTP port, admin WebUI port, upstream polling pool,
 * and flushes runtime state to disk in order.
 */
public final class ServerMain {
    private static final int GRACEFUL_STOP_SECONDS = 2;

    private ServerMain() {
    }

    public static void main(String[] args) {
        int code = run(args, System.out, System.err);
        if (code != 0) {
            System.exit(code);
        }
    }

    static int run(String[] args, PrintStream out, PrintStream err) {
        Path configPath = null;
        boolean resetAdminToken = false;
        boolean rotateKeyB = false;
        if (args != null) {
            for (int i = 0; i < args.length; i++) {
                String arg = args[i];
                if ("--help".equals(arg) || "-h".equals(arg)) {
                    out.println(usage());
                    return 0;
                }
                if ("--reset-admin-token".equals(arg)) {
                    resetAdminToken = true;
                } else if ("--rotate-key-b".equals(arg)) {
                    rotateKeyB = true;
                } else if ("--config".equals(arg)) {
                    if (i + 1 >= args.length || args[i + 1].isBlank()) {
                        err.println("Missing path value after --config");
                        err.println(usage());
                        return 2;
                    }
                    configPath = Path.of(args[++i]);
                } else if (arg.startsWith("--config=")) {
                    String val = arg.substring("--config=".length());
                    if (val.isBlank()) {
                        err.println("Missing path value after --config=");
                        err.println(usage());
                        return 2;
                    }
                    configPath = Path.of(val);
                } else {
                    err.println("Unknown argument: " + arg);
                    err.println(usage());
                    return 2;
                }
            }
        }
        if (configPath == null) {
            err.println("Missing required option: --config <path>");
            err.println(usage());
            return 2;
        }

        ServerConfig config;
        try {
            config = ServerConfig.loadJson(configPath);
        } catch (IOException | RuntimeException e) {
            err.println("Failed to load server configuration from " + configPath + ": " + e.getMessage());
            return 1;
        }

        if (resetAdminToken || rotateKeyB) {
            try {
                ServerStateStore store = new ServerStateStore(config.dataDir());
                if (resetAdminToken) {
                    store.resetAdminToken(config.trustedKeys(), out);
                }
                if (rotateKeyB) {
                    store.rotateKeyB(config.trustedKeys(), out);
                }
                return 0;
            } catch (IOException | RuntimeException e) {
                err.println("Failed to execute server maintenance command: " + e.getMessage());
                return 1;
            }
        }

        HandshakeServer server = new HandshakeServer(config,
                dev.chiffonupdater.server.cdn.CdnSignerFactory.create(config.cdnSignerConfig()),
                java.time.Clock.systemUTC(),
                out);

        CountDownLatch stopLatch = new CountDownLatch(1);
        AtomicBoolean shuttingDown = new AtomicBoolean(false);
        Thread shutdownHook = new Thread(() -> {
            if (shuttingDown.compareAndSet(false, true)) {
                out.println("[Chiffon ServerMain] SIGTERM received, shutting down gracefully...");
                server.stop(GRACEFUL_STOP_SECONDS);
                stopLatch.countDown();
            }
        }, "chiffon-server-shutdown");
        Runtime.getRuntime().addShutdownHook(shutdownHook);

        try {
            server.start();
            stopLatch.await();
            return 0;
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            return 0;
        } catch (IOException | RuntimeException e) {
            err.println("Failed to start Chiffon HandshakeServer: " + e.getMessage());
            return 1;
        } finally {
            if (shuttingDown.compareAndSet(false, true)) {
                server.stop(0);
            }
            try {
                Runtime.getRuntime().removeShutdownHook(shutdownHook);
            } catch (IllegalStateException ignored) {
                // JVM is already shutting down
            }
        }
    }

    public static String usage() {
        return """
                Usage:
                  java -jar chiffon-server.jar --config <path/to/chiffon-updater-server.json> [--reset-admin-token] [--rotate-key-b]

                Options:
                  --config <path>        Path to chiffon-updater-server.json
                  --reset-admin-token    Rotate admin-token.json while strictly preserving Key B, then exit
                  --rotate-key-b         Generate a new Key B keypair (saving old public key) and print migration fingerprints""";
    }
}
