package dev.chiffonupdater.server;

import dev.chiffonupdater.server.workbench.ProductionDeployKitGenerator;

import java.io.IOException;
import java.io.PrintStream;
import java.nio.file.Path;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.atomic.AtomicBoolean;

/**
 * Standalone entry point for {@code chiffon-server.jar} (P0-2).
 *
 * <p>Strictly zero dependency on {@code :cli}, Minecraft, or NeoForge.
 * Supports:
 * <ul>
 *   <li>{@code --config <path>}: starts {@link HandshakeServer} with graceful {@code SIGTERM} shutdown</li>
 *   <li>{@code init [options]}: generates production {@code Caddyfile}, {@code docker-compose.yml}, and {@code DEPLOY-README.md}</li>
 * </ul>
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

    public static int run(String[] args, PrintStream out, PrintStream err) {
        if (args != null && args.length > 0 && "init".equals(args[0])) {
            return runInit(args, out, err);
        }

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

    private static int runInit(String[] args, PrintStream out, PrintStream err) {
        String staticDomain = null;
        String handshakeDomain = null;
        boolean useCdn = false;
        String cdnDomain = null;
        String dataDir = "/srv/chiffon/server";
        String packDir = "/srv/chiffon/pack";
        int uid = 1000;
        int gid = 1000;
        int port = 8765;
        int adminPort = 8766;
        Path outDir = null;

        try {
            for (int i = 1; i < args.length; i++) {
                String arg = args[i];
                if ("--help".equals(arg) || "-h".equals(arg)) {
                    out.println(initUsage());
                    return 0;
                }
                if ("--use-cdn".equals(arg)) {
                    useCdn = true;
                } else if ("--no-cdn".equals(arg)) {
                    useCdn = false;
                } else if ("--static-domain".equals(arg)) {
                    staticDomain = requireNextArg(args, ++i, "--static-domain");
                } else if ("--handshake-domain".equals(arg)) {
                    handshakeDomain = requireNextArg(args, ++i, "--handshake-domain");
                } else if ("--cdn-domain".equals(arg)) {
                    cdnDomain = requireNextArg(args, ++i, "--cdn-domain");
                    useCdn = true;
                } else if ("--data-dir".equals(arg)) {
                    dataDir = requireNextArg(args, ++i, "--data-dir");
                } else if ("--pack-dir".equals(arg)) {
                    packDir = requireNextArg(args, ++i, "--pack-dir");
                } else if ("--uid".equals(arg)) {
                    uid = Integer.parseInt(requireNextArg(args, ++i, "--uid"));
                } else if ("--gid".equals(arg)) {
                    gid = Integer.parseInt(requireNextArg(args, ++i, "--gid"));
                } else if ("--port".equals(arg)) {
                    port = Integer.parseInt(requireNextArg(args, ++i, "--port"));
                } else if ("--admin-port".equals(arg)) {
                    adminPort = Integer.parseInt(requireNextArg(args, ++i, "--admin-port"));
                } else if ("--out-dir".equals(arg)) {
                    outDir = Path.of(requireNextArg(args, ++i, "--out-dir"));
                } else {
                    err.println("Unknown init argument: " + arg);
                    err.println(initUsage());
                    return 2;
                }
            }
            if (staticDomain == null || handshakeDomain == null) {
                err.println("init requires both --static-domain <domain> and --handshake-domain <domain>");
                err.println(initUsage());
                return 2;
            }
            ProductionDeployKitGenerator.GeneratedDeployKit kit = ProductionDeployKitGenerator.generate(
                    new ProductionDeployKitGenerator.DeployKitRequest(
                            staticDomain, handshakeDomain, useCdn, cdnDomain,
                            dataDir, packDir, uid, gid, port, adminPort
                    )
            );
            if (outDir != null) {
                kit.writeToDirectory(outDir);
                out.println("Generated production deploy kit in: " + outDir.toAbsolutePath().normalize());
                out.println("  - Caddyfile");
                out.println("  - docker-compose.yml");
                out.println("  - DEPLOY-README.md");
            } else {
                out.println("===== Caddyfile =====");
                out.println(kit.caddyfile());
                out.println("===== docker-compose.yml =====");
                out.println(kit.dockerComposeYml());
                out.println("===== DEPLOY-README.md =====");
                out.println(kit.readmeMd());
            }
            for (String w : kit.warnings()) {
                err.println("[WARN] " + w);
            }
            return 0;
        } catch (IOException | RuntimeException e) {
            err.println("init failed: " + e.getMessage());
            return 1;
        }
    }

    private static String requireNextArg(String[] args, int idx, String flag) {
        if (idx >= args.length || args[idx] == null || args[idx].isBlank()) {
            throw new IllegalArgumentException("Missing value after " + flag);
        }
        return args[idx].trim();
    }

    public static String usage() {
        return """
                Usage:
                  java -jar chiffon-server.jar --config <path/to/chiffon-updater-server.json> [--reset-admin-token] [--rotate-key-b]
                  java -jar chiffon-server.jar init --static-domain <dl.example.com> --handshake-domain <hs.example.com> [options]

                Options:
                  --config <path>        Path to chiffon-updater-server.json
                  --reset-admin-token    Rotate admin-token.json while strictly preserving Key B, then exit
                  --rotate-key-b         Generate a new Key B keypair (saving old public key) and print migration fingerprints""";
    }

    public static String initUsage() {
        return """
                Usage:
                  java -jar chiffon-server.jar init --static-domain <domain> --handshake-domain <domain> [options]

                Options:
                  --static-domain <domain>      Static modpack origin domain (serves /pack/*)
                  --handshake-domain <domain>   Handshake server domain (MUST bypass CDN)
                  --use-cdn                     Mark static origin as behind a CDN
                  --cdn-domain <domain>         Optional public CDN domain
                  --data-dir <path>             Server data directory (default: /srv/chiffon/server)
                  --pack-dir <path>             Static pack root directory (default: /srv/chiffon/pack)
                  --uid <int>                   Container UID (default: 1000)
                  --gid <int>                   Container GID (default: 1000)
                  --port <int>                  Handshake server port (default: 8765)
                  --admin-port <int>            Loopback admin port (default: 8766)
                  --out-dir <dir>               Write Caddyfile, docker-compose.yml & DEPLOY-README.md to directory""";
    }
}
