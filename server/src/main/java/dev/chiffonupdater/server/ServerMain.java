package dev.chiffonupdater.server;

import dev.chiffonupdater.core.download.AtomicFileOps;
import dev.chiffonupdater.core.json.JsonValue;
import dev.chiffonupdater.core.json.JsonWriter;
import dev.chiffonupdater.server.workbench.ProductionDeployKitGenerator;

import java.awt.Desktop;
import java.awt.GraphicsEnvironment;
import java.io.IOException;
import java.io.PrintStream;
import java.net.URI;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.atomic.AtomicBoolean;

/**
 * Standalone entry point for {@code chiffon-server.jar} (P0-2 &amp; v0.2.0 M3).
 *
 * <p>Strictly zero dependency on {@code :cli}, Minecraft, or NeoForge.
 * Supports:
 * <ul>
 *   <li>{@code standalone [--data-dir <dir>] [--port 8765] [--admin-port 8766] [--open-browser]}:
 *       zero-barrier quick-start for standalone + FRP/LAN hosts with physically isolated {@code data/} &amp; {@code pack/}</li>
 *   <li>{@code --config <path>}: starts {@link HandshakeServer} with graceful {@code SIGTERM} shutdown</li>
 *   <li>{@code init [options]}: generates production {@code Caddyfile}, {@code docker-compose.yml}, and {@code DEPLOY-README.md}</li>
 * </ul>
 */
public final class ServerMain {
    private static final int GRACEFUL_STOP_SECONDS = 2;
    public static final String DEFAULT_STANDALONE_ROOT_DIR = "./chiffon-standalone";
    public static final String DEFAULT_STANDALONE_CONFIG_FILENAME = "chiffon-updater-server.json";

    public record StandalonePrepared(
            Path rootDir,
            Path configFile,
            Path dataDir,
            Path packDir,
            ServerConfig config,
            boolean createdNewConfig
    ) {
    }

    private ServerMain() {
    }

    public static void main(String[] args) {
        int code = run(args, System.out, System.err);
        if (code != 0) {
            System.exit(code);
        }
    }

    public static int run(String[] args, PrintStream out, PrintStream err) {
        if (args != null && args.length > 0) {
            if ("init".equals(args[0])) {
                return runInit(args, out, err);
            }
            if ("standalone".equals(args[0])) {
                return runStandalone(args, out, err);
            }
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
            err.println("Missing required option: --config <path> (or use 'standalone' for zero-config local launch)");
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

        return runServerBlocking(config, out, err, null, false);
    }

    /**
     * Prepares a physically isolated standalone directory layout under {@code rootDir}:
     * <ul>
     *   <li>{@code <rootDir>/chiffon-updater-server.json} (auto-generated on first run; never overwritten if present)</li>
     *   <li>{@code <rootDir>/data/} ({@code data_dir}: Key B, admin token hash, workspace, Key A keystore)</li>
     *   <li>{@code <rootDir>/pack/} ({@code static_pack_dir}: static modpack files served on {@code /pack/*})</li>
     * </ul>
     */
    public static StandalonePrepared prepareStandaloneEnvironment(
            Path rootDir,
            Integer portOverride,
            Integer adminPortOverride
    ) throws IOException {
        Objects.requireNonNull(rootDir, "rootDir");
        Path normRoot = rootDir.toAbsolutePath().normalize();
        Path dataDir = normRoot.resolve("data");
        Path packDir = normRoot.resolve("pack");
        Path configFile = normRoot.resolve(DEFAULT_STANDALONE_CONFIG_FILENAME);

        Files.createDirectories(normRoot);
        Files.createDirectories(dataDir);
        Files.createDirectories(packDir);

        int initialPort = portOverride != null ? portOverride : ServerConfig.DEFAULT_STANDALONE_PORT;
        int initialAdminPort = adminPortOverride != null ? adminPortOverride : ServerConfig.DEFAULT_ADMIN_BIND_PORT;
        validatePortRange(initialPort, "--port");
        validatePortRange(initialAdminPort, "--admin-port");

        boolean createdNew = false;
        if (!Files.exists(configFile)) {
            Map<String, JsonValue> cfgJson = new LinkedHashMap<>();
            cfgJson.put("mode", new JsonValue.JsonString(ServerMode.STANDALONE.jsonValue()));
            cfgJson.put("bind_host", new JsonValue.JsonString(ServerConfig.DEFAULT_STANDALONE_BIND_HOST));
            cfgJson.put("port", JsonValue.JsonNumber.of(initialPort));
            cfgJson.put("data_dir", new JsonValue.JsonString("./data"));
            cfgJson.put("static_pack_dir", new JsonValue.JsonString("./pack"));
            cfgJson.put("channel", new JsonValue.JsonString("stable"));
            cfgJson.put("trusted_keys", new JsonValue.JsonArray(List.of()));
            cfgJson.put("admin_ui_enabled", new JsonValue.JsonBoolean(true));
            cfgJson.put("admin_bind_host", new JsonValue.JsonString(ServerConfig.DEFAULT_ADMIN_BIND_HOST));
            cfgJson.put("admin_bind_port", JsonValue.JsonNumber.of(initialAdminPort));
            AtomicFileOps.writeAtomically(configFile, JsonWriter.writePrettyBytes(new JsonValue.JsonObject(cfgJson)));
            createdNew = true;
        }

        ServerConfig loaded = ServerConfig.loadJson(configFile);
        if (loaded.mode() != ServerMode.STANDALONE) {
            throw new IllegalArgumentException(
                    "Existing config at " + configFile + " is not in standalone mode (mode=" + loaded.mode().jsonValue() + ")"
            );
        }

        // Apply explicit CLI port overrides without modifying the persisted config file
        int effectivePort = portOverride != null ? portOverride : loaded.port();
        int effectiveAdminPort = adminPortOverride != null ? adminPortOverride : loaded.adminBindPort();
        ServerConfig effectiveConfig = loaded;
        if (effectivePort != loaded.port() || effectiveAdminPort != loaded.adminBindPort() || !loaded.adminUiEnabled()) {
            effectiveConfig = new ServerConfig(
                    loaded.bindHost(),
                    effectivePort,
                    loaded.dataDir(),
                    loaded.trustedKeys(),
                    loaded.expectedChannel(),
                    loaded.trustedProxies(),
                    loaded.globalRateLimitPerMinute(),
                    loaded.authMaxFailedAttempts(),
                    loaded.authLockoutDuration(),
                    loaded.cdnSignerConfig(),
                    true,
                    loaded.adminBindHost(),
                    effectiveAdminPort,
                    loaded.trustProxyHeaders(),
                    loaded.trustedProxyCidrs(),
                    loaded.playerTrustProxyHeaders(),
                    loaded.bootstrapFilePath(),
                    loaded.upstream(),
                    loaded.emitPreviousRelease(),
                    loaded.releaseGraceWindowSeconds(),
                    loaded.authSignPathsPerMinute(),
                    loaded.adminAllowedHosts(),
                    loaded.trustCfConnectingIp(),
                    loaded.maxPublishBodyBytes(),
                    loaded.mode(),
                    loaded.staticPackDir(),
                    loaded.publicBaseUrl(),
                    loaded.keyAStorePath(),
                    loaded.updaterModJarPath()
            );
        }

        return new StandalonePrepared(
                normRoot,
                configFile,
                effectiveConfig.dataDir(),
                effectiveConfig.staticPackDir(),
                effectiveConfig,
                createdNew
        );
    }

    private static int runStandalone(String[] args, PrintStream out, PrintStream err) {
        Path rootDir = Path.of(DEFAULT_STANDALONE_ROOT_DIR);
        Integer portOverride = null;
        Integer adminPortOverride = null;
        boolean openBrowser = false;

        try {
            for (int i = 1; i < args.length; i++) {
                String arg = args[i];
                if ("--help".equals(arg) || "-h".equals(arg)) {
                    out.println(standaloneUsage());
                    return 0;
                }
                if ("--open-browser".equals(arg)) {
                    openBrowser = true;
                } else if ("--data-dir".equals(arg)) {
                    rootDir = Path.of(requireNextArg(args, ++i, "--data-dir"));
                } else if (arg.startsWith("--data-dir=")) {
                    rootDir = Path.of(requireInlineValue(arg, "--data-dir="));
                } else if ("--port".equals(arg)) {
                    portOverride = Integer.parseInt(requireNextArg(args, ++i, "--port"));
                } else if (arg.startsWith("--port=")) {
                    portOverride = Integer.parseInt(requireInlineValue(arg, "--port="));
                } else if ("--admin-port".equals(arg)) {
                    adminPortOverride = Integer.parseInt(requireNextArg(args, ++i, "--admin-port"));
                } else if (arg.startsWith("--admin-port=")) {
                    adminPortOverride = Integer.parseInt(requireInlineValue(arg, "--admin-port="));
                } else {
                    err.println("Unknown standalone argument: " + arg);
                    err.println(standaloneUsage());
                    return 2;
                }
            }
        } catch (RuntimeException e) {
            err.println("Invalid standalone argument: " + e.getMessage());
            err.println(standaloneUsage());
            return 2;
        }

        StandalonePrepared prepared;
        try {
            prepared = prepareStandaloneEnvironment(rootDir, portOverride, adminPortOverride);
        } catch (IOException | RuntimeException e) {
            err.println("Failed to initialize standalone environment in " + rootDir + ": " + e.getMessage());
            return 1;
        }

        if (prepared.createdNewConfig()) {
            out.println("[Chiffon Standalone] 已自动生成默认单机配置文件: " + prepared.configFile());
        } else {
            out.println("[Chiffon Standalone] 已加载现有单机配置文件: " + prepared.configFile());
        }

        return runServerBlocking(prepared.config(), out, err, prepared, openBrowser);
    }

    private static int runServerBlocking(
            ServerConfig config,
            PrintStream out,
            PrintStream err,
            StandalonePrepared standalonePrepared,
            boolean openBrowser
    ) {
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
            if (standalonePrepared != null) {
                printStandaloneBanner(out, standalonePrepared, server);
                if (openBrowser) {
                    tryOpenBrowser("http://127.0.0.1:" + server.adminPort() + "/", out);
                }
            }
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

    public static void printStandaloneBanner(PrintStream out, StandalonePrepared prepared, HandshakeServer server) {
        if (out == null || prepared == null || server == null) {
            return;
        }
        String adminUrl = "http://127.0.0.1:" + server.adminPort() + "/";
        String configPathStr = prepared.configFile().toAbsolutePath().normalize().toString();
        String resetCmd = "java -jar chiffon-server.jar --config \"" + configPathStr + "\" --reset-admin-token";
        boolean hasFirstToken = server.oneTimeAdminToken().isPresent();

        out.println();
        out.println("==========================================================================");
        out.println("  Chiffon Updater v" + dev.chiffonupdater.core.ChiffonCore.VERSION + " · 单机可视化工作台已启动 (Standalone Mode)");
        out.println("==========================================================================");
        out.println("  [1] 管理工作台地址 (仅本机可访问，群友不可见 / Loopback-Only Workbench):");
        out.println("      " + adminUrl);
        out.println();
        out.println("  [2] 管理员登录口令 (Admin Token):");
        if (hasFirstToken) {
            out.println("      已自动生成首次管理口令，请复制上方日志中的 `admin_token` 行粘贴登录。");
            out.println("      (First-run admin_token was printed above; paste it into the login box.)");
        } else {
            out.println("      请使用首次启动时保存的管理口令登录；数据目录中仅保存加盐哈希。");
            out.println("      (Use your saved admin_token; only a salted hash is stored on disk.)");
        }
        out.println("      如遗忘管理口令，可随时停止服务后执行以下命令重置（保留 Key B 与整合包）：");
        out.println("      " + resetCmd);
        out.println();
        out.println("  [3] 群友更新下载端口 (Player Update Download Port):");
        out.println("      监听端口: TCP " + server.port() + "  (注意：这是整合包更新下载端口，不是 MC 游戏联机端口!)");
        out.println("      如需给群友访问，请使用内网穿透工具（如 SakuraFRP）或局域网映射本机 TCP " + server.port() + " 端口，");
        out.println("      然后将穿透/局域网地址填入工作台的「首次配置向导」。");
        out.println("      (Map local TCP port " + server.port() + " via FRP/LAN — NOT the Minecraft game port.)");
        out.println();
        out.println("  [4] 物理隔离目录 (Isolated Directories):");
        out.println("      配置文件 : " + configPathStr);
        out.println("      数据目录 : " + prepared.dataDir());
        out.println("      静态包目录: " + prepared.packDir());
        out.println("==========================================================================");
        out.println();
    }

    private static void tryOpenBrowser(String url, PrintStream out) {
        try {
            if (GraphicsEnvironment.isHeadless() || !Desktop.isDesktopSupported()) {
                out.println("[Chiffon Standalone] 当前环境不支持自动打开浏览器，请手动访问: " + url);
                return;
            }
            Desktop desktop = Desktop.getDesktop();
            if (!desktop.isSupported(Desktop.Action.BROWSE)) {
                out.println("[Chiffon Standalone] 当前桌面不支持 BROWSE 动作，请手动访问: " + url);
                return;
            }
            desktop.browse(URI.create(url));
            out.println("[Chiffon Standalone] 已尝试在默认浏览器打开工作台: " + url);
        } catch (Throwable t) {
            out.println("[Chiffon Standalone] 自动打开浏览器失败（已静默降级），请手动访问: " + url);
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

    private static String requireInlineValue(String arg, String prefix) {
        String val = arg.substring(prefix.length()).trim();
        if (val.isBlank()) {
            throw new IllegalArgumentException("Missing value after " + prefix);
        }
        return val;
    }

    private static void validatePortRange(int port, String flag) {
        if (port < 0 || port > 65535) {
            throw new IllegalArgumentException(flag + " must be in [0, 65535], got " + port);
        }
    }

    public static String usage() {
        return """
                Usage:
                  java -jar chiffon-server.jar standalone [--data-dir <dir>] [--port 8765] [--admin-port 8766] [--open-browser]
                  java -jar chiffon-server.jar --config <path/to/chiffon-updater-server.json> [--reset-admin-token] [--rotate-key-b]
                  java -jar chiffon-server.jar init --static-domain <dl.example.com> --handshake-domain <hs.example.com> [options]

                Options:
                  standalone             Zero-barrier local/FRP mode (auto-creates isolated data/ & pack/ directories)
                  --config <path>        Path to chiffon-updater-server.json
                  --reset-admin-token    Rotate admin-token.json while strictly preserving Key B, then exit
                  --rotate-key-b         Generate a new Key B keypair (saving old public key) and print migration fingerprints""";
    }

    public static String standaloneUsage() {
        return """
                Usage:
                  java -jar chiffon-server.jar standalone [--data-dir <dir>] [--port 8765] [--admin-port 8766] [--open-browser]

                Options:
                  --data-dir <dir>       Base folder for config, data/ & pack/ (default: ./chiffon-standalone)
                  --port <int>           Player update download TCP port (default: 8765; NOT the Minecraft game port)
                  --admin-port <int>     Loopback-only management workbench port (default: 8766)
                  --open-browser         Try opening http://127.0.0.1:<admin-port>/ in the default browser""";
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
