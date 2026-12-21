package dev.chiffonupdater.server;

import com.sun.net.httpserver.HttpExchange;
import com.sun.net.httpserver.HttpServer;
import dev.chiffonupdater.core.auth.PathAuthMaterial;
import dev.chiffonupdater.core.auth.SensitiveDataRedactor;
import dev.chiffonupdater.core.crypto.Ed25519Keys;
import dev.chiffonupdater.core.crypto.EncryptedKeyStore;
import dev.chiffonupdater.core.crypto.HashUtil;
import dev.chiffonupdater.core.crypto.SignatureVerificationResult;
import dev.chiffonupdater.core.crypto.TrustedKey;
import dev.chiffonupdater.core.crypto.TrustedKeyRing;
import dev.chiffonupdater.core.download.AtomicFileOps;
import dev.chiffonupdater.core.handshake.HandshakeEnvelope;
import dev.chiffonupdater.core.handshake.HandshakePayload;
import dev.chiffonupdater.core.handshake.LiveNotice;
import dev.chiffonupdater.core.handshake.MaintenanceStatus;
import dev.chiffonupdater.core.json.JsonParseException;
import dev.chiffonupdater.core.json.JsonValue;
import dev.chiffonupdater.core.json.JsonWriter;
import dev.chiffonupdater.core.json.StrictJsonParser;
import dev.chiffonupdater.core.manifest.ReleaseManifest;
import dev.chiffonupdater.core.markdown.MarkdownAnnouncementParser;
import dev.chiffonupdater.core.modrinth.ModrinthApiClient;
import dev.chiffonupdater.core.mrpack.ModrinthOfficialUpdaterResolver;
import dev.chiffonupdater.core.security.HostPolicy;
import dev.chiffonupdater.core.security.PackVersion;
import dev.chiffonupdater.core.security.SecurityPolicyException;
import dev.chiffonupdater.core.status.MinecraftSlpClient;
import dev.chiffonupdater.core.status.SlpProbeConfig;
import dev.chiffonupdater.server.admin.AdminAuditLogger;
import dev.chiffonupdater.server.admin.AdminContentStore;
import dev.chiffonupdater.server.admin.AdminHttpHandler;
import dev.chiffonupdater.server.cdn.CdnSigner;
import dev.chiffonupdater.server.cdn.CdnSignerFactory;
import dev.chiffonupdater.server.security.AuthPathValidator;
import dev.chiffonupdater.server.security.ClientIpResolver;
import dev.chiffonupdater.server.security.IpRateLimiter;
import dev.chiffonupdater.server.security.SaltedSecretHash;
import dev.chiffonupdater.server.status.ServerStatusProxyService;
import dev.chiffonupdater.server.status.StatusTargetConfig;
import dev.chiffonupdater.server.workbench.MrpackBootstrapExporter;
import dev.chiffonupdater.server.workbench.WorkbenchApiHandler;
import dev.chiffonupdater.server.workbench.WorkspaceModels;
import dev.chiffonupdater.server.workbench.WorkspacePublisher;
import dev.chiffonupdater.server.workbench.WorkspaceStore;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.io.PrintStream;
import java.net.InetSocketAddress;
import java.net.URI;
import java.net.URLDecoder;
import java.nio.channels.FileChannel;
import java.nio.channels.FileLock;
import java.nio.channels.OverlappingFileLockException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.Path;
import java.nio.file.StandardOpenOption;
import java.security.KeyPair;
import java.security.PublicKey;
import java.time.Clock;
import java.time.Instant;
import java.time.OffsetDateTime;
import java.time.format.DateTimeParseException;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;
import java.util.Set;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.atomic.AtomicInteger;

/**
 * Embeddable, cross-platform Java 21 second-anchor handshake and vendor-neutral download authorization server
 * (FR-3.12 ~ FR-3.19b).
 *
 * <p>Designed strictly as an embeddable lifecycle component ({@link #start()}, {@link #stop()},
 * {@link #updateLiveNotice(Optional)}, {@link #updateDownloadAuth(DownloadAuthUpdate)}) with zero coupling
 * to {@code main()} or {@link System#exit(int)}.
 */
public final class HandshakeServer implements AutoCloseable {
    public static final int MAX_REQUEST_BODY_BYTES = 64 * 1024;
    public static final String ROUTE_HEALTHZ = "/healthz";
    public static final String ROUTE_PROBE = "/.chiffon-probe";
    public static final String ROUTE_HANDSHAKE = "/pack/handshake";
    public static final String ROUTE_STATUS = "/pack/status";
    public static final String ROUTE_AUTH = "/pack/auth";
    public static final String ROUTE_POLICY = "/pack/policy";
    public static final String ROUTE_PACK_PREFIX = "/pack/";
    public static final String ROUTE_WELL_KNOWN_BOOTSTRAP = "/.well-known/chiffon.json";
    public static final String ROUTE_WELL_KNOWN_BOOTSTRAP_SIG = "/.well-known/chiffon.json.sig";
    public static final String ROUTE_WELL_KNOWN_LAUNCHER = "/.well-known/chiffon-launcher.json";
    public static final String ROUTE_WELL_KNOWN_LAUNCHER_SIG = "/.well-known/chiffon-launcher.json.sig";
    public static final String ROUTE_API_V1_STATUS = "/api/v1/status";
    public static final String ROUTE_PUBLISH = "/api/publish";
    public static final String ROUTE_RELEASE = "/api/release";
    public static final String ROUTE_NOTICE = "/api/notice";
    public static final String ROUTE_AUTH_CONFIG = "/api/auth-config";
    public static final String DEFAULT_KEY_A_STORE_FILENAME = "key-a.enc.json";

    private static final long MAX_STATIC_BOOTSTRAP_JSON_BYTES = 256L * 1024L;
    private static final long MAX_STATIC_BOOTSTRAP_SIG_BYTES = 4L * 1024L;

    public static final String HEADER_SIGNATURE = "X-Chiffon-Signature";
    public static final String HEADER_PUBLISH_SIGNATURE = "X-Chiffon-Publish-Signature";
    public static final String HEADER_KEY_ID = "X-Chiffon-Key-Id";
    public static final String HEADER_TIMESTAMP = "X-Chiffon-Timestamp";
    public static final String HEADER_ALLOW_DOWNGRADE = "X-Chiffon-Allow-Downgrade";
    public static final String HEADER_ROLLBACK_REASON = "X-Chiffon-Rollback-Reason";
    public static final String HEADER_ROLLBACK_REASON_ENCODING = "X-Chiffon-Rollback-Reason-Encoding";
    public static final int MAX_ROLLBACK_REASON_LENGTH = 256;

    public record PublishOutcome(
            HandshakeEnvelope envelope,
            boolean rolledBack,
            String previousVersion
    ) {
    }

    public static final long HANDSHAKE_TTL_SECONDS = 300L;
    public static final long HANDSHAKE_CACHE_REFRESH_SECONDS = 60L;
    public static final long ADMIN_TIMESTAMP_WINDOW_SECONDS = 300L;
    public static final long RELEASE_GRACE_WINDOW_SECONDS = ServerConfig.DEFAULT_RELEASE_GRACE_WINDOW_SECONDS;
    public static final String DATA_DIR_LOCK_FILENAME = ".server.lock";
    public static final int DEFAULT_UNAUTH_SIGN_PATHS_PER_MINUTE = ServerConfig.DEFAULT_AUTH_SIGN_PATHS_PER_MINUTE;
    public static final int DEFAULT_AUTHED_SIGN_PATHS_PER_MINUTE = 12_000;
    private static final long PASSCODE_VERIFY_CACHE_SECONDS = 60L;
    private static final int PASSCODE_VERIFY_CACHE_MAX_ENTRIES = 4_096;
    private static final long PROBE_NONCE_TTL_SECONDS = 25L;
    private static final int PROBE_NONCE_MAX_ENTRIES = 64;

    private static final int WORKER_THREADS = 8;

    private final ServerConfig config;
    private final ServerStateStore stateStore;
    private volatile TrustedKeyRing keyARing;
    private final CdnSigner cdnSigner;
    private final ClientIpResolver ipResolver;
    private final ClientIpResolver adminIpResolver;
    private final IpRateLimiter rateLimiter;
    private final AdminAuditLogger adminAuditLogger;
    private final AdminContentStore adminContentStore;
    private final StaticPackHttpHandler staticPackHandler;
    private final WorkspaceStore workspaceStore;
    private final MrpackBootstrapExporter mrpackExporter;
    private final WorkspacePublisher workspacePublisher;
    private final ServerStatusProxyService statusProxyService;
    private final Clock clock;
    private final PrintStream bootstrapOut;

    private final Object stateLock = new Object();
    private final java.security.SecureRandom probeRandom = new java.security.SecureRandom();
    private final String probeInstanceId;
    private final java.util.concurrent.ConcurrentHashMap<String, Instant> activeProbeNonces =
            new java.util.concurrent.ConcurrentHashMap<>();
    private final java.util.concurrent.ConcurrentHashMap<String, Instant> verifiedPasscodeCache =
            new java.util.concurrent.ConcurrentHashMap<>();
    private KeyPair keyB;
    private SaltedSecretHash adminTokenHash;
    private Optional<String> oneTimeAdminToken = Optional.empty();
    private ServerStateStore.PersistedState currentState = ServerStateStore.PersistedState.EMPTY;
    private byte[] cachedHandshakeJsonBytes;
    private long cachedHandshakeRefreshAfterEpochSec;
    private EncryptedKeyStore.UnlockedKeyHandle standaloneKeyAHandle;
    private volatile EncryptedKeyStore.KeyStoreMetadata standaloneKeyAMetadata;
    private volatile URI runtimePublicBaseUrl;
    private volatile ModrinthApiClient customModrinthClient;

    private HttpServer httpServer;
    private ExecutorService executor;
    private HttpServer adminHttpServer;
    private ExecutorService adminExecutor;
    private AdminHttpHandler adminHttpHandler;
    private UpstreamReleasePoller upstreamPoller;
    private FileChannel dataDirLockChannel;
    private FileLock dataDirLock;
    private volatile boolean running;

    public HandshakeServer(ServerConfig config) {
        this(config, CdnSignerFactory.create(config.cdnSignerConfig()), Clock.systemUTC(), System.out);
    }

    public HandshakeServer(ServerConfig config, CdnSigner cdnSigner, Clock clock, PrintStream bootstrapOut) {
        this.config = Objects.requireNonNull(config, "config");
        this.stateStore = new ServerStateStore(config.dataDir());
        this.keyARing = config.trustedKeys().isEmpty() ? null : config.trustedKeyRing();
        this.cdnSigner = Objects.requireNonNull(cdnSigner, "cdnSigner");
        this.clock = Objects.requireNonNull(clock, "clock");
        this.bootstrapOut = bootstrapOut;
        this.probeInstanceId = generateRandomUrlToken(16);
        this.ipResolver = new ClientIpResolver(
                config.playerTrustProxyHeaders(),
                config.trustedProxyCidrs(),
                config.trustCfConnectingIp(),
                bootstrapOut != null ? bootstrapOut::println : System.err::println
        );
        boolean adminTrustProxy = !config.isStandalone() && config.trustProxyHeaders();
        this.adminIpResolver = new ClientIpResolver(
                adminTrustProxy,
                config.trustedProxyCidrs(),
                !config.isStandalone() && config.trustCfConnectingIp(),
                bootstrapOut != null ? bootstrapOut::println : System.err::println
        );
        this.rateLimiter = new IpRateLimiter(
                config.globalRateLimitPerMinute(),
                config.authMaxFailedAttempts(),
                config.authLockoutDuration(),
                this.clock
        );
        this.adminAuditLogger = new AdminAuditLogger(config.dataDir(), this.clock);
        this.adminContentStore = new AdminContentStore(config.dataDir(), this.clock);
        this.staticPackHandler = (config.isStandalone() && config.staticPackDir() != null)
                ? new StaticPackHttpHandler(config.staticPackDir())
                : null;
        this.runtimePublicBaseUrl = config.publicBaseUrl();
        this.workspaceStore = new WorkspaceStore(config.dataDir(), this.clock);
        this.mrpackExporter = new MrpackBootstrapExporter(
                this.workspaceStore,
                new ModrinthOfficialUpdaterResolver(
                        config.dataDir().resolve("mrpack-official-cache.json"),
                        ModrinthOfficialUpdaterResolver.DEFAULT_CACHE_TTL
                )
        );
        this.workspacePublisher = new WorkspacePublisher(this.workspaceStore, new WorkbenchBridge(), this.clock);
        this.statusProxyService = new ServerStatusProxyService(
                new MinecraftSlpClient(this.clock),
                SlpProbeConfig.defaults(),
                this.clock,
                this::resolveEffectiveStatusSettings,
                this::currentMaintenanceStatus
        );
    }

    public ServerStatusProxyService statusProxyService() {
        return statusProxyService;
    }

    public MrpackBootstrapExporter mrpackExporter() {
        return mrpackExporter;
    }

    public MaintenanceStatus currentMaintenanceStatus() {
        synchronized (stateLock) {
            return currentState != null ? currentState.maintenance() : MaintenanceStatus.DISABLED;
        }
    }

    public ServerStatusProxyService.EffectiveStatusSettings resolveEffectiveStatusSettings() {
        Map<String, StatusTargetConfig> merged = new LinkedHashMap<>();
        boolean enabled = true;
        int ttl = config.statusCacheTtlSeconds();
        if (workspaceStore.exists()) {
            try {
                WorkspaceModels.WorkspaceStatusConfig wsStatus = workspaceStore.load().status();
                enabled = wsStatus.enabled();
                ttl = wsStatus.cacheTtlSeconds();
                for (StatusTargetConfig t : wsStatus.targets()) {
                    merged.put(t.id(), t);
                }
            } catch (IOException | RuntimeException ignored) {
            }
        }
        // Static ServerConfig targets always remain active and take precedence on ID collision
        if (!config.statusTargets().isEmpty()) {
            enabled = true;
            for (StatusTargetConfig t : config.statusTargets()) {
                merged.put(t.id(), t);
            }
        }
        return new ServerStatusProxyService.EffectiveStatusSettings(enabled, ttl, List.copyOf(merged.values()));
    }

    public WorkspaceStore workspaceStore() {
        return workspaceStore;
    }

    public WorkspacePublisher workspacePublisher() {
        return workspacePublisher;
    }

    public void setCustomModrinthClient(ModrinthApiClient client) {
        this.customModrinthClient = client;
    }

    public URI effectivePublicBaseUrl() {
        return runtimePublicBaseUrl != null ? runtimePublicBaseUrl : config.publicBaseUrl();
    }

    public TrustedKeyRing activeKeyARing() {
        return keyARing;
    }

    /**
     * Initializes Key B + admin token hash (generating on first run), loads persisted state,
     * and starts the embedded JDK 21 {@link HttpServer} (plus isolated admin WebUI server if enabled).
     */
    public synchronized void start() throws IOException {
        if (running) {
            return;
        }
        validateStartupSecurityBoundaries();
        acquireDataDirExclusiveLock();
        try {
            initializeStateLocked();
            validateLoadedStateSecurityBoundariesLocked();
        } catch (IOException | RuntimeException e) {
            releaseDataDirExclusiveLock();
            throw e;
        }

        HttpServer server;
        try {
            server = HttpServer.create(new InetSocketAddress(config.bindHost(), config.port()), 64);
        } catch (IOException | RuntimeException e) {
            releaseDataDirExclusiveLock();
            throw e;
        }
        AtomicInteger tid = new AtomicInteger(1);
        ExecutorService pool = Executors.newFixedThreadPool(WORKER_THREADS, r -> {
            Thread t = new Thread(r, "chiffon-handshake-http-" + tid.getAndIncrement());
            t.setDaemon(true);
            return t;
        });
        server.setExecutor(pool);
        server.createContext("/", this::handleExchange);
        server.start();

        HttpServer adminServer = null;
        ExecutorService adminPool = null;
        AdminHttpHandler adminHandler = null;
        if (config.adminUiEnabled()) {
            try {
                WorkbenchApiHandler workbenchApiHandler = new WorkbenchApiHandler(
                        workspaceStore,
                        workspacePublisher,
                        mrpackExporter,
                        new WorkbenchBridge(),
                        adminAuditLogger,
                        customModrinthClient,
                        statusProxyService
                );
                adminHandler = new AdminHttpHandler(
                        new AdminOpsBridge(),
                        adminIpResolver,
                        adminAuditLogger,
                        adminContentStore,
                        clock,
                        config.isStandalone() ? List.of() : config.adminAllowedHosts(),
                        config.isStandalone(),
                        workbenchApiHandler
                );
                adminServer = HttpServer.create(
                        new InetSocketAddress(config.adminBindHost(), config.adminBindPort()),
                        32
                );
                AtomicInteger adminTid = new AtomicInteger(1);
                adminPool = Executors.newFixedThreadPool(4, r -> {
                    Thread t = new Thread(r, "chiffon-admin-http-" + adminTid.getAndIncrement());
                    t.setDaemon(true);
                    return t;
                });
                adminServer.setExecutor(adminPool);
                adminServer.createContext("/", adminHandler::handle);
                adminServer.start();
            } catch (IOException | RuntimeException e) {
                server.stop(0);
                pool.shutdownNow();
                if (adminServer != null) {
                    adminServer.stop(0);
                }
                if (adminPool != null) {
                    adminPool.shutdownNow();
                }
                releaseDataDirExclusiveLock();
                throw e;
            }
        }

        this.httpServer = server;
        this.executor = pool;
        this.adminHttpServer = adminServer;
        this.adminExecutor = adminPool;
        this.adminHttpHandler = adminHandler;
        if (config.upstream() != null) {
            UpstreamReleasePoller poller = new UpstreamReleasePoller(
                    config.upstream(),
                    this::applyUpstreamVerifiedRelease,
                    clock,
                    null,
                    msg -> {
                        if (bootstrapOut != null) {
                            bootstrapOut.println("[WARN] " + msg);
                        }
                    },
                    Math.max(UpstreamReleasePoller.MAX_RELEASE_BYTES, config.maxPublishBodyBytes())
            );
            this.upstreamPoller = poller;
            poller.start();
        }
        this.running = true;

        if (bootstrapOut != null) {
            InetSocketAddress addr = server.getAddress();
            bootstrapOut.println("[Chiffon HandshakeServer] Listening on http://"
                    + formatBindHostForUrl(addr) + ":" + addr.getPort()
                    + " (mode=" + config.mode().jsonValue()
                    + ", cdn_signer=" + cdnSigner.type() + ")");
            if (config.isStandalone()) {
                if (config.staticPackDir() != null) {
                    bootstrapOut.println("[Chiffon Standalone] Static pack serving enabled: /pack/* -> " + config.staticPackDir());
                }
                config.effectivePackBaseUrl().ifPresent(packUrl ->
                        bootstrapOut.println("[Chiffon Standalone] Public pack_base_url : " + packUrl));
                if (!config.trustedKeys().isEmpty()) {
                    config.effectiveBootstrapUri(config.trustedKeys().get(0).publicKey()).ifPresent(uri ->
                            bootstrapOut.println("[Chiffon Standalone] Client bootstrap URI : " + uri));
                }
                if (config.isPlaintextStandalone()) {
                    bootstrapOut.println("[Chiffon Standalone] Plaintext HTTP mode active: /pack/auth passcode authentication is disabled; all releases remain Ed25519-signed.");
                }
            }
            if (adminServer != null) {
                InetSocketAddress adminAddr = adminServer.getAddress();
                bootstrapOut.println("[Chiffon Admin WebUI] Listening on http://"
                        + formatBindHostForUrl(adminAddr) + ":" + adminAddr.getPort()
                        + (config.isStandalone()
                        ? " (standalone loopback-only isolation)"
                        : " (trust_proxy_headers=" + config.trustProxyHeaders() + ")"));
                if (!config.isStandalone() && config.trustProxyHeaders() && config.adminAllowedHosts().isEmpty()) {
                    bootstrapOut.println("[WARN] [Chiffon Admin WebUI] trust_proxy_headers=true without admin_allowed_hosts; "
                            + "configure admin_allowed_hosts to enforce Host allowlisting behind your reverse proxy.");
                }
            }
            if (config.emitPreviousRelease()) {
                bootstrapOut.println("[Chiffon HandshakeServer] emit_previous_release=true (grace="
                        + config.releaseGraceWindowSeconds()
                        + "s) — ensure all players have upgraded to a client supporting 'previous_release'.");
            }
        }
    }

    private static String formatBindHostForUrl(InetSocketAddress addr) {
        if (addr == null) {
            return "127.0.0.1";
        }
        String host = addr.getHostString();
        if (host == null || host.isBlank() || "0:0:0:0:0:0:0:0".equals(host) || "::".equals(host)) {
            return "0.0.0.0";
        }
        if (host.contains(":") && !host.startsWith("[")) {
            return "[" + host + "]";
        }
        return host;
    }

    /**
     * Stops the embedded {@link HttpServer}(s) and shuts down worker pools cleanly.
     */
    public synchronized void stop() {
        stop(0);
    }

    public synchronized void stop(int delaySeconds) {
        if (!running && httpServer == null && adminHttpServer == null && upstreamPoller == null) {
            return;
        }
        running = false;
        int delay = Math.max(0, delaySeconds);
        // Ordered graceful shutdown (P0-2):
        // 1. Player business HTTP port & worker pool
        if (httpServer != null) {
            httpServer.stop(delay);
            httpServer = null;
        }
        if (executor != null) {
            executor.shutdownNow();
            executor = null;
        }
        // 2. Admin WebUI HTTP port & worker pool
        if (adminHttpHandler != null) {
            adminHttpHandler.clearSessions();
            adminHttpHandler = null;
        }
        if (adminHttpServer != null) {
            adminHttpServer.stop(delay);
            adminHttpServer = null;
        }
        if (adminExecutor != null) {
            adminExecutor.shutdownNow();
            adminExecutor = null;
        }
        // 3. Upstream background polling thread pool
        if (upstreamPoller != null) {
            upstreamPoller.stop();
            upstreamPoller = null;
        }
        // 4. Lock & clear any in-memory standalone Key A handle & stop publisher/status workers
        lockStandaloneKeyA();
        workspacePublisher.close();
        statusProxyService.close();
        // 5. Flush persisted state to disk
        flushStateOnShutdown();
        // 6. Release exclusive data_dir lock (§5.1(5))
        releaseDataDirExclusiveLock();
    }

    private void validateStartupSecurityBoundaries() throws IOException {
        ServerConfig.assertNoDirectoryOverlap(config.dataDir(), config.staticPackDir(), config.keyAStorePath());
        // Repeat overlap check on canonical real paths if directories/files already exist (guards symlink aliases)
        Path realData = Files.exists(config.dataDir()) ? config.dataDir().toRealPath() : config.dataDir();
        Path realStatic = (config.staticPackDir() != null && Files.exists(config.staticPackDir()))
                ? config.staticPackDir().toRealPath()
                : config.staticPackDir();
        Path realKeyA = (config.keyAStorePath() != null && Files.exists(config.keyAStorePath()))
                ? config.keyAStorePath().toRealPath()
                : config.keyAStorePath();
        ServerConfig.assertNoDirectoryOverlap(realData, realStatic, realKeyA);

        if (!config.isStandalone()) {
            // Production Key A isolation red line: Key A keystore MUST NEVER be mounted in production mode
            if (config.keyAStorePath() != null) {
                throw new IllegalStateException(
                        "Security violation: key_a_store_path is strictly forbidden in production mode"
                );
            }
            Path strayKeyA = config.dataDir().resolve(DEFAULT_KEY_A_STORE_FILENAME);
            if (Files.exists(strayKeyA, LinkOption.NOFOLLOW_LINKS)) {
                throw new IllegalStateException(
                        "Security violation: detected Key A keystore '" + strayKeyA
                                + "' inside data_dir while running in production mode; remove Key A from server immediately"
                );
            }
        }
    }

    private void validateLoadedStateSecurityBoundariesLocked() throws IOException {
        if (config.isPlaintextStandalone() && currentState.downloadAuthRequired()) {
            throw new IllegalStateException(
                    "Security violation: plaintext HTTP standalone mode forbids download_auth.required=true "
                            + "(passcodes must never be transmitted over cleartext HTTP); disable download auth or terminate HTTPS"
            );
        }
        if (config.isStandalone()) {
            Path effectiveKeyAStore = effectiveStandaloneKeyAStorePath();
            if (effectiveKeyAStore != null && Files.exists(effectiveKeyAStore, LinkOption.NOFOLLOW_LINKS)) {
                EncryptedKeyStore.KeyStoreMetadata meta = EncryptedKeyStore.loadMetadata(effectiveKeyAStore);
                if (Ed25519Keys.samePublicKey(meta.publicKey(), keyB.getPublic())) {
                    throw new IllegalStateException(
                            "Security violation: standalone Key A keystore public key collides with Key B (FR-3.13)"
                    );
                }
                this.standaloneKeyAMetadata = meta;
                mergeTrustedKeyALocked(meta.toTrustedKey());
            }
            if (this.runtimePublicBaseUrl == null && workspaceStore.exists()) {
                try {
                    WorkspaceModels.WorkspaceState ws = workspaceStore.load();
                    if (ws.setup().publicBaseUrl() != null && !ws.setup().publicBaseUrl().isBlank()) {
                        URI restored = HostPolicy.validateUrlStructure(ws.setup().publicBaseUrl().trim());
                        this.runtimePublicBaseUrl = restored;
                    }
                } catch (IOException | RuntimeException ignored) {
                    // Best-effort cold-start recovery; invalid workspace URL does not prevent server startup
                }
            }
        }
    }

    private Path effectiveStandaloneKeyAStorePath() {
        if (!config.isStandalone()) {
            return null;
        }
        return config.keyAStorePath() != null
                ? config.keyAStorePath()
                : config.dataDir().resolve(DEFAULT_KEY_A_STORE_FILENAME);
    }

    private void mergeTrustedKeyALocked(TrustedKey candidate) {
        if (candidate == null) {
            return;
        }
        if (this.keyARing == null) {
            this.keyARing = new TrustedKeyRing(List.of(candidate));
            return;
        }
        List<TrustedKey> merged = new ArrayList<>();
        boolean exists = false;
        for (TrustedKey existing : this.keyARing.keys()) {
            if (existing.keyId().equals(candidate.keyId())
                    || Ed25519Keys.samePublicKey(existing.publicKey(), candidate.publicKey())) {
                exists = true;
            }
            merged.add(existing);
        }
        if (!exists) {
            merged.add(candidate);
            this.keyARing = new TrustedKeyRing(merged);
        }
    }

    /**
     * Unlocks the configured encrypted Key A keystore into memory for Ed25519 signing.
     * Strictly permitted ONLY in {@link ServerMode#STANDALONE}.
     */
    public EncryptedKeyStore.KeyStoreMetadata unlockStandaloneKeyA(char[] password)
            throws IOException, EncryptedKeyStore.KeyStoreUnlockException {
        if (!config.isStandalone()) {
            throw new IllegalStateException("Key A keystore operations are strictly forbidden in production mode");
        }
        Path storePath = effectiveStandaloneKeyAStorePath();
        if (storePath == null || !Files.exists(storePath, LinkOption.NOFOLLOW_LINKS)) {
            throw new IllegalStateException("No key_a_store_path is configured or initialized in standalone server config");
        }
        EncryptedKeyStore.KeyStoreMetadata meta = EncryptedKeyStore.loadMetadata(storePath);
        EncryptedKeyStore.UnlockedKeyHandle handle = EncryptedKeyStore.unlock(storePath, password);
        synchronized (stateLock) {
            ensureInitializedForRead();
            if (Ed25519Keys.samePublicKey(handle.publicKey(), keyB.getPublic())) {
                handle.close();
                throw new IllegalStateException("Standalone Key A must not equal Key B (FR-3.13)");
            }
            if (this.standaloneKeyAHandle != null) {
                this.standaloneKeyAHandle.close();
            }
            this.standaloneKeyAHandle = handle;
            this.standaloneKeyAMetadata = meta;
            mergeTrustedKeyALocked(meta.toTrustedKey());
        }
        return meta;
    }

    /**
     * Initializes (if not yet present) or unlocks the encrypted standalone Key A keystore.
     * Strictly permitted ONLY in {@link ServerMode#STANDALONE}.
     */
    public EncryptedKeyStore.KeyStoreMetadata initializeOrUnlockStandaloneKeyA(String keyId, char[] password)
            throws IOException, EncryptedKeyStore.KeyStoreUnlockException {
        if (!config.isStandalone()) {
            throw new IllegalStateException("Key A keystore operations are strictly forbidden in production mode");
        }
        Path storePath = effectiveStandaloneKeyAStorePath();
        if (storePath == null) {
            throw new IllegalStateException("Standalone Key A store path is unavailable");
        }
        EncryptedKeyStore.KeyStoreMetadata meta;
        if (!Files.exists(storePath, LinkOption.NOFOLLOW_LINKS)) {
            meta = EncryptedKeyStore.generateAndSave(storePath, keyId, password);
        } else {
            meta = EncryptedKeyStore.loadMetadata(storePath);
        }
        EncryptedKeyStore.UnlockedKeyHandle handle = EncryptedKeyStore.unlock(storePath, password);
        synchronized (stateLock) {
            ensureInitializedForRead();
            if (Ed25519Keys.samePublicKey(handle.publicKey(), keyB.getPublic())) {
                handle.close();
                throw new IllegalStateException("Standalone Key A must not equal Key B (FR-3.13)");
            }
            if (this.standaloneKeyAHandle != null) {
                this.standaloneKeyAHandle.close();
            }
            this.standaloneKeyAHandle = handle;
            this.standaloneKeyAMetadata = meta;
            mergeTrustedKeyALocked(meta.toTrustedKey());
        }
        return meta;
    }

    /**
     * Locks and clears the in-memory standalone Key A signing handle.
     */
    public void lockStandaloneKeyA() {
        synchronized (stateLock) {
            if (this.standaloneKeyAHandle != null) {
                this.standaloneKeyAHandle.close();
                this.standaloneKeyAHandle = null;
            }
        }
    }

    public boolean isStandaloneKeyAUnlocked() {
        synchronized (stateLock) {
            return this.standaloneKeyAHandle != null && this.standaloneKeyAHandle.isUnlocked();
        }
    }

    /**
     * Signs raw untouched bytes with the unlocked in-memory standalone Key A private key.
     */
    public String signWithStandaloneKeyABase64(byte[] rawBytes) {
        if (!config.isStandalone()) {
            throw new IllegalStateException("Key A signing is strictly forbidden in production mode");
        }
        synchronized (stateLock) {
            if (this.standaloneKeyAHandle == null || !this.standaloneKeyAHandle.isUnlocked()) {
                throw new IllegalStateException("Standalone Key A keystore is locked");
            }
            return this.standaloneKeyAHandle.signBase64(rawBytes);
        }
    }

    private void acquireDataDirExclusiveLock() throws IOException {
        if (dataDirLock != null && dataDirLock.isValid()) {
            return;
        }
        Files.createDirectories(config.dataDir());
        Path lockFile = config.dataDir().resolve(DATA_DIR_LOCK_FILENAME);
        FileChannel ch = FileChannel.open(lockFile, StandardOpenOption.CREATE, StandardOpenOption.WRITE);
        FileLock lock;
        try {
            lock = ch.tryLock();
        } catch (OverlappingFileLockException e) {
            lock = null;
        }
        if (lock == null) {
            try {
                ch.close();
            } catch (IOException ignored) {
            }
            throw new IllegalStateException(
                    "Another Chiffon HandshakeServer instance already holds exclusive lock on data_dir: "
                            + config.dataDir() + " (" + lockFile + ")"
            );
        }
        this.dataDirLockChannel = ch;
        this.dataDirLock = lock;
    }

    private void releaseDataDirExclusiveLock() {
        if (dataDirLock != null) {
            try {
                dataDirLock.release();
            } catch (IOException ignored) {
            }
            dataDirLock = null;
        }
        if (dataDirLockChannel != null) {
            try {
                dataDirLockChannel.close();
            } catch (IOException ignored) {
            }
            dataDirLockChannel = null;
        }
    }

    private void flushStateOnShutdown() {
        synchronized (stateLock) {
            if (keyB == null) {
                return;
            }
            try {
                stateStore.saveRuntimeState(currentState);
                if (currentState.hasPublishedRelease()) {
                    stateStore.saveState(currentState);
                }
            } catch (IOException ignored) {
                // Best-effort flush during shutdown
            }
        }
    }

    @Override
    public void close() {
        stop(0);
    }

    public boolean isRunning() {
        return running;
    }

    public InetSocketAddress boundAddress() {
        HttpServer s = this.httpServer;
        return s != null ? s.getAddress() : null;
    }

    public int port() {
        InetSocketAddress addr = boundAddress();
        return addr != null ? addr.getPort() : -1;
    }

    public InetSocketAddress adminBoundAddress() {
        HttpServer s = this.adminHttpServer;
        return s != null ? s.getAddress() : null;
    }

    public int adminPort() {
        InetSocketAddress addr = adminBoundAddress();
        return addr != null ? addr.getPort() : -1;
    }

    public Path adminAuditLogPath() {
        return adminAuditLogger.logFile();
    }

    public Path runtimeStateFilePath() {
        return stateStore.runtimeStateFilePath();
    }

    public PublicKey keyBPublicKey() {
        synchronized (stateLock) {
            ensureInitializedForRead();
            return keyB.getPublic();
        }
    }

    public String keyBFingerprint() {
        return Ed25519Keys.fingerprint(keyBPublicKey());
    }

    public String keyBShortFingerprint() {
        return Ed25519Keys.shortFingerprint(keyBPublicKey());
    }

    public Optional<String> oneTimeAdminToken() {
        synchronized (stateLock) {
            return oneTimeAdminToken;
        }
    }

    public CdnSigner cdnSigner() {
        return cdnSigner;
    }

    /**
     * Programmatically publishes a Key A signed {@code release.json} (raw untouched bytes),
     * enforcing strict monotonic version increment and re-signing the handshake envelope with Key B.
     */
    public HandshakeEnvelope publishRelease(byte[] rawReleaseBytes, String keyASigBase64) throws IOException {
        return publishRelease(rawReleaseBytes, keyASigBase64, false, null, "local").envelope();
    }

    /**
     * Programmatically publishes a Key A signed {@code release.json} (raw untouched bytes) with
     * optional audited rollback support ({@code allowDowngrade == true} requires a non-blank
     * {@code rollbackReason}, clears {@code previous_release}, and appends to {@code admin-audit.log}).
     * Client-side anti-downgrade baselines remain untouched.
     */
    public PublishOutcome publishRelease(
            byte[] rawReleaseBytes,
            String keyASigBase64,
            boolean allowDowngrade,
            String rollbackReason,
            String actorIp
    ) throws IOException {
        Objects.requireNonNull(rawReleaseBytes, "rawReleaseBytes");
        if (keyASigBase64 == null || keyASigBase64.isBlank()) {
            throw new ServerApiException(403, "missing_signature", "Missing Key A signature");
        }
        JsonValue.JsonObject root;
        try {
            root = StrictJsonParser.parseObject(rawReleaseBytes);
        } catch (JsonParseException e) {
            throw new ServerApiException(400, "invalid_json", "release.json is not valid JSON");
        }

        TrustedKeyRing ring = this.keyARing;
        if (ring == null) {
            throw new ServerApiException(403, "missing_key_a",
                    "No trusted Key A public key configured; initialize Key A in Setup before publishing");
        }
        String keyId = optNonBlankString(root, "key_id");
        SignatureVerificationResult sigResult = ring.verifyWithKeyId(keyId, rawReleaseBytes, keyASigBase64);
        if (!sigResult.valid()) {
            throw new ServerApiException(403, "invalid_signature", "Key A raw-byte signature verification failed");
        }

        // Validate core release metadata fields (FR-3.17)
        int schemaVersion = requireInt(root, "schema_version");
        if (schemaVersion != ReleaseManifest.CURRENT_SCHEMA_VERSION) {
            throw new ServerApiException(400, "unsupported_schema", "Unsupported release schema_version: " + schemaVersion);
        }
        String version = requireNonBlankString(root, "version");
        PackVersion parsedNewVersion;
        try {
            parsedNewVersion = PackVersion.parse(version);
        } catch (SecurityPolicyException e) {
            throw new ServerApiException(400, "invalid_version", "Invalid release version: " + version);
        }
        String channel = requireNonBlankString(root, "channel");
        if (config.expectedChannel() != null && !config.expectedChannel().equals(channel)) {
            throw new ServerApiException(400, "channel_mismatch",
                    "Release channel '" + channel + "' does not match server channel '" + config.expectedChannel() + "'");
        }
        String publishedRaw = requireNonBlankString(root, "published");
        try {
            OffsetDateTime.parse(publishedRaw);
        } catch (DateTimeParseException e) {
            throw new ServerApiException(400, "invalid_published", "Invalid ISO-8601 published timestamp");
        }

        String releaseSha256 = HashUtil.sha256Hex(rawReleaseBytes);
        String sanitizedReason = rollbackReason == null ? null : rollbackReason.trim();
        if (sanitizedReason != null && sanitizedReason.length() > MAX_ROLLBACK_REASON_LENGTH) {
            throw new ServerApiException(400, "invalid_rollback_reason",
                    "Rollback reason exceeds maximum length of " + MAX_ROLLBACK_REASON_LENGTH + " characters");
        }

        synchronized (stateLock) {
            initializeStateLocked();
            boolean rolledBack = false;
            String priorVersion = currentState.hasPublishedRelease() ? currentState.version() : null;
            if (currentState.hasPublishedRelease()) {
                PackVersion existingVersion = PackVersion.parse(currentState.version());
                // FR-3.17: strict monotonic version increment (replay & downgrade protection)
                if (parsedNewVersion.compareTo(existingVersion) <= 0) {
                    if (!allowDowngrade) {
                        throw new ServerApiException(
                                409,
                                "version_not_incremented",
                                "Published version '" + version + "' must be strictly greater than current version '"
                                        + currentState.version()
                                        + "' (for audited rollback, pass --allow-downgrade --reason <text>; "
                                        + "for seamless fleet rollback without clearing client state, re-publish under a higher version)"
                        );
                    }
                    if (sanitizedReason == null || sanitizedReason.isBlank()) {
                        adminAuditLogger.record(actorIp, "publish_rollback", "rejected",
                                "from=" + currentState.version() + " to=" + version + " error=missing_rollback_reason");
                        throw new ServerApiException(
                                400,
                                "missing_rollback_reason",
                                "Controlled rollback requires a non-blank " + HEADER_ROLLBACK_REASON + " header"
                        );
                    }
                    rolledBack = true;
                }
            }

            // On rollback, clear previous_release so broken higher version is not advertised during grace window
            Optional<HandshakePayload.PreviousReleaseRef> prevRef = (!rolledBack && currentState.hasPublishedRelease())
                    ? Optional.of(new HandshakePayload.PreviousReleaseRef(
                            currentState.version(),
                            currentState.releaseSha256(),
                            clock.instant().getEpochSecond() + config.releaseGraceWindowSeconds()
                    ))
                    : Optional.empty();

            ServerStateStore.PersistedState next = new ServerStateStore.PersistedState(
                    version,
                    channel,
                    releaseSha256,
                    publishedRaw,
                    currentState.liveNotice(),
                    currentState.liveNoticeExpiresAt(),
                    currentState.downloadAuthRequired(),
                    currentState.passcodeHash(),
                    currentState.downloadAuthHint(),
                    currentState.maintenance(),
                    prevRef
            );
            HandshakeEnvelope envelope = commitStateAndResignLocked(next);
            if (rolledBack) {
                adminAuditLogger.record(
                        actorIp,
                        "publish_rollback",
                        "ok",
                        "from=" + priorVersion + " to=" + version
                                + " sha256=" + releaseSha256.substring(0, 16)
                                + " reason=" + sanitizedReason
                );
            }
            return new PublishOutcome(envelope, rolledBack, priorVersion);
        }
    }

    /**
     * Applies a release already raw-byte verified against {@code upstream.key_a_public_keys}.
     * Idempotent when the upstream version and SHA-256 match the currently published release;
     * otherwise enforces strict monotonic version increment and atomic Key B re-signing.
     */
    private String applyUpstreamVerifiedRelease(byte[] rawReleaseBytes, String keyASigBase64) throws IOException {
        JsonValue.JsonObject root;
        try {
            root = StrictJsonParser.parseObject(rawReleaseBytes);
        } catch (JsonParseException e) {
            throw new IOException("Upstream release.json is not valid JSON", e);
        }
        int schemaVersion = requireInt(root, "schema_version");
        if (schemaVersion != ReleaseManifest.CURRENT_SCHEMA_VERSION) {
            throw new IOException("Unsupported upstream release schema_version: " + schemaVersion);
        }
        String version = requireNonBlankString(root, "version");
        PackVersion parsedNewVersion;
        try {
            parsedNewVersion = PackVersion.parse(version);
        } catch (SecurityPolicyException e) {
            throw new IOException("Invalid upstream release version: " + version, e);
        }
        String channel = requireNonBlankString(root, "channel");
        if (config.expectedChannel() != null && !config.expectedChannel().equals(channel)) {
            throw new IOException("Upstream release channel '" + channel + "' does not match server channel '" + config.expectedChannel() + "'");
        }
        String publishedRaw = requireNonBlankString(root, "published");
        try {
            OffsetDateTime.parse(publishedRaw);
        } catch (DateTimeParseException e) {
            throw new IOException("Invalid ISO-8601 published timestamp in upstream release.json", e);
        }
        String releaseSha256 = HashUtil.sha256Hex(rawReleaseBytes);

        synchronized (stateLock) {
            initializeStateLocked();
            if (currentState.hasPublishedRelease()) {
                if (version.equals(currentState.version())
                        && HashUtil.constantTimeEqualsHex(releaseSha256, currentState.releaseSha256())) {
                    return version;
                }
                PackVersion existingVersion = PackVersion.parse(currentState.version());
                if (parsedNewVersion.compareTo(existingVersion) <= 0) {
                    throw new IOException("Upstream release version '" + version
                            + "' is not strictly greater than current version '" + currentState.version() + "'");
                }
            }
            Optional<HandshakePayload.PreviousReleaseRef> prevRef = currentState.hasPublishedRelease()
                    ? Optional.of(new HandshakePayload.PreviousReleaseRef(
                            currentState.version(),
                            currentState.releaseSha256(),
                            clock.instant().getEpochSecond() + config.releaseGraceWindowSeconds()
                    ))
                    : Optional.empty();
            ServerStateStore.PersistedState next = new ServerStateStore.PersistedState(
                    version,
                    channel,
                    releaseSha256,
                    publishedRaw,
                    currentState.liveNotice(),
                    currentState.liveNoticeExpiresAt(),
                    currentState.downloadAuthRequired(),
                    currentState.passcodeHash(),
                    currentState.downloadAuthHint(),
                    currentState.maintenance(),
                    prevRef
            );
            commitStateAndResignLocked(next);
            return version;
        }
    }

    /**
     * Triggers an immediate upstream sync if {@code upstream} is configured.
     */
    public UpstreamReleasePoller.SyncStatus triggerUpstreamRefresh() {
        UpstreamReleasePoller poller = this.upstreamPoller;
        if (poller == null) {
            if (config.upstream() == null) {
                throw new IllegalStateException("Upstream polling is not configured in server config");
            }
            poller = new UpstreamReleasePoller(
                    config.upstream(),
                    this::applyUpstreamVerifiedRelease,
                    clock,
                    null,
                    null,
                    Math.max(UpstreamReleasePoller.MAX_RELEASE_BYTES, config.maxPublishBodyBytes())
            );
            this.upstreamPoller = poller;
        }
        return poller.triggerManualRefresh();
    }

    public UpstreamReleasePoller.SyncStatus upstreamStatus() {
        UpstreamReleasePoller poller = this.upstreamPoller;
        return poller != null ? poller.status() : UpstreamReleasePoller.SyncStatus.unconfigured();
    }

    /**
     * Hot-updates maintenance mode, atomically persists to {@code runtime-state.json},
     * and immediately re-signs the Key B handshake envelope (P0-3).
     */
    public Optional<HandshakeEnvelope> updateMaintenance(MaintenanceStatus maintenance) throws IOException {
        MaintenanceStatus effective = maintenance != null ? maintenance : MaintenanceStatus.DISABLED;
        synchronized (stateLock) {
            initializeStateLocked();
            ServerStateStore.PersistedState next = new ServerStateStore.PersistedState(
                    currentState.version(),
                    currentState.channel(),
                    currentState.releaseSha256(),
                    currentState.publishedRaw(),
                    currentState.liveNotice(),
                    currentState.liveNoticeExpiresAt(),
                    currentState.downloadAuthRequired(),
                    currentState.passcodeHash(),
                    currentState.downloadAuthHint(),
                    effective,
                    currentState.previousRelease()
            );
            stateStore.saveRuntimeState(next);
            verifiedPasscodeCache.clear();
            if (next.hasPublishedRelease()) {
                return Optional.of(commitStateAndResignLocked(next));
            }
            stateStore.saveState(next);
            currentState = next;
            return Optional.empty();
        }
    }

    /**
     * Hot-updates (or clears when {@code Optional.empty()}) the signed {@code live_notice} without
     * re-signing {@code release.json} (FR-3.19, A32).
     */
    public Optional<HandshakeEnvelope> updateLiveNotice(LiveNotice notice) throws IOException {
        return updateLiveNotice(Optional.ofNullable(notice));
    }

    public Optional<HandshakeEnvelope> updateLiveNotice(Optional<LiveNotice> noticeOpt) throws IOException {
        return updateLiveNotice(noticeOpt, Optional.empty());
    }

    public Optional<HandshakeEnvelope> updateLiveNotice(
            Optional<LiveNotice> noticeOpt,
            Optional<Instant> expiresAtOpt
    ) throws IOException {
        Objects.requireNonNull(noticeOpt, "noticeOpt");
        Objects.requireNonNull(expiresAtOpt, "expiresAtOpt");
        noticeOpt.ifPresent(HandshakeServer::validateLiveNoticeSize);
        Optional<Instant> effectiveExpiry = noticeOpt.isPresent() ? expiresAtOpt : Optional.empty();

        synchronized (stateLock) {
            initializeStateLocked();
            ServerStateStore.PersistedState next = new ServerStateStore.PersistedState(
                    currentState.version(),
                    currentState.channel(),
                    currentState.releaseSha256(),
                    currentState.publishedRaw(),
                    noticeOpt,
                    effectiveExpiry,
                    currentState.downloadAuthRequired(),
                    currentState.passcodeHash(),
                    currentState.downloadAuthHint(),
                    currentState.maintenance(),
                    currentState.previousRelease()
            );
            stateStore.saveRuntimeState(next);
            verifiedPasscodeCache.clear();
            if (next.hasPublishedRelease()) {
                return Optional.of(commitStateAndResignLocked(next));
            }
            stateStore.saveState(next);
            currentState = next;
            return Optional.empty();
        }
    }

    /**
     * Hot-updates download passcode gate settings (enabled flag, rotated salted passcode hash, and localized hints)
     * without re-signing {@code release.json}.
     */
    public Optional<HandshakeEnvelope> updateDownloadAuth(DownloadAuthUpdate update) throws IOException {
        Objects.requireNonNull(update, "update");
        if (config.isPlaintextStandalone() && update.required()) {
            throw new IllegalArgumentException(
                    "Plaintext HTTP standalone mode forbids enabling download passcode authentication (download_auth.required=true)"
            );
        }
        synchronized (stateLock) {
            initializeStateLocked();
            Optional<SaltedSecretHash> nextHash = currentState.passcodeHash();
            if (update.newPlaintextPasscode() != null && !update.newPlaintextPasscode().isEmpty()) {
                nextHash = Optional.of(SaltedSecretHash.hashPasscode(update.newPlaintextPasscode()));
            }
            if (update.required() && nextHash.isEmpty()) {
                throw new IllegalArgumentException("Enabling download_auth.required=true requires a passcode to be set");
            }
            Map<String, String> nextHint = update.hint().isEmpty() && update.required()
                    ? currentState.downloadAuthHint()
                    : update.hint();

            ServerStateStore.PersistedState next = new ServerStateStore.PersistedState(
                    currentState.version(),
                    currentState.channel(),
                    currentState.releaseSha256(),
                    currentState.publishedRaw(),
                    currentState.liveNotice(),
                    currentState.liveNoticeExpiresAt(),
                    update.required(),
                    nextHash,
                    nextHint,
                    currentState.maintenance(),
                    currentState.previousRelease()
            );
            stateStore.saveRuntimeState(next);
            verifiedPasscodeCache.clear();
            if (next.hasPublishedRelease()) {
                return Optional.of(commitStateAndResignLocked(next));
            }
            stateStore.saveState(next);
            currentState = next;
            return Optional.empty();
        }
    }

    /**
     * Returns a fresh Key B signed {@link HandshakeEnvelope}, if a release has been published.
     */
    public Optional<HandshakeEnvelope> currentHandshakeEnvelope() {
        synchronized (stateLock) {
            byte[] bytes = refreshRollingCacheLocked();
            if (bytes == null) {
                return Optional.empty();
            }
            return Optional.of(HandshakeEnvelope.parse(bytes));
        }
    }

    /**
     * Exports the current Key B signed handshake as a static {@code handshake.json} file (FR-3.19b).
     * Static exports intentionally omit short-lived {@code issued_at}/{@code expires_at}/{@code nonce} fields
     * so offline/CDN-hosted static files remain valid indefinitely until superseded.
     */
    public void exportStaticHandshake(Path outputPath) throws IOException {
        Objects.requireNonNull(outputPath, "outputPath");
        byte[] bytes;
        synchronized (stateLock) {
            initializeStateLocked();
            if (!currentState.hasPublishedRelease()) {
                throw new IllegalStateException("Cannot export static handshake.json before any release is published");
            }
            HandshakeEnvelope staticEnv = HandshakeEnvelope.sign(buildHandshakePayload(currentState), keyB.getPrivate());
            bytes = staticEnv.toPrettyUtf8Bytes();
        }
        AtomicFileOps.writeAtomically(outputPath, bytes);
    }

    private void initializeStateLocked() throws IOException {
        if (keyB != null) {
            return;
        }
        ServerStateStore.BootstrapResult boot = stateStore.initializeOrLoadIdentity(config.trustedKeys(), bootstrapOut);
        this.keyB = boot.keyB();
        this.adminTokenHash = boot.adminTokenHash();
        this.oneTimeAdminToken = boot.oneTimeAdminToken();
        this.currentState = stateStore.loadState();
        this.cachedHandshakeJsonBytes = null;
        this.cachedHandshakeRefreshAfterEpochSec = 0L;
        if (this.currentState.hasPublishedRelease()) {
            refreshRollingCacheLocked();
        }
    }

    private void ensureInitializedForRead() {
        if (keyB == null) {
            try {
                initializeStateLocked();
            } catch (IOException e) {
                throw new IllegalStateException("Failed to initialize HandshakeServer identity", e);
            }
        }
    }

    private HandshakeEnvelope commitStateAndResignLocked(ServerStateStore.PersistedState next) throws IOException {
        long nowSec = clock.instant().getEpochSecond();
        HandshakeEnvelope envelope = signDynamicEnvelopeLocked(next, nowSec, Optional.empty());
        byte[] envelopeBytes = envelope.toPrettyUtf8Bytes();
        stateStore.saveState(next);
        this.currentState = next;
        this.cachedHandshakeJsonBytes = envelopeBytes;
        this.cachedHandshakeRefreshAfterEpochSec = nowSec + HANDSHAKE_CACHE_REFRESH_SECONDS;
        return envelope;
    }

    private byte[] refreshRollingCacheLocked() {
        if (!currentState.hasPublishedRelease()) {
            this.cachedHandshakeJsonBytes = null;
            this.cachedHandshakeRefreshAfterEpochSec = 0L;
            return null;
        }
        long nowSec = clock.instant().getEpochSecond();
        if (this.cachedHandshakeJsonBytes == null || nowSec >= this.cachedHandshakeRefreshAfterEpochSec) {
            HandshakeEnvelope env = signDynamicEnvelopeLocked(currentState, nowSec, Optional.empty());
            this.cachedHandshakeJsonBytes = env.toPrettyUtf8Bytes();
            this.cachedHandshakeRefreshAfterEpochSec = nowSec + HANDSHAKE_CACHE_REFRESH_SECONDS;
        }
        return this.cachedHandshakeJsonBytes;
    }

    private HandshakeEnvelope signDynamicEnvelopeLocked(
            ServerStateStore.PersistedState state,
            long nowEpochSec,
            Optional<String> nonceOpt
    ) {
        HandshakePayload payload = buildHandshakePayload(state, nowEpochSec)
                .withFreshness(nowEpochSec, nowEpochSec + HANDSHAKE_TTL_SECONDS, nonceOpt);
        return HandshakeEnvelope.sign(payload, keyB.getPrivate());
    }

    private HandshakePayload buildHandshakePayload(ServerStateStore.PersistedState state) {
        return buildHandshakePayload(state, clock.instant().getEpochSecond());
    }

    private HandshakePayload buildHandshakePayload(ServerStateStore.PersistedState state, long nowEpochSec) {
        HandshakePayload base = state.toHandshakePayload(nowEpochSec, config.emitPreviousRelease());
        if (base.downloadAuth().isEmpty() && !"none".equals(cdnSigner.type())) {
            return new HandshakePayload(
                    base.schemaVersion(),
                    base.version(),
                    base.channel(),
                    base.releaseSha256(),
                    base.publishedRaw(),
                    base.published(),
                    base.liveNotice(),
                    Optional.of(dev.chiffonupdater.core.handshake.DownloadAuthDescriptor.NOT_REQUIRED),
                    base.issuedAt(),
                    base.expiresAt(),
                    base.nonce(),
                    base.maintenance(),
                    base.previousRelease()
            );
        }
        return base;
    }

    private boolean isBusinessPortForbiddenAdminPath(String path) {
        if (ROUTE_API_V1_STATUS.equals(path)) {
            return false;
        }
        if (path.equals("/workbench.html")
                || path.equals("/assets")
                || path.startsWith("/assets/")
                || path.equals("/api/workbench")
                || path.startsWith("/api/workbench/")) {
            return true;
        }
        if (config.isStandalone()) {
            return path.equals("/")
                    || path.equals("/admin.html")
                    || path.equals("/api")
                    || path.startsWith("/api/");
        }
        return false;
    }

    private void handleExchange(HttpExchange exchange) throws IOException {
        try {
            String path = exchange.getRequestURI().getRawPath();
            String method = exchange.getRequestMethod();

            // P0-3: Unauthenticated, rate-limit-exempt health probe (MUST run BEFORE rateLimiter.tryAcquireGlobal)
            if (ROUTE_HEALTHZ.equals(path)) {
                handleHealthz(exchange, method);
                return;
            }

            // One-time standalone address reachability probe (rate-limit-exempt; returns 404 unless exact live nonce matches)
            if (ROUTE_PROBE.equals(path)) {
                handleAddressProbe(exchange, method);
                return;
            }

            if (path == null) {
                sendErrorJson(exchange, 404, "not_found", "Not found", Map.of());
                return;
            }

            // Physical isolation red line: public business port strictly rejects workbench UI/assets & /api/workbench/*
            if (isBusinessPortForbiddenAdminPath(path)) {
                sendErrorJson(
                        exchange,
                        403,
                        "admin_route_forbidden",
                        "Workbench and admin routes are physically isolated to the admin port",
                        Map.of()
                );
                return;
            }

            // Standalone static pack files (/pack/* other than dynamic control endpoints) bypass control-plane 120/min quota
            if (config.isStandalone()
                    && staticPackHandler != null
                    && path.startsWith(ROUTE_PACK_PREFIX)
                    && !ROUTE_HANDSHAKE.equals(path)
                    && !ROUTE_STATUS.equals(path)
                    && !ROUTE_AUTH.equals(path)
                    && !ROUTE_POLICY.equals(path)) {
                staticPackHandler.handlePackRequest(exchange, path);
                return;
            }

            String clientIp = ipResolver.resolve(exchange);

            // Global per-IP rate limit (FR-3.19a, §1.7(3))
            int globalRetryAfter = rateLimiter.tryAcquireGlobal(clientIp);
            if (globalRetryAfter > 0) {
                exchange.getResponseHeaders().set("Retry-After", Integer.toString(globalRetryAfter));
                Map<String, JsonValue> extras = new LinkedHashMap<>();
                extras.put("reason", new JsonValue.JsonString("rate_limited"));
                extras.put("retry_after_seconds", JsonValue.JsonNumber.of(globalRetryAfter));
                sendErrorJson(exchange, 429, "rate_limited", "Too many requests", extras);
                return;
            }

            switch (path) {
                case ROUTE_HANDSHAKE -> {
                    if (!"GET".equalsIgnoreCase(method)) {
                        sendMethodNotAllowed(exchange, "GET");
                        return;
                    }
                    handleGetHandshake(exchange);
                }
                case ROUTE_STATUS -> {
                    if (!"GET".equalsIgnoreCase(method) && !"HEAD".equalsIgnoreCase(method)) {
                        sendMethodNotAllowed(exchange, "GET, HEAD");
                        return;
                    }
                    handleGetStatus(exchange, method);
                }
                case ROUTE_AUTH -> {
                    if (!"POST".equalsIgnoreCase(method)) {
                        sendMethodNotAllowed(exchange, "POST");
                        return;
                    }
                    if (config.isPlaintextStandalone() && !ipResolver.isHttpsViaTrustedProxy(exchange)) {
                        sendErrorJson(
                                exchange,
                                403,
                                "plaintext_auth_forbidden",
                                "Plaintext HTTP standalone mode forbids /pack/auth passcode or credential submission",
                                Map.of()
                        );
                        return;
                    }
                    handlePostAuth(exchange, clientIp);
                }
                case ROUTE_POLICY -> {
                    if (!"GET".equalsIgnoreCase(method)) {
                        sendMethodNotAllowed(exchange, "GET");
                        return;
                    }
                    handleGetPolicy(exchange);
                }
                case ROUTE_WELL_KNOWN_BOOTSTRAP -> {
                    if (!"GET".equalsIgnoreCase(method) && !"HEAD".equalsIgnoreCase(method)) {
                        sendMethodNotAllowed(exchange, "GET, HEAD");
                        return;
                    }
                    handleGetStaticBootstrap(exchange, false);
                }
                case ROUTE_WELL_KNOWN_BOOTSTRAP_SIG -> {
                    if (!"GET".equalsIgnoreCase(method) && !"HEAD".equalsIgnoreCase(method)) {
                        sendMethodNotAllowed(exchange, "GET, HEAD");
                        return;
                    }
                    handleGetStaticBootstrap(exchange, true);
                }
                case ROUTE_WELL_KNOWN_LAUNCHER -> {
                    if (!"GET".equalsIgnoreCase(method) && !"HEAD".equalsIgnoreCase(method)) {
                        sendMethodNotAllowed(exchange, "GET, HEAD");
                        return;
                    }
                    handleGetWellKnownLauncher(exchange, false);
                }
                case ROUTE_WELL_KNOWN_LAUNCHER_SIG -> {
                    if (!"GET".equalsIgnoreCase(method) && !"HEAD".equalsIgnoreCase(method)) {
                        sendMethodNotAllowed(exchange, "GET, HEAD");
                        return;
                    }
                    handleGetWellKnownLauncher(exchange, true);
                }
                case ROUTE_API_V1_STATUS -> {
                    if (!"GET".equalsIgnoreCase(method) && !"HEAD".equalsIgnoreCase(method)) {
                        sendMethodNotAllowed(exchange, "GET, HEAD");
                        return;
                    }
                    handleGetPublicStatusProxy(exchange, method);
                }
                case ROUTE_PUBLISH, ROUTE_RELEASE -> {
                    if (!"POST".equalsIgnoreCase(method)) {
                        sendMethodNotAllowed(exchange, "POST");
                        return;
                    }
                    handlePostPublish(exchange);
                }
                case ROUTE_NOTICE -> {
                    if (!"POST".equalsIgnoreCase(method)) {
                        sendMethodNotAllowed(exchange, "POST");
                        return;
                    }
                    handlePostNotice(exchange);
                }
                case ROUTE_AUTH_CONFIG -> {
                    if (!"POST".equalsIgnoreCase(method)) {
                        sendMethodNotAllowed(exchange, "POST");
                        return;
                    }
                    handlePostAuthConfig(exchange);
                }
                default -> sendErrorJson(exchange, 404, "not_found", "Route not found", Map.of());
            }
        } catch (ServerApiException apiEx) {
            sendErrorJson(exchange, apiEx.httpStatus, apiEx.errorCode, apiEx.getMessage(), apiEx.extras);
        } catch (Exception e) {
            String safeMsg = SensitiveDataRedactor.redactText(
                    e.getMessage() != null ? e.getMessage() : "Internal server error",
                    cdnSigner.redactKeys()
            );
            sendErrorJson(exchange, 500, "internal_error", safeMsg, Map.of());
        } finally {
            exchange.close();
        }
    }

    private void handleHealthz(HttpExchange exchange, String method) throws IOException {
        if ("HEAD".equalsIgnoreCase(method)) {
            exchange.getResponseHeaders().set("Content-Type", "application/json; charset=utf-8");
            exchange.getResponseHeaders().set("Cache-Control", "no-store");
            exchange.getResponseHeaders().set("X-Content-Type-Options", "nosniff");
            exchange.sendResponseHeaders(200, -1);
            return;
        }
        if ("GET".equalsIgnoreCase(method)) {
            byte[] body = "{\"status\":\"ok\"}".getBytes(StandardCharsets.UTF_8);
            exchange.getResponseHeaders().set("Content-Type", "application/json; charset=utf-8");
            exchange.getResponseHeaders().set("Cache-Control", "no-store");
            exchange.getResponseHeaders().set("X-Content-Type-Options", "nosniff");
            exchange.sendResponseHeaders(200, body.length);
            try (OutputStream out = exchange.getResponseBody()) {
                out.write(body);
            }
            return;
        }
        sendMethodNotAllowed(exchange, "GET, HEAD");
    }

    /**
     * Issues a short-lived, single-use random probe challenge for standalone public-address self-verification.
     * Returns {@code null} when not running in {@link ServerMode#STANDALONE}.
     */
    public dev.chiffonupdater.server.workbench.PublicAddressProbeService.ProbeChallenge issueStandaloneProbeChallenge() {
        if (!config.isStandalone()) {
            return null;
        }
        Instant now = clock.instant();
        activeProbeNonces.entrySet().removeIf(e -> !now.isBefore(e.getValue()));
        if (activeProbeNonces.size() >= PROBE_NONCE_MAX_ENTRIES) {
            activeProbeNonces.clear();
        }
        String token = generateRandomUrlToken(24);
        activeProbeNonces.put(token, now.plusSeconds(PROBE_NONCE_TTL_SECONDS));
        return new dev.chiffonupdater.server.workbench.PublicAddressProbeService.ProbeChallenge(token, probeInstanceId);
    }

    private String generateRandomUrlToken(int numBytes) {
        byte[] bytes = new byte[numBytes];
        probeRandom.nextBytes(bytes);
        return java.util.Base64.getUrlEncoder().withoutPadding().encodeToString(bytes);
    }

    private void handleAddressProbe(HttpExchange exchange, String method) throws IOException {
        if (!config.isStandalone() || !"GET".equalsIgnoreCase(method)) {
            sendErrorJson(exchange, 404, "not_found", "Not found", Map.of());
            return;
        }
        String token = extractSingleQueryParam(exchange.getRequestURI().getRawQuery(), "token");
        if (token == null || token.isBlank() || token.length() > 128) {
            sendErrorJson(exchange, 404, "not_found", "Not found", Map.of());
            return;
        }
        Instant now = clock.instant();
        activeProbeNonces.entrySet().removeIf(e -> !now.isBefore(e.getValue()));
        Instant expiry = activeProbeNonces.remove(token);
        if (expiry == null || !now.isBefore(expiry)) {
            sendErrorJson(exchange, 404, "not_found", "Not found", Map.of());
            return;
        }
        Map<String, JsonValue> resp = new LinkedHashMap<>();
        resp.put("chiffon_probe", new JsonValue.JsonString("ok"));
        resp.put("instance_id", new JsonValue.JsonString(probeInstanceId));
        byte[] body = JsonWriter.writeCompact(new JsonValue.JsonObject(resp)).getBytes(StandardCharsets.UTF_8);
        exchange.getResponseHeaders().set("Content-Type", "application/json; charset=utf-8");
        exchange.getResponseHeaders().set("Cache-Control", "no-store");
        exchange.getResponseHeaders().set("X-Content-Type-Options", "nosniff");
        exchange.sendResponseHeaders(200, body.length);
        try (OutputStream out = exchange.getResponseBody()) {
            out.write(body);
        }
    }

    private static String extractSingleQueryParam(String rawQuery, String paramName) {
        if (rawQuery == null || rawQuery.isBlank()) {
            return null;
        }
        for (String pair : rawQuery.split("&")) {
            int eq = pair.indexOf('=');
            if (eq <= 0) {
                continue;
            }
            String key = pair.substring(0, eq);
            if (!paramName.equals(key)) {
                continue;
            }
            try {
                return URLDecoder.decode(pair.substring(eq + 1), StandardCharsets.UTF_8);
            } catch (IllegalArgumentException e) {
                return null;
            }
        }
        return null;
    }

    private void handleGetWellKnownLauncher(HttpExchange exchange, boolean signatureFile) throws IOException {
        if (config.isStandalone() && staticPackHandler != null) {
            staticPackHandler.handleWellKnownLauncher(exchange, signatureFile);
            return;
        }
        sendErrorJson(exchange, 404, "not_found", "chiffon-launcher.json is not served on this endpoint", Map.of());
    }

    /**
     * Public L2 {@code GET/HEAD /api/v1/status} proxy handler.
     * Enforces strict parameter allowlisting (ONLY optional {@code ?target=<whitelisted_id>}),
     * rejecting any arbitrary {@code host}/{@code port} parameters with HTTP 400 (anti-SSRF).
     */
    private static final int MAX_STATUS_QUERY_LENGTH = 256;

    private void handleGetPublicStatusProxy(HttpExchange exchange, String method) throws IOException {
        String rawQuery = exchange.getRequestURI().getRawQuery();
        String targetFilter = null;
        if (rawQuery != null && !rawQuery.isBlank()) {
            if (rawQuery.length() > MAX_STATUS_QUERY_LENGTH) {
                Map<String, JsonValue> extras = new LinkedHashMap<>();
                extras.put("advisory_only", JsonValue.JsonBoolean.TRUE);
                sendErrorJson(exchange, 400, "invalid_query_parameter",
                        "Query string on /api/v1/status exceeds maximum allowed length (" + MAX_STATUS_QUERY_LENGTH + ")", extras);
                return;
            }
            boolean seenTarget = false;
            for (String part : rawQuery.split("&")) {
                if (part.isEmpty()) {
                    continue;
                }
                int eq = part.indexOf('=');
                String rawKey = eq >= 0 ? part.substring(0, eq) : part;
                String rawVal = eq >= 0 ? part.substring(eq + 1) : "";
                String key;
                String val;
                try {
                    key = java.net.URLDecoder.decode(rawKey, StandardCharsets.UTF_8).trim();
                    val = java.net.URLDecoder.decode(rawVal, StandardCharsets.UTF_8).trim();
                } catch (IllegalArgumentException decodeErr) {
                    Map<String, JsonValue> extras = new LinkedHashMap<>();
                    extras.put("advisory_only", JsonValue.JsonBoolean.TRUE);
                    sendErrorJson(exchange, 400, "invalid_query_parameter",
                            "Malformed percent-encoding in /api/v1/status query string", extras);
                    return;
                }
                if (!"target".equals(key)) {
                    Map<String, JsonValue> extras = new LinkedHashMap<>();
                    extras.put("advisory_only", JsonValue.JsonBoolean.TRUE);
                    sendErrorJson(exchange, 400, "invalid_query_parameter",
                            "Only optional '?target=<whitelisted_id>' is permitted on /api/v1/status", extras);
                    return;
                }
                if (seenTarget) {
                    Map<String, JsonValue> extras = new LinkedHashMap<>();
                    extras.put("advisory_only", JsonValue.JsonBoolean.TRUE);
                    sendErrorJson(exchange, 400, "invalid_query_parameter",
                            "Duplicate 'target' parameter is not permitted on /api/v1/status", extras);
                    return;
                }
                seenTarget = true;
                if (val.isEmpty() || val.length() > 64 || !val.matches("^[A-Za-z0-9._-]+$")) {
                    Map<String, JsonValue> extras = new LinkedHashMap<>();
                    extras.put("advisory_only", JsonValue.JsonBoolean.TRUE);
                    sendErrorJson(exchange, 400, "invalid_target_id",
                            "Parameter 'target' must match [A-Za-z0-9._-]{1,64}", extras);
                    return;
                }
                targetFilter = val;
            }
        }

        ServerStatusProxyService.StatusQueryResponse res = statusProxyService.queryPublicStatus(targetFilter);
        byte[] body = JsonWriter.writePrettyBytes(res.body());
        exchange.getResponseHeaders().set("Content-Type", "application/json; charset=utf-8");
        exchange.getResponseHeaders().set("Cache-Control", StaticPackHttpHandler.CACHE_CONTROL_NO_STORE);
        exchange.getResponseHeaders().set("X-Content-Type-Options", "nosniff");
        exchange.getResponseHeaders().set("Referrer-Policy", "no-referrer");
        if ("HEAD".equalsIgnoreCase(method)) {
            exchange.getResponseHeaders().set("Content-Length", Integer.toString(body.length));
            exchange.sendResponseHeaders(res.httpStatus(), -1);
            return;
        }
        exchange.sendResponseHeaders(res.httpStatus(), body.length);
        try (OutputStream out = exchange.getResponseBody()) {
            out.write(body);
        }
    }

    private void handleGetHandshake(HttpExchange exchange) throws IOException {
        Optional<String> requestedNonce = extractOptionalNonce(exchange.getRequestURI().getRawQuery());
        byte[] bytes;
        synchronized (stateLock) {
            expireNoticeIfNeededLocked();
            if (!currentState.hasPublishedRelease()) {
                bytes = null;
            } else if (requestedNonce.isPresent()) {
                // Live per-request signing when nonce is provided; never reuse static/shared cache (P1-1)
                long nowSec = clock.instant().getEpochSecond();
                bytes = signDynamicEnvelopeLocked(currentState, nowSec, requestedNonce).toPrettyUtf8Bytes();
            } else {
                bytes = refreshRollingCacheLocked();
            }
        }
        if (bytes == null) {
            sendErrorJson(exchange, 503, "not_published", "No release has been published yet", Map.of());
            return;
        }
        exchange.getResponseHeaders().set("Content-Type", "application/json; charset=utf-8");
        exchange.getResponseHeaders().set("Cache-Control", "no-store");
        exchange.getResponseHeaders().set("X-Content-Type-Options", "nosniff");
        exchange.sendResponseHeaders(200, bytes.length);
        try (OutputStream out = exchange.getResponseBody()) {
            out.write(bytes);
        }
    }

    private static Optional<String> extractOptionalNonce(String rawQuery) {
        if (rawQuery == null || rawQuery.isBlank()) {
            return Optional.empty();
        }
        String[] pairs = rawQuery.split("&");
        for (String pair : pairs) {
            int eq = pair.indexOf('=');
            if (eq <= 0) {
                continue;
            }
            String key = pair.substring(0, eq);
            if (!"nonce".equals(key)) {
                continue;
            }
            String rawVal = pair.substring(eq + 1);
            String decoded;
            try {
                decoded = URLDecoder.decode(rawVal, StandardCharsets.UTF_8);
            } catch (IllegalArgumentException e) {
                throw new ServerApiException(400, "invalid_nonce", "Malformed URL-encoded nonce parameter");
            }
            if (!HandshakePayload.isValidNonce(decoded)) {
                throw new ServerApiException(400, "invalid_nonce",
                        "Query parameter 'nonce' must be 1..128 characters of [A-Za-z0-9._-]");
            }
            return Optional.of(decoded);
        }
        return Optional.empty();
    }

    private void handleGetStatus(HttpExchange exchange, String method) throws IOException {
        ServerStateStore.PersistedState snap;
        synchronized (stateLock) {
            expireNoticeIfNeededLocked();
            snap = currentState;
        }
        Map<String, JsonValue> obj = new LinkedHashMap<>();
        obj.put("status", new JsonValue.JsonString("ok"));
        obj.put("mode", new JsonValue.JsonString(config.mode().jsonValue()));
        obj.put("version", snap.version() != null ? new JsonValue.JsonString(snap.version()) : JsonValue.JsonNull.INSTANCE);
        obj.put("channel", snap.channel() != null ? new JsonValue.JsonString(snap.channel()) : JsonValue.JsonNull.INSTANCE);
        obj.put("published", snap.publishedRaw() != null ? new JsonValue.JsonString(snap.publishedRaw()) : JsonValue.JsonNull.INSTANCE);
        obj.put("maintenance", snap.maintenance().toJson());
        obj.put("static_pack_enabled", new JsonValue.JsonBoolean(staticPackHandler != null));
        URI effBase = effectivePublicBaseUrl();
        if (effBase != null) {
            String baseStr = effBase.toASCIIString();
            while (baseStr.endsWith("/") && baseStr.length() > "http://a".length()) {
                baseStr = baseStr.substring(0, baseStr.length() - 1);
            }
            obj.put("pack_base_url", new JsonValue.JsonString(baseStr + "/pack"));
            TrustedKey activeA = activeKeyAPublicKeyInternal();
            if (activeA != null) {
                obj.put("bootstrap_uri", new JsonValue.JsonString(
                        WorkspacePublisher.buildBootstrapUri(effBase, activeA.publicKey())
                ));
            }
        }

        byte[] bytes = JsonWriter.writeCompact(new JsonValue.JsonObject(obj)).getBytes(StandardCharsets.UTF_8);
        exchange.getResponseHeaders().set("Content-Type", "application/json; charset=utf-8");
        exchange.getResponseHeaders().set("Cache-Control", "no-store");
        exchange.getResponseHeaders().set("X-Content-Type-Options", "nosniff");
        if ("HEAD".equalsIgnoreCase(method)) {
            exchange.getResponseHeaders().set("Content-Length", Integer.toString(bytes.length));
            exchange.sendResponseHeaders(200, -1);
            return;
        }
        exchange.sendResponseHeaders(200, bytes.length);
        try (OutputStream out = exchange.getResponseBody()) {
            out.write(bytes);
        }
    }

    private void handleGetPolicy(HttpExchange exchange) throws IOException {
        Optional<AdminContentStore.PolicyDocument> opt = adminContentStore.getPolicy();
        if (opt.isEmpty() || !opt.get().input().publicEnabled()) {
            sendErrorJson(exchange, 404, "policy_not_published", "Terms of use and privacy policy are not publicly published", Map.of());
            return;
        }
        sendJson(exchange, 200, opt.get().toPublicJson());
    }

    /**
     * Read-only static serving of pre-signed offline {@code chiffon.json} and {@code chiffon.json.sig}.
     * Never dynamically generates or re-signs bootstrap manifests, and never touches Key A private keys.
     */
    private void handleGetStaticBootstrap(HttpExchange exchange, boolean signatureFile) throws IOException {
        UpstreamReleasePoller poller = this.upstreamPoller;
        if (poller != null) {
            Optional<UpstreamReleasePoller.BootstrapCache> cached = poller.cachedBootstrap();
            if (cached.isPresent()) {
                byte[] bytes = signatureFile ? cached.get().sigBytes() : cached.get().jsonBytes();
                writeBootstrapResponse(exchange, bytes, signatureFile);
                return;
            }
        }
        Path configuredJsonPath = config.bootstrapFilePath();
        if (configuredJsonPath == null) {
            if (config.isStandalone() && staticPackHandler != null) {
                staticPackHandler.handleWellKnownBootstrap(exchange, signatureFile);
                return;
            }
            sendErrorJson(exchange, 404, "not_found", "Bootstrap static hosting is not configured", Map.of());
            return;
        }
        Path targetPath = signatureFile
                ? configuredJsonPath.resolveSibling(configuredJsonPath.getFileName().toString() + ".sig")
                : configuredJsonPath;
        if (Files.isSymbolicLink(targetPath) || !Files.isRegularFile(targetPath, LinkOption.NOFOLLOW_LINKS)) {
            sendErrorJson(exchange, 404, "not_found", "Bootstrap file not found", Map.of());
            return;
        }
        long maxBytes = signatureFile ? MAX_STATIC_BOOTSTRAP_SIG_BYTES : MAX_STATIC_BOOTSTRAP_JSON_BYTES;
        long size = Files.size(targetPath);
        if (size <= 0L || size > maxBytes) {
            sendErrorJson(exchange, 404, "not_found", "Bootstrap file is empty or exceeds size limit", Map.of());
            return;
        }
        byte[] bytes = Files.readAllBytes(targetPath);
        writeBootstrapResponse(exchange, bytes, signatureFile);
    }

    private static void writeBootstrapResponse(HttpExchange exchange, byte[] bytes, boolean signatureFile) throws IOException {
        exchange.getResponseHeaders().set(
                "Content-Type",
                signatureFile ? "text/plain; charset=utf-8" : "application/json; charset=utf-8"
        );
        exchange.getResponseHeaders().set("Cache-Control", "public, max-age=300");
        exchange.getResponseHeaders().set("X-Content-Type-Options", "nosniff");
        exchange.getResponseHeaders().set("Content-Security-Policy", "default-src 'none'");
        exchange.getResponseHeaders().set("Referrer-Policy", "no-referrer");
        if ("HEAD".equalsIgnoreCase(exchange.getRequestMethod())) {
            exchange.getResponseHeaders().set("Content-Length", Integer.toString(bytes.length));
            exchange.sendResponseHeaders(200, -1);
            return;
        }
        exchange.sendResponseHeaders(200, bytes.length);
        try (OutputStream out = exchange.getResponseBody()) {
            out.write(bytes);
        }
    }

    private void expireNoticeIfNeededLocked() throws IOException {
        if (currentState.isLiveNoticeExpired(clock.instant())) {
            ServerStateStore.PersistedState cleared = new ServerStateStore.PersistedState(
                    currentState.version(),
                    currentState.channel(),
                    currentState.releaseSha256(),
                    currentState.publishedRaw(),
                    Optional.empty(),
                    Optional.empty(),
                    currentState.downloadAuthRequired(),
                    currentState.passcodeHash(),
                    currentState.downloadAuthHint(),
                    currentState.maintenance()
            );
            stateStore.saveRuntimeState(cleared);
            if (cleared.hasPublishedRelease()) {
                commitStateAndResignLocked(cleared);
            } else {
                stateStore.saveState(cleared);
                currentState = cleared;
            }
        }
    }

    private final class AdminOpsBridge implements AdminHttpHandler.OpsBridge {
        @Override
        public boolean verifyAdminToken(String candidateToken) {
            if (candidateToken == null || candidateToken.isBlank()) {
                return false;
            }
            SaltedSecretHash expected;
            synchronized (stateLock) {
                expected = adminTokenHash;
            }
            return expected != null && expected.verify(candidateToken.trim());
        }

        @Override
        public AdminHttpHandler.AdminStatusSnapshot statusSnapshot() throws IOException {
            ServerStateStore.PersistedState snap;
            String keyBShort;
            String keyBFull;
            synchronized (stateLock) {
                initializeStateLocked();
                expireNoticeIfNeededLocked();
                snap = currentState;
                keyBShort = Ed25519Keys.shortFingerprint(keyB.getPublic());
                keyBFull = Ed25519Keys.fingerprint(keyB.getPublic());
            }
            TrustedKeyRing activeRing = HandshakeServer.this.keyARing;
            List<AdminHttpHandler.KeyInfo> keyAInfos = activeRing != null
                    ? activeRing.keys().stream()
                            .map(k -> new AdminHttpHandler.KeyInfo(k.keyId(), k.shortFingerprint()))
                            .toList()
                    : List.of();
            String sha16 = snap.releaseSha256() != null && snap.releaseSha256().length() >= 16
                    ? snap.releaseSha256().substring(0, 16)
                    : snap.releaseSha256();
            return new AdminHttpHandler.AdminStatusSnapshot(
                    snap.version(),
                    snap.channel(),
                    sha16,
                    snap.publishedRaw(),
                    keyAInfos,
                    keyBShort,
                    keyBFull,
                    cdnSigner.type(),
                    snap.liveNotice(),
                    snap.liveNoticeExpiresAt(),
                    snap.downloadAuthRequired(),
                    snap.passcodeHash().isPresent(),
                    snap.downloadAuthHint(),
                    rateLimiter.listRateLimitedIps(),
                    snap.maintenance(),
                    upstreamStatus()
            );
        }

        @Override
        public void updateLiveNotice(Optional<LiveNotice> noticeOpt, Optional<Instant> expiresAtOpt) throws IOException {
            HandshakeServer.this.updateLiveNotice(noticeOpt, expiresAtOpt);
        }

        @Override
        public void updateDownloadAuth(DownloadAuthUpdate update) throws IOException {
            HandshakeServer.this.updateDownloadAuth(update);
        }

        @Override
        public void updateMaintenance(MaintenanceStatus maintenance) throws IOException {
            HandshakeServer.this.updateMaintenance(maintenance);
        }

        @Override
        public UpstreamReleasePoller.SyncStatus triggerUpstreamRefresh() {
            return HandshakeServer.this.triggerUpstreamRefresh();
        }

        @Override
        public boolean unblockPlayerIp(String ip) {
            return rateLimiter.unblockIp(ip);
        }
    }

    private TrustedKey activeKeyAPublicKeyInternal() {
        synchronized (stateLock) {
            if (standaloneKeyAHandle != null && standaloneKeyAHandle.isUnlocked()) {
                return standaloneKeyAHandle.toTrustedKey();
            }
            if (standaloneKeyAMetadata != null) {
                return standaloneKeyAMetadata.toTrustedKey();
            }
        }
        return config.trustedKeys().isEmpty() ? null : config.trustedKeys().get(0);
    }

    private final class WorkbenchBridge implements
            WorkspacePublisher.PublishRuntime,
            WorkbenchApiHandler.WorkbenchRuntimeBridge {
        @Override
        public ServerMode mode() {
            return config.mode();
        }

        @Override
        public Path dataDir() {
            return config.dataDir();
        }

        @Override
        public Path staticPackDir() {
            return config.staticPackDir();
        }

        @Override
        public Path effectiveKeyAStorePath() {
            return effectiveStandaloneKeyAStorePath();
        }

        @Override
        public Path configuredUpdaterModJarPath() {
            return config.updaterModJarPath();
        }

        @Override
        public URI effectivePublicBaseUrl(WorkspaceModels.WorkspaceState workspace) {
            URI current = HandshakeServer.this.effectivePublicBaseUrl();
            if (current != null) {
                return current;
            }
            if (workspace != null && workspace.setup().publicBaseUrl() != null
                    && !workspace.setup().publicBaseUrl().isBlank()) {
                return HostPolicy.validateUrlStructure(workspace.setup().publicBaseUrl().trim());
            }
            return null;
        }

        @Override
        public void updateRuntimePublicBaseUrl(URI nextPublicBaseUrl) {
            HandshakeServer.this.runtimePublicBaseUrl = nextPublicBaseUrl;
        }

        @Override
        public Optional<String> currentPublishedVersion() {
            synchronized (stateLock) {
                return currentState.hasPublishedRelease()
                        ? Optional.of(currentState.version())
                        : Optional.empty();
            }
        }

        @Override
        public boolean isStandaloneKeyAUnlocked() {
            return HandshakeServer.this.isStandaloneKeyAUnlocked();
        }

        @Override
        public TrustedKey activeKeyAPublicKey() {
            return activeKeyAPublicKeyInternal();
        }

        @Override
        public PublicKey keyBPublicKey() {
            return HandshakeServer.this.keyBPublicKey();
        }

        @Override
        public EncryptedKeyStore.KeyStoreMetadata initializeOrUnlockStandaloneKeyA(String keyId, char[] password)
                throws IOException, EncryptedKeyStore.KeyStoreUnlockException {
            return HandshakeServer.this.initializeOrUnlockStandaloneKeyA(keyId, password);
        }

        @Override
        public void lockStandaloneKeyA() {
            HandshakeServer.this.lockStandaloneKeyA();
        }

        @Override
        public int businessPort() {
            int bound = HandshakeServer.this.port();
            return bound > 0 ? bound : config.port();
        }

        @Override
        public dev.chiffonupdater.server.workbench.PublicAddressProbeService.ProbeChallenge issueStandaloneProbeChallenge() {
            return HandshakeServer.this.issueStandaloneProbeChallenge();
        }

        @Override
        public String signWithStandaloneKeyABase64(byte[] rawBytes) {
            return HandshakeServer.this.signWithStandaloneKeyABase64(rawBytes);
        }

        @Override
        public void publishToHandshakeServer(byte[] rawReleaseBytes, String keyASigBase64) throws IOException {
            HandshakeServer.this.publishRelease(rawReleaseBytes, keyASigBase64);
        }
    }

    private void handlePostAuth(HttpExchange exchange, String clientIp) throws IOException {
        MaintenanceStatus currentMaintenance;
        synchronized (stateLock) {
            currentMaintenance = currentState.maintenance();
        }
        if (currentMaintenance != null && currentMaintenance.enabled()) {
            Map<String, JsonValue> extras = new LinkedHashMap<>();
            extras.put("maintenance", currentMaintenance.toJson());
            sendErrorJson(exchange, 503, "maintenance_mode",
                    "Server is currently in maintenance mode; download authorization is temporarily suspended",
                    extras);
            return;
        }

        byte[] body = readBoundedBody(exchange);
        JsonValue.JsonObject root;
        try {
            root = StrictJsonParser.parseObject(body);
        } catch (JsonParseException e) {
            throw new ServerApiException(400, "invalid_json", "Request body must be valid JSON");
        }

        // Validate paths strictly BEFORE issuing any grant (and reject path traversal/non-/files/)
        JsonValue pathsVal = root.get("paths");
        if (!(pathsVal instanceof JsonValue.JsonArray pathsArr)) {
            throw new ServerApiException(400, "invalid_path", "'paths' must be a non-empty array of /files/... paths");
        }
        List<String> rawPaths = new ArrayList<>(pathsArr.size());
        for (int i = 0; i < pathsArr.size(); i++) {
            if (!(pathsArr.get(i) instanceof JsonValue.JsonString s)) {
                throw new ServerApiException(400, "invalid_path", "All entries in 'paths' must be strings");
            }
            rawPaths.add(s.value());
        }
        List<String> validatedPaths;
        try {
            validatedPaths = AuthPathValidator.validateBatch(rawPaths);
        } catch (IllegalArgumentException e) {
            throw new ServerApiException(400, "invalid_path", e.getMessage());
        }

        boolean requirePasscode;
        Optional<SaltedSecretHash> passcodeHash;
        Map<String, String> hint;
        synchronized (stateLock) {
            requirePasscode = currentState.downloadAuthRequired();
            passcodeHash = currentState.passcodeHash();
            hint = currentState.downloadAuthHint();
        }

        if (requirePasscode) {
            // Check per-IP brute-force lockout first
            int lockoutRem = rateLimiter.authLockoutRemainingSeconds(clientIp);
            if (lockoutRem > 0) {
                exchange.getResponseHeaders().set("Retry-After", Integer.toString(lockoutRem));
                Map<String, JsonValue> extras = buildAuthErrorExtras(-1, lockoutRem, hint);
                extras.put("reason", new JsonValue.JsonString("passcode_locked"));
                sendErrorJson(exchange, 429, "rate_limited", "Too many failed passcode attempts", extras);
                return;
            }

            String providedPasscode = null;
            JsonValue passVal = root.get("passcode");
            if (passVal instanceof JsonValue.JsonString ps) {
                providedPasscode = ps.value();
            }
            if (providedPasscode == null || providedPasscode.isEmpty()) {
                int remaining = rateLimiter.currentRemainingAttempts(clientIp);
                sendErrorJson(exchange, 401, "passcode_required", "Download passcode is required",
                        buildAuthErrorExtras(remaining, -1, hint));
                return;
            }

            boolean valid = passcodeHash.isPresent() && verifyPasscodeWithCache(clientIp, providedPasscode, passcodeHash.get());
            if (!valid) {
                IpRateLimiter.AuthFailureResult failure = rateLimiter.recordAuthFailure(clientIp);
                if (failure.lockedOut()) {
                    exchange.getResponseHeaders().set("Retry-After", Integer.toString(failure.retryAfterSeconds()));
                    Map<String, JsonValue> extras = buildAuthErrorExtras(0, failure.retryAfterSeconds(), hint);
                    extras.put("reason", new JsonValue.JsonString("passcode_locked"));
                    sendErrorJson(exchange, 429, "rate_limited", "Too many failed passcode attempts", extras);
                } else {
                    sendErrorJson(exchange, 401, "invalid_passcode", "Invalid download passcode",
                            buildAuthErrorExtras(failure.remainingAttempts(), -1, hint));
                }
                return;
            }
            rateLimiter.resetAuthFailures(clientIp);
        }

        // F-04 / §2.2: Enforce per-IP deduplicated unique-path quota when CDN signing is active
        if (!"none".equalsIgnoreCase(cdnSigner.type())) {
            int unauthLimit = config.authSignPathsPerMinute();
            int maxPathsPerMin = requirePasscode
                    ? Math.max(DEFAULT_AUTHED_SIGN_PATHS_PER_MINUTE, unauthLimit * 2)
                    : unauthLimit;
            int quotaRetryAfter = rateLimiter.tryAcquireUniquePathQuota(clientIp, validatedPaths, maxPathsPerMin);
            if (quotaRetryAfter > 0) {
                exchange.getResponseHeaders().set("Retry-After", Integer.toString(quotaRetryAfter));
                Map<String, JsonValue> extras = new LinkedHashMap<>();
                extras.put("reason", new JsonValue.JsonString("rate_limited"));
                extras.put("retry_after_seconds", JsonValue.JsonNumber.of(quotaRetryAfter));
                sendErrorJson(exchange, 429, "rate_limited", "Too many signed download paths requested; try again later", extras);
                return;
            }
        }

        Instant now = clock.instant();
        Instant expiresAt = now.plus(cdnSigner.ttl());
        Map<String, JsonValue> grantsMap = new LinkedHashMap<>(validatedPaths.size());
        for (String path : validatedPaths) {
            PathAuthMaterial mat = cdnSigner.sign(path, now);
            Map<String, JsonValue> matObj = new LinkedHashMap<>();
            matObj.put("query_params", toStringMapJson(mat.queryParams()));
            matObj.put("headers", toStringMapJson(mat.headers()));
            grantsMap.put(path, new JsonValue.JsonObject(matObj));
        }

        List<JsonValue> redactArr = new ArrayList<>();
        for (String rk : cdnSigner.redactKeys()) {
            redactArr.add(new JsonValue.JsonString(rk));
        }

        // FR-3.14: return ONLY expires_at, redact_keys, and opaque grants (never hostnames, URLs, or file hashes)
        Map<String, JsonValue> respObj = new LinkedHashMap<>();
        respObj.put("expires_at", new JsonValue.JsonString(expiresAt.toString()));
        respObj.put("redact_keys", new JsonValue.JsonArray(redactArr));
        respObj.put("grants", new JsonValue.JsonObject(grantsMap));
        sendJson(exchange, 200, new JsonValue.JsonObject(respObj));
    }

    private boolean verifyPasscodeWithCache(String clientIp, String candidatePasscode, SaltedSecretHash expectedHash) {
        Instant now = clock.instant();
        String cacheKey = IpRateLimiter.normalizeClientKey(clientIp) + "|"
                + HashUtil.sha256Hex((expectedHash.saltBase64() + ":" + candidatePasscode).getBytes(StandardCharsets.UTF_8));
        Instant validUntil = verifiedPasscodeCache.get(cacheKey);
        if (validUntil != null && now.isBefore(validUntil)) {
            return true;
        }
        if (validUntil != null) {
            verifiedPasscodeCache.remove(cacheKey, validUntil);
        }
        boolean matched = expectedHash.verify(candidatePasscode);
        if (matched) {
            if (verifiedPasscodeCache.size() >= PASSCODE_VERIFY_CACHE_MAX_ENTRIES) {
                verifiedPasscodeCache.entrySet().removeIf(e -> !now.isBefore(e.getValue()));
                if (verifiedPasscodeCache.size() >= PASSCODE_VERIFY_CACHE_MAX_ENTRIES) {
                    verifiedPasscodeCache.clear();
                }
            }
            verifiedPasscodeCache.put(cacheKey, now.plusSeconds(PASSCODE_VERIFY_CACHE_SECONDS));
        }
        return matched;
    }

    private void handlePostPublish(HttpExchange exchange) throws IOException {
        verifyAdminTokenOrThrow(exchange);
        byte[] rawBody = readBoundedBody(exchange, config.maxPublishBodyBytes());
        String sigHeader = exchange.getRequestHeaders().getFirst(HEADER_SIGNATURE);
        if (sigHeader == null || sigHeader.isBlank()) {
            throw new ServerApiException(403, "missing_signature", "Missing " + HEADER_SIGNATURE + " header");
        }
        String tsHeader = exchange.getRequestHeaders().getFirst(HEADER_TIMESTAMP);
        if (tsHeader != null && !tsHeader.isBlank()) {
            long reqEpoch;
            try {
                reqEpoch = Long.parseLong(tsHeader.trim());
            } catch (NumberFormatException e) {
                throw new ServerApiException(400, "invalid_timestamp", HEADER_TIMESTAMP + " must be a Unix epoch second");
            }
            long nowEpoch = clock.instant().getEpochSecond();
            if (Math.abs(nowEpoch - reqEpoch) > ADMIN_TIMESTAMP_WINDOW_SECONDS) {
                throw new ServerApiException(403, "timestamp_out_of_window",
                        "Publish request timestamp is outside the ±" + ADMIN_TIMESTAMP_WINDOW_SECONDS + "s anti-replay window");
            }
            // §2.3: Bind timestamp cryptographically inside Key A signature domain via X-Chiffon-Publish-Signature
            String publishSig = exchange.getRequestHeaders().getFirst(HEADER_PUBLISH_SIGNATURE);
            if (publishSig == null || publishSig.isBlank()) {
                throw new ServerApiException(403, "missing_publish_signature",
                        HEADER_TIMESTAMP + " requires " + HEADER_PUBLISH_SIGNATURE + " signing 'publish\\n<ts>\\n<release_sha256>' with Key A");
            }
            String keyId = null;
            try {
                JsonValue.JsonObject parsed = StrictJsonParser.parseObject(rawBody);
                keyId = optNonBlankString(parsed, "key_id");
            } catch (JsonParseException e) {
                throw new ServerApiException(400, "invalid_json", "release.json is not valid JSON");
            }
            TrustedKeyRing ring = this.keyARing;
            if (ring == null) {
                throw new ServerApiException(403, "missing_key_a",
                        "No trusted Key A public key configured; initialize Key A in Setup first");
            }
            String releaseSha = HashUtil.sha256Hex(rawBody);
            byte[] boundPayload = ("publish\n" + reqEpoch + "\n" + releaseSha).getBytes(StandardCharsets.UTF_8);
            SignatureVerificationResult tsSigResult = ring.verifyWithKeyId(keyId, boundPayload, publishSig.trim());
            if (!tsSigResult.valid()) {
                throw new ServerApiException(403, "invalid_publish_signature",
                        "Key A signature verification failed for bound publish timestamp");
            }
        }
        boolean allowDowngrade = false;
        String allowDowngradeHeader = exchange.getRequestHeaders().getFirst(HEADER_ALLOW_DOWNGRADE);
        if (allowDowngradeHeader != null && !allowDowngradeHeader.isBlank()) {
            String trimmed = allowDowngradeHeader.trim();
            if ("true".equalsIgnoreCase(trimmed)) {
                allowDowngrade = true;
            } else if (!"false".equalsIgnoreCase(trimmed)) {
                throw new ServerApiException(400, "invalid_allow_downgrade",
                        HEADER_ALLOW_DOWNGRADE + " must be 'true' or 'false'");
            }
        }
        String rollbackReason = decodeHeaderReason(
                exchange.getRequestHeaders().getFirst(HEADER_ROLLBACK_REASON),
                exchange.getRequestHeaders().getFirst(HEADER_ROLLBACK_REASON_ENCODING)
        );
        String actorIp = ipResolver.resolve(exchange);

        PublishOutcome outcome = publishRelease(rawBody, sigHeader.trim(), allowDowngrade, rollbackReason, actorIp);
        Map<String, JsonValue> resp = new LinkedHashMap<>();
        resp.put("status", new JsonValue.JsonString(outcome.rolledBack() ? "rolled_back" : "published"));
        resp.put("rolled_back", new JsonValue.JsonBoolean(outcome.rolledBack()));
        if (outcome.rolledBack()) {
            if (outcome.previousVersion() != null) {
                resp.put("previous_version", new JsonValue.JsonString(outcome.previousVersion()));
            }
            resp.put("client_anti_downgrade_warning", new JsonValue.JsonString(
                    "Clients already on a higher version remain protected by local anti-downgrade baseline. "
                            + "For seamless fleet-wide rollback without clearing client state, re-publish the older content under a strictly higher version."
            ));
        }
        resp.put("key_b_fingerprint_16", new JsonValue.JsonString(keyBShortFingerprint()));
        resp.put("handshake", outcome.envelope().toJson());
        sendJson(exchange, 200, new JsonValue.JsonObject(resp));
    }

    private static String decodeHeaderReason(String rawReason, String encoding) {
        if (rawReason == null || rawReason.isBlank()) {
            return null;
        }
        if (encoding != null && "url".equalsIgnoreCase(encoding.trim())) {
            try {
                return URLDecoder.decode(rawReason.trim(), StandardCharsets.UTF_8);
            } catch (IllegalArgumentException e) {
                throw new ServerApiException(400, "invalid_rollback_reason",
                        "Malformed URL-encoded " + HEADER_ROLLBACK_REASON + " header");
            }
        }
        return rawReason.trim();
    }

    private void handlePostNotice(HttpExchange exchange) throws IOException {
        verifyAdminTokenOrThrow(exchange);
        byte[] rawBody = readBoundedBody(exchange);
        JsonValue.JsonObject root = verifyKeyASignedAdminBody(exchange, rawBody);

        String action = optNonBlankString(root, "action");
        if ("clear".equalsIgnoreCase(action)) {
            Optional<HandshakeEnvelope> env = updateLiveNotice(Optional.empty());
            Map<String, JsonValue> resp = new LinkedHashMap<>();
            resp.put("status", new JsonValue.JsonString("cleared"));
            env.ifPresent(e -> resp.put("handshake", e.toJson()));
            sendJson(exchange, 200, new JsonValue.JsonObject(resp));
            return;
        }

        String id = requireNonBlankString(root, "id");
        String publishedRaw = optNonBlankString(root, "published");
        if (publishedRaw == null) {
            publishedRaw = OffsetDateTime.now(clock).toString();
        }
        OffsetDateTime published;
        try {
            published = OffsetDateTime.parse(publishedRaw);
        } catch (DateTimeParseException e) {
            throw new ServerApiException(400, "invalid_published", "Invalid ISO-8601 published timestamp");
        }
        Map<String, String> title = parseLocalizedStringMap(root.get("title"), "title");
        Map<String, String> body = parseLocalizedStringMap(root.get("body"), "body");
        if (body.isEmpty()) {
            throw new ServerApiException(400, "invalid_notice", "'body' must contain at least one localized entry");
        }
        LiveNotice notice = new LiveNotice(id, publishedRaw, published, title, body);
        Optional<HandshakeEnvelope> env = updateLiveNotice(Optional.of(notice));

        Map<String, JsonValue> resp = new LinkedHashMap<>();
        resp.put("status", new JsonValue.JsonString("updated"));
        env.ifPresent(e -> resp.put("handshake", e.toJson()));
        sendJson(exchange, 200, new JsonValue.JsonObject(resp));
    }

    private void handlePostAuthConfig(HttpExchange exchange) throws IOException {
        verifyAdminTokenOrThrow(exchange);
        byte[] rawBody = readBoundedBody(exchange);
        JsonValue.JsonObject root = verifyKeyASignedAdminBody(exchange, rawBody);

        JsonValue reqVal = root.get("required");
        if (!(reqVal instanceof JsonValue.JsonBoolean reqBool)) {
            throw new ServerApiException(400, "invalid_auth_config", "'required' boolean field is required");
        }
        String newPasscode = optNonBlankString(root, "passcode");
        Map<String, String> hint = parseLocalizedStringMap(root.get("hint"), "hint");
        try {
            Optional<HandshakeEnvelope> env = updateDownloadAuth(
                    new DownloadAuthUpdate(reqBool.value(), newPasscode, hint)
            );
            Map<String, JsonValue> resp = new LinkedHashMap<>();
            resp.put("status", new JsonValue.JsonString("updated"));
            resp.put("required", new JsonValue.JsonBoolean(reqBool.value()));
            env.ifPresent(e -> resp.put("handshake", e.toJson()));
            sendJson(exchange, 200, new JsonValue.JsonObject(resp));
        } catch (IllegalArgumentException e) {
            throw new ServerApiException(400, "invalid_auth_config", e.getMessage());
        }
    }

    private void verifyAdminTokenOrThrow(HttpExchange exchange) {
        String authHeader = exchange.getRequestHeaders().getFirst("Authorization");
        if (authHeader == null || !authHeader.regionMatches(true, 0, "Bearer ", 0, 7)) {
            throw new ServerApiException(401, "missing_admin_token", "Authorization Bearer admin token is required");
        }
        String token = authHeader.substring(7).trim();
        SaltedSecretHash expectedHash;
        synchronized (stateLock) {
            expectedHash = this.adminTokenHash;
        }
        if (expectedHash == null || !expectedHash.verify(token)) {
            throw new ServerApiException(401, "invalid_admin_token", "Invalid admin token");
        }
    }

    private JsonValue.JsonObject verifyKeyASignedAdminBody(HttpExchange exchange, byte[] rawBody) {
        String sigHeader = exchange.getRequestHeaders().getFirst(HEADER_SIGNATURE);
        if (sigHeader == null || sigHeader.isBlank()) {
            throw new ServerApiException(403, "missing_signature", "Missing " + HEADER_SIGNATURE + " header");
        }
        JsonValue.JsonObject root;
        try {
            root = StrictJsonParser.parseObject(rawBody);
        } catch (JsonParseException e) {
            throw new ServerApiException(400, "invalid_json", "Request body must be valid JSON");
        }
        String keyId = exchange.getRequestHeaders().getFirst(HEADER_KEY_ID);
        if (keyId == null || keyId.isBlank()) {
            keyId = optNonBlankString(root, "key_id");
        }
        TrustedKeyRing ring = this.keyARing;
        if (ring == null) {
            throw new ServerApiException(403, "missing_key_a",
                    "No trusted Key A public key configured; initialize Key A in Setup first");
        }
        if ((keyId == null || keyId.isBlank()) && ring.keys().size() == 1) {
            keyId = ring.keys().get(0).keyId();
        }
        SignatureVerificationResult sigResult = ring.verifyWithKeyId(keyId, rawBody, sigHeader.trim());
        if (!sigResult.valid()) {
            throw new ServerApiException(403, "invalid_signature", "Key A raw-byte signature verification failed");
        }
        verifySignedAdminTimestamp(exchange, root);
        return root;
    }

    /**
     * Enforces {@code ±300s} anti-replay timestamp validation on Key A signed admin endpoints
     * ({@code POST /api/notice} and {@code POST /api/auth-config}, P1-1).
     *
     * <p>The timestamp MUST reside inside the Key A-signed JSON body ({@code timestamp} or {@code issued_at})
     * so it cannot be forged or replaced during replay. If {@code X-Chiffon-Timestamp} is also sent, it must
     * match the signed body timestamp exactly.
     */
    private void verifySignedAdminTimestamp(HttpExchange exchange, JsonValue.JsonObject root) {
        JsonValue tsVal = root.get("timestamp");
        if (tsVal == null || tsVal instanceof JsonValue.JsonNull) {
            tsVal = root.get("issued_at");
        }
        if (tsVal == null || tsVal instanceof JsonValue.JsonNull) {
            throw new ServerApiException(400, "missing_timestamp",
                    "Signed request body must include integer UTC epoch 'timestamp' (anti-replay window ±"
                            + ADMIN_TIMESTAMP_WINDOW_SECONDS + "s)");
        }
        if (!(tsVal instanceof JsonValue.JsonNumber num) || !num.isInteger()) {
            throw new ServerApiException(400, "invalid_timestamp", "'timestamp' must be an integer UTC epoch second");
        }
        long signedTs;
        try {
            signedTs = num.asLongExact();
        } catch (NumberFormatException e) {
            throw new ServerApiException(400, "invalid_timestamp", "'timestamp' out of integer range");
        }

        String headerTsRaw = exchange.getRequestHeaders().getFirst(HEADER_TIMESTAMP);
        if (headerTsRaw != null && !headerTsRaw.isBlank()) {
            long headerTs;
            try {
                headerTs = Long.parseLong(headerTsRaw.trim());
            } catch (NumberFormatException e) {
                throw new ServerApiException(400, "invalid_timestamp",
                        "Header '" + HEADER_TIMESTAMP + "' must be an integer UTC epoch second");
            }
            if (headerTs != signedTs) {
                throw new ServerApiException(403, "timestamp_mismatch",
                        "Header '" + HEADER_TIMESTAMP + "' does not match signed body timestamp");
            }
        }

        long nowSec = clock.instant().getEpochSecond();
        if (Math.abs(nowSec - signedTs) > ADMIN_TIMESTAMP_WINDOW_SECONDS) {
            throw new ServerApiException(403, "timestamp_out_of_window",
                    "Signed request timestamp (" + signedTs + ") is outside the allowed ±"
                            + ADMIN_TIMESTAMP_WINDOW_SECONDS + "s window (server=" + nowSec + ")");
        }
    }

    private byte[] readBoundedBody(HttpExchange exchange) throws IOException {
        return readBoundedBody(exchange, MAX_REQUEST_BODY_BYTES);
    }

    private byte[] readBoundedBody(HttpExchange exchange, int maxBytes) throws IOException {
        String contentLengthHeader = exchange.getRequestHeaders().getFirst("Content-Length");
        if (contentLengthHeader != null && !contentLengthHeader.isBlank()) {
            try {
                long declared = Long.parseLong(contentLengthHeader.trim());
                if (declared > maxBytes) {
                    Map<String, JsonValue> extras = new LinkedHashMap<>();
                    extras.put("max_bytes", JsonValue.JsonNumber.of(maxBytes));
                    extras.put("actual_bytes", JsonValue.JsonNumber.of(declared));
                    throw new ServerApiException(413, "payload_too_large",
                            "Request body (" + declared + " bytes) exceeds limit (" + maxBytes + " bytes)",
                            extras);
                }
            } catch (NumberFormatException ignored) {
            }
        }
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        byte[] buf = new byte[4096];
        int total = 0;
        try (InputStream in = exchange.getRequestBody()) {
            int read;
            while ((read = in.read(buf)) != -1) {
                total += read;
                if (total > maxBytes) {
                    Map<String, JsonValue> extras = new LinkedHashMap<>();
                    extras.put("max_bytes", JsonValue.JsonNumber.of(maxBytes));
                    throw new ServerApiException(413, "payload_too_large",
                            "Request body exceeds limit (" + maxBytes + " bytes)",
                            extras);
                }
                out.write(buf, 0, read);
            }
        }
        return out.toByteArray();
    }

    private static void validateLiveNoticeSize(LiveNotice notice) {
        for (Map.Entry<String, String> entry : notice.body().entrySet()) {
            int bytes = entry.getValue().getBytes(StandardCharsets.UTF_8).length;
            if (bytes > MarkdownAnnouncementParser.MAX_UTF8_BYTES) {
                throw new ServerApiException(400, "notice_too_large",
                        "live_notice.body." + entry.getKey() + " exceeds 8 KB limit (" + bytes + " bytes)");
            }
        }
    }

    private static Map<String, JsonValue> buildAuthErrorExtras(
            int remainingAttempts,
            int retryAfterSeconds,
            Map<String, String> hint
    ) {
        Map<String, JsonValue> extras = new LinkedHashMap<>();
        if (remainingAttempts >= 0) {
            extras.put("remaining_attempts", JsonValue.JsonNumber.of(remainingAttempts));
        }
        if (retryAfterSeconds > 0) {
            extras.put("retry_after_seconds", JsonValue.JsonNumber.of(retryAfterSeconds));
        }
        if (hint != null && !hint.isEmpty()) {
            extras.put("hint", toStringMapJson(hint));
        }
        return extras;
    }

    private static JsonValue.JsonObject toStringMapJson(Map<String, String> map) {
        Map<String, JsonValue> obj = new LinkedHashMap<>(map.size());
        for (Map.Entry<String, String> e : map.entrySet()) {
            obj.put(e.getKey(), new JsonValue.JsonString(e.getValue()));
        }
        return new JsonValue.JsonObject(obj);
    }

    private static Map<String, String> parseLocalizedStringMap(JsonValue val, String field) {
        if (val == null || val instanceof JsonValue.JsonNull) {
            return Map.of();
        }
        if (!(val instanceof JsonValue.JsonObject obj)) {
            throw new ServerApiException(400, "invalid_field", "'" + field + "' must be a JSON object");
        }
        Map<String, String> result = new LinkedHashMap<>();
        for (Map.Entry<String, JsonValue> e : obj.members().entrySet()) {
            if (!(e.getValue() instanceof JsonValue.JsonString s)) {
                throw new ServerApiException(400, "invalid_field", "'" + field + "." + e.getKey() + "' must be a string");
            }
            result.put(e.getKey(), s.value());
        }
        return result;
    }

    private static String optNonBlankString(JsonValue.JsonObject obj, String key) {
        JsonValue val = obj.get(key);
        return (val instanceof JsonValue.JsonString s && !s.value().isBlank()) ? s.value() : null;
    }

    private static String requireNonBlankString(JsonValue.JsonObject obj, String key) {
        String s = optNonBlankString(obj, key);
        if (s == null) {
            throw new ServerApiException(400, "missing_field", "Missing required string field '" + key + "'");
        }
        return s;
    }

    private static int requireInt(JsonValue.JsonObject obj, String key) {
        JsonValue val = obj.get(key);
        if (!(val instanceof JsonValue.JsonNumber n) || !n.isInteger()) {
            throw new ServerApiException(400, "invalid_field", "Field '" + key + "' must be an integer");
        }
        try {
            return n.asIntExact();
        } catch (NumberFormatException e) {
            throw new ServerApiException(400, "invalid_field", "Field '" + key + "' out of integer range");
        }
    }

    private static void sendMethodNotAllowed(HttpExchange exchange, String allowed) throws IOException {
        exchange.getResponseHeaders().set("Allow", allowed);
        sendErrorJson(exchange, 405, "method_not_allowed", "Method not allowed; expected " + allowed, Map.of());
    }

    private static void sendErrorJson(
            HttpExchange exchange,
            int status,
            String errorCode,
            String message,
            Map<String, JsonValue> extras
    ) throws IOException {
        Map<String, JsonValue> obj = new LinkedHashMap<>();
        obj.put("error", new JsonValue.JsonString(errorCode));
        obj.put("message", new JsonValue.JsonString(message != null ? message : errorCode));
        obj.putAll(extras);
        sendJson(exchange, status, new JsonValue.JsonObject(obj));
    }

    private static void sendJson(HttpExchange exchange, int status, JsonValue.JsonObject bodyObj) throws IOException {
        byte[] bytes = JsonWriter.writeCompact(bodyObj).getBytes(StandardCharsets.UTF_8);
        exchange.getResponseHeaders().set("Content-Type", "application/json; charset=utf-8");
        exchange.getResponseHeaders().set("Cache-Control", "no-store");
        exchange.getResponseHeaders().set("X-Content-Type-Options", "nosniff");
        exchange.sendResponseHeaders(status, bytes.length);
        try (OutputStream out = exchange.getResponseBody()) {
            out.write(bytes);
        }
    }

    private static final class ServerApiException extends RuntimeException {
        final int httpStatus;
        final String errorCode;
        final Map<String, JsonValue> extras;

        ServerApiException(int httpStatus, String errorCode, String message) {
            this(httpStatus, errorCode, message, Map.of());
        }

        ServerApiException(int httpStatus, String errorCode, String message, Map<String, JsonValue> extras) {
            super(message);
            this.httpStatus = httpStatus;
            this.errorCode = errorCode;
            this.extras = extras != null ? Map.copyOf(extras) : Map.of();
        }
    }
}
