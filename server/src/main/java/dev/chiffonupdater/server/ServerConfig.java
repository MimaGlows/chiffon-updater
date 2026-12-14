package dev.chiffonupdater.server;

import dev.chiffonupdater.core.bootstrap.ChiffonUriResolver;
import dev.chiffonupdater.core.crypto.Ed25519Keys;
import dev.chiffonupdater.core.crypto.TrustedKey;
import dev.chiffonupdater.core.crypto.TrustedKeyRing;
import dev.chiffonupdater.core.json.JsonValue;
import dev.chiffonupdater.core.json.StrictJsonParser;
import dev.chiffonupdater.core.security.HostPolicy;
import dev.chiffonupdater.server.cdn.CdnSignerConfig;
import dev.chiffonupdater.server.security.ClientIpResolver;
import dev.chiffonupdater.server.status.ServerStatusProxyService;
import dev.chiffonupdater.server.status.StatusTargetConfig;

import java.io.IOException;
import java.net.URI;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.PublicKey;
import java.time.Duration;
import java.util.ArrayList;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Objects;
import java.util.Optional;
import java.util.Set;

/**
 * Configuration for {@link HandshakeServer}.
 * Defaults strictly to loopback {@code 127.0.0.1} binding (FR-3.19a), vendor-neutral {@code none} CDN signer,
 * {@code admin_ui_enabled = false}, and {@code trust_proxy_headers = false}.
 */
public record ServerConfig(
        String bindHost,
        int port,
        Path dataDir,
        List<TrustedKey> trustedKeys,
        String expectedChannel,
        Set<String> trustedProxies,
        int globalRateLimitPerMinute,
        int authMaxFailedAttempts,
        Duration authLockoutDuration,
        CdnSignerConfig cdnSignerConfig,
        boolean adminUiEnabled,
        String adminBindHost,
        int adminBindPort,
        boolean trustProxyHeaders,
        List<String> trustedProxyCidrs,
        boolean playerTrustProxyHeaders,
        Path bootstrapFilePath,
        UpstreamConfig upstream,
        boolean emitPreviousRelease,
        long releaseGraceWindowSeconds,
        int authSignPathsPerMinute,
        List<String> adminAllowedHosts,
        boolean trustCfConnectingIp,
        int maxPublishBodyBytes,
        ServerMode mode,
        Path staticPackDir,
        URI publicBaseUrl,
        Path keyAStorePath,
        Path updaterModJarPath,
        List<StatusTargetConfig> statusTargets,
        int statusCacheTtlSeconds
) {
    public static final String DEFAULT_BIND_HOST = "127.0.0.1";
    public static final int DEFAULT_PORT = 8080;
    public static final String DEFAULT_STANDALONE_BIND_HOST = "0.0.0.0";
    public static final int DEFAULT_STANDALONE_PORT = 8765;
    public static final String DEFAULT_ADMIN_BIND_HOST = "127.0.0.1";
    public static final int DEFAULT_ADMIN_BIND_PORT = 8766;
    public static final int DEFAULT_GLOBAL_RATE_LIMIT_PER_MINUTE = 120;
    public static final int DEFAULT_AUTH_MAX_FAILED_ATTEMPTS = 5;
    public static final Duration DEFAULT_AUTH_LOCKOUT_DURATION = Duration.ofSeconds(60);
    public static final boolean DEFAULT_EMIT_PREVIOUS_RELEASE = false;
    public static final long DEFAULT_RELEASE_GRACE_WINDOW_SECONDS = 600L;
    public static final int DEFAULT_AUTH_SIGN_PATHS_PER_MINUTE = 6_000;
    public static final int DEFAULT_MAX_PUBLISH_BODY_BYTES = 1024 * 1024;
    public static final int MIN_MAX_PUBLISH_BODY_BYTES = 64 * 1024;
    public static final int MAX_MAX_PUBLISH_BODY_BYTES = 16 * 1024 * 1024;

    /**
     * Backward-compatible 29-arg constructor defaulting {@code statusTargets} to empty and TTL to 20s.
     */
    public ServerConfig(
            String bindHost,
            int port,
            Path dataDir,
            List<TrustedKey> trustedKeys,
            String expectedChannel,
            Set<String> trustedProxies,
            int globalRateLimitPerMinute,
            int authMaxFailedAttempts,
            Duration authLockoutDuration,
            CdnSignerConfig cdnSignerConfig,
            boolean adminUiEnabled,
            String adminBindHost,
            int adminBindPort,
            boolean trustProxyHeaders,
            List<String> trustedProxyCidrs,
            boolean playerTrustProxyHeaders,
            Path bootstrapFilePath,
            UpstreamConfig upstream,
            boolean emitPreviousRelease,
            long releaseGraceWindowSeconds,
            int authSignPathsPerMinute,
            List<String> adminAllowedHosts,
            boolean trustCfConnectingIp,
            int maxPublishBodyBytes,
            ServerMode mode,
            Path staticPackDir,
            URI publicBaseUrl,
            Path keyAStorePath,
            Path updaterModJarPath
    ) {
        this(
                bindHost, port, dataDir, trustedKeys, expectedChannel, trustedProxies,
                globalRateLimitPerMinute, authMaxFailedAttempts, authLockoutDuration, cdnSignerConfig,
                adminUiEnabled, adminBindHost, adminBindPort, trustProxyHeaders, trustedProxyCidrs,
                playerTrustProxyHeaders, bootstrapFilePath, upstream,
                emitPreviousRelease, releaseGraceWindowSeconds,
                authSignPathsPerMinute, adminAllowedHosts, trustCfConnectingIp,
                maxPublishBodyBytes, mode, staticPackDir, publicBaseUrl, keyAStorePath, updaterModJarPath,
                List.of(), ServerStatusProxyService.DEFAULT_CACHE_TTL_SECONDS
        );
    }

    /**
     * Backward-compatible 28-arg constructor defaulting {@code updaterModJarPath} to {@code null}.
     */
    public ServerConfig(
            String bindHost,
            int port,
            Path dataDir,
            List<TrustedKey> trustedKeys,
            String expectedChannel,
            Set<String> trustedProxies,
            int globalRateLimitPerMinute,
            int authMaxFailedAttempts,
            Duration authLockoutDuration,
            CdnSignerConfig cdnSignerConfig,
            boolean adminUiEnabled,
            String adminBindHost,
            int adminBindPort,
            boolean trustProxyHeaders,
            List<String> trustedProxyCidrs,
            boolean playerTrustProxyHeaders,
            Path bootstrapFilePath,
            UpstreamConfig upstream,
            boolean emitPreviousRelease,
            long releaseGraceWindowSeconds,
            int authSignPathsPerMinute,
            List<String> adminAllowedHosts,
            boolean trustCfConnectingIp,
            int maxPublishBodyBytes,
            ServerMode mode,
            Path staticPackDir,
            URI publicBaseUrl,
            Path keyAStorePath
    ) {
        this(
                bindHost, port, dataDir, trustedKeys, expectedChannel, trustedProxies,
                globalRateLimitPerMinute, authMaxFailedAttempts, authLockoutDuration, cdnSignerConfig,
                adminUiEnabled, adminBindHost, adminBindPort, trustProxyHeaders, trustedProxyCidrs,
                playerTrustProxyHeaders, bootstrapFilePath, upstream,
                emitPreviousRelease, releaseGraceWindowSeconds,
                authSignPathsPerMinute, adminAllowedHosts, trustCfConnectingIp,
                maxPublishBodyBytes, mode, staticPackDir, publicBaseUrl, keyAStorePath, null
        );
    }

    /**
     * Backward-compatible 24-arg constructor defaulting to {@link ServerMode#PRODUCTION} with no standalone fields.
     */
    public ServerConfig(
            String bindHost,
            int port,
            Path dataDir,
            List<TrustedKey> trustedKeys,
            String expectedChannel,
            Set<String> trustedProxies,
            int globalRateLimitPerMinute,
            int authMaxFailedAttempts,
            Duration authLockoutDuration,
            CdnSignerConfig cdnSignerConfig,
            boolean adminUiEnabled,
            String adminBindHost,
            int adminBindPort,
            boolean trustProxyHeaders,
            List<String> trustedProxyCidrs,
            boolean playerTrustProxyHeaders,
            Path bootstrapFilePath,
            UpstreamConfig upstream,
            boolean emitPreviousRelease,
            long releaseGraceWindowSeconds,
            int authSignPathsPerMinute,
            List<String> adminAllowedHosts,
            boolean trustCfConnectingIp,
            int maxPublishBodyBytes
    ) {
        this(
                bindHost, port, dataDir, trustedKeys, expectedChannel, trustedProxies,
                globalRateLimitPerMinute, authMaxFailedAttempts, authLockoutDuration, cdnSignerConfig,
                adminUiEnabled, adminBindHost, adminBindPort, trustProxyHeaders, trustedProxyCidrs,
                playerTrustProxyHeaders, bootstrapFilePath, upstream,
                emitPreviousRelease, releaseGraceWindowSeconds,
                authSignPathsPerMinute, adminAllowedHosts, trustCfConnectingIp,
                maxPublishBodyBytes,
                ServerMode.PRODUCTION, null, null, null
        );
    }

    /**
     * Backward-compatible 23-arg constructor defaulting {@code maxPublishBodyBytes} to 1 MiB.
     */
    public ServerConfig(
            String bindHost,
            int port,
            Path dataDir,
            List<TrustedKey> trustedKeys,
            String expectedChannel,
            Set<String> trustedProxies,
            int globalRateLimitPerMinute,
            int authMaxFailedAttempts,
            Duration authLockoutDuration,
            CdnSignerConfig cdnSignerConfig,
            boolean adminUiEnabled,
            String adminBindHost,
            int adminBindPort,
            boolean trustProxyHeaders,
            List<String> trustedProxyCidrs,
            boolean playerTrustProxyHeaders,
            Path bootstrapFilePath,
            UpstreamConfig upstream,
            boolean emitPreviousRelease,
            long releaseGraceWindowSeconds,
            int authSignPathsPerMinute,
            List<String> adminAllowedHosts,
            boolean trustCfConnectingIp
    ) {
        this(
                bindHost, port, dataDir, trustedKeys, expectedChannel, trustedProxies,
                globalRateLimitPerMinute, authMaxFailedAttempts, authLockoutDuration, cdnSignerConfig,
                adminUiEnabled, adminBindHost, adminBindPort, trustProxyHeaders, trustedProxyCidrs,
                playerTrustProxyHeaders, bootstrapFilePath, upstream,
                emitPreviousRelease, releaseGraceWindowSeconds,
                authSignPathsPerMinute, adminAllowedHosts, trustCfConnectingIp,
                DEFAULT_MAX_PUBLISH_BODY_BYTES
        );
    }

    /**
     * Backward-compatible 18-arg constructor with Batch 4 defaults.
     */
    public ServerConfig(
            String bindHost,
            int port,
            Path dataDir,
            List<TrustedKey> trustedKeys,
            String expectedChannel,
            Set<String> trustedProxies,
            int globalRateLimitPerMinute,
            int authMaxFailedAttempts,
            Duration authLockoutDuration,
            CdnSignerConfig cdnSignerConfig,
            boolean adminUiEnabled,
            String adminBindHost,
            int adminBindPort,
            boolean trustProxyHeaders,
            List<String> trustedProxyCidrs,
            boolean playerTrustProxyHeaders,
            Path bootstrapFilePath,
            UpstreamConfig upstream
    ) {
        this(
                bindHost, port, dataDir, trustedKeys, expectedChannel, trustedProxies,
                globalRateLimitPerMinute, authMaxFailedAttempts, authLockoutDuration, cdnSignerConfig,
                adminUiEnabled, adminBindHost, adminBindPort, trustProxyHeaders, trustedProxyCidrs,
                playerTrustProxyHeaders, bootstrapFilePath, upstream,
                DEFAULT_EMIT_PREVIOUS_RELEASE, DEFAULT_RELEASE_GRACE_WINDOW_SECONDS,
                DEFAULT_AUTH_SIGN_PATHS_PER_MINUTE, List.of(), false
        );
    }

    /**
     * Backward-compatible 17-arg constructor with {@code upstream = null}.
     */
    public ServerConfig(
            String bindHost,
            int port,
            Path dataDir,
            List<TrustedKey> trustedKeys,
            String expectedChannel,
            Set<String> trustedProxies,
            int globalRateLimitPerMinute,
            int authMaxFailedAttempts,
            Duration authLockoutDuration,
            CdnSignerConfig cdnSignerConfig,
            boolean adminUiEnabled,
            String adminBindHost,
            int adminBindPort,
            boolean trustProxyHeaders,
            List<String> trustedProxyCidrs,
            boolean playerTrustProxyHeaders,
            Path bootstrapFilePath
    ) {
        this(
                bindHost,
                port,
                dataDir,
                trustedKeys,
                expectedChannel,
                trustedProxies,
                globalRateLimitPerMinute,
                authMaxFailedAttempts,
                authLockoutDuration,
                cdnSignerConfig,
                adminUiEnabled,
                adminBindHost,
                adminBindPort,
                trustProxyHeaders,
                trustedProxyCidrs,
                playerTrustProxyHeaders,
                bootstrapFilePath,
                null
        );
    }

    /**
     * Backward-compatible 16-arg constructor with {@code bootstrapFilePath = null, upstream = null}.
     */
    public ServerConfig(
            String bindHost,
            int port,
            Path dataDir,
            List<TrustedKey> trustedKeys,
            String expectedChannel,
            Set<String> trustedProxies,
            int globalRateLimitPerMinute,
            int authMaxFailedAttempts,
            Duration authLockoutDuration,
            CdnSignerConfig cdnSignerConfig,
            boolean adminUiEnabled,
            String adminBindHost,
            int adminBindPort,
            boolean trustProxyHeaders,
            List<String> trustedProxyCidrs,
            boolean playerTrustProxyHeaders
    ) {
        this(
                bindHost,
                port,
                dataDir,
                trustedKeys,
                expectedChannel,
                trustedProxies,
                globalRateLimitPerMinute,
                authMaxFailedAttempts,
                authLockoutDuration,
                cdnSignerConfig,
                adminUiEnabled,
                adminBindHost,
                adminBindPort,
                trustProxyHeaders,
                trustedProxyCidrs,
                playerTrustProxyHeaders,
                null,
                null
        );
    }

    /**
     * Backward-compatible 10-arg constructor (admin UI disabled, legacy trustedProxies active for player port).
     */
    public ServerConfig(
            String bindHost,
            int port,
            Path dataDir,
            List<TrustedKey> trustedKeys,
            String expectedChannel,
            Set<String> trustedProxies,
            int globalRateLimitPerMinute,
            int authMaxFailedAttempts,
            Duration authLockoutDuration,
            CdnSignerConfig cdnSignerConfig
    ) {
        this(
                bindHost,
                port,
                dataDir,
                trustedKeys,
                expectedChannel,
                trustedProxies,
                globalRateLimitPerMinute,
                authMaxFailedAttempts,
                authLockoutDuration,
                cdnSignerConfig,
                false,
                DEFAULT_ADMIN_BIND_HOST,
                DEFAULT_ADMIN_BIND_PORT,
                false,
                ClientIpResolver.DEFAULT_TRUSTED_PROXY_CIDRS,
                true,
                null
        );
    }

    public ServerConfig {
        mode = mode != null ? mode : ServerMode.PRODUCTION;
        String defaultHost = mode == ServerMode.STANDALONE ? DEFAULT_STANDALONE_BIND_HOST : DEFAULT_BIND_HOST;
        bindHost = (bindHost == null || bindHost.isBlank()) ? defaultHost : bindHost.trim();
        if (port < 0 || port > 65535) {
            throw new IllegalArgumentException("port must be in [0, 65535], got " + port);
        }
        Objects.requireNonNull(dataDir, "dataDir");
        dataDir = dataDir.toAbsolutePath().normalize();
        trustedKeys = List.copyOf(Objects.requireNonNull(trustedKeys, "trustedKeys"));
        if (trustedKeys.isEmpty() && mode != ServerMode.STANDALONE) {
            throw new IllegalArgumentException("trustedKeys (Key A public keys) must not be empty");
        }
        expectedChannel = (expectedChannel == null || expectedChannel.isBlank()) ? null : expectedChannel.trim();
        trustedProxies = trustedProxies == null
                ? ClientIpResolver.DEFAULT_TRUSTED_PROXIES
                : Set.copyOf(trustedProxies);
        if (globalRateLimitPerMinute <= 0) {
            globalRateLimitPerMinute = DEFAULT_GLOBAL_RATE_LIMIT_PER_MINUTE;
        }
        if (authMaxFailedAttempts <= 0) {
            authMaxFailedAttempts = DEFAULT_AUTH_MAX_FAILED_ATTEMPTS;
        }
        if (authLockoutDuration == null || authLockoutDuration.isNegative() || authLockoutDuration.isZero()) {
            authLockoutDuration = DEFAULT_AUTH_LOCKOUT_DURATION;
        }
        cdnSignerConfig = cdnSignerConfig != null ? cdnSignerConfig : CdnSignerConfig.none();
        adminBindHost = (adminBindHost == null || adminBindHost.isBlank()) ? DEFAULT_ADMIN_BIND_HOST : adminBindHost.trim();
        if (adminBindPort < 0 || adminBindPort > 65535) {
            throw new IllegalArgumentException("adminBindPort must be in [0, 65535], got " + adminBindPort);
        }
        List<String> cidrs = (trustedProxyCidrs == null || trustedProxyCidrs.isEmpty())
                ? ClientIpResolver.DEFAULT_TRUSTED_PROXY_CIDRS
                : List.copyOf(trustedProxyCidrs);
        for (String c : cidrs) {
            ClientIpResolver.validateCidr(c);
        }
        trustedProxyCidrs = cidrs;
        bootstrapFilePath = bootstrapFilePath != null ? bootstrapFilePath.toAbsolutePath().normalize() : null;
        if (releaseGraceWindowSeconds <= 0L) {
            releaseGraceWindowSeconds = DEFAULT_RELEASE_GRACE_WINDOW_SECONDS;
        }
        if (authSignPathsPerMinute <= 0) {
            authSignPathsPerMinute = DEFAULT_AUTH_SIGN_PATHS_PER_MINUTE;
        }
        if (adminAllowedHosts == null || adminAllowedHosts.isEmpty()) {
            adminAllowedHosts = List.of();
        } else {
            List<String> normalizedAdminHosts = new ArrayList<>();
            for (String h : adminAllowedHosts) {
                if (h != null && !h.isBlank()) {
                    normalizedAdminHosts.add(h.trim().toLowerCase(Locale.ROOT));
                }
            }
            adminAllowedHosts = List.copyOf(normalizedAdminHosts);
        }
        if (maxPublishBodyBytes < MIN_MAX_PUBLISH_BODY_BYTES || maxPublishBodyBytes > MAX_MAX_PUBLISH_BODY_BYTES) {
            throw new IllegalArgumentException(
                    "max_publish_body_bytes must be in [" + MIN_MAX_PUBLISH_BODY_BYTES
                            + ", " + MAX_MAX_PUBLISH_BODY_BYTES + "], got " + maxPublishBodyBytes
            );
        }

        staticPackDir = staticPackDir != null ? staticPackDir.toAbsolutePath().normalize() : null;
        keyAStorePath = keyAStorePath != null ? keyAStorePath.toAbsolutePath().normalize() : null;
        updaterModJarPath = updaterModJarPath != null ? updaterModJarPath.toAbsolutePath().normalize() : null;
        publicBaseUrl = normalizePublicBaseUrl(publicBaseUrl);

        if (mode == ServerMode.PRODUCTION) {
            if (keyAStorePath != null) {
                throw new IllegalArgumentException(
                        "Security violation: key_a_store_path is strictly forbidden in production mode (Key A must remain offline)"
                );
            }
            if (staticPackDir != null) {
                throw new IllegalArgumentException(
                        "static_pack_dir is only supported in standalone mode (set \"mode\": \"standalone\")"
                );
            }
        } else {
            // Standalone physical isolation red line: admin panel & /api/* MUST stay locked to loopback
            if (!isLoopbackBindHost(adminBindHost)) {
                throw new IllegalArgumentException(
                        "Security violation: standalone mode requires admin_bind_host to be a loopback address (127.0.0.1 / ::1 / localhost), got '"
                                + adminBindHost + "'"
                );
            }
        }

        assertNoDirectoryOverlap(dataDir, staticPackDir, keyAStorePath);
        statusTargets = List.copyOf(Objects.requireNonNullElse(statusTargets, List.of()));
        statusCacheTtlSeconds = ServerStatusProxyService.clampTtlSeconds(statusCacheTtlSeconds);
    }

    public boolean isStandalone() {
        return mode == ServerMode.STANDALONE;
    }

    public boolean isPlaintextStandalone() {
        return mode == ServerMode.STANDALONE
                && (publicBaseUrl == null || "http".equalsIgnoreCase(publicBaseUrl.getScheme()));
    }

    public Optional<URI> effectivePackBaseUrl() {
        if (publicBaseUrl == null) {
            return Optional.empty();
        }
        return Optional.of(URI.create(publicBaseUrl.toASCIIString() + "/pack"));
    }

    public Optional<String> effectiveBootstrapUri(PublicKey keyA) {
        if (publicBaseUrl == null || keyA == null) {
            return Optional.empty();
        }
        String host = publicBaseUrl.getHost();
        int effectivePort = publicBaseUrl.getPort();
        if ("http".equalsIgnoreCase(publicBaseUrl.getScheme())) {
            return Optional.of(ChiffonUriResolver.buildSignedHttpUri(host, effectivePort, null, keyA));
        }
        return Optional.of(ChiffonUriResolver.buildUri(host, effectivePort, null, keyA));
    }

    public static boolean isLoopbackBindHost(String host) {
        if (host == null || host.isBlank()) {
            return false;
        }
        String lower = host.trim().toLowerCase(Locale.ROOT);
        return "127.0.0.1".equals(lower)
                || "localhost".equals(lower)
                || "::1".equals(lower)
                || "[::1]".equals(lower)
                || "0:0:0:0:0:0:0:1".equals(lower);
    }

    /**
     * Hard directory-overlap guard (does not rely on filename blacklists):
     * <ul>
     *   <li>{@code static_pack_dir} and {@code data_dir} MUST NOT be equal or nested inside each other</li>
     *   <li>{@code key_a_store_path} MUST NOT reside inside {@code static_pack_dir}</li>
     * </ul>
     */
    public static void assertNoDirectoryOverlap(Path dataDir, Path staticPackDir, Path keyAStorePath) {
        if (staticPackDir == null) {
            return;
        }
        Path normData = dataDir.toAbsolutePath().normalize();
        Path normStatic = staticPackDir.toAbsolutePath().normalize();
        if (normStatic.equals(normData) || normStatic.startsWith(normData) || normData.startsWith(normStatic)) {
            throw new IllegalArgumentException(
                    "Security violation: static_pack_dir (" + normStatic
                            + ") and data_dir (" + normData + ") must not be equal or nested inside each other"
            );
        }
        if (keyAStorePath != null) {
            Path normKeyA = keyAStorePath.toAbsolutePath().normalize();
            if (normKeyA.equals(normStatic) || normKeyA.startsWith(normStatic)) {
                throw new IllegalArgumentException(
                        "Security violation: key_a_store_path (" + normKeyA
                                + ") must NEVER be located inside static_pack_dir (" + normStatic + ")"
                );
            }
        }
    }

    private static URI normalizePublicBaseUrl(URI raw) {
        if (raw == null) {
            return null;
        }
        String text = raw.toASCIIString().trim();
        while (text.endsWith("/") && text.length() > "http://a".length()) {
            text = text.substring(0, text.length() - 1);
        }
        URI validated = HostPolicy.validateUrlStructure(text);
        if (validated.getRawQuery() != null || validated.getRawFragment() != null) {
            throw new IllegalArgumentException("public_base_url must not contain query parameters or fragment: " + text);
        }
        return validated;
    }

    public TrustedKeyRing trustedKeyRing() {
        return new TrustedKeyRing(trustedKeys);
    }

    public static ServerConfig loadJson(Path configFile) throws IOException {
        Objects.requireNonNull(configFile, "configFile");
        byte[] raw = Files.readAllBytes(configFile);
        if (raw.length >= 3
                && (raw[0] & 0xFF) == 0xEF
                && (raw[1] & 0xFF) == 0xBB
                && (raw[2] & 0xFF) == 0xBF) {
            byte[] stripped = new byte[raw.length - 3];
            System.arraycopy(raw, 3, stripped, 0, stripped.length);
            raw = stripped;
        }
        JsonValue.JsonObject root = StrictJsonParser.parseObject(raw);
        Path baseDir = configFile.toAbsolutePath().normalize().getParent();

        ServerMode mode = ServerMode.parse(optString(root, "mode", ServerMode.PRODUCTION.jsonValue()));
        String defaultBindHost = mode == ServerMode.STANDALONE ? DEFAULT_STANDALONE_BIND_HOST : DEFAULT_BIND_HOST;
        int defaultPort = mode == ServerMode.STANDALONE ? DEFAULT_STANDALONE_PORT : DEFAULT_PORT;
        String bindHost = optString(root, "bind_host", defaultBindHost);
        int port = (int) optLong(root, "port", defaultPort);
        String dataDirRaw = optString(root, "data_dir", "./server-data");
        Path dataDir = Path.of(dataDirRaw);
        if (!dataDir.isAbsolute() && baseDir != null) {
            dataDir = baseDir.resolve(dataDir).normalize();
        }
        String channel = optString(root, "channel", null);

        JsonValue tkVal = root.get("trusted_keys");
        List<TrustedKey> keys = new ArrayList<>();
        if (tkVal == null || tkVal instanceof JsonValue.JsonNull) {
            if (mode != ServerMode.STANDALONE) {
                throw new IllegalArgumentException("Server config requires non-empty 'trusted_keys' array");
            }
        } else if (tkVal instanceof JsonValue.JsonArray tkArr) {
            if (tkArr.isEmpty() && mode != ServerMode.STANDALONE) {
                throw new IllegalArgumentException("Server config requires non-empty 'trusted_keys' array");
            }
            for (int i = 0; i < tkArr.size(); i++) {
                if (!(tkArr.get(i) instanceof JsonValue.JsonObject obj)) {
                    throw new IllegalArgumentException("trusted_keys[" + i + "] must be an object");
                }
                String keyId = requireString(obj, "key_id");
                String pubRaw = requireString(obj, "public_key");
                PublicKey pub = Ed25519Keys.decodePublicKeyBase64(pubRaw);
                keys.add(TrustedKey.of(keyId, pub));
            }
        } else {
            throw new IllegalArgumentException("Server config requires 'trusted_keys' to be an array");
        }

        boolean hasLegacyProxies = root.get("trusted_proxies") instanceof JsonValue.JsonArray;
        Set<String> proxies = ClientIpResolver.DEFAULT_TRUSTED_PROXIES;
        if (root.get("trusted_proxies") instanceof JsonValue.JsonArray proxyArr) {
            Set<String> custom = new LinkedHashSet<>();
            for (int i = 0; i < proxyArr.size(); i++) {
                if (proxyArr.get(i) instanceof JsonValue.JsonString s && !s.value().isBlank()) {
                    custom.add(s.value().trim());
                }
            }
            proxies = custom;
        }

        boolean hasExplicitTrustProxy = root.get("trust_proxy_headers") instanceof JsonValue.JsonBoolean;
        boolean trustProxyHeaders = optBoolean(root, "trust_proxy_headers", false);
        boolean playerTrustProxyHeaders = hasExplicitTrustProxy ? trustProxyHeaders : hasLegacyProxies;

        List<String> proxyCidrs = ClientIpResolver.DEFAULT_TRUSTED_PROXY_CIDRS;
        if (root.get("trusted_proxy_cidrs") instanceof JsonValue.JsonArray cidrArr) {
            List<String> customCidrs = new ArrayList<>(cidrArr.size());
            for (int i = 0; i < cidrArr.size(); i++) {
                if (cidrArr.get(i) instanceof JsonValue.JsonString s && !s.value().isBlank()) {
                    customCidrs.add(s.value().trim());
                }
            }
            if (!customCidrs.isEmpty()) {
                proxyCidrs = customCidrs;
            }
        } else if (hasLegacyProxies && !proxies.isEmpty()) {
            proxyCidrs = List.copyOf(proxies);
        }

        boolean adminUiEnabled = optBoolean(root, "admin_ui_enabled", false);
        String adminBindHost = optString(root, "admin_bind_host", DEFAULT_ADMIN_BIND_HOST);
        int adminBindPort = (int) optLong(root, "admin_bind_port", DEFAULT_ADMIN_BIND_PORT);

        int globalLimit = (int) optLong(root, "global_rate_limit_per_minute", DEFAULT_GLOBAL_RATE_LIMIT_PER_MINUTE);
        int authMaxFail = (int) optLong(root, "auth_max_failed_attempts", DEFAULT_AUTH_MAX_FAILED_ATTEMPTS);
        long lockoutSec = optLong(root, "auth_lockout_seconds", DEFAULT_AUTH_LOCKOUT_DURATION.toSeconds());

        CdnSignerConfig cdnCfg = CdnSignerConfig.none();
        if (root.get("cdn_signer") instanceof JsonValue.JsonObject cdnObj) {
            cdnCfg = CdnSignerConfig.fromJson(cdnObj);
        }

        Path bootstrapFilePath = null;
        String bootstrapRaw = optString(root, "bootstrap_file_path", null);
        if (bootstrapRaw != null && !bootstrapRaw.isBlank()) {
            Path p = Path.of(bootstrapRaw.trim());
            if (!p.isAbsolute() && baseDir != null) {
                p = baseDir.resolve(p);
            }
            bootstrapFilePath = p.toAbsolutePath().normalize();
        }

        UpstreamConfig upstream = null;
        if (root.get("upstream") instanceof JsonValue.JsonObject upObj) {
            upstream = UpstreamConfig.fromJson(upObj, keys);
        }

        boolean emitPreviousRelease = optBoolean(root, "emit_previous_release", DEFAULT_EMIT_PREVIOUS_RELEASE);
        long releaseGraceWindowSec = optLong(root, "release_grace_window_seconds", DEFAULT_RELEASE_GRACE_WINDOW_SECONDS);
        int authSignPathsPerMin = (int) optLong(root, "auth_sign_paths_per_minute", DEFAULT_AUTH_SIGN_PATHS_PER_MINUTE);
        List<String> adminAllowedHosts = new ArrayList<>();
        if (root.get("admin_allowed_hosts") instanceof JsonValue.JsonArray ahArr) {
            for (int i = 0; i < ahArr.size(); i++) {
                if (ahArr.get(i) instanceof JsonValue.JsonString s && !s.value().isBlank()) {
                    adminAllowedHosts.add(s.value().trim());
                }
            }
        }
        boolean trustCfConnectingIp = optBoolean(root, "trust_cf_connecting_ip", false);
        int maxPublishBodyBytes = DEFAULT_MAX_PUBLISH_BODY_BYTES;
        JsonValue maxPubVal = root.get("max_publish_body_bytes");
        if (maxPubVal != null && !(maxPubVal instanceof JsonValue.JsonNull)) {
            if (!(maxPubVal instanceof JsonValue.JsonNumber n) || !n.isInteger()) {
                throw new IllegalArgumentException(
                        "Field 'max_publish_body_bytes' must be an integer in ["
                                + MIN_MAX_PUBLISH_BODY_BYTES + ", " + MAX_MAX_PUBLISH_BODY_BYTES + "]"
                );
            }
            try {
                maxPublishBodyBytes = n.asIntExact();
            } catch (NumberFormatException e) {
                throw new IllegalArgumentException(
                        "Field 'max_publish_body_bytes' out of range ["
                                + MIN_MAX_PUBLISH_BODY_BYTES + ", " + MAX_MAX_PUBLISH_BODY_BYTES + "]"
                );
            }
        }

        Path staticPackDir = null;
        String staticPackRaw = optString(root, "static_pack_dir", null);
        if (staticPackRaw != null && !staticPackRaw.isBlank()) {
            Path p = Path.of(staticPackRaw.trim());
            if (!p.isAbsolute() && baseDir != null) {
                p = baseDir.resolve(p);
            }
            staticPackDir = p.toAbsolutePath().normalize();
        }

        URI publicBaseUrl = null;
        String publicBaseRaw = optString(root, "public_base_url", null);
        if (publicBaseRaw != null && !publicBaseRaw.isBlank()) {
            publicBaseUrl = URI.create(publicBaseRaw.trim());
        }

        Path keyAStorePath = null;
        String keyAStoreRaw = optString(root, "key_a_store_path", null);
        if (keyAStoreRaw != null && !keyAStoreRaw.isBlank()) {
            Path p = Path.of(keyAStoreRaw.trim());
            if (!p.isAbsolute() && baseDir != null) {
                p = baseDir.resolve(p);
            }
            keyAStorePath = p.toAbsolutePath().normalize();
        }

        Path updaterModJarPath = null;
        String updaterModRaw = optString(root, "updater_mod_jar_path", null);
        if (updaterModRaw != null && !updaterModRaw.isBlank()) {
            Path p = Path.of(updaterModRaw.trim());
            if (!p.isAbsolute() && baseDir != null) {
                p = baseDir.resolve(p);
            }
            updaterModJarPath = p.toAbsolutePath().normalize();
        }

        List<StatusTargetConfig> statusTargets = new ArrayList<>();
        if (root.get("status_targets") instanceof JsonValue.JsonArray stArr) {
            Set<String> seenIds = new LinkedHashSet<>();
            for (int i = 0; i < stArr.size(); i++) {
                StatusTargetConfig t = StatusTargetConfig.fromJson(stArr.get(i), "status_targets[" + i + "]");
                if (!seenIds.add(t.id())) {
                    throw new IllegalArgumentException("Duplicate status_targets id: '" + t.id() + "'");
                }
                statusTargets.add(t);
            }
        }
        int statusCacheTtlSeconds = ServerStatusProxyService.clampTtlSeconds(
                (int) optLong(root, "status_cache_ttl_seconds", ServerStatusProxyService.DEFAULT_CACHE_TTL_SECONDS)
        );

        return new ServerConfig(
                bindHost,
                port,
                dataDir,
                keys,
                channel,
                proxies,
                globalLimit,
                authMaxFail,
                Duration.ofSeconds(lockoutSec),
                cdnCfg,
                adminUiEnabled,
                adminBindHost,
                adminBindPort,
                trustProxyHeaders,
                proxyCidrs,
                playerTrustProxyHeaders,
                bootstrapFilePath,
                upstream,
                emitPreviousRelease,
                releaseGraceWindowSec,
                authSignPathsPerMin,
                adminAllowedHosts,
                trustCfConnectingIp,
                maxPublishBodyBytes,
                mode,
                staticPackDir,
                publicBaseUrl,
                keyAStorePath,
                updaterModJarPath,
                statusTargets,
                statusCacheTtlSeconds
        );
    }

    public static Builder builder(Path dataDir, List<TrustedKey> trustedKeys) {
        return new Builder(dataDir, trustedKeys);
    }

    public static final class Builder {
        private String bindHost = DEFAULT_BIND_HOST;
        private boolean bindHostSet = false;
        private int port = DEFAULT_PORT;
        private boolean portSet = false;
        private final Path dataDir;
        private final List<TrustedKey> trustedKeys;
        private String expectedChannel;
        private Set<String> trustedProxies = ClientIpResolver.DEFAULT_TRUSTED_PROXIES;
        private int globalRateLimitPerMinute = DEFAULT_GLOBAL_RATE_LIMIT_PER_MINUTE;
        private int authMaxFailedAttempts = DEFAULT_AUTH_MAX_FAILED_ATTEMPTS;
        private Duration authLockoutDuration = DEFAULT_AUTH_LOCKOUT_DURATION;
        private CdnSignerConfig cdnSignerConfig = CdnSignerConfig.none();
        private boolean adminUiEnabled = false;
        private String adminBindHost = DEFAULT_ADMIN_BIND_HOST;
        private int adminBindPort = DEFAULT_ADMIN_BIND_PORT;
        private boolean trustProxyHeaders = false;
        private boolean explicitTrustProxySet = false;
        private boolean legacyProxiesSet = false;
        private boolean explicitCidrsSet = false;
        private List<String> trustedProxyCidrs = ClientIpResolver.DEFAULT_TRUSTED_PROXY_CIDRS;
        private Path bootstrapFilePath;
        private UpstreamConfig upstream;
        private boolean emitPreviousRelease = DEFAULT_EMIT_PREVIOUS_RELEASE;
        private long releaseGraceWindowSeconds = DEFAULT_RELEASE_GRACE_WINDOW_SECONDS;
        private int authSignPathsPerMinute = DEFAULT_AUTH_SIGN_PATHS_PER_MINUTE;
        private List<String> adminAllowedHosts = List.of();
        private boolean trustCfConnectingIp = false;
        private int maxPublishBodyBytes = DEFAULT_MAX_PUBLISH_BODY_BYTES;
        private ServerMode mode = ServerMode.PRODUCTION;
        private Path staticPackDir;
        private URI publicBaseUrl;
        private Path keyAStorePath;
        private Path updaterModJarPath;
        private List<StatusTargetConfig> statusTargets = List.of();
        private int statusCacheTtlSeconds = ServerStatusProxyService.DEFAULT_CACHE_TTL_SECONDS;

        private Builder(Path dataDir, List<TrustedKey> trustedKeys) {
            this.dataDir = Objects.requireNonNull(dataDir, "dataDir");
            this.trustedKeys = List.copyOf(Objects.requireNonNull(trustedKeys, "trustedKeys"));
        }

        public Builder bindHost(String bindHost) {
            this.bindHost = bindHost;
            this.bindHostSet = true;
            return this;
        }

        public Builder port(int port) {
            this.port = port;
            this.portSet = true;
            return this;
        }

        public Builder expectedChannel(String channel) {
            this.expectedChannel = channel;
            return this;
        }

        public Builder trustedProxies(Set<String> proxies) {
            this.trustedProxies = proxies;
            this.legacyProxiesSet = true;
            return this;
        }

        public Builder globalRateLimitPerMinute(int limit) {
            this.globalRateLimitPerMinute = limit;
            return this;
        }

        public Builder authMaxFailedAttempts(int maxAttempts) {
            this.authMaxFailedAttempts = maxAttempts;
            return this;
        }

        public Builder authLockoutDuration(Duration duration) {
            this.authLockoutDuration = duration;
            return this;
        }

        public Builder cdnSignerConfig(CdnSignerConfig cfg) {
            this.cdnSignerConfig = cfg;
            return this;
        }

        public Builder adminUiEnabled(boolean enabled) {
            this.adminUiEnabled = enabled;
            return this;
        }

        public Builder adminBindHost(String host) {
            this.adminBindHost = host;
            return this;
        }

        public Builder adminBindPort(int port) {
            this.adminBindPort = port;
            return this;
        }

        public Builder trustProxyHeaders(boolean trust) {
            this.trustProxyHeaders = trust;
            this.explicitTrustProxySet = true;
            return this;
        }

        public Builder trustedProxyCidrs(List<String> cidrs) {
            this.trustedProxyCidrs = cidrs;
            this.explicitCidrsSet = true;
            return this;
        }

        public Builder bootstrapFilePath(Path bootstrapFilePath) {
            this.bootstrapFilePath = bootstrapFilePath;
            return this;
        }

        public Builder upstream(UpstreamConfig upstream) {
            this.upstream = upstream;
            return this;
        }

        public Builder emitPreviousRelease(boolean emit) {
            this.emitPreviousRelease = emit;
            return this;
        }

        public Builder releaseGraceWindowSeconds(long seconds) {
            this.releaseGraceWindowSeconds = seconds;
            return this;
        }

        public Builder authSignPathsPerMinute(int maxPaths) {
            this.authSignPathsPerMinute = maxPaths;
            return this;
        }

        public Builder adminAllowedHosts(List<String> hosts) {
            this.adminAllowedHosts = hosts != null ? List.copyOf(hosts) : List.of();
            return this;
        }

        public Builder trustCfConnectingIp(boolean trust) {
            this.trustCfConnectingIp = trust;
            return this;
        }

        public Builder maxPublishBodyBytes(int maxBytes) {
            this.maxPublishBodyBytes = maxBytes;
            return this;
        }

        public Builder mode(ServerMode mode) {
            this.mode = mode != null ? mode : ServerMode.PRODUCTION;
            return this;
        }

        public Builder staticPackDir(Path staticPackDir) {
            this.staticPackDir = staticPackDir;
            return this;
        }

        public Builder publicBaseUrl(URI publicBaseUrl) {
            this.publicBaseUrl = publicBaseUrl;
            return this;
        }

        public Builder keyAStorePath(Path keyAStorePath) {
            this.keyAStorePath = keyAStorePath;
            return this;
        }

        public Builder updaterModJarPath(Path updaterModJarPath) {
            this.updaterModJarPath = updaterModJarPath;
            return this;
        }

        public Builder statusTargets(List<StatusTargetConfig> statusTargets) {
            this.statusTargets = statusTargets != null ? List.copyOf(statusTargets) : List.of();
            return this;
        }

        public Builder statusCacheTtlSeconds(int seconds) {
            this.statusCacheTtlSeconds = ServerStatusProxyService.clampTtlSeconds(seconds);
            return this;
        }

        public ServerConfig build() {
            String effectiveBindHost = bindHostSet
                    ? bindHost
                    : (mode == ServerMode.STANDALONE ? DEFAULT_STANDALONE_BIND_HOST : DEFAULT_BIND_HOST);
            int effectivePort = portSet
                    ? port
                    : (mode == ServerMode.STANDALONE ? DEFAULT_STANDALONE_PORT : DEFAULT_PORT);
            boolean playerTrust = explicitTrustProxySet ? trustProxyHeaders : legacyProxiesSet;
            List<String> effectiveCidrs;
            if (explicitCidrsSet && trustedProxyCidrs != null && !trustedProxyCidrs.isEmpty()) {
                effectiveCidrs = trustedProxyCidrs;
            } else if (legacyProxiesSet && trustedProxies != null && !trustedProxies.isEmpty()) {
                effectiveCidrs = List.copyOf(trustedProxies);
            } else {
                effectiveCidrs = ClientIpResolver.DEFAULT_TRUSTED_PROXY_CIDRS;
            }
            return new ServerConfig(
                    effectiveBindHost,
                    effectivePort,
                    dataDir,
                    trustedKeys,
                    expectedChannel,
                    trustedProxies,
                    globalRateLimitPerMinute,
                    authMaxFailedAttempts,
                    authLockoutDuration,
                    cdnSignerConfig,
                    adminUiEnabled,
                    adminBindHost,
                    adminBindPort,
                    trustProxyHeaders,
                    effectiveCidrs,
                    playerTrust,
                    bootstrapFilePath,
                    upstream,
                    emitPreviousRelease,
                    releaseGraceWindowSeconds,
                    authSignPathsPerMinute,
                    adminAllowedHosts,
                    trustCfConnectingIp,
                    maxPublishBodyBytes,
                    mode,
                    staticPackDir,
                    publicBaseUrl,
                    keyAStorePath,
                    updaterModJarPath,
                    statusTargets,
                    statusCacheTtlSeconds
            );
        }
    }

    private static String requireString(JsonValue.JsonObject obj, String key) {
        JsonValue val = obj.get(key);
        if (!(val instanceof JsonValue.JsonString s) || s.value().isBlank()) {
            throw new IllegalArgumentException("Missing required string field '" + key + "'");
        }
        return s.value();
    }

    private static String optString(JsonValue.JsonObject obj, String key, String fallback) {
        JsonValue val = obj.get(key);
        return (val instanceof JsonValue.JsonString s && !s.value().isBlank()) ? s.value() : fallback;
    }

    private static boolean optBoolean(JsonValue.JsonObject obj, String key, boolean fallback) {
        JsonValue val = obj.get(key);
        return (val instanceof JsonValue.JsonBoolean b) ? b.value() : fallback;
    }

    private static long optLong(JsonValue.JsonObject obj, String key, long fallback) {
        JsonValue val = obj.get(key);
        if (val instanceof JsonValue.JsonNumber n && n.isInteger()) {
            try {
                return n.asLongExact();
            } catch (NumberFormatException ignored) {
            }
        }
        return fallback;
    }
}
