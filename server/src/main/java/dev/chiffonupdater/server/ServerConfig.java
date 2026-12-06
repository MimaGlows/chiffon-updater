package dev.chiffonupdater.server;

import dev.chiffonupdater.core.crypto.Ed25519Keys;
import dev.chiffonupdater.core.crypto.TrustedKey;
import dev.chiffonupdater.core.crypto.TrustedKeyRing;
import dev.chiffonupdater.core.json.JsonValue;
import dev.chiffonupdater.core.json.StrictJsonParser;
import dev.chiffonupdater.server.cdn.CdnSignerConfig;
import dev.chiffonupdater.server.security.ClientIpResolver;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.PublicKey;
import java.time.Duration;
import java.util.ArrayList;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Objects;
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
        int maxPublishBodyBytes
) {
    public static final String DEFAULT_BIND_HOST = "127.0.0.1";
    public static final int DEFAULT_PORT = 8080;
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
        bindHost = (bindHost == null || bindHost.isBlank()) ? DEFAULT_BIND_HOST : bindHost.trim();
        if (port < 0 || port > 65535) {
            throw new IllegalArgumentException("port must be in [0, 65535], got " + port);
        }
        Objects.requireNonNull(dataDir, "dataDir");
        dataDir = dataDir.toAbsolutePath().normalize();
        trustedKeys = List.copyOf(Objects.requireNonNull(trustedKeys, "trustedKeys"));
        if (trustedKeys.isEmpty()) {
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
                    normalizedAdminHosts.add(h.trim().toLowerCase(java.util.Locale.ROOT));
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

        String bindHost = optString(root, "bind_host", DEFAULT_BIND_HOST);
        int port = (int) optLong(root, "port", DEFAULT_PORT);
        String dataDirRaw = optString(root, "data_dir", "./server-data");
        Path dataDir = Path.of(dataDirRaw);
        if (!dataDir.isAbsolute() && baseDir != null) {
            dataDir = baseDir.resolve(dataDir).normalize();
        }
        String channel = optString(root, "channel", null);

        JsonValue tkVal = root.get("trusted_keys");
        if (!(tkVal instanceof JsonValue.JsonArray tkArr) || tkArr.isEmpty()) {
            throw new IllegalArgumentException("Server config requires non-empty 'trusted_keys' array");
        }
        List<TrustedKey> keys = new ArrayList<>(tkArr.size());
        for (int i = 0; i < tkArr.size(); i++) {
            if (!(tkArr.get(i) instanceof JsonValue.JsonObject obj)) {
                throw new IllegalArgumentException("trusted_keys[" + i + "] must be an object");
            }
            String keyId = requireString(obj, "key_id");
            String pubRaw = requireString(obj, "public_key");
            PublicKey pub = Ed25519Keys.decodePublicKeyBase64(pubRaw);
            keys.add(TrustedKey.of(keyId, pub));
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
                maxPublishBodyBytes
        );
    }

    public static Builder builder(Path dataDir, List<TrustedKey> trustedKeys) {
        return new Builder(dataDir, trustedKeys);
    }

    public static final class Builder {
        private String bindHost = DEFAULT_BIND_HOST;
        private int port = DEFAULT_PORT;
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

        private Builder(Path dataDir, List<TrustedKey> trustedKeys) {
            this.dataDir = Objects.requireNonNull(dataDir, "dataDir");
            this.trustedKeys = List.copyOf(Objects.requireNonNull(trustedKeys, "trustedKeys"));
        }

        public Builder bindHost(String bindHost) {
            this.bindHost = bindHost;
            return this;
        }

        public Builder port(int port) {
            this.port = port;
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

        public ServerConfig build() {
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
                    effectiveCidrs,
                    playerTrust,
                    bootstrapFilePath,
                    upstream,
                    emitPreviousRelease,
                    releaseGraceWindowSeconds,
                    authSignPathsPerMinute,
                    adminAllowedHosts,
                    trustCfConnectingIp,
                    maxPublishBodyBytes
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
