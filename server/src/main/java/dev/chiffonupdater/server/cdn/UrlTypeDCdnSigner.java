package dev.chiffonupdater.server.cdn;

import dev.chiffonupdater.core.auth.PathAuthMaterial;

import java.time.Duration;
import java.time.Instant;
import java.util.LinkedHashMap;
import java.util.Locale;
import java.util.Map;
import java.util.Objects;
import java.util.Set;

/**
 * {@code url-type-d}: vendor-neutral Type-D URL timestamp authentication algorithm
 * ({@code <sign_param>=Digest(secret + path + time)} &amp; {@code <time_param>=<formattedTime>}).
 *
 * <p>All parameter names, hash algorithm ({@code MD5}/{@code SHA-256}), time format ({@code unix_hex}/{@code unix}),
 * payload concatenation order, and TTL are strictly configuration-driven.
 */
public final class UrlTypeDCdnSigner implements CdnSigner {
    private final String secret;
    private final CdnSignerConfig config;
    private final String signParam;
    private final String timeParam;
    private final String hashAlgorithm;
    private final String timeFormat;
    private final String payloadOrder;
    private final Duration ttl;
    private final Set<String> redactKeys;

    public UrlTypeDCdnSigner(String secret, CdnSignerConfig config) {
        this.secret = Objects.requireNonNull(secret, "secret");
        if (secret.isEmpty()) {
            throw new IllegalArgumentException("url-type-d secret must not be empty");
        }
        this.config = Objects.requireNonNull(config, "config");
        this.signParam = config.signParam() != null ? config.signParam() : "sign";
        this.timeParam = config.timeParam() != null ? config.timeParam() : "t";
        this.hashAlgorithm = UrlTypeACdnSigner.normalizeDigestAlgorithm(
                config.hashAlgorithm() != null ? config.hashAlgorithm() : "MD5"
        );
        this.timeFormat = config.timeFormat() != null ? config.timeFormat().toLowerCase(Locale.ROOT) : "unix_hex";
        this.payloadOrder = config.payloadOrder() != null ? config.payloadOrder().toLowerCase(Locale.ROOT) : "key_path_time";
        this.ttl = Duration.ofSeconds(config.ttlSeconds());
        this.redactKeys = Set.of(
                signParam.toLowerCase(Locale.ROOT),
                timeParam.toLowerCase(Locale.ROOT)
        );
    }

    @Override
    public String type() {
        return "url-type-d";
    }

    @Override
    public PathAuthMaterial sign(String normalizedFilesPath, Instant now) {
        Objects.requireNonNull(normalizedFilesPath, "normalizedFilesPath");
        Objects.requireNonNull(now, "now");
        String fullPath = config.applyPathPrefix(normalizedFilesPath);
        Instant targetTime = config.useExpiryTimestamp() ? now.plus(ttl) : now;
        String formattedTime = GenericHmacCdnSigner.formatTimestamp(targetTime, timeFormat);
        String payload = switch (payloadOrder) {
            case "key_path_time" -> secret + fullPath + formattedTime;
            case "path_time_key" -> fullPath + formattedTime + secret;
            case "path_key_time" -> fullPath + secret + formattedTime;
            default -> throw new IllegalArgumentException("Unsupported payload_order for url-type-d: " + payloadOrder);
        };
        String digestHex = UrlTypeACdnSigner.digestHex(hashAlgorithm, payload);

        Map<String, String> query = new LinkedHashMap<>();
        query.put(signParam, digestHex);
        query.put(timeParam, formattedTime);
        return new PathAuthMaterial(query, Map.of());
    }

    @Override
    public Set<String> redactKeys() {
        return redactKeys;
    }

    @Override
    public Duration ttl() {
        return ttl;
    }
}
