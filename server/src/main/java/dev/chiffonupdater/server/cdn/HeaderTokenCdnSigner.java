package dev.chiffonupdater.server.cdn;

import dev.chiffonupdater.core.auth.PathAuthMaterial;
import dev.chiffonupdater.core.crypto.HashUtil;

import java.time.Duration;
import java.time.Instant;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.Locale;
import java.util.Map;
import java.util.Objects;
import java.util.Set;

/**
 * {@code header-token}: issues short-lived HMAC-SHA256 custom HTTP headers for WAF or reverse-proxy rules.
 */
public final class HeaderTokenCdnSigner implements CdnSigner {
    private final String secret;
    private final CdnSignerConfig config;
    private final String headerName;
    private final String timeHeaderName;
    private final String timeFormat;
    private final String tokenFormat;
    private final Duration ttl;
    private final Set<String> redactKeys;

    public HeaderTokenCdnSigner(String secret, CdnSignerConfig config) {
        this.secret = Objects.requireNonNull(secret, "secret");
        if (secret.isEmpty()) {
            throw new IllegalArgumentException("header-token secret must not be empty");
        }
        this.config = Objects.requireNonNull(config, "config");
        this.headerName = config.headerName() != null ? config.headerName() : "X-Chiffon-Auth";
        this.timeHeaderName = config.timeHeaderName();
        this.timeFormat = config.timeFormat() != null ? config.timeFormat().toLowerCase(Locale.ROOT) : "unix";
        this.tokenFormat = config.tokenFormat() != null ? config.tokenFormat().toLowerCase(Locale.ROOT) : "hmac_v1";
        this.ttl = Duration.ofSeconds(config.ttlSeconds());

        Set<String> keys = new LinkedHashSet<>();
        keys.add(headerName.toLowerCase(Locale.ROOT));
        if (timeHeaderName != null) {
            keys.add(timeHeaderName.toLowerCase(Locale.ROOT));
        }
        this.redactKeys = Set.copyOf(keys);
    }

    @Override
    public String type() {
        return "header-token";
    }

    @Override
    public PathAuthMaterial sign(String normalizedFilesPath, Instant now) {
        Objects.requireNonNull(normalizedFilesPath, "normalizedFilesPath");
        Objects.requireNonNull(now, "now");
        String fullPath = config.applyPathPrefix(normalizedFilesPath);
        Instant targetTime = config.useExpiryTimestamp() ? now.plus(ttl) : now;
        String formattedTime = GenericHmacCdnSigner.formatTimestamp(targetTime, timeFormat);
        String macHex = HashUtil.formatHex(GenericHmacCdnSigner.hmacSha256(secret, fullPath + ":" + formattedTime));

        Map<String, String> headers = new LinkedHashMap<>();
        if ("hmac_only".equals(tokenFormat)) {
            headers.put(headerName, macHex);
        } else {
            headers.put(headerName, formattedTime + "." + macHex);
        }
        if (timeHeaderName != null) {
            headers.put(timeHeaderName, formattedTime);
        }
        return new PathAuthMaterial(Map.of(), headers);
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
