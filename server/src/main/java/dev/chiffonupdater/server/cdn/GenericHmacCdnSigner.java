package dev.chiffonupdater.server.cdn;

import dev.chiffonupdater.core.auth.PathAuthMaterial;
import dev.chiffonupdater.core.crypto.HashUtil;

import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.time.Duration;
import java.time.Instant;
import java.util.Base64;
import java.util.LinkedHashMap;
import java.util.Locale;
import java.util.Map;
import java.util.Objects;
import java.util.Set;

/**
 * {@code generic-hmac}: standard HMAC-SHA256 timestamp URL signer compatible with Nginx {@code secure_link},
 * Caddy, Cloudflare Workers, and custom reverse proxies.
 */
public final class GenericHmacCdnSigner implements CdnSigner {
    private final String secret;
    private final CdnSignerConfig config;
    private final String signParam;
    private final String timeParam;
    private final String timeFormat;
    private final String messageTemplate;
    private final String encoding;
    private final Duration ttl;
    private final Set<String> redactKeys;

    public GenericHmacCdnSigner(String secret, CdnSignerConfig config) {
        this.secret = Objects.requireNonNull(secret, "secret");
        if (secret.isEmpty()) {
            throw new IllegalArgumentException("generic-hmac secret must not be empty");
        }
        this.config = Objects.requireNonNull(config, "config");
        this.signParam = config.signParam() != null ? config.signParam() : "sign";
        this.timeParam = config.timeParam() != null ? config.timeParam() : "t";
        this.timeFormat = config.timeFormat() != null ? config.timeFormat().toLowerCase(Locale.ROOT) : "unix";
        this.messageTemplate = config.messageTemplate() != null ? config.messageTemplate() : "{path}:{time}";
        this.encoding = config.encoding() != null ? config.encoding().toLowerCase(Locale.ROOT) : "hex";
        this.ttl = Duration.ofSeconds(config.ttlSeconds());
        this.redactKeys = Set.of(
                signParam.toLowerCase(Locale.ROOT),
                timeParam.toLowerCase(Locale.ROOT)
        );
    }

    @Override
    public String type() {
        return "generic-hmac";
    }

    @Override
    public PathAuthMaterial sign(String normalizedFilesPath, Instant now) {
        Objects.requireNonNull(normalizedFilesPath, "normalizedFilesPath");
        Objects.requireNonNull(now, "now");
        String fullPath = config.applyPathPrefix(normalizedFilesPath);
        Instant targetTime = config.useExpiryTimestamp() ? now.plus(ttl) : now;
        String formattedTime = formatTimestamp(targetTime, timeFormat);
        String message = messageTemplate
                .replace("{path}", fullPath)
                .replace("{time}", formattedTime);
        byte[] macBytes = hmacSha256(secret, message);
        String sig = "base64url".equals(encoding)
                ? Base64.getUrlEncoder().withoutPadding().encodeToString(macBytes)
                : HashUtil.formatHex(macBytes);

        Map<String, String> query = new LinkedHashMap<>();
        query.put(signParam, sig);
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

    static String formatTimestamp(Instant instant, String format) {
        return switch (format.toLowerCase(Locale.ROOT)) {
            case "unix" -> Long.toString(instant.getEpochSecond());
            case "unix_hex", "hex" -> Long.toHexString(instant.getEpochSecond());
            case "iso8601" -> instant.toString();
            default -> throw new IllegalArgumentException("Unsupported time_format: " + format);
        };
    }

    static byte[] hmacSha256(String secret, String message) {
        try {
            Mac mac = Mac.getInstance("HmacSHA256");
            mac.init(new SecretKeySpec(secret.getBytes(StandardCharsets.UTF_8), "HmacSHA256"));
            return mac.doFinal(message.getBytes(StandardCharsets.UTF_8));
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException("HmacSHA256 unavailable in Java 21 runtime", e);
        }
    }
}
