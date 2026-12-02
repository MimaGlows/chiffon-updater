package dev.chiffonupdater.server.cdn;

import dev.chiffonupdater.core.auth.PathAuthMaterial;
import dev.chiffonupdater.core.crypto.HashUtil;

import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.MessageDigest;
import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Base64;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Objects;
import java.util.Set;

/**
 * {@code timestamp_hmac}: vendor-neutral parameterized timestamp anti-leech signing template (P0-3).
 *
 * <p>Configuration-driven fields:
 * <ul>
 *   <li>{@code algorithm}: {@code md5}, {@code sha256}, {@code hmac-md5}, or {@code hmac-sha256} (default {@code sha256})</li>
 *   <li>{@code sign_param} / {@code time_param}: output query parameter names (defaults {@code sign} / {@code t})</li>
 *   <li>{@code concat_order} (or {@code message_template}): token sequence such as {@code key_path_time},
 *       {@code path_time_key}, {@code path,time}, or template {@code {path}:{time}} with optional {@code delimiter}</li>
 *   <li>{@code time_format}: {@code unix}, {@code unix_hex}, or {@code iso8601}</li>
 *   <li>{@code encoding}: {@code hex} or {@code base64url}</li>
 * </ul>
 *
 * <p>Cryptographic binding rule:
 * <ul>
 *   <li>{@code hmac-md5} / {@code hmac-sha256}: always computes {@code HMAC(secret, payload)}.</li>
 *   <li>{@code md5} / {@code sha256}: when {@code concat_order} / {@code message_template} explicitly includes
 *       {@code key}/{@code secret}, computes {@code Digest(payload)}; otherwise computes {@code HMAC(secret, payload)}
 *       so the secret is always cryptographically bound.</li>
 * </ul>
 */
public final class TimestampHmacCdnSigner implements CdnSigner {
    private enum Mode {
        MD5_DIGEST,
        SHA256_DIGEST,
        HMAC_MD5,
        HMAC_SHA256
    }

    private final String secret;
    private final CdnSignerConfig config;
    private final Mode mode;
    private final String signParam;
    private final String timeParam;
    private final String timeFormat;
    private final String encoding;
    private final String messageTemplate;
    private final List<String> concatTokens;
    private final String delimiter;
    private final Duration ttl;
    private final Set<String> redactKeys;

    public TimestampHmacCdnSigner(String secret, CdnSignerConfig config) {
        this.secret = Objects.requireNonNull(secret, "secret");
        if (secret.isEmpty()) {
            throw new IllegalArgumentException("timestamp_hmac secret must not be empty");
        }
        this.config = Objects.requireNonNull(config, "config");
        this.signParam = config.signParam() != null ? config.signParam() : "sign";
        this.timeParam = config.timeParam() != null ? config.timeParam() : "t";
        this.timeFormat = config.timeFormat() != null ? config.timeFormat().toLowerCase(Locale.ROOT) : "unix";
        this.encoding = config.encoding() != null ? config.encoding().toLowerCase(Locale.ROOT) : "hex";
        if (!"hex".equals(this.encoding) && !"base64url".equals(this.encoding)) {
            throw new IllegalArgumentException("Unsupported timestamp_hmac encoding: " + this.encoding);
        }
        this.delimiter = config.delimiter() != null ? config.delimiter() : "";
        this.ttl = Duration.ofSeconds(config.ttlSeconds());

        String rawTemplate = config.messageTemplate();
        String rawOrder = config.payloadOrder();
        boolean includesSecretInPayload;
        if (rawTemplate != null) {
            this.messageTemplate = rawTemplate;
            this.concatTokens = List.of();
            includesSecretInPayload = rawTemplate.contains("{secret}") || rawTemplate.contains("{key}");
        } else {
            this.messageTemplate = null;
            this.concatTokens = parseConcatOrder(rawOrder != null ? rawOrder : "path,time");
            includesSecretInPayload = this.concatTokens.contains("key") || this.concatTokens.contains("secret");
        }

        String rawAlg = config.hashAlgorithm() != null
                ? config.hashAlgorithm().trim().toLowerCase(Locale.ROOT).replace("_", "-")
                : "sha256";
        this.mode = resolveMode(rawAlg, includesSecretInPayload);
        this.redactKeys = Set.of(
                signParam.toLowerCase(Locale.ROOT),
                timeParam.toLowerCase(Locale.ROOT)
        );
    }

    @Override
    public String type() {
        return "timestamp_hmac";
    }

    @Override
    public PathAuthMaterial sign(String normalizedFilesPath, Instant now) {
        Objects.requireNonNull(normalizedFilesPath, "normalizedFilesPath");
        Objects.requireNonNull(now, "now");

        String fullPath = config.applyPathPrefix(normalizedFilesPath);
        Instant targetTime = config.useExpiryTimestamp() ? now.plus(ttl) : now;
        String formattedTime = GenericHmacCdnSigner.formatTimestamp(targetTime, timeFormat);
        String payload = buildPayload(fullPath, formattedTime);

        byte[] rawSig = computeSignatureBytes(payload);
        String encodedSig = "base64url".equals(encoding)
                ? Base64.getUrlEncoder().withoutPadding().encodeToString(rawSig)
                : HashUtil.formatHex(rawSig);

        Map<String, String> query = new LinkedHashMap<>();
        query.put(signParam, encodedSig);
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

    @Override
    public String toString() {
        return "TimestampHmacCdnSigner[mode=" + mode
                + ", signParam=" + signParam
                + ", timeParam=" + timeParam
                + ", timeFormat=" + timeFormat + "]";
    }

    private String buildPayload(String fullPath, String formattedTime) {
        if (messageTemplate != null) {
            return messageTemplate
                    .replace("{path}", fullPath)
                    .replace("{time}", formattedTime)
                    .replace("{secret}", secret)
                    .replace("{key}", secret);
        }
        StringBuilder sb = new StringBuilder();
        for (int i = 0; i < concatTokens.size(); i++) {
            if (i > 0 && !delimiter.isEmpty()) {
                sb.append(delimiter);
            }
            String token = concatTokens.get(i);
            switch (token) {
                case "path" -> sb.append(fullPath);
                case "time", "timestamp", "exp" -> sb.append(formattedTime);
                case "key", "secret" -> sb.append(secret);
                default -> throw new IllegalArgumentException("Unsupported concat_order token: " + token);
            }
        }
        return sb.toString();
    }

    private byte[] computeSignatureBytes(String payload) {
        try {
            return switch (mode) {
                case MD5_DIGEST -> MessageDigest.getInstance("MD5").digest(payload.getBytes(StandardCharsets.UTF_8));
                case SHA256_DIGEST -> MessageDigest.getInstance("SHA-256").digest(payload.getBytes(StandardCharsets.UTF_8));
                case HMAC_MD5 -> computeMac("HmacMD5", secret, payload);
                case HMAC_SHA256 -> computeMac("HmacSHA256", secret, payload);
            };
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException("Cryptographic algorithm unavailable: " + mode, e);
        }
    }

    private static byte[] computeMac(String jcaAlg, String secret, String payload) throws GeneralSecurityException {
        Mac mac = Mac.getInstance(jcaAlg);
        mac.init(new SecretKeySpec(secret.getBytes(StandardCharsets.UTF_8), jcaAlg));
        return mac.doFinal(payload.getBytes(StandardCharsets.UTF_8));
    }

    private static Mode resolveMode(String alg, boolean includesSecretInPayload) {
        return switch (alg) {
            case "md5" -> includesSecretInPayload ? Mode.MD5_DIGEST : Mode.HMAC_MD5;
            case "sha256", "sha-256" -> includesSecretInPayload ? Mode.SHA256_DIGEST : Mode.HMAC_SHA256;
            case "hmac-md5", "hmacmd5" -> Mode.HMAC_MD5;
            case "hmac-sha256", "hmacsha256" -> Mode.HMAC_SHA256;
            default -> throw new IllegalArgumentException(
                    "Unsupported timestamp_hmac algorithm '" + alg + "' (expected md5, sha256, hmac-md5, hmac-sha256)");
        };
    }

    private static List<String> parseConcatOrder(String raw) {
        String[] parts = raw.trim().toLowerCase(Locale.ROOT).split("[,_\\s+:]+");
        List<String> tokens = new ArrayList<>(parts.length);
        for (String p : parts) {
            if (p.isEmpty()) {
                continue;
            }
            if (!"path".equals(p) && !"time".equals(p) && !"timestamp".equals(p)
                    && !"exp".equals(p) && !"key".equals(p) && !"secret".equals(p)) {
                throw new IllegalArgumentException("Unsupported concat_order token '" + p + "' in '" + raw + "'");
            }
            tokens.add(p);
        }
        if (tokens.isEmpty()) {
            throw new IllegalArgumentException("timestamp_hmac concat_order must not be empty");
        }
        return List.copyOf(tokens);
    }
}
