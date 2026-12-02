package dev.chiffonupdater.server.cdn;

import dev.chiffonupdater.core.json.JsonValue;

import java.util.Locale;
import java.util.Objects;
import java.util.function.Function;

/**
 * Vendor-neutral, fully configuration-driven parameters for {@link CdnSignerFactory}.
 *
 * <p>Never echoes signing secrets in {@link #toString()}.
 */
public record CdnSignerConfig(
        String type,
        String secretEnv,
        String directSecret,
        String pathPrefix,
        String signParam,
        String timeParam,
        String hashAlgorithm,
        long ttlSeconds,
        String timeFormat,
        String messageTemplate,
        String encoding,
        boolean useExpiryTimestamp,
        String uid,
        int randLength,
        String payloadOrder,
        String headerName,
        String timeHeaderName,
        String tokenFormat,
        // Extended vendor-neutral S3 SigV4 / timestamp_hmac parameters (P0-3)
        String endpoint,
        String region,
        String bucket,
        boolean pathStyle,
        String accessKeyEnv,
        String directAccessKey,
        String delimiter
) {
    public static final long DEFAULT_TTL_SECONDS = 300L;

    /**
     * Backward-compatible 18-arg constructor preserving existing callers and tests.
     */
    public CdnSignerConfig(
            String type,
            String secretEnv,
            String directSecret,
            String pathPrefix,
            String signParam,
            String timeParam,
            String hashAlgorithm,
            long ttlSeconds,
            String timeFormat,
            String messageTemplate,
            String encoding,
            boolean useExpiryTimestamp,
            String uid,
            int randLength,
            String payloadOrder,
            String headerName,
            String timeHeaderName,
            String tokenFormat
    ) {
        this(
                type, secretEnv, directSecret, pathPrefix, signParam, timeParam, hashAlgorithm,
                ttlSeconds, timeFormat, messageTemplate, encoding, useExpiryTimestamp, uid, randLength,
                payloadOrder, headerName, timeHeaderName, tokenFormat,
                null, null, null, true, null, null, null
        );
    }

    public CdnSignerConfig {
        type = (type == null || type.isBlank()) ? "none" : type.trim().toLowerCase(Locale.ROOT);
        secretEnv = normalizeOptional(secretEnv);
        directSecret = normalizeOptional(directSecret);
        pathPrefix = normalizePathPrefix(pathPrefix);
        signParam = normalizeOptional(signParam);
        timeParam = normalizeOptional(timeParam);
        hashAlgorithm = normalizeOptional(hashAlgorithm);
        if (ttlSeconds <= 0) {
            ttlSeconds = DEFAULT_TTL_SECONDS;
        }
        timeFormat = normalizeOptional(timeFormat);
        messageTemplate = normalizeOptional(messageTemplate);
        encoding = normalizeOptional(encoding);
        uid = (uid == null || uid.isBlank()) ? "0" : uid.trim();
        if (randLength <= 0) {
            randLength = 16;
        }
        payloadOrder = normalizeOptional(payloadOrder);
        headerName = normalizeOptional(headerName);
        timeHeaderName = normalizeOptional(timeHeaderName);
        tokenFormat = normalizeOptional(tokenFormat);
        endpoint = normalizeOptional(endpoint);
        region = normalizeOptional(region);
        bucket = normalizeOptional(bucket);
        accessKeyEnv = normalizeOptional(accessKeyEnv);
        directAccessKey = normalizeOptional(directAccessKey);
        delimiter = delimiter == null ? "" : delimiter;
    }

    public static CdnSignerConfig none() {
        return new CdnSignerConfig(
                "none", null, null, "", null, null, null,
                DEFAULT_TTL_SECONDS, null, null, null, true, "0", 16, null, null, null, null
        );
    }

    public static CdnSignerConfig s3SigV4(
            String endpoint,
            String region,
            String bucket,
            boolean pathStyle,
            String accessKey,
            String secretKey,
            long expiresSeconds
    ) {
        return new CdnSignerConfig(
                "s3_sigv4", null, secretKey, "", null, null, null,
                expiresSeconds, null, null, null, true, "0", 16, null, null, null, null,
                endpoint, region, bucket, pathStyle, null, accessKey, ""
        );
    }

    public static CdnSignerConfig timestampHmac(
            String algorithm,
            String secret,
            String signParam,
            String timeParam,
            String concatOrder,
            String timeFormat,
            String encoding,
            long expiresSeconds
    ) {
        return new CdnSignerConfig(
                "timestamp_hmac", null, secret, "", signParam, timeParam, algorithm,
                expiresSeconds, timeFormat, null, encoding, true, "0", 16, concatOrder, null, null, null,
                null, null, null, true, null, null, ""
        );
    }

    public String resolveSecret(Function<String, String> envLookup) {
        Objects.requireNonNull(envLookup, "envLookup");
        if (secretEnv != null) {
            String val = envLookup.apply(secretEnv);
            if (val != null && !val.isEmpty()) {
                return val;
            }
            if (directSecret == null) {
                throw new IllegalArgumentException(
                        "CDN signer '" + type + "' requires environment variable '" + secretEnv + "' to be set");
            }
        }
        if (directSecret != null && !directSecret.isEmpty()) {
            return directSecret;
        }
        throw new IllegalArgumentException(
                "CDN signer '" + type + "' requires a signing secret via 'secret_env' or 'secret_key' configuration");
    }

    public String resolveAccessKey(Function<String, String> envLookup) {
        Objects.requireNonNull(envLookup, "envLookup");
        if (accessKeyEnv != null) {
            String val = envLookup.apply(accessKeyEnv);
            if (val != null && !val.isEmpty()) {
                return val;
            }
            if (directAccessKey == null) {
                throw new IllegalArgumentException(
                        "CDN signer '" + type + "' requires environment variable '" + accessKeyEnv + "' to be set");
            }
        }
        if (directAccessKey != null && !directAccessKey.isEmpty()) {
            return directAccessKey;
        }
        throw new IllegalArgumentException(
                "CDN signer '" + type + "' requires 'access_key' or 'access_key_env' configuration");
    }

    public String applyPathPrefix(String normalizedFilesPath) {
        if (pathPrefix.isEmpty()) {
            return normalizedFilesPath;
        }
        if (normalizedFilesPath.startsWith(pathPrefix + "/")) {
            return normalizedFilesPath;
        }
        return pathPrefix + normalizedFilesPath;
    }

    public static CdnSignerConfig fromJson(JsonValue.JsonObject obj) {
        if (obj == null) {
            return none();
        }
        String secretEnv = firstNonNull(optString(obj, "secret_env", null), optString(obj, "secret_key_env", null));
        String directSecret = firstNonNull(optString(obj, "secret_key", null), optString(obj, "secret", null));
        String algorithm = firstNonNull(optString(obj, "algorithm", null), optString(obj, "hash_algorithm", null));
        long ttl = optLong(obj, "expires_seconds", optLong(obj, "ttl_seconds", DEFAULT_TTL_SECONDS));
        String order = firstNonNull(optString(obj, "concat_order", null), optString(obj, "payload_order", null));
        if (order == null && obj.get("concat_order") instanceof JsonValue.JsonArray arr && !arr.isEmpty()) {
            StringBuilder sb = new StringBuilder();
            for (int i = 0; i < arr.size(); i++) {
                if (arr.get(i) instanceof JsonValue.JsonString s && !s.value().isBlank()) {
                    if (sb.length() > 0) {
                        sb.append(',');
                    }
                    sb.append(s.value().trim());
                }
            }
            if (sb.length() > 0) {
                order = sb.toString();
            }
        }
        String delimiter = obj.get("delimiter") instanceof JsonValue.JsonString ds ? ds.value() : "";

        return new CdnSignerConfig(
                optString(obj, "type", "none"),
                secretEnv,
                directSecret,
                optString(obj, "path_prefix", ""),
                optString(obj, "sign_param", null),
                optString(obj, "time_param", null),
                algorithm,
                ttl,
                optString(obj, "time_format", null),
                optString(obj, "message_template", null),
                optString(obj, "encoding", null),
                optBoolean(obj, "use_expiry_time", true),
                optString(obj, "uid", "0"),
                (int) optLong(obj, "rand_length", 16),
                order,
                optString(obj, "header_name", null),
                optString(obj, "time_header_name", null),
                optString(obj, "token_format", null),
                optString(obj, "endpoint", null),
                optString(obj, "region", null),
                optString(obj, "bucket", null),
                optBoolean(obj, "path_style", true),
                optString(obj, "access_key_env", null),
                optString(obj, "access_key", null),
                delimiter
        );
    }

    @Override
    public String toString() {
        // Strict secret discipline: NEVER print directSecret / secret_key / directAccessKey
        return "CdnSignerConfig[type=" + type
                + ", pathPrefix=" + pathPrefix
                + ", ttlSeconds=" + ttlSeconds
                + ", secretConfigured=" + (directSecret != null || secretEnv != null)
                + ", region=" + region
                + ", bucket=" + bucket
                + ", pathStyle=" + pathStyle
                + "]";
    }

    private static String firstNonNull(String a, String b) {
        return a != null ? a : b;
    }

    private static String normalizeOptional(String s) {
        return (s == null || s.isBlank()) ? null : s.trim();
    }

    private static String normalizePathPrefix(String raw) {
        if (raw == null || raw.isBlank()) {
            return "";
        }
        String p = raw.trim().replace('\\', '/');
        while (p.endsWith("/") && p.length() > 1) {
            p = p.substring(0, p.length() - 1);
        }
        if ("/".equals(p)) {
            return "";
        }
        if (!p.startsWith("/")) {
            p = "/" + p;
        }
        return p;
    }

    private static String optString(JsonValue.JsonObject obj, String key, String fallback) {
        JsonValue val = obj.get(key);
        if (val instanceof JsonValue.JsonString s && !s.value().isBlank()) {
            return s.value();
        }
        return fallback;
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

    private static boolean optBoolean(JsonValue.JsonObject obj, String key, boolean fallback) {
        JsonValue val = obj.get(key);
        if (val instanceof JsonValue.JsonBoolean b) {
            return b.value();
        }
        return fallback;
    }
}
