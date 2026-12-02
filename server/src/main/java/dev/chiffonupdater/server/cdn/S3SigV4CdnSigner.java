package dev.chiffonupdater.server.cdn;

import dev.chiffonupdater.core.auth.PathAuthMaterial;
import dev.chiffonupdater.core.crypto.HashUtil;

import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;
import java.io.ByteArrayOutputStream;
import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.MessageDigest;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneOffset;
import java.time.format.DateTimeFormatter;
import java.util.LinkedHashMap;
import java.util.Locale;
import java.util.Map;
import java.util.Objects;
import java.util.Set;
import java.util.TreeMap;

/**
 * {@code s3_sigv4}: pure-Java (JDK {@code javax.crypto} / {@code java.security}, zero third-party SDK)
 * standard AWS Signature Version 4 query-parameter presigner ({@code X-Amz-Algorithm=AWS4-HMAC-SHA256}).
 *
 * <p>Driven strictly by vendor-neutral generic parameters: {@code endpoint}, {@code region}, {@code bucket},
 * {@code path_style}, {@code access_key}, {@code secret_key}, and {@code expires_seconds}.
 */
public final class S3SigV4CdnSigner implements CdnSigner {
    public static final String ALGORITHM = "AWS4-HMAC-SHA256";
    public static final String SERVICE = "s3";
    public static final String UNSIGNED_PAYLOAD = "UNSIGNED-PAYLOAD";
    public static final long MAX_EXPIRES_SECONDS = 604_800L; // 7 days (SigV4 spec cap)

    private static final DateTimeFormatter AMZ_DATE_FMT =
            DateTimeFormatter.ofPattern("yyyyMMdd'T'HHmmss'Z'").withZone(ZoneOffset.UTC);
    private static final DateTimeFormatter DATE_STAMP_FMT =
            DateTimeFormatter.ofPattern("yyyyMMdd").withZone(ZoneOffset.UTC);

    private static final Set<String> REDACT_KEYS = Set.of(
            "x-amz-algorithm",
            "x-amz-credential",
            "x-amz-date",
            "x-amz-expires",
            "x-amz-signedheaders",
            "x-amz-signature"
    );

    private final String endpointHostHeader;
    private final String region;
    private final String bucket;
    private final boolean pathStyle;
    private final String accessKey;
    private final String secretKey;
    private final long expiresSeconds;
    private final CdnSignerConfig config;

    public S3SigV4CdnSigner(String accessKey, String secretKey, CdnSignerConfig config) {
        this.config = Objects.requireNonNull(config, "config");
        this.accessKey = requireNonBlank(accessKey, "access_key");
        this.secretKey = requireNonBlank(secretKey, "secret_key");
        this.region = requireNonBlank(config.region(), "region");
        this.bucket = requireNonBlank(config.bucket(), "bucket");
        this.pathStyle = config.pathStyle();
        this.endpointHostHeader = resolveHostHeader(
                requireNonBlank(config.endpoint(), "endpoint"),
                this.bucket,
                this.pathStyle
        );
        long exp = config.ttlSeconds();
        if (exp < 1L || exp > MAX_EXPIRES_SECONDS) {
            throw new IllegalArgumentException(
                    "s3_sigv4 expires_seconds must be in [1, " + MAX_EXPIRES_SECONDS + "], got " + exp);
        }
        this.expiresSeconds = exp;
    }

    @Override
    public String type() {
        return "s3_sigv4";
    }

    @Override
    public PathAuthMaterial sign(String normalizedFilesPath, Instant now) {
        Objects.requireNonNull(normalizedFilesPath, "normalizedFilesPath");
        Objects.requireNonNull(now, "now");

        String objectPath = config.applyPathPrefix(normalizedFilesPath);
        String canonicalUri = buildCanonicalUri(objectPath, bucket, pathStyle);
        String amzDate = AMZ_DATE_FMT.format(now);
        String dateStamp = DATE_STAMP_FMT.format(now);
        String credentialScope = dateStamp + "/" + region + "/" + SERVICE + "/aws4_request";
        String credential = accessKey + "/" + credentialScope;
        String expiresStr = Long.toString(expiresSeconds);

        // TreeMap ensures lexicographical sorting by parameter name per SigV4 specification
        TreeMap<String, String> encodedQuery = new TreeMap<>();
        encodedQuery.put("X-Amz-Algorithm", uriEncode(ALGORITHM, false));
        encodedQuery.put("X-Amz-Credential", uriEncode(credential, false));
        encodedQuery.put("X-Amz-Date", uriEncode(amzDate, false));
        encodedQuery.put("X-Amz-Expires", uriEncode(expiresStr, false));
        encodedQuery.put("X-Amz-SignedHeaders", "host");

        StringBuilder canonicalQuery = new StringBuilder();
        for (Map.Entry<String, String> entry : encodedQuery.entrySet()) {
            if (canonicalQuery.length() > 0) {
                canonicalQuery.append('&');
            }
            canonicalQuery.append(entry.getKey()).append('=').append(entry.getValue());
        }

        String canonicalHeaders = "host:" + endpointHostHeader + "\n";
        String signedHeaders = "host";

        String canonicalRequest = "GET\n"
                + canonicalUri + "\n"
                + canonicalQuery + "\n"
                + canonicalHeaders + "\n"
                + signedHeaders + "\n"
                + UNSIGNED_PAYLOAD;

        String stringToSign = ALGORITHM + "\n"
                + amzDate + "\n"
                + credentialScope + "\n"
                + sha256Hex(canonicalRequest);

        byte[] kDate = hmacSha256(("AWS4" + secretKey).getBytes(StandardCharsets.UTF_8), dateStamp);
        byte[] kRegion = hmacSha256(kDate, region);
        byte[] kService = hmacSha256(kRegion, SERVICE);
        byte[] kSigning = hmacSha256(kService, "aws4_request");
        String signature = HashUtil.formatHex(hmacSha256(kSigning, stringToSign));

        Map<String, String> queryParams = new LinkedHashMap<>();
        queryParams.put("X-Amz-Algorithm", ALGORITHM);
        queryParams.put("X-Amz-Credential", credential);
        queryParams.put("X-Amz-Date", amzDate);
        queryParams.put("X-Amz-Expires", expiresStr);
        queryParams.put("X-Amz-SignedHeaders", signedHeaders);
        queryParams.put("X-Amz-Signature", signature);
        return new PathAuthMaterial(queryParams, Map.of());
    }

    @Override
    public Set<String> redactKeys() {
        return REDACT_KEYS;
    }

    @Override
    public Duration ttl() {
        return Duration.ofSeconds(expiresSeconds);
    }

    @Override
    public String toString() {
        return "S3SigV4CdnSigner[host=" + endpointHostHeader
                + ", region=" + region
                + ", bucket=" + bucket
                + ", pathStyle=" + pathStyle
                + ", expiresSeconds=" + expiresSeconds + "]";
    }

    static String buildCanonicalUri(String objectPath, String bucket, boolean pathStyle) {
        String normalizedObj = objectPath.startsWith("/") ? objectPath : ("/" + objectPath);
        byte[] decodedObjBytes = percentDecodeRfc3986Bytes(normalizedObj);
        String encodedObj = uriEncodeBytes(decodedObjBytes, true);
        if (pathStyle) {
            return "/" + uriEncode(bucket, false) + encodedObj;
        }
        return encodedObj;
    }

    static String resolveHostHeader(String rawEndpoint, String bucket, boolean pathStyle) {
        String trimmed = rawEndpoint.trim();
        URI uri;
        if (trimmed.contains("://")) {
            uri = URI.create(trimmed);
        } else {
            uri = URI.create("https://" + trimmed);
        }
        String host = uri.getHost();
        if (host == null || host.isBlank()) {
            throw new IllegalArgumentException("Invalid s3_sigv4 endpoint: " + rawEndpoint);
        }
        String lowerHost = host.toLowerCase(Locale.ROOT);
        int port = uri.getPort();
        String scheme = uri.getScheme() != null ? uri.getScheme().toLowerCase(Locale.ROOT) : "https";
        boolean defaultPort = (port <= 0)
                || ("https".equals(scheme) && port == 443)
                || ("http".equals(scheme) && port == 80);
        String effectiveHost = pathStyle ? lowerHost : (bucket.toLowerCase(Locale.ROOT) + "." + lowerHost);
        return defaultPort ? effectiveHost : (effectiveHost + ":" + port);
    }

    /**
     * Strict RFC 3986 byte-level percent-decoding that preserves {@code '+'} verbatim (never uses
     * {@code URLDecoder}) and keeps malformed {@code '%'} sequences intact as literal {@code '%'}.
     */
    static byte[] percentDecodeRfc3986Bytes(String input) {
        byte[] raw = input.getBytes(StandardCharsets.UTF_8);
        ByteArrayOutputStream out = new ByteArrayOutputStream(raw.length);
        for (int i = 0; i < raw.length; i++) {
            int b = raw[i] & 0xFF;
            if (b == '%' && i + 2 < raw.length) {
                int hi = hexDigitValue(raw[i + 1] & 0xFF);
                int lo = hexDigitValue(raw[i + 2] & 0xFF);
                if (hi >= 0 && lo >= 0) {
                    out.write((hi << 4) | lo);
                    i += 2;
                    continue;
                }
            }
            out.write(b);
        }
        return out.toByteArray();
    }

    private static int hexDigitValue(int b) {
        if (b >= '0' && b <= '9') {
            return b - '0';
        }
        if (b >= 'A' && b <= 'F') {
            return b - 'A' + 10;
        }
        if (b >= 'a' && b <= 'f') {
            return b - 'a' + 10;
        }
        return -1;
    }

    /**
     * Strict RFC 3986 URI percent-encoding required by AWS Signature Version 4.
     */
    static String uriEncode(String input, boolean keepSlash) {
        return uriEncodeBytes(input.getBytes(StandardCharsets.UTF_8), keepSlash);
    }

    private static String uriEncodeBytes(byte[] bytes, boolean keepSlash) {
        StringBuilder sb = new StringBuilder(bytes.length * 2);
        for (byte b : bytes) {
            int c = b & 0xFF;
            if ((c >= 'A' && c <= 'Z')
                    || (c >= 'a' && c <= 'z')
                    || (c >= '0' && c <= '9')
                    || c == '-' || c == '_' || c == '.' || c == '~') {
                sb.append((char) c);
            } else if (keepSlash && c == '/') {
                sb.append('/');
            } else {
                sb.append('%');
                sb.append(Character.toUpperCase(Character.forDigit((c >>> 4) & 0xF, 16)));
                sb.append(Character.toUpperCase(Character.forDigit(c & 0xF, 16)));
            }
        }
        return sb.toString();
    }

    private static byte[] hmacSha256(byte[] key, String data) {
        try {
            Mac mac = Mac.getInstance("HmacSHA256");
            mac.init(new SecretKeySpec(key, "HmacSHA256"));
            return mac.doFinal(data.getBytes(StandardCharsets.UTF_8));
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException("HmacSHA256 unavailable in Java 21 runtime", e);
        }
    }

    private static String sha256Hex(String text) {
        try {
            MessageDigest md = MessageDigest.getInstance("SHA-256");
            return HashUtil.formatHex(md.digest(text.getBytes(StandardCharsets.UTF_8)));
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException("SHA-256 unavailable in Java 21 runtime", e);
        }
    }

    private static String requireNonBlank(String value, String field) {
        if (value == null || value.isBlank()) {
            throw new IllegalArgumentException("s3_sigv4 requires non-blank '" + field + "'");
        }
        return value.trim();
    }
}
