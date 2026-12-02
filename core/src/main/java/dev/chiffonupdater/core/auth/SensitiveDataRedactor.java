package dev.chiffonupdater.core.auth;

import java.net.URI;
import java.net.URISyntaxException;
import java.net.URLDecoder;
import java.net.URLEncoder;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Objects;
import java.util.Set;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Generic URL and HTTP header redaction utility preventing leakage of short-lived download tokens,
 * signatures, or passcodes into logs, exceptions, and error screens.
 */
public final class SensitiveDataRedactor {
    public static final Set<String> DEFAULT_REDACT_KEYS = Set.of(
            "sign",
            "t",
            "token",
            "auth",
            "key",
            "signature",
            "expires",
            "authorization",
            "cookie",
            "set-cookie",
            "x-auth-token",
            "x-token",
            "x-api-key",
            "passcode",
            "password",
            "secret"
    );

    private static final Pattern EMBEDDED_URL_PATTERN = Pattern.compile("https?://[^\\s\"'<>\\])}]+");

    private SensitiveDataRedactor() {
    }

    /**
     * Appends opaque query parameters onto an already validated {@link URI} while strictly guaranteeing
     * that scheme, authority, host, port, and path remain identical.
     */
    public static URI appendOpaqueQueryParams(URI baseUri, Map<String, String> queryParams) {
        Objects.requireNonNull(baseUri, "baseUri");
        if (queryParams == null || queryParams.isEmpty()) {
            return baseUri;
        }
        StringBuilder encoded = new StringBuilder();
        String existingQuery = baseUri.getRawQuery();
        if (existingQuery != null && !existingQuery.isEmpty()) {
            encoded.append(existingQuery);
        }
        for (Map.Entry<String, String> entry : queryParams.entrySet()) {
            if (encoded.length() > 0) {
                encoded.append('&');
            }
            encoded.append(urlEncodeComponent(entry.getKey()))
                    .append('=')
                    .append(urlEncodeComponent(entry.getValue()));
        }
        try {
            URI result = new URI(
                    baseUri.getScheme(),
                    baseUri.getRawAuthority(),
                    baseUri.getRawPath(),
                    encoded.toString(),
                    baseUri.getRawFragment()
            );
            if (!Objects.equals(baseUri.getScheme(), result.getScheme())
                    || !Objects.equals(baseUri.getRawAuthority(), result.getRawAuthority())
                    || !Objects.equals(baseUri.getRawPath(), result.getRawPath())) {
                throw new IllegalStateException("Opaque query parameter attachment unexpectedly altered URI target");
            }
            return result;
        } catch (URISyntaxException e) {
            throw new IllegalArgumentException("Failed to append opaque query parameters to URI: " + e.getMessage(), e);
        }
    }

    /**
     * Strips sensitive query parameters from {@code uri}, preserving scheme, host, path, and non-sensitive
     * parameters such as {@code ?v=<hash8>}.
     */
    public static URI redactUrl(URI uri, Set<String> extraRedactKeys) {
        if (uri == null) {
            return null;
        }
        String rawQuery = uri.getRawQuery();
        if (rawQuery == null || rawQuery.isEmpty()) {
            return uri;
        }
        Set<String> sensitiveKeys = mergeKeys(extraRedactKeys);
        List<String> kept = new ArrayList<>();
        for (String pair : rawQuery.split("&")) {
            if (pair.isEmpty()) {
                continue;
            }
            int eq = pair.indexOf('=');
            String rawName = eq >= 0 ? pair.substring(0, eq) : pair;
            String decodedName = safeUrlDecode(rawName).trim().toLowerCase(Locale.ROOT);
            if (!sensitiveKeys.contains(decodedName)) {
                kept.add(pair);
            }
        }
        String sanitizedQuery = kept.isEmpty() ? null : String.join("&", kept);
        try {
            return new URI(
                    uri.getScheme(),
                    uri.getRawAuthority(),
                    uri.getRawPath(),
                    sanitizedQuery,
                    uri.getRawFragment()
            );
        } catch (URISyntaxException e) {
            return uri;
        }
    }

    public static String redactUrlString(String rawUrl, Set<String> extraRedactKeys) {
        if (rawUrl == null || rawUrl.isEmpty()) {
            return rawUrl;
        }
        try {
            return redactUrl(URI.create(rawUrl), extraRedactKeys).toASCIIString();
        } catch (IllegalArgumentException e) {
            // Fallback manual query stripping for malformed URLs
            int qIdx = rawUrl.indexOf('?');
            if (qIdx < 0) {
                return rawUrl;
            }
            String prefix = rawUrl.substring(0, qIdx);
            int hashIdx = rawUrl.indexOf('#', qIdx + 1);
            String query = hashIdx >= 0 ? rawUrl.substring(qIdx + 1, hashIdx) : rawUrl.substring(qIdx + 1);
            String fragment = hashIdx >= 0 ? rawUrl.substring(hashIdx) : "";
            Set<String> sensitiveKeys = mergeKeys(extraRedactKeys);
            List<String> kept = new ArrayList<>();
            for (String pair : query.split("&")) {
                if (pair.isEmpty()) {
                    continue;
                }
                int eq = pair.indexOf('=');
                String rawName = eq >= 0 ? pair.substring(0, eq) : pair;
                String decodedName = safeUrlDecode(rawName).trim().toLowerCase(Locale.ROOT);
                if (!sensitiveKeys.contains(decodedName)) {
                    kept.add(pair);
                }
            }
            return kept.isEmpty() ? (prefix + fragment) : (prefix + "?" + String.join("&", kept) + fragment);
        }
    }

    /**
     * Returns a copy of {@code headers} with sensitive header entries stripped.
     */
    public static Map<String, String> redactHeaders(Map<String, String> headers, Set<String> extraRedactKeys) {
        if (headers == null || headers.isEmpty()) {
            return Map.of();
        }
        Set<String> sensitiveKeys = mergeKeys(extraRedactKeys);
        Map<String, String> safe = new LinkedHashMap<>();
        for (Map.Entry<String, String> entry : headers.entrySet()) {
            String key = entry.getKey();
            if (key == null) {
                continue;
            }
            if (!sensitiveKeys.contains(key.trim().toLowerCase(Locale.ROOT))) {
                safe.put(key, entry.getValue());
            }
        }
        return Collections.unmodifiableMap(safe);
    }

    /**
     * Scrubs any embedded URLs in arbitrary log or diagnostic text by stripping sensitive query parameters.
     */
    public static String redactText(String text, Set<String> extraRedactKeys) {
        if (text == null || text.isEmpty()) {
            return text;
        }
        Matcher matcher = EMBEDDED_URL_PATTERN.matcher(text);
        StringBuilder sb = new StringBuilder(text.length());
        while (matcher.find()) {
            String matched = matcher.group();
            String redacted = redactUrlString(matched, extraRedactKeys);
            matcher.appendReplacement(sb, Matcher.quoteReplacement(redacted));
        }
        matcher.appendTail(sb);
        return sb.toString();
    }

    private static Set<String> mergeKeys(Set<String> extraRedactKeys) {
        if (extraRedactKeys == null || extraRedactKeys.isEmpty()) {
            return DEFAULT_REDACT_KEYS;
        }
        Set<String> merged = new LinkedHashSet<>(DEFAULT_REDACT_KEYS);
        for (String key : extraRedactKeys) {
            if (key != null && !key.isBlank()) {
                merged.add(key.trim().toLowerCase(Locale.ROOT));
            }
        }
        return merged;
    }

    private static String urlEncodeComponent(String value) {
        return URLEncoder.encode(value, StandardCharsets.UTF_8).replace("+", "%20");
    }

    private static String safeUrlDecode(String value) {
        try {
            return URLDecoder.decode(value, StandardCharsets.UTF_8);
        } catch (IllegalArgumentException e) {
            return value;
        }
    }
}
