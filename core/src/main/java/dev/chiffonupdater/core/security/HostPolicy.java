package dev.chiffonupdater.core.security;

import java.net.URI;
import java.net.URISyntaxException;
import java.util.Collection;
import java.util.Collections;
import java.util.LinkedHashSet;
import java.util.Locale;
import java.util.Objects;
import java.util.Set;

/**
 * Enforces HTTPS-only URLs and exact {@code allowed_hosts} whitelist matching (FR-3.7, A22).
 */
public final class HostPolicy {
    private final Set<String> allowedHosts;

    public HostPolicy(Collection<String> allowedHosts) {
        Objects.requireNonNull(allowedHosts, "allowedHosts");
        if (allowedHosts.isEmpty()) {
            throw new IllegalArgumentException("allowedHosts must not be empty");
        }
        Set<String> normalized = new LinkedHashSet<>();
        for (String host : allowedHosts) {
            normalized.add(normalizeAndValidateHost(host));
        }
        this.allowedHosts = Collections.unmodifiableSet(normalized);
    }

    public Set<String> allowedHosts() {
        return allowedHosts;
    }

    public boolean isHostAllowed(String host) {
        if (host == null || host.isBlank()) {
            return false;
        }
        return allowedHosts.contains(host.toLowerCase(Locale.ROOT));
    }

    /**
     * Validates that {@code rawUrl} is a well-formed HTTPS URL whose host is in {@code allowed_hosts}.
     */
    public URI validateAllowedUrl(String rawUrl) {
        return validateAllowedUrl(rawUrl, null);
    }

    /**
     * Validates that {@code rawUrl} is a well-formed URL whose host is in {@code allowed_hosts}.
     * Only permits {@code http://} when {@code signedHttpOrigin} is non-null AND matches the exact
     * {@code (host, effectivePort)} of the URL; all other hosts and ports remain strictly HTTPS-only.
     */
    public URI validateAllowedUrl(String rawUrl, SignedHttpOrigin signedHttpOrigin) {
        URI uri = validateHttpOrHttpsUrl(rawUrl, signedHttpOrigin);
        String normalizedHost = uri.getHost().toLowerCase(Locale.ROOT);
        if (!allowedHosts.contains(normalizedHost)) {
            throw new SecurityPolicyException(
                    SecurityErrorCode.HOST_NOT_ALLOWED,
                    rawUrl,
                    "Host '" + normalizedHost + "' is not in allowed_hosts: " + allowedHosts
            );
        }
        return uri;
    }

    /**
     * Validates a URL allowing {@code http://} ONLY if {@code signedHttpOrigin} is non-null and
     * matches the exact bound {@code (host, effectivePort)}; otherwise strictly enforces {@code https://}.
     */
    public static URI validateHttpOrHttpsUrl(String rawUrl, SignedHttpOrigin signedHttpOrigin) {
        URI uri = validateUrlStructure(rawUrl);
        String scheme = uri.getScheme();
        if ("https".equalsIgnoreCase(scheme)) {
            return uri;
        }
        if ("http".equalsIgnoreCase(scheme) && signedHttpOrigin != null && signedHttpOrigin.matchesHttpUri(uri)) {
            return uri;
        }
        throw new SecurityPolicyException(
                SecurityErrorCode.INSECURE_SCHEME,
                rawUrl,
                "Only HTTPS URLs are permitted"
                        + (signedHttpOrigin != null ? " (except bound signed-HTTP origin " + signedHttpOrigin.displayAuthority() + ")" : "")
                        + ", got scheme '" + scheme + "'"
        );
    }

    /**
     * Validates that {@code rawUrl} is a strict, well-formed HTTPS URL without userinfo or backslash tricks.
     */
    public static URI validateHttpsUrl(String rawUrl) {
        return validateHttpOrHttpsUrl(rawUrl, null);
    }

    /**
     * Returns {@code true} if {@code host} is one of the canonical loopback hosts
     * ({@code 127.0.0.1}, {@code localhost}, or IPv6 loopback literal {@code [::1]}).
     */
    public static boolean isLoopbackHost(String host) {
        if (host == null || host.isBlank()) {
            return false;
        }
        String lower = host.toLowerCase(Locale.ROOT);
        return "127.0.0.1".equals(lower) || "localhost".equals(lower) || "[::1]".equals(lower);
    }

    /**
     * Validates a structured loopback-only {@code http://} URL for explicit local testing/bootstrap
     * without rewriting the host (preserving {@code 127.0.0.1}, {@code localhost}, and {@code [::1]} verbatim).
     */
    public static URI validateLoopbackHttpUrl(String rawUrl) {
        URI uri = validateUrlStructure(rawUrl);
        if (!"http".equalsIgnoreCase(uri.getScheme())) {
            throw new SecurityPolicyException(
                    SecurityErrorCode.INSECURE_SCHEME,
                    rawUrl,
                    "Expected http:// loopback URL, got scheme '" + uri.getScheme() + "'"
            );
        }
        if (!isLoopbackHost(uri.getHost())) {
            throw new SecurityPolicyException(
                    SecurityErrorCode.INSECURE_SCHEME,
                    rawUrl,
                    "Only HTTPS URLs are permitted for non-loopback hosts, got scheme 'http'"
            );
        }
        return uri;
    }

    /**
     * Validates URL syntax, scheme presence, userinfo absence, hostname validity, and port bounds
     * for {@code http://} or {@code https://} URLs without relaxing scheme policy.
     */
    public static URI validateUrlStructure(String rawUrl) {
        if (rawUrl == null || rawUrl.isBlank()) {
            throw new SecurityPolicyException(SecurityErrorCode.INVALID_URL, rawUrl, "URL must not be blank");
        }
        for (int i = 0; i < rawUrl.length(); i++) {
            char ch = rawUrl.charAt(i);
            if (ch <= 0x20 || ch == 0x7F || ch == '\\') {
                throw new SecurityPolicyException(
                        SecurityErrorCode.INVALID_URL,
                        rawUrl,
                        "URL contains illegal whitespace, control character, or backslash"
                );
            }
        }

        URI uri;
        try {
            uri = new URI(rawUrl);
        } catch (URISyntaxException e) {
            throw new SecurityPolicyException(SecurityErrorCode.INVALID_URL, rawUrl, "Malformed URL: " + e.getMessage(), e);
        }

        String scheme = uri.getScheme();
        if (scheme == null) {
            throw new SecurityPolicyException(SecurityErrorCode.INVALID_URL, rawUrl, "URL is missing scheme");
        }
        if (!"https".equalsIgnoreCase(scheme) && !"http".equalsIgnoreCase(scheme)) {
            throw new SecurityPolicyException(
                    SecurityErrorCode.INSECURE_SCHEME,
                    rawUrl,
                    "Only HTTPS URLs are permitted, got scheme '" + scheme + "'"
            );
        }

        if (uri.getRawUserInfo() != null || (uri.getRawAuthority() != null && uri.getRawAuthority().contains("@"))) {
            throw new SecurityPolicyException(
                    SecurityErrorCode.INVALID_URL,
                    rawUrl,
                    "URL userinfo ('user@host') is forbidden"
            );
        }

        String host = uri.getHost();
        if (host == null || host.isBlank()) {
            throw new SecurityPolicyException(SecurityErrorCode.INVALID_URL, rawUrl, "URL is missing a valid host");
        }
        try {
            normalizeAndValidateHost(host);
        } catch (IllegalArgumentException e) {
            throw new SecurityPolicyException(SecurityErrorCode.INVALID_URL, rawUrl, "URL host is invalid: " + e.getMessage(), e);
        }

        int port = uri.getPort();
        if (port == 0 || port > 65535) {
            throw new SecurityPolicyException(SecurityErrorCode.INVALID_URL, rawUrl, "URL port out of range: " + port);
        }

        return uri;
    }

    /**
     * Validates and lowercases an {@code allowed_hosts} hostname entry (no scheme, path, port, or wildcard).
     */
    public static String normalizeAndValidateHost(String rawHost) {
        if (rawHost == null || rawHost.isBlank()) {
            throw new IllegalArgumentException("Host must not be blank");
        }
        String trimmed = rawHost.trim();
        if (!trimmed.equals(rawHost)) {
            throw new IllegalArgumentException("Host must not have leading or trailing whitespace: '" + rawHost + "'");
        }
        if ("[::1]".equals(trimmed)) {
            return "[::1]";
        }
        if (trimmed.length() > 253) {
            throw new IllegalArgumentException("Host exceeds maximum DNS length of 253 characters");
        }
        if (trimmed.contains("://") || trimmed.contains("/") || trimmed.contains("\\")
                || trimmed.contains(":") || trimmed.contains("@") || trimmed.contains("*")) {
            throw new IllegalArgumentException("Host must be a plain hostname without scheme, port, path, or wildcard: '" + rawHost + "'");
        }

        String lower = trimmed.toLowerCase(Locale.ROOT);
        if (lower.startsWith(".") || lower.endsWith(".")) {
            throw new IllegalArgumentException("Host must not start or end with a dot: '" + rawHost + "'");
        }

        String[] labels = lower.split("\\.", -1);
        for (String label : labels) {
            if (label.isEmpty() || label.length() > 63) {
                throw new IllegalArgumentException("Invalid hostname label in '" + rawHost + "'");
            }
            if (label.startsWith("-") || label.endsWith("-")) {
                throw new IllegalArgumentException("Hostname label must not start or end with '-': '" + rawHost + "'");
            }
            for (int i = 0; i < label.length(); i++) {
                char ch = label.charAt(i);
                boolean valid = (ch >= 'a' && ch <= 'z') || (ch >= '0' && ch <= '9') || ch == '-';
                if (!valid) {
                    throw new IllegalArgumentException("Hostname contains illegal character '" + ch + "' in '" + rawHost + "'");
                }
            }
        }
        return lower;
    }
}
