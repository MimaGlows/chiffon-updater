package dev.chiffonupdater.cli.util;

import dev.chiffonupdater.core.download.UrlValidator;
import dev.chiffonupdater.core.security.HostPolicy;
import dev.chiffonupdater.core.security.SecurityErrorCode;
import dev.chiffonupdater.core.security.SecurityPolicyException;

import java.net.URI;
import java.net.URISyntaxException;
import java.util.Collection;
import java.util.Collections;
import java.util.LinkedHashSet;
import java.util.Locale;
import java.util.Objects;
import java.util.Set;

/**
 * URL validator for {@code chiffon-updater-cli}:
 * <ul>
 *   <li>All non-loopback hosts strictly enforce {@link HostPolicy} (HTTPS + {@code allowed_hosts}).</li>
 *   <li>Local loopback hosts ({@code 127.0.0.1}, {@code localhost}, {@code ::1}) may use {@code http://}
 *       for local pre-publish verification when enabled, while still enforcing host allowlist and URL hygiene.</li>
 * </ul>
 */
public final class CliUrlValidator implements UrlValidator {
    private final HostPolicy strictHostPolicy;
    private final Set<String> allowedHosts;
    private final boolean allowLoopbackHttp;

    public CliUrlValidator(Collection<String> allowedHosts, boolean allowLoopbackHttp) {
        Objects.requireNonNull(allowedHosts, "allowedHosts");
        if (allowedHosts.isEmpty()) {
            throw new IllegalArgumentException("allowedHosts must not be empty");
        }
        Set<String> normalized = new LinkedHashSet<>();
        Set<String> hostPolicyEligible = new LinkedHashSet<>();
        for (String host : allowedHosts) {
            String h = normalizeHostAllowingIpv6Loopback(host);
            normalized.add(h);
            if (!"::1".equals(h) && !"[::1]".equals(h)) {
                hostPolicyEligible.add(h);
            }
        }
        this.allowedHosts = Collections.unmodifiableSet(normalized);
        this.strictHostPolicy = hostPolicyEligible.isEmpty() ? null : new HostPolicy(hostPolicyEligible);
        this.allowLoopbackHttp = allowLoopbackHttp;
    }

    public static boolean isLoopbackHost(String host) {
        if (host == null) {
            return false;
        }
        String lower = host.toLowerCase(Locale.ROOT);
        return "127.0.0.1".equals(lower) || "localhost".equals(lower) || "::1".equals(lower) || "[::1]".equals(lower);
    }

    public static String normalizeHostAllowingIpv6Loopback(String rawHost) {
        if (rawHost == null || rawHost.isBlank()) {
            throw new IllegalArgumentException("Host must not be blank");
        }
        String trimmed = rawHost.trim().toLowerCase(Locale.ROOT);
        if ("::1".equals(trimmed) || "[::1]".equals(trimmed)) {
            return "::1";
        }
        return HostPolicy.normalizeAndValidateHost(rawHost);
    }

    public static URI validateBaseUrl(String rawUrl) {
        URI uri = parseBasicHttpOrHttps(rawUrl);
        String host = normalizeHostAllowingIpv6Loopback(uri.getHost());
        if ("http".equalsIgnoreCase(uri.getScheme()) && !isLoopbackHost(host)) {
            throw new SecurityPolicyException(
                    SecurityErrorCode.INSECURE_SCHEME,
                    rawUrl,
                    "Non-loopback URLs must use HTTPS, got: " + rawUrl
            );
        }
        return uri;
    }

    @Override
    public URI validate(String rawUrl) throws SecurityPolicyException {
        URI uri = parseBasicHttpOrHttps(rawUrl);
        String normalizedHost = normalizeHostAllowingIpv6Loopback(uri.getHost());
        String scheme = uri.getScheme().toLowerCase(Locale.ROOT);

        if ("https".equals(scheme)) {
            if (strictHostPolicy != null && !"::1".equals(normalizedHost)) {
                return strictHostPolicy.validateAllowedUrl(rawUrl);
            }
            if (!allowedHosts.contains(normalizedHost)) {
                throw new SecurityPolicyException(
                        SecurityErrorCode.HOST_NOT_ALLOWED,
                        rawUrl,
                        "Host '" + normalizedHost + "' is not in allowed_hosts: " + allowedHosts
                );
            }
            return uri;
        }

        // HTTP is ONLY permitted for loopback hosts when allowLoopbackHttp is enabled
        if (!allowLoopbackHttp || !isLoopbackHost(normalizedHost)) {
            throw new SecurityPolicyException(
                    SecurityErrorCode.INSECURE_SCHEME,
                    rawUrl,
                    "Only HTTPS URLs are permitted for remote hosts (local HTTP is only allowed for loopback): " + rawUrl
            );
        }
        if (!allowedHosts.contains(normalizedHost)) {
            throw new SecurityPolicyException(
                    SecurityErrorCode.HOST_NOT_ALLOWED,
                    rawUrl,
                    "Loopback host '" + normalizedHost + "' is not in allowed_hosts: " + allowedHosts
            );
        }
        return uri;
    }

    private static URI parseBasicHttpOrHttps(String rawUrl) {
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
        if (scheme == null || (!"https".equalsIgnoreCase(scheme) && !"http".equalsIgnoreCase(scheme))) {
            throw new SecurityPolicyException(
                    SecurityErrorCode.INSECURE_SCHEME,
                    rawUrl,
                    "Unsupported URL scheme: " + scheme
            );
        }
        if (uri.getRawUserInfo() != null || (uri.getRawAuthority() != null && uri.getRawAuthority().contains("@"))) {
            throw new SecurityPolicyException(SecurityErrorCode.INVALID_URL, rawUrl, "URL userinfo is forbidden");
        }
        String host = uri.getHost();
        if (host == null || host.isBlank()) {
            throw new SecurityPolicyException(SecurityErrorCode.INVALID_URL, rawUrl, "URL is missing a valid host");
        }
        int port = uri.getPort();
        if (port == 0 || port > 65535) {
            throw new SecurityPolicyException(SecurityErrorCode.INVALID_URL, rawUrl, "URL port out of range: " + port);
        }
        return uri;
    }
}
