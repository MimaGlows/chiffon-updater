package dev.chiffonupdater.core.modrinth;

import dev.chiffonupdater.core.bootstrap.SsrfGuard;
import dev.chiffonupdater.core.packwiz.PackUrlEncoder;
import dev.chiffonupdater.core.security.HostPolicy;

import java.net.URI;
import java.time.Duration;
import java.util.ArrayList;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Objects;
import java.util.Set;

/**
 * Configuration for {@link ModrinthApiClient}, including optional mirror routing (e.g. {@code mod.mcimirror.top}),
 * download URL rewriting (same-path CDN proxy without extra {@code /modrinth} prefix), retry/backoff bounds,
 * and strict HTTPS + {@link SsrfGuard} enforcement.
 */
public record ModrinthClientConfig(
        URI apiBaseUri,
        String cdnHost,
        String mirrorHost,
        String mirrorApiPrefix,
        boolean rewriteDownloadUrls,
        String userAgent,
        Duration connectTimeout,
        Duration requestTimeout,
        int maxRetries,
        long initialBackoffMs,
        boolean allowLocalHttpForTesting,
        SsrfGuard.DnsResolver dnsResolver
) {
    public static final URI DEFAULT_API_BASE_URI = URI.create("https://api.modrinth.com");
    public static final String DEFAULT_CDN_HOST = "cdn.modrinth.com";
    public static final String DEFAULT_MIRROR_API_PREFIX = "/modrinth";
    public static final String DEFAULT_USER_AGENT = "ChiffonUpdater/0.2.0-alpha.2 (Java 21)";
    public static final Duration DEFAULT_CONNECT_TIMEOUT = Duration.ofSeconds(10);
    public static final Duration DEFAULT_REQUEST_TIMEOUT = Duration.ofSeconds(20);
    public static final int DEFAULT_MAX_RETRIES = 3;
    public static final long DEFAULT_INITIAL_BACKOFF_MS = 400L;

    public ModrinthClientConfig {
        apiBaseUri = apiBaseUri != null ? apiBaseUri : DEFAULT_API_BASE_URI;
        cdnHost = (cdnHost == null || cdnHost.isBlank()) ? DEFAULT_CDN_HOST : cdnHost.trim().toLowerCase(Locale.ROOT);
        if (mirrorHost != null && !mirrorHost.isBlank()) {
            String trimmed = mirrorHost.trim();
            // Allow user to pass either bare host ("mod.mcimirror.top") or full origin ("https://mod.mcimirror.top")
            if (trimmed.regionMatches(true, 0, "https://", 0, 8) || trimmed.regionMatches(true, 0, "http://", 0, 7)) {
                URI parsed = URI.create(trimmed);
                if (!allowLocalHttpForTesting && !"https".equalsIgnoreCase(parsed.getScheme())) {
                    throw new IllegalArgumentException("Modrinth mirror must use https://, got: " + trimmed);
                }
                trimmed = parsed.getHost() != null ? parsed.getHost() : trimmed;
            }
            mirrorHost = HostPolicy.normalizeAndValidateHost(trimmed);
        } else {
            mirrorHost = null;
        }
        if (mirrorApiPrefix == null || mirrorApiPrefix.isBlank()) {
            mirrorApiPrefix = DEFAULT_MIRROR_API_PREFIX;
        } else {
            String p = mirrorApiPrefix.trim();
            if (!p.startsWith("/")) {
                p = "/" + p;
            }
            while (p.length() > 1 && p.endsWith("/")) {
                p = p.substring(0, p.length() - 1);
            }
            mirrorApiPrefix = p;
        }
        userAgent = (userAgent == null || userAgent.isBlank()) ? DEFAULT_USER_AGENT : userAgent.trim();
        connectTimeout = (connectTimeout == null || connectTimeout.isNegative() || connectTimeout.isZero())
                ? DEFAULT_CONNECT_TIMEOUT : connectTimeout;
        requestTimeout = (requestTimeout == null || requestTimeout.isNegative() || requestTimeout.isZero())
                ? DEFAULT_REQUEST_TIMEOUT : requestTimeout;
        if (maxRetries < 0 || maxRetries > 6) {
            throw new IllegalArgumentException("maxRetries must be in [0, 6], got " + maxRetries);
        }
        if (initialBackoffMs < 0L || initialBackoffMs > 10_000L) {
            throw new IllegalArgumentException("initialBackoffMs must be in [0, 10000], got " + initialBackoffMs);
        }
        dnsResolver = dnsResolver != null ? dnsResolver : SsrfGuard.SYSTEM_DNS;
    }

    public static ModrinthClientConfig defaults() {
        return new ModrinthClientConfig(
                DEFAULT_API_BASE_URI,
                DEFAULT_CDN_HOST,
                null,
                DEFAULT_MIRROR_API_PREFIX,
                false,
                DEFAULT_USER_AGENT,
                DEFAULT_CONNECT_TIMEOUT,
                DEFAULT_REQUEST_TIMEOUT,
                DEFAULT_MAX_RETRIES,
                DEFAULT_INITIAL_BACKOFF_MS,
                false,
                SsrfGuard.SYSTEM_DNS
        );
    }

    public static ModrinthClientConfig withMirror(String mirrorHost, boolean rewriteDownloadUrls) {
        return new ModrinthClientConfig(
                DEFAULT_API_BASE_URI,
                DEFAULT_CDN_HOST,
                mirrorHost,
                DEFAULT_MIRROR_API_PREFIX,
                rewriteDownloadUrls,
                DEFAULT_USER_AGENT,
                DEFAULT_CONNECT_TIMEOUT,
                DEFAULT_REQUEST_TIMEOUT,
                DEFAULT_MAX_RETRIES,
                DEFAULT_INITIAL_BACKOFF_MS,
                false,
                SsrfGuard.SYSTEM_DNS
        );
    }

    /**
     * Resolves the effective API endpoint URI for a v2 path such as {@code /v2/search}.
     * When {@code mirrorHost} is configured on default production API base, routes to
     * {@code https://<mirrorHost><mirrorApiPrefix>/v2/...}.
     */
    public URI resolveApiEndpoint(String v2PathAndQuery) {
        Objects.requireNonNull(v2PathAndQuery, "v2PathAndQuery");
        String path = v2PathAndQuery.startsWith("/") ? v2PathAndQuery : ("/" + v2PathAndQuery);
        if (mirrorHost != null && DEFAULT_API_BASE_URI.equals(apiBaseUri)) {
            return URI.create("https://" + mirrorHost + mirrorApiPrefix + path);
        }
        String base = apiBaseUri.toASCIIString();
        while (base.endsWith("/")) {
            base = base.substring(0, base.length() - 1);
        }
        return URI.create(base + path);
    }

    /**
     * Normalizes &amp; RFC-3986 percent-encodes a Modrinth CDN download URL, and optionally rewrites
     * {@code cdn.modrinth.com} to {@code mirrorHost} as a same-path reverse proxy (preserving {@code /data/...}
     * directly WITHOUT prepending {@code /modrinth}).
     */
    public String rewriteDownloadUrl(String rawUrl) {
        if (rawUrl == null || rawUrl.isBlank()) {
            return rawUrl;
        }
        String normalized = PackUrlEncoder.normalizeRedirectLocation(rawUrl.trim());
        URI uri = URI.create(normalized);
        if (rewriteDownloadUrls && mirrorHost != null && uri.getHost() != null
                && uri.getHost().equalsIgnoreCase(cdnHost)) {
            String rawPath = uri.getRawPath() != null ? uri.getRawPath() : "";
            String rawQuery = uri.getRawQuery() != null ? ("?" + uri.getRawQuery()) : "";
            return "https://" + mirrorHost + rawPath + rawQuery;
        }
        return normalized;
    }

    /**
     * Returns all hosts that MUST be present in {@code allowed_hosts} for Modrinth downloads
     * (always includes {@code cdn.modrinth.com}, plus configured {@code mirrorHost} if set).
     */
    public List<String> requiredAllowedHosts() {
        Set<String> hosts = new LinkedHashSet<>();
        hosts.add(cdnHost);
        if (mirrorHost != null) {
            hosts.add(mirrorHost);
        }
        return new ArrayList<>(hosts);
    }
}
