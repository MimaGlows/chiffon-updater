package dev.chiffonupdater.core.security;

import dev.chiffonupdater.core.bootstrap.SsrfGuard;

import java.net.InetAddress;
import java.net.URI;
import java.util.Locale;
import java.util.Objects;

/**
 * Immutable primary-origin binding for constrained signed-HTTP transport ({@code chiffon-http://} /
 * {@code allow_signed_http = true}).
 *
 * <p>Security boundaries:
 * <ul>
 *   <li>Only URLs whose scheme is {@code http} AND whose normalized {@code (host, effectivePort)}
 *       EXACTLY match this bound primary origin may use cleartext HTTP; all third-party origins
 *       and other ports remain strictly HTTPS-only.</li>
 *   <li>{@link #allowPinnedPrivateHost()} is {@code true} ONLY when the bound host itself is an
 *       explicit private/loopback IP literal (RFC 1918, {@code 127.0.0.0/8}, {@code ::1}, IPv6 ULA,
 *       link-local, etc.) or {@code localhost} / {@code *.localhost} / {@code *.local}. Public
 *       domain names (such as FRP tunnel domains) ALWAYS keep {@code allowPinnedPrivateHost = false}
 *       so full {@link SsrfGuard} DNS validation still blocks DNS rebinding.</li>
 * </ul>
 */
public record SignedHttpOrigin(
        String host,
        int port,
        boolean allowPinnedPrivateHost
) {
    public SignedHttpOrigin {
        Objects.requireNonNull(host, "host");
        String normalized = normalizeOriginHost(host);
        if (normalized.isEmpty()) {
            throw new IllegalArgumentException("SignedHttpOrigin host must not be blank");
        }
        if (port < 1 || port > 65535) {
            throw new IllegalArgumentException("SignedHttpOrigin port must be in [1, 65535], got " + port);
        }
        host = normalized;
        // Enforce strict boundary: only explicit private/loopback literals or localhost/.local may pin private access
        boolean eligibleForPrivatePin = isExplicitPrivateOrLocalHost(normalized);
        allowPinnedPrivateHost = allowPinnedPrivateHost && eligibleForPrivatePin;
    }

    /**
     * Derives a {@link SignedHttpOrigin} from a validated {@code http://} primary URI.
     * Automatically sets {@code allowPinnedPrivateHost = true} ONLY if the URI host is an explicit
     * private/loopback IP literal or {@code localhost} / {@code *.localhost} / {@code *.local}.
     */
    public static SignedHttpOrigin fromHttpUri(URI uri) {
        Objects.requireNonNull(uri, "uri");
        String scheme = uri.getScheme();
        if (scheme == null || !"http".equalsIgnoreCase(scheme)) {
            throw new IllegalArgumentException("Expected http:// URI for SignedHttpOrigin, got: " + uri);
        }
        String rawHost = uri.getHost();
        if (rawHost == null || rawHost.isBlank()) {
            throw new IllegalArgumentException("URI is missing host: " + uri);
        }
        int effectivePort = effectivePort(uri);
        return fromHostAndPort(rawHost, effectivePort);
    }

    /**
     * Constructs a {@link SignedHttpOrigin} for a host and port (port &lt;= 0 defaults to 80).
     */
    public static SignedHttpOrigin fromHostAndPort(String rawHost, int port) {
        String normalized = normalizeOriginHost(rawHost);
        int effectivePort = port > 0 ? port : 80;
        boolean pinnedPrivate = isExplicitPrivateOrLocalHost(normalized);
        return new SignedHttpOrigin(normalized, effectivePort, pinnedPrivate);
    }

    /**
     * Returns {@code true} iff {@code uri} uses {@code http://} and matches this exact {@code (host, port)}.
     */
    public boolean matchesHttpUri(URI uri) {
        if (uri == null) {
            return false;
        }
        String scheme = uri.getScheme();
        if (scheme == null || !"http".equalsIgnoreCase(scheme)) {
            return false;
        }
        return matchesHostAndPort(uri);
    }

    /**
     * Returns {@code true} iff {@code uri} matches this exact {@code (host, effectivePort)} regardless of scheme.
     */
    public boolean matchesHostAndPort(URI uri) {
        if (uri == null || uri.getHost() == null || uri.getHost().isBlank()) {
            return false;
        }
        String candidateHost = normalizeOriginHost(uri.getHost());
        int candidatePort = effectivePort(uri);
        return this.host.equals(candidateHost) && this.port == candidatePort;
    }

    /**
     * Returns {@code true} iff {@code uri} is permitted to bypass the private/loopback IP check in
     * {@link SsrfGuard} because it matches this explicitly pinned LAN/loopback primary origin.
     */
    public boolean allowsPrivateTarget(URI uri) {
        return allowPinnedPrivateHost && matchesHostAndPort(uri);
    }

    public static int effectivePort(URI uri) {
        int port = uri.getPort();
        if (port > 0) {
            return port;
        }
        String scheme = uri.getScheme();
        if ("https".equalsIgnoreCase(scheme)) {
            return 443;
        }
        return 80;
    }

    public static boolean isExplicitPrivateOrLocalHost(String rawHost) {
        if (rawHost == null || rawHost.isBlank()) {
            return false;
        }
        String normalized = normalizeOriginHost(rawHost);
        String unbracketed = stripIpv6Brackets(normalized);
        if ("localhost".equals(unbracketed)
                || unbracketed.endsWith(".localhost")
                || unbracketed.endsWith(".local")) {
            return true;
        }
        InetAddress literal = SsrfGuard.parseIpLiteralOrNull(unbracketed);
        return literal != null && SsrfGuard.isBlockedAddress(literal);
    }

    public static String normalizeOriginHost(String rawHost) {
        if (rawHost == null) {
            return "";
        }
        String trimmed = rawHost.trim().toLowerCase(Locale.ROOT);
        if (trimmed.isEmpty()) {
            return "";
        }
        if (trimmed.startsWith("[") && trimmed.endsWith("]") && trimmed.length() > 2) {
            return trimmed;
        }
        if (trimmed.indexOf(':') >= 0) {
            return "[" + trimmed + "]";
        }
        return trimmed;
    }

    public String displayAuthority() {
        return port == 80 ? host : (host + ":" + port);
    }

    private static String stripIpv6Brackets(String host) {
        if (host.startsWith("[") && host.endsWith("]") && host.length() > 2) {
            return host.substring(1, host.length() - 1);
        }
        return host;
    }
}
