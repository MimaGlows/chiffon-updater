package dev.chiffonupdater.core.download;

import dev.chiffonupdater.core.bootstrap.SsrfGuard;
import dev.chiffonupdater.core.security.HostPolicy;
import dev.chiffonupdater.core.security.SecurityPolicyException;

import java.net.URI;
import java.util.Objects;

/**
 * Validates every outbound URL (primary, mirror, cache-busted, and redirect targets) before making a request.
 * Production code always enforces HTTPS, {@code allowed_hosts} (where applicable), and {@link SsrfGuard}
 * (blocking loopback, RFC 1918 private networks, link-local, CGNAT, and IPv4-mapped IPv6 addresses, P1-2).
 */
@FunctionalInterface
public interface UrlValidator {
    URI validate(String rawUrl) throws SecurityPolicyException;

    /**
     * Strict production validator: enforces HTTPS + {@code allowed_hosts} + {@link SsrfGuard}.
     */
    static UrlValidator fromHostPolicy(HostPolicy hostPolicy) {
        return fromHostPolicy(hostPolicy, false, SsrfGuard.SYSTEM_DNS);
    }

    /**
     * Controlled validator allowing unit tests to inject a custom {@link SsrfGuard.DnsResolver}
     * or explicitly opt in to loopback/private addresses for local test servers.
     */
    static UrlValidator fromHostPolicy(
            HostPolicy hostPolicy,
            boolean allowPrivateAndLoopbackForTesting,
            SsrfGuard.DnsResolver dnsResolver
    ) {
        Objects.requireNonNull(hostPolicy, "hostPolicy");
        return rawUrl -> {
            URI uri = hostPolicy.validateAllowedUrl(rawUrl);
            if (!allowPrivateAndLoopbackForTesting) {
                SsrfGuard.validateHostAndDnsAsSecurityPolicy(uri.getHost(), rawUrl, dnsResolver);
            }
            return uri;
        };
    }

    /**
     * Strict production HTTPS + {@link SsrfGuard} validator (for explicitly configured endpoints
     * independent of CDN {@code allowed_hosts}, such as {@code verify_url} and {@code /pack/auth}).
     */
    static UrlValidator httpsWithSsrfGuard() {
        return httpsWithSsrfGuard(false, SsrfGuard.SYSTEM_DNS);
    }

    /**
     * Controlled HTTPS + {@link SsrfGuard} validator supporting custom DNS resolver injection in tests.
     */
    static UrlValidator httpsWithSsrfGuard(
            boolean allowPrivateAndLoopbackForTesting,
            SsrfGuard.DnsResolver dnsResolver
    ) {
        return rawUrl -> {
            URI uri = HostPolicy.validateHttpsUrl(rawUrl);
            if (!allowPrivateAndLoopbackForTesting) {
                SsrfGuard.validateHostAndDnsAsSecurityPolicy(uri.getHost(), rawUrl, dnsResolver);
            }
            return uri;
        };
    }
}
