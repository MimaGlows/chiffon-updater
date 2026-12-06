package dev.chiffonupdater.core.download;

import dev.chiffonupdater.core.bootstrap.BootstrapErrorCode;
import dev.chiffonupdater.core.bootstrap.BootstrapException;
import dev.chiffonupdater.core.bootstrap.SsrfGuard;
import dev.chiffonupdater.core.config.UpdaterConfig;
import dev.chiffonupdater.core.security.HostPolicy;
import dev.chiffonupdater.core.security.SecurityErrorCode;
import dev.chiffonupdater.core.security.SecurityPolicyException;
import dev.chiffonupdater.core.security.SignedHttpOrigin;

import java.net.URI;
import java.util.Objects;

/**
 * Validates every outbound URL (primary, mirror, cache-busted, and redirect targets) before making a request.
 * Production code always enforces HTTPS, {@code allowed_hosts} (where applicable), and {@link SsrfGuard}
 * (blocking loopback, RFC 1918 private networks, link-local, CGNAT, and IPv4-mapped IPv6 addresses, P1-2).
 *
 * <p>In constrained signed-HTTP mode ({@code allow_signed_http = true}), cleartext {@code http://} is permitted
 * EXCLUSIVELY for the exact bound primary {@link SignedHttpOrigin}; all third-party origins remain HTTPS-only,
 * {@code https:// -> http://} redirect downgrades are strictly forbidden, and plaintext credential transmission
 * over {@code http://} is hard-blocked.
 */
@FunctionalInterface
public interface UrlValidator {
    URI validate(String rawUrl) throws SecurityPolicyException;

    /**
     * When {@code true}, callers MUST refuse to transmit any credentials (passcodes, Authorization headers,
     * opaque auth headers/query grants) over a cleartext {@code http://} URI validated by this validator.
     */
    default boolean forbidsPlaintextCredentials() {
        return false;
    }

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
     * Creates a validator honoring {@link UpdaterConfig}'s {@code hostPolicy()} and optional bound
     * {@link SignedHttpOrigin} (non-null ONLY when {@code allow_signed_http = true} and {@code release_url}
     * uses {@code http://}).
     */
    static UrlValidator fromUpdaterConfig(UpdaterConfig config) {
        Objects.requireNonNull(config, "config");
        return fromHostPolicyWithSignedHttp(
                config.hostPolicy(),
                config.signedHttpOrigin().orElse(null),
                false,
                SsrfGuard.SYSTEM_DNS
        );
    }

    /**
     * Creates a validator enforcing {@code hostPolicy} + {@link SsrfGuard}, permitting cleartext {@code http://}
     * strictly for the exact {@code (host, port)} bound in {@code signedHttpOrigin}.
     */
    static UrlValidator fromHostPolicyWithSignedHttp(
            HostPolicy hostPolicy,
            SignedHttpOrigin signedHttpOrigin,
            boolean allowPrivateAndLoopbackForTesting,
            SsrfGuard.DnsResolver dnsResolver
    ) {
        Objects.requireNonNull(hostPolicy, "hostPolicy");
        if (signedHttpOrigin == null) {
            return fromHostPolicy(hostPolicy, allowPrivateAndLoopbackForTesting, dnsResolver);
        }
        return new UrlValidator() {
            @Override
            public URI validate(String rawUrl) throws SecurityPolicyException {
                URI uri = hostPolicy.validateAllowedUrl(rawUrl, signedHttpOrigin);
                if (!allowPrivateAndLoopbackForTesting) {
                    SsrfGuard.validateHostAndDnsAsSecurityPolicy(uri, signedHttpOrigin, dnsResolver);
                }
                return uri;
            }

            @Override
            public boolean forbidsPlaintextCredentials() {
                return true;
            }
        };
    }

    /**
     * Creates a handshake endpoint validator for {@link UpdaterConfig}.
     * Permits {@code http://} ONLY if {@code allow_signed_http = true} AND the target matches the exact
     * bound primary {@link SignedHttpOrigin}; otherwise enforces strict HTTPS + {@link SsrfGuard}.
     */
    static UrlValidator forHandshake(UpdaterConfig config) {
        return forHandshake(config, false, SsrfGuard.SYSTEM_DNS);
    }

    static UrlValidator forHandshake(
            UpdaterConfig config,
            boolean allowPrivateAndLoopbackForTesting,
            SsrfGuard.DnsResolver dnsResolver
    ) {
        Objects.requireNonNull(config, "config");
        SignedHttpOrigin origin = config.signedHttpOrigin().orElse(null);
        if (origin == null) {
            return httpsWithSsrfGuard(allowPrivateAndLoopbackForTesting, dnsResolver);
        }
        return new UrlValidator() {
            @Override
            public URI validate(String rawUrl) throws SecurityPolicyException {
                URI uri = HostPolicy.validateHttpOrHttpsUrl(rawUrl, origin);
                if (!allowPrivateAndLoopbackForTesting) {
                    SsrfGuard.validateHostAndDnsAsSecurityPolicy(uri, origin, dnsResolver);
                }
                return uri;
            }

            @Override
            public boolean forbidsPlaintextCredentials() {
                return true;
            }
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
        return new UrlValidator() {
            @Override
            public URI validate(String rawUrl) throws SecurityPolicyException {
                URI uri = HostPolicy.validateHttpsUrl(rawUrl);
                if (!allowPrivateAndLoopbackForTesting) {
                    SsrfGuard.validateHostAndDnsAsSecurityPolicy(uri.getHost(), rawUrl, dnsResolver);
                }
                return uri;
            }

            @Override
            public boolean forbidsPlaintextCredentials() {
                return true;
            }
        };
    }

    /**
     * Red Line 4: Strictly forbids any redirect downgrade from {@code https://} to {@code http://}
     * (or any non-HTTPS scheme), even when {@code allow_signed_http = true}.
     */
    static void rejectHttpsToHttpDowngrade(URI fromUri, URI toUri) throws SecurityPolicyException {
        if (fromUri == null || toUri == null) {
            return;
        }
        String fromScheme = fromUri.getScheme();
        String toScheme = toUri.getScheme();
        if ("https".equalsIgnoreCase(fromScheme) && !"https".equalsIgnoreCase(toScheme)) {
            throw new SecurityPolicyException(
                    SecurityErrorCode.INSECURE_SCHEME,
                    toUri.toASCIIString(),
                    "Redirect protocol downgrade from https:// to " + toScheme + ":// is strictly forbidden"
            );
        }
    }

    /**
     * Bootstrap variant of {@link #rejectHttpsToHttpDowngrade(URI, URI)}.
     */
    static void rejectHttpsToHttpDowngradeForBootstrap(URI fromUri, URI toUri) {
        if (fromUri == null || toUri == null) {
            return;
        }
        String fromScheme = fromUri.getScheme();
        String toScheme = toUri.getScheme();
        if ("https".equalsIgnoreCase(fromScheme) && !"https".equalsIgnoreCase(toScheme)) {
            throw new BootstrapException(
                    BootstrapErrorCode.INSECURE_SCHEME,
                    "Redirect protocol downgrade from https:// to " + toScheme + ":// is strictly forbidden"
            );
        }
    }
}
