package dev.chiffonupdater.server.security;

import com.sun.net.httpserver.HttpExchange;
import dev.chiffonupdater.core.bootstrap.SsrfGuard;

import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.util.ArrayList;
import java.util.List;
import java.util.Objects;
import java.util.Set;

/**
 * Resolves the effective client IP address and reverse-proxy HTTPS status, honoring
 * {@code X-Forwarded-For} / {@code X-Real-IP} / {@code X-Forwarded-Proto} ONLY when
 * {@code trustProxyHeaders == true} AND the direct TCP socket peer matches {@code trustedProxyCidrs}.
 *
 * <p>P1-2: All IP literal parsing is strictly syntactic via {@link SsrfGuard#parseIpLiteralOrNull(String)}
 * and {@link InetAddress#getByAddress(byte[])}. NEVER calls blocking {@link InetAddress#getByName(String)}
 * on untrusted headers or CIDR entries, so spoofed hex-looking hostnames (e.g. {@code cafe.de},
 * {@code dead.beef}) or malformed IP strings (e.g. {@code 1.2.3.4.5}) are immediately discarded without DNS.
 */
public final class ClientIpResolver {
    public static final Set<String> DEFAULT_TRUSTED_PROXIES = Set.of("127.0.0.1", "::1", "0:0:0:0:0:0:0:1");
    public static final List<String> DEFAULT_TRUSTED_PROXY_CIDRS = List.of("127.0.0.1/32", "::1/128");

    private record CidrRule(byte[] networkBytes, int prefixLength) {
        boolean matches(InetAddress address) {
            byte[] candidate = address.getAddress();
            if (candidate.length != networkBytes.length) {
                return false;
            }
            int fullBytes = prefixLength / 8;
            int remainingBits = prefixLength % 8;
            for (int i = 0; i < fullBytes; i++) {
                if (candidate[i] != networkBytes[i]) {
                    return false;
                }
            }
            if (remainingBits > 0) {
                int mask = (0xFF << (8 - remainingBits)) & 0xFF;
                if ((candidate[fullBytes] & mask) != (networkBytes[fullBytes] & mask)) {
                    return false;
                }
            }
            return true;
        }
    }

    private final boolean trustProxyHeaders;
    private final boolean trustCfConnectingIp;
    private final List<CidrRule> trustedCidrs;
    private final java.util.function.Consumer<String> warningSink;
    private final java.util.Set<String> warnedUntrustedPeers = java.util.concurrent.ConcurrentHashMap.newKeySet();

    /**
     * Backward-compatible constructor trusting the given proxy IPs/CIDRs when headers are present.
     */
    public ClientIpResolver(Set<String> trustedProxies) {
        this(true, trustedProxies != null ? List.copyOf(trustedProxies) : DEFAULT_TRUSTED_PROXY_CIDRS, false, null);
    }

    public ClientIpResolver(boolean trustProxyHeaders, List<String> trustedProxyCidrs) {
        this(trustProxyHeaders, trustedProxyCidrs, false, System.err::println);
    }

    public ClientIpResolver(
            boolean trustProxyHeaders,
            List<String> trustedProxyCidrs,
            java.util.function.Consumer<String> warningSink
    ) {
        this(trustProxyHeaders, trustedProxyCidrs, false, warningSink);
    }

    public ClientIpResolver(
            boolean trustProxyHeaders,
            List<String> trustedProxyCidrs,
            boolean trustCfConnectingIp,
            java.util.function.Consumer<String> warningSink
    ) {
        this.trustProxyHeaders = trustProxyHeaders;
        this.trustCfConnectingIp = trustCfConnectingIp;
        this.warningSink = warningSink;
        List<CidrRule> parsed = new ArrayList<>();
        if (trustedProxyCidrs != null) {
            for (String entry : trustedProxyCidrs) {
                if (entry != null && !entry.isBlank()) {
                    parsed.add(parseCidr(entry.trim()));
                }
            }
        }
        this.trustedCidrs = List.copyOf(parsed);
    }

    public boolean trustProxyHeaders() {
        return trustProxyHeaders;
    }

    /**
     * Returns {@code true} ONLY when {@code trustProxyHeaders == true} AND the direct TCP peer matches
     * one of {@code trustedProxyCidrs}.
     */
    public boolean isFromTrustedProxy(HttpExchange exchange) {
        Objects.requireNonNull(exchange, "exchange");
        if (!trustProxyHeaders || trustedCidrs.isEmpty()) {
            return false;
        }
        InetSocketAddress remote = exchange.getRemoteAddress();
        if (remote == null || remote.getAddress() == null) {
            return false;
        }
        return matchesAnyCidr(remote.getAddress());
    }

    /**
     * Returns {@code true} ONLY when the request arrived via a trusted reverse proxy AND carries
     * {@code X-Forwarded-Proto: https}.
     */
    public boolean isHttpsViaTrustedProxy(HttpExchange exchange) {
        if (!isFromTrustedProxy(exchange)) {
            return false;
        }
        String proto = exchange.getRequestHeaders().getFirst("X-Forwarded-Proto");
        if (proto == null || proto.isBlank()) {
            return false;
        }
        String first = proto.split(",", 2)[0].trim();
        return "https".equalsIgnoreCase(first);
    }

    public String resolve(HttpExchange exchange) {
        Objects.requireNonNull(exchange, "exchange");
        InetSocketAddress remote = exchange.getRemoteAddress();
        String peerIp = (remote != null && remote.getAddress() != null)
                ? remote.getAddress().getHostAddress()
                : "unknown";

        if (!isFromTrustedProxy(exchange)) {
            if (trustProxyHeaders && warningSink != null && hasAnyProxyIpHeader(exchange)
                    && warnedUntrustedPeers.size() < 64 && warnedUntrustedPeers.add(peerIp)) {
                warningSink.accept("[WARN] [Chiffon ClientIpResolver] Ignoring X-Forwarded-For/CF-Connecting-IP/X-Real-IP "
                        + "from untrusted proxy peer '" + peerIp + "' (not matched by trusted_proxy_cidrs). "
                        + "If running behind Docker/reverse proxy, add your proxy subnet (e.g. 172.16.0.0/12) to trusted_proxy_cidrs.");
            }
            return peerIp;
        }

        // F-07: Only trust Cloudflare CF-Connecting-IP when explicitly enabled via trust_cf_connecting_ip=true
        // AND the direct TCP peer matches trusted_proxy_cidrs (prevents spoofing behind generic Nginx/Caddy proxies).
        if (trustCfConnectingIp) {
            String cfIp = exchange.getRequestHeaders().getFirst("CF-Connecting-IP");
            if (cfIp != null && !cfIp.isBlank()) {
                String sanitizedCf = parseCanonicalIpLiteralOrNull(cfIp.trim());
                if (sanitizedCf != null) {
                    return sanitizedCf;
                }
            }
        }

        List<String> xffValues = exchange.getRequestHeaders().get("X-Forwarded-For");
        if (xffValues == null || xffValues.isEmpty()) {
            String realIp = exchange.getRequestHeaders().getFirst("X-Real-IP");
            if (realIp != null && !realIp.isBlank()) {
                String sanitized = parseCanonicalIpLiteralOrNull(realIp.trim());
                return sanitized != null ? sanitized : peerIp;
            }
            return peerIp;
        }

        // Walk X-Forwarded-For from right to left, skipping trusted proxy hops so spoofed leftmost values cannot win
        String joined = String.join(",", xffValues);
        String[] hops = joined.split(",");
        for (int i = hops.length - 1; i >= 0; i--) {
            String candidate = hops[i].trim();
            if (candidate.isEmpty()) {
                continue;
            }
            InetAddress parsed = SsrfGuard.parseIpLiteralOrNull(candidate);
            if (parsed != null && !matchesAnyCidr(parsed)) {
                return parsed.getHostAddress();
            }
        }
        return peerIp;
    }

    /**
     * Pure syntactic IP literal canonicalizer returning {@code null} for any non-IP string
     * (such as {@code cafe.de}, {@code dead.beef}, or {@code 1.2.3.4.5}) without ever invoking DNS.
     */
    public static String parseCanonicalIpLiteralOrNull(String raw) {
        InetAddress addr = SsrfGuard.parseIpLiteralOrNull(raw);
        return addr != null ? addr.getHostAddress() : null;
    }

    private boolean matchesAnyCidr(InetAddress addr) {
        for (CidrRule rule : trustedCidrs) {
            if (rule.matches(addr)) {
                return true;
            }
        }
        return false;
    }

    public static void validateCidr(String raw) {
        parseCidr(raw);
    }

    private static CidrRule parseCidr(String raw) {
        String ipPart;
        Integer prefix = null;
        int slash = raw.indexOf('/');
        if (slash >= 0) {
            ipPart = raw.substring(0, slash).trim();
            String prefixStr = raw.substring(slash + 1).trim();
            try {
                prefix = Integer.parseInt(prefixStr);
            } catch (NumberFormatException e) {
                throw new IllegalArgumentException("Invalid CIDR prefix length in '" + raw + "'", e);
            }
        } else {
            ipPart = raw.trim();
        }

        if (ipPart.isEmpty()) {
            throw new IllegalArgumentException("Empty IP in CIDR '" + raw + "'");
        }
        InetAddress addr = SsrfGuard.parseIpLiteralOrNull(ipPart);
        if (addr == null) {
            throw new IllegalArgumentException("Invalid IP literal in CIDR '" + raw + "'");
        }
        byte[] bytes = addr.getAddress();
        int maxBits = bytes.length * 8;
        int effectivePrefix = (prefix != null) ? prefix : maxBits;
        if (effectivePrefix <= 0 || effectivePrefix > maxBits) {
            throw new IllegalArgumentException(effectivePrefix == 0
                    ? "Wildcard /0 CIDR is forbidden in trusted_proxy_cidrs: '" + raw + "'"
                    : "CIDR prefix length out of range [1," + maxBits + "] in '" + raw + "'");
        }
        return new CidrRule(bytes, effectivePrefix);
    }

    private static boolean hasAnyProxyIpHeader(HttpExchange exchange) {
        return exchange.getRequestHeaders().getFirst("X-Forwarded-For") != null
                || exchange.getRequestHeaders().getFirst("CF-Connecting-IP") != null
                || exchange.getRequestHeaders().getFirst("X-Real-IP") != null;
    }
}
