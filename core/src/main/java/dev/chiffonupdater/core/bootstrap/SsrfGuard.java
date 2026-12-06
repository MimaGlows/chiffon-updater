package dev.chiffonupdater.core.bootstrap;

import dev.chiffonupdater.core.security.HostPolicy;
import dev.chiffonupdater.core.security.SecurityErrorCode;
import dev.chiffonupdater.core.security.SecurityPolicyException;
import dev.chiffonupdater.core.security.SignedHttpOrigin;

import java.net.Inet4Address;
import java.net.Inet6Address;
import java.net.InetAddress;
import java.net.URI;
import java.net.UnknownHostException;
import java.util.Locale;
import java.util.Objects;

/**
 * Enforces HTTPS-only transport and anti-SSRF host/DNS checks for {@code chiffon://} bootstrap discovery.
 *
 * <p>Blocks loopback ({@code 127.0.0.0/8}, {@code ::1}), link-local ({@code 169.254.0.0/16}, {@code fe80::/10}),
 * private networks ({@code 10/8}, {@code 172.16/12}, {@code 192.168/16}, {@code fc00::/7}), CGNAT ({@code 100.64/10}),
 * unspecified ({@code 0.0.0.0/8}, {@code ::}), multicast, and IPv4-mapped IPv6 equivalents.
 */
public final class SsrfGuard {
    @FunctionalInterface
    public interface DnsResolver {
        InetAddress[] resolveAll(String host) throws UnknownHostException;
    }

    public static final DnsResolver SYSTEM_DNS = InetAddress::getAllByName;

    private SsrfGuard() {
    }

    /**
     * Validates a target URL before sending any HTTP request (including redirect hops).
     */
    public static URI validateTargetUrl(
            URI uri,
            boolean allowPrivateAndLoopbackHttp,
            DnsResolver dnsResolver
    ) {
        return validateTargetUrl(uri, allowPrivateAndLoopbackHttp, null, dnsResolver);
    }

    /**
     * Validates a target URL with optional constrained {@link SignedHttpOrigin} binding.
     *
     * <p>Cleartext {@code http://} is permitted ONLY when {@code allowPrivateAndLoopbackHttp} is {@code true}
     * OR when {@code signedHttpOrigin} is non-null AND matches the exact {@code (host, effectivePort)}.
     * Private/loopback IP targets are permitted ONLY when {@code allowPrivateAndLoopbackHttp} is {@code true}
     * OR when {@code signedHttpOrigin.allowsPrivateTarget(uri)} is {@code true} (explicit LAN/loopback direct binding);
     * cross-host or cross-port private targets are ALWAYS blocked with {@link BootstrapErrorCode#SSRF_BLOCKED}.
     */
    public static URI validateTargetUrl(
            URI uri,
            boolean allowPrivateAndLoopbackHttp,
            SignedHttpOrigin signedHttpOrigin,
            DnsResolver dnsResolver
    ) {
        Objects.requireNonNull(uri, "uri");
        DnsResolver resolver = dnsResolver != null ? dnsResolver : SYSTEM_DNS;
        String raw = uri.toASCIIString();

        String scheme = uri.getScheme();
        if (scheme == null || scheme.isBlank()) {
            throw new BootstrapException(BootstrapErrorCode.INVALID_URI, "Target URL is missing scheme: " + raw);
        }
        boolean isHttps = "https".equalsIgnoreCase(scheme);
        boolean isHttp = "http".equalsIgnoreCase(scheme);
        if (!isHttps) {
            boolean allowedSignedHttp = isHttp && signedHttpOrigin != null && signedHttpOrigin.matchesHttpUri(uri);
            if (isHttp && (allowPrivateAndLoopbackHttp || allowedSignedHttp)) {
                validateStructureAllowingHttp(raw);
            } else {
                throw new BootstrapException(
                        BootstrapErrorCode.INSECURE_SCHEME,
                        "Only https:// is allowed for bootstrap requests"
                                + (signedHttpOrigin != null ? " (except bound signed-HTTP origin " + signedHttpOrigin.displayAuthority() + ")" : "")
                                + ", got scheme '" + scheme + "'"
                );
            }
        } else {
            try {
                HostPolicy.validateHttpsUrl(raw);
            } catch (SecurityPolicyException e) {
                BootstrapErrorCode code = e.getErrorCode() == SecurityErrorCode.INSECURE_SCHEME
                        ? BootstrapErrorCode.INSECURE_SCHEME
                        : BootstrapErrorCode.INVALID_URI;
                throw new BootstrapException(code, e.getMessage(), e);
            }
        }

        String host = uri.getHost();
        if (host == null || host.isBlank()) {
            throw new BootstrapException(BootstrapErrorCode.INVALID_URI, "Target URL is missing host: " + raw);
        }

        if (allowPrivateAndLoopbackHttp) {
            return uri;
        }
        if (signedHttpOrigin != null && signedHttpOrigin.allowsPrivateTarget(uri)) {
            return uri;
        }

        validateHostAndDns(host, resolver);
        return uri;
    }

    /**
     * Validates host/DNS against SSRF ranges with optional {@link SignedHttpOrigin} explicit-LAN pin.
     * Any cross-host or cross-port private/loopback target is ALWAYS rejected with {@link SecurityErrorCode#SSRF_BLOCKED}.
     */
    public static void validateHostAndDnsAsSecurityPolicy(
            URI uri,
            SignedHttpOrigin signedHttpOrigin,
            DnsResolver dnsResolver
    ) {
        Objects.requireNonNull(uri, "uri");
        if (signedHttpOrigin != null && signedHttpOrigin.allowsPrivateTarget(uri)) {
            return;
        }
        validateHostAndDnsAsSecurityPolicy(uri.getHost(), uri.toASCIIString(), dnsResolver);
    }

    /**
     * Validates a target URL and translates SSRF/scheme/URI violations to {@link SecurityPolicyException}
     * for {@link dev.chiffonupdater.core.download.UrlValidator} callers ({@code ManifestHttpFetcher},
     * {@code DownloadEngine}, {@code HandshakeClient}, {@code HandshakeDownloadAuthorizer}).
     */
    public static URI validateAsSecurityPolicy(
            URI uri,
            boolean allowPrivateAndLoopbackHttp,
            DnsResolver dnsResolver
    ) {
        try {
            return validateTargetUrl(uri, allowPrivateAndLoopbackHttp, dnsResolver);
        } catch (BootstrapException e) {
            SecurityErrorCode code = switch (e.errorCode()) {
                case SSRF_BLOCKED -> SecurityErrorCode.SSRF_BLOCKED;
                case INSECURE_SCHEME -> SecurityErrorCode.INSECURE_SCHEME;
                default -> SecurityErrorCode.INVALID_URL;
            };
            throw new SecurityPolicyException(code, uri != null ? uri.toASCIIString() : null, e.getMessage(), e);
        }
    }

    /**
     * Validates host/DNS against SSRF ranges and throws {@link SecurityPolicyException}
     * ({@link SecurityErrorCode#SSRF_BLOCKED}) on any non-public or loopback target.
     */
    public static void validateHostAndDnsAsSecurityPolicy(
            String rawHost,
            String targetForDiagnostics,
            DnsResolver dnsResolver
    ) {
        try {
            validateHostAndDns(rawHost, dnsResolver);
        } catch (BootstrapException e) {
            SecurityErrorCode code = e.errorCode() == BootstrapErrorCode.SSRF_BLOCKED
                    ? SecurityErrorCode.SSRF_BLOCKED
                    : SecurityErrorCode.INVALID_URL;
            throw new SecurityPolicyException(code, targetForDiagnostics, e.getMessage(), e);
        }
    }

    /**
     * Validates both literal host text and all DNS-resolved IP addresses against forbidden SSRF ranges.
     */
    public static void validateHostAndDns(String rawHost, DnsResolver dnsResolver) {
        if (rawHost == null || rawHost.isBlank()) {
            throw new BootstrapException(BootstrapErrorCode.INVALID_URI, "Host must not be blank");
        }
        String host = stripIpv6Brackets(rawHost.trim()).toLowerCase(Locale.ROOT);
        if ("localhost".equals(host) || host.endsWith(".localhost")) {
            throw new BootstrapException(
                    BootstrapErrorCode.SSRF_BLOCKED,
                    "Blocked loopback hostname: " + host
            );
        }

        // Check numeric IP literals directly before DNS lookup
        InetAddress literal = parseIpLiteralOrNull(host);
        if (literal != null) {
            if (isBlockedAddress(literal)) {
                throw new BootstrapException(
                        BootstrapErrorCode.SSRF_BLOCKED,
                        "Blocked non-public IP address: " + literal.getHostAddress()
                );
            }
            return;
        }

        DnsResolver resolver = dnsResolver != null ? dnsResolver : SYSTEM_DNS;
        InetAddress[] resolved;
        try {
            resolved = resolver.resolveAll(host);
        } catch (UnknownHostException e) {
            throw new BootstrapException(
                    BootstrapErrorCode.NETWORK_ERROR,
                    "Failed to resolve host '" + host + "': " + e.getMessage(),
                    e
            );
        }
        if (resolved == null || resolved.length == 0) {
            throw new BootstrapException(
                    BootstrapErrorCode.NETWORK_ERROR,
                    "DNS resolution returned no addresses for host '" + host + "'"
            );
        }
        for (InetAddress addr : resolved) {
            if (addr == null || isBlockedAddress(addr)) {
                String ip = addr != null ? addr.getHostAddress() : "null";
                throw new BootstrapException(
                        BootstrapErrorCode.SSRF_BLOCKED,
                        "Host '" + host + "' resolved to blocked internal/non-public IP address: " + ip
                );
            }
        }
    }

    public static boolean isBlockedAddress(InetAddress address) {
        if (address == null) {
            return true;
        }
        if (address.isAnyLocalAddress()
                || address.isLoopbackAddress()
                || address.isLinkLocalAddress()
                || address.isSiteLocalAddress()
                || address.isMulticastAddress()) {
            return true;
        }
        byte[] bytes = address.getAddress();
        if (bytes.length == 4) {
            return isBlockedIpv4Bytes(bytes[0] & 0xFF, bytes[1] & 0xFF, bytes[2] & 0xFF, bytes[3] & 0xFF);
        }
        if (bytes.length == 16) {
            // IPv6 Unique Local Address (ULA): fc00::/7
            int b0 = bytes[0] & 0xFF;
            if ((b0 & 0xFE) == 0xFC) {
                return true;
            }
            // IPv6 link-local fe80::/10 (defense-in-depth alongside isLinkLocalAddress)
            int b1 = bytes[1] & 0xFF;
            if (b0 == 0xFE && (b1 & 0xC0) == 0x80) {
                return true;
            }
            // IPv4-mapped IPv6 address (::ffff:a.b.c.d)
            if (isIpv4MappedIpv6(bytes)) {
                return isBlockedIpv4Bytes(bytes[12] & 0xFF, bytes[13] & 0xFF, bytes[14] & 0xFF, bytes[15] & 0xFF);
            }
            // NAT64 well-known prefix 64:ff9b::/96 (RFC 6052) and local-use 64:ff9b:1::/48 (RFC 8215)
            if (isNat64Ipv6(bytes)) {
                return true;
            }
            // 6to4 transition prefix 2002::/16 (RFC 3056) — embeds arbitrary IPv4
            if (b0 == 0x20 && b1 == 0x02) {
                return true;
            }
            // Teredo tunneling prefix 2001:0000::/32 (RFC 4380)
            if (b0 == 0x20 && b1 == 0x01 && bytes[2] == 0 && bytes[3] == 0) {
                return true;
            }
            // Unspecified :: or loopback ::1 (defense-in-depth)
            boolean allZeroPrefix = true;
            for (int i = 0; i < 15; i++) {
                if (bytes[i] != 0) {
                    allZeroPrefix = false;
                    break;
                }
            }
            if (allZeroPrefix && (bytes[15] == 0 || bytes[15] == 1)) {
                return true;
            }
        }
        return false;
    }

    private static boolean isBlockedIpv4Bytes(int a, int b, int c, int d) {
        // 0.0.0.0/8 ("this" network / unspecified)
        if (a == 0) {
            return true;
        }
        // 10.0.0.0/8 (RFC 1918 private)
        if (a == 10) {
            return true;
        }
        // 100.64.0.0/10 (RFC 6598 CGNAT / shared address space)
        if (a == 100 && b >= 64 && b <= 127) {
            return true;
        }
        // 127.0.0.0/8 (loopback)
        if (a == 127) {
            return true;
        }
        // 169.254.0.0/16 (link-local / cloud metadata)
        if (a == 169 && b == 254) {
            return true;
        }
        // 172.16.0.0/12 (RFC 1918 private)
        if (a == 172 && b >= 16 && b <= 31) {
            return true;
        }
        // 192.0.0.0/24 (RFC 6890 IETF protocol assignments)
        if (a == 192 && b == 0 && c == 0) {
            return true;
        }
        // 192.168.0.0/16 (RFC 1918 private)
        if (a == 192 && b == 168) {
            return true;
        }
        // Note: 198.18.0.0/15 (RFC 2544) is intentionally NOT blocked because desktop TUN/Fake-IP proxies
        // (Clash / Mihomo / sing-box / Surge) map real public domains to 198.18.0.0/15 on players' machines.
        // 224.0.0.0/4 (multicast) & 240.0.0.0/4 (reserved / broadcast)
        if (a >= 224) {
            return true;
        }
        return false;
    }

    private static boolean isNat64Ipv6(byte[] bytes) {
        int b0 = bytes[0] & 0xFF;
        int b1 = bytes[1] & 0xFF;
        int b2 = bytes[2] & 0xFF;
        int b3 = bytes[3] & 0xFF;
        if (b0 != 0x00 || b1 != 0x64 || b2 != 0xFF || b3 != 0x9B) {
            return false;
        }
        // 64:ff9b:1::/48 (local-use NAT64)
        if (bytes[4] == 0x00 && bytes[5] == 0x01) {
            return true;
        }
        // 64:ff9b::/96 (well-known NAT64: bytes 4..11 all zero)
        for (int i = 4; i < 12; i++) {
            if (bytes[i] != 0) {
                return false;
            }
        }
        return true;
    }

    private static boolean isIpv4MappedIpv6(byte[] bytes) {
        for (int i = 0; i < 10; i++) {
            if (bytes[i] != 0) {
                return false;
            }
        }
        return (bytes[10] & 0xFF) == 0xFF && (bytes[11] & 0xFF) == 0xFF;
    }

    private static void validateStructureAllowingHttp(String raw) {
        try {
            HostPolicy.validateHttpsUrl("https://" + raw.substring(7));
        } catch (SecurityPolicyException e) {
            throw new BootstrapException(BootstrapErrorCode.INVALID_URI, e.getMessage(), e);
        }
    }

    private static String stripIpv6Brackets(String host) {
        if (host.startsWith("[") && host.endsWith("]") && host.length() > 2) {
            return host.substring(1, host.length() - 1);
        }
        return host;
    }

    /**
     * Pure syntactic IPv4 / IPv6 literal parser that constructs {@link InetAddress#getByAddress(byte[])}
     * directly without EVER invoking blocking DNS resolution ({@link InetAddress#getByName(String)}).
     *
     * @return parsed numeric IP literal, or {@code null} if {@code rawHost} is not a valid IPv4/IPv6 literal
     */
    public static InetAddress parseIpLiteralOrNull(String rawHost) {
        if (rawHost == null || rawHost.isEmpty() || rawHost.length() > 64) {
            return null;
        }
        String host = stripIpv6Brackets(rawHost.trim());
        if (host.isEmpty()) {
            return null;
        }
        if (host.indexOf(':') >= 0) {
            byte[] ipv6 = parseIpv6Bytes(host);
            if (ipv6 == null) {
                return null;
            }
            try {
                return InetAddress.getByAddress(ipv6);
            } catch (UnknownHostException ignored) {
                return null;
            }
        }
        byte[] ipv4 = parseIpv4Bytes(host);
        if (ipv4 == null) {
            return null;
        }
        try {
            return Inet4Address.getByAddress(ipv4);
        } catch (UnknownHostException ignored) {
            return null;
        }
    }

    private static byte[] parseIpv4Bytes(String host) {
        String[] parts = host.split("\\.", -1);
        if (parts.length != 4) {
            return null;
        }
        byte[] ipv4 = new byte[4];
        for (int i = 0; i < 4; i++) {
            String part = parts[i];
            if (part.isEmpty() || part.length() > 3) {
                return null;
            }
            int v = 0;
            for (int j = 0; j < part.length(); j++) {
                char ch = part.charAt(j);
                if (ch < '0' || ch > '9') {
                    return null;
                }
                v = v * 10 + (ch - '0');
            }
            if (v > 255) {
                return null;
            }
            ipv4[i] = (byte) v;
        }
        return ipv4;
    }

    private static byte[] parseIpv6Bytes(String host) {
        if (host.contains("%")) {
            return null; // Reject zone IDs in untrusted headers/URLs
        }
        int doubleColon = host.indexOf("::");
        if (doubleColon >= 0 && host.indexOf("::", doubleColon + 2) >= 0) {
            return null; // Multiple '::' forbidden
        }
        String leftPart = doubleColon >= 0 ? host.substring(0, doubleColon) : host;
        String rightPart = doubleColon >= 0 ? host.substring(doubleColon + 2) : null;

        int[] leftGroups = parseIpv6Side(leftPart, doubleColon < 0);
        if (leftGroups == null) {
            return null;
        }
        int[] rightGroups = rightPart != null ? parseIpv6Side(rightPart, true) : new int[0];
        if (rightGroups == null) {
            return null;
        }

        int totalGroups = leftGroups.length + rightGroups.length;
        if (doubleColon < 0) {
            if (totalGroups != 8) {
                return null;
            }
        } else {
            if (totalGroups >= 8) {
                return null;
            }
        }

        byte[] out = new byte[16];
        int outIdx = 0;
        for (int g : leftGroups) {
            out[outIdx++] = (byte) ((g >>> 8) & 0xFF);
            out[outIdx++] = (byte) (g & 0xFF);
        }
        int zeroGroups = 8 - totalGroups;
        outIdx += zeroGroups * 2;
        for (int g : rightGroups) {
            out[outIdx++] = (byte) ((g >>> 8) & 0xFF);
            out[outIdx++] = (byte) (g & 0xFF);
        }
        return out;
    }

    private static int[] parseIpv6Side(String side, boolean allowIpv4Tail) {
        if (side.isEmpty()) {
            return new int[0];
        }
        if (side.startsWith(":") || side.endsWith(":")) {
            return null;
        }
        String[] parts = side.split(":", -1);
        int groupCount = parts.length;
        byte[] ipv4Tail = null;
        if (allowIpv4Tail && parts[parts.length - 1].indexOf('.') >= 0) {
            ipv4Tail = parseIpv4Bytes(parts[parts.length - 1]);
            if (ipv4Tail == null) {
                return null;
            }
            groupCount = parts.length + 1; // IPv4 tail occupies 2 16-bit groups
        }
        int[] groups = new int[groupCount];
        int limit = ipv4Tail != null ? parts.length - 1 : parts.length;
        for (int i = 0; i < limit; i++) {
            String p = parts[i];
            if (p.isEmpty() || p.length() > 4) {
                return null;
            }
            int val = 0;
            for (int j = 0; j < p.length(); j++) {
                int digit = Character.digit(p.charAt(j), 16);
                if (digit < 0) {
                    return null;
                }
                val = (val << 4) | digit;
            }
            groups[i] = val;
        }
        if (ipv4Tail != null) {
            groups[limit] = ((ipv4Tail[0] & 0xFF) << 8) | (ipv4Tail[1] & 0xFF);
            groups[limit + 1] = ((ipv4Tail[2] & 0xFF) << 8) | (ipv4Tail[3] & 0xFF);
        }
        return groups;
    }
}
