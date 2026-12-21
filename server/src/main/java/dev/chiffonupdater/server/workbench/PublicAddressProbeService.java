package dev.chiffonupdater.server.workbench;

import dev.chiffonupdater.core.json.JsonParseException;
import dev.chiffonupdater.core.json.JsonValue;
import dev.chiffonupdater.core.json.StrictJsonParser;
import dev.chiffonupdater.server.HandshakeServer;
import dev.chiffonupdater.server.ServerMode;

import javax.net.ssl.SSLException;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.net.ConnectException;
import java.net.Inet4Address;
import java.net.Inet6Address;
import java.net.InetAddress;
import java.net.NetworkInterface;
import java.net.SocketException;
import java.net.URI;
import java.net.URISyntaxException;
import java.net.URLEncoder;
import java.net.UnknownHostException;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.net.http.HttpTimeoutException;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.Enumeration;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Objects;
import java.util.Set;

/**
 * Admin-only public address reachability prober and local IPv4 interface enumerator.
 *
 * <p>Security guarantees:
 * <ul>
 *   <li>Short connect/request timeouts (4 seconds)</li>
 *   <li>Manual redirect following capped at {@value #MAX_REDIRECTS} hops with per-hop SSRF IP re-validation</li>
 *   <li>Unconditional blocking of cloud metadata, link-local, unspecified, and multicast targets
 *       (including {@code 169.254.169.254}, {@code 100.100.100.200}, {@code fd00:ec2::254}, and IPv4-mapped IPv6)</li>
 *   <li>Permits loopback and RFC1918 / RFC6598 LAN/VLAN ranges in {@code standalone} mode so local and LAN tests work</li>
 *   <li>Never forwards raw target HTTP response bodies to the admin frontend</li>
 * </ul>
 */
public final class PublicAddressProbeService {
    public static final int MAX_REDIRECTS = 3;
    public static final int MINECRAFT_GAME_PORT = 25565;
    public static final Duration PROBE_TIMEOUT = Duration.ofSeconds(4);
    private static final int MAX_PROBE_RESPONSE_BYTES = 4096;

    private static final Set<String> BLOCKED_METADATA_HOSTNAMES = Set.of(
            "metadata.google.internal",
            "metadata.goog",
            "metadata",
            "instance-data",
            "instance-data.ec2.internal"
    );

    private static final List<String> VIRTUAL_ADAPTER_KEYWORDS = List.of(
            "wsl", "docker", "veth", "br-", "vmware", "vmnet", "vbox", "virtualbox",
            "hyper-v", "vethernet", "virbr", "kube", "podman", "loopback", "npcap"
    );

    private static final List<String> VLAN_ADAPTER_KEYWORDS = List.of(
            "tailscale", "zerotier", "radmin", "wireguard", "wg", "hamachi", "easytier", "clash", "tun", "tap"
    );

    @FunctionalInterface
    public interface DnsResolver {
        InetAddress[] resolveAll(String host) throws UnknownHostException;
    }

    public record LocalIpv4Candidate(
            String ip,
            String interfaceName,
            String displayName,
            String category,
            int priority
    ) {
        public JsonValue.JsonObject toJson() {
            Map<String, JsonValue> m = new LinkedHashMap<>();
            m.put("ip", new JsonValue.JsonString(ip));
            m.put("interface_name", new JsonValue.JsonString(interfaceName));
            m.put("display_name", new JsonValue.JsonString(displayName));
            m.put("category", new JsonValue.JsonString(category));
            return new JsonValue.JsonObject(m);
        }
    }

    public record ProbeChallenge(String token, String instanceId) {
    }

    public record ProbeResult(
            boolean ok,
            String status,
            String severity,
            boolean blocking,
            boolean canOverride,
            Integer httpStatus,
            String normalizedUrl,
            boolean packSuffixStripped,
            String message
    ) {
        public JsonValue.JsonObject toJson() {
            Map<String, JsonValue> m = new LinkedHashMap<>();
            m.put("ok", new JsonValue.JsonBoolean(ok));
            m.put("status", new JsonValue.JsonString(status));
            m.put("severity", new JsonValue.JsonString(severity));
            m.put("blocking", new JsonValue.JsonBoolean(blocking));
            m.put("can_override", new JsonValue.JsonBoolean(canOverride));
            m.put("http_status", httpStatus != null ? JsonValue.JsonNumber.of(httpStatus) : JsonValue.JsonNull.INSTANCE);
            m.put("normalized_url", WorkspaceModels.strOrNull(normalizedUrl));
            m.put("pack_suffix_stripped", new JsonValue.JsonBoolean(packSuffixStripped));
            m.put("message", new JsonValue.JsonString(message != null ? message : ""));
            return new JsonValue.JsonObject(m);
        }
    }

    private final HttpClient httpClient;
    private final DnsResolver dnsResolver;
    private final Duration requestTimeout;

    public PublicAddressProbeService() {
        this(
                HttpClient.newBuilder()
                        .connectTimeout(PROBE_TIMEOUT)
                        .followRedirects(HttpClient.Redirect.NEVER)
                        .build(),
                InetAddress::getAllByName,
                PROBE_TIMEOUT
        );
    }

    public PublicAddressProbeService(HttpClient httpClient, DnsResolver dnsResolver, Duration requestTimeout) {
        this.httpClient = Objects.requireNonNull(httpClient, "httpClient");
        this.dnsResolver = Objects.requireNonNull(dnsResolver, "dnsResolver");
        this.requestTimeout = requestTimeout != null ? requestTimeout : PROBE_TIMEOUT;
    }

    /**
     * Enumerates active, non-loopback local IPv4 addresses without reverse DNS lookups,
     * sorting physical LAN and virtual LAN addresses ahead of container/VM adapters.
     */
    public static List<LocalIpv4Candidate> enumerateLocalIpv4Addresses() {
        Map<String, LocalIpv4Candidate> byIp = new LinkedHashMap<>();
        try {
            Enumeration<NetworkInterface> interfaces = NetworkInterface.getNetworkInterfaces();
            if (interfaces == null) {
                return List.of();
            }
            while (interfaces.hasMoreElements()) {
                NetworkInterface nif = interfaces.nextElement();
                try {
                    if (!nif.isUp() || nif.isLoopback()) {
                        continue;
                    }
                } catch (SocketException ignored) {
                    continue;
                }
                String ifName = nif.getName() != null ? nif.getName().trim() : "";
                String dispName = nif.getDisplayName() != null ? nif.getDisplayName().trim() : ifName;
                Enumeration<InetAddress> addrs = nif.getInetAddresses();
                while (addrs.hasMoreElements()) {
                    InetAddress addr = addrs.nextElement();
                    if (!(addr instanceof Inet4Address ipv4)) {
                        continue;
                    }
                    if (ipv4.isLoopbackAddress() || ipv4.isLinkLocalAddress()
                            || ipv4.isAnyLocalAddress() || ipv4.isMulticastAddress()) {
                        continue;
                    }
                    String ip = ipv4.getHostAddress();
                    if (ip == null || ip.startsWith("127.") || ip.startsWith("169.254.")) {
                        continue;
                    }
                    if (isAlibabaMetadataIpv4(ipv4.getAddress())) {
                        continue;
                    }
                    LocalIpv4Candidate candidate = classifyCandidate(ip, ipv4.getAddress(), ifName, dispName);
                    LocalIpv4Candidate prev = byIp.get(ip);
                    if (prev == null || candidate.priority() < prev.priority()) {
                        byIp.put(ip, candidate);
                    }
                }
            }
        } catch (SocketException ignored) {
            return List.of();
        }
        List<LocalIpv4Candidate> result = new ArrayList<>(byIp.values());
        result.sort(Comparator.comparingInt(LocalIpv4Candidate::priority).thenComparing(LocalIpv4Candidate::ip));
        return List.copyOf(result);
    }

    static LocalIpv4Candidate classifyCandidate(String ip, byte[] octets, String ifName, String dispName) {
        String combinedLower = (ifName + " " + dispName).toLowerCase(Locale.ROOT);
        boolean isVirtualVmAdapter = false;
        for (String kw : VIRTUAL_ADAPTER_KEYWORDS) {
            if (combinedLower.contains(kw)) {
                isVirtualVmAdapter = true;
                break;
            }
        }
        boolean isVlanAdapter = false;
        for (String kw : VLAN_ADAPTER_KEYWORDS) {
            if (combinedLower.contains(kw)) {
                isVlanAdapter = true;
                break;
            }
        }
        boolean isCgnat = isCgnatIpv4(octets);
        boolean isRfc1918 = isRfc1918Ipv4(octets);

        if (isCgnat || (isVlanAdapter && isRfc1918)) {
            return new LocalIpv4Candidate(ip, ifName, dispName, "vlan", 2);
        }
        if (isRfc1918) {
            if (isVirtualVmAdapter) {
                return new LocalIpv4Candidate(ip, ifName, dispName, "virtual", 4);
            }
            return new LocalIpv4Candidate(ip, ifName, dispName, "lan", 1);
        }
        if (isVirtualVmAdapter) {
            return new LocalIpv4Candidate(ip, ifName, dispName, "virtual", 5);
        }
        return new LocalIpv4Candidate(ip, ifName, dispName, "other", 3);
    }

    /**
     * Probes the supplied public update URL according to {@code mode} ({@code standalone} or {@code production}).
     */
    public ProbeResult probe(
            String rawUrl,
            ServerMode mode,
            int actualDownloadPort,
            ProbeChallenge standaloneChallenge
    ) {
        ServerMode effectiveMode = mode != null ? mode : ServerMode.STANDALONE;
        NormalizedUrlResult norm = normalizeAndValidateInputUrl(rawUrl);
        if (norm.errorMessage != null) {
            return new ProbeResult(false, "invalid_url", "error", true, false, null, null, false, norm.errorMessage);
        }

        URI baseUri = norm.baseUri;
        String baseUrlStr = norm.baseUrlString;
        boolean packStripped = norm.packSuffixStripped;
        int effectivePort = resolveEffectivePort(baseUri);

        if (effectivePort == MINECRAFT_GAME_PORT) {
            String portHint = actualDownloadPort > 0 ? String.valueOf(actualDownloadPort) : "8765";
            return new ProbeResult(
                    false,
                    "game_port_suspected",
                    "error",
                    true,
                    false,
                    null,
                    baseUrlStr,
                    packStripped,
                    "检测到端口 25565：这通常是 Minecraft 游戏联机端口，不是 Chiffon 更新下载端口（当前运行端口为 "
                            + portHint + "）。请改填更新下载端口对应的穿透或局域网地址。"
            );
        }

        String packNote = packStripped
                ? "（已自动去掉末尾多余的 /pack，请保存不带 /pack 的基础地址）"
                : "";

        if (effectiveMode == ServerMode.STANDALONE) {
            if (standaloneChallenge == null || standaloneChallenge.token() == null || standaloneChallenge.token().isBlank()) {
                return new ProbeResult(
                        false,
                        "probe_unavailable",
                        "error",
                        true,
                        false,
                        null,
                        baseUrlStr,
                        packStripped,
                        "当前运行模式不支持本机探针校验，请确认服务端正以单机穿透模式运行。"
                );
            }
            String probePath = appendPath(baseUri, HandshakeServer.ROUTE_PROBE)
                    + "?token=" + URLEncoder.encode(standaloneChallenge.token(), StandardCharsets.UTF_8);
            URI probeUri = URI.create(probePath);
            return executeStandaloneProbe(probeUri, baseUrlStr, packStripped, packNote, standaloneChallenge.instanceId(), actualDownloadPort);
        }

        URI prodTarget = URI.create(appendPath(baseUri, "/"));
        return executeProductionProbe(prodTarget, baseUri, baseUrlStr, packStripped, packNote);
    }

    private ProbeResult executeStandaloneProbe(
            URI initialUri,
            String baseUrlStr,
            boolean packStripped,
            String packNote,
            String expectedInstanceId,
            int actualDownloadPort
    ) {
        URI currentUri = initialUri;
        for (int hop = 0; hop <= MAX_REDIRECTS; hop++) {
            ProbeResult ssrfErr = checkUriAndResolveSsrf(currentUri, baseUrlStr, packStripped, true);
            if (ssrfErr != null) {
                return ssrfErr;
            }
            HttpRequest req = HttpRequest.newBuilder(currentUri)
                    .timeout(requestTimeout)
                    .header("User-Agent", "Chiffon-Address-Probe/1.0")
                    .header("Accept", "application/json")
                    .GET()
                    .build();
            HttpResponse<InputStream> resp;
            try {
                resp = httpClient.send(req, HttpResponse.BodyHandlers.ofInputStream());
            } catch (Exception ex) {
                return classifyNetworkException(ex, baseUrlStr, packStripped, packNote, true);
            }

            int code = resp.statusCode();
            byte[] bodyBytes;
            try (InputStream in = resp.body()) {
                bodyBytes = readBounded(in, MAX_PROBE_RESPONSE_BYTES);
            } catch (IOException ex) {
                return classifyNetworkException(ex, baseUrlStr, packStripped, packNote, true);
            }

            if (isRedirectStatus(code)) {
                String location = resp.headers().firstValue("Location").orElse(null);
                if (location == null || location.isBlank()) {
                    return new ProbeResult(
                            false, "wrong_service", "error", true, false, code, baseUrlStr, packStripped,
                            "目标地址返回了重定向（HTTP " + code + "）但缺少跳转位置，疑似连到了其他服务。" + packNote
                    );
                }
                if (hop == MAX_REDIRECTS) {
                    return new ProbeResult(
                            false, "too_many_redirects", "error", true, false, code, baseUrlStr, packStripped,
                            "目标地址重定向次数超过上限（最多 3 次），请检查代理或穿透配置。" + packNote
                    );
                }
                URI nextUri;
                try {
                    nextUri = currentUri.resolve(location.trim());
                } catch (IllegalArgumentException e) {
                    return new ProbeResult(
                            false, "wrong_service", "error", true, false, code, baseUrlStr, packStripped,
                            "目标地址返回了无效的重定向地址，疑似连到了其他服务。" + packNote
                    );
                }
                currentUri = nextUri;
                continue;
            }

            if (code == 200 && matchesExpectedProbeBody(bodyBytes, expectedInstanceId)) {
                return new ProbeResult(
                        true,
                        "ok",
                        "success",
                        false,
                        false,
                        200,
                        baseUrlStr,
                        packStripped,
                        "连接成功，已确认为当前 Chiffon Server。" + packNote
                );
            }

            String portHint = actualDownloadPort > 0 ? String.valueOf(actualDownloadPort) : "8765";
            return new ProbeResult(
                    false,
                    "wrong_service",
                    "error",
                    true,
                    false,
                    code,
                    baseUrlStr,
                    packStripped,
                    "地址可以连上（HTTP " + code + "），但响应的不是当前 Chiffon 更新下载服务。请检查端口是否填成了其他程序或管理后台端口，更新下载端口应为 "
                            + portHint + "。" + packNote
            );
        }

        return new ProbeResult(
                false, "too_many_redirects", "error", true, false, null, baseUrlStr, packStripped,
                "目标地址重定向次数超过上限（最多 3 次）。" + packNote
        );
    }

    private ProbeResult executeProductionProbe(
            URI initialUri,
            URI baseUri,
            String baseUrlStr,
            boolean packStripped,
            String packNote
    ) {
        URI currentUri = initialUri;
        for (int hop = 0; hop <= MAX_REDIRECTS; hop++) {
            ProbeResult ssrfErr = checkUriAndResolveSsrf(currentUri, baseUrlStr, packStripped, false);
            if (ssrfErr != null) {
                return ssrfErr;
            }
            HttpRequest req = HttpRequest.newBuilder(currentUri)
                    .timeout(requestTimeout)
                    .header("User-Agent", "Chiffon-Address-Probe/1.0")
                    .GET()
                    .build();
            HttpResponse<Void> resp;
            try {
                resp = httpClient.send(req, HttpResponse.BodyHandlers.discarding());
            } catch (Exception ex) {
                return classifyNetworkException(ex, baseUrlStr, packStripped, packNote, false);
            }

            int code = resp.statusCode();
            if (isRedirectStatus(code)) {
                String location = resp.headers().firstValue("Location").orElse(null);
                if (location == null || location.isBlank()) {
                    return new ProbeResult(
                            false, "http_error", "warning", false, true, code, baseUrlStr, packStripped,
                            "远端返回 HTTP " + code + "（缺少 Location 头），请检查反向代理或 CDN 配置。" + packNote
                    );
                }
                if (hop == MAX_REDIRECTS) {
                    return new ProbeResult(
                            false, "too_many_redirects", "error", true, false, code, baseUrlStr, packStripped,
                            "目标地址重定向次数超过上限（最多 3 次），请检查 CDN/反代是否形成循环跳转。" + packNote
                    );
                }
                try {
                    currentUri = currentUri.resolve(location.trim());
                } catch (IllegalArgumentException e) {
                    return new ProbeResult(
                            false, "invalid_url", "error", true, false, code, baseUrlStr, packStripped,
                            "远端返回了无效的重定向地址。" + packNote
                    );
                }
                continue;
            }

            boolean isPlainHttp = "http".equalsIgnoreCase(baseUri.getScheme());
            if (code == 200 || code == 204 || code == 403 || code == 404) {
                String emptyHint = (code == 403 || code == 404)
                        ? "（返回 HTTP " + code + "，网络可达但尚未检测到文件，首次发版前属正常现象）"
                        : "（HTTP " + code + "）";
                if (isPlainHttp) {
                    return new ProbeResult(
                            true,
                            "ok_http_warning",
                            "warning",
                            false,
                            false,
                            code,
                            baseUrlStr,
                            packStripped,
                            "网络可达" + emptyHint + "，但当前使用明文 HTTP，专业生产模式强烈建议配置 HTTPS。" + packNote
                    );
                }
                return new ProbeResult(
                        true,
                        "ok",
                        "success",
                        false,
                        false,
                        code,
                        baseUrlStr,
                        packStripped,
                        "网络与 TLS 证书可达" + emptyHint + "。" + packNote
                );
            }

            return new ProbeResult(
                    false,
                    "http_error",
                    "warning",
                    false,
                    true,
                    code,
                    baseUrlStr,
                    packStripped,
                    "远端已响应 HTTP " + code + "，请确认静态站或 CDN 回源配置正常。" + packNote
            );
        }

        return new ProbeResult(
                false, "too_many_redirects", "error", true, false, null, baseUrlStr, packStripped,
                "目标地址重定向次数超过上限（最多 3 次）。" + packNote
        );
    }

    private ProbeResult checkUriAndResolveSsrf(
            URI uri,
            String baseUrlStr,
            boolean packStripped,
            boolean standaloneMode
    ) {
        String scheme = uri.getScheme();
        if (scheme == null || (!"http".equalsIgnoreCase(scheme) && !"https".equalsIgnoreCase(scheme))) {
            return new ProbeResult(
                    false, "invalid_url", "error", true, false, null, baseUrlStr, packStripped,
                    "仅允许 http:// 或 https:// 协议地址。"
            );
        }
        String host = uri.getHost();
        if (host == null || host.isBlank()) {
            return new ProbeResult(
                    false, "invalid_url", "error", true, false, null, baseUrlStr, packStripped,
                    "地址中缺少有效的主机名或 IP。"
            );
        }
        String lowerHost = stripIpv6Brackets(host).toLowerCase(Locale.ROOT);
        if (BLOCKED_METADATA_HOSTNAMES.contains(lowerHost)) {
            return new ProbeResult(
                    false, "ssrf_blocked", "error", true, false, null, baseUrlStr, packStripped,
                    "出于安全策略，已拦截云元数据或受限内网保留地址。"
            );
        }

        InetAddress[] resolved;
        try {
            resolved = dnsResolver.resolveAll(lowerHost);
        } catch (UnknownHostException e) {
            return new ProbeResult(
                    false,
                    "dns_error",
                    standaloneMode ? "warning" : "error",
                    !standaloneMode,
                    standaloneMode,
                    null,
                    baseUrlStr,
                    packStripped,
                    "无法解析域名「" + lowerHost + "」，请检查域名拼写或 DNS 是否已生效。"
            );
        }
        if (resolved == null || resolved.length == 0) {
            return new ProbeResult(
                    false,
                    "dns_error",
                    standaloneMode ? "warning" : "error",
                    !standaloneMode,
                    standaloneMode,
                    null,
                    baseUrlStr,
                    packStripped,
                    "域名「" + lowerHost + "」未返回任何 IP 记录。"
            );
        }
        for (InetAddress addr : resolved) {
            if (isBlockedSsrfAddress(addr)) {
                return new ProbeResult(
                        false,
                        "ssrf_blocked",
                        "error",
                        true,
                        false,
                        null,
                        baseUrlStr,
                        packStripped,
                        "出于安全策略，已拦截云元数据、链路本地或无效保留地址。"
                );
            }
        }
        return null;
    }

    /**
     * Blocks cloud metadata, link-local, unspecified, and multicast IPv4/IPv6 addresses (including IPv4-mapped IPv6),
     * while explicitly permitting loopback, RFC1918, and RFC6598 (except Alibaba Cloud {@code 100.100.100.200}).
     */
    static boolean isBlockedSsrfAddress(InetAddress addr) {
        if (addr == null) {
            return true;
        }
        if (addr.isLinkLocalAddress() || addr.isAnyLocalAddress() || addr.isMulticastAddress()) {
            return true;
        }
        byte[] raw = addr.getAddress();
        if (addr instanceof Inet4Address && raw.length == 4) {
            return isBlockedIpv4Bytes(raw);
        }
        if (addr instanceof Inet6Address && raw.length == 16) {
            // Check IPv4-mapped IPv6 (::ffff:a.b.c.d)
            if (isIpv4MappedIpv6(raw)) {
                byte[] v4 = new byte[]{raw[12], raw[13], raw[14], raw[15]};
                return isBlockedIpv4Bytes(v4);
            }
            // AWS EC2 IPv6 IMDS: fd00:ec2::254
            if (isAwsIpv6Metadata(raw)) {
                return true;
            }
        }
        return false;
    }

    private static boolean isBlockedIpv4Bytes(byte[] b) {
        int b0 = b[0] & 0xFF;
        int b1 = b[1] & 0xFF;
        int b2 = b[2] & 0xFF;
        int b3 = b[3] & 0xFF;
        // 0.0.0.0/8 (unspecified / this network)
        if (b0 == 0) {
            return true;
        }
        // 169.254.0.0/16 (link-local & AWS/GCP/Azure IMDS 169.254.169.254)
        if (b0 == 169 && b1 == 254) {
            return true;
        }
        // 100.100.100.200 (Alibaba Cloud metadata — must be checked despite 100.64.0.0/10 VLAN allowlist)
        if (b0 == 100 && b1 == 100 && b2 == 100 && b3 == 200) {
            return true;
        }
        // 192.0.0.192 (Oracle Cloud metadata)
        if (b0 == 192 && b1 == 0 && b2 == 0 && b3 == 192) {
            return true;
        }
        // 224.0.0.0/4 multicast + 240.0.0.0/4 reserved/broadcast
        return b0 >= 224;
    }

    private static boolean isAlibabaMetadataIpv4(byte[] b) {
        return b != null && b.length == 4
                && (b[0] & 0xFF) == 100 && (b[1] & 0xFF) == 100
                && (b[2] & 0xFF) == 100 && (b[3] & 0xFF) == 200;
    }

    private static boolean isRfc1918Ipv4(byte[] b) {
        if (b == null || b.length != 4) return false;
        int b0 = b[0] & 0xFF;
        int b1 = b[1] & 0xFF;
        return b0 == 10
                || (b0 == 172 && b1 >= 16 && b1 <= 31)
                || (b0 == 192 && b1 == 168);
    }

    private static boolean isCgnatIpv4(byte[] b) {
        if (b == null || b.length != 4) return false;
        int b0 = b[0] & 0xFF;
        int b1 = b[1] & 0xFF;
        return b0 == 100 && b1 >= 64 && b1 <= 127;
    }

    private static boolean isIpv4MappedIpv6(byte[] b) {
        for (int i = 0; i < 10; i++) {
            if (b[i] != 0) return false;
        }
        return (b[10] & 0xFF) == 0xFF && (b[11] & 0xFF) == 0xFF;
    }

    private static boolean isAwsIpv6Metadata(byte[] b) {
        // fd00:0ec2:0000:0000:0000:0000:0000:0254
        if ((b[0] & 0xFF) != 0xFD || (b[1] & 0xFF) != 0x00 || (b[2] & 0xFF) != 0x0E || (b[3] & 0xFF) != 0xC2) {
            return false;
        }
        for (int i = 4; i < 14; i++) {
            if (b[i] != 0) return false;
        }
        return (b[14] & 0xFF) == 0x02 && (b[15] & 0xFF) == 0x54;
    }

    private static boolean matchesExpectedProbeBody(byte[] bodyBytes, String expectedInstanceId) {
        if (bodyBytes == null || bodyBytes.length == 0 || expectedInstanceId == null || expectedInstanceId.isBlank()) {
            return false;
        }
        try {
            JsonValue.JsonObject obj = StrictJsonParser.parseObject(bodyBytes);
            JsonValue statusVal = obj.get("chiffon_probe");
            JsonValue idVal = obj.get("instance_id");
            return statusVal instanceof JsonValue.JsonString s && "ok".equals(s.value())
                    && idVal instanceof JsonValue.JsonString id && expectedInstanceId.equals(id.value());
        } catch (JsonParseException e) {
            return false;
        }
    }

    private static ProbeResult classifyNetworkException(
            Exception ex,
            String baseUrlStr,
            boolean packStripped,
            String packNote,
            boolean standaloneMode
    ) {
        Throwable root = unwrapCause(ex);
        if (root instanceof SSLException || ex instanceof SSLException) {
            return new ProbeResult(
                    false,
                    "tls_error",
                    "error",
                    true,
                    false,
                    null,
                    baseUrlStr,
                    packStripped,
                    "HTTPS / TLS 证书握手失败，请检查域名证书是否有效或端口是否实际为 HTTP。" + packNote
            );
        }
        if (root instanceof UnknownHostException) {
            return new ProbeResult(
                    false,
                    "dns_error",
                    standaloneMode ? "warning" : "error",
                    !standaloneMode,
                    standaloneMode,
                    null,
                    baseUrlStr,
                    packStripped,
                    "无法解析目标域名，请检查域名拼写或 DNS 记录是否已生效。" + packNote
            );
        }
        if (ex instanceof HttpTimeoutException || root instanceof HttpTimeoutException) {
            String msg = standaloneMode
                    ? "连接超时，未能在本机回连该地址。如果内网穿透已启动，这通常是路由器不支持本机回连（NAT 回流）；建议把地址发给朋友用浏览器打开确认。"
                    : "连接远端服务器超时（4 秒内无响应），请检查防火墙、域名解析或服务器状态。";
            return new ProbeResult(
                    false, "unreachable", "warning", false, true, null, baseUrlStr, packStripped, msg + packNote
            );
        }
        if (ex instanceof ConnectException || root instanceof ConnectException) {
            String msg = standaloneMode
                    ? "无法连接到该地址（连接被拒绝）。请确认内网穿透隧道已启动且本地端口填的是更新下载端口；若穿透正常，也可能是路由器不支持 NAT 回流，可请朋友协助访问确认。"
                    : "无法连接到远端地址（连接被拒绝），请检查 Web 服务或反代是否已启动并开放端口。";
            return new ProbeResult(
                    false, "unreachable", "warning", false, true, null, baseUrlStr, packStripped, msg + packNote
            );
        }
        String msg = standaloneMode
                ? "本机未能连通该地址。可能是内网穿透尚未开启，或路由器不支持本机回连（NAT 回流），建议让朋友在外部网络打开确认。"
                : "网络请求失败，未能连通远端地址，请检查网络与服务器配置。";
        return new ProbeResult(
                false, "unreachable", "warning", false, true, null, baseUrlStr, packStripped, msg + packNote
        );
    }

    private static Throwable unwrapCause(Throwable ex) {
        Throwable cur = ex;
        int depth = 0;
        while (cur.getCause() != null && cur.getCause() != cur && depth < 8) {
            cur = cur.getCause();
            depth++;
        }
        return cur;
    }

    private record NormalizedUrlResult(URI baseUri, String baseUrlString, boolean packSuffixStripped, String errorMessage) {
    }

    static NormalizedUrlResult normalizeAndValidateInputUrl(String rawUrl) {
        if (rawUrl == null || rawUrl.isBlank()) {
            return new NormalizedUrlResult(null, null, false, "请先填写对外更新地址（需以 http:// 或 https:// 开头）。");
        }
        String trimmed = rawUrl.trim();
        while (trimmed.endsWith("/") && trimmed.length() > "http://a".length()) {
            trimmed = trimmed.substring(0, trimmed.length() - 1);
        }
        URI parsed;
        try {
            parsed = new URI(trimmed);
        } catch (URISyntaxException e) {
            return new NormalizedUrlResult(null, null, false, "地址格式不正确，请输入合法的 http:// 或 https:// 地址。");
        }
        String scheme = parsed.getScheme();
        if (scheme == null || (!"http".equalsIgnoreCase(scheme) && !"https".equalsIgnoreCase(scheme))) {
            return new NormalizedUrlResult(null, null, false, "地址必须以 http:// 或 https:// 开头。");
        }
        if (parsed.getRawUserInfo() != null) {
            return new NormalizedUrlResult(null, null, false, "地址中不能包含用户名或密码信息。");
        }
        if (parsed.getHost() == null || parsed.getHost().isBlank()) {
            return new NormalizedUrlResult(null, null, false, "地址缺少有效域名或 IP，例如 http://frp.example.com:12345。");
        }
        if (parsed.getRawQuery() != null || parsed.getRawFragment() != null) {
            return new NormalizedUrlResult(null, null, false, "对外更新地址不应包含查询参数（?）或锚点（#）。");
        }
        int port = parsed.getPort();
        if (port < -1 || port == 0 || port > 65535) {
            return new NormalizedUrlResult(null, null, false, "端口号必须在 1 到 65535 之间。");
        }

        String path = parsed.getRawPath();
        boolean packStripped = false;
        String cleanPath = path == null ? "" : path;
        while (cleanPath.endsWith("/")) {
            cleanPath = cleanPath.substring(0, cleanPath.length() - 1);
        }
        if (cleanPath.toLowerCase(Locale.ROOT).endsWith("/pack")) {
            cleanPath = cleanPath.substring(0, cleanPath.length() - "/pack".length());
            packStripped = true;
        }
        try {
            URI normalized = new URI(
                    scheme.toLowerCase(Locale.ROOT),
                    null,
                    parsed.getHost(),
                    parsed.getPort(),
                    cleanPath.isEmpty() ? null : cleanPath,
                    null,
                    null
            );
            String str = normalized.toASCIIString();
            while (str.endsWith("/") && str.length() > "http://a".length()) {
                str = str.substring(0, str.length() - 1);
            }
            return new NormalizedUrlResult(normalized, str, packStripped, null);
        } catch (URISyntaxException e) {
            return new NormalizedUrlResult(null, null, false, "地址格式不正确，请核对主机名与端口。");
        }
    }

    private static int resolveEffectivePort(URI uri) {
        if (uri.getPort() > 0) {
            return uri.getPort();
        }
        return "https".equalsIgnoreCase(uri.getScheme()) ? 443 : 80;
    }

    private static String appendPath(URI baseUri, String suffixPath) {
        String base = baseUri.toASCIIString();
        while (base.endsWith("/") && base.length() > "http://a".length()) {
            base = base.substring(0, base.length() - 1);
        }
        if (suffixPath == null || suffixPath.isEmpty() || "/".equals(suffixPath)) {
            return base + "/";
        }
        return base + (suffixPath.startsWith("/") ? suffixPath : ("/" + suffixPath));
    }

    private static boolean isRedirectStatus(int code) {
        return code == 301 || code == 302 || code == 303 || code == 307 || code == 308;
    }

    private static String stripIpv6Brackets(String host) {
        if (host.startsWith("[") && host.endsWith("]") && host.length() > 2) {
            return host.substring(1, host.length() - 1);
        }
        return host;
    }

    private static byte[] readBounded(InputStream in, int maxBytes) throws IOException {
        if (in == null) {
            return new byte[0];
        }
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        byte[] buf = new byte[1024];
        int total = 0;
        int n;
        while ((n = in.read(buf)) != -1) {
            int toWrite = Math.min(n, maxBytes - total);
            if (toWrite > 0) {
                out.write(buf, 0, toWrite);
                total += toWrite;
            }
            if (total >= maxBytes) {
                break;
            }
        }
        return out.toByteArray();
    }
}
