package dev.chiffonupdater.server.workbench;

import com.sun.net.httpserver.HttpServer;
import dev.chiffonupdater.core.crypto.Ed25519Keys;
import dev.chiffonupdater.core.crypto.TrustedKey;
import dev.chiffonupdater.core.json.JsonValue;
import dev.chiffonupdater.core.json.StrictJsonParser;
import dev.chiffonupdater.server.HandshakeServer;
import dev.chiffonupdater.server.ServerConfig;
import dev.chiffonupdater.server.ServerMode;
import dev.chiffonupdater.server.admin.AdminHttpHandler;
import dev.chiffonupdater.server.cdn.NoneCdnSigner;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.io.OutputStream;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.ServerSocket;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.nio.file.Path;
import java.security.KeyPair;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneId;
import java.time.ZoneOffset;
import java.util.List;
import java.util.concurrent.atomic.AtomicReference;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

class PublicAddressProbeAndEndpointTest {

    private final HttpClient http = HttpClient.newBuilder()
            .connectTimeout(Duration.ofSeconds(5))
            .followRedirects(HttpClient.Redirect.NEVER)
            .build();

    private static final class MutableClock extends Clock {
        private final AtomicReference<Instant> now;

        MutableClock(Instant initial) {
            this.now = new AtomicReference<>(initial);
        }

        void advanceSeconds(long seconds) {
            now.updateAndGet(cur -> cur.plusSeconds(seconds));
        }

        @Override
        public ZoneId getZone() {
            return ZoneOffset.UTC;
        }

        @Override
        public Clock withZone(ZoneId zone) {
            return this;
        }

        @Override
        public Instant instant() {
            return now.get();
        }
    }

    @Test
    void probeNonceIsSingleUseExpiresAndReturns404WhenInvalidOrInProduction(@TempDir Path tempDir) throws Exception {
        KeyPair keyA = Ed25519Keys.generateKeyPair();
        MutableClock clock = new MutableClock(Instant.parse("2026-12-21T06:00:00Z"));
        ServerConfig standaloneCfg = ServerConfig.builder(tempDir.resolve("data-s"), List.of(TrustedKey.of("k-a", keyA.getPublic())))
                .mode(ServerMode.STANDALONE)
                .bindHost("127.0.0.1")
                .port(0)
                .staticPackDir(tempDir.resolve("pack-s"))
                .adminUiEnabled(true)
                .adminBindHost("127.0.0.1")
                .adminBindPort(0)
                .build();

        try (HandshakeServer server = new HandshakeServer(standaloneCfg, new NoneCdnSigner(), clock, null)) {
            server.start();
            URI biz = URI.create("http://127.0.0.1:" + server.port());

            // Missing or wrong token -> 404
            assertEquals(404, http.send(HttpRequest.newBuilder(biz.resolve("/.chiffon-probe")).GET().build(),
                    HttpResponse.BodyHandlers.ofString()).statusCode());
            assertEquals(404, http.send(HttpRequest.newBuilder(biz.resolve("/.chiffon-probe?token=wrong")).GET().build(),
                    HttpResponse.BodyHandlers.ofString()).statusCode());

            // Valid single-use token -> 200 once, then 404 on replay
            PublicAddressProbeService.ProbeChallenge ch1 = server.issueStandaloneProbeChallenge();
            assertNotNull(ch1);
            HttpResponse<String> okResp = http.send(
                    HttpRequest.newBuilder(biz.resolve("/.chiffon-probe?token=" + ch1.token())).GET().build(),
                    HttpResponse.BodyHandlers.ofString(StandardCharsets.UTF_8)
            );
            assertEquals(200, okResp.statusCode());
            JsonValue.JsonObject okJson = StrictJsonParser.parseObject(okResp.body());
            assertEquals("ok", ((JsonValue.JsonString) okJson.get("chiffon_probe")).value());
            assertEquals(ch1.instanceId(), ((JsonValue.JsonString) okJson.get("instance_id")).value());

            // Replay fails with 404
            assertEquals(404, http.send(
                    HttpRequest.newBuilder(biz.resolve("/.chiffon-probe?token=" + ch1.token())).GET().build(),
                    HttpResponse.BodyHandlers.ofString()).statusCode());

            // Expired token fails with 404
            PublicAddressProbeService.ProbeChallenge ch2 = server.issueStandaloneProbeChallenge();
            clock.advanceSeconds(31);
            assertEquals(404, http.send(
                    HttpRequest.newBuilder(biz.resolve("/.chiffon-probe?token=" + ch2.token())).GET().build(),
                    HttpResponse.BodyHandlers.ofString()).statusCode());
        }

        // Production mode: probe challenge is null and /.chiffon-probe always returns 404
        ServerConfig prodCfg = ServerConfig.builder(tempDir.resolve("data-p"), List.of(TrustedKey.of("k-a", keyA.getPublic())))
                .mode(ServerMode.PRODUCTION)
                .bindHost("127.0.0.1")
                .port(0)
                .adminUiEnabled(false)
                .build();
        try (HandshakeServer prodServer = new HandshakeServer(prodCfg, new NoneCdnSigner(), clock, null)) {
            prodServer.start();
            assertNull(prodServer.issueStandaloneProbeChallenge());
            URI biz = URI.create("http://127.0.0.1:" + prodServer.port());
            assertEquals(404, http.send(
                    HttpRequest.newBuilder(biz.resolve("/.chiffon-probe?token=anything")).GET().build(),
                    HttpResponse.BodyHandlers.ofString()).statusCode());
        }
    }

    @Test
    void ssrfGuardBlocksMetadataAndLinkLocalWhileAllowingStandalonePrivateAndLoopback() throws Exception {
        assertTrue(PublicAddressProbeService.isBlockedSsrfAddress(InetAddress.getByName("169.254.169.254")));
        assertTrue(PublicAddressProbeService.isBlockedSsrfAddress(InetAddress.getByName("169.254.10.20")));
        assertTrue(PublicAddressProbeService.isBlockedSsrfAddress(InetAddress.getByName("100.100.100.200")));
        assertTrue(PublicAddressProbeService.isBlockedSsrfAddress(InetAddress.getByName("fd00:ec2::254")));
        assertTrue(PublicAddressProbeService.isBlockedSsrfAddress(InetAddress.getByName("fe80::1")));
        assertTrue(PublicAddressProbeService.isBlockedSsrfAddress(InetAddress.getByName("0.0.0.0")));

        // Standalone must allow loopback, RFC1918, and 100.64.0.0/10 (Tailscale/VLAN)
        assertFalse(PublicAddressProbeService.isBlockedSsrfAddress(InetAddress.getByName("127.0.0.1")));
        assertFalse(PublicAddressProbeService.isBlockedSsrfAddress(InetAddress.getByName("192.168.1.10")));
        assertFalse(PublicAddressProbeService.isBlockedSsrfAddress(InetAddress.getByName("10.0.0.5")));
        assertFalse(PublicAddressProbeService.isBlockedSsrfAddress(InetAddress.getByName("172.16.0.8")));
        assertFalse(PublicAddressProbeService.isBlockedSsrfAddress(InetAddress.getByName("100.64.12.34")));

        PublicAddressProbeService svc = new PublicAddressProbeService();
        PublicAddressProbeService.ProbeChallenge dummy = new PublicAddressProbeService.ProbeChallenge("tok", "inst");

        // Direct metadata IPs & hostname blocked
        for (String url : List.of(
                "http://169.254.169.254",
                "http://100.100.100.200",
                "http://[fd00:ec2::254]",
                "http://metadata.google.internal"
        )) {
            PublicAddressProbeService.ProbeResult r = svc.probe(url, ServerMode.STANDALONE, 8765, dummy);
            assertFalse(r.ok(), "Expected SSRF block for " + url);
            assertEquals("ssrf_blocked", r.status(), "Expected ssrf_blocked for " + url);
            assertTrue(r.blocking());
        }

        // Port 25565 fast intercept
        PublicAddressProbeService.ProbeResult mcPort = svc.probe("http://example.com:25565", ServerMode.STANDALONE, 8765, dummy);
        assertFalse(mcPort.ok());
        assertEquals("game_port_suspected", mcPort.status());
        assertTrue(mcPort.blocking());
    }

    @Test
    void probeBlocksRedirectToMetadataAndTooManyRedirectsAndNeverLeaksResponseBody() throws Exception {
        HttpServer mockServer = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        try {
            mockServer.createContext("/redir-meta/.chiffon-probe", exchange -> {
                exchange.getResponseHeaders().set("Location", "http://169.254.169.254/latest/meta-data/");
                exchange.sendResponseHeaders(302, -1);
                exchange.close();
            });
            mockServer.createContext("/redir-loop/.chiffon-probe", exchange -> {
                exchange.getResponseHeaders().set("Location", "/redir-loop/.chiffon-probe");
                exchange.sendResponseHeaders(302, -1);
                exchange.close();
            });
            mockServer.createContext("/other/.chiffon-probe", exchange -> {
                byte[] secretBody = "SUPER_SECRET_INTERNAL_RESPONSE_BODY".getBytes(StandardCharsets.UTF_8);
                exchange.sendResponseHeaders(200, secretBody.length);
                try (OutputStream out = exchange.getResponseBody()) {
                    out.write(secretBody);
                }
            });
            mockServer.createContext("/prod-empty/", exchange -> {
                exchange.sendResponseHeaders(404, -1);
                exchange.close();
            });
            mockServer.start();

            int port = mockServer.getAddress().getPort();
            PublicAddressProbeService svc = new PublicAddressProbeService();
            PublicAddressProbeService.ProbeChallenge dummy = new PublicAddressProbeService.ProbeChallenge("tok", "inst");

            // Redirect to cloud metadata must be blocked on hop 1
            PublicAddressProbeService.ProbeResult redirMeta = svc.probe(
                    "http://127.0.0.1:" + port + "/redir-meta", ServerMode.STANDALONE, 8765, dummy
            );
            assertEquals("ssrf_blocked", redirMeta.status());
            assertTrue(redirMeta.blocking());

            // Redirect loop (>3 hops)
            PublicAddressProbeService.ProbeResult redirLoop = svc.probe(
                    "http://127.0.0.1:" + port + "/redir-loop", ServerMode.STANDALONE, 8765, dummy
            );
            assertEquals("too_many_redirects", redirLoop.status());
            assertTrue(redirLoop.blocking());

            // Wrong service must never leak raw response body
            PublicAddressProbeService.ProbeResult wrongSvc = svc.probe(
                    "http://127.0.0.1:" + port + "/other", ServerMode.STANDALONE, 8765, dummy
            );
            assertEquals("wrong_service", wrongSvc.status());
            assertTrue(wrongSvc.blocking());
            assertFalse(wrongSvc.message().contains("SUPER_SECRET_INTERNAL_RESPONSE_BODY"));

            // Production plaintext HTTP 404 -> ok_http_warning
            PublicAddressProbeService.ProbeResult prodWarn = svc.probe(
                    "http://127.0.0.1:" + port + "/prod-empty", ServerMode.PRODUCTION, 8765, null
            );
            assertTrue(prodWarn.ok());
            assertEquals("ok_http_warning", prodWarn.status());
            assertEquals(404, prodWarn.httpStatus());
        } finally {
            mockServer.stop(0);
        }
    }

    @Test
    void setupEndpointExposesActualDownloadPortAndProbeEndpointWorksEndToEnd(@TempDir Path tempDir) throws Exception {
        KeyPair keyA = Ed25519Keys.generateKeyPair();
        ServerConfig cfg = ServerConfig.builder(tempDir.resolve("data"), List.of(TrustedKey.of("k-a", keyA.getPublic())))
                .mode(ServerMode.STANDALONE)
                .bindHost("127.0.0.1")
                .port(0)
                .staticPackDir(tempDir.resolve("pack"))
                .adminUiEnabled(true)
                .adminBindHost("127.0.0.1")
                .adminBindPort(0)
                .build();

        try (HandshakeServer server = new HandshakeServer(cfg)) {
            server.start();
            URI admin = URI.create("http://127.0.0.1:" + server.adminPort());
            String token = server.oneTimeAdminToken().orElseThrow();

            // Login
            HttpResponse<String> login = http.send(
                    HttpRequest.newBuilder(admin.resolve("/api/admin/login"))
                            .header("Content-Type", "application/json")
                            .header(AdminHttpHandler.CSRF_HEADER_NAME, AdminHttpHandler.CSRF_HEADER_VALUE)
                            .POST(HttpRequest.BodyPublishers.ofString("{\"token\":\"" + token + "\"}"))
                            .build(),
                    HttpResponse.BodyHandlers.ofString()
            );
            assertEquals(200, login.statusCode());
            String cookie = login.headers().firstValue("Set-Cookie").orElseThrow().split(";")[0];
            String csrf = ((JsonValue.JsonString) StrictJsonParser.parseObject(login.body()).get("csrf_token")).value();

            // 1. GET /api/workbench/setup includes actual download_port & filtered local_ipv4_addresses
            HttpResponse<String> setupResp = http.send(
                    HttpRequest.newBuilder(admin.resolve("/api/workbench/setup"))
                            .header("Cookie", cookie)
                            .GET()
                            .build(),
                    HttpResponse.BodyHandlers.ofString(StandardCharsets.UTF_8)
            );
            assertEquals(200, setupResp.statusCode());
            JsonValue.JsonObject setupJson = StrictJsonParser.parseObject(setupResp.body());
            assertEquals(server.port(), ((JsonValue.JsonNumber) setupJson.get("download_port")).asIntExact());
            assertTrue(setupJson.get("local_ipv4_addresses") instanceof JsonValue.JsonArray);
            JsonValue.JsonArray ips = (JsonValue.JsonArray) setupJson.get("local_ipv4_addresses");
            for (int i = 0; i < ips.size(); i++) {
                JsonValue.JsonObject item = (JsonValue.JsonObject) ips.get(i);
                String ip = ((JsonValue.JsonString) item.get("ip")).value();
                assertFalse(ip.startsWith("127."), "Loopback must be filtered: " + ip);
                assertFalse(ip.startsWith("169.254."), "Link-local must be filtered: " + ip);
            }

            // 2. POST /api/workbench/setup/probe-address with own business port -> ok (including trailing /pack stripping)
            String probeBody = "{\"url\":\"http://127.0.0.1:" + server.port() + "/pack/\",\"mode\":\"standalone\"}";
            HttpResponse<String> probeOk = http.send(
                    HttpRequest.newBuilder(admin.resolve("/api/workbench/setup/probe-address"))
                            .header("Cookie", cookie)
                            .header("Content-Type", "application/json")
                            .header(AdminHttpHandler.CSRF_HEADER_NAME, AdminHttpHandler.CSRF_HEADER_VALUE)
                            .header(AdminHttpHandler.CSRF_TOKEN_HEADER_NAME, csrf)
                            .POST(HttpRequest.BodyPublishers.ofString(probeBody))
                            .build(),
                    HttpResponse.BodyHandlers.ofString(StandardCharsets.UTF_8)
            );
            assertEquals(200, probeOk.statusCode(), probeOk.body());
            JsonValue.JsonObject okObj = StrictJsonParser.parseObject(probeOk.body());
            assertTrue(((JsonValue.JsonBoolean) okObj.get("ok")).value(), probeOk.body());
            assertEquals("ok", ((JsonValue.JsonString) okObj.get("status")).value());
            assertTrue(((JsonValue.JsonBoolean) okObj.get("pack_suffix_stripped")).value());
            assertEquals("http://127.0.0.1:" + server.port(), ((JsonValue.JsonString) okObj.get("normalized_url")).value());

            // 3. Probing admin port instead of business port -> wrong_service
            String wrongPortBody = "{\"url\":\"http://127.0.0.1:" + server.adminPort() + "\",\"mode\":\"standalone\"}";
            HttpResponse<String> wrongResp = http.send(
                    HttpRequest.newBuilder(admin.resolve("/api/workbench/setup/probe-address"))
                            .header("Cookie", cookie)
                            .header("Content-Type", "application/json")
                            .header(AdminHttpHandler.CSRF_HEADER_NAME, AdminHttpHandler.CSRF_HEADER_VALUE)
                            .header(AdminHttpHandler.CSRF_TOKEN_HEADER_NAME, csrf)
                            .POST(HttpRequest.BodyPublishers.ofString(wrongPortBody))
                            .build(),
                    HttpResponse.BodyHandlers.ofString(StandardCharsets.UTF_8)
            );
            assertEquals(200, wrongResp.statusCode());
            JsonValue.JsonObject wrongObj = StrictJsonParser.parseObject(wrongResp.body());
            assertFalse(((JsonValue.JsonBoolean) wrongObj.get("ok")).value());
            assertEquals("wrong_service", ((JsonValue.JsonString) wrongObj.get("status")).value());
            assertTrue(((JsonValue.JsonBoolean) wrongObj.get("blocking")).value());

            // 4. Probing an unused port -> unreachable with can_override=true
            int unusedPort;
            try (ServerSocket ss = new ServerSocket(0, 1, InetAddress.getByName("127.0.0.1"))) {
                unusedPort = ss.getLocalPort();
            }
            String closedBody = "{\"url\":\"http://127.0.0.1:" + unusedPort + "\",\"mode\":\"standalone\"}";
            HttpResponse<String> closedResp = http.send(
                    HttpRequest.newBuilder(admin.resolve("/api/workbench/setup/probe-address"))
                            .header("Cookie", cookie)
                            .header("Content-Type", "application/json")
                            .header(AdminHttpHandler.CSRF_HEADER_NAME, AdminHttpHandler.CSRF_HEADER_VALUE)
                            .header(AdminHttpHandler.CSRF_TOKEN_HEADER_NAME, csrf)
                            .POST(HttpRequest.BodyPublishers.ofString(closedBody))
                            .build(),
                    HttpResponse.BodyHandlers.ofString(StandardCharsets.UTF_8)
            );
            assertEquals(200, closedResp.statusCode());
            JsonValue.JsonObject closedObj = StrictJsonParser.parseObject(closedResp.body());
            assertEquals("unreachable", ((JsonValue.JsonString) closedObj.get("status")).value());
            assertTrue(((JsonValue.JsonBoolean) closedObj.get("can_override")).value());
            assertFalse(((JsonValue.JsonBoolean) closedObj.get("blocking")).value());
        }
    }
}
