package dev.chiffonupdater.server;

import dev.chiffonupdater.core.crypto.Ed25519Keys;
import dev.chiffonupdater.core.crypto.TrustedKey;
import dev.chiffonupdater.core.json.JsonValue;
import dev.chiffonupdater.core.json.StrictJsonParser;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.KeyPair;
import java.util.List;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * Tests for clean ops-only WebUI (no background/slideshow routes or HTML backdrop),
 * per-request CSP nonce with zero unsafe-inline + dynamic HSTS, Mod staging upload,
 * and bilingual Terms of Use / Privacy Policy drafting.
 */
class AdminWebUiContentAndCspTest {
    private static final Pattern NONCE_PATTERN = Pattern.compile("'nonce-([A-Za-z0-9+/=]+)'");

    private static byte[] minimalZipBytes() {
        byte[] b = new byte[22];
        b[0] = 0x50;
        b[1] = 0x4B;
        b[2] = 0x05;
        b[3] = 0x06;
        return b;
    }

    @Test
    void cspUsesFreshPerRequestNonceWithoutUnsafeInlineAndAdminHtmlHasNoBackgroundSlideshow(@TempDir Path tempDir) throws Exception {
        KeyPair keyA = Ed25519Keys.generateKeyPair();
        ServerConfig cfg = ServerConfig.builder(tempDir.resolve("data"), List.of(TrustedKey.of("k-a", keyA.getPublic())))
                .port(0)
                .adminUiEnabled(true)
                .adminBindPort(0)
                .trustProxyHeaders(true)
                .trustedProxyCidrs(List.of("127.0.0.1/32"))
                .build();

        try (HandshakeServer srv = new HandshakeServer(cfg)) {
            srv.start();
            HttpClient client = HttpClient.newHttpClient();
            String adminBase = "http://127.0.0.1:" + srv.adminPort();

            HttpResponse<String> r1 = client.send(
                    HttpRequest.newBuilder(URI.create(adminBase + "/admin.html")).GET().build(),
                    HttpResponse.BodyHandlers.ofString()
            );
            assertEquals(200, r1.statusCode());
            String csp1 = r1.headers().firstValue("Content-Security-Policy").orElse("");
            assertFalse(csp1.contains("unsafe-inline"), "CSP must NOT contain unsafe-inline: " + csp1);
            assertTrue(csp1.contains("style-src 'nonce-"), csp1);
            assertTrue(csp1.contains("script-src 'nonce-"), csp1);
            assertTrue(r1.headers().firstValue("Strict-Transport-Security").isEmpty(), "HSTS must NOT be sent on plain HTTP");

            // Verify ops WebUI contains ZERO slideshow / browser background markup or endpoints
            assertFalse(r1.body().contains("bg-backdrop"));
            assertFalse(r1.body().contains("bg-scrim"));
            assertFalse(r1.body().contains("/api/admin/backgrounds"));

            // P2-5: Mobile responsive 480px media query + double-confirmation guards for high-risk actions
            assertTrue(r1.body().contains("@media (max-width: 480px)"));
            assertTrue(r1.body().contains("flex-wrap: wrap"));
            assertTrue(r1.body().contains("grid-template-columns: 1fr"));
            assertTrue(r1.body().contains("window.confirm("));
            assertFalse(r1.body().contains("onclick="));

            Matcher m1 = NONCE_PATTERN.matcher(csp1);
            assertTrue(m1.find());
            String nonce1 = m1.group(1);
            assertTrue(r1.body().contains("<style nonce=\"" + nonce1 + "\">"));
            assertTrue(r1.body().contains("<script nonce=\"" + nonce1 + "\">"));
            assertFalse(r1.body().contains("__CSP_NONCE__"));

            HttpResponse<String> r2 = client.send(
                    HttpRequest.newBuilder(URI.create(adminBase + "/admin.html"))
                            .GET()
                            .header("X-Forwarded-Proto", "https")
                            .build(),
                    HttpResponse.BodyHandlers.ofString()
            );
            assertEquals(200, r2.statusCode());
            String csp2 = r2.headers().firstValue("Content-Security-Policy").orElse("");
            Matcher m2 = NONCE_PATTERN.matcher(csp2);
            assertTrue(m2.find());
            String nonce2 = m2.group(1);
            assertNotEquals(nonce1, nonce2, "Each HTML response must generate a fresh CSP nonce");
            assertTrue(r2.headers().firstValue("Strict-Transport-Security").orElse("").contains("max-age="));
        }
    }

    @Test
    void modStagingAndPolicyGeneratorEndToEndWithBackgroundRoutesRemoved(@TempDir Path tempDir) throws Exception {
        KeyPair keyA = Ed25519Keys.generateKeyPair();
        Path dataDir = tempDir.resolve("data");
        ServerConfig cfg = ServerConfig.builder(dataDir, List.of(TrustedKey.of("k-a", keyA.getPublic())))
                .port(0)
                .adminUiEnabled(true)
                .adminBindPort(0)
                .build();

        HttpClient client = HttpClient.newHttpClient();
        String adminToken;
        String modId;

        try (HandshakeServer srv = new HandshakeServer(cfg)) {
            srv.start();
            adminToken = srv.oneTimeAdminToken().orElseThrow();
            String adminBase = "http://127.0.0.1:" + srv.adminPort();
            String playerBase = "http://127.0.0.1:" + srv.port();

            assertEquals(401, client.send(
                    HttpRequest.newBuilder(URI.create(adminBase + "/api/admin/mods")).GET().build(),
                    HttpResponse.BodyHandlers.ofString()).statusCode());

            assertEquals(404, client.send(
                    HttpRequest.newBuilder(URI.create(playerBase + "/pack/policy")).GET().build(),
                    HttpResponse.BodyHandlers.ofString()).statusCode());

            HttpResponse<String> login = client.send(
                    HttpRequest.newBuilder(URI.create(adminBase + "/api/admin/login"))
                            .POST(HttpRequest.BodyPublishers.ofString("{\"token\":\"" + adminToken + "\"}"))
                            .header("Content-Type", "application/json")
                            .header("X-Chiffon-Admin", "1")
                            .build(),
                    HttpResponse.BodyHandlers.ofString()
            );
            assertEquals(200, login.statusCode());
            String cookie = login.headers().firstValue("Set-Cookie").orElseThrow().split(";", 2)[0];
            String csrfToken = ((JsonValue.JsonString) StrictJsonParser.parseObject(login.body()).get("csrf_token")).value();

            // Removed background routes must return 404
            assertEquals(404, client.send(
                    HttpRequest.newBuilder(URI.create(adminBase + "/api/admin/backgrounds"))
                            .GET()
                            .header("Cookie", cookie)
                            .build(),
                    HttpResponse.BodyHandlers.ofString()).statusCode());

            // 1. Mod Staging Upload (missing CSRF headers -> 403)
            assertEquals(403, client.send(
                    HttpRequest.newBuilder(URI.create(adminBase + "/api/admin/mods/upload"))
                            .POST(HttpRequest.BodyPublishers.ofByteArray(minimalZipBytes()))
                            .header("Cookie", cookie)
                            .header("X-Chiffon-Filename", "demo.jar")
                            .build(),
                    HttpResponse.BodyHandlers.ofString()).statusCode());

            assertEquals(400, client.send(
                    HttpRequest.newBuilder(URI.create(adminBase + "/api/admin/mods/upload"))
                            .POST(HttpRequest.BodyPublishers.ofByteArray("MZfake".getBytes(StandardCharsets.UTF_8)))
                            .header("Cookie", cookie)
                            .header("X-Chiffon-Admin", "1")
                            .header("X-Chiffon-Csrf", csrfToken)
                            .header("X-Chiffon-Filename", "evil.exe")
                            .build(),
                    HttpResponse.BodyHandlers.ofString()).statusCode());

            assertEquals(400, client.send(
                    HttpRequest.newBuilder(URI.create(adminBase + "/api/admin/mods/upload"))
                            .POST(HttpRequest.BodyPublishers.ofByteArray("<html>not a jar</html>".getBytes(StandardCharsets.UTF_8)))
                            .header("Cookie", cookie)
                            .header("X-Chiffon-Admin", "1")
                            .header("X-Chiffon-Csrf", csrfToken)
                            .header("X-Chiffon-Filename", "fake.jar")
                            .build(),
                    HttpResponse.BodyHandlers.ofString()).statusCode());

            byte[] jarBytes = minimalZipBytes();
            HttpResponse<String> modUp = client.send(
                    HttpRequest.newBuilder(URI.create(adminBase + "/api/admin/mods/upload"))
                            .POST(HttpRequest.BodyPublishers.ofByteArray(jarBytes))
                            .header("Cookie", cookie)
                            .header("X-Chiffon-Admin", "1")
                            .header("X-Chiffon-Csrf", csrfToken)
                            .header("X-Chiffon-Filename", "cool-mod-1.0.jar")
                            .header("X-Chiffon-Target", "server")
                            .header("X-Chiffon-Note", "Server%20perf")
                            .build(),
                    HttpResponse.BodyHandlers.ofString()
            );
            assertEquals(200, modUp.statusCode(), modUp.body());
            JsonValue.JsonObject modJson = (JsonValue.JsonObject) StrictJsonParser.parseObject(modUp.body()).get("mod");
            modId = ((JsonValue.JsonString) modJson.get("id")).value();
            assertEquals("server", ((JsonValue.JsonString) modJson.get("target")).value());

            HttpResponse<byte[]> modDl = client.send(
                    HttpRequest.newBuilder(URI.create(adminBase + "/api/admin/mods/download?id=" + modId))
                            .GET()
                            .header("Cookie", cookie)
                            .build(),
                    HttpResponse.BodyHandlers.ofByteArray()
            );
            assertEquals(200, modDl.statusCode());
            assertArrayEquals(jarBytes, modDl.body());

            // 2. Policy & Privacy Generator
            HttpResponse<String> polPub = client.send(
                    HttpRequest.newBuilder(URI.create(adminBase + "/api/admin/policy"))
                            .POST(HttpRequest.BodyPublishers.ofString("""
                                    {
                                      "pack_name": "CodeSMP 5.3",
                                      "operator_name": "CodeSMP Team",
                                      "contact": "ops@example.com",
                                      "effective_date": "2026-12-01",
                                      "public_enabled": true
                                    }
                                    """))
                            .header("Content-Type", "application/json")
                            .header("Cookie", cookie)
                            .header("X-Chiffon-Admin", "1")
                            .header("X-Chiffon-Csrf", csrfToken)
                            .build(),
                    HttpResponse.BodyHandlers.ofString()
            );
            assertEquals(200, polPub.statusCode());
            HttpResponse<String> publicPolicyResp = client.send(
                    HttpRequest.newBuilder(URI.create(playerBase + "/pack/policy")).GET().build(),
                    HttpResponse.BodyHandlers.ofString()
            );
            assertEquals(200, publicPolicyResp.statusCode());
            assertTrue(publicPolicyResp.body().contains("CodeSMP 5.3"));
            assertFalse(publicPolicyResp.body().contains(adminToken));

            assertEquals(200, client.send(
                    HttpRequest.newBuilder(URI.create(adminBase + "/api/admin/mods/delete"))
                            .POST(HttpRequest.BodyPublishers.ofString("{\"id\":\"" + modId + "\"}"))
                            .header("Content-Type", "application/json")
                            .header("Cookie", cookie)
                            .header("X-Chiffon-Admin", "1")
                            .header("X-Chiffon-Csrf", csrfToken)
                            .build(),
                    HttpResponse.BodyHandlers.ofString()).statusCode());

            String audit = Files.readString(srv.adminAuditLogPath(), StandardCharsets.UTF_8);
            assertTrue(audit.contains("MOD_UPLOAD") && audit.contains("MOD_DELETE") && audit.contains("POLICY_UPDATE"));
            assertFalse(audit.contains(adminToken));
        }
    }
}
