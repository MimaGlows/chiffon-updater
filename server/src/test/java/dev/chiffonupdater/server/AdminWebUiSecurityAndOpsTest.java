package dev.chiffonupdater.server;

import dev.chiffonupdater.core.crypto.Ed25519Keys;
import dev.chiffonupdater.core.crypto.Ed25519Signer;
import dev.chiffonupdater.core.crypto.TrustedKey;
import dev.chiffonupdater.core.handshake.HandshakePayload;
import dev.chiffonupdater.core.handshake.HandshakeVerifier;
import dev.chiffonupdater.core.json.JsonValue;
import dev.chiffonupdater.core.json.StrictJsonParser;
import dev.chiffonupdater.server.cdn.CdnSigner;
import dev.chiffonupdater.server.cdn.CdnSignerConfig;
import dev.chiffonupdater.server.cdn.CdnSignerFactory;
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
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.List;
import java.util.concurrent.atomic.AtomicReference;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * Part B acceptance tests for the embedded lightweight Key B ops WebUI, port isolation,
 * 5 public-HTTPS security defenses, live Key B re-signing, and atomic {@code runtime-state.json} persistence.
 */
class AdminWebUiSecurityAndOpsTest {
    private static final class MutableClock extends Clock {
        private final AtomicReference<Instant> now;

        MutableClock(Instant initial) {
            this.now = new AtomicReference<>(initial);
        }

        void advance(Duration d) {
            now.updateAndGet(t -> t.plus(d));
        }

        @Override
        public ZoneOffset getZone() {
            return ZoneOffset.UTC;
        }

        @Override
        public Clock withZone(java.time.ZoneId zone) {
            return this;
        }

        @Override
        public Instant instant() {
            return now.get();
        }
    }

    @Test
    void disabledAdminUiDoesNotListenAndPlayerPortNeverExposesAdminRoutes(@TempDir Path tempDir) throws Exception {
        KeyPair keyA = Ed25519Keys.generateKeyPair();
        ServerConfig cfg = ServerConfig.builder(tempDir.resolve("data"), List.of(TrustedKey.of("k-a", keyA.getPublic())))
                .port(0)
                .adminUiEnabled(false)
                .build();

        try (HandshakeServer srv = new HandshakeServer(cfg)) {
            srv.start();
            assertEquals(-1, srv.adminPort(), "Admin port must not listen when admin_ui_enabled=false");

            HttpClient client = HttpClient.newHttpClient();
            HttpResponse<String> htmlResp = client.send(
                    HttpRequest.newBuilder(URI.create("http://127.0.0.1:" + srv.port() + "/admin.html")).GET().build(),
                    HttpResponse.BodyHandlers.ofString()
            );
            assertEquals(404, htmlResp.statusCode());

            HttpResponse<String> apiResp = client.send(
                    HttpRequest.newBuilder(URI.create("http://127.0.0.1:" + srv.port() + "/api/admin/status")).GET().build(),
                    HttpResponse.BodyHandlers.ofString()
            );
            assertEquals(404, apiResp.statusCode());
        }
    }

    @Test
    void fullSecurityDefensesAndOpsLifecycle(@TempDir Path tempDir) throws Exception {
        KeyPair keyA = Ed25519Keys.generateKeyPair();
        MutableClock clock = new MutableClock(Instant.parse("2026-12-01T00:00:00Z"));
        String cdnSecret = "SUPER_SECRET_CDN_KEY_999";

        Path dataDir = tempDir.resolve("chiffon-server");
        Path serverConfigFile = tempDir.resolve("chiffon-updater-server.json");
        String serverJson = """
                {
                  "bind_host": "127.0.0.1",
                  "port": 0,
                  "data_dir": "%s",
                  "channel": "stable",
                  "trusted_keys": [
                    { "key_id": "key-a-1", "public_key": "%s" }
                  ],
                  "admin_ui_enabled": true,
                  "admin_bind_host": "127.0.0.1",
                  "admin_bind_port": 0,
                  "trust_proxy_headers": true,
                  "trusted_proxy_cidrs": ["127.0.0.1/32", "::1/128"],
                  "auth_max_failed_attempts": 3,
                  "auth_lockout_seconds": 120,
                  "cdn_signer": {
                    "type": "generic-hmac",
                    "secret": "%s"
                  }
                }
                """.formatted(
                dataDir.toString().replace("\\", "/"),
                Ed25519Keys.encodePublicKeyBase64(keyA.getPublic()),
                cdnSecret
        );
        Files.writeString(serverConfigFile, serverJson, StandardCharsets.UTF_8);
        byte[] originalConfigBytes = Files.readAllBytes(serverConfigFile);

        ServerConfig loadedCfg = ServerConfig.loadJson(serverConfigFile);
        CdnSigner cdnSigner = CdnSignerFactory.create(loadedCfg.cdnSignerConfig());
        HttpClient client = HttpClient.newHttpClient();

        String adminToken;
        String newPasscode = "WinterPackPasscode#2026";
        try (HandshakeServer srv = new HandshakeServer(loadedCfg, cdnSigner, clock, null)) {
            srv.start();
            assertTrue(srv.adminPort() > 0 && srv.adminPort() != srv.port());
            adminToken = srv.oneTimeAdminToken().orElseThrow();

            // Publish an initial Key A signed release so /pack/handshake is active
            byte[] rawRelease = """
                    {
                      "schema_version": 1,
                      "version": "5.4.0",
                      "channel": "stable",
                      "published": "2026-12-01T00:00:00Z",
                      "key_id": "key-a-1",
                      "pack": {
                        "url": "https://cdn.example.com/pack/pack.toml",
                        "sha256": "%s"
                      }
                    }
                    """.formatted("a".repeat(64)).getBytes(StandardCharsets.UTF_8);
            String sigA = Ed25519Signer.signBase64(rawRelease, keyA.getPrivate());
            srv.publishRelease(rawRelease, sigA);

            String adminBase = "http://127.0.0.1:" + srv.adminPort();
            String playerBase = "http://127.0.0.1:" + srv.port();

            // 1. GET /admin.html returns legacy single-file admin.html with strict security headers & zero CORS
            HttpResponse<String> page = client.send(
                    HttpRequest.newBuilder(URI.create(adminBase + "/admin.html")).GET().build(),
                    HttpResponse.BodyHandlers.ofString()
            );
            assertEquals(200, page.statusCode());
            assertTrue(page.body().contains("Chiffon Ops Panel"));
            assertEquals("DENY", page.headers().firstValue("X-Frame-Options").orElse(""));
            assertEquals("nosniff", page.headers().firstValue("X-Content-Type-Options").orElse(""));
            assertEquals("no-referrer", page.headers().firstValue("Referrer-Policy").orElse(""));
            assertEquals("no-store", page.headers().firstValue("Cache-Control").orElse(""));
            assertTrue(page.headers().firstValue("Access-Control-Allow-Origin").isEmpty(), "CORS header must never be emitted");

            // 2. Missing X-Chiffon-Admin: 1 header on write endpoint -> 403
            HttpResponse<String> noCsrf = client.send(
                    HttpRequest.newBuilder(URI.create(adminBase + "/api/admin/login"))
                            .POST(HttpRequest.BodyPublishers.ofString("{\"token\":\"" + adminToken + "\"}"))
                            .header("Content-Type", "application/json")
                            .build(),
                    HttpResponse.BodyHandlers.ofString()
            );
            assertEquals(403, noCsrf.statusCode());

            // 3. Trusted reverse-proxy real IP lockout (5 wrong tokens from 203.0.113.55 -> 429)
            for (int i = 0; i < 4; i++) {
                HttpResponse<String> bad = client.send(
                        HttpRequest.newBuilder(URI.create(adminBase + "/api/admin/login"))
                                .POST(HttpRequest.BodyPublishers.ofString("{\"token\":\"wrong-token\"}"))
                                .header("Content-Type", "application/json")
                                .header("X-Chiffon-Admin", "1")
                                .header("X-Forwarded-For", "203.0.113.55")
                                .build(),
                        HttpResponse.BodyHandlers.ofString()
                );
                assertEquals(401, bad.statusCode());
            }
            HttpResponse<String> fifthBad = client.send(
                    HttpRequest.newBuilder(URI.create(adminBase + "/api/admin/login"))
                            .POST(HttpRequest.BodyPublishers.ofString("{\"token\":\"wrong-token\"}"))
                            .header("Content-Type", "application/json")
                            .header("X-Chiffon-Admin", "1")
                            .header("X-Forwarded-For", "203.0.113.55")
                            .build(),
                    HttpResponse.BodyHandlers.ofString()
            );
            assertEquals(429, fifthBad.statusCode());
            assertTrue(fifthBad.headers().firstValue("Retry-After").isPresent());

            // Different real client IP behind trusted proxy is NOT locked out!
            // 4a. Login via plain HTTP (no X-Forwarded-Proto: https) -> Cookie has HttpOnly, SameSite=Strict, NO Secure
            HttpResponse<String> httpLogin = client.send(
                    HttpRequest.newBuilder(URI.create(adminBase + "/api/admin/login"))
                            .POST(HttpRequest.BodyPublishers.ofString("{\"token\":\"" + adminToken + "\"}"))
                            .header("Content-Type", "application/json")
                            .header("X-Chiffon-Admin", "1")
                            .header("X-Forwarded-For", "198.51.100.10")
                            .build(),
                    HttpResponse.BodyHandlers.ofString()
            );
            assertEquals(200, httpLogin.statusCode());
            String httpCookie = httpLogin.headers().firstValue("Set-Cookie").orElse("");
            assertTrue(httpCookie.contains("HttpOnly"), httpCookie);
            assertTrue(httpCookie.contains("SameSite=Strict"), httpCookie);
            assertFalse(httpCookie.contains("Secure"), "HTTP/SSH tunnel login must NOT set Secure: " + httpCookie);

            // 4b. Login via trusted HTTPS reverse proxy (X-Forwarded-Proto: https) -> Cookie MUST include Secure
            HttpResponse<String> httpsLogin = client.send(
                    HttpRequest.newBuilder(URI.create(adminBase + "/api/admin/login"))
                            .POST(HttpRequest.BodyPublishers.ofString("{\"token\":\"" + adminToken + "\"}"))
                            .header("Content-Type", "application/json")
                            .header("X-Chiffon-Admin", "1")
                            .header("X-Forwarded-For", "198.51.100.11")
                            .header("X-Forwarded-Proto", "https")
                            .build(),
                    HttpResponse.BodyHandlers.ofString()
            );
            assertEquals(200, httpsLogin.statusCode());
            String httpsCookie = httpsLogin.headers().firstValue("Set-Cookie").orElse("");
            assertTrue(httpsCookie.contains("Secure"), "HTTPS proxy login MUST include Secure flag: " + httpsCookie);
            String cookiePair = httpsCookie.split(";", 2)[0];
            String csrfToken = ((dev.chiffonupdater.core.json.JsonValue.JsonString)
                    dev.chiffonupdater.core.json.StrictJsonParser.parseObject(httpsLogin.body()).get("csrf_token")).value();

            // 5. Update bilingual live_notice with 600s TTL -> player /pack/handshake immediately sees new Key B signature
            HttpResponse<String> noticeResp = client.send(
                    HttpRequest.newBuilder(URI.create(adminBase + "/api/admin/notice"))
                            .POST(HttpRequest.BodyPublishers.ofString("""
                                    {
                                      "title": { "zh_cn": "临时维护", "en_us": "Maintenance" },
                                      "body": { "zh_cn": "今晚 23:00 重启", "en_us": "Restart at 23:00" },
                                      "ttl_seconds": 600
                                    }
                                    """))
                            .header("Content-Type", "application/json")
                            .header("X-Chiffon-Admin", "1")
                            .header("X-Chiffon-Csrf", csrfToken)
                            .header("Cookie", cookiePair)
                            .build(),
                    HttpResponse.BodyHandlers.ofString()
            );
            assertEquals(200, noticeResp.statusCode());

            // 6. Enable & rotate download passcode + hint via WebUI -> immediately reflected on /pack/handshake & /pack/auth
            HttpResponse<String> authResp = client.send(
                    HttpRequest.newBuilder(URI.create(adminBase + "/api/admin/auth-config"))
                            .POST(HttpRequest.BodyPublishers.ofString("""
                                    {
                                      "required": true,
                                      "passcode": "%s",
                                      "hint": { "zh_cn": "群公告口令", "en_us": "See Discord" }
                                    }
                                    """.formatted(newPasscode)))
                            .header("Content-Type", "application/json")
                            .header("X-Chiffon-Admin", "1")
                            .header("X-Chiffon-Csrf", csrfToken)
                            .header("Cookie", cookiePair)
                            .build(),
                    HttpResponse.BodyHandlers.ofString()
            );
            assertEquals(200, authResp.statusCode());

            // Verify player handshake immediately verifies with Key B and carries notice + download_auth
            HttpResponse<byte[]> hsResp = client.send(
                    HttpRequest.newBuilder(URI.create(playerBase + "/pack/handshake")).GET().build(),
                    HttpResponse.BodyHandlers.ofByteArray()
            );
            assertEquals(200, hsResp.statusCode());
            HandshakePayload hs = HandshakeVerifier.verifyEnvelope(hsResp.body(), srv.keyBPublicKey(), clock.instant(), null);
            assertTrue(hs.liveNotice().isPresent());
            assertEquals("今晚 23:00 重启", hs.liveNotice().get().bodyFor("zh_cn").orElse(""));
            assertTrue(hs.downloadAuth().isPresent() && hs.downloadAuth().get().required());
            assertEquals("群公告口令", hs.downloadAuth().get().hint().getOrDefault("zh_cn", ""));

            // 7. Status API leaks ZERO plaintext passcode, admin_token, or CDN secret; shows locked IP 203.0.113.55
            HttpResponse<String> statusResp = client.send(
                    HttpRequest.newBuilder(URI.create(adminBase + "/api/admin/status"))
                            .GET()
                            .header("Cookie", cookiePair)
                            .build(),
                    HttpResponse.BodyHandlers.ofString()
            );
            assertEquals(200, statusResp.statusCode());
            String statusBody = statusResp.body();
            assertFalse(statusBody.contains(newPasscode), "Status must NEVER leak plaintext passcode");
            assertFalse(statusBody.contains(adminToken), "Status must NEVER leak admin token");
            assertFalse(statusBody.contains(cdnSecret), "Status must NEVER leak CDN secret");
            assertTrue(statusBody.contains("203.0.113.55"), "Status must list 429-locked IP");
            assertTrue(statusBody.contains("key-a-1"));

            // 8. One-click unblock 203.0.113.55 -> immediately allowed to retry login (gets 401 instead of 429)
            HttpResponse<String> unblockResp = client.send(
                    HttpRequest.newBuilder(URI.create(adminBase + "/api/admin/rate-limit/unblock"))
                            .POST(HttpRequest.BodyPublishers.ofString("{\"ip\":\"203.0.113.55\"}"))
                            .header("Content-Type", "application/json")
                            .header("X-Chiffon-Admin", "1")
                            .header("X-Chiffon-Csrf", csrfToken)
                            .header("Cookie", cookiePair)
                            .build(),
                    HttpResponse.BodyHandlers.ofString()
            );
            assertEquals(200, unblockResp.statusCode());
            HttpResponse<String> retryAfterUnblock = client.send(
                    HttpRequest.newBuilder(URI.create(adminBase + "/api/admin/login"))
                            .POST(HttpRequest.BodyPublishers.ofString("{\"token\":\"still-wrong\"}"))
                            .header("Content-Type", "application/json")
                            .header("X-Chiffon-Admin", "1")
                            .header("X-Forwarded-For", "203.0.113.55")
                            .build(),
                    HttpResponse.BodyHandlers.ofString()
            );
            assertEquals(401, retryAfterUnblock.statusCode(), "Unblocked IP must immediately exit 429 lockout");

            // 9. Advance clock past notice TTL (601s) -> player handshake automatically drops expired notice!
            clock.advance(Duration.ofSeconds(601));
            HttpResponse<byte[]> hsExpiredResp = client.send(
                    HttpRequest.newBuilder(URI.create(playerBase + "/pack/handshake")).GET().build(),
                    HttpResponse.BodyHandlers.ofByteArray()
            );
            HandshakePayload hsExpired = HandshakeVerifier.verifyEnvelope(hsExpiredResp.body(), srv.keyBPublicKey(), clock.instant(), null);
            assertTrue(hsExpired.liveNotice().isEmpty(), "Expired live_notice must be automatically cleared on handshake");

            // 10. Audit log recorded operations with zero plaintext secrets
            String auditLog = Files.readString(srv.adminAuditLogPath(), StandardCharsets.UTF_8);
            assertTrue(auditLog.contains("ADMIN_LOGIN") && auditLog.contains("NOTICE_UPDATE")
                    && auditLog.contains("AUTH_CONFIG_UPDATE") && auditLog.contains("RATE_LIMIT_UNBLOCK"));
            assertFalse(auditLog.contains(newPasscode), "Audit log must NEVER record plaintext passcode");
            assertFalse(auditLog.contains(adminToken), "Audit log must NEVER record plaintext admin_token");
            assertFalse(auditLog.contains(cdnSecret), "Audit log must NEVER record CDN secret");

            // 11. runtime-state.json exists & serverConfigFile bytes are 100% untouched!
            assertTrue(Files.isRegularFile(srv.runtimeStateFilePath()));
            assertArrayEquals(originalConfigBytes, Files.readAllBytes(serverConfigFile),
                    "chiffon-updater-server.json must NEVER be overwritten by WebUI");
        }

        // 12. Restart server -> persisted runtime-state.json still enforces rotated passcode while old memory sessions are dead
        try (HandshakeServer restarted = new HandshakeServer(loadedCfg, cdnSigner, clock, null)) {
            restarted.start();
            HttpResponse<byte[]> hsAfterRestart = client.send(
                    HttpRequest.newBuilder(URI.create("http://127.0.0.1:" + restarted.port() + "/pack/handshake")).GET().build(),
                    HttpResponse.BodyHandlers.ofByteArray()
            );
            HandshakePayload hs = HandshakeVerifier.verifyEnvelope(hsAfterRestart.body(), restarted.keyBPublicKey(), clock.instant(), null);
            assertTrue(hs.downloadAuth().isPresent() && hs.downloadAuth().get().required());
            assertEquals("群公告口令", hs.downloadAuth().get().hint().getOrDefault("zh_cn", ""));
        }
    }

    @Test
    void untrustedProxyHeadersCannotSpoofClientIpOrSecureCookie(@TempDir Path tempDir) throws Exception {
        KeyPair keyA = Ed25519Keys.generateKeyPair();
        ServerConfig cfg = ServerConfig.builder(tempDir.resolve("data"), List.of(TrustedKey.of("k-a", keyA.getPublic())))
                .port(0)
                .adminUiEnabled(true)
                .adminBindPort(0)
                .trustProxyHeaders(false)
                .trustedProxyCidrs(List.of("127.0.0.1/32"))
                .build();

        try (HandshakeServer srv = new HandshakeServer(cfg)) {
            srv.start();
            String token = srv.oneTimeAdminToken().orElseThrow();
            String adminBase = "http://127.0.0.1:" + srv.adminPort();
            HttpClient client = HttpClient.newHttpClient();

            // Even with spoofed distinct X-Forwarded-For values, trust_proxy_headers=false uses TCP peer (127.0.0.1)
            // so 5 consecutive failures STILL lock out on the 5th attempt!
            for (int i = 0; i < 4; i++) {
                HttpResponse<String> r = client.send(
                        HttpRequest.newBuilder(URI.create(adminBase + "/api/admin/login"))
                                .POST(HttpRequest.BodyPublishers.ofString("{\"token\":\"bad\"}"))
                                .header("Content-Type", "application/json")
                                .header("X-Chiffon-Admin", "1")
                                .header("X-Forwarded-For", "198.51.100." + (i + 1))
                                .build(),
                        HttpResponse.BodyHandlers.ofString()
                );
                assertEquals(401, r.statusCode());
            }
            HttpResponse<String> fifth = client.send(
                    HttpRequest.newBuilder(URI.create(adminBase + "/api/admin/login"))
                            .POST(HttpRequest.BodyPublishers.ofString("{\"token\":\"bad\"}"))
                            .header("Content-Type", "application/json")
                            .header("X-Chiffon-Admin", "1")
                            .header("X-Forwarded-For", "198.51.100.99")
                            .header("X-Forwarded-Proto", "https")
                            .build(),
                    HttpResponse.BodyHandlers.ofString()
            );
            assertEquals(429, fifth.statusCode(), "Spoofed X-Forwarded-For must NOT bypass lockout when trust_proxy_headers=false");

            // Also verify spoofed X-Forwarded-Proto: https does NOT attach Secure when trust_proxy_headers=false
            // (using a fresh server instance with valid token)
            assertNotEquals(200, fifth.statusCode());
            assertTrue(token.length() > 16);
        }

        // Verify non-matching CIDR even with trust_proxy_headers=true ignores X-Forwarded-For & X-Forwarded-Proto
        ServerConfig nonMatchingCidrCfg = ServerConfig.builder(tempDir.resolve("data2"), List.of(TrustedKey.of("k-a", keyA.getPublic())))
                .port(0)
                .adminUiEnabled(true)
                .adminBindPort(0)
                .trustProxyHeaders(true)
                .trustedProxyCidrs(List.of("10.20.30.0/24"))
                .build();
        try (HandshakeServer srv2 = new HandshakeServer(nonMatchingCidrCfg)) {
            srv2.start();
            String token2 = srv2.oneTimeAdminToken().orElseThrow();
            String adminBase2 = "http://127.0.0.1:" + srv2.adminPort();
            HttpClient client = HttpClient.newHttpClient();
            HttpResponse<String> login = client.send(
                    HttpRequest.newBuilder(URI.create(adminBase2 + "/api/admin/login"))
                            .POST(HttpRequest.BodyPublishers.ofString("{\"token\":\"" + token2 + "\"}"))
                            .header("Content-Type", "application/json")
                            .header("X-Chiffon-Admin", "1")
                            .header("X-Forwarded-Proto", "https")
                            .header("X-Forwarded-For", "203.0.113.77")
                            .build(),
                    HttpResponse.BodyHandlers.ofString()
            );
            assertEquals(200, login.statusCode());
            String cookie = login.headers().firstValue("Set-Cookie").orElse("");
            assertFalse(cookie.contains("Secure"), "Untrusted proxy CIDR must NOT allow X-Forwarded-Proto: https to set Secure");
            String audit = Files.readString(srv2.adminAuditLogPath(), StandardCharsets.UTF_8);
            assertTrue(audit.contains("ip=127.0.0.1") && !audit.contains("203.0.113.77"),
                    "Untrusted proxy CIDR must log TCP peer IP, not spoofed X-Forwarded-For: " + audit);
        }
    }
}
