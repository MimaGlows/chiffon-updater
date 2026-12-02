package dev.chiffonupdater.server;

import com.sun.net.httpserver.HttpServer;
import dev.chiffonupdater.core.crypto.Ed25519Keys;
import dev.chiffonupdater.core.crypto.Ed25519Signer;
import dev.chiffonupdater.core.crypto.TrustedKey;
import dev.chiffonupdater.core.handshake.HandshakePayload;
import dev.chiffonupdater.core.handshake.HandshakeVerifier;
import dev.chiffonupdater.core.json.JsonValue;
import dev.chiffonupdater.core.json.StrictJsonParser;
import dev.chiffonupdater.server.cdn.CdnSignerConfig;
import dev.chiffonupdater.server.cdn.CdnSignerFactory;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.net.InetSocketAddress;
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
import java.time.ZoneId;
import java.time.ZoneOffset;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicReference;
import java.util.jar.JarFile;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * Production ops acceptance tests for P0-2 and P0-3:
 * <ul>
 *   <li>{@code GET/HEAD /healthz} unauthenticated &amp; rate-limit-exempt</li>
 *   <li>Upstream {@code ETag} {@code 304} skip, valid Key A refresh, tampered signature rejection retaining old cache</li>
 *   <li>{@code POST /api/admin/refresh} Cookie + {@code X-Chiffon-Admin: 1} protection &amp; audit logging</li>
 *   <li>Maintenance mode persistence, Key B handshake signing, and {@code /pack/auth} HTTP {@code 503}</li>
 *   <li>Zero {@code secret_key} leakage in {@code /api/admin/status} and audit logs</li>
 *   <li>Standalone slim {@code chiffon-server.jar} artifact isolation (zero {@code :cli} classes)</li>
 * </ul>
 */
class ServerProductionOpsTest {

    @Test
    void healthzIsUnauthenticatedAndExemptFromGlobalRateLimiter(@TempDir Path tempDir) throws Exception {
        KeyPair keyA = Ed25519Keys.generateKeyPair();
        ServerConfig cfg = ServerConfig.builder(tempDir.resolve("data"), List.of(TrustedKey.of("k-a", keyA.getPublic())))
                .port(0)
                .globalRateLimitPerMinute(3)
                .build();

        try (HandshakeServer srv = new HandshakeServer(cfg)) {
            srv.start();
            HttpClient client = HttpClient.newHttpClient();
            String base = "http://127.0.0.1:" + srv.port();

            // Hammer /healthz 15 times (5x the global rate limit of 3/min) with both GET and HEAD
            for (int i = 0; i < 10; i++) {
                HttpResponse<String> getResp = client.send(
                        HttpRequest.newBuilder(URI.create(base + "/healthz")).GET().build(),
                        HttpResponse.BodyHandlers.ofString()
                );
                assertEquals(200, getResp.statusCode());
                assertEquals("{\"status\":\"ok\"}", getResp.body());
            }
            for (int i = 0; i < 5; i++) {
                HttpResponse<String> headResp = client.send(
                        HttpRequest.newBuilder(URI.create(base + "/healthz"))
                                .method("HEAD", HttpRequest.BodyPublishers.noBody())
                                .build(),
                        HttpResponse.BodyHandlers.ofString()
                );
                assertEquals(200, headResp.statusCode());
                assertTrue(headResp.body().isEmpty());
            }

            // Verify rate-limit quota was NOT consumed: next 3 normal requests succeed, 4th triggers 429
            for (int i = 0; i < 3; i++) {
                HttpResponse<String> normal = client.send(
                        HttpRequest.newBuilder(URI.create(base + "/pack/handshake")).GET().build(),
                        HttpResponse.BodyHandlers.ofString()
                );
                assertEquals(503, normal.statusCode(), "Unpublished handshake returns 503, not 429");
            }
            HttpResponse<String> limited = client.send(
                    HttpRequest.newBuilder(URI.create(base + "/pack/handshake")).GET().build(),
                    HttpResponse.BodyHandlers.ofString()
            );
            assertEquals(429, limited.statusCode());

            // Even while IP is 429-limited, /healthz MUST STILL return 200 OK
            HttpResponse<String> healthWhileLimited = client.send(
                    HttpRequest.newBuilder(URI.create(base + "/healthz")).GET().build(),
                    HttpResponse.BodyHandlers.ofString()
            );
            assertEquals(200, healthWhileLimited.statusCode());
            assertEquals("{\"status\":\"ok\"}", healthWhileLimited.body());
        }
    }

    @Test
    void upstreamEtag304ValidRefreshTamperedRejectionAndAdminRefreshAuth(@TempDir Path tempDir) throws Exception {
        KeyPair keyA = Ed25519Keys.generateKeyPair();
        KeyPair rogueKey = Ed25519Keys.generateKeyPair();

        byte[] releaseV1 = makeReleaseJson("1.0.0", "k-a");
        String sigV1 = Ed25519Signer.signBase64(releaseV1, keyA.getPrivate());
        byte[] releaseV2 = makeReleaseJson("2.0.0", "k-a");
        String sigV2 = Ed25519Signer.signBase64(releaseV2, keyA.getPrivate());
        byte[] releaseV3Tampered = makeReleaseJson("3.0.0", "k-a");
        String sigV3Rogue = Ed25519Signer.signBase64(releaseV3Tampered, rogueKey.getPrivate());

        byte[] bootJson = "{\"schema_version\":1,\"pack_name\":\"Upstream Pack\"}".getBytes(StandardCharsets.UTF_8);
        String bootSig = Ed25519Signer.signBase64(bootJson, keyA.getPrivate());

        AtomicReference<byte[]> currentRelBytes = new AtomicReference<>(releaseV1);
        AtomicReference<String> currentRelSig = new AtomicReference<>(sigV1);
        AtomicReference<String> currentEtag = new AtomicReference<>("\"etag-v1\"");

        HttpServer upstreamServer = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        upstreamServer.setExecutor(Executors.newFixedThreadPool(2));
        upstreamServer.createContext("/release.json", ex -> {
            String inm = ex.getRequestHeaders().getFirst("If-None-Match");
            String etag = currentEtag.get();
            if (etag.equals(inm)) {
                ex.getResponseHeaders().set("ETag", etag);
                ex.sendResponseHeaders(304, -1);
                ex.close();
                return;
            }
            byte[] body = currentRelBytes.get();
            ex.getResponseHeaders().set("ETag", etag);
            ex.getResponseHeaders().set("Content-Type", "application/json");
            ex.sendResponseHeaders(200, body.length);
            ex.getResponseBody().write(body);
            ex.close();
        });
        upstreamServer.createContext("/release.json.sig", ex -> {
            byte[] body = currentRelSig.get().getBytes(StandardCharsets.UTF_8);
            ex.sendResponseHeaders(200, body.length);
            ex.getResponseBody().write(body);
            ex.close();
        });
        upstreamServer.createContext("/chiffon.json", ex -> {
            ex.getResponseHeaders().set("ETag", "\"boot-v1\"");
            ex.sendResponseHeaders(200, bootJson.length);
            ex.getResponseBody().write(bootJson);
            ex.close();
        });
        upstreamServer.createContext("/chiffon.json.sig", ex -> {
            byte[] body = bootSig.getBytes(StandardCharsets.UTF_8);
            ex.sendResponseHeaders(200, body.length);
            ex.getResponseBody().write(body);
            ex.close();
        });
        upstreamServer.start();

        try {
            String upBase = "http://127.0.0.1:" + upstreamServer.getAddress().getPort();
            UpstreamConfig upCfg = new UpstreamConfig(
                    URI.create(upBase + "/release.json"),
                    List.of(TrustedKey.of("k-a", keyA.getPublic())),
                    0, // Manual sync for deterministic assertions
                    URI.create(upBase + "/chiffon.json"),
                    true
            );

            String secretKey = "SUPER_SECRET_S3_KEY_NEVER_LEAK_XYZ";
            CdnSignerConfig s3Cfg = CdnSignerConfig.s3SigV4(
                    "https://storage.example.net", "us-east-1", "packs", true,
                    "AKIA_PUBLIC_ACCESS", secretKey, 300L
            );

            ServerConfig cfg = ServerConfig.builder(tempDir.resolve("data"), List.of(TrustedKey.of("k-a", keyA.getPublic())))
                    .port(0)
                    .adminUiEnabled(true)
                    .adminBindPort(0)
                    .cdnSignerConfig(s3Cfg)
                    .upstream(upCfg)
                    .build();

            MutableClock testClock = new MutableClock(Instant.parse("2026-12-01T12:00:00Z"));
            try (HandshakeServer srv = new HandshakeServer(cfg, CdnSignerFactory.create(s3Cfg), testClock, null)) {
                srv.start();
                HttpClient client = HttpClient.newHttpClient();
                String adminBase = "http://127.0.0.1:" + srv.adminPort();
                String playerBase = "http://127.0.0.1:" + srv.port();
                String adminToken = srv.oneTimeAdminToken().orElseThrow();

                // 1. POST /api/admin/refresh without CSRF header -> 403
                HttpResponse<String> noCsrf = client.send(
                        HttpRequest.newBuilder(URI.create(adminBase + "/api/admin/refresh"))
                                .POST(HttpRequest.BodyPublishers.ofString("{}"))
                                .build(),
                        HttpResponse.BodyHandlers.ofString()
                );
                assertEquals(403, noCsrf.statusCode());

                // 2. POST /api/admin/refresh with CSRF header but without Cookie -> 401
                HttpResponse<String> noCookie = client.send(
                        HttpRequest.newBuilder(URI.create(adminBase + "/api/admin/refresh"))
                                .header("X-Chiffon-Admin", "1")
                                .POST(HttpRequest.BodyPublishers.ofString("{}"))
                                .build(),
                        HttpResponse.BodyHandlers.ofString()
                );
                assertEquals(401, noCookie.statusCode());

                // Login as admin to get session cookie + CSRF token
                AdminSession session = loginAdmin(client, adminBase, adminToken);

                // 3. First refresh syncs v1.0.0 + /.well-known/chiffon.json(.sig)
                HttpResponse<String> r1 = client.send(
                        HttpRequest.newBuilder(URI.create(adminBase + "/api/admin/refresh"))
                                .header("X-Chiffon-Admin", "1")
                                .header("X-Chiffon-Csrf", session.csrfToken())
                                .header("Cookie", session.cookie())
                                .POST(HttpRequest.BodyPublishers.ofString("{}"))
                                .build(),
                        HttpResponse.BodyHandlers.ofString()
                );
                assertEquals(200, r1.statusCode());
                JsonValue.JsonObject r1Obj = StrictJsonParser.parseObject(r1.body());
                assertEquals("updated", ((JsonValue.JsonString) r1Obj.get("status")).value());
                assertEquals("1.0.0", srv.currentHandshakeEnvelope().orElseThrow().decodePayloadBytes().length > 0
                        ? HandshakeVerifier.parseAndValidatePayload(srv.currentHandshakeEnvelope().orElseThrow().decodePayloadBytes()).version()
                        : "");

                // Verify /.well-known/chiffon.json served from read-only memory cache
                HttpResponse<String> wellKnown = client.send(
                        HttpRequest.newBuilder(URI.create(playerBase + "/.well-known/chiffon.json")).GET().build(),
                        HttpResponse.BodyHandlers.ofString()
                );
                assertEquals(200, wellKnown.statusCode());
                assertTrue(wellKnown.body().contains("Upstream Pack"));

                // 4. Advance past 5s manual cooldown, second refresh with unchanged ETag -> 304 not_modified
                testClock.advance(Duration.ofSeconds(6));
                HttpResponse<String> r304 = client.send(
                        HttpRequest.newBuilder(URI.create(adminBase + "/api/admin/refresh"))
                                .header("X-Chiffon-Admin", "1")
                                .header("X-Chiffon-Csrf", session.csrfToken())
                                .header("Cookie", session.cookie())
                                .POST(HttpRequest.BodyPublishers.ofString("{}"))
                                .build(),
                        HttpResponse.BodyHandlers.ofString()
                );
                assertEquals(200, r304.statusCode());
                assertEquals("not_modified", ((JsonValue.JsonString) StrictJsonParser.parseObject(r304.body()).get("status")).value());

                // 5. Publish v2.0.0 with valid Key A sig and new ETag -> updated
                testClock.advance(Duration.ofSeconds(6));
                currentRelBytes.set(releaseV2);
                currentRelSig.set(sigV2);
                currentEtag.set("\"etag-v2\"");
                HttpResponse<String> r2 = client.send(
                        HttpRequest.newBuilder(URI.create(adminBase + "/api/admin/refresh"))
                                .header("X-Chiffon-Admin", "1")
                                .header("X-Chiffon-Csrf", session.csrfToken())
                                .header("Cookie", session.cookie())
                                .POST(HttpRequest.BodyPublishers.ofString("{}"))
                                .build(),
                        HttpResponse.BodyHandlers.ofString()
                );
                assertEquals(200, r2.statusCode());
                assertEquals("updated", ((JsonValue.JsonString) StrictJsonParser.parseObject(r2.body()).get("status")).value());
                HandshakePayload v2Payload = HandshakeVerifier.verifyEnvelope(
                        srv.currentHandshakeEnvelope().orElseThrow().toPrettyUtf8Bytes(),
                        srv.keyBPublicKey(),
                        testClock.instant(),
                        null
                );
                assertEquals("2.0.0", v2Payload.version());

                // 6. Upstream serves tampered v3.0.0 signed by rogue key -> rejected (502), retains v2.0.0 cache!
                testClock.advance(Duration.ofSeconds(6));
                currentRelBytes.set(releaseV3Tampered);
                currentRelSig.set(sigV3Rogue);
                currentEtag.set("\"etag-v3-bad\"");
                HttpResponse<String> rBad = client.send(
                        HttpRequest.newBuilder(URI.create(adminBase + "/api/admin/refresh"))
                                .header("X-Chiffon-Admin", "1")
                                .header("X-Chiffon-Csrf", session.csrfToken())
                                .header("Cookie", session.cookie())
                                .POST(HttpRequest.BodyPublishers.ofString("{}"))
                                .build(),
                        HttpResponse.BodyHandlers.ofString()
                );
                assertEquals(502, rBad.statusCode());
                HandshakePayload stillV2 = HandshakeVerifier.verifyEnvelope(
                        srv.currentHandshakeEnvelope().orElseThrow().toPrettyUtf8Bytes(),
                        srv.keyBPublicKey(),
                        testClock.instant(),
                        null
                );
                assertEquals("2.0.0", stillV2.version(), "Tampered upstream release must NOT overwrite last verified cache");

                // 7. Verify /api/admin/status & audit log have ZERO secret_key leakage
                HttpResponse<String> statusResp = client.send(
                        HttpRequest.newBuilder(URI.create(adminBase + "/api/admin/status"))
                                .header("Cookie", session.cookie())
                                .GET()
                                .build(),
                        HttpResponse.BodyHandlers.ofString()
                );
                assertEquals(200, statusResp.statusCode());
                assertFalse(statusResp.body().contains(secretKey), "GET /api/admin/status must NEVER leak secret_key");
                assertTrue(statusResp.body().contains("\"s3_sigv4\""));

                String auditLog = Files.readString(srv.adminAuditLogPath(), StandardCharsets.UTF_8);
                assertTrue(auditLog.contains("UPSTREAM_REFRESH"));
                assertFalse(auditLog.contains(secretKey), "Audit log must NEVER leak secret_key");
                assertFalse(s3Cfg.toString().contains(secretKey), "CdnSignerConfig.toString must NEVER leak secret_key");
            }
        } finally {
            upstreamServer.stop(0);
        }
    }

    @Test
    void maintenanceModePersistsSignsIntoHandshakeAndReturns503OnPackAuth(@TempDir Path tempDir) throws Exception {
        KeyPair keyA = Ed25519Keys.generateKeyPair();
        Path dataDir = tempDir.resolve("data");
        Clock fixedClock = Clock.fixed(Instant.parse("2026-12-01T12:00:00Z"), ZoneOffset.UTC);

        ServerConfig cfg = ServerConfig.builder(dataDir, List.of(TrustedKey.of("k-a", keyA.getPublic())))
                .port(0)
                .adminUiEnabled(true)
                .adminBindPort(0)
                .build();

        HttpClient client = HttpClient.newHttpClient();
        String adminToken;
        java.security.PublicKey keyBPub;

        try (HandshakeServer srv = new HandshakeServer(cfg, CdnSignerFactory.create(CdnSignerConfig.none()), fixedClock, null)) {
            srv.start();
            adminToken = srv.oneTimeAdminToken().orElseThrow();
            keyBPub = srv.keyBPublicKey();

            byte[] rel = makeReleaseJson("1.0.0", "k-a");
            srv.publishRelease(rel, Ed25519Signer.signBase64(rel, keyA.getPrivate()));

            String adminBase = "http://127.0.0.1:" + srv.adminPort();
            String playerBase = "http://127.0.0.1:" + srv.port();
            AdminSession session = loginAdmin(client, adminBase, adminToken);

            // Before maintenance: /pack/auth returns 200
            HttpResponse<String> authBefore = client.send(
                    HttpRequest.newBuilder(URI.create(playerBase + "/pack/auth"))
                            .header("Content-Type", "application/json")
                            .POST(HttpRequest.BodyPublishers.ofString("{\"paths\":[\"/files/abc/mod.jar\"]}"))
                            .build(),
                    HttpResponse.BodyHandlers.ofString()
            );
            assertEquals(200, authBefore.statusCode());

            // Enable maintenance mode via Admin API
            String maintBody = """
                    {
                      "enabled": true,
                      "message": {
                        "zh_cn": "服务器正在升级维护中",
                        "en_us": "Server is under maintenance"
                      },
                      "eta": "2026-12-01 22:00 UTC+8"
                    }
                    """;
            HttpResponse<String> maintResp = client.send(
                    HttpRequest.newBuilder(URI.create(adminBase + "/api/admin/maintenance"))
                            .header("X-Chiffon-Admin", "1")
                            .header("X-Chiffon-Csrf", session.csrfToken())
                            .header("Cookie", session.cookie())
                            .header("Content-Type", "application/json")
                            .POST(HttpRequest.BodyPublishers.ofString(maintBody))
                            .build(),
                    HttpResponse.BodyHandlers.ofString()
            );
            assertEquals(200, maintResp.statusCode());

            // Key B signed handshake immediately reflects maintenance.enabled=true
            HttpResponse<byte[]> hsResp = client.send(
                    HttpRequest.newBuilder(URI.create(playerBase + "/pack/handshake?nonce=maint-test-1")).GET().build(),
                    HttpResponse.BodyHandlers.ofByteArray()
            );
            assertEquals(200, hsResp.statusCode());
            HandshakePayload hsPayload = HandshakeVerifier.verifyEnvelope(
                    hsResp.body(), keyBPub, fixedClock.instant(), "maint-test-1"
            );
            assertTrue(hsPayload.isMaintenanceEnabled());
            assertEquals("服务器正在升级维护中", hsPayload.maintenance().orElseThrow().messageFor("zh_cn").orElseThrow());
            assertEquals("Server is under maintenance", hsPayload.maintenance().orElseThrow().messageFor("en_us").orElseThrow());
            assertEquals("2026-12-01 22:00 UTC+8", hsPayload.maintenance().orElseThrow().eta().orElseThrow());

            // During maintenance: /pack/auth MUST return 503 with error=maintenance_mode
            HttpResponse<String> authDuring = client.send(
                    HttpRequest.newBuilder(URI.create(playerBase + "/pack/auth"))
                            .header("Content-Type", "application/json")
                            .POST(HttpRequest.BodyPublishers.ofString("{\"paths\":[\"/files/abc/mod.jar\"]}"))
                            .build(),
                    HttpResponse.BodyHandlers.ofString()
            );
            assertEquals(503, authDuring.statusCode());
            assertEquals("maintenance_mode",
                    ((JsonValue.JsonString) StrictJsonParser.parseObject(authDuring.body()).get("error")).value());

            // Verify persisted atomically to runtime-state.json
            assertTrue(Files.exists(srv.runtimeStateFilePath()));
            assertTrue(Files.readString(srv.runtimeStateFilePath(), StandardCharsets.UTF_8).contains("2026-12-01 22:00 UTC+8"));
        }

        // Restart server against same dataDir and verify maintenance state survives restart
        try (HandshakeServer restarted = new HandshakeServer(cfg, CdnSignerFactory.create(CdnSignerConfig.none()), fixedClock, null)) {
            restarted.start();
            HandshakePayload reloaded = HandshakeVerifier.verifyEnvelope(
                    restarted.currentHandshakeEnvelope().orElseThrow().toPrettyUtf8Bytes(),
                    keyBPub,
                    fixedClock.instant(),
                    null
            );
            assertTrue(reloaded.isMaintenanceEnabled());
        }
    }

    @Test
    void standaloneServerJarHasServerMainAndZeroCliOrMinecraftClasses() throws Exception {
        String jarPath = System.getProperty("chiffon.server.jar");
        assertNotNull(jarPath, "System property chiffon.server.jar should be set by :server:test");
        Path jarFile = Path.of(jarPath);
        assertTrue(Files.isRegularFile(jarFile), "chiffon-server.jar should exist at " + jarFile);

        try (JarFile jf = new JarFile(jarFile.toFile())) {
            assertEquals(
                    "dev.chiffonupdater.server.ServerMain",
                    jf.getManifest().getMainAttributes().getValue("Main-Class")
            );
            List<String> entries = new ArrayList<>();
            jf.entries().asIterator().forEachRemaining(e -> entries.add(e.getName()));
            assertTrue(entries.contains("dev/chiffonupdater/server/ServerMain.class"));
            assertTrue(entries.contains("dev/chiffonupdater/server/HandshakeServer.class"));
            assertTrue(entries.contains("dev/chiffonupdater/core/manifest/SignatureChainVerifier.class"));
            assertFalse(entries.stream().anyMatch(e -> e.startsWith("dev/chiffonupdater/cli/")),
                    "chiffon-server.jar must contain ZERO :cli classes");
            assertFalse(entries.stream().anyMatch(e -> e.startsWith("net/minecraft/") || e.startsWith("net/neoforged/")),
                    "chiffon-server.jar must contain ZERO MC/NeoForge classes");
        }
    }

    @Test
    void adminRefreshEnforcesConcurrentReentrancyAndCooldownWith429RetryAfter(@TempDir Path tempDir) throws Exception {
        KeyPair keyA = Ed25519Keys.generateKeyPair();
        byte[] releaseV1 = makeReleaseJson("1.0.0", "k-a");
        String sigV1 = Ed25519Signer.signBase64(releaseV1, keyA.getPrivate());

        CountDownLatch enteredFirstFetch = new CountDownLatch(1);
        CountDownLatch releaseFirstFetch = new CountDownLatch(1);
        AtomicInteger fetchCount = new AtomicInteger(0);

        HttpServer upstreamServer = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        upstreamServer.setExecutor(Executors.newFixedThreadPool(2));
        upstreamServer.createContext("/release.json", ex -> {
            int n = fetchCount.incrementAndGet();
            if (n == 1) {
                enteredFirstFetch.countDown();
                try {
                    releaseFirstFetch.await(5, TimeUnit.SECONDS);
                } catch (InterruptedException ignored) {
                    Thread.currentThread().interrupt();
                }
            }
            ex.getResponseHeaders().set("ETag", "\"etag-1\"");
            ex.getResponseHeaders().set("Content-Type", "application/json");
            ex.sendResponseHeaders(200, releaseV1.length);
            ex.getResponseBody().write(releaseV1);
            ex.close();
        });
        upstreamServer.createContext("/release.json.sig", ex -> {
            byte[] body = sigV1.getBytes(StandardCharsets.UTF_8);
            ex.sendResponseHeaders(200, body.length);
            ex.getResponseBody().write(body);
            ex.close();
        });
        upstreamServer.start();

        ExecutorService callerPool = Executors.newFixedThreadPool(2);
        try {
            String upBase = "http://127.0.0.1:" + upstreamServer.getAddress().getPort();
            UpstreamConfig upCfg = new UpstreamConfig(
                    URI.create(upBase + "/release.json"),
                    List.of(TrustedKey.of("k-a", keyA.getPublic())),
                    0,
                    null,
                    true
            );
            ServerConfig cfg = ServerConfig.builder(tempDir.resolve("data"), List.of(TrustedKey.of("k-a", keyA.getPublic())))
                    .port(0)
                    .adminUiEnabled(true)
                    .adminBindPort(0)
                    .upstream(upCfg)
                    .build();

            MutableClock clock = new MutableClock(Instant.parse("2026-12-01T12:00:00Z"));
            try (HandshakeServer srv = new HandshakeServer(cfg, CdnSignerFactory.create(CdnSignerConfig.none()), clock, null)) {
                srv.start();
                HttpClient client = HttpClient.newHttpClient();
                String adminBase = "http://127.0.0.1:" + srv.adminPort();
                AdminSession session = loginAdmin(client, adminBase, srv.oneTimeAdminToken().orElseThrow());

                // 1. Start first manual refresh (blocks in slow upstream)
                Future<HttpResponse<String>> firstFuture = callerPool.submit(() -> client.send(
                        HttpRequest.newBuilder(URI.create(adminBase + "/api/admin/refresh"))
                                .header("X-Chiffon-Admin", "1")
                                .header("X-Chiffon-Csrf", session.csrfToken())
                                .header("Cookie", session.cookie())
                                .POST(HttpRequest.BodyPublishers.ofString("{}"))
                                .build(),
                        HttpResponse.BodyHandlers.ofString()
                ));
                assertTrue(enteredFirstFetch.await(5, TimeUnit.SECONDS), "First refresh should reach upstream");

                // 2. Concurrent second POST /api/admin/refresh must immediately return 429 + Retry-After
                HttpResponse<String> concurrentResp = client.send(
                        HttpRequest.newBuilder(URI.create(adminBase + "/api/admin/refresh"))
                                .header("X-Chiffon-Admin", "1")
                                .header("X-Chiffon-Csrf", session.csrfToken())
                                .header("Cookie", session.cookie())
                                .POST(HttpRequest.BodyPublishers.ofString("{}"))
                                .build(),
                        HttpResponse.BodyHandlers.ofString()
                );
                assertEquals(429, concurrentResp.statusCode());
                assertTrue(Integer.parseInt(concurrentResp.headers().firstValue("Retry-After").orElse("0")) >= 1);
                JsonValue.JsonObject concObj = StrictJsonParser.parseObject(concurrentResp.body());
                assertEquals("refresh_throttled", ((JsonValue.JsonString) concObj.get("error")).value());
                assertTrue(((JsonValue.JsonNumber) concObj.get("retry_after_seconds")).asIntExact() >= 1);

                // Release first refresh and confirm it succeeded
                releaseFirstFetch.countDown();
                assertEquals(200, firstFuture.get(5, TimeUnit.SECONDS).statusCode());

                // 3. Within 5s cooldown (advance 2s -> 3s remaining): returns 429 with Retry-After: 3
                clock.advance(Duration.ofSeconds(2));
                HttpResponse<String> cooldownResp = client.send(
                        HttpRequest.newBuilder(URI.create(adminBase + "/api/admin/refresh"))
                                .header("X-Chiffon-Admin", "1")
                                .header("X-Chiffon-Csrf", session.csrfToken())
                                .header("Cookie", session.cookie())
                                .POST(HttpRequest.BodyPublishers.ofString("{}"))
                                .build(),
                        HttpResponse.BodyHandlers.ofString()
                );
                assertEquals(429, cooldownResp.statusCode());
                assertEquals("3", cooldownResp.headers().firstValue("Retry-After").orElse(""));
                JsonValue.JsonObject coolObj = StrictJsonParser.parseObject(cooldownResp.body());
                assertEquals(3, ((JsonValue.JsonNumber) coolObj.get("retry_after_seconds")).asIntExact());

                // 4. Advance past remaining 3s cooldown -> succeeds again (200)
                clock.advance(Duration.ofSeconds(3));
                HttpResponse<String> afterCooldown = client.send(
                        HttpRequest.newBuilder(URI.create(adminBase + "/api/admin/refresh"))
                                .header("X-Chiffon-Admin", "1")
                                .header("X-Chiffon-Csrf", session.csrfToken())
                                .header("Cookie", session.cookie())
                                .POST(HttpRequest.BodyPublishers.ofString("{}"))
                                .build(),
                        HttpResponse.BodyHandlers.ofString()
                );
                assertEquals(200, afterCooldown.statusCode());

                // 5. Verify direct UpstreamReleasePoller.syncNow() (scheduled polling) is NOT blocked by manual cooldown
                UpstreamReleasePoller directPoller = new UpstreamReleasePoller(
                        upCfg, (raw, sig) -> "1.0.0", clock, null, null
                );
                directPoller.triggerManualRefresh();
                // Immediately calling syncNow() at the exact same instant must succeed without throwing
                assertEquals("updated", directPoller.syncNow().lastResult());
            }
        } finally {
            releaseFirstFetch.countDown();
            callerPool.shutdownNow();
            upstreamServer.stop(0);
        }
    }

    private static final class MutableClock extends Clock {
        private final AtomicReference<Instant> current;

        MutableClock(Instant initial) {
            this.current = new AtomicReference<>(initial);
        }

        void advance(Duration d) {
            current.updateAndGet(t -> t.plus(d));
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
            return current.get();
        }
    }

    private record AdminSession(String cookie, String csrfToken) {
    }

    private static AdminSession loginAdmin(HttpClient client, String adminBase, String token) throws Exception {
        HttpResponse<String> login = client.send(
                HttpRequest.newBuilder(URI.create(adminBase + "/api/admin/login"))
                        .header("X-Chiffon-Admin", "1")
                        .header("Content-Type", "application/json")
                        .POST(HttpRequest.BodyPublishers.ofString("{\"token\":\"" + token + "\"}"))
                        .build(),
                HttpResponse.BodyHandlers.ofString()
        );
        assertEquals(200, login.statusCode());
        String setCookie = login.headers().firstValue("Set-Cookie").orElseThrow();
        String csrf = ((JsonValue.JsonString) StrictJsonParser.parseObject(login.body()).get("csrf_token")).value();
        return new AdminSession(setCookie.split(";", 2)[0], csrf);
    }

    private static byte[] makeReleaseJson(String version, String keyId) {
        return """
                {
                  "schema_version": 1,
                  "version": "%s",
                  "channel": "stable",
                  "published": "2026-12-01T12:00:00Z",
                  "key_id": "%s",
                  "pack": {
                    "url": "https://cdn.example.com/pack/pack.toml",
                    "sha256": "%s"
                  }
                }
                """.formatted(version, keyId, "a".repeat(64)).getBytes(StandardCharsets.UTF_8);
    }
}
