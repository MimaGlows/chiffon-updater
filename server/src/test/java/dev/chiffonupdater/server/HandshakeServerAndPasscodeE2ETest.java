package dev.chiffonupdater.server;

import com.sun.net.httpserver.HttpServer;
import dev.chiffonupdater.core.auth.AuthorizationGrant;
import dev.chiffonupdater.core.auth.DownloadAuthException;
import dev.chiffonupdater.core.auth.HandshakeDownloadAuthorizer;
import dev.chiffonupdater.core.auth.PasscodePromptCallback;
import dev.chiffonupdater.core.auth.PathAuthMaterial;
import dev.chiffonupdater.core.auth.SensitiveDataRedactor;
import dev.chiffonupdater.core.config.VerifyConfig;
import dev.chiffonupdater.core.crypto.Ed25519Keys;
import dev.chiffonupdater.core.crypto.Ed25519Signer;
import dev.chiffonupdater.core.crypto.HashAlgorithm;
import dev.chiffonupdater.core.crypto.HashUtil;
import dev.chiffonupdater.core.crypto.TrustedKey;
import dev.chiffonupdater.core.crypto.TrustedKeyRing;
import dev.chiffonupdater.core.download.DownloadConfig;
import dev.chiffonupdater.core.download.DownloadEngine;
import dev.chiffonupdater.core.download.DownloadException;
import dev.chiffonupdater.core.download.DownloadRequest;
import dev.chiffonupdater.core.download.DownloadResult;
import dev.chiffonupdater.core.handshake.DownloadAuthDescriptor;
import dev.chiffonupdater.core.handshake.HandshakeClient;
import dev.chiffonupdater.core.handshake.HandshakeVerificationException;
import dev.chiffonupdater.core.handshake.HandshakeVerificationResult;
import dev.chiffonupdater.core.json.JsonValue;
import dev.chiffonupdater.core.json.StrictJsonParser;
import dev.chiffonupdater.core.manifest.SignatureChainVerifier;
import dev.chiffonupdater.core.manifest.VerifiedRelease;
import dev.chiffonupdater.core.packwiz.PackUrlEncoder;
import dev.chiffonupdater.server.cdn.CdnSigner;
import dev.chiffonupdater.server.cdn.CdnSignerConfig;
import dev.chiffonupdater.server.cdn.CdnSignerFactory;
import dev.chiffonupdater.server.cdn.S3SigV4CdnSigner;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.io.ByteArrayOutputStream;
import java.io.PrintStream;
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
import java.time.ZoneOffset;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.concurrent.Executors;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicReference;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * End-to-end acceptance tests for {@link HandshakeServer} + {@link HandshakeClient} + {@link HandshakeDownloadAuthorizer}:
 * <ul>
 *   <li>A29: Leaked Key A without admin token rejected (401) + client intercepts malicious CDN release</li>
 *   <li>A31: Forged Key A signature rejected (403) with handshake unchanged</li>
 *   <li>A32: Hot {@code /api/notice} update without re-signing {@code release.json}</li>
 *   <li>FR-3.19a: 64 KB body limit (413), fixed routes (404/405), salted admin token storage</li>
 *   <li>Passcode &amp; pluggable CDN: ① empty batch never prompts; ② wrong passcode &amp; 5x 429 lockout
 *       with trusted proxy X-Forwarded-For; ③ non-/files/ paths rejected; ④ all 5 CDN strategies &amp; 403 silent re-auth;
 *       ⑤ thorough redaction verification</li>
 * </ul>
 */
class HandshakeServerAndPasscodeE2ETest {
    private final HttpClient http = HttpClient.newBuilder()
            .connectTimeout(Duration.ofSeconds(5))
            .followRedirects(HttpClient.Redirect.NEVER)
            .build();

    @TempDir
    Path tempDir;

    @Test
    void a29_a31_a32_andHardening_doubleCredentialAuthAndClientInterceptsMaliciousCdn() throws Exception {
        KeyPair keyA = Ed25519Keys.generateKeyPair();
        KeyPair forgedKey = Ed25519Keys.generateKeyPair();
        TrustedKey trustedA = TrustedKey.of("maintainer-2026", keyA.getPublic());

        ByteArrayOutputStream bootBuf = new ByteArrayOutputStream();
        Path dataDir = tempDir.resolve("srv-a29");
        ServerConfig cfg = ServerConfig.builder(dataDir, List.of(trustedA))
                .port(0)
                .expectedChannel("stable")
                .build();

        try (HandshakeServer server = new HandshakeServer(cfg, CdnSignerFactory.create(CdnSignerConfig.none()),
                Clock.systemUTC(), new PrintStream(bootBuf, true, StandardCharsets.UTF_8))) {
            server.start();
            assertTrue(server.isRunning());
            URI srvUri = URI.create("http://127.0.0.1:" + server.port());

            // First-run bootstrap printed Key B pubkey/fp and one-time admin token, storing ONLY salted hash
            String bootLog = bootBuf.toString(StandardCharsets.UTF_8);
            assertTrue(bootLog.contains("verify_public_key"));
            assertTrue(bootLog.contains("fingerprint_16"));
            String adminToken = server.oneTimeAdminToken().orElseThrow();
            String storedAdminFile = Files.readString(dataDir.resolve(ServerStateStore.ADMIN_TOKEN_HASH_FILE), StandardCharsets.UTF_8);
            assertFalse(storedAdminFile.contains(adminToken), "Admin token plaintext must never be persisted on disk");

            // Hardening: unknown route -> 404, wrong method -> 405, oversized body >64KB -> 413
            HttpResponse<String> notFound = http.send(
                    HttpRequest.newBuilder(srvUri.resolve("/etc/passwd")).GET().build(),
                    HttpResponse.BodyHandlers.ofString()
            );
            assertEquals(404, notFound.statusCode());

            HttpResponse<String> wrongMethod = http.send(
                    HttpRequest.newBuilder(srvUri.resolve("/pack/handshake"))
                            .POST(HttpRequest.BodyPublishers.ofString("{}"))
                            .build(),
                    HttpResponse.BodyHandlers.ofString()
            );
            assertEquals(405, wrongMethod.statusCode());

            byte[] oversized = new byte[HandshakeServer.MAX_REQUEST_BODY_BYTES + 100];
            HttpResponse<String> tooLarge = http.send(
                    HttpRequest.newBuilder(srvUri.resolve("/pack/auth"))
                            .POST(HttpRequest.BodyPublishers.ofByteArray(oversized))
                            .build(),
                    HttpResponse.BodyHandlers.ofString()
            );
            assertEquals(413, tooLarge.statusCode());

            // 1. Publish legitimate v1.0.0 using Key A + admin token
            byte[] relV1 = buildReleaseJson("1.0.0", "stable", "maintainer-2026", "a".repeat(64));
            String sigV1 = Ed25519Signer.signBase64(relV1, keyA.getPrivate());
            HttpResponse<String> pubOk = postAdmin(srvUri.resolve("/api/publish"), relV1, sigV1, null, adminToken);
            assertEquals(200, pubOk.statusCode());

            // 2. A31: Forged Key A signature with valid admin token -> 403, handshake unchanged
            byte[] relForged = buildReleaseJson("2.0.0", "stable", "maintainer-2026", "b".repeat(64));
            String forgedSig = Ed25519Signer.signBase64(relForged, forgedKey.getPrivate());
            HttpResponse<String> pubForged = postAdmin(srvUri.resolve("/api/publish"), relForged, forgedSig, null, adminToken);
            assertEquals(403, pubForged.statusCode());

            // 3. Monotonic version enforcement (FR-3.17): republishing same v1.0.0 -> 409 Conflict
            HttpResponse<String> pubReplay = postAdmin(srvUri.resolve("/api/publish"), relV1, sigV1, null, adminToken);
            assertEquals(409, pubReplay.statusCode());

            // 4. A29 Step 1: Attacker steals Key A and signs malicious v1.1.0, pushes WITHOUT admin token -> 401 rejected!
            byte[] relMalicious = buildReleaseJson("1.1.0", "stable", "maintainer-2026", "c".repeat(64));
            String sigMalicious = Ed25519Signer.signBase64(relMalicious, keyA.getPrivate());
            HttpResponse<String> pubNoToken = http.send(
                    HttpRequest.newBuilder(srvUri.resolve("/api/publish"))
                            .POST(HttpRequest.BodyPublishers.ofByteArray(relMalicious))
                            .header(HandshakeServer.HEADER_SIGNATURE, sigMalicious)
                            .build(),
                    HttpResponse.BodyHandlers.ofString()
            );
            assertEquals(401, pubNoToken.statusCode(), "Key A without admin token must be rejected (A29)");

            HttpResponse<String> pubWrongToken = postAdmin(srvUri.resolve("/api/publish"), relMalicious, sigMalicious, null, "wrong-admin-token");
            assertEquals(401, pubWrongToken.statusCode(), "Key A with wrong admin token must be rejected (A29)");

            // 5. A29 Step 2: Client fetches malicious v1.1.0 from compromised CDN (Key A sig valid!),
            //    checks handshake server (still anchored at v1.0.0) -> client BLOCKS with VERSION_MISMATCH!
            TrustedKeyRing keyARing = new TrustedKeyRing(List.of(trustedA));
            VerifiedRelease maliciousRelease = new SignatureChainVerifier()
                    .verifyRelease(relMalicious, sigMalicious, keyARing, URI::create, "stable");
            HandshakeClient client = new HandshakeClient(URI::create, Duration.ofSeconds(5));
            VerifyConfig verifyRequired = VerifyConfig.of(srvUri.resolve("/pack/handshake"), server.keyBPublicKey(), true);
            HandshakeVerificationException blocked = assertThrows(
                    HandshakeVerificationException.class,
                    () -> client.verify(verifyRequired, maliciousRelease)
            );
            assertEquals(HandshakeVerificationException.ErrorCode.VERSION_MISMATCH, blocked.errorCode());

            // 6. A32: Hot-update live_notice via POST /api/notice (Key A + admin token + signed timestamp) WITHOUT re-signing release.json
            long nowTs = Instant.now().getEpochSecond();
            byte[] noticeBody = """
                    {
                      "action": "set",
                      "id": "hot-notice-1",
                      "published": "2026-11-30T15:00:00+08:00",
                      "timestamp": %d,
                      "title": { "zh_cn": "紧急公告", "en_us": "Urgent Notice" },
                      "body": { "zh_cn": "服务器已切换至新线路", "en_us": "Server switched to new route" }
                    }
                    """.formatted(nowTs).getBytes(StandardCharsets.UTF_8);
            String noticeSig = Ed25519Signer.signBase64(noticeBody, keyA.getPrivate());
            HttpResponse<String> noticeResp = postAdmin(srvUri.resolve("/api/notice"), noticeBody, noticeSig, "maintainer-2026", adminToken);
            assertEquals(200, noticeResp.statusCode());

            // P1-1: Admin anti-replay timestamp checks on POST /api/notice
            byte[] noTsNotice = """
                    {"action":"clear"}
                    """.getBytes(StandardCharsets.UTF_8);
            assertEquals(400, postAdmin(srvUri.resolve("/api/notice"), noTsNotice,
                    Ed25519Signer.signBase64(noTsNotice, keyA.getPrivate()), "maintainer-2026", adminToken).statusCode(),
                    "Missing timestamp must be rejected");
            byte[] expiredNotice = ("{\"action\":\"clear\",\"timestamp\":" + (nowTs - 301) + "}").getBytes(StandardCharsets.UTF_8);
            assertEquals(403, postAdmin(srvUri.resolve("/api/notice"), expiredNotice,
                    Ed25519Signer.signBase64(expiredNotice, keyA.getPrivate()), "maintainer-2026", adminToken).statusCode(),
                    "Expired timestamp (-301s) must be rejected");
            byte[] futureNotice = ("{\"action\":\"clear\",\"timestamp\":" + (Instant.now().getEpochSecond() + 305) + "}").getBytes(StandardCharsets.UTF_8);
            assertEquals(403, postAdmin(srvUri.resolve("/api/notice"), futureNotice,
                    Ed25519Signer.signBase64(futureNotice, keyA.getPrivate()), "maintainer-2026", adminToken).statusCode(),
                    "Future timestamp (+301s) must be rejected");

            // P1-1: GET /pack/handshake?nonce=... signs fresh per-request envelope echoing nonce & issued_at/expires_at
            HttpResponse<byte[]> nonceResp1 = http.send(
                    HttpRequest.newBuilder(srvUri.resolve("/pack/handshake?nonce=challenge-one-111")).GET().build(),
                    HttpResponse.BodyHandlers.ofByteArray()
            );
            HttpResponse<byte[]> nonceResp2 = http.send(
                    HttpRequest.newBuilder(srvUri.resolve("/pack/handshake?nonce=challenge-two-222")).GET().build(),
                    HttpResponse.BodyHandlers.ofByteArray()
            );
            assertEquals(200, nonceResp1.statusCode());
            assertEquals(200, nonceResp2.statusCode());
            var p1 = dev.chiffonupdater.core.handshake.HandshakeVerifier.verifyEnvelope(
                    nonceResp1.body(), server.keyBPublicKey(), Instant.now(), "challenge-one-111"
            );
            var p2 = dev.chiffonupdater.core.handshake.HandshakeVerifier.verifyEnvelope(
                    nonceResp2.body(), server.keyBPublicKey(), Instant.now(), "challenge-two-222"
            );
            assertEquals(Optional.of("challenge-one-111"), p1.nonce());
            assertEquals(Optional.of("challenge-two-222"), p2.nonce());
            assertTrue(p1.issuedAt().isPresent() && p1.expiresAt().isPresent());
            assertEquals(HandshakeServer.HANDSHAKE_TTL_SECONDS, p1.expiresAt().get() - p1.issuedAt().get());

            VerifiedRelease legitRelease = new SignatureChainVerifier()
                    .verifyRelease(relV1, sigV1, keyARing, URI::create, "stable");
            HandshakeVerificationResult hsOk = client.verify(verifyRequired, legitRelease);
            assertTrue(hsOk.isVerified());
            assertTrue(hsOk.liveNotice().isPresent());
            assertEquals("hot-notice-1", hsOk.liveNotice().get().id());
            assertEquals("服务器已切换至新线路", hsOk.liveNotice().get().bodyFor("zh_cn").orElseThrow());

            // Notice endpoint also enforces admin token + Key A sig
            assertEquals(401, postAdmin(srvUri.resolve("/api/notice"), noticeBody, noticeSig, "maintainer-2026", "bad").statusCode());
            assertEquals(403, postAdmin(srvUri.resolve("/api/notice"), noticeBody,
                    Ed25519Signer.signBase64(noticeBody, forgedKey.getPrivate()), "maintainer-2026", adminToken).statusCode());
        }
    }

    @Test
    void passcodeValidation_pathFiltering_bruteForce429_andTrustedProxyXff() throws Exception {
        KeyPair keyA = Ed25519Keys.generateKeyPair();
        TrustedKey trustedA = TrustedKey.of("maintainer-2026", keyA.getPublic());
        Path dataDir = tempDir.resolve("srv-auth");
        MutableClock mutableClock = new MutableClock(Instant.parse("2026-11-30T12:00:00Z"));

        ServerConfig cfg = ServerConfig.builder(dataDir, List.of(trustedA))
                .port(0)
                .authMaxFailedAttempts(5)
                .authLockoutDuration(Duration.ofSeconds(60))
                .trustedProxies(Set.of("127.0.0.1", "::1"))
                .build();

        try (HandshakeServer server = new HandshakeServer(cfg, CdnSignerFactory.create(CdnSignerConfig.none()), mutableClock, null)) {
            server.start();
            URI srvUri = URI.create("http://127.0.0.1:" + server.port());
            String adminToken = server.oneTimeAdminToken().orElseThrow();

            // Publish release + enable passcode online via POST /api/auth-config
            byte[] rel = buildReleaseJson("1.0.0", "stable", "maintainer-2026", "a".repeat(64));
            assertEquals(200, postAdmin(srvUri.resolve("/api/publish"), rel,
                    Ed25519Signer.signBase64(rel, keyA.getPrivate()), null, adminToken).statusCode());

            long authTs = mutableClock.instant().getEpochSecond();
            byte[] authCfgBody = """
                    {
                      "required": true,
                      "passcode": "Chiffon-Secret-2026!",
                      "timestamp": %d,
                      "hint": { "zh_cn": "群公告置顶口令", "en_us": "Pinned group passcode" }
                    }
                    """.formatted(authTs).getBytes(StandardCharsets.UTF_8);
            assertEquals(200, postAdmin(srvUri.resolve("/api/auth-config"), authCfgBody,
                    Ed25519Signer.signBase64(authCfgBody, keyA.getPrivate()), "maintainer-2026", adminToken).statusCode());

            // P1-1: Expired timestamp on POST /api/auth-config must be rejected (403)
            byte[] expiredAuthCfg = """
                    {
                      "required": false,
                      "timestamp": %d
                    }
                    """.formatted(authTs - 301).getBytes(StandardCharsets.UTF_8);
            assertEquals(403, postAdmin(srvUri.resolve("/api/auth-config"), expiredAuthCfg,
                    Ed25519Signer.signBase64(expiredAuthCfg, keyA.getPrivate()), "maintainer-2026", adminToken).statusCode());

            // Confirm plaintext passcode is NEVER stored on disk
            String stateRaw = Files.readString(dataDir.resolve(ServerStateStore.STATE_FILE), StandardCharsets.UTF_8);
            assertFalse(stateRaw.contains("Chiffon-Secret-2026!"), "Plaintext passcode must never be persisted");

            // ③ Strict /files/ path validation: non-/files/, traversal, %2e%2e, scheme, query must all return 400
            List<String> illegalPaths = List.of(
                    "/mods/foo.jar",
                    "/etc/passwd",
                    "/files/../secret.txt",
                    "/files/%2e%2e/secret.txt",
                    "https://cdn.example.com/files/abc/mod.jar",
                    "/files/abc/mod.jar?sign=injected",
                    "/files/abc/mod.jar#frag",
                    "/files/abc\\evil.jar",
                    "/files/"
            );
            for (String badPath : illegalPaths) {
                String body = "{\"passcode\":\"Chiffon-Secret-2026!\",\"paths\":[\"" + badPath.replace("\\", "\\\\") + "\"]}";
                HttpResponse<String> resp = http.send(
                        HttpRequest.newBuilder(srvUri.resolve("/pack/auth"))
                                .POST(HttpRequest.BodyPublishers.ofString(body))
                                .header("X-Forwarded-For", "203.0.113.10")
                                .build(),
                        HttpResponse.BodyHandlers.ofString()
                );
                assertEquals(400, resp.statusCode(), "Expected 400 for illegal path: " + badPath);
            }

            // ② Wrong passcode x4 -> 401 with decrementing remaining_attempts; 5th failure -> 429 + retry_after_seconds
            String validPathBody = "{\"passcode\":\"wrong-pass\",\"paths\":[\"/files/0123456789abcdef/mod.jar\"]}";
            for (int attempt = 1; attempt <= 4; attempt++) {
                HttpResponse<String> resp = http.send(
                        HttpRequest.newBuilder(srvUri.resolve("/pack/auth"))
                                .POST(HttpRequest.BodyPublishers.ofString(validPathBody))
                                .header("X-Forwarded-For", "198.51.100.77")
                                .build(),
                        HttpResponse.BodyHandlers.ofString()
                );
                assertEquals(401, resp.statusCode());
                JsonValue.JsonObject json = StrictJsonParser.parseObject(resp.body());
                assertEquals(5 - attempt, ((JsonValue.JsonNumber) json.get("remaining_attempts")).asIntExact());
            }

            // 5th consecutive wrong attempt trips 429 lockout for IP 198.51.100.77
            HttpResponse<String> lockedResp = http.send(
                    HttpRequest.newBuilder(srvUri.resolve("/pack/auth"))
                            .POST(HttpRequest.BodyPublishers.ofString(validPathBody))
                            .header("X-Forwarded-For", "198.51.100.77")
                            .build(),
                    HttpResponse.BodyHandlers.ofString()
            );
            assertEquals(429, lockedResp.statusCode());
            JsonValue.JsonObject lockedJson = StrictJsonParser.parseObject(lockedResp.body());
            assertTrue(((JsonValue.JsonNumber) lockedJson.get("retry_after_seconds")).asIntExact() > 0);

            // Different client IP via trusted proxy is NOT affected by 198.51.100.77's lockout
            String goodBody = "{\"passcode\":\"Chiffon-Secret-2026!\",\"paths\":[\"/files/0123456789abcdef/mod.jar\"]}";
            HttpResponse<String> otherIpOk = http.send(
                    HttpRequest.newBuilder(srvUri.resolve("/pack/auth"))
                            .POST(HttpRequest.BodyPublishers.ofString(goodBody))
                            .header("X-Forwarded-For", "198.51.100.88")
                            .build(),
                    HttpResponse.BodyHandlers.ofString()
            );
            assertEquals(200, otherIpOk.statusCode());

            // Advance clock past 60s lockout -> original IP can now authenticate with valid passcode
            mutableClock.advanceSeconds(61);
            HttpResponse<String> unlockedOk = http.send(
                    HttpRequest.newBuilder(srvUri.resolve("/pack/auth"))
                            .POST(HttpRequest.BodyPublishers.ofString(goodBody))
                            .header("X-Forwarded-For", "198.51.100.77")
                            .build(),
                    HttpResponse.BodyHandlers.ofString()
            );
            assertEquals(200, unlockedOk.statusCode());
            // Response MUST NOT contain any hostnames, full URLs, or file hashes (FR-3.14)
            assertFalse(unlockedOk.body().contains("http://"));
            assertFalse(unlockedOk.body().contains("https://"));
        }
    }

    @Test
    void endToEndPasscodeFlow_zeroDownloadsNoPrompt_403SilentReauth_andCompleteRedaction() throws Exception {
        KeyPair keyA = Ed25519Keys.generateKeyPair();
        TrustedKey trustedA = TrustedKey.of("maintainer-2026", keyA.getPublic());
        String cdnSecret = "edge-hmac-secret-999";
        String passcode = "Pack-Pass-777!";

        CdnSignerConfig signerCfg = new CdnSignerConfig(
                "generic-hmac", null, cdnSecret, "",
                "sign", "t", null, 300L, "unix", "{path}:{time}", "hex",
                true, "0", 16, null, null, null, null
        );
        MutableClock clock = new MutableClock(Instant.ofEpochSecond(1_760_000_000L));
        CdnSigner signer = CdnSignerFactory.create(signerCfg);

        byte[] modBytes = "large-protected-mod-bytes-v1".getBytes(StandardCharsets.UTF_8);
        String modSha = HashUtil.sha256Hex(modBytes);
        String filesPath = "/files/" + modSha.substring(0, 16) + "/bigmod.jar";

        // Mock CDN that verifies generic-hmac AND rejects the first request with 403 to simulate short-lived token expiry
        AtomicInteger cdnHits = new AtomicInteger(0);
        AtomicReference<String> firstIssuedSig = new AtomicReference<>();
        HttpServer mockCdn = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        mockCdn.setExecutor(Executors.newFixedThreadPool(2));
        mockCdn.createContext(filesPath, ex -> {
            int hit = cdnHits.incrementAndGet();
            String query = ex.getRequestURI().getRawQuery();
            if (hit == 1) {
                firstIssuedSig.set(query);
                // Advance server clock so silent re-auth issues a fresh timestamp/signature
                clock.advanceSeconds(10);
                ex.sendResponseHeaders(403, -1);
                ex.close();
                return;
            }
            // Verify fresh signature differs from expired one and matches signer output at current clock
            var expected = signer.sign(filesPath, clock.instant());
            String expectedSign = expected.queryParams().get("sign");
            String expectedT = expected.queryParams().get("t");
            if (query != null && query.contains("sign=" + expectedSign) && query.contains("t=" + expectedT)) {
                ex.sendResponseHeaders(200, modBytes.length);
                ex.getResponseBody().write(modBytes);
            } else {
                ex.sendResponseHeaders(403, -1);
            }
            ex.close();
        });
        mockCdn.createContext("/files/0000000000000000/missing.jar", ex -> {
            ex.sendResponseHeaders(404, -1);
            ex.close();
        });
        mockCdn.start();

        Path dataDir = tempDir.resolve("srv-e2e");
        ServerConfig srvCfg = ServerConfig.builder(dataDir, List.of(trustedA)).port(0).cdnSignerConfig(signerCfg).build();

        try (HandshakeServer hsServer = new HandshakeServer(srvCfg, signer, clock, null)) {
            hsServer.start();
            URI hsBase = URI.create("http://127.0.0.1:" + hsServer.port());
            URI cdnBase = URI.create("http://127.0.0.1:" + mockCdn.getAddress().getPort());

            byte[] rel = buildReleaseJson("1.0.0", "stable", "maintainer-2026", "a".repeat(64));
            hsServer.publishRelease(rel, Ed25519Signer.signBase64(rel, keyA.getPrivate()));
            hsServer.updateDownloadAuth(DownloadAuthUpdate.enabled(passcode, Map.of("zh_cn", "输入口令", "en_us", "Enter passcode")));

            // Verify handshake carries download_auth
            VerifiedRelease vr = new SignatureChainVerifier().verifyRelease(
                    rel, Ed25519Signer.signBase64(rel, keyA.getPrivate()),
                    new TrustedKeyRing(List.of(trustedA)), URI::create, "stable"
            );
            HandshakeVerificationResult hsRes = new HandshakeClient(URI::create, Duration.ofSeconds(5), clock)
                    .verify(VerifyConfig.of(hsBase.resolve("/pack/handshake"), hsServer.keyBPublicKey(), true), vr);
            assertTrue(hsRes.downloadAuth().isPresent());
            assertTrue(hsRes.downloadAuth().get().required());

            HandshakeDownloadAuthorizer authorizer = new HandshakeDownloadAuthorizer(
                    HandshakeClient.deriveAuthEndpoint(hsBase.resolve("/pack/handshake")),
                    hsRes.downloadAuth().get(),
                    URI::create,
                    Duration.ofSeconds(5)
            );

            AtomicInteger promptCalls = new AtomicInteger(0);
            List<DownloadAuthException.ErrorCode> promptErrors = new ArrayList<>();
            PasscodePromptCallback prompt = ctx -> {
                int n = promptCalls.incrementAndGet();
                promptErrors.add(ctx.errorCode());
                return n == 1 ? Optional.of("wrong-first-try") : Optional.of(passcode);
            };

            DownloadConfig dlCfg = new DownloadConfig(2, 1024 * 1024, 1, Duration.ofSeconds(5), Duration.ofSeconds(5), Duration.ofMillis(10), 2);
            try (DownloadEngine engine = new DownloadEngine(dlCfg, URI::create, authorizer, prompt)) {
                // ① Zero downloads (up-to-date launch) MUST NEVER trigger passcode prompt
                assertEquals(List.of(), engine.downloadAll(List.of(), null));
                assertEquals(0, promptCalls.get(), "No downloads must never prompt passcode");

                // ②+④ Non-empty download: first wrong passcode -> 401 retry prompt -> valid passcode ->
                //      first CDN hit returns 403 -> silent re-auth with in-memory passcode (no 3rd prompt!) -> 200 OK
                Path dest = tempDir.resolve("bigmod.jar");
                DownloadRequest req = new DownloadRequest(
                        "mods/bigmod.jar",
                        cdnBase.resolve(filesPath),
                        List.of(),
                        dest,
                        HashAlgorithm.SHA256,
                        modSha,
                        1024 * 1024,
                        filesPath,
                        modBytes.length
                );
                List<DownloadResult> results = engine.downloadAll(List.of(req), null);
                assertEquals(1, results.size());
                assertEquals(modSha, results.get(0).verifiedHash());
                assertEquals(2, promptCalls.get(), "403 silent re-auth must reuse in-memory passcode without re-prompting");
                assertEquals(java.util.Arrays.asList(null, DownloadAuthException.ErrorCode.INVALID_PASSCODE), promptErrors);
                assertEquals(2, cdnHits.get());

                // ⑤ Thorough redaction check: DownloadResult URI & failed DownloadException must NOT leak sign/t/passcode
                String resUrl = results.get(0).resolvedUrl().toASCIIString();
                assertFalse(resUrl.contains("sign="));
                assertFalse(resUrl.contains("t="));
                assertFalse(resUrl.contains(passcode));

                DownloadRequest missingReq = new DownloadRequest(
                        "mods/missing.jar",
                        cdnBase.resolve("/files/0000000000000000/missing.jar"),
                        List.of(),
                        tempDir.resolve("missing.jar"),
                        HashAlgorithm.SHA256,
                        "a".repeat(64),
                        1024 * 1024,
                        "/files/0000000000000000/missing.jar"
                );
                DownloadException de = assertThrows(DownloadException.class, () -> engine.download(missingReq, null));
                assertFalse(de.getMessage().contains("sign="));
                assertFalse(de.getMessage().contains("t="));
                assertFalse(de.getMessage().contains(passcode));
                assertFalse(de.getMessage().contains(cdnSecret));
                for (URI u : de.attemptedUrls()) {
                    assertFalse(u.toASCIIString().contains("sign="));
                    assertFalse(u.toASCIIString().contains("t="));
                }
            }
        } finally {
            mockCdn.stop(0);
        }
    }

    @Test
    void s3SigV4EndToEnd_noDoubleEncodingForSpacesChineseAndPlusFilenames() throws Exception {
        KeyPair keyA = Ed25519Keys.generateKeyPair();
        TrustedKey trustedA = TrustedKey.of("maintainer-2026", keyA.getPublic());
        Instant fixedNow = Instant.parse("2026-12-01T12:00:00Z");
        Clock fixedClock = Clock.fixed(fixedNow, ZoneOffset.UTC);

        CdnSignerConfig s3Cfg = CdnSignerConfig.s3SigV4(
                "https://s3.example.net",
                "us-east-1",
                "pack-bucket",
                true,
                "AKIAEXAMPLE123456",
                "SecretKeyForSigV4NoDoubleEncodeTest!",
                600L
        );
        S3SigV4CdnSigner signer = (S3SigV4CdnSigner) CdnSignerFactory.create(s3Cfg);

        List<String> filenames = List.of(
                "Complementary Shaders.zip",
                "中文材质.zip",
                "mod+1.21.jar"
        );
        List<String> expectedEncodedPaths = List.of(
                "/files/0123456789abcdef/Complementary%20Shaders.zip",
                "/files/0123456789abcdef/%E4%B8%AD%E6%96%87%E6%9D%90%E8%B4%A8.zip",
                "/files/0123456789abcdef/mod%2B1.21.jar"
        );

        URI cdnBase = URI.create("https://s3.example.net/pack-bucket/");
        List<String> extractedPaths = new ArrayList<>();
        for (int i = 0; i < filenames.size(); i++) {
            URI downloadUri = PackUrlEncoder.resolveRelative(cdnBase, "files/0123456789abcdef/" + filenames.get(i));
            String extracted = HandshakeDownloadAuthorizer.extractFilesObjectPath(downloadUri);
            assertEquals(expectedEncodedPaths.get(i), extracted);
            extractedPaths.add(extracted);
        }

        // Also test literal unencoded '+' path coming through rawPath (valid in RFC 3986 path)
        URI literalPlusUri = URI.create("https://s3.example.net/pack-bucket/files/0123456789abcdef/mod+1.21.jar");
        String literalPlusExtracted = HandshakeDownloadAuthorizer.extractFilesObjectPath(literalPlusUri);
        assertEquals("/files/0123456789abcdef/mod+1.21.jar", literalPlusExtracted);

        Path dataDir = tempDir.resolve("srv-s3-encode");
        ServerConfig srvCfg = ServerConfig.builder(dataDir, List.of(trustedA))
                .port(0)
                .cdnSignerConfig(s3Cfg)
                .build();

        try (HandshakeServer hsServer = new HandshakeServer(srvCfg, signer, fixedClock, null)) {
            hsServer.start();
            URI authEndpoint = URI.create("http://127.0.0.1:" + hsServer.port() + "/pack/auth");
            HandshakeDownloadAuthorizer authorizer = new HandshakeDownloadAuthorizer(
                    authEndpoint,
                    DownloadAuthDescriptor.NOT_REQUIRED,
                    URI::create,
                    Duration.ofSeconds(5)
            );

            List<String> requestPaths = new ArrayList<>(extractedPaths);
            requestPaths.add(literalPlusExtracted);
            AuthorizationGrant grant = authorizer.authorize(requestPaths, null);

            for (int i = 0; i < filenames.size(); i++) {
                String unencodedPath = "/files/0123456789abcdef/" + filenames.get(i);
                String encodedPath = expectedEncodedPaths.get(i);

                PathAuthMaterial fromServer = grant.materialFor(encodedPath);
                PathAuthMaterial expectedFromUnencoded = signer.sign(unencodedPath, fixedNow);
                PathAuthMaterial expectedFromEncoded = signer.sign(encodedPath, fixedNow);

                assertTrue(fromServer != null && !fromServer.isEmpty(), "Missing grant for " + encodedPath);
                assertEquals(
                        expectedFromUnencoded.queryParams().get("X-Amz-Signature"),
                        fromServer.queryParams().get("X-Amz-Signature"),
                        "Pre-encoded rawPath from extractFilesObjectPath must produce IDENTICAL SigV4 signature as unencoded path for " + filenames.get(i)
                );
                assertEquals(
                        expectedFromUnencoded.queryParams().get("X-Amz-Signature"),
                        expectedFromEncoded.queryParams().get("X-Amz-Signature"),
                        "S3SigV4CdnSigner must not double-encode already percent-encoded path for " + filenames.get(i)
                );
            }

            // Literal '+' path MUST match '%2B' path signature (never decoded to space '%20')
            PathAuthMaterial literalPlusGrant = grant.materialFor(literalPlusExtracted);
            PathAuthMaterial encodedPlusGrant = grant.materialFor("/files/0123456789abcdef/mod%2B1.21.jar");
            PathAuthMaterial spacePathMat = signer.sign("/files/0123456789abcdef/mod 1.21.jar", fixedNow);
            assertEquals(
                    encodedPlusGrant.queryParams().get("X-Amz-Signature"),
                    literalPlusGrant.queryParams().get("X-Amz-Signature"),
                    "Literal '+' must sign identically to '%2B'"
            );
            assertFalse(
                    spacePathMat.queryParams().get("X-Amz-Signature")
                            .equals(literalPlusGrant.queryParams().get("X-Amz-Signature")),
                    "Literal '+' must NEVER be decoded as space"
            );
        }
    }

    private HttpResponse<String> postAdmin(URI uri, byte[] rawBody, String sigB64, String keyId, String adminToken)
            throws Exception {
        HttpRequest.Builder b = HttpRequest.newBuilder(uri)
                .POST(HttpRequest.BodyPublishers.ofByteArray(rawBody))
                .header("Authorization", "Bearer " + adminToken)
                .header(HandshakeServer.HEADER_SIGNATURE, sigB64);
        if (keyId != null) {
            b.header(HandshakeServer.HEADER_KEY_ID, keyId);
        }
        return http.send(b.build(), HttpResponse.BodyHandlers.ofString());
    }

    private static byte[] buildReleaseJson(String version, String channel, String keyId, String packSha) {
        String json = """
                {
                  "schema_version": 1,
                  "version": "%s",
                  "channel": "%s",
                  "published": "2026-11-30T12:00:00+08:00",
                  "key_id": "%s",
                  "pack": { "url": "https://cdn.example.com/pack/pack.toml", "sha256": "%s" }
                }
                """.formatted(version, channel, keyId, packSha);
        return json.getBytes(StandardCharsets.UTF_8);
    }

    private static final class MutableClock extends Clock {
        private Instant current;

        MutableClock(Instant initial) {
            this.current = initial;
        }

        void advanceSeconds(long seconds) {
            this.current = this.current.plusSeconds(seconds);
        }

        @Override
        public java.time.ZoneId getZone() {
            return ZoneOffset.UTC;
        }

        @Override
        public Clock withZone(java.time.ZoneId zone) {
            return this;
        }

        @Override
        public Instant instant() {
            return current;
        }
    }
}
