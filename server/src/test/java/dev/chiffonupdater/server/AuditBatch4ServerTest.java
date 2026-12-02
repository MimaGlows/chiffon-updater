package dev.chiffonupdater.server;

import dev.chiffonupdater.core.crypto.Ed25519Keys;
import dev.chiffonupdater.core.crypto.Ed25519Signer;
import dev.chiffonupdater.core.crypto.HashUtil;
import dev.chiffonupdater.core.crypto.TrustedKey;
import dev.chiffonupdater.core.handshake.HandshakeEnvelope;
import dev.chiffonupdater.core.handshake.HandshakePayload;
import dev.chiffonupdater.core.handshake.HandshakeVerifier;
import dev.chiffonupdater.core.json.JsonValue;
import dev.chiffonupdater.core.json.StrictJsonParser;
import dev.chiffonupdater.server.cdn.CdnSignerConfig;
import dev.chiffonupdater.server.cdn.NoneCdnSigner;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.io.ByteArrayOutputStream;
import java.io.PrintStream;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.KeyPair;
import java.time.Clock;
import java.time.Instant;
import java.time.ZoneId;
import java.time.ZoneOffset;
import java.util.List;
import java.util.Map;
import java.util.concurrent.atomic.AtomicReference;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * Batch 4 server regressions:
 * - {@code emit_previous_release} defaults to {@code false} (no breaking old clients) and respects custom grace window
 * - {@code POST /api/publish} binds {@code X-Chiffon-Timestamp} with Key A {@code X-Chiffon-Publish-Signature}
 * - Mandatory {@code X-Chiffon-Csrf} on authenticated admin write routes
 * - {@code admin_allowed_hosts} enforces Host validation even when {@code trust_proxy_headers=true}
 * - {@code --rotate-key-b} preserves {@code key-b.pub.previous} and generates fresh Key B
 * - PBKDF2 verified passcode cache clears immediately on passcode rotation
 */
class AuditBatch4ServerTest {

    private static final class MutableClock extends Clock {
        private final AtomicReference<Instant> current;

        MutableClock(Instant initial) {
            this.current = new AtomicReference<>(initial);
        }

        void advanceSeconds(long seconds) {
            current.updateAndGet(t -> t.plusSeconds(seconds));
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

    @Test
    void emitPreviousReleaseDefaultsFalseAndRespectsCustomGraceWindow(@TempDir Path tempDir) throws Exception {
        KeyPair keyA = Ed25519Keys.generateKeyPair();
        MutableClock clock = new MutableClock(Instant.parse("2026-12-02T10:00:00Z"));

        // 1. Default config: emit_previous_release == false -> omits previous_release so old clients never fail!
        ServerConfig defaultCfg = ServerConfig.builder(
                        tempDir.resolve("data-default"),
                        List.of(TrustedKey.of("k-a", keyA.getPublic()))
                )
                .port(0)
                .build();
        try (HandshakeServer srv = new HandshakeServer(defaultCfg, new NoneCdnSigner(), clock, null)) {
            srv.start();
            byte[] v1 = buildRelease("1.0.0");
            srv.publishRelease(v1, Ed25519Signer.signBase64(v1, keyA.getPrivate()));
            byte[] v2 = buildRelease("1.1.0");
            HandshakeEnvelope env = srv.publishRelease(v2, Ed25519Signer.signBase64(v2, keyA.getPrivate()));
            HandshakePayload payload = HandshakeVerifier.verifyEnvelope(
                    env.toPrettyUtf8Bytes(), srv.keyBPublicKey(), clock.instant(), null
            );
            assertTrue(payload.previousRelease().isEmpty(),
                    "Default emit_previous_release=false MUST omit previous_release for backwards compatibility");
        }

        // 2. Opt-in emit_previous_release=true with custom 120s grace window
        ServerConfig optInCfg = ServerConfig.builder(
                        tempDir.resolve("data-optin"),
                        List.of(TrustedKey.of("k-a", keyA.getPublic()))
                )
                .port(0)
                .emitPreviousRelease(true)
                .releaseGraceWindowSeconds(120L)
                .build();
        try (HandshakeServer srv = new HandshakeServer(optInCfg, new NoneCdnSigner(), clock, null)) {
            srv.start();
            byte[] v1 = buildRelease("1.0.0");
            srv.publishRelease(v1, Ed25519Signer.signBase64(v1, keyA.getPrivate()));
            byte[] v2 = buildRelease("1.1.0");
            HandshakeEnvelope env = srv.publishRelease(v2, Ed25519Signer.signBase64(v2, keyA.getPrivate()));
            HandshakePayload within = HandshakeVerifier.verifyEnvelope(
                    env.toPrettyUtf8Bytes(), srv.keyBPublicKey(), clock.instant(), null
            );
            assertTrue(within.previousRelease().isPresent());
            assertEquals("1.0.0", within.previousRelease().get().version());

            clock.advanceSeconds(121L);
            HttpClient http = HttpClient.newHttpClient();
            HttpResponse<byte[]> resp = http.send(
                    HttpRequest.newBuilder(URI.create("http://127.0.0.1:" + srv.port() + "/pack/handshake?nonce=g1"))
                            .GET().build(),
                    HttpResponse.BodyHandlers.ofByteArray()
            );
            assertEquals(200, resp.statusCode());
            HandshakePayload expired = HandshakeVerifier.verifyEnvelope(
                    resp.body(), srv.keyBPublicKey(), clock.instant(), "g1"
            );
            assertTrue(expired.previousRelease().isEmpty());
        }
    }

    @Test
    void publishTimestampRequiresBoundKeyASignature(@TempDir Path tempDir) throws Exception {
        KeyPair keyA = Ed25519Keys.generateKeyPair();
        MutableClock clock = new MutableClock(Instant.parse("2026-12-02T10:00:00Z"));
        ServerConfig cfg = ServerConfig.builder(
                        tempDir.resolve("data"),
                        List.of(TrustedKey.of("k-a", keyA.getPublic()))
                )
                .port(0)
                .build();

        try (HandshakeServer srv = new HandshakeServer(cfg, new NoneCdnSigner(), clock, null)) {
            srv.start();
            String token = srv.oneTimeAdminToken().orElseThrow();
            byte[] v1 = buildRelease("1.0.0");
            String bodySig = Ed25519Signer.signBase64(v1, keyA.getPrivate());
            long ts = clock.instant().getEpochSecond();
            URI pubUri = URI.create("http://127.0.0.1:" + srv.port() + "/api/publish");
            HttpClient http = HttpClient.newHttpClient();

            // 1. Supplying X-Chiffon-Timestamp WITHOUT X-Chiffon-Publish-Signature -> 403
            HttpResponse<String> missingPubSig = http.send(
                    HttpRequest.newBuilder(pubUri)
                            .header("Authorization", "Bearer " + token)
                            .header(HandshakeServer.HEADER_SIGNATURE, bodySig)
                            .header(HandshakeServer.HEADER_TIMESTAMP, Long.toString(ts))
                            .POST(HttpRequest.BodyPublishers.ofByteArray(v1))
                            .build(),
                    HttpResponse.BodyHandlers.ofString()
            );
            assertEquals(403, missingPubSig.statusCode());
            assertTrue(missingPubSig.body().contains("missing_publish_signature"));

            // 2. Supplying valid Key A X-Chiffon-Publish-Signature over "publish\n<ts>\n<sha256>" -> 200 OK
            String msg = "publish\n" + ts + "\n" + HashUtil.sha256Hex(v1);
            String pubSig = Ed25519Signer.signBase64(msg.getBytes(StandardCharsets.UTF_8), keyA.getPrivate());
            HttpResponse<String> valid = http.send(
                    HttpRequest.newBuilder(pubUri)
                            .header("Authorization", "Bearer " + token)
                            .header(HandshakeServer.HEADER_SIGNATURE, bodySig)
                            .header(HandshakeServer.HEADER_TIMESTAMP, Long.toString(ts))
                            .header(HandshakeServer.HEADER_PUBLISH_SIGNATURE, pubSig)
                            .POST(HttpRequest.BodyPublishers.ofByteArray(v1))
                            .build(),
                    HttpResponse.BodyHandlers.ofString()
            );
            assertEquals(200, valid.statusCode(), valid.body());

            // 3. Replaying the same X-Chiffon-Publish-Signature with a DIFFERENT timestamp -> 403
            HttpResponse<String> replayed = http.send(
                    HttpRequest.newBuilder(pubUri)
                            .header("Authorization", "Bearer " + token)
                            .header(HandshakeServer.HEADER_SIGNATURE, bodySig)
                            .header(HandshakeServer.HEADER_TIMESTAMP, Long.toString(ts + 10))
                            .header(HandshakeServer.HEADER_PUBLISH_SIGNATURE, pubSig)
                            .POST(HttpRequest.BodyPublishers.ofByteArray(v1))
                            .build(),
                    HttpResponse.BodyHandlers.ofString()
            );
            assertEquals(403, replayed.statusCode());
            assertTrue(replayed.body().contains("invalid_publish_signature"));
        }
    }

    @Test
    void adminCsrfTokenIsStrictlyMandatoryOnSessionWrites(@TempDir Path tempDir) throws Exception {
        KeyPair keyA = Ed25519Keys.generateKeyPair();
        ServerConfig cfg = ServerConfig.builder(
                        tempDir.resolve("data"),
                        List.of(TrustedKey.of("k-a", keyA.getPublic()))
                )
                .port(0)
                .adminUiEnabled(true)
                .adminBindPort(0)
                .build();

        try (HandshakeServer srv = new HandshakeServer(cfg)) {
            srv.start();
            String token = srv.oneTimeAdminToken().orElseThrow();
            String adminBase = "http://127.0.0.1:" + srv.adminPort();
            HttpClient http = HttpClient.newHttpClient();

            HttpResponse<String> login = http.send(
                    HttpRequest.newBuilder(URI.create(adminBase + "/api/admin/login"))
                            .header("X-Chiffon-Admin", "1")
                            .header("Content-Type", "application/json")
                            .POST(HttpRequest.BodyPublishers.ofString("{\"token\":\"" + token + "\"}"))
                            .build(),
                    HttpResponse.BodyHandlers.ofString()
            );
            assertEquals(200, login.statusCode());
            String cookie = login.headers().firstValue("Set-Cookie").orElseThrow().split(";", 2)[0];
            String csrf = ((JsonValue.JsonString) StrictJsonParser.parseObject(login.body()).get("csrf_token")).value();

            // Omitting X-Chiffon-Csrf MUST be rejected with 403 even with valid Cookie + X-Chiffon-Admin
            HttpResponse<String> noCsrf = http.send(
                    HttpRequest.newBuilder(URI.create(adminBase + "/api/admin/maintenance"))
                            .header("Cookie", cookie)
                            .header("X-Chiffon-Admin", "1")
                            .header("Content-Type", "application/json")
                            .POST(HttpRequest.BodyPublishers.ofString("{\"enabled\":true}"))
                            .build(),
                    HttpResponse.BodyHandlers.ofString()
            );
            assertEquals(403, noCsrf.statusCode());
            assertTrue(noCsrf.body().contains("invalid_csrf_token"));

            // With matching X-Chiffon-Csrf -> 200 OK
            HttpResponse<String> withCsrf = http.send(
                    HttpRequest.newBuilder(URI.create(adminBase + "/api/admin/maintenance"))
                            .header("Cookie", cookie)
                            .header("X-Chiffon-Admin", "1")
                            .header("X-Chiffon-Csrf", csrf)
                            .header("Content-Type", "application/json")
                            .POST(HttpRequest.BodyPublishers.ofString("{\"enabled\":true}"))
                            .build(),
                    HttpResponse.BodyHandlers.ofString()
            );
            assertEquals(200, withCsrf.statusCode());
        }
    }

    @Test
    void adminAllowedHostsBlocksSpoofedHostEvenBehindTrustedProxy(@TempDir Path tempDir) throws Exception {
        KeyPair keyA = Ed25519Keys.generateKeyPair();
        ServerConfig cfg = ServerConfig.builder(
                        tempDir.resolve("data"),
                        List.of(TrustedKey.of("k-a", keyA.getPublic()))
                )
                .port(0)
                .adminUiEnabled(true)
                .adminBindPort(0)
                .trustProxyHeaders(true)
                .adminAllowedHosts(List.of("admin.example.com"))
                .build();

        try (HandshakeServer srv = new HandshakeServer(cfg)) {
            srv.start();
            // Use raw socket so we can send arbitrary Host headers (java.net.http restricts Host header)
            int port = srv.adminPort();
            String badResp = rawHttpGet(port, "/admin.html", "evil.attacker.com");
            assertTrue(badResp.startsWith("HTTP/1.1 403"), "Spoofed Host must be rejected: " + badResp);

            String okResp = rawHttpGet(port, "/admin.html", "admin.example.com");
            assertTrue(okResp.startsWith("HTTP/1.1 200"), "Allowlisted Host must succeed: " + okResp);
        }
    }

    @Test
    void rotateKeyBPreservesOldPubKeyAndWritesNewKeyB(@TempDir Path tempDir) throws Exception {
        KeyPair keyA = Ed25519Keys.generateKeyPair();
        Path dataDir = tempDir.resolve("data");
        List<TrustedKey> trusted = List.of(TrustedKey.of("k-a", keyA.getPublic()));
        ServerStateStore store = new ServerStateStore(dataDir);

        ServerStateStore.BootstrapResult initial = store.initializeOrLoadIdentity(trusted, null);
        String oldKeyB64 = Ed25519Keys.encodePublicKeyBase64(initial.keyB().getPublic());

        ByteArrayOutputStream outBuf = new ByteArrayOutputStream();
        KeyPair rotated = store.rotateKeyB(trusted, new PrintStream(outBuf, true, StandardCharsets.UTF_8));
        String newKeyB64 = Ed25519Keys.encodePublicKeyBase64(rotated.getPublic());

        assertNotEquals(oldKeyB64, newKeyB64);
        assertEquals(oldKeyB64, Files.readString(dataDir.resolve("key-b.pub.previous"), StandardCharsets.UTF_8).trim());
        assertEquals(newKeyB64, Files.readString(dataDir.resolve("key-b.pub"), StandardCharsets.UTF_8).trim());
        assertTrue(outBuf.toString(StandardCharsets.UTF_8).contains(newKeyB64));

        // Subsequent restart loads the new Key B cleanly
        ServerStateStore.BootstrapResult reloaded = store.initializeOrLoadIdentity(trusted, null);
        assertEquals(newKeyB64, Ed25519Keys.encodePublicKeyBase64(reloaded.keyB().getPublic()));
    }

    @Test
    void pbkdf2VerifiedPasscodeCacheInvalidatesOnPasscodeRotation(@TempDir Path tempDir) throws Exception {
        KeyPair keyA = Ed25519Keys.generateKeyPair();
        ServerConfig cfg = ServerConfig.builder(
                        tempDir.resolve("data"),
                        List.of(TrustedKey.of("k-a", keyA.getPublic()))
                )
                .port(0)
                .cdnSignerConfig(CdnSignerConfig.none())
                .build();

        try (HandshakeServer srv = new HandshakeServer(cfg)) {
            srv.start();
            byte[] v1 = buildRelease("1.0.0");
            srv.publishRelease(v1, Ed25519Signer.signBase64(v1, keyA.getPrivate()));
            srv.updateDownloadAuth(new DownloadAuthUpdate(true, "first-secret-pass", Map.of("en_us", "hint")));

            HttpClient http = HttpClient.newHttpClient();
            URI authUri = URI.create("http://127.0.0.1:" + srv.port() + "/pack/auth");

            // Two consecutive valid requests (second hits PBKDF2 verified cache) -> both 200
            for (int i = 0; i < 2; i++) {
                HttpResponse<String> ok = http.send(
                        HttpRequest.newBuilder(authUri)
                                .header("Content-Type", "application/json")
                                .POST(HttpRequest.BodyPublishers.ofString(
                                        "{\"passcode\":\"first-secret-pass\",\"paths\":[\"/files/a.jar\"]}"))
                                .build(),
                        HttpResponse.BodyHandlers.ofString()
                );
                assertEquals(200, ok.statusCode());
            }

            // Rotate passcode -> cache MUST clear immediately so old passcode returns 401
            srv.updateDownloadAuth(new DownloadAuthUpdate(true, "second-secret-pass", Map.of("en_us", "hint2")));
            HttpResponse<String> oldRejected = http.send(
                    HttpRequest.newBuilder(authUri)
                            .header("Content-Type", "application/json")
                            .POST(HttpRequest.BodyPublishers.ofString(
                                    "{\"passcode\":\"first-secret-pass\",\"paths\":[\"/files/a.jar\"]}"))
                            .build(),
                    HttpResponse.BodyHandlers.ofString()
            );
            assertEquals(401, oldRejected.statusCode());

            HttpResponse<String> newAccepted = http.send(
                    HttpRequest.newBuilder(authUri)
                            .header("Content-Type", "application/json")
                            .POST(HttpRequest.BodyPublishers.ofString(
                                    "{\"passcode\":\"second-secret-pass\",\"paths\":[\"/files/a.jar\"]}"))
                            .build(),
                    HttpResponse.BodyHandlers.ofString()
            );
            assertEquals(200, newAccepted.statusCode());
        }
    }

    private static String rawHttpGet(int port, String path, String hostHeader) throws Exception {
        try (java.net.Socket s = new java.net.Socket("127.0.0.1", port)) {
            s.setSoTimeout(3000);
            String req = "GET " + path + " HTTP/1.1\r\nHost: " + hostHeader + "\r\nConnection: close\r\n\r\n";
            s.getOutputStream().write(req.getBytes(StandardCharsets.US_ASCII));
            s.getOutputStream().flush();
            return new String(s.getInputStream().readAllBytes(), StandardCharsets.UTF_8);
        }
    }

    private static byte[] buildRelease(String version) {
        return """
                {
                  "schema_version": 1,
                  "version": "%s",
                  "channel": "stable",
                  "published": "2026-12-02T09:55:00Z",
                  "key_id": "k-a",
                  "pack": {
                    "url": "https://cdn.example.com/pack/pack.toml",
                    "sha256": "%s"
                  }
                }
                """.formatted(version, "b".repeat(64)).getBytes(StandardCharsets.UTF_8);
    }
}
