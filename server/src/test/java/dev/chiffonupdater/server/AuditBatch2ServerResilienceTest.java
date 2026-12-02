package dev.chiffonupdater.server;

import dev.chiffonupdater.core.crypto.Ed25519Keys;
import dev.chiffonupdater.core.crypto.Ed25519Signer;
import dev.chiffonupdater.core.crypto.HashUtil;
import dev.chiffonupdater.core.crypto.TrustedKey;
import dev.chiffonupdater.core.handshake.HandshakeEnvelope;
import dev.chiffonupdater.core.handshake.HandshakePayload;
import dev.chiffonupdater.core.handshake.HandshakeVerifier;
import dev.chiffonupdater.server.cdn.CdnSignerConfig;
import dev.chiffonupdater.server.cdn.NoneCdnSigner;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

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
import java.util.Set;
import java.util.concurrent.atomic.AtomicReference;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

class AuditBatch2ServerResilienceTest {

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
    void f03_publishPopulatesPreviousReleaseGraceWindowAndExpiresAfter600s(@TempDir Path tempDir) throws Exception {
        KeyPair keyA = Ed25519Keys.generateKeyPair();
        MutableClock clock = new MutableClock(Instant.parse("2026-12-02T10:00:00Z"));
        ServerConfig cfg = ServerConfig.builder(
                        tempDir.resolve("data"),
                        List.of(TrustedKey.of("key-a-1", keyA.getPublic()))
                )
                .port(0)
                .emitPreviousRelease(true)
                .build();

        try (HandshakeServer server = new HandshakeServer(cfg, new NoneCdnSigner(), clock, null)) {
            server.start();
            byte[] v1Raw = buildRelease("1.0.0").getBytes(StandardCharsets.UTF_8);
            server.publishRelease(v1Raw, Ed25519Signer.signBase64(v1Raw, keyA.getPrivate()));

            byte[] v2Raw = buildRelease("1.1.0").getBytes(StandardCharsets.UTF_8);
            HandshakeEnvelope v2Env = server.publishRelease(v2Raw, Ed25519Signer.signBase64(v2Raw, keyA.getPrivate()));

            HandshakePayload payloadWithinGrace = HandshakeVerifier.verifyEnvelope(
                    v2Env.toPrettyUtf8Bytes(), server.keyBPublicKey(), clock.instant(), null
            );
            assertTrue(payloadWithinGrace.previousRelease().isPresent());
            assertEquals("1.0.0", payloadWithinGrace.previousRelease().get().version());
            assertEquals(HashUtil.sha256Hex(v1Raw), payloadWithinGrace.previousRelease().get().releaseSha256());

            // Advance past 600s grace window -> previous_release must automatically drop from new handshakes
            clock.advanceSeconds(HandshakeServer.RELEASE_GRACE_WINDOW_SECONDS + 10);
            HttpClient http = HttpClient.newHttpClient();
            HttpResponse<byte[]> resp = http.send(
                    HttpRequest.newBuilder(URI.create("http://127.0.0.1:" + server.port() + "/pack/handshake?nonce=abc123"))
                            .GET().build(),
                    HttpResponse.BodyHandlers.ofByteArray()
            );
            assertEquals(200, resp.statusCode());
            HandshakePayload payloadAfterGrace = HandshakeVerifier.verifyEnvelope(
                    resp.body(), server.keyBPublicKey(), clock.instant(), "abc123"
            );
            assertTrue(payloadAfterGrace.previousRelease().isEmpty());
        }
    }

    @Test
    void s13b_publishEndpointRejectsStaleTimestampHeader(@TempDir Path tempDir) throws Exception {
        KeyPair keyA = Ed25519Keys.generateKeyPair();
        MutableClock clock = new MutableClock(Instant.parse("2026-12-02T10:00:00Z"));
        ServerConfig cfg = ServerConfig.builder(
                        tempDir.resolve("data"),
                        List.of(TrustedKey.of("key-a-1", keyA.getPublic()))
                )
                .port(0)
                .emitPreviousRelease(true)
                .build();

        try (HandshakeServer server = new HandshakeServer(cfg, new NoneCdnSigner(), clock, null)) {
            server.start();
            String token = server.oneTimeAdminToken().orElseThrow();
            byte[] v1Raw = buildRelease("1.0.0").getBytes(StandardCharsets.UTF_8);
            String sig = Ed25519Signer.signBase64(v1Raw, keyA.getPrivate());

            HttpClient http = HttpClient.newHttpClient();
            HttpResponse<String> stale = http.send(
                    HttpRequest.newBuilder(URI.create("http://127.0.0.1:" + server.port() + "/api/publish"))
                            .header("Authorization", "Bearer " + token)
                            .header(HandshakeServer.HEADER_SIGNATURE, sig)
                            .header(HandshakeServer.HEADER_TIMESTAMP, Long.toString(clock.instant().getEpochSecond() - 600))
                            .POST(HttpRequest.BodyPublishers.ofByteArray(v1Raw))
                            .build(),
                    HttpResponse.BodyHandlers.ofString()
            );
            assertEquals(403, stale.statusCode());
            assertTrue(stale.body().contains("timestamp_out_of_window"));
        }
    }

    @Test
    void s515_secondHandshakeServerOnSameDataDirFailsFastWithExclusiveLock(@TempDir Path tempDir) throws Exception {
        KeyPair keyA = Ed25519Keys.generateKeyPair();
        Path sharedDataDir = tempDir.resolve("shared-data");
        ServerConfig cfg1 = new ServerConfig(
                "127.0.0.1", 0, sharedDataDir,
                List.of(TrustedKey.of("key-a-1", keyA.getPublic())),
                "stable", Set.of("127.0.0.1"), 120, 5, Duration.ofSeconds(60), CdnSignerConfig.none()
        );
        ServerConfig cfg2 = new ServerConfig(
                "127.0.0.1", 0, sharedDataDir,
                List.of(TrustedKey.of("key-a-1", keyA.getPublic())),
                "stable", Set.of("127.0.0.1"), 120, 5, Duration.ofSeconds(60), CdnSignerConfig.none()
        );

        try (HandshakeServer server1 = new HandshakeServer(cfg1, new NoneCdnSigner(), Clock.systemUTC(), null)) {
            server1.start();
            try (HandshakeServer server2 = new HandshakeServer(cfg2, new NoneCdnSigner(), Clock.systemUTC(), null)) {
                IllegalStateException ex = assertThrows(IllegalStateException.class, server2::start);
                assertTrue(ex.getMessage().contains("exclusive lock on data_dir"), ex.getMessage());
            }
        }
    }

    private static String buildRelease(String version) {
        return """
                {
                  "schema_version": 1,
                  "version": "%s",
                  "channel": "stable",
                  "published": "2026-12-02T10:00:00Z",
                  "key_id": "key-a-1",
                  "pack": {
                    "url": "https://cdn.example.com/pack/pack.toml",
                    "sha256": "%s"
                  }
                }
                """.formatted(version, "b".repeat(64));
    }
}
