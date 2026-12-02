package dev.chiffonupdater.core;

import com.sun.net.httpserver.HttpServer;
import dev.chiffonupdater.core.auth.DownloadAuthException;
import dev.chiffonupdater.core.auth.HandshakeDownloadAuthorizer;
import dev.chiffonupdater.core.config.UpdaterConfig;
import dev.chiffonupdater.core.config.UpdaterConfigLoader;
import dev.chiffonupdater.core.config.VerifyConfig;
import dev.chiffonupdater.core.crypto.Ed25519Keys;
import dev.chiffonupdater.core.crypto.Ed25519Signer;
import dev.chiffonupdater.core.crypto.TrustedKey;
import dev.chiffonupdater.core.crypto.TrustedKeyRing;
import dev.chiffonupdater.core.handshake.DownloadAuthDescriptor;
import dev.chiffonupdater.core.handshake.HandshakeClient;
import dev.chiffonupdater.core.handshake.HandshakeEnvelope;
import dev.chiffonupdater.core.handshake.HandshakePayload;
import dev.chiffonupdater.core.handshake.HandshakeVerificationException;
import dev.chiffonupdater.core.handshake.HandshakeVerificationResult;
import dev.chiffonupdater.core.handshake.HandshakeVerifier;
import dev.chiffonupdater.core.manifest.SignatureChainException;
import dev.chiffonupdater.core.manifest.SignatureChainVerifier;
import dev.chiffonupdater.core.manifest.VerifiedRelease;
import dev.chiffonupdater.core.security.PathSafetyPolicy;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import java.net.InetSocketAddress;
import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.security.KeyPair;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.OffsetDateTime;
import java.time.ZoneOffset;
import java.time.format.DateTimeFormatter;
import java.util.List;
import java.util.Optional;
import java.util.concurrent.Executors;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

class AuditBatch2ResilienceTest {
    private HttpServer server;
    private URI baseUri;

    @BeforeEach
    void setUp() throws Exception {
        server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        server.setExecutor(Executors.newCachedThreadPool());
        server.start();
        baseUri = URI.create("http://127.0.0.1:" + server.getAddress().getPort());
    }

    @AfterEach
    void tearDown() {
        if (server != null) {
            server.stop(0);
        }
    }

    @Test
    void f03_dualVersionGraceWindowAcceptsPreviousReleaseWithinWindowAndRejectsAfterExpiry() {
        KeyPair keyA = Ed25519Keys.generateKeyPair();
        KeyPair keyB = Ed25519Keys.generateKeyPair();
        VerifiedRelease v1Release = buildSignedRelease(keyA, "1.0.0", "stable", null);
        VerifiedRelease v2Release = buildSignedRelease(keyA, "1.1.0", "stable", null);

        Instant publishTime = Instant.parse("2026-12-02T10:00:00Z");
        long graceExpiry = publishTime.getEpochSecond() + 600L;

        HandshakePayload v2WithGrace = new HandshakePayload(
                1,
                "1.1.0",
                "stable",
                v2Release.releaseSha256(),
                "2026-12-02T10:00:00Z",
                OffsetDateTime.parse("2026-12-02T10:00:00Z"),
                Optional.empty(),
                Optional.empty(),
                Optional.of(publishTime.getEpochSecond()),
                Optional.of(publishTime.getEpochSecond() + 300L),
                Optional.of("nonce-1"),
                Optional.empty(),
                Optional.of(new HandshakePayload.PreviousReleaseRef("1.0.0", v1Release.releaseSha256(), graceExpiry))
        );
        byte[] envBytes = HandshakeEnvelope.sign(v2WithGrace, keyB.getPrivate()).toPrettyUtf8Bytes();

        // Within grace window: client holding stale CDN v1.0.0 MUST pass Key B verification
        HandshakePayload verified = HandshakeVerifier.verifyAgainstReleaseForClient(
                envBytes, keyB.getPublic(), v1Release, publishTime.plusSeconds(120), "nonce-1", true
        );
        assertEquals("1.1.0", verified.version());

        // After grace window (+ clock skew): stale v1.0.0 MUST be rejected with VERSION_MISMATCH
        Instant afterGrace = Instant.ofEpochSecond(graceExpiry + HandshakeVerifier.MAX_CLOCK_SKEW_SECONDS + 10);
        HandshakePayload refreshedV2AfterGrace = v2WithGrace.withFreshness(
                afterGrace.getEpochSecond(),
                afterGrace.getEpochSecond() + 300L,
                Optional.of("nonce-2")
        );
        byte[] envAfterBytes = HandshakeEnvelope.sign(refreshedV2AfterGrace, keyB.getPrivate()).toPrettyUtf8Bytes();
        HandshakeVerificationException ex = assertThrows(
                HandshakeVerificationException.class,
                () -> HandshakeVerifier.verifyAgainstReleaseForClient(
                        envAfterBytes, keyB.getPublic(), v1Release, afterGrace, "nonce-2", true
                )
        );
        assertEquals(HandshakeVerificationException.ErrorCode.VERSION_MISMATCH, ex.errorCode());
    }

    @Test
    void f01_multiKeyBConfigAndHandshakeClientSupportsZeroDowntimeRotation() throws Exception {
        KeyPair keyA = Ed25519Keys.generateKeyPair();
        KeyPair keyB1 = Ed25519Keys.generateKeyPair();
        KeyPair keyB2 = Ed25519Keys.generateKeyPair();
        VerifiedRelease release = buildSignedRelease(keyA, "2.0.0", "stable", "my-pack");

        String cfgJson = """
                {
                  "config_version": 1,
                  "pack_name": "Rotation Test",
                  "pack_id": "my-pack",
                  "release_url": "https://cdn.example.com/release.json",
                  "allowed_hosts": ["cdn.example.com"],
                  "trusted_keys": [
                    { "key_id": "key-2026-test", "public_key": "%s" }
                  ],
                  "verify_url": "https://hs.example.com/pack/handshake",
                  "verify_public_keys": ["%s", "%s"],
                  "verify_required": true
                }
                """.formatted(
                Ed25519Keys.encodePublicKeyBase64(keyA.getPublic()),
                Ed25519Keys.encodePublicKeyBase64(keyB1.getPublic()),
                Ed25519Keys.encodePublicKeyBase64(keyB2.getPublic())
        );

        UpdaterConfig config = UpdaterConfigLoader.parse(cfgJson);
        assertEquals(Optional.of("my-pack"), config.packId());
        assertEquals(2, config.verify().verifyPublicKeys().size());

        // Server signs with the SECOND (rotated) Key B
        server.createContext("/pack/handshake", ex -> {
            String query = ex.getRequestURI().getRawQuery();
            String nonce = query != null && query.startsWith("nonce=") ? query.substring(6) : "n";
            long nowSec = Instant.now().getEpochSecond();
            HandshakePayload p = new HandshakePayload(
                    1, "2.0.0", "stable", release.releaseSha256(),
                    "2026-12-02T10:00:00Z", OffsetDateTime.parse("2026-12-02T10:00:00Z"),
                    Optional.empty(), Optional.empty(),
                    Optional.of(nowSec), Optional.of(nowSec + 300L), Optional.of(nonce)
            );
            byte[] bytes = HandshakeEnvelope.sign(p, keyB2.getPrivate()).toPrettyUtf8Bytes();
            ex.sendResponseHeaders(200, bytes.length);
            ex.getResponseBody().write(bytes);
            ex.close();
        });

        VerifyConfig multiCfg = VerifyConfig.ofKeys(
                baseUri.resolve("/pack/handshake"),
                List.of(keyB1.getPublic(), keyB2.getPublic()),
                true
        );
        HandshakeClient client = new HandshakeClient(URI::create, Duration.ofSeconds(3));
        HandshakeVerificationResult res = client.verify(multiCfg, release);
        assertTrue(res.isVerified());
        assertEquals(Optional.of(Ed25519Keys.shortFingerprint(keyB2.getPublic())), res.keyBFingerprint());
    }

    @Test
    void f02_packIdMismatchIsRejectedWhenExpectedPackIdConfigured() {
        KeyPair keyA = Ed25519Keys.generateKeyPair();
        TrustedKeyRing ring = new TrustedKeyRing(List.of(TrustedKey.of("key-2026-test", keyA.getPublic())));
        SignatureChainVerifier verifier = new SignatureChainVerifier(new PathSafetyPolicy());

        byte[] packBRelease = buildReleaseJson("1.0.0", "stable", "pack-b").getBytes(StandardCharsets.UTF_8);
        String sigB = Ed25519Signer.signBase64(packBRelease, keyA.getPrivate());

        // Matching pack_id passes
        VerifiedRelease ok = verifier.verifyRelease(packBRelease, sigB, ring, URI::create, "stable", "pack-b");
        assertEquals(Optional.of("pack-b"), ok.manifest().packId());

        // Different pack_id MUST be rejected
        SignatureChainException ex = assertThrows(
                SignatureChainException.class,
                () -> verifier.verifyRelease(packBRelease, sigB, ring, URI::create, "stable", "pack-a")
        );
        assertEquals(SignatureChainException.ErrorCode.PACK_ID_MISMATCH, ex.getErrorCode());

        // Missing pack_id in release.json when config requires pack-a MUST be rejected
        byte[] legacyRelease = buildReleaseJson("1.0.0", "stable", null).getBytes(StandardCharsets.UTF_8);
        String sigLegacy = Ed25519Signer.signBase64(legacyRelease, keyA.getPrivate());
        SignatureChainException missingEx = assertThrows(
                SignatureChainException.class,
                () -> verifier.verifyRelease(legacyRelease, sigLegacy, ring, URI::create, "stable", "pack-a")
        );
        assertEquals(SignatureChainException.ErrorCode.PACK_ID_MISMATCH, missingEx.getErrorCode());
    }

    @Test
    void c12_http503MaintenanceModeFromAuthEndpointMapsToMaintenanceMode503() {
        server.createContext("/pack/auth", ex -> {
            byte[] resp = """
                    {
                      "error": "maintenance_mode",
                      "message": "Maintenance in progress",
                      "maintenance": {
                        "enabled": true,
                        "message": { "zh_cn": "正在维护升级", "en_us": "Under maintenance" },
                        "eta": "2026-12-02T22:00:00+08:00"
                      }
                    }
                    """.getBytes(StandardCharsets.UTF_8);
            ex.sendResponseHeaders(503, resp.length);
            ex.getResponseBody().write(resp);
            ex.close();
        });

        HandshakeDownloadAuthorizer authorizer = new HandshakeDownloadAuthorizer(
                baseUri.resolve("/pack/auth"),
                DownloadAuthDescriptor.NOT_REQUIRED,
                URI::create,
                Duration.ofSeconds(3)
        );
        DownloadAuthException ex = assertThrows(
                DownloadAuthException.class,
                () -> authorizer.authorize(List.of("/files/mods/a.jar"), null)
        );
        assertEquals(DownloadAuthException.ErrorCode.MAINTENANCE_MODE_503, ex.errorCode());
        assertTrue(ex.maintenanceStatus().isPresent());
        assertTrue(ex.maintenanceStatus().get().enabled());
        assertEquals(Optional.of("2026-12-02T22:00:00+08:00"), ex.maintenanceStatus().get().eta());
    }

    @Test
    void c10_handshakeClientDiagnosesClockSkewFromServerDateHeader() {
        KeyPair keyA = Ed25519Keys.generateKeyPair();
        KeyPair keyB = Ed25519Keys.generateKeyPair();
        VerifiedRelease release = buildSignedRelease(keyA, "1.0.0", "stable", null);

        Instant serverNow = Instant.parse("2026-12-02T12:00:00Z");
        // Client clock is 1 hour behind server time
        Clock skewedClientClock = Clock.fixed(serverNow.minusSeconds(3600), ZoneOffset.UTC);

        server.createContext("/pack/handshake", ex -> {
            String query = ex.getRequestURI().getRawQuery();
            String nonce = query != null && query.startsWith("nonce=") ? query.substring(6) : "n";
            HandshakePayload p = new HandshakePayload(
                    1, "1.0.0", "stable", release.releaseSha256(),
                    "2026-12-02T10:00:00Z", OffsetDateTime.parse("2026-12-02T10:00:00Z"),
                    Optional.empty(), Optional.empty(),
                    Optional.of(serverNow.getEpochSecond()),
                    Optional.of(serverNow.getEpochSecond() + 300L),
                    Optional.of(nonce)
            );
            byte[] bytes = HandshakeEnvelope.sign(p, keyB.getPrivate()).toPrettyUtf8Bytes();
            String httpDate = DateTimeFormatter.RFC_1123_DATE_TIME.format(serverNow.atZone(ZoneOffset.UTC));
            ex.getResponseHeaders().set("Date", httpDate);
            ex.sendResponseHeaders(200, bytes.length);
            ex.getResponseBody().write(bytes);
            ex.close();
        });

        HandshakeClient client = new HandshakeClient(URI::create, Duration.ofSeconds(3), skewedClientClock);
        VerifyConfig cfg = VerifyConfig.of(baseUri.resolve("/pack/handshake"), keyB.getPublic(), true);
        HandshakeVerificationException ex = assertThrows(
                HandshakeVerificationException.class,
                () -> client.verify(cfg, release)
        );
        assertEquals(HandshakeVerificationException.ErrorCode.CLOCK_SKEW, ex.errorCode());
    }

    private static VerifiedRelease buildSignedRelease(KeyPair keyA, String version, String channel, String packId) {
        byte[] raw = buildReleaseJson(version, channel, packId).getBytes(StandardCharsets.UTF_8);
        String sig = Ed25519Signer.signBase64(raw, keyA.getPrivate());
        TrustedKeyRing ring = new TrustedKeyRing(List.of(TrustedKey.of("key-2026-test", keyA.getPublic())));
        SignatureChainVerifier verifier = new SignatureChainVerifier(new PathSafetyPolicy());
        return verifier.verifyRelease(raw, sig, ring, URI::create, channel, packId);
    }

    private static String buildReleaseJson(String version, String channel, String packId) {
        String packIdLine = packId != null ? "  \"pack_id\": \"" + packId + "\",\n" : "";
        return """
                {
                  "schema_version": 1,
                %s  "version": "%s",
                  "channel": "%s",
                  "published": "2026-12-02T10:00:00Z",
                  "key_id": "key-2026-test",
                  "pack": {
                    "url": "https://cdn.example.com/pack/pack.toml",
                    "sha256": "%s"
                  }
                }
                """.formatted(packIdLine, version, channel, "a".repeat(64));
    }
}
