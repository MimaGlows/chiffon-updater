package dev.chiffonupdater.core.security;

import com.sun.net.httpserver.HttpServer;
import dev.chiffonupdater.core.auth.DownloadAuthException;
import dev.chiffonupdater.core.auth.HandshakeDownloadAuthorizer;
import dev.chiffonupdater.core.bootstrap.SsrfGuard;
import dev.chiffonupdater.core.config.VerifyConfig;
import dev.chiffonupdater.core.crypto.Ed25519Keys;
import dev.chiffonupdater.core.crypto.HashAlgorithm;
import dev.chiffonupdater.core.crypto.HashUtil;
import dev.chiffonupdater.core.download.DownloadConfig;
import dev.chiffonupdater.core.download.DownloadEngine;
import dev.chiffonupdater.core.download.DownloadException;
import dev.chiffonupdater.core.download.DownloadFailureReason;
import dev.chiffonupdater.core.download.DownloadRequest;
import dev.chiffonupdater.core.download.UrlValidator;
import dev.chiffonupdater.core.handshake.DownloadAuthDescriptor;
import dev.chiffonupdater.core.handshake.HandshakeClient;
import dev.chiffonupdater.core.handshake.HandshakeVerificationException;
import dev.chiffonupdater.core.crypto.SignatureVerificationResult;
import dev.chiffonupdater.core.crypto.TrustedKey;
import dev.chiffonupdater.core.manifest.PackReference;
import dev.chiffonupdater.core.manifest.ReleaseManifest;
import dev.chiffonupdater.core.manifest.VerifiedRelease;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.URI;
import java.nio.file.Path;
import java.security.KeyPair;
import java.time.Duration;
import java.time.OffsetDateTime;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.OptionalLong;
import java.util.concurrent.Executors;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * P1-2 tests verifying {@link SsrfGuard} integration across {@link UrlValidator}, {@link DownloadEngine},
 * {@link HandshakeClient}, and {@link HandshakeDownloadAuthorizer}, plus strict cross-host redirect blocking.
 */
class SsrfAndRedirectPolicyTest {

    @Test
    void urlValidatorFromHostPolicyAndHttpsWithSsrfGuardBlockLoopbackPrivateAndLinkLocal() {
        HostPolicy policy = new HostPolicy(List.of("localhost", "internal.example.com", "metadata.example.com", "public.example.com"));

        // Loopback hostname blocked
        UrlValidator prodValidator = UrlValidator.fromHostPolicy(policy);
        SecurityPolicyException loopEx = assertThrows(SecurityPolicyException.class, () ->
                prodValidator.validate("https://localhost/pack/release.json")
        );
        assertEquals(SecurityErrorCode.SSRF_BLOCKED, loopEx.getErrorCode());

        // DNS resolving to RFC 1918 private IP or cloud metadata link-local blocked
        SsrfGuard.DnsResolver fakeDns = host -> switch (host) {
            case "internal.example.com" -> new InetAddress[]{InetAddress.getByAddress(new byte[]{10, 0, 0, 5})};
            case "metadata.example.com" -> new InetAddress[]{InetAddress.getByAddress(new byte[]{(byte) 169, (byte) 254, (byte) 169, (byte) 254})};
            case "public.example.com" -> new InetAddress[]{InetAddress.getByAddress(new byte[]{93, (byte) 184, (byte) 216, 34})};
            default -> throw new java.net.UnknownHostException(host);
        };
        UrlValidator dnsValidator = UrlValidator.fromHostPolicy(policy, false, fakeDns);

        assertEquals(SecurityErrorCode.SSRF_BLOCKED,
                assertThrows(SecurityPolicyException.class, () -> dnsValidator.validate("https://internal.example.com/a")).getErrorCode());
        assertEquals(SecurityErrorCode.SSRF_BLOCKED,
                assertThrows(SecurityPolicyException.class, () -> dnsValidator.validate("https://metadata.example.com/latest")).getErrorCode());
        assertEquals("public.example.com", dnsValidator.validate("https://public.example.com/pack/release.json").getHost());

        // httpsWithSsrfGuard blocks private DNS too
        UrlValidator hsValidator = UrlValidator.httpsWithSsrfGuard(false, fakeDns);
        assertEquals(SecurityErrorCode.SSRF_BLOCKED,
                assertThrows(SecurityPolicyException.class, () -> hsValidator.validate("https://internal.example.com/pack/handshake")).getErrorCode());
    }

    @Test
    void downloadEngineAndAuthorizerRejectSsrfBlockedTargets(@TempDir Path tempDir) throws Exception {
        SsrfGuard.DnsResolver privateDns = host -> new InetAddress[]{InetAddress.getByAddress(new byte[]{(byte) 192, (byte) 168, 1, 10})};
        HostPolicy policy = new HostPolicy(List.of("cdn.example.com"));
        UrlValidator ssrfValidator = UrlValidator.fromHostPolicy(policy, false, privateDns);

        try (DownloadEngine engine = new DownloadEngine(DownloadConfig.defaults(), ssrfValidator)) {
            DownloadRequest req = new DownloadRequest(
                    "mods/test.jar",
                    URI.create("https://cdn.example.com/files/abc/test.jar"),
                    List.of(),
                    tempDir.resolve("test.jar"),
                    HashAlgorithm.SHA256,
                    HashUtil.sha256Hex(new byte[0]),
                    1024
            );
            DownloadException ex = assertThrows(DownloadException.class, () -> engine.download(req, null));
            assertEquals(DownloadFailureReason.HOST_NOT_ALLOWED, ex.reason());
        }

        HandshakeDownloadAuthorizer authorizer = new HandshakeDownloadAuthorizer(
                URI.create("https://hs.example.com/pack/auth"),
                DownloadAuthDescriptor.NOT_REQUIRED,
                UrlValidator.httpsWithSsrfGuard(false, privateDns),
                Duration.ofSeconds(2)
        );
        DownloadAuthException authEx = assertThrows(DownloadAuthException.class, () ->
                authorizer.authorize(List.of("/files/abc/test.jar"), null)
        );
        assertTrue(authEx.getMessage().contains("SSRF") || authEx.getMessage().contains("URL policy"));
    }

    @Test
    void handshakeClientBlocksCrossHostRedirectToUnlistedHost() throws Exception {
        KeyPair keyA = Ed25519Keys.generateKeyPair();
        KeyPair keyB = Ed25519Keys.generateKeyPair();

        HttpServer redirectServer = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        redirectServer.setExecutor(Executors.newFixedThreadPool(1));
        redirectServer.createContext("/pack/handshake", ex -> {
            ex.getResponseHeaders().set("Location", "http://evil-redirect.example.org/pack/handshake");
            ex.sendResponseHeaders(302, -1);
            ex.close();
        });
        redirectServer.start();

        try {
            URI verifyUri = URI.create("http://127.0.0.1:" + redirectServer.getAddress().getPort() + "/pack/handshake");
            HandshakeClient client = new HandshakeClient(
                    URI::create,
                    new HostPolicy(List.of("cdn.example.com")),
                    Duration.ofSeconds(3),
                    java.time.Clock.systemUTC()
            );

            ReleaseManifest manifest = new ReleaseManifest(
                    1, "1.0.0", "stable", OffsetDateTime.parse("2026-12-01T00:00:00Z"), "2026-12-01T00:00:00Z",
                    "k-a", new PackReference(URI.create("https://cdn.example.com/pack/pack.toml"), "a".repeat(64)),
                    Optional.empty(), Map.of(), OptionalLong.empty(), List.of(), Optional.empty(), Optional.empty(), Optional.empty()
            );
            TrustedKey trustedKey = TrustedKey.of("k-a", keyA.getPublic());
            VerifiedRelease verifiedRelease = new VerifiedRelease(
                    manifest, new byte[0], "b".repeat(64), trustedKey,
                    SignatureVerificationResult.verified(trustedKey, "b".repeat(64))
            );

            HandshakeVerificationException ex = assertThrows(HandshakeVerificationException.class, () ->
                    client.verify(VerifyConfig.of(verifyUri, keyB.getPublic(), true), verifiedRelease)
            );
            assertTrue(ex.getMessage().contains("cross-host redirect blocked"), "Unexpected error: " + ex.getMessage());
        } finally {
            redirectServer.stop(0);
        }
    }
}
