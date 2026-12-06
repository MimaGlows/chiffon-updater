package dev.chiffonupdater.core.security;

import com.sun.net.httpserver.HttpServer;
import dev.chiffonupdater.core.auth.AuthorizationGrant;
import dev.chiffonupdater.core.auth.DownloadAuthException;
import dev.chiffonupdater.core.auth.DownloadAuthorizer;
import dev.chiffonupdater.core.auth.HandshakeDownloadAuthorizer;
import dev.chiffonupdater.core.auth.PasscodePromptCallback;
import dev.chiffonupdater.core.auth.PathAuthMaterial;
import dev.chiffonupdater.core.bootstrap.BootstrapErrorCode;
import dev.chiffonupdater.core.bootstrap.BootstrapException;
import dev.chiffonupdater.core.bootstrap.ChiffonUriResolver;
import dev.chiffonupdater.core.bootstrap.ParsedChiffonUri;
import dev.chiffonupdater.core.bootstrap.SsrfGuard;
import dev.chiffonupdater.core.config.BackgroundConfig;
import dev.chiffonupdater.core.config.BrandingConfig;
import dev.chiffonupdater.core.config.ConfigValidationException;
import dev.chiffonupdater.core.config.ThemeConfig;
import dev.chiffonupdater.core.config.UpdaterConfig;
import dev.chiffonupdater.core.config.UpdaterConfigLoader;
import dev.chiffonupdater.core.config.VerifyConfig;
import dev.chiffonupdater.core.crypto.Ed25519Keys;
import dev.chiffonupdater.core.crypto.Ed25519Signer;
import dev.chiffonupdater.core.crypto.HashAlgorithm;
import dev.chiffonupdater.core.crypto.HashUtil;
import dev.chiffonupdater.core.crypto.TrustedKey;
import dev.chiffonupdater.core.download.DownloadConfig;
import dev.chiffonupdater.core.download.DownloadEngine;
import dev.chiffonupdater.core.download.DownloadException;
import dev.chiffonupdater.core.download.DownloadFailureReason;
import dev.chiffonupdater.core.download.DownloadRequest;
import dev.chiffonupdater.core.download.UrlValidator;
import dev.chiffonupdater.core.handshake.DownloadAuthDescriptor;
import dev.chiffonupdater.core.handshake.HandshakeVerificationException;
import dev.chiffonupdater.core.manifest.SignatureChainException;
import dev.chiffonupdater.core.manifest.SignatureChainVerifier;
import dev.chiffonupdater.core.state.LocalState;
import dev.chiffonupdater.core.state.OfflineFallbackPolicy;
import dev.chiffonupdater.core.state.StateLoadResult;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.net.ConnectException;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.URI;
import java.net.UnknownHostException;
import java.net.http.HttpTimeoutException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.KeyPair;
import java.time.Duration;
import java.time.Instant;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.concurrent.Executors;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * Unit tests for v0.2.0 M1 constrained signed-HTTP transport ({@code chiffon-http://}),
 * all four security red lines, and {@link OfflineFallbackPolicy}.
 */
class SignedHttpAndOfflineFallbackTest {
    @TempDir
    Path tempDir;

    @Test
    void chiffonHttpUriParsingAndRoundTripDistinguishesHttpsScheme() {
        KeyPair keyA = Ed25519Keys.generateKeyPair();

        String httpsUriStr = ChiffonUriResolver.buildUri("pack.example.com", null, keyA.getPublic());
        assertTrue(httpsUriStr.startsWith("chiffon://pack.example.com?k="));
        ParsedChiffonUri parsedHttps = ChiffonUriResolver.parseUri(httpsUriStr);
        assertFalse(parsedHttps.signedHttp());
        assertEquals("https", parsedHttps.manifestUrl().getScheme());
        assertNull(parsedHttps.signedHttpOrigin());

        String httpUriStr = ChiffonUriResolver.buildSignedHttpUri("frp-abc.example.com", 23456, null, keyA.getPublic());
        assertTrue(httpUriStr.startsWith("chiffon-http://frp-abc.example.com:23456?k="));
        ParsedChiffonUri parsedHttp = ChiffonUriResolver.parseUri(httpUriStr);
        assertTrue(parsedHttp.signedHttp());
        assertEquals("http", parsedHttp.manifestUrl().getScheme());
        assertEquals("http://frp-abc.example.com:23456/.well-known/chiffon.json", parsedHttp.manifestUrl().toASCIIString());
        assertEquals("http://frp-abc.example.com:23456/.well-known/chiffon.json.sig", parsedHttp.signatureUrl().toASCIIString());
        SignedHttpOrigin origin = parsedHttp.signedHttpOrigin();
        assertNotNull(origin);
        assertEquals("frp-abc.example.com", origin.host());
        assertEquals(23456, origin.port());
        assertFalse(origin.allowPinnedPrivateHost(), "Public FRP domain MUST NOT enable private-host pinning");
    }

    @Test
    void chiffonHttpResolvesLocalSignedBootstrapAndRejectsTamperedSigOrHttpsDowngrade() throws Exception {
        KeyPair keyA = Ed25519Keys.generateKeyPair();
        KeyPair wrongKey = Ed25519Keys.generateKeyPair();

        HttpServer server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        server.setExecutor(Executors.newCachedThreadPool());
        int port = server.getAddress().getPort();

        String bootstrapJson = """
                {
                  "schema_version": 1,
                  "pack_name": "LAN Standalone Pack",
                  "key_id": "maintainer-1",
                  "release_url": "http://127.0.0.1:%d/pack/release.json",
                  "allowed_hosts": ["127.0.0.1", "cdn.modrinth.com"],
                  "allow_signed_http": true,
                  "allow_offline_fallback": true
                }
                """.formatted(port);
        byte[] bootstrapBytes = bootstrapJson.getBytes(StandardCharsets.UTF_8);
        String validSig = Ed25519Signer.signBase64(bootstrapBytes, keyA.getPrivate());
        String badSig = Ed25519Signer.signBase64(bootstrapBytes, wrongKey.getPrivate());

        server.createContext("/.well-known/chiffon.json", ex -> {
            ex.sendResponseHeaders(200, bootstrapBytes.length);
            ex.getResponseBody().write(bootstrapBytes);
            ex.close();
        });
        server.createContext("/.well-known/chiffon.json.sig", ex -> {
            byte[] sigBytes = validSig.getBytes(StandardCharsets.UTF_8);
            ex.sendResponseHeaders(200, sigBytes.length);
            ex.getResponseBody().write(sigBytes);
            ex.close();
        });
        server.createContext("/tampered.json", ex -> {
            ex.sendResponseHeaders(200, bootstrapBytes.length);
            ex.getResponseBody().write(bootstrapBytes);
            ex.close();
        });
        server.createContext("/tampered.json.sig", ex -> {
            byte[] sigBytes = badSig.getBytes(StandardCharsets.UTF_8);
            ex.sendResponseHeaders(200, sigBytes.length);
            ex.getResponseBody().write(sigBytes);
            ex.close();
        });
        server.start();
        try {
            // 1. Strict production resolver succeeds for explicit loopback chiffon-http:// (LAN direct pinning)
            String uri = ChiffonUriResolver.buildSignedHttpUri("127.0.0.1", port, null, keyA.getPublic());
            ChiffonUriResolver resolver = new ChiffonUriResolver(ChiffonUriResolver.ResolveOptions.strictProduction());
            ChiffonUriResolver.ResolvedBootstrap resolved = resolver.resolve(uri);

            assertTrue(resolved.parsedUri().signedHttp());
            assertTrue(resolved.updaterConfig().allowSignedHttp());
            assertTrue(resolved.updaterConfig().isSignedHttpActive());
            assertTrue(resolved.updaterConfig().allowOfflineFallback());
            assertEquals("http://127.0.0.1:" + port + "/pack/release.json",
                    resolved.updaterConfig().releaseUrl().toASCIIString());

            // 2. Red Line 2: Tampered Ed25519 signature over chiffon-http:// MUST be rejected 100%
            String tamperedUri = ChiffonUriResolver.buildSignedHttpUri("127.0.0.1", port, "/tampered.json", keyA.getPublic());
            BootstrapException badSigEx = assertThrows(BootstrapException.class, () -> resolver.resolve(tamperedUri));
            assertEquals(BootstrapErrorCode.INVALID_SIGNATURE, badSigEx.errorCode());

            // 3. Standard chiffon:// (HTTPS) MUST reject a manifest attempting allow_signed_http=true or http:// release_url
            String httpsUri = ChiffonUriResolver.buildUri("127.0.0.1", port, null, keyA.getPublic());
            ChiffonUriResolver localTestHttpsResolver = new ChiffonUriResolver(
                    ChiffonUriResolver.ResolveOptions.forLocalTesting(true)
            );
            BootstrapException downgradeEx = assertThrows(
                    BootstrapException.class,
                    () -> localTestHttpsResolver.resolve(httpsUri)
            );
            assertEquals(BootstrapErrorCode.INSECURE_SCHEME, downgradeEx.errorCode());
        } finally {
            server.stop(0);
        }
    }

    @Test
    void redLine1_onlyBoundPrimaryOriginAllowsHttpWhileThirdPartyLinksStayHttpsOnly() throws Exception {
        KeyPair keyA = Ed25519Keys.generateKeyPair();
        String pubB64 = Ed25519Keys.encodePublicKeyBase64(keyA.getPublic());

        SignedHttpOrigin boundOrigin = SignedHttpOrigin.fromHostAndPort("frp-tunnel.example.com", 23456);
        HostPolicy hostPolicy = new HostPolicy(List.of("frp-tunnel.example.com", "cdn.modrinth.com", "mirror.example.com"));

        // Bound primary (host, port) allows http://
        URI primaryOk = hostPolicy.validateAllowedUrl("http://frp-tunnel.example.com:23456/pack/files/mod.jar", boundOrigin);
        assertEquals("http", primaryOk.getScheme());

        // Third-party host MUST still reject http:// even when in allowed_hosts
        SecurityPolicyException modrinthHttp = assertThrows(
                SecurityPolicyException.class,
                () -> hostPolicy.validateAllowedUrl("http://cdn.modrinth.com/data/abc/mod.jar", boundOrigin)
        );
        assertEquals(SecurityErrorCode.INSECURE_SCHEME, modrinthHttp.getErrorCode());

        // Third-party host over https:// succeeds
        URI modrinthHttps = hostPolicy.validateAllowedUrl("https://cdn.modrinth.com/data/abc/mod.jar", boundOrigin);
        assertEquals("https", modrinthHttps.getScheme());

        // Same host with a DIFFERENT port MUST reject http://
        SecurityPolicyException wrongPort = assertThrows(
                SecurityPolicyException.class,
                () -> hostPolicy.validateAllowedUrl("http://frp-tunnel.example.com:9999/pack/files/mod.jar", boundOrigin)
        );
        assertEquals(SecurityErrorCode.INSECURE_SCHEME, wrongPort.getErrorCode());

        // Third-party mirror over http:// MUST be rejected by UpdaterConfigLoader even when allow_signed_http=true
        Path badMirrorCfg = tempDir.resolve("bad-mirror-config.json");
        Files.writeString(badMirrorCfg, """
                {
                  "config_version": 1,
                  "pack_name": "TunnelPack",
                  "release_url": "http://frp-tunnel.example.com:23456/pack/release.json",
                  "allow_signed_http": true,
                  "trusted_keys": [{ "key_id": "k1", "public_key": "%s" }],
                  "allowed_hosts": ["frp-tunnel.example.com", "mirror.example.com"],
                  "mirrors": [{ "id": "m1", "label": "Bad HTTP Mirror", "base_url": "http://mirror.example.com/pack/" }]
                }
                """.formatted(pubB64), StandardCharsets.UTF_8);
        ConfigValidationException mirrorEx = assertThrows(ConfigValidationException.class, () -> UpdaterConfigLoader.load(badMirrorCfg));
        assertTrue(mirrorEx.getField().contains("mirrors"), "Expected mirror URL rejection, got field=" + mirrorEx.getField());
    }

    @Test
    void redLine2_ed25519SignatureAndSha256RemainStrictlyEnforcedOverSignedHttp() throws Exception {
        KeyPair keyA = Ed25519Keys.generateKeyPair();
        TrustedKey trustedA = TrustedKey.of("k1", keyA.getPublic());

        HttpServer server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        server.setExecutor(Executors.newCachedThreadPool());
        int port = server.getAddress().getPort();
        byte[] goodPayload = "verified-signed-http-mod-bytes".getBytes(StandardCharsets.UTF_8);
        String goodSha256 = HashUtil.sha256Hex(goodPayload);
        byte[] tamperedPayload = "tampered-mitm-bytes".getBytes(StandardCharsets.UTF_8);

        server.createContext("/pack/files/good.jar", ex -> {
            ex.sendResponseHeaders(200, goodPayload.length);
            ex.getResponseBody().write(goodPayload);
            ex.close();
        });
        server.createContext("/pack/files/tampered.jar", ex -> {
            ex.sendResponseHeaders(200, tamperedPayload.length);
            ex.getResponseBody().write(tamperedPayload);
            ex.close();
        });
        server.start();

        try {
            UpdaterConfig cfg = new UpdaterConfig(
                    UpdaterConfig.CURRENT_CONFIG_VERSION,
                    "SignedHttpPack",
                    URI.create("http://127.0.0.1:" + port + "/pack/release.json"),
                    List.of(trustedA),
                    List.of("127.0.0.1"),
                    List.of(),
                    2,
                    false,
                    ThemeConfig.DEFAULT,
                    true,
                    "stable",
                    VerifyConfig.DISABLED,
                    List.of(),
                    BackgroundConfig.EMPTY,
                    BrandingConfig.EMPTY,
                    Optional.empty(),
                    true,
                    false
            );

            // 1. Tampered release.json signature over http:// is 100% blocked
            byte[] releaseBytes = """
                    {
                      "schema_version": 1,
                      "pack_name": "SignedHttpPack",
                      "channel": "stable",
                      "version": "1.0.0",
                      "published": "2026-12-06T00:00:00Z",
                      "key_id": "k1",
                      "pack": {
                        "url": "http://127.0.0.1:%d/pack/pack.toml",
                        "sha256": "%s"
                      }
                    }
                    """.formatted(port, "a".repeat(64)).getBytes(StandardCharsets.UTF_8);
            String validSig = Ed25519Signer.signBase64(releaseBytes, keyA.getPrivate());
            byte[] modifiedReleaseBytes = new String(releaseBytes, StandardCharsets.UTF_8)
                    .replace("1.0.0", "1.0.1")
                    .getBytes(StandardCharsets.UTF_8);

            SignatureChainVerifier verifier = new SignatureChainVerifier();
            assertNotNull(verifier.verifyRelease(releaseBytes, validSig, cfg));
            SignatureChainException sigErr = assertThrows(
                    SignatureChainException.class,
                    () -> verifier.verifyRelease(modifiedReleaseBytes, validSig, cfg)
            );
            assertEquals(SignatureChainException.ErrorCode.SIGNATURE_VERIFICATION_FAILED, sigErr.getErrorCode());

            // 2. File SHA-256 verification over http:// succeeds on valid bytes and blocks tampered bytes
            try (DownloadEngine engine = new DownloadEngine(
                    new DownloadConfig(1, 1024 * 1024, 0, Duration.ofSeconds(5), Duration.ofSeconds(5), Duration.ofMillis(10), 3),
                    cfg.createUrlValidator()
            )) {
                Path goodDest = tempDir.resolve("good.jar");
                engine.downloadAll(List.of(new DownloadRequest(
                        "files/good.jar",
                        URI.create("http://127.0.0.1:" + port + "/pack/files/good.jar"),
                        List.of(),
                        goodDest,
                        HashAlgorithm.SHA256,
                        goodSha256,
                        1024 * 1024
                )), null);
                assertEquals(goodSha256, HashUtil.sha256Hex(Files.readAllBytes(goodDest)));

                Path tamperedDest = tempDir.resolve("tampered.jar");
                DownloadException hashErr = assertThrows(DownloadException.class, () -> engine.downloadAll(List.of(
                        new DownloadRequest(
                                "files/tampered.jar",
                                URI.create("http://127.0.0.1:" + port + "/pack/files/tampered.jar"),
                                List.of(),
                                tamperedDest,
                                HashAlgorithm.SHA256,
                                goodSha256,
                                1024 * 1024
                        )
                ), null));
                assertEquals(DownloadFailureReason.HASH_MISMATCH_POSSIBLE_STALE_CDN, hashErr.reason());
                assertFalse(Files.exists(tamperedDest), "Tampered file must never land at destination");
            }
        } finally {
            server.stop(0);
        }
    }

    @Test
    void redLine3_plaintextAuthAndAuthHeadersHardBlockedOverHttp() throws Exception {
        KeyPair keyA = Ed25519Keys.generateKeyPair();
        TrustedKey trustedA = TrustedKey.of("k1", keyA.getPublic());
        UpdaterConfig cfg = new UpdaterConfig(
                UpdaterConfig.CURRENT_CONFIG_VERSION,
                "SignedHttpPack",
                URI.create("http://127.0.0.1:8765/pack/release.json"),
                List.of(trustedA),
                List.of("127.0.0.1"),
                List.of(),
                2,
                false,
                ThemeConfig.DEFAULT,
                true,
                "stable",
                VerifyConfig.DISABLED,
                List.of(),
                BackgroundConfig.EMPTY,
                BrandingConfig.EMPTY,
                Optional.empty(),
                true,
                false
        );
        UrlValidator validator = cfg.createUrlValidator();
        assertTrue(validator.forbidsPlaintextCredentials());

        // 1. HandshakeDownloadAuthorizer refuses /pack/auth over cleartext http://
        HandshakeDownloadAuthorizer authorizer = new HandshakeDownloadAuthorizer(
                URI.create("http://127.0.0.1:8765/pack/auth"),
                new DownloadAuthDescriptor(true, Map.of("en_us", "Enter passcode")),
                validator,
                Duration.ofSeconds(3)
        );
        DownloadAuthException authEx = assertThrows(
                DownloadAuthException.class,
                () -> authorizer.authorize(List.of("/files/mod.jar"), "secret-passcode")
        );
        assertEquals(DownloadAuthException.ErrorCode.PLAINTEXT_AUTH_FORBIDDEN, authEx.errorCode());

        // 2. DownloadEngine refuses attaching auth headers or query params onto cleartext http:// requests
        DownloadAuthorizer headerInjectingAuthorizer = new DownloadAuthorizer() {
            @Override
            public boolean requiresPasscode() {
                return false;
            }

            @Override
            public AuthorizationGrant authorize(List<String> normalizedRelativePaths, String optionalPasscode) {
                return new AuthorizationGrant(
                        Map.of("/files/mod.jar", new PathAuthMaterial(Map.of(), Map.of("Authorization", "Bearer leak"))),
                        Set.of("Authorization"),
                        Instant.now().plusSeconds(120)
                );
            }
        };
        try (DownloadEngine engine = new DownloadEngine(
                new DownloadConfig(1, 1024 * 1024, 0, Duration.ofSeconds(3), Duration.ofSeconds(3), Duration.ofMillis(10), 3),
                validator,
                headerInjectingAuthorizer,
                PasscodePromptCallback.NO_PROMPT
        )) {
            DownloadException dlEx = assertThrows(DownloadException.class, () -> engine.downloadAll(List.of(
                    new DownloadRequest(
                            "files/mod.jar",
                            URI.create("http://127.0.0.1:8765/pack/files/mod.jar"),
                            List.of(),
                            tempDir.resolve("mod.jar"),
                            HashAlgorithm.SHA256,
                            "a".repeat(64),
                            1024 * 1024,
                            "/files/mod.jar"
                    )
            ), null));
            assertEquals(DownloadFailureReason.HOST_NOT_ALLOWED, dlEx.reason());
        }
    }

    @Test
    void redLine4_httpsToHttpDowngradeBlockedAndSsrfPinningBoundaryEnforced() throws Exception {
        // 1. HTTPS -> HTTP redirect downgrade strictly blocked
        SecurityPolicyException downgrade = assertThrows(
                SecurityPolicyException.class,
                () -> UrlValidator.rejectHttpsToHttpDowngrade(
                        URI.create("https://pack.example.com/release.json"),
                        URI.create("http://pack.example.com/release.json")
                )
        );
        assertEquals(SecurityErrorCode.INSECURE_SCHEME, downgrade.getErrorCode());

        // HTTPS -> HTTPS and HTTP -> HTTPS (upgrade) allowed
        UrlValidator.rejectHttpsToHttpDowngrade(
                URI.create("https://pack.example.com/a"),
                URI.create("https://cdn.example.com/b")
        );
        UrlValidator.rejectHttpsToHttpDowngrade(
                URI.create("http://frp.example.com:23456/a"),
                URI.create("https://cdn.modrinth.com/b")
        );

        // 2. SignedHttpOrigin.allowPinnedPrivateHost strict boundary
        assertTrue(SignedHttpOrigin.fromHostAndPort("127.0.0.1", 8765).allowPinnedPrivateHost());
        assertTrue(SignedHttpOrigin.fromHostAndPort("192.168.1.50", 8765).allowPinnedPrivateHost());
        assertTrue(SignedHttpOrigin.fromHostAndPort("10.0.0.5", 8765).allowPinnedPrivateHost());
        assertTrue(SignedHttpOrigin.fromHostAndPort("[::1]", 8765).allowPinnedPrivateHost());
        assertTrue(SignedHttpOrigin.fromHostAndPort("localhost", 8765).allowPinnedPrivateHost());
        assertTrue(SignedHttpOrigin.fromHostAndPort("mybox.local", 8765).allowPinnedPrivateHost());

        // Public FRP domains MUST ALWAYS have allowPinnedPrivateHost = false, even if caller passes true
        SignedHttpOrigin frpOrigin = new SignedHttpOrigin("frp-cn-1.example.com", 23456, true);
        assertFalse(frpOrigin.allowPinnedPrivateHost(), "Public domain must never bypass SsrfGuard DNS check");

        // 3. DNS rebinding on public FRP domain to loopback / cloud metadata IP is BLOCKED
        SsrfGuard.DnsResolver rebindingDns = host -> new InetAddress[] { InetAddress.getByName("127.0.0.1") };
        BootstrapException rebindBlocked = assertThrows(
                BootstrapException.class,
                () -> SsrfGuard.validateTargetUrl(
                        URI.create("http://frp-cn-1.example.com:23456/pack/release.json"),
                        false,
                        frpOrigin,
                        rebindingDns
                )
        );
        assertEquals(BootstrapErrorCode.SSRF_BLOCKED, rebindBlocked.errorCode());

        // 4. Explicit LAN origin allows ONLY exact pinned (host, port), blocking cross-host/cross-port private redirects
        SignedHttpOrigin lanOrigin = SignedHttpOrigin.fromHostAndPort("192.168.1.50", 8765);
        SsrfGuard.validateTargetUrl(
                URI.create("http://192.168.1.50:8765/pack/release.json"),
                false,
                lanOrigin,
                SsrfGuard.SYSTEM_DNS
        );

        // Cross-host private HTTP is blocked immediately by scheme/origin binding
        BootstrapException crossHostHttp = assertThrows(
                BootstrapException.class,
                () -> SsrfGuard.validateTargetUrl(
                        URI.create("http://192.168.1.99:8765/secret"),
                        false,
                        lanOrigin,
                        SsrfGuard.SYSTEM_DNS
                )
        );
        assertEquals(BootstrapErrorCode.INSECURE_SCHEME, crossHostHttp.errorCode());

        // Even over https://, cross-host and cross-port private targets are blocked by SSRF guard
        BootstrapException crossHostLan = assertThrows(
                BootstrapException.class,
                () -> SsrfGuard.validateTargetUrl(
                        URI.create("https://192.168.1.99:8765/secret"),
                        false,
                        lanOrigin,
                        SsrfGuard.SYSTEM_DNS
                )
        );
        assertEquals(BootstrapErrorCode.SSRF_BLOCKED, crossHostLan.errorCode());

        BootstrapException crossPortLan = assertThrows(
                BootstrapException.class,
                () -> SsrfGuard.validateTargetUrl(
                        URI.create("https://192.168.1.50:8766/api/admin/status"),
                        false,
                        lanOrigin,
                        SsrfGuard.SYSTEM_DNS
                )
        );
        assertEquals(BootstrapErrorCode.SSRF_BLOCKED, crossPortLan.errorCode());
    }

    @Test
    void offlineFallbackPolicyAllowsUnreachableOriginWithValidStateAndBlocksSecurityFailures() {
        LocalState validState = new LocalState(
                LocalState.CURRENT_SCHEMA_VERSION,
                "1.2.3",
                "windows-x64",
                "a".repeat(64),
                "k1",
                Map.of(),
                Optional.empty(),
                Optional.empty(),
                Optional.empty(),
                "source-abc"
        );
        StateLoadResult loaded = new StateLoadResult(validState, StateLoadResult.Status.LOADED, null);
        StateLoadResult missing = new StateLoadResult(LocalState.empty(), StateLoadResult.Status.MISSING, "missing");
        StateLoadResult corrupt = new StateLoadResult(LocalState.empty(), StateLoadResult.Status.CORRUPT, "corrupt");

        // Allowed when allow_offline_fallback=true + valid state + reachability failure
        var dConnect = OfflineFallbackPolicy.evaluate(true, loaded, "source-abc", new ConnectException("refused"), -1);
        assertTrue(dConnect.allowed());
        assertEquals("1.2.3", dConnect.installedVersion());

        var dTimeout = OfflineFallbackPolicy.evaluate(true, loaded, "source-abc", new HttpTimeoutException("timed out"), -1);
        assertTrue(dTimeout.allowed());

        var dDns = OfflineFallbackPolicy.evaluate(true, loaded, "source-abc", new UnknownHostException("nxdomain"), -1);
        assertTrue(dDns.allowed());

        var dHandshakeTimeout = OfflineFallbackPolicy.evaluate(
                true,
                loaded,
                "source-abc",
                new HandshakeVerificationException(HandshakeVerificationException.ErrorCode.TIMEOUT_OR_UNREACHABLE, "timeout"),
                -1
        );
        assertTrue(dHandshakeTimeout.allowed());

        // Denied when flag is false
        assertFalse(OfflineFallbackPolicy.evaluate(false, loaded, "source-abc", new ConnectException("refused"), -1).allowed());

        // Denied when no valid local state
        assertFalse(OfflineFallbackPolicy.evaluate(true, missing, "source-abc", new ConnectException("refused"), -1).allowed());
        assertFalse(OfflineFallbackPolicy.evaluate(true, corrupt, "source-abc", new ConnectException("refused"), -1).allowed());

        // Denied when source_id mismatches
        assertFalse(OfflineFallbackPolicy.evaluate(true, loaded, "different-source", new ConnectException("refused"), -1).allowed());

        // Denied on signature failure, hash mismatch, security policy violation, or explicit HTTP rejection
        assertFalse(OfflineFallbackPolicy.evaluate(
                true, loaded, "source-abc",
                new SignatureChainException(
                        SignatureChainException.ChainStage.RELEASE_MANIFEST,
                        SignatureChainException.ErrorCode.SIGNATURE_VERIFICATION_FAILED,
                        "bad sig"
                ), -1
        ).allowed());
        assertFalse(OfflineFallbackPolicy.evaluate(
                true, loaded, "source-abc",
                new DownloadException(DownloadFailureReason.HASH_MISMATCH_POSSIBLE_STALE_CDN, "hash mismatch", List.of(), 200, "a", "b", 10L, null, null),
                -1
        ).allowed());
        assertFalse(OfflineFallbackPolicy.evaluate(
                true, loaded, "source-abc",
                new SecurityPolicyException(SecurityErrorCode.INSECURE_SCHEME, "http://example.com", "downgrade"),
                -1
        ).allowed());
        assertFalse(OfflineFallbackPolicy.evaluate(
                true, loaded, "source-abc",
                new HandshakeVerificationException(HandshakeVerificationException.ErrorCode.VERSION_MISMATCH, "forced block"),
                -1
        ).allowed());
        assertFalse(OfflineFallbackPolicy.evaluate(
                true, loaded, "source-abc",
                new ConnectException("wrapped"),
                503
        ).allowed());
    }
}
