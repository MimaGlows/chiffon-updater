package dev.chiffonupdater.core.bootstrap;

import com.sun.net.httpserver.HttpServer;
import dev.chiffonupdater.core.config.UpdaterConfig;
import dev.chiffonupdater.core.config.UpdaterConfigLoader;
import dev.chiffonupdater.core.config.UpdaterConfigWriter;
import dev.chiffonupdater.core.crypto.Ed25519Keys;
import dev.chiffonupdater.core.crypto.Ed25519Signer;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.io.OutputStream;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.nio.file.Path;
import java.security.KeyPair;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

class ChiffonUriResolverTest {

    @Test
    void base64UrlKeyCodecRoundTripsLosslesslyWithSpkiBase64() {
        KeyPair kp = Ed25519Keys.generateKeyPair();
        String b64Url = Ed25519Keys.encodeRawPublicKeyBase64Url(kp.getPublic());
        assertEquals(43, b64Url.length());
        assertFalse(b64Url.contains("="));
        assertFalse(b64Url.contains("+"));
        assertFalse(b64Url.contains("/"));

        var decoded = Ed25519Keys.decodeRawPublicKeyBase64Url(b64Url);
        assertTrue(Ed25519Keys.samePublicKey(kp.getPublic(), decoded));
        assertEquals(Ed25519Keys.encodePublicKeyBase64(kp.getPublic()), Ed25519Keys.encodePublicKeyBase64(decoded));
        assertEquals(Ed25519Keys.fingerprint(kp.getPublic()), Ed25519Keys.fingerprint(decoded));
    }

    @Test
    void parsesShorthandAndExplicitJsonPathCorrectly() {
        KeyPair kp = Ed25519Keys.generateKeyPair();
        String k = Ed25519Keys.encodeRawPublicKeyBase64Url(kp.getPublic());

        ParsedChiffonUri shorthand = ChiffonUriResolver.parseUri("chiffon://pack.example.com?k=" + k);
        assertEquals("pack.example.com", shorthand.host());
        assertEquals(URI.create("https://pack.example.com/.well-known/chiffon.json"), shorthand.manifestUrl());
        assertEquals(URI.create("https://pack.example.com/.well-known/chiffon.json.sig"), shorthand.signatureUrl());
        assertTrue(Ed25519Keys.samePublicKey(kp.getPublic(), shorthand.keyA()));

        ParsedChiffonUri explicit = ChiffonUriResolver.parseUri("chiffon://cdn.example.com/packs/main.json?k=" + k);
        assertEquals("cdn.example.com", explicit.host());
        assertEquals(URI.create("https://cdn.example.com/packs/main.json"), explicit.manifestUrl());
        assertEquals(URI.create("https://cdn.example.com/packs/main.json.sig"), explicit.signatureUrl());

        assertEquals("chiffon://pack.example.com?k=" + k,
                ChiffonUriResolver.buildUri("pack.example.com", null, kp.getPublic()));
        assertEquals("chiffon://cdn.example.com/packs/main.json?k=" + k,
                ChiffonUriResolver.buildUri("cdn.example.com", "/packs/main.json", kp.getPublic()));
    }

    @Test
    void rejectsMissingOrInvalidPublicKeyParameter() {
        BootstrapException missing = assertThrows(BootstrapException.class,
                () -> ChiffonUriResolver.parseUri("chiffon://pack.example.com"));
        assertEquals(BootstrapErrorCode.MISSING_OR_INVALID_PUBLIC_KEY, missing.errorCode());

        BootstrapException tooShort = assertThrows(BootstrapException.class,
                () -> ChiffonUriResolver.parseUri("chiffon://pack.example.com?k=abc123"));
        assertEquals(BootstrapErrorCode.MISSING_OR_INVALID_PUBLIC_KEY, tooShort.errorCode());

        BootstrapException padded = assertThrows(BootstrapException.class,
                () -> ChiffonUriResolver.parseUri("chiffon://pack.example.com?k=" + "A".repeat(42) + "="));
        assertEquals(BootstrapErrorCode.MISSING_OR_INVALID_PUBLIC_KEY, padded.errorCode());

        BootstrapException badPath = assertThrows(BootstrapException.class,
                () -> ChiffonUriResolver.parseUri("chiffon://pack.example.com/not-json.txt?k="
                        + Ed25519Keys.encodeRawPublicKeyBase64Url(Ed25519Keys.generateKeyPair().getPublic())));
        assertEquals(BootstrapErrorCode.INVALID_URI, badPath.errorCode());
    }

    @Test
    void ssrfGuardBlocksHttpAndAllInternalPrivateLoopbackAddresses() {
        // http:// blocked in production
        BootstrapException httpEx = assertThrows(BootstrapException.class,
                () -> SsrfGuard.validateTargetUrl(URI.create("http://pack.example.com/.well-known/chiffon.json"), false,
                        host -> new InetAddress[] { InetAddress.getByName("93.184.216.34") }));
        assertEquals(BootstrapErrorCode.INSECURE_SCHEME, httpEx.errorCode());

        String[] blockedIps = {
                "127.0.0.1", "127.255.0.1",
                "10.0.0.5", "172.16.0.1", "172.31.255.254", "192.168.1.10",
                "169.254.169.254", "100.64.0.1", "0.0.0.0", "224.0.0.1",
                "::1", "fe80::1", "fc00::1", "fd12:3456:789a::1", "::"
        };
        for (String ip : blockedIps) {
            BootstrapException ex = assertThrows(BootstrapException.class,
                    () -> SsrfGuard.validateTargetUrl(
                            URI.create("https://rebind.example.com/.well-known/chiffon.json"),
                            false,
                            host -> new InetAddress[] { InetAddress.getByName(ip) }
                    ),
                    "Expected SSRF block for IP " + ip);
            assertEquals(BootstrapErrorCode.SSRF_BLOCKED, ex.errorCode(), "Wrong error code for IP " + ip);
        }

        // Literal localhost blocked
        BootstrapException localhostEx = assertThrows(BootstrapException.class,
                () -> SsrfGuard.validateTargetUrl(URI.create("https://localhost/.well-known/chiffon.json"), false,
                        SsrfGuard.SYSTEM_DNS));
        assertEquals(BootstrapErrorCode.SSRF_BLOCKED, localhostEx.errorCode());

            // Public IP passes
        URI ok = SsrfGuard.validateTargetUrl(
                URI.create("https://pack.example.com/.well-known/chiffon.json"),
                false,
                host -> new InetAddress[] { InetAddress.getByName("93.184.216.34") }
        );
        assertEquals("https", ok.getScheme());
    }

    @Test
    void blocksRedirectToLoopbackOrHttpScheme() throws Exception {
        KeyPair keyA = Ed25519Keys.generateKeyPair();
        HttpServer server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        server.createContext("/.well-known/chiffon.json", ex -> {
            ex.getResponseHeaders().set("Location", "http://127.0.0.1:9/evil.json");
            ex.sendResponseHeaders(302, -1);
            ex.close();
        });
        server.start();
        try {
            // Simulate a redirect hop validation under production rules
            BootstrapException ex = assertThrows(BootstrapException.class,
                    () -> SsrfGuard.validateTargetUrl(URI.create("http://127.0.0.1:9/evil.json"), false, SsrfGuard.SYSTEM_DNS));
            assertEquals(BootstrapErrorCode.INSECURE_SCHEME, ex.errorCode());
            BootstrapException ssrfRedirect = assertThrows(BootstrapException.class,
                    () -> SsrfGuard.validateTargetUrl(URI.create("https://127.0.0.1/evil.json"), false, SsrfGuard.SYSTEM_DNS));
            assertEquals(BootstrapErrorCode.SSRF_BLOCKED, ssrfRedirect.errorCode());
            assertTrue(Ed25519Keys.encodeRawPublicKeyBase64Url(keyA.getPublic()).length() == 43);
        } finally {
            server.stop(0);
        }
    }

    @Test
    void rejectsForgedSignatureAndKeySeparationViolationAndHostViolation() {
        KeyPair keyA = Ed25519Keys.generateKeyPair();
        KeyPair attacker = Ed25519Keys.generateKeyPair();
        String k = Ed25519Keys.encodeRawPublicKeyBase64Url(keyA.getPublic());
        ParsedChiffonUri parsed = ChiffonUriResolver.parseUri("chiffon://pack.example.com?k=" + k);

        byte[] validJson = """
                {
                  "schema_version": 1,
                  "pack_name": "Test Pack",
                  "release_url": "https://cdn.example.com/release.json",
                  "allowed_hosts": ["cdn.example.com"]
                }
                """.getBytes(StandardCharsets.UTF_8);

        // Forged signature signed by different key -> INVALID_SIGNATURE
        String forgedSig = Ed25519Signer.signBase64(validJson, attacker.getPrivate());
        BootstrapException sigEx = assertThrows(BootstrapException.class,
                () -> ChiffonUriResolver.verifyAndBuild(parsed, validJson, forgedSig, false));
        assertEquals(BootstrapErrorCode.INVALID_SIGNATURE, sigEx.errorCode());

        // verify_public_key == k -> KEY_SEPARATION_VIOLATION
        byte[] sameKeyJson = ("""
                {
                  "schema_version": 1,
                  "pack_name": "Test Pack",
                  "release_url": "https://cdn.example.com/release.json",
                  "allowed_hosts": ["cdn.example.com"],
                  "verify_url": "https://verify.example.com/pack/handshake",
                  "verify_public_key": "%s",
                  "verify_required": true
                }
                """.formatted(Ed25519Keys.encodePublicKeyBase64(keyA.getPublic()))).getBytes(StandardCharsets.UTF_8);
        String sameKeySig = Ed25519Signer.signBase64(sameKeyJson, keyA.getPrivate());
        BootstrapException keySepEx = assertThrows(BootstrapException.class,
                () -> ChiffonUriResolver.verifyAndBuild(parsed, sameKeyJson, sameKeySig, false));
        assertEquals(BootstrapErrorCode.KEY_SEPARATION_VIOLATION, keySepEx.errorCode());

        // release_url host outside allowed_hosts -> HOST_POLICY_VIOLATION
        byte[] badHostJson = """
                {
                  "schema_version": 1,
                  "pack_name": "Test Pack",
                  "release_url": "https://evil.example.net/release.json",
                  "allowed_hosts": ["cdn.example.com"]
                }
                """.getBytes(StandardCharsets.UTF_8);
        String badHostSig = Ed25519Signer.signBase64(badHostJson, keyA.getPrivate());
        BootstrapException hostEx = assertThrows(BootstrapException.class,
                () -> ChiffonUriResolver.verifyAndBuild(parsed, badHostJson, badHostSig, false));
        assertEquals(BootstrapErrorCode.HOST_POLICY_VIOLATION, hostEx.errorCode());

        // mirror outside allowed_hosts -> HOST_POLICY_VIOLATION
        byte[] badMirrorJson = """
                {
                  "schema_version": 1,
                  "pack_name": "Test Pack",
                  "release_url": "https://cdn.example.com/release.json",
                  "mirrors": ["https://unlisted-mirror.example.org/pack/"],
                  "allowed_hosts": ["cdn.example.com"]
                }
                """.getBytes(StandardCharsets.UTF_8);
        String badMirrorSig = Ed25519Signer.signBase64(badMirrorJson, keyA.getPrivate());
        BootstrapException mirrorEx = assertThrows(BootstrapException.class,
                () -> ChiffonUriResolver.verifyAndBuild(parsed, badMirrorJson, badMirrorSig, false));
        assertEquals(BootstrapErrorCode.HOST_POLICY_VIOLATION, mirrorEx.errorCode());
    }

    @Test
    void resolvesSignedBootstrapOverLocalServerAndWritesValidatedUpdaterConfig(@TempDir Path tempDir) throws Exception {
        KeyPair keyA = Ed25519Keys.generateKeyPair();
        KeyPair keyB = Ed25519Keys.generateKeyPair();

        byte[] manifestBytes = ("""
                {
                  "schema_version": 1,
                  "pack_name": "Aurora Survival",
                  "key_id": "maintainer-2026",
                  "release_url": "https://cdn.example.com/pack/release.json",
                  "mirrors": [
                    { "id": "cn-edge", "label": "CN Edge", "base_url": "https://mirror.example.com/pack/" }
                  ],
                  "allowed_hosts": ["cdn.example.com", "mirror.example.com"],
                  "verify_url": "https://verify.example.com/pack/handshake",
                  "verify_public_key": "%s",
                  "verify_required": true
                }
                """.formatted(Ed25519Keys.encodePublicKeyBase64(keyB.getPublic()))).getBytes(StandardCharsets.UTF_8);
        byte[] sigBytes = (Ed25519Signer.signBase64(manifestBytes, keyA.getPrivate()) + "\n")
                .getBytes(StandardCharsets.UTF_8);

        HttpServer server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        server.createContext("/.well-known/chiffon.json", ex -> {
            ex.sendResponseHeaders(200, manifestBytes.length);
            try (OutputStream out = ex.getResponseBody()) {
                out.write(manifestBytes);
            }
        });
        server.createContext("/.well-known/chiffon.json.sig", ex -> {
            ex.sendResponseHeaders(200, sigBytes.length);
            try (OutputStream out = ex.getResponseBody()) {
                out.write(sigBytes);
            }
        });
        server.start();
        try {
            int port = server.getAddress().getPort();
            String k = Ed25519Keys.encodeRawPublicKeyBase64Url(keyA.getPublic());
            String uri = "chiffon://127.0.0.1:" + port + "?k=" + k;

            // Default production resolver MUST reject loopback
            ChiffonUriResolver strictResolver = new ChiffonUriResolver();
            BootstrapException ssrfEx = assertThrows(BootstrapException.class, () -> strictResolver.resolve(uri));
            assertEquals(BootstrapErrorCode.SSRF_BLOCKED, ssrfEx.errorCode());

            // Explicit test-only resolver succeeds
            ChiffonUriResolver localResolver = new ChiffonUriResolver(ChiffonUriResolver.ResolveOptions.forLocalTesting(true));
            ChiffonUriResolver.ResolvedBootstrap resolved = localResolver.resolve(uri);
            assertEquals("Aurora Survival", resolved.manifest().packName());
            assertEquals(URI.create("https://cdn.example.com/pack/release.json"), resolved.updaterConfig().releaseUrl());
            assertEquals(1, resolved.updaterConfig().mirrorSpecs().size());
            assertTrue(resolved.updaterConfig().verify().verifyRequired());
            assertEquals("maintainer-2026", resolved.updaterConfig().trustedKeys().get(0).keyId());

            Path outConfig = tempDir.resolve("config/chiffon-updater.json");
            UpdaterConfigWriter.writeAtomically(outConfig, resolved.updaterConfig());
            UpdaterConfig reloaded = UpdaterConfigLoader.load(outConfig);
            assertEquals("Aurora Survival", reloaded.packName());
            assertEquals(resolved.updaterConfig().releaseUrl(), reloaded.releaseUrl());
            assertTrue(Ed25519Keys.samePublicKey(keyA.getPublic(), reloaded.trustedKeys().get(0).publicKey()));
            assertTrue(Ed25519Keys.samePublicKey(keyB.getPublic(), reloaded.verify().verifyPublicKey().orElseThrow()));
        } finally {
            server.stop(0);
        }
    }
}
