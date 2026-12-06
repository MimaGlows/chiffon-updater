package dev.chiffonupdater.server;

import dev.chiffonupdater.core.crypto.Ed25519Keys;
import dev.chiffonupdater.core.crypto.Ed25519Verifier;
import dev.chiffonupdater.core.crypto.EncryptedKeyStore;
import dev.chiffonupdater.core.crypto.HashUtil;
import dev.chiffonupdater.core.crypto.TrustedKey;
import dev.chiffonupdater.core.json.JsonValue;
import dev.chiffonupdater.core.json.StrictJsonParser;
import dev.chiffonupdater.server.cdn.CdnSignerConfig;
import dev.chiffonupdater.server.cdn.CdnSignerFactory;
import org.junit.jupiter.api.Assumptions;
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
import java.time.Duration;
import java.util.Arrays;
import java.util.List;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * Unit and integration tests for v0.2.0 M1 {@code standalone} single-port server,
 * {@link StaticPackHttpHandler}, directory overlap hard blocks, and {@code production} Key A isolation.
 */
class StandaloneServerAndStaticPackTest {
    private final HttpClient http = HttpClient.newBuilder()
            .connectTimeout(Duration.ofSeconds(5))
            .followRedirects(HttpClient.Redirect.NEVER)
            .build();

    @TempDir
    Path tempDir;

    @Test
    void standaloneServerServesStaticPackWithRangeCacheControlAndBlocksAdminAndPlaintextAuthOnBusinessPort() throws Exception {
        Path dataDir = tempDir.resolve("data");
        Path staticDir = tempDir.resolve("static-pack");
        Path keyStorePath = dataDir.resolve("key-a.enc.json");
        Files.createDirectories(dataDir);
        Files.createDirectories(staticDir.resolve("files"));
        Files.createDirectories(staticDir.resolve("mods"));
        Files.createDirectories(staticDir.resolve("runtimes"));
        Files.createDirectories(staticDir.resolve(".well-known"));

        char[] keyPassword = "StandaloneKeyPassword1!".toCharArray();
        EncryptedKeyStore.KeyStoreMetadata keyAMeta = EncryptedKeyStore.generateAndSave(
                keyStorePath,
                "standalone-1",
                keyPassword,
                EncryptedKeyStore.MIN_PBKDF2_ITERATIONS
        );
        TrustedKey trustedA = keyAMeta.toTrustedKey();

        // Populate static pack files
        byte[] releaseBytes = "{\"schema_version\":1,\"version\":\"0.2.0-alpha.1\"}".getBytes(StandardCharsets.UTF_8);
        Files.write(staticDir.resolve("release.json"), releaseBytes);
        Files.writeString(staticDir.resolve("release.json.sig"), "dummy-sig", StandardCharsets.UTF_8);
        Files.writeString(staticDir.resolve("pack.toml"), "name = \"Standalone\"\n", StandardCharsets.UTF_8);
        Files.writeString(staticDir.resolve("index-v1.toml"), "hash-format = \"sha256\"\n", StandardCharsets.UTF_8);
        Files.writeString(staticDir.resolve("notes.txt"), "mutable-note", StandardCharsets.UTF_8);
        Files.writeString(staticDir.resolve("files/mod.jar"), "jar-bytes", StandardCharsets.UTF_8);
        Files.writeString(staticDir.resolve("mods/extra.jar"), "extra-jar", StandardCharsets.UTF_8);
        Files.writeString(staticDir.resolve(".well-known/chiffon.json"), "{\"schema_version\":1}", StandardCharsets.UTF_8);
        Files.writeString(staticDir.resolve(".well-known/chiffon.json.sig"), "wk-sig", StandardCharsets.UTF_8);

        // Sensitive files placed in static dir must still be blocked by StaticPackHttpHandler
        Files.writeString(staticDir.resolve("key-a.enc.json"), "{\"secret\":true}", StandardCharsets.UTF_8);
        Files.writeString(staticDir.resolve(".env"), "TOKEN=leak", StandardCharsets.UTF_8);
        Files.writeString(tempDir.resolve("outside-secret.txt"), "DO_NOT_LEAK", StandardCharsets.UTF_8);

        // 300 KB deterministic binary payload for streaming & HTTP Range tests
        byte[] largePayload = new byte[300 * 1024];
        for (int i = 0; i < largePayload.length; i++) {
            largePayload[i] = (byte) ((i * 31 + 17) & 0xFF);
        }
        String largeSha256 = HashUtil.sha256Hex(largePayload);
        Files.write(staticDir.resolve("runtimes/large.bin"), largePayload);

        ServerConfig cfg = ServerConfig.builder(dataDir, List.of(trustedA))
                .mode(ServerMode.STANDALONE)
                .bindHost("127.0.0.1")
                .port(0)
                .staticPackDir(staticDir)
                .publicBaseUrl(URI.create("http://frp-test.example:23456"))
                .keyAStorePath(keyStorePath)
                .adminUiEnabled(true)
                .adminBindHost("127.0.0.1")
                .adminBindPort(0)
                .build();

        assertEquals(URI.create("http://frp-test.example:23456/pack"), cfg.effectivePackBaseUrl().orElseThrow());
        assertTrue(cfg.effectiveBootstrapUri(keyAMeta.publicKey()).orElseThrow()
                .startsWith("chiffon-http://frp-test.example:23456?k="));

        ByteArrayOutputStream bootBuf = new ByteArrayOutputStream();
        try (HandshakeServer server = new HandshakeServer(cfg, CdnSignerFactory.create(CdnSignerConfig.none()),
                Clock.systemUTC(), new PrintStream(bootBuf, true, StandardCharsets.UTF_8))) {
            server.start();
            URI biz = URI.create("http://127.0.0.1:" + server.port());

            // 1. /pack/status returns standalone JSON metadata
            HttpResponse<String> statusResp = http.send(
                    HttpRequest.newBuilder(biz.resolve("/pack/status")).GET().build(),
                    HttpResponse.BodyHandlers.ofString()
            );
            assertEquals(200, statusResp.statusCode());
            JsonValue.JsonObject statusObj = StrictJsonParser.parseObject(statusResp.body());
            assertEquals("standalone", ((JsonValue.JsonString) statusObj.get("mode")).value());
            assertTrue(((JsonValue.JsonBoolean) statusObj.get("static_pack_enabled")).value());

            // 2. /.well-known/chiffon.json(.sig) served read-only from static_pack_dir/.well-known/ with no-cache
            HttpResponse<String> wkResp = http.send(
                    HttpRequest.newBuilder(biz.resolve("/.well-known/chiffon.json")).GET().build(),
                    HttpResponse.BodyHandlers.ofString()
            );
            assertEquals(200, wkResp.statusCode());
            assertEquals("{\"schema_version\":1}", wkResp.body());
            assertEquals(StaticPackHttpHandler.CACHE_CONTROL_NO_STORE, wkResp.headers().firstValue("Cache-Control").orElse(""));

            HttpResponse<String> wkSigResp = http.send(
                    HttpRequest.newBuilder(biz.resolve("/.well-known/chiffon.json.sig")).GET().build(),
                    HttpResponse.BodyHandlers.ofString()
            );
            assertEquals(200, wkSigResp.statusCode());
            assertEquals("wk-sig", wkSigResp.body());

            // 3. Two-tier Cache-Control headers
            for (String noStorePath : List.of("/pack/release.json", "/pack/release.json.sig", "/pack/pack.toml", "/pack/notes.txt")) {
                HttpResponse<byte[]> r = http.send(
                        HttpRequest.newBuilder(biz.resolve(noStorePath)).GET().build(),
                        HttpResponse.BodyHandlers.ofByteArray()
                );
                assertEquals(200, r.statusCode(), noStorePath);
                assertEquals(StaticPackHttpHandler.CACHE_CONTROL_NO_STORE, r.headers().firstValue("Cache-Control").orElse(""), noStorePath);
                assertEquals("nosniff", r.headers().firstValue("X-Content-Type-Options").orElse(""), noStorePath);
                assertTrue(r.headers().firstValue("ETag").isPresent(), noStorePath);
                assertTrue(r.headers().firstValue("Last-Modified").isPresent(), noStorePath);
            }
            for (String immutablePath : List.of("/pack/index-v1.toml", "/pack/files/mod.jar", "/pack/mods/extra.jar", "/pack/runtimes/large.bin")) {
                HttpResponse<byte[]> r = http.send(
                        HttpRequest.newBuilder(biz.resolve(immutablePath))
                                .method("HEAD", HttpRequest.BodyPublishers.noBody())
                                .build(),
                        HttpResponse.BodyHandlers.ofByteArray()
                );
                assertEquals(200, r.statusCode(), "HEAD " + immutablePath);
                assertEquals(0, r.body().length, "HEAD must not send body: " + immutablePath);
                assertTrue(Long.parseLong(r.headers().firstValue("Content-Length").orElse("-1")) > 0,
                        "HEAD must expose Content-Length: " + immutablePath);
                assertEquals(StaticPackHttpHandler.CACHE_CONTROL_IMMUTABLE, r.headers().firstValue("Cache-Control").orElse(""), immutablePath);
                assertEquals("bytes", r.headers().firstValue("Accept-Ranges").orElse(""), immutablePath);
            }

            // 4. Streaming full download + HTTP Range (single-range, suffix, open-ended, multi-range fallback, 416)
            HttpResponse<byte[]> fullLarge = http.send(
                    HttpRequest.newBuilder(biz.resolve("/pack/runtimes/large.bin")).GET().build(),
                    HttpResponse.BodyHandlers.ofByteArray()
            );
            assertEquals(200, fullLarge.statusCode());
            assertEquals(largeSha256, HashUtil.sha256Hex(fullLarge.body()));

            HttpResponse<byte[]> rangeSlice = http.send(
                    HttpRequest.newBuilder(biz.resolve("/pack/runtimes/large.bin"))
                            .header("Range", "bytes=1000-1999")
                            .GET()
                            .build(),
                    HttpResponse.BodyHandlers.ofByteArray()
            );
            assertEquals(206, rangeSlice.statusCode());
            assertEquals("bytes 1000-1999/" + largePayload.length, rangeSlice.headers().firstValue("Content-Range").orElse(""));
            assertArrayEquals(Arrays.copyOfRange(largePayload, 1000, 2000), rangeSlice.body());

            HttpResponse<byte[]> suffixSlice = http.send(
                    HttpRequest.newBuilder(biz.resolve("/pack/runtimes/large.bin"))
                            .header("Range", "bytes=-64")
                            .GET()
                            .build(),
                    HttpResponse.BodyHandlers.ofByteArray()
            );
            assertEquals(206, suffixSlice.statusCode());
            assertArrayEquals(Arrays.copyOfRange(largePayload, largePayload.length - 64, largePayload.length), suffixSlice.body());

            HttpResponse<byte[]> multiRange = http.send(
                    HttpRequest.newBuilder(biz.resolve("/pack/runtimes/large.bin"))
                            .header("Range", "bytes=0-15,32-47")
                            .GET()
                            .build(),
                    HttpResponse.BodyHandlers.ofByteArray()
            );
            assertEquals(200, multiRange.statusCode(), "Multi-range must fall back to full 200 OK per RFC 9110");
            assertEquals(largePayload.length, multiRange.body().length);

            HttpResponse<byte[]> outOfBoundsRange = http.send(
                    HttpRequest.newBuilder(biz.resolve("/pack/runtimes/large.bin"))
                            .header("Range", "bytes=9999999-")
                            .GET()
                            .build(),
                    HttpResponse.BodyHandlers.ofByteArray()
            );
            assertEquals(416, outOfBoundsRange.statusCode());
            assertEquals("bytes */" + largePayload.length, outOfBoundsRange.headers().firstValue("Content-Range").orElse(""));

            // 5. Method restriction, directory traversal, encoded traversal, and sensitive file blocking
            HttpResponse<String> postStatic = http.send(
                    HttpRequest.newBuilder(biz.resolve("/pack/release.json"))
                            .POST(HttpRequest.BodyPublishers.ofString("{}"))
                            .build(),
                    HttpResponse.BodyHandlers.ofString()
            );
            assertEquals(405, postStatic.statusCode());

            for (String attackPath : List.of(
                    "/pack/%2e%2e/outside-secret.txt",
                    "/pack/files/%2e%2e/%2e%2e/outside-secret.txt",
                    "/pack/files%2f..%2f..%2foutside-secret.txt",
                    "/pack/key-a.enc.json",
                    "/pack/.env"
            )) {
                HttpResponse<String> r = http.send(
                        HttpRequest.newBuilder(URI.create("http://127.0.0.1:" + server.port() + attackPath)).GET().build(),
                        HttpResponse.BodyHandlers.ofString()
                );
                assertTrue(r.statusCode() == 400 || r.statusCode() == 403 || r.statusCode() == 404,
                        "Expected 400/403/404 for " + attackPath + " but got " + r.statusCode());
                assertFalse(r.body().contains("DO_NOT_LEAK"), "Leaked outside file for " + attackPath);
            }

            // 6. Business port MUST reject all /api/* and /admin.html routes with 403 in standalone mode
            for (String adminRoute : List.of("/api/publish", "/api/release", "/api/notice", "/api/auth-config", "/api/admin/status", "/admin.html")) {
                HttpResponse<String> r = http.send(
                        HttpRequest.newBuilder(biz.resolve(adminRoute)).GET().build(),
                        HttpResponse.BodyHandlers.ofString()
                );
                assertEquals(403, r.statusCode(), "Business port must block " + adminRoute + " in standalone mode");
            }

            // 7. Plaintext standalone mode hard-blocks /pack/auth and updateDownloadAuth(required=true)
            HttpResponse<String> authResp = http.send(
                    HttpRequest.newBuilder(biz.resolve("/pack/auth"))
                            .POST(HttpRequest.BodyPublishers.ofString("{\"paths\":[\"/files/mod.jar\"],\"passcode\":\"abc\"}"))
                            .build(),
                    HttpResponse.BodyHandlers.ofString()
            );
            assertEquals(403, authResp.statusCode());
            assertTrue(authResp.body().contains("plaintext_auth_forbidden"));

            assertThrows(
                    IllegalArgumentException.class,
                    () -> server.updateDownloadAuth(new DownloadAuthUpdate(true, "pw123", Map.of()))
            );

            // 8. Standalone Key A unlock, Ed25519 sign, verify, and lock lifecycle
            assertFalse(server.isStandaloneKeyAUnlocked());
            server.unlockStandaloneKeyA(keyPassword);
            assertTrue(server.isStandaloneKeyAUnlocked());

            String sig = server.signWithStandaloneKeyABase64(releaseBytes);
            assertTrue(Ed25519Verifier.verifyBase64(releaseBytes, sig, keyAMeta.publicKey()));

            server.lockStandaloneKeyA();
            assertFalse(server.isStandaloneKeyAUnlocked());
            assertThrows(IllegalStateException.class, () -> server.signWithStandaloneKeyABase64(releaseBytes));
        }
    }

    @Test
    void staticPackHandlerBlocksSymlinksPointingOutsideStaticDir() throws Exception {
        Path dataDir = tempDir.resolve("sym-data");
        Path staticDir = tempDir.resolve("sym-static");
        Files.createDirectories(dataDir);
        Files.createDirectories(staticDir);
        Path outsideSecret = tempDir.resolve("secret-target.txt");
        Files.writeString(outsideSecret, "SYMLINK_SECRET", StandardCharsets.UTF_8);

        Path symlinkPath = staticDir.resolve("evil-link.txt");
        try {
            Files.createSymbolicLink(symlinkPath, outsideSecret);
        } catch (Exception e) {
            Assumptions.assumeTrue(false, "OS environment does not permit creating symlinks without privilege: " + e.getMessage());
            return;
        }

        KeyPair keyA = Ed25519Keys.generateKeyPair();
        ServerConfig cfg = ServerConfig.builder(dataDir, List.of(TrustedKey.of("k1", keyA.getPublic())))
                .mode(ServerMode.STANDALONE)
                .bindHost("127.0.0.1")
                .port(0)
                .staticPackDir(staticDir)
                .build();

        try (HandshakeServer server = new HandshakeServer(cfg, CdnSignerFactory.create(CdnSignerConfig.none()),
                Clock.systemUTC(), new PrintStream(new ByteArrayOutputStream()))) {
            server.start();
            HttpResponse<String> resp = http.send(
                    HttpRequest.newBuilder(URI.create("http://127.0.0.1:" + server.port() + "/pack/evil-link.txt")).GET().build(),
                    HttpResponse.BodyHandlers.ofString()
            );
            assertEquals(403, resp.statusCode(), "Symbolic link inside static_pack_dir must be rejected with 403");
            assertFalse(resp.body().contains("SYMLINK_SECRET"));
        }
    }

    @Test
    void directoryOverlapAndNonLoopbackAdminBindAreHardBlocked() {
        KeyPair keyA = Ed25519Keys.generateKeyPair();
        List<TrustedKey> keys = List.of(TrustedKey.of("k1", keyA.getPublic()));
        Path dataDir = tempDir.resolve("overlap-data");
        Path staticDir = tempDir.resolve("overlap-static");

        // 1. static_pack_dir == data_dir
        assertThrows(IllegalArgumentException.class, () -> ServerConfig.builder(dataDir, keys)
                .mode(ServerMode.STANDALONE)
                .staticPackDir(dataDir)
                .build());

        // 2. static_pack_dir inside data_dir
        assertThrows(IllegalArgumentException.class, () -> ServerConfig.builder(dataDir, keys)
                .mode(ServerMode.STANDALONE)
                .staticPackDir(dataDir.resolve("pack"))
                .build());

        // 3. data_dir inside static_pack_dir
        assertThrows(IllegalArgumentException.class, () -> ServerConfig.builder(staticDir.resolve("data"), keys)
                .mode(ServerMode.STANDALONE)
                .staticPackDir(staticDir)
                .build());

        // 4. key_a_store_path inside static_pack_dir
        assertThrows(IllegalArgumentException.class, () -> ServerConfig.builder(dataDir, keys)
                .mode(ServerMode.STANDALONE)
                .staticPackDir(staticDir)
                .keyAStorePath(staticDir.resolve("key-a.enc.json"))
                .build());

        // 5. Standalone mode forbids non-loopback admin_bind_host
        assertThrows(IllegalArgumentException.class, () -> ServerConfig.builder(dataDir, keys)
                .mode(ServerMode.STANDALONE)
                .staticPackDir(staticDir)
                .adminUiEnabled(true)
                .adminBindHost("0.0.0.0")
                .build());
    }

    @Test
    void productionModeRejectsKeyAStoreAndPreservesV012ConfigCompatibility() throws Exception {
        KeyPair keyA = Ed25519Keys.generateKeyPair();
        TrustedKey trustedA = TrustedKey.of("k1", keyA.getPublic());
        Path dataDir = tempDir.resolve("prod-data");
        Files.createDirectories(dataDir);

        // 1. Production mode rejects explicit key_a_store_path at config validation
        assertThrows(IllegalArgumentException.class, () -> ServerConfig.builder(dataDir, List.of(trustedA))
                .mode(ServerMode.PRODUCTION)
                .keyAStorePath(dataDir.resolve("key-a.enc.json"))
                .build());

        // 2. Production mode rejects stray key-a.enc.json sitting inside data_dir at server startup
        EncryptedKeyStore.generateAndSave(
                dataDir.resolve(HandshakeServer.DEFAULT_KEY_A_STORE_FILENAME),
                "k1",
                "ProdForbidden1!".toCharArray(),
                EncryptedKeyStore.MIN_PBKDF2_ITERATIONS
        );
        ServerConfig prodCfg = ServerConfig.builder(dataDir, List.of(trustedA))
                .port(0)
                .build();
        try (HandshakeServer server = new HandshakeServer(prodCfg, CdnSignerFactory.create(CdnSignerConfig.none()),
                Clock.systemUTC(), new PrintStream(new ByteArrayOutputStream()))) {
            assertThrows(IllegalStateException.class, server::start);
        }

        // 3. Legacy v0.1.2 JSON (without mode/static_pack_dir/public_base_url/key_a_store_path) loads as PRODUCTION identically
        Path legacyCfgFile = tempDir.resolve("legacy-server.json");
        Files.writeString(legacyCfgFile, """
                {
                  "bind_host": "127.0.0.1",
                  "port": 8080,
                  "data_dir": "%s",
                  "expected_channel": "stable",
                  "trusted_keys": [{ "key_id": "k1", "public_key": "%s" }]
                }
                """.formatted(
                tempDir.resolve("legacy-data").toString().replace("\\", "\\\\"),
                Ed25519Keys.encodePublicKeyBase64(keyA.getPublic())
        ), StandardCharsets.UTF_8);

        ServerConfig loaded = ServerConfig.loadJson(legacyCfgFile);
        assertEquals(ServerMode.PRODUCTION, loaded.mode());
        assertFalse(loaded.isStandalone());
        assertEquals("127.0.0.1", loaded.bindHost());
        assertEquals(8080, loaded.port());
    }
}
