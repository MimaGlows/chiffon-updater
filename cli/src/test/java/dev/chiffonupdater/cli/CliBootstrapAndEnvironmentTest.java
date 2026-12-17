package dev.chiffonupdater.cli;

import com.sun.net.httpserver.HttpServer;
import dev.chiffonupdater.core.bootstrap.ChiffonUriResolver;
import dev.chiffonupdater.core.bootstrap.ParsedChiffonUri;
import dev.chiffonupdater.core.crypto.Ed25519Keys;
import dev.chiffonupdater.core.crypto.Ed25519Signer;
import dev.chiffonupdater.core.crypto.HashUtil;
import dev.chiffonupdater.core.json.JsonValue;
import dev.chiffonupdater.core.json.StrictJsonParser;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.OutputStream;
import java.io.PrintStream;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.KeyPair;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

class CliBootstrapAndEnvironmentTest {

    @Test
    void buildExtractsPackTomlEnvironmentAndExportBootstrapSignsAndVerifyValidates(@TempDir Path tempDir) throws Exception {
        Path keyDir = tempDir.resolve("keys");
        Path packDir = tempDir.resolve("pack");
        Path outDir = tempDir.resolve("release-out");
        Files.createDirectories(keyDir);
        Files.createDirectories(packDir.resolve("config"));

        // 1. Keygen
        CliRun kg = runCli("keygen", "--out-dir", keyDir.toString(), "--key-id", "release-a");
        assertEquals(0, kg.code, kg.err);
        Path privKey = keyDir.resolve("release-a.priv");
        Path pubKey = keyDir.resolve("release-a.pub");

        // 2. Minimal Packwiz pack with [versions] + .chiffon-build.json override
        byte[] cfgBytes = "difficulty=hard\n".getBytes(StandardCharsets.UTF_8);
        Files.write(packDir.resolve("config/sample.properties"), cfgBytes);
        String cfgSha = HashUtil.sha256Hex(cfgBytes);

        String indexToml = """
                hash-format = "sha256"

                [[files]]
                file = "config/sample.properties"
                hash = "%s"
                """.formatted(cfgSha);
        byte[] indexBytes = indexToml.getBytes(StandardCharsets.UTF_8);
        Files.write(packDir.resolve("index.toml"), indexBytes);
        String indexSha = HashUtil.sha256Hex(indexBytes);

        String packToml = """
                name = "Test Pack"
                version = "1.0.0"
                pack-format = "packwiz:1.1.0"

                [index]
                file = "index.toml"
                hash-format = "sha256"
                hash = "%s"

                [versions]
                minecraft = "1.21.1"
                neoforge = "21.1.148"
                """.formatted(indexSha);
        Files.writeString(packDir.resolve("pack.toml"), packToml, StandardCharsets.UTF_8);

        Files.writeString(packDir.resolve(".chiffon-build.json"), """
                {
                  "environment": {
                    "java_min": 21,
                    "upgrade_guide_url": "https://docs.example.com/upgrade"
                  }
                }
                """, StandardCharsets.UTF_8);

        // Start local HTTP server serving outDir
        HttpServer server = createStaticDirServer(outDir);
        server.start();
        try {
            int port = server.getAddress().getPort();
            String baseUrl = "http://127.0.0.1:" + port + "/";

            // 3. Build release (auto-extracts pack.toml minecraft + neoforge + merges .chiffon-build.json)
            CliRun build = runCli(
                    "build",
                    "--pack-dir", packDir.toString(),
                    "--out-dir", outDir.toString(),
                    "--base-url", baseUrl,
                    "--key-id", "release-a"
            );
            assertEquals(0, build.code, build.err);

            JsonValue.JsonObject releaseObj = StrictJsonParser.parseObject(Files.readAllBytes(outDir.resolve("release.json")));
            JsonValue.JsonObject envObj = (JsonValue.JsonObject) releaseObj.get("environment");
            assertEquals("1.21.1", ((JsonValue.JsonString) envObj.get("minecraft")).value());
            assertEquals("21.1.148", ((JsonValue.JsonString) envObj.get("neoforge_min")).value());
            assertEquals(21, ((JsonValue.JsonNumber) envObj.get("java_min")).asIntExact());
            assertEquals("https://docs.example.com/upgrade", ((JsonValue.JsonString) envObj.get("upgrade_guide_url")).value());

            // 4. Sign release.json
            CliRun sign = runCli("sign", "--release", outDir.resolve("release.json").toString(), "--private-key", privKey.toString());
            assertEquals(0, sign.code, sign.err);

            // 5. Export signed chiffon.json + .sig + chiffon:// URI
            KeyPair keyB = Ed25519Keys.generateKeyPair();
            CliRun exp = runCli(
                    "export-bootstrap",
                    "--private-key", privKey.toString(),
                    "--pack-name", "Test Pack",
                    "--key-id", "release-a",
                    "--release-url", baseUrl + "release.json",
                    "--allowed-host", "127.0.0.1",
                    "--verify-url", "https://verify.example.com/pack/handshake",
                    "--verify-public-key", Ed25519Keys.encodePublicKeyBase64(keyB.getPublic()),
                    "--host", "pack.example.com",
                    "--out-dir", outDir.toString(),
                    "--allow-loopback-http"
            );
            assertEquals(0, exp.code, exp.err);
            assertTrue(Files.isRegularFile(outDir.resolve("chiffon.json")));
            assertTrue(Files.isRegularFile(outDir.resolve("chiffon.json.sig")));
            assertTrue(exp.out.contains("chiffon://pack.example.com?k="));

            String printedUri = exp.out.lines()
                    .filter(l -> l.contains("chiffon_uri"))
                    .findFirst()
                    .orElseThrow()
                    .split(":", 2)[1]
                    .trim();
            ParsedChiffonUri parsedUri = ChiffonUriResolver.parseUri(printedUri);
            assertEquals("pack.example.com", parsedUri.host());

            // 5b. Export-bootstrap rejects verify_public_key == Key A
            CliRun sameKeyExp = runCli(
                    "export-bootstrap",
                    "--private-key", privKey.toString(),
                    "--pack-name", "Test Pack",
                    "--release-url", baseUrl + "release.json",
                    "--allowed-host", "127.0.0.1",
                    "--verify-url", "https://verify.example.com/pack/handshake",
                    "--verify-public-key", pubKey.toString(),
                    "--out-dir", tempDir.resolve("bad-exp").toString(),
                    "--allow-loopback-http"
            );
            assertNotEquals(0, sameKeyExp.code);
            assertTrue(sameKeyExp.err.contains("KEY_SEPARATION_VIOLATION"));

            // 6. Verify release + auto-detected sibling chiffon.json
            CliRun verify = runCli(
                    "verify",
                    "--release-url", baseUrl + "release.json",
                    "--key-id", "release-a",
                    "--public-key", pubKey.toString()
            );
            assertEquals(0, verify.code, verify.err);
            assertTrue(verify.out.contains("environment      : mc=1.21.1, neoforge_min=21.1.148"));
            assertTrue(verify.out.contains("bootstrap        : Test Pack"));

            // 7. Tamper release.json with non-HTTPS upgrade_guide_url, re-sign, verify MUST fail!
            String tampered = Files.readString(outDir.resolve("release.json"), StandardCharsets.UTF_8)
                    .replace("https://docs.example.com/upgrade", "http://docs.example.com/upgrade");
            byte[] tamperedBytes = tampered.getBytes(StandardCharsets.UTF_8);
            Files.write(outDir.resolve("release.json"), tamperedBytes);
            String tamperedSig = Ed25519Signer.signBase64(
                    tamperedBytes,
                    Ed25519Keys.decodePrivateKeyBase64(Files.readString(privKey, StandardCharsets.UTF_8).trim())
            );
            Files.writeString(outDir.resolve("release.json.sig"), tamperedSig + "\n", StandardCharsets.UTF_8);

            CliRun verifyBadGuide = runCli(
                    "verify",
                    "--release-url", baseUrl + "release.json",
                    "--key-id", "release-a",
                    "--public-key", pubKey.toString()
            );
            assertNotEquals(0, verifyBadGuide.code);
            assertTrue(verifyBadGuide.err.contains("upgrade_guide_url") || verifyBadGuide.err.contains("HTTPS"));
        } finally {
            server.stop(0);
        }
    }

    @Test
    void exportBootstrapRequiresExplicitLoopbackFlagAndRejectsPublicHttp(@TempDir Path tempDir) throws Exception {
        Path keyDir = tempDir.resolve("keys");
        CliRun kg = runCli("keygen", "--out-dir", keyDir.toString(), "--key-id", "loop-test");
        assertEquals(0, kg.code, kg.err);
        Path privKey = keyDir.resolve("loop-test.priv");

        // 1. Loopback HTTP is rejected by default (flag omitted)
        CliRun defaultReject = runCli(
                "export-bootstrap",
                "--private-key", privKey.toString(),
                "--pack-name", "Loop Test",
                "--release-url", "http://127.0.0.1:18765/pack/release.json",
                "--out-dir", tempDir.resolve("out-default").toString()
        );
        assertNotEquals(0, defaultReject.code);
        assertTrue(defaultReject.err.contains("HTTPS") || defaultReject.err.contains("INSECURE_SCHEME"),
                defaultReject.err);

        // 2. Explicit --allow-loopback-http accepts 127.0.0.1
        CliRun loopback = runCli(
                "export-bootstrap",
                "--private-key", privKey.toString(),
                "--pack-name", "Loop Test",
                "--release-url", "http://127.0.0.1:18765/pack/release.json",
                "--out-dir", tempDir.resolve("out-loopback").toString(),
                "--allow-loopback-http"
        );
        assertEquals(0, loopback.code, loopback.err);
        assertTrue(Files.isRegularFile(tempDir.resolve("out-loopback/chiffon.json")));

        // 3. Explicit --allow-loopback-http accepts the IPv6 loopback literal too
        CliRun ipv6Loopback = runCli(
                "export-bootstrap",
                "--private-key", privKey.toString(),
                "--pack-name", "Loop Test",
                "--release-url", "http://[::1]:18765/pack/release.json",
                "--out-dir", tempDir.resolve("out-ipv6").toString(),
                "--allow-loopback-http"
        );
        assertEquals(0, ipv6Loopback.code, ipv6Loopback.err);
        assertTrue(Files.isRegularFile(tempDir.resolve("out-ipv6/chiffon.json")));

        // 4. Public HTTP remains rejected even when the loopback flag is present
        CliRun publicReject = runCli(
                "export-bootstrap",
                "--private-key", privKey.toString(),
                "--pack-name", "Loop Test",
                "--release-url", "http://example.com/pack/release.json",
                "--out-dir", tempDir.resolve("out-public").toString(),
                "--allow-loopback-http"
        );
        assertNotEquals(0, publicReject.code);
        assertTrue(publicReject.err.contains("non-loopback") || publicReject.err.contains("https"),
                publicReject.err);
        assertTrue(Files.notExists(tempDir.resolve("out-public/chiffon.json")));
    }

    private static HttpServer createStaticDirServer(Path dir) throws IOException {
        HttpServer server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        server.createContext("/", ex -> {
            String rawPath = ex.getRequestURI().getPath();
            String rel = rawPath.startsWith("/") ? rawPath.substring(1) : rawPath;
            Path target = dir.resolve(rel).normalize();
            if (!target.startsWith(dir) || !Files.isRegularFile(target)) {
                ex.sendResponseHeaders(404, -1);
                ex.close();
                return;
            }
            byte[] bytes = Files.readAllBytes(target);
            ex.sendResponseHeaders(200, bytes.length);
            try (OutputStream os = ex.getResponseBody()) {
                os.write(bytes);
            }
        });
        return server;
    }

    private record CliRun(int code, String out, String err) {
    }

    private static CliRun runCli(String... args) {
        ByteArrayOutputStream outBuf = new ByteArrayOutputStream();
        ByteArrayOutputStream errBuf = new ByteArrayOutputStream();
        int code = CliApp.run(args, new PrintStream(outBuf, true, StandardCharsets.UTF_8),
                new PrintStream(errBuf, true, StandardCharsets.UTF_8));
        return new CliRun(code, outBuf.toString(StandardCharsets.UTF_8), errBuf.toString(StandardCharsets.UTF_8));
    }
}
