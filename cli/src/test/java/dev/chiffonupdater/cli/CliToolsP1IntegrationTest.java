package dev.chiffonupdater.cli;

import com.sun.net.httpserver.HttpServer;
import dev.chiffonupdater.cli.cmd.ServeCommand;
import dev.chiffonupdater.core.crypto.Ed25519Keys;
import dev.chiffonupdater.core.crypto.HashUtil;
import dev.chiffonupdater.core.crypto.TrustedKey;
import dev.chiffonupdater.core.handshake.HandshakeClient;
import dev.chiffonupdater.core.handshake.HandshakeVerifier;
import dev.chiffonupdater.server.HandshakeServer;
import dev.chiffonupdater.server.ServerConfig;
import dev.chiffonupdater.server.cdn.CdnSigner;
import dev.chiffonupdater.server.cdn.CdnSignerConfig;
import dev.chiffonupdater.server.cdn.CdnSignerFactory;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.PrintStream;
import java.net.InetSocketAddress;
import java.net.URI;
import java.net.URLDecoder;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.KeyPair;
import java.time.Clock;
import java.time.Instant;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.Executors;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * Integration tests for {@code chiffon-updater-tools.jar}:
 * <ul>
 *   <li>Merged fat JAR verification (bundles cli + server + core, zero MC/NeoForge classes)</li>
 *   <li>{@code push} remote release / live_notice / auth-config AND {@code --export-static handshake.json} (FR-3.19b)</li>
 *   <li>{@code serve} embeddable startup via {@link ServeCommand#createServer(CliArgs, PrintStream)}</li>
 *   <li>{@code verify} with pluggable CDN auth ({@code none}, {@code generic-hmac}, {@code url-type-a},
 *       {@code url-type-d}, {@code header-token}) &amp; {@code --verify-url} &amp; thorough redaction</li>
 * </ul>
 */
class CliToolsP1IntegrationTest {
    @TempDir
    Path tempDir;

    @Test
    void toolsFatJarExecutesAndSupportsPushStaticExportAndServe() throws Exception {
        String toolsJarProp = System.getProperty("chiffon.tools.jar");
        assertTrue(toolsJarProp != null && Files.isRegularFile(Path.of(toolsJarProp)),
                "chiffon-updater-tools.jar must be built and passed via chiffon.tools.jar");
        assertTrue(Path.of(toolsJarProp).getFileName().toString().equals("chiffon-updater-tools.jar"));

        // Execute java -jar chiffon-updater-tools.jar --help
        String javaBin = Path.of(System.getProperty("java.home"), "bin",
                System.getProperty("os.name").toLowerCase().contains("win") ? "java.exe" : "java").toString();
        Process proc = new ProcessBuilder(javaBin, "-jar", toolsJarProp, "--help")
                .redirectErrorStream(true)
                .start();
        String procOut = new String(proc.getInputStream().readAllBytes(), StandardCharsets.UTF_8);
        assertTrue(proc.waitFor(15, TimeUnit.SECONDS));
        assertEquals(0, proc.exitValue());
        assertTrue(procOut.contains("push"));
        assertTrue(procOut.contains("serve"));

        // Generate Key A and Key B
        Path keyDir = tempDir.resolve("keys");
        assertEquals(0, runCli("keygen", "--key-id", "key-a", "--out-dir", keyDir.toString()).exitCode());
        assertEquals(0, runCli("keygen", "--key-id", "key-b", "--out-dir", keyDir.toString()).exitCode());
        Path keyAPriv = keyDir.resolve("key-a.priv");
        Path keyAPub = keyDir.resolve("key-a.pub");
        Path keyBPriv = keyDir.resolve("key-b.priv");
        Path keyBPub = keyDir.resolve("key-b.pub");

        // Build & sign a minimal release
        Path packSrc = createMinimalPack(tempDir.resolve("pack-src"));
        Path releaseOut = tempDir.resolve("release-out");
        assertEquals(0, runCli(
                "build", "--pack-dir", packSrc.toString(), "--out-dir", releaseOut.toString(),
                "--base-url", "http://127.0.0.1:9999/pack", "--key-id", "key-a", "--version", "1.0.0"
        ).exitCode());
        assertEquals(0, runCli(
                "sign", "--release", releaseOut.resolve("release.json").toString(), "--private-key", keyAPriv.toString()
        ).exitCode());

        // Static handshake.json export (FR-3.19b)
        Path staticHandshake = tempDir.resolve("handshake.json");
        InvocationResult exportRes = runCli(
                "push",
                "--export-static", staticHandshake.toString(),
                "--release", releaseOut.resolve("release.json").toString(),
                "--key-b", keyBPriv.toString(),
                "--key-b-pub", keyBPub.toString(),
                "--key-a-pub", keyAPub.toString(),
                "--notice-id", "static-notice-1",
                "--notice-body-zh", "静态握手测试公告",
                "--auth-required", "true",
                "--auth-hint-zh", "群内获取"
        );
        assertEquals(0, exportRes.exitCode(), exportRes.stderr());
        assertTrue(Files.isRegularFile(staticHandshake));

        // Verify exported static handshake.json parses and verifies against Key B
        var payload = HandshakeVerifier.verifyEnvelope(
                Files.readAllBytes(staticHandshake),
                Ed25519Keys.decodePublicKeyBase64(Files.readString(keyBPub).trim())
        );
        assertEquals("1.0.0", payload.version());
        assertEquals("static-notice-1", payload.liveNotice().orElseThrow().id());
        assertTrue(payload.downloadAuth().orElseThrow().required());

        // Start HandshakeServer via ServeCommand.createServer and test CLI remote push (publish + notice + auth-config)
        CliArgs serveArgs = CliArgs.parse(new String[] {
                "--host", "127.0.0.1",
                "--port", "0",
                "--data-dir", tempDir.resolve("serve-data").toString(),
                "--key-id", "key-a",
                "--public-key", keyAPub.toString()
        }, Set.of());
        ByteArrayOutputStream serveBoot = new ByteArrayOutputStream();
        try (HandshakeServer hs = ServeCommand.createServer(serveArgs, new PrintStream(serveBoot, true, StandardCharsets.UTF_8))) {
            hs.start();
            String srvUrl = "http://127.0.0.1:" + hs.port();
            String adminToken = hs.oneTimeAdminToken().orElseThrow();

            InvocationResult pushRel = runCli(
                    "push", "--url", srvUrl,
                    "--release", releaseOut.resolve("release.json").toString(),
                    "--admin-token", adminToken
            );
            assertEquals(0, pushRel.exitCode(), pushRel.stderr());

            InvocationResult pushNotice = runCli(
                    "push", "--url", srvUrl, "--mode", "notice",
                    "--notice-id", "cli-notice-2",
                    "--notice-title-zh", "CLI推送公告",
                    "--notice-body-zh", "无需重签 release.json",
                    "--key", keyAPriv.toString(),
                    "--key-id", "key-a",
                    "--admin-token", adminToken
            );
            assertEquals(0, pushNotice.exitCode(), pushNotice.stderr());

            InvocationResult pushAuth = runCli(
                    "push", "--url", srvUrl, "--mode", "auth-config",
                    "--auth-required", "true",
                    "--auth-passcode", "RotatedPass-2026",
                    "--auth-hint-zh", "新口令提示",
                    "--key", keyAPriv.toString(),
                    "--key-id", "key-a",
                    "--admin-token", adminToken
            );
            assertEquals(0, pushAuth.exitCode(), pushAuth.stderr());

            var livePayload = HandshakeVerifier.verifyEnvelope(
                    hs.currentHandshakeEnvelope().orElseThrow().toPrettyUtf8Bytes(),
                    hs.keyBPublicKey()
            );
            assertEquals("cli-notice-2", livePayload.liveNotice().orElseThrow().id());
            assertTrue(livePayload.downloadAuth().orElseThrow().required());
            assertEquals("新口令提示", livePayload.downloadAuth().orElseThrow().hint().get("zh_cn"));
        }
    }

    @Test
    void verifyCommandSupportsAllFivePluggableCdnSignersAndRedactsOutput() throws Exception {
        Path keyDir = tempDir.resolve("cdn-keys");
        assertEquals(0, runCli("keygen", "--key-id", "maintainer-cdn", "--out-dir", keyDir.toString()).exitCode());
        Path keyAPriv = keyDir.resolve("maintainer-cdn.priv");
        Path keyAPub = keyDir.resolve("maintainer-cdn.pub");
        Path packSrc = createMinimalPack(tempDir.resolve("cdn-pack-src"));

        List<String> strategies = List.of("none", "generic-hmac", "url-type-a", "url-type-d", "header-token");
        String secret = "cdn-verify-secret-42";

        for (String strategy : strategies) {
            Path releaseOut = tempDir.resolve("rel-" + strategy);
            CdnSignerConfig cfg = buildCdnConfigForStrategy(strategy, secret);
            CdnSigner expectedSigner = CdnSignerFactory.create(cfg);

            // Start CDN mock enforcing hotlink protection on /pack/files/...
            AtomicInteger verifiedFileHits = new AtomicInteger(0);
            HttpServer cdn = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
            cdn.setExecutor(Executors.newFixedThreadPool(4));
            cdn.createContext("/pack/", ex -> {
                String rawPath = ex.getRequestURI().getRawPath();
                String relPath = URLDecoder.decode(rawPath.substring("/pack/".length()), StandardCharsets.UTF_8);
                if (rawPath.contains("/files/") && !"none".equals(strategy)) {
                    String query = ex.getRequestURI().getRawQuery();
                    boolean authorized = switch (strategy) {
                        case "generic-hmac" -> query != null && query.contains("sign=") && query.contains("t=");
                        case "url-type-a" -> query != null && query.contains("auth_key=");
                        case "url-type-d" -> query != null && query.contains("sign=") && query.contains("t=");
                        case "header-token" -> {
                            String hdr = ex.getRequestHeaders().getFirst("X-Chiffon-Auth");
                            yield hdr != null && hdr.contains(".");
                        }
                        default -> true;
                    };
                    if (!authorized) {
                        ex.sendResponseHeaders(403, -1);
                        ex.close();
                        return;
                    }
                    verifiedFileHits.incrementAndGet();
                }
                Path diskFile = releaseOut.resolve(relPath).normalize();
                if (!Files.isRegularFile(diskFile)) {
                    ex.sendResponseHeaders(404, -1);
                    ex.close();
                    return;
                }
                byte[] bytes = Files.readAllBytes(diskFile);
                ex.sendResponseHeaders(200, bytes.length);
                ex.getResponseBody().write(bytes);
                ex.close();
            });
            cdn.start();

            try {
                String baseUrl = "http://127.0.0.1:" + cdn.getAddress().getPort() + "/pack";
                assertEquals(0, runCli(
                        "build", "--pack-dir", packSrc.toString(), "--out-dir", releaseOut.toString(),
                        "--base-url", baseUrl, "--key-id", "maintainer-cdn", "--version", "2.0.0"
                ).exitCode());
                assertEquals(0, runCli(
                        "sign", "--release", releaseOut.resolve("release.json").toString(), "--private-key", keyAPriv.toString()
                ).exitCode());

                // Without CDN signer, anti-hotlink strategies must fail with 403
                if (!"none".equals(strategy)) {
                    InvocationResult noAuth = runCli(
                            "verify", "--release-url", baseUrl + "/release.json",
                            "--key-id", "maintainer-cdn", "--public-key", keyAPub.toString(),
                            "--skip-ffmpeg"
                    );
                    assertNotEquals(0, noAuth.exitCode(), "Expected verify without CDN auth to fail for " + strategy);
                }

                // Write vendor-neutral CDN config JSON and run verify with --cdn-config
                Path cdnCfgFile = tempDir.resolve("cdn-" + strategy + ".json");
                Files.writeString(cdnCfgFile, serializeCdnConfigJson(strategy, secret), StandardCharsets.UTF_8);

                InvocationResult withAuth = runCli(
                        "verify", "--release-url", baseUrl + "/release.json",
                        "--key-id", "maintainer-cdn", "--public-key", keyAPub.toString(),
                        "--cdn-config", cdnCfgFile.toString(),
                        "--skip-ffmpeg"
                );
                assertEquals(0, withAuth.exitCode(), "Strategy " + strategy + " failed: " + withAuth.stderr());
                assertTrue(withAuth.stdout().contains("cdn_signer       : " + strategy));
                assertFalse(withAuth.stdout().contains(secret), "Secret must never leak to stdout");
                assertFalse(withAuth.stderr().contains(secret), "Secret must never leak to stderr");
                if (!"none".equals(strategy)) {
                    assertTrue(verifiedFileHits.get() >= 1);
                }
            } finally {
                cdn.stop(0);
            }
        }
    }

    private static CdnSignerConfig buildCdnConfigForStrategy(String strategy, String secret) {
        if ("none".equals(strategy)) {
            return CdnSignerConfig.none();
        }
        return new CdnSignerConfig(
                strategy, null, secret, "",
                null, null, null, 300L, null, null, null,
                true, "0", 16, null, null, null, null
        );
    }

    private static String serializeCdnConfigJson(String strategy, String secret) {
        if ("none".equals(strategy)) {
            return "{ \"type\": \"none\" }";
        }
        return """
                {
                  "type": "%s",
                  "secret": "%s",
                  "ttl_seconds": 300
                }
                """.formatted(strategy, secret);
    }

    private static Path createMinimalPack(Path packDir) throws IOException {
        Files.createDirectories(packDir.resolve("config"));
        byte[] cfgBytes = "enabled = true\n".getBytes(StandardCharsets.UTF_8);
        Files.write(packDir.resolve("config/sample.toml"), cfgBytes);
        String cfgSha = HashUtil.sha256Hex(cfgBytes);

        String indexToml = """
                hash-format = "sha256"

                [[files]]
                file = "config/sample.toml"
                hash = "%s"
                """.formatted(cfgSha);
        byte[] indexBytes = indexToml.getBytes(StandardCharsets.UTF_8);
        Files.write(packDir.resolve("index.toml"), indexBytes);
        String indexSha = HashUtil.sha256Hex(indexBytes);

        String packToml = """
                name = "TestPack"
                version = "1.0.0"

                [index]
                file = "index.toml"
                hash-format = "sha256"
                hash = "%s"
                """.formatted(indexSha);
        Files.writeString(packDir.resolve("pack.toml"), packToml, StandardCharsets.UTF_8);
        return packDir;
    }

    private record InvocationResult(int exitCode, String stdout, String stderr) {
    }

    private static InvocationResult runCli(String... args) {
        ByteArrayOutputStream outBuf = new ByteArrayOutputStream();
        ByteArrayOutputStream errBuf = new ByteArrayOutputStream();
        int code = CliApp.run(args, new PrintStream(outBuf, true, StandardCharsets.UTF_8),
                new PrintStream(errBuf, true, StandardCharsets.UTF_8));
        return new InvocationResult(code, outBuf.toString(StandardCharsets.UTF_8), errBuf.toString(StandardCharsets.UTF_8));
    }
}
