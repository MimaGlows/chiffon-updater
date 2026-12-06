package dev.chiffonupdater.cli;

import com.sun.net.httpserver.HttpServer;
import dev.chiffonupdater.cli.build.BuildRulesConfig;
import dev.chiffonupdater.cli.build.ModDependencyChecker;
import dev.chiffonupdater.cli.build.PackPreFlightChecker;
import dev.chiffonupdater.cli.cmd.PushCommand;
import dev.chiffonupdater.cli.cmd.VerifyCommand;
import dev.chiffonupdater.core.crypto.Ed25519Keys;
import dev.chiffonupdater.core.crypto.Ed25519Signer;
import dev.chiffonupdater.core.crypto.HashAlgorithm;
import dev.chiffonupdater.core.crypto.HashUtil;
import dev.chiffonupdater.core.crypto.TrustedKey;
import dev.chiffonupdater.core.json.StrictJsonParser;
import dev.chiffonupdater.core.manifest.McefRuntimeArtifact;
import dev.chiffonupdater.core.manifest.PackTomlIndexInfo;
import dev.chiffonupdater.core.packwiz.IndexFileEntry;
import dev.chiffonupdater.server.HandshakeServer;
import dev.chiffonupdater.server.ServerConfig;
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
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.concurrent.Executors;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.zip.ZipEntry;
import java.util.zip.ZipOutputStream;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * Unit tests for v0.1.2 CLI fixes:
 * <ul>
 *   <li>[K4] {@link ModDependencyChecker} NeoForge VersionSupportMatrix (strictly scoped to minecraft/neoforge),
 *       qualifier comparison, legacy mods.toml downgrade, and loose range warnings</li>
 *   <li>[K5] {@link VerifyCommand} timeouts, 514/5xx exponential backoff retries, read timeout recovery,
 *       and strict distinction between definite 404 missing files vs transient upstream failures</li>
 *   <li>[K3] {@link PushCommand} clear HTTP 413 diagnostics showing payload size vs server limit</li>
 *   <li>[K6] {@code win32-arm64} support in {@link BuildRulesConfig#parseMcefRuntime}</li>
 * </ul>
 */
class V012RegressionTest {

    @Test
    void modDepCheckerAcceptsMinecraft121PatchRangeOn1211ButKeepsStrictCheckForThirdPartyMods(@TempDir Path tempDir) throws Exception {
        // 1. Mod declaring minecraft [1.21,1.21.1) and neoforge [21.0.40,21.1) on MC 1.21.1 / NF 21.1.77 -> PASS
        Path irisLikeJar = createTestModJar(tempDir.resolve("iris-like.jar"), "META-INF/neoforge.mods.toml", """
                [[mods]]
                modId = "iris_like"
                version = "1.8.0-mc1.21.1"
                [[dependencies.iris_like]]
                modId = "minecraft"
                type = "required"
                versionRange = "[1.21,1.21.1)"
                side = "CLIENT"
                [[dependencies.iris_like]]
                modId = "neoforge"
                type = "required"
                versionRange = "[21.0.40,21.1)"
                side = "BOTH"
                """);

        // 2. Mod with multi-interval union and -neoforge suffix -> PASS
        Path multiJar = createTestModJar(tempDir.resolve("multi-like.jar"), "META-INF/neoforge.mods.toml", """
                [[mods]]
                modId = "multi_like"
                version = "1.47.0-neoforge"
                [[dependencies.multi_like]]
                modId = "minecraft"
                type = "required"
                versionRange = "[1.20.4,1.20.6],[1.21,1.21.2)"
                side = "BOTH"
                [[dependencies.multi_like]]
                modId = "iris_like"
                type = "required"
                versionRange = "[1.8.0,)"
                side = "BOTH"
                """);

        // 3. Legacy META-INF/mods.toml on NeoForge 21.1 -> downgraded to warning (not error)
        Path legacyJar = createTestModJar(tempDir.resolve("legacy-forge.jar"), "META-INF/mods.toml", """
                [[mods]]
                modId = "legacy_mod"
                version = "1.0.0-build.1"
                [[dependencies.legacy_mod]]
                modId = "minecraft"
                mandatory = true
                versionRange = "[1.20.1,1.20.2)"
                side = "BOTH"
                """);

        // 4. Bare soft version & unexpanded placeholder -> warning, not hard error
        Path softJar = createTestModJar(tempDir.resolve("soft-mod.jar"), "META-INF/neoforge.mods.toml", """
                [[mods]]
                modId = "soft_mod"
                version = "1.0.0"
                [[dependencies.soft_mod]]
                modId = "multi_like"
                type = "required"
                versionRange = "2.0.0"
                side = "BOTH"
                [[dependencies.soft_mod]]
                modId = "minecraft"
                type = "required"
                versionRange = "${minecraft_version_range}"
                side = "BOTH"
                """);

        ModDependencyChecker.CheckReport okReport = ModDependencyChecker.check(
                buildPreFlightReport("1.21.1", "21.1.77", List.of(
                        checkedMod("mods/iris-like.jar", irisLikeJar),
                        checkedMod("mods/multi-like.jar", multiJar),
                        checkedMod("mods/legacy-forge.jar", legacyJar),
                        checkedMod("mods/soft-mod.jar", softJar)
                )),
                Optional.empty()
        );
        assertFalse(okReport.hasErrors(), "Unexpected hard errors: " + okReport.errors());
        assertFalse(okReport.warnings().isEmpty(), "Expected warnings for legacy mods.toml / soft version / placeholder");

        // Qualifier comparison checks
        assertTrue(ModDependencyChecker.compareVersions("1.0.0-mc1.21.1", "1.0.0") >= 0);
        assertTrue(ModDependencyChecker.compareVersions("1.0.0-build.1", "1.0.0") >= 0);
        assertEquals(0, ModDependencyChecker.compareVersions("1.47.0-neoforge", "1.47.0"));
        assertTrue(ModDependencyChecker.compareVersions("1.0.0-beta.1", "1.0.0") < 0);

        // 5. Refinement #4 boundary: third-party mod depending on third-party mod with [1.21,1.21.1) vs 1.21.1 MUST FAIL
        Path libJar = createTestModJar(tempDir.resolve("thirdparty-lib.jar"), "META-INF/neoforge.mods.toml", """
                [[mods]]
                modId = "thirdparty_lib"
                version = "1.21.1"
                """);
        Path consumerJar = createTestModJar(tempDir.resolve("thirdparty-consumer.jar"), "META-INF/neoforge.mods.toml", """
                [[mods]]
                modId = "thirdparty_consumer"
                version = "1.0.0"
                [[dependencies.thirdparty_consumer]]
                modId = "thirdparty_lib"
                type = "required"
                versionRange = "[1.21,1.21.1)"
                side = "BOTH"
                """);

        ModDependencyChecker.CheckReport thirdPartyConflict = ModDependencyChecker.check(
                buildPreFlightReport("1.21.1", "21.1.77", List.of(
                        checkedMod("mods/thirdparty-lib.jar", libJar),
                        checkedMod("mods/thirdparty-consumer.jar", consumerJar)
                )),
                Optional.empty()
        );
        assertTrue(thirdPartyConflict.hasErrors(),
                "VersionSupportMatrix must NOT relax third-party mod-to-mod range [1.21,1.21.1) vs 1.21.1");
        assertTrue(thirdPartyConflict.errors().get(0).contains("thirdparty_lib"));

        // 6. Cross-major MC mismatch & incompatible mod MUST STILL FAIL
        Path badMcJar = createTestModJar(tempDir.resolve("bad-mc.jar"), "META-INF/neoforge.mods.toml", """
                [[mods]]
                modId = "bad_mc"
                version = "1.0.0"
                [[dependencies.bad_mc]]
                modId = "minecraft"
                type = "required"
                versionRange = "[1.20.1,1.20.2)"
                side = "BOTH"
                [[dependencies.bad_mc]]
                modId = "thirdparty_lib"
                type = "incompatible"
                versionRange = "[1.0,2.0)"
                side = "BOTH"
                """);
        ModDependencyChecker.CheckReport hardFail = ModDependencyChecker.check(
                buildPreFlightReport("1.21.1", "21.1.77", List.of(
                        checkedMod("mods/thirdparty-lib.jar", libJar),
                        checkedMod("mods/bad-mc.jar", badMcJar)
                )),
                Optional.empty()
        );
        assertEquals(2, hardFail.errors().size());
    }

    @Test
    void verifyRetriesTransient514AndReadTimeoutButFailsImmediatelyOn404() throws Exception {
        KeyPair keyA = Ed25519Keys.generateKeyPair();
        String pubB64 = Ed25519Keys.encodePublicKeyBase64(keyA.getPublic());
        byte[] filePayload = "hello-verified-pack-file".getBytes(StandardCharsets.UTF_8);
        String fileSha = HashUtil.sha256Hex(filePayload);

        HttpServer server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        server.setExecutor(Executors.newCachedThreadPool());
        try {
            int port = server.getAddress().getPort();
            String baseUrl = "http://127.0.0.1:" + port + "/pack";

            byte[] indexBytes = ("""
                    hash-format = "sha256"

                    [[files]]
                    file = "files/hello.txt"
                    alias = "config/hello.txt"
                    hash = "%s"
                    """.formatted(fileSha)).getBytes(StandardCharsets.UTF_8);
            String indexSha = HashUtil.sha256Hex(indexBytes);

            byte[] packBytes = ("""
                    name = "Test Pack"
                    author = "Tester"
                    version = "1.0.0"
                    pack-format = "packwiz:1.1.0"

                    [index]
                    file = "index.toml"
                    hash-format = "sha256"
                    hash = "%s"

                    [versions]
                    minecraft = "1.21.1"
                    neoforge = "21.1.77"
                    """.formatted(indexSha)).getBytes(StandardCharsets.UTF_8);
            String packSha = HashUtil.sha256Hex(packBytes);

            byte[] releaseBytes = ("""
                    {
                      "schema_version": 1,
                      "version": "1.0.0",
                      "channel": "stable",
                      "published": "2026-06-01T12:00:00Z",
                      "key_id": "test-key",
                      "pack": {
                        "url": "%s/pack.toml",
                        "sha256": "%s"
                      }
                    }
                    """.formatted(baseUrl, packSha)).getBytes(StandardCharsets.UTF_8);
            byte[] sigBytes = Ed25519Signer.signBase64(releaseBytes, keyA.getPrivate()).getBytes(StandardCharsets.UTF_8);

            AtomicInteger release514Counter = new AtomicInteger();
            AtomicInteger file514Counter = new AtomicInteger();
            AtomicInteger missing404Counter = new AtomicInteger();
            AtomicInteger always514Counter = new AtomicInteger();
            AtomicInteger stallCounter = new AtomicInteger();

            server.createContext("/pack/release.json", ex -> {
                if (release514Counter.incrementAndGet() <= 2) {
                    ex.sendResponseHeaders(514, -1);
                } else {
                    ex.sendResponseHeaders(200, releaseBytes.length);
                    try (OutputStream os = ex.getResponseBody()) {
                        os.write(releaseBytes);
                    }
                }
                ex.close();
            });
            server.createContext("/pack/release.json.sig", ex -> {
                ex.sendResponseHeaders(200, sigBytes.length);
                try (OutputStream os = ex.getResponseBody()) {
                    os.write(sigBytes);
                }
                ex.close();
            });
            server.createContext("/pack/pack.toml", ex -> {
                ex.sendResponseHeaders(200, packBytes.length);
                try (OutputStream os = ex.getResponseBody()) {
                    os.write(packBytes);
                }
                ex.close();
            });
            server.createContext("/pack/index.toml", ex -> {
                ex.sendResponseHeaders(200, indexBytes.length);
                try (OutputStream os = ex.getResponseBody()) {
                    os.write(indexBytes);
                }
                ex.close();
            });
            server.createContext("/pack/files/hello.txt", ex -> {
                if (file514Counter.incrementAndGet() == 1) {
                    ex.sendResponseHeaders(514, -1);
                } else {
                    ex.sendResponseHeaders(200, filePayload.length);
                    try (OutputStream os = ex.getResponseBody()) {
                        os.write(filePayload);
                    }
                }
                ex.close();
            });
            server.createContext("/pack/chiffon.json", ex -> {
                ex.sendResponseHeaders(404, -1);
                ex.close();
            });
            server.createContext("/missing/release.json", ex -> {
                missing404Counter.incrementAndGet();
                ex.sendResponseHeaders(404, -1);
                ex.close();
            });
            server.createContext("/always514/release.json", ex -> {
                always514Counter.incrementAndGet();
                ex.sendResponseHeaders(514, -1);
                ex.close();
            });
            server.createContext("/stall/release.json", ex -> {
                if (stallCounter.incrementAndGet() == 1) {
                    ex.sendResponseHeaders(200, releaseBytes.length);
                    try {
                        Thread.sleep(2_000L);
                    } catch (InterruptedException ignored) {
                        Thread.currentThread().interrupt();
                    }
                } else {
                    ex.sendResponseHeaders(200, releaseBytes.length);
                    try (OutputStream os = ex.getResponseBody()) {
                        os.write(releaseBytes);
                    }
                }
                ex.close();
            });
            server.createContext("/stall/release.json.sig", ex -> {
                ex.sendResponseHeaders(200, sigBytes.length);
                try (OutputStream os = ex.getResponseBody()) {
                    os.write(sigBytes);
                }
                ex.close();
            });
            server.createContext("/stall/chiffon.json", ex -> {
                ex.sendResponseHeaders(404, -1);
                ex.close();
            });
            server.start();

            // Case 1: Transient 514 on release.json (x2) and hello.txt (x1) automatically recovers
            ByteArrayOutputStream okBuf = new ByteArrayOutputStream();
            VerifyCommand.execute(new String[]{
                    "--release-url", baseUrl + "/release.json",
                    "--key-id", "test-key",
                    "--public-key", pubB64,
                    "--retries", "3",
                    "--retry-backoff-ms", "10",
                    "--connect-timeout", "5",
                    "--read-timeout", "5"
            }, new PrintStream(okBuf, true, StandardCharsets.UTF_8));
            String okOut = okBuf.toString(StandardCharsets.UTF_8);
            assertTrue(okOut.contains("Verification PASSED"), okOut);
            assertTrue(okOut.contains("retries_recovered"), okOut);
            assertEquals(3, release514Counter.get());
            assertEquals(2, file514Counter.get());

            // Case 2: Definite 404 fails immediately without wasting retries and reports [MISSING_FILE]
            CliException missingEx = assertThrows(CliException.class, () -> VerifyCommand.execute(new String[]{
                    "--release-url", "http://127.0.0.1:" + port + "/missing/release.json",
                    "--key-id", "test-key",
                    "--public-key", pubB64,
                    "--retries", "3",
                    "--retry-backoff-ms", "10"
            }, new PrintStream(new ByteArrayOutputStream())));
            assertEquals(1, missing404Counter.get(), "404 must fail immediately without retries");
            assertTrue(missingEx.getMessage().contains("MISSING_FILE"), missingEx.getMessage());

            // Case 3: Persistent 514 retries then clearly reports [UPSTREAM_TRANSIENT] (distinct from MISSING_FILE)
            CliException transientEx = assertThrows(CliException.class, () -> VerifyCommand.execute(new String[]{
                    "--release-url", "http://127.0.0.1:" + port + "/always514/release.json",
                    "--key-id", "test-key",
                    "--public-key", pubB64,
                    "--retries", "2",
                    "--retry-backoff-ms", "10"
            }, new PrintStream(new ByteArrayOutputStream())));
            assertEquals(3, always514Counter.get(), "514 must retry 1 + maxRetries times");
            assertTrue(transientEx.getMessage().contains("UPSTREAM_TRANSIENT"), transientEx.getMessage());
            assertFalse(transientEx.getMessage().contains("MISSING_FILE"));

            // Case 4: Stalled body triggers --read-timeout 1 and recovers on attempt 2
            ByteArrayOutputStream stallBuf = new ByteArrayOutputStream();
            VerifyCommand.execute(new String[]{
                    "--release-url", "http://127.0.0.1:" + port + "/stall/release.json",
                    "--key-id", "test-key",
                    "--public-key", pubB64,
                    "--retries", "2",
                    "--retry-backoff-ms", "10",
                    "--read-timeout", "1"
            }, new PrintStream(stallBuf, true, StandardCharsets.UTF_8));
            assertTrue(stallBuf.toString(StandardCharsets.UTF_8).contains("Verification PASSED"));
            assertEquals(2, stallCounter.get());
        } finally {
            server.stop(0);
        }
    }

    @Test
    void pushCommandReportsClear413SizeAndServerLimit(@TempDir Path tempDir) throws Exception {
        KeyPair keyA = Ed25519Keys.generateKeyPair();
        TrustedKey trusted = TrustedKey.of("k1", keyA.getPublic());
        ServerConfig cfg = ServerConfig.builder(tempDir.resolve("srv"), List.of(trusted))
                .port(0)
                .expectedChannel("stable")
                .maxPublishBodyBytes(65_536)
                .build();

        try (HandshakeServer server = new HandshakeServer(cfg)) {
            server.start();
            String adminToken = server.oneTimeAdminToken().orElseThrow();

            StringBuilder sb = new StringBuilder(80 * 1024);
            sb.append("{\"schema_version\":1,\"version\":\"1.0.0\",\"channel\":\"stable\",\"published\":\"2026-06-01T12:00:00Z\",\"key_id\":\"k1\",\"pad\":\"");
            sb.append("x".repeat(75 * 1024));
            sb.append("\"}");
            byte[] rawRelease = sb.toString().getBytes(StandardCharsets.UTF_8);
            Path releasePath = tempDir.resolve("release.json");
            Path sigPath = tempDir.resolve("release.json.sig");
            Files.write(releasePath, rawRelease);
            Files.writeString(sigPath, Ed25519Signer.signBase64(rawRelease, keyA.getPrivate()), StandardCharsets.UTF_8);

            CliException ex = assertThrows(CliException.class, () -> PushCommand.execute(new String[]{
                    "--url", "http://127.0.0.1:" + server.port(),
                    "--release", releasePath.toString(),
                    "--sig", sigPath.toString(),
                    "--admin-token", adminToken
            }, new PrintStream(new ByteArrayOutputStream())));
            assertTrue(ex.getMessage().contains("413"), ex.getMessage());
            assertTrue(ex.getMessage().contains(Integer.toString(rawRelease.length)), ex.getMessage());
            assertTrue(ex.getMessage().contains("65536"), ex.getMessage());
            assertTrue(ex.getMessage().contains("max_publish_body_bytes"), ex.getMessage());
        }
    }

    @Test
    void buildRulesParseMcefRuntimeAcceptsWin32Arm64() {
        String withoutChecksumContent = """
                {
                  "win32-arm64": {
                    "version": "2.1.6",
                    "url": "https://cdn.example.com/mcef/windows_arm64.tar.gz",
                    "archive_sha256": "%s",
                    "required_files": {
                      "d3dcompiler_47.dll": "%s"
                    }
                  }
                }
                """.formatted("a".repeat(64), "b".repeat(64));

        Map<String, McefRuntimeArtifact> parsedMinimal = BuildRulesConfig.parseMcefRuntime(
                StrictJsonParser.parse(withoutChecksumContent.getBytes(StandardCharsets.UTF_8)),
                Set.of(),
                "test"
        );
        assertTrue(parsedMinimal.containsKey("win32-arm64"));
        McefRuntimeArtifact artMinimal = parsedMinimal.get("win32-arm64");
        assertEquals("mods/mcef-libraries/windows_arm64", artMinimal.targetDir());
        assertEquals(Optional.empty(), artMinimal.checksumFile());

        String withChecksumContent = """
                {
                  "win32-arm64": {
                    "version": "2.1.6",
                    "url": "https://cdn.example.com/mcef/windows_arm64.tar.gz",
                    "archive_sha256": "%s",
                    "checksum_content": "%s",
                    "required_files": {
                      "d3dcompiler_47.dll": "%s"
                    }
                  }
                }
                """.formatted("a".repeat(64), "a".repeat(64), "b".repeat(64));

        Map<String, McefRuntimeArtifact> parsedWithCs = BuildRulesConfig.parseMcefRuntime(
                StrictJsonParser.parse(withChecksumContent.getBytes(StandardCharsets.UTF_8)),
                Set.of(),
                "test"
        );
        McefRuntimeArtifact artWithCs = parsedWithCs.get("win32-arm64");
        assertEquals("mods/mcef-libraries/windows_arm64", artWithCs.targetDir());
        assertEquals(Optional.of("mods/mcef-libraries/windows_arm64.tar.gz.sha256"), artWithCs.checksumFile());
    }

    private static Path createTestModJar(Path jarPath, String tomlEntryPath, String tomlContent) throws IOException {
        try (ZipOutputStream zos = new ZipOutputStream(Files.newOutputStream(jarPath))) {
            zos.putNextEntry(new ZipEntry(tomlEntryPath));
            zos.write(tomlContent.getBytes(StandardCharsets.UTF_8));
            zos.closeEntry();
        }
        return jarPath;
    }

    private static PackPreFlightChecker.CheckedEntry checkedMod(String targetRelPath, Path jarPath) throws IOException {
        byte[] bytes = Files.readAllBytes(jarPath);
        String sha = HashUtil.sha256Hex(bytes);
        IndexFileEntry entry = new IndexFileEntry(targetRelPath, HashAlgorithm.SHA256, sha, false, false, null, false, null, bytes.length);
        return new PackPreFlightChecker.CheckedEntry(
                entry,
                jarPath,
                targetRelPath,
                targetRelPath,
                sha,
                bytes.length,
                null,
                BuildRulesConfig.TargetClassification.BOTH,
                "test"
        );
    }

    private static PackPreFlightChecker.PreFlightReport buildPreFlightReport(
            String mcVersion,
            String nfVersion,
            List<PackPreFlightChecker.CheckedEntry> entries
    ) {
        PackTomlIndexInfo packToml = new PackTomlIndexInfo(
                "index.toml",
                "sha256",
                "a".repeat(64),
                "Test Pack",
                "1.0.0",
                "packwiz:1.1.0",
                Map.of("minecraft", mcVersion, "neoforge", nfVersion)
        );
        return new PackPreFlightChecker.PreFlightReport(
                packToml,
                BuildRulesConfig.defaults(),
                entries,
                List.of(),
                entries.size(),
                0,
                0,
                0,
                entries.isEmpty() ? "" : entries.get(0).clientTargetPath(),
                entries.isEmpty() ? 0L : entries.get(0).byteSize()
        );
    }
}
