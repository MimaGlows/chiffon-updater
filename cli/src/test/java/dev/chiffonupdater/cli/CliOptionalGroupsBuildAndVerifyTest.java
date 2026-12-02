package dev.chiffonupdater.cli;

import com.sun.net.httpserver.HttpServer;
import dev.chiffonupdater.cli.build.ReleaseBuilder;
import dev.chiffonupdater.core.crypto.Ed25519Keys;
import dev.chiffonupdater.core.crypto.Ed25519Signer;
import dev.chiffonupdater.core.crypto.HashUtil;
import dev.chiffonupdater.core.json.JsonValue;
import dev.chiffonupdater.core.json.StrictJsonParser;
import dev.chiffonupdater.core.manifest.OptionalGroupSpec;
import dev.chiffonupdater.core.manifest.ReleaseManifest;
import dev.chiffonupdater.core.manifest.ReleaseManifestParser;
import dev.chiffonupdater.core.packwiz.IndexFileEntry;
import dev.chiffonupdater.core.packwiz.IndexToml;
import dev.chiffonupdater.core.packwiz.IndexTomlParser;
import dev.chiffonupdater.core.security.PathSafetyPolicy;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.PrintStream;
import java.net.InetSocketAddress;
import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.KeyPair;
import java.util.List;
import java.util.Map;
import java.util.OptionalLong;
import java.util.concurrent.Executors;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * Stage 11 CLI tests covering {@code .chiffon-build.json} {@code optional_groups} parsing,
 * {@code file_count}/{@code total_bytes} aggregation, overlap conflict rejection,
 * {@code index-client.toml} {@code group} tagging, and {@code cli verify} validation.
 */
class CliOptionalGroupsBuildAndVerifyTest {

    @Test
    void buildsOptionalGroupsCountsAndTagsClientIndexOnlyAndPassesVerify(@TempDir Path tempDir) throws Exception {
        Path packDir = tempDir.resolve("pack");
        Path outDir = tempDir.resolve("out");
        createSamplePackWithOptionalFiles(packDir, """
                {
                  "optional_groups": [
                    {
                      "id": "shaders",
                      "name": { "zh_cn": "光影包", "en_us": "Shader Packs" },
                      "description": { "zh_cn": "精选光影，建议独显开启", "en_us": "Curated shaders for dedicated GPUs" },
                      "default_enabled": false,
                      "paths": ["shaderpacks/**"]
                    },
                    {
                      "id": "hd_resourcepacks",
                      "name": { "zh_cn": "高清资源包", "en_us": "HD Resource Packs" },
                      "description": { "zh_cn": "高清材质与音效", "en_us": "High-res textures & sounds" },
                      "default_enabled": true,
                      "paths": ["resourcepacks/HD-*.zip"]
                    }
                  ]
                }
                """);

        KeyPair keyA = Ed25519Keys.generateKeyPair();
        HttpServer server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        server.setExecutor(Executors.newFixedThreadPool(2));
        server.createContext("/pack/", ex -> {
            String rel = ex.getRequestURI().getPath().substring("/pack/".length());
            Path f = outDir.resolve(rel).normalize();
            if (!f.startsWith(outDir) || !Files.isRegularFile(f)) {
                ex.sendResponseHeaders(404, -1);
                ex.close();
                return;
            }
            byte[] bytes = Files.readAllBytes(f);
            ex.sendResponseHeaders(200, bytes.length);
            ex.getResponseBody().write(bytes);
            ex.close();
        });
        server.start();
        try {
            String baseUrl = "http://127.0.0.1:" + server.getAddress().getPort() + "/pack/";
            ReleaseBuilder builder = new ReleaseBuilder();
            ReleaseBuilder.BuildResult built = builder.build(
                    new ReleaseBuilder.BuildRequest(
                            packDir, outDir, baseUrl, "key-stage11", "1.0.0", "stable",
                            "2026-12-01T12:00:00+08:00", Map.of(), Map.of(), null, null,
                            OptionalLong.empty(), 100L * 1024 * 1024, null, true, true, false
                    ),
                    new PrintStream(new ByteArrayOutputStream()),
                    new PrintStream(new ByteArrayOutputStream())
            );

            // Verify release.json metadata
            byte[] releaseBytes = Files.readAllBytes(outDir.resolve("release.json"));
            JsonValue.JsonObject releaseObj = StrictJsonParser.parseObject(releaseBytes);
            ReleaseManifest manifest = ReleaseManifestParser.parse(releaseObj, URI::create);
            assertEquals(2, manifest.optionalGroups().size());

            OptionalGroupSpec shaders = manifest.optionalGroups().get(0);
            assertEquals("shaders", shaders.id());
            assertEquals("光影包", shaders.nameFor("zh_cn"));
            assertEquals("Shader Packs", shaders.nameFor("en_us"));
            assertEquals("精选光影，建议独显开启", shaders.descriptionFor("zh_cn"));
            assertFalse(shaders.defaultEnabled());
            assertEquals(2, shaders.fileCount());
            long expectedShaderBytes = Files.size(packDir.resolve("shaderpacks/BSL.zip"))
                    + Files.size(packDir.resolve("shaderpacks/Complementary.zip"));
            assertEquals(expectedShaderBytes, shaders.totalBytes());

            OptionalGroupSpec hdRp = manifest.optionalGroups().get(1);
            assertEquals("hd_resourcepacks", hdRp.id());
            assertTrue(hdRp.defaultEnabled());
            assertEquals(1, hdRp.fileCount());
            assertEquals(Files.size(packDir.resolve("resourcepacks/HD-Textures.zip")), hdRp.totalBytes());

            // Verify index-client.toml tags optional files with group="<id>" and leaves required files untagged
            IndexToml clientIdx = IndexTomlParser.parse(
                    Files.readAllBytes(outDir.resolve(built.indexFileName())),
                    new PathSafetyPolicy()
            );
            Map<String, IndexFileEntry> byPath = new java.util.LinkedHashMap<>();
            for (IndexFileEntry e : clientIdx.files()) {
                byPath.put(e.effectiveLocalRelativePath(), e);
            }
            assertNull(byPath.get("mods/core-mod.jar").group());
            assertNull(byPath.get("resourcepacks/Default-UI.zip").group());
            assertEquals("shaders", byPath.get("shaderpacks/BSL.zip").group());
            assertEquals("shaders", byPath.get("shaderpacks/Complementary.zip").group());
            assertEquals("hd_resourcepacks", byPath.get("resourcepacks/HD-Textures.zip").group());

            // Verify server index NEVER carries any group tag
            IndexToml serverIdx = IndexTomlParser.parse(
                    Files.readAllBytes(outDir.resolve(built.serverIndexFileName())),
                    new PathSafetyPolicy()
            );
            for (IndexFileEntry e : serverIdx.files()) {
                assertNull(e.group(), "server_index must not contain group tags");
            }

            // Sign release.json and run full `cli verify`
            signRelease(outDir, keyA);
            String pubB64 = Ed25519Keys.encodePublicKeyBase64(keyA.getPublic());
            ByteArrayOutputStream verifyOut = new ByteArrayOutputStream();
            ByteArrayOutputStream verifyErr = new ByteArrayOutputStream();
            int exit = CliApp.run(new String[]{
                    "verify",
                    "--release-url", baseUrl + "release.json",
                    "--key-id", "key-stage11",
                    "--public-key", pubB64
            }, new PrintStream(verifyOut), new PrintStream(verifyErr));
            assertEquals(0, exit, "cli verify failed: " + verifyErr + verifyOut);
            assertTrue(verifyOut.toString(StandardCharsets.UTF_8).contains("optional_groups  : 2 group(s)"));

            // Tamper test 1: corrupt file_count in release.json (re-sign) -> cli verify MUST fail!
            String tamperedCountJson = new String(releaseBytes, StandardCharsets.UTF_8)
                    .replace("\"file_count\": 2", "\"file_count\": 99");
            Files.writeString(outDir.resolve("release.json"), tamperedCountJson, StandardCharsets.UTF_8);
            signRelease(outDir, keyA);
            ByteArrayOutputStream failErr1 = new ByteArrayOutputStream();
            int failExit1 = CliApp.run(new String[]{
                    "verify",
                    "--release-url", baseUrl + "release.json",
                    "--key-id", "key-stage11",
                    "--public-key", pubB64
            }, new PrintStream(new ByteArrayOutputStream()), new PrintStream(failErr1));
            assertFalse(failExit1 == 0, "verify must reject file_count mismatch");
            assertTrue(failErr1.toString(StandardCharsets.UTF_8).contains("file_count mismatch"));

            // Tamper test 2: corrupt total_bytes in release.json (re-sign) -> cli verify MUST fail!
            String tamperedBytesJson = new String(releaseBytes, StandardCharsets.UTF_8)
                    .replace("\"total_bytes\": " + expectedShaderBytes, "\"total_bytes\": " + (expectedShaderBytes + 123));
            Files.writeString(outDir.resolve("release.json"), tamperedBytesJson, StandardCharsets.UTF_8);
            signRelease(outDir, keyA);
            ByteArrayOutputStream failErr2 = new ByteArrayOutputStream();
            int failExit2 = CliApp.run(new String[]{
                    "verify",
                    "--release-url", baseUrl + "release.json",
                    "--key-id", "key-stage11",
                    "--public-key", pubB64
            }, new PrintStream(new ByteArrayOutputStream()), new PrintStream(failErr2));
            assertFalse(failExit2 == 0, "verify must reject total_bytes mismatch");
            assertTrue(failErr2.toString(StandardCharsets.UTF_8).contains("total_bytes mismatch"));

            // Tamper test 3: undeclared group referenced in index-client.toml (re-hash chain & re-sign) -> cli verify MUST fail!
            Path clientIdxPath = outDir.resolve(built.indexFileName());
            String origIdxText = Files.readString(clientIdxPath, StandardCharsets.UTF_8);
            String badIdxText = origIdxText.replace("group = \"shaders\"", "group = \"undeclared_ghost_group\"");
            byte[] badIdxBytes = badIdxText.getBytes(StandardCharsets.UTF_8);
            Files.write(clientIdxPath, badIdxBytes);
            String badIdxSha = HashUtil.sha256Hex(badIdxBytes);

            Path packTomlPath = outDir.resolve("pack.toml");
            String origPackText = Files.readString(packTomlPath, StandardCharsets.UTF_8);
            String badPackText = origPackText.replace(built.indexSha256(), badIdxSha);
            byte[] badPackBytes = badPackText.getBytes(StandardCharsets.UTF_8);
            Files.write(packTomlPath, badPackBytes);
            String badPackSha = HashUtil.sha256Hex(badPackBytes);

            String updatedRelease = new String(releaseBytes, StandardCharsets.UTF_8)
                    .replace(built.packSha256(), badPackSha);
            Files.writeString(outDir.resolve("release.json"), updatedRelease, StandardCharsets.UTF_8);
            signRelease(outDir, keyA);

            ByteArrayOutputStream failErr3 = new ByteArrayOutputStream();
            int failExit3 = CliApp.run(new String[]{
                    "verify",
                    "--release-url", baseUrl + "release.json",
                    "--key-id", "key-stage11",
                    "--public-key", pubB64
            }, new PrintStream(new ByteArrayOutputStream()), new PrintStream(failErr3));
            assertFalse(failExit3 == 0, "verify must reject undeclared group in index-client.toml");
            assertTrue(failErr3.toString(StandardCharsets.UTF_8).contains("undeclared optional group 'undeclared_ghost_group'"));
        } finally {
            server.stop(0);
        }
    }

    @Test
    void overlappingOptionalGroupsAbortBuildWithClearConflictError(@TempDir Path tempDir) throws Exception {
        Path packDir = tempDir.resolve("pack-conflict");
        Path outDir = tempDir.resolve("out-conflict");
        createSamplePackWithOptionalFiles(packDir, """
                {
                  "optional_groups": [
                    {
                      "id": "all_shaders",
                      "name": { "zh_cn": "全部光影", "en_us": "All Shaders" },
                      "default_enabled": false,
                      "paths": ["shaderpacks/**"]
                    },
                    {
                      "id": "bsl_only",
                      "name": { "zh_cn": "BSL 光影", "en_us": "BSL Only" },
                      "default_enabled": false,
                      "paths": ["shaderpacks/BSL.zip"]
                    }
                  ]
                }
                """);

        ReleaseBuilder builder = new ReleaseBuilder();
        CliException ex = assertThrows(CliException.class, () -> builder.build(
                new ReleaseBuilder.BuildRequest(
                        packDir, outDir, "https://cdn.example.com/pack/", "key-1", "1.0.0", "stable",
                        "2026-12-01T12:00:00+08:00", Map.of(), Map.of(), null, null,
                        OptionalLong.empty(), 100L * 1024 * 1024, null, true, true, false
                ),
                new PrintStream(new ByteArrayOutputStream()),
                new PrintStream(new ByteArrayOutputStream())
        ));
        assertTrue(ex.getMessage().contains("conflict"), "Expected conflict message, got: " + ex.getMessage());
        assertTrue(ex.getMessage().contains("shaderpacks/BSL.zip"), "Must name conflicting file");
        assertTrue(ex.getMessage().contains("all_shaders") && ex.getMessage().contains("bsl_only"),
                "Must list both overlapping group IDs");
    }

    @Test
    void p2_3_releaseBuilderSumsPwTomlDownloadSizeAndMarksUnknownWhenMissing(@TempDir Path tempDir) throws Exception {
        Path packDir = tempDir.resolve("pack-pwtoml");
        Path outDir = tempDir.resolve("out-pwtoml");
        Files.createDirectories(packDir.resolve("mods"));

        String modHashA = HashUtil.sha256Hex("MOD-A-PAYLOAD".getBytes(StandardCharsets.UTF_8));
        String modHashB = HashUtil.sha256Hex("MOD-B-PAYLOAD".getBytes(StandardCharsets.UTF_8));
        String modHashC = HashUtil.sha256Hex("MOD-C-PAYLOAD".getBytes(StandardCharsets.UTF_8));

        String pwWithSize1 = """
                name = "Shader Helper A"
                filename = "shader-helper-a.jar"
                side = "client"

                [download]
                url = "https://cdn.modrinth.com/data/a/shader-helper-a.jar"
                hash-format = "sha256"
                hash = "%s"
                size = 123456
                """.formatted(modHashA);
        String pwWithSize2 = """
                name = "Shader Helper B"
                filename = "shader-helper-b.jar"
                side = "client"

                [download]
                url = "https://cdn.modrinth.com/data/b/shader-helper-b.jar"
                hash-format = "sha256"
                hash = "%s"
                size = 654321
                """.formatted(modHashB);
        String pwMissingSize = """
                name = "No Size Mod"
                filename = "no-size-mod.jar"
                side = "client"

                [download]
                url = "https://cdn.modrinth.com/data/c/no-size-mod.jar"
                hash-format = "sha256"
                hash = "%s"
                """.formatted(modHashC);

        Files.writeString(packDir.resolve("mods/shader-helper-a.pw.toml"), pwWithSize1, StandardCharsets.UTF_8);
        Files.writeString(packDir.resolve("mods/shader-helper-b.pw.toml"), pwWithSize2, StandardCharsets.UTF_8);
        Files.writeString(packDir.resolve("mods/no-size-mod.pw.toml"), pwMissingSize, StandardCharsets.UTF_8);

        String idx = """
                hash-format = "sha256"

                [[files]]
                file = "mods/shader-helper-a.pw.toml"
                hash = "%s"
                metafile = true

                [[files]]
                file = "mods/shader-helper-b.pw.toml"
                hash = "%s"
                metafile = true

                [[files]]
                file = "mods/no-size-mod.pw.toml"
                hash = "%s"
                metafile = true
                """.formatted(
                HashUtil.sha256Hex(pwWithSize1.getBytes(StandardCharsets.UTF_8)),
                HashUtil.sha256Hex(pwWithSize2.getBytes(StandardCharsets.UTF_8)),
                HashUtil.sha256Hex(pwMissingSize.getBytes(StandardCharsets.UTF_8))
        );
        byte[] idxBytes = idx.getBytes(StandardCharsets.UTF_8);
        Files.write(packDir.resolve("index.toml"), idxBytes);
        Files.writeString(packDir.resolve("pack.toml"), """
                name = "PwSizePack"
                version = "1.0.0"
                pack-format = "packwiz:1.1.0"

                [index]
                file = "index.toml"
                hash-format = "sha256"
                hash = "%s"
                """.formatted(HashUtil.sha256Hex(idxBytes)), StandardCharsets.UTF_8);
        Files.writeString(packDir.resolve(".chiffon-build.json"), """
                {
                  "optional_groups": [
                    {
                      "id": "known_mods",
                      "name": { "zh_cn": "已知大小模组", "en_us": "Known Size Mods" },
                      "paths": ["mods/shader-helper-*.jar"]
                    },
                    {
                      "id": "unknown_mods",
                      "name": { "zh_cn": "未知大小模组", "en_us": "Unknown Size Mods" },
                      "paths": ["mods/no-size-*.jar"]
                    }
                  ]
                }
                """, StandardCharsets.UTF_8);

        KeyPair keyA = Ed25519Keys.generateKeyPair();
        HttpServer server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        server.setExecutor(Executors.newFixedThreadPool(2));
        server.createContext("/pack/", ex -> {
            String rel = ex.getRequestURI().getPath().substring("/pack/".length());
            Path f = outDir.resolve(rel).normalize();
            if (!f.startsWith(outDir) || !Files.isRegularFile(f)) {
                ex.sendResponseHeaders(404, -1);
                ex.close();
                return;
            }
            byte[] bytes = Files.readAllBytes(f);
            ex.sendResponseHeaders(200, bytes.length);
            ex.getResponseBody().write(bytes);
            ex.close();
        });
        server.start();
        try {
            String baseUrl = "http://127.0.0.1:" + server.getAddress().getPort() + "/pack/";
            ReleaseBuilder builder = new ReleaseBuilder();
            builder.build(
                    new ReleaseBuilder.BuildRequest(
                            packDir, outDir, baseUrl, "key-pwsize", "1.0.0", "stable",
                            "2026-12-01T12:00:00+08:00", Map.of(), Map.of(), null, null,
                            OptionalLong.empty(), 100L * 1024 * 1024, null, true, true, false
                    ),
                    new PrintStream(new ByteArrayOutputStream()),
                    new PrintStream(new ByteArrayOutputStream())
            );

            JsonValue.JsonObject releaseObj = StrictJsonParser.parseObject(Files.readAllBytes(outDir.resolve("release.json")));
            ReleaseManifest manifest = ReleaseManifestParser.parse(releaseObj, URI::create);
            assertEquals(2, manifest.optionalGroups().size());

            OptionalGroupSpec known = manifest.optionalGroups().get(0);
            assertEquals("known_mods", known.id());
            assertEquals(2, known.fileCount());
            assertEquals(123456L + 654321L, known.totalBytes(), "Must sum [download].size from .pw.toml");

            OptionalGroupSpec unknown = manifest.optionalGroups().get(1);
            assertEquals("unknown_mods", unknown.id());
            assertEquals(1, unknown.fileCount());
            assertEquals(-1L, unknown.totalBytes(), "Missing [download].size must record total_bytes = -1");

            // cli verify (skipping external Modrinth URLs) must pass with total_bytes = -1
            signRelease(outDir, keyA);
            ByteArrayOutputStream verifyOut = new ByteArrayOutputStream();
            ByteArrayOutputStream verifyErr = new ByteArrayOutputStream();
            int exit = CliApp.run(new String[]{
                    "verify",
                    "--release-url", baseUrl + "release.json",
                    "--key-id", "key-pwsize",
                    "--public-key", Ed25519Keys.encodePublicKeyBase64(keyA.getPublic()),
                    "--allowed-host", "cdn.modrinth.com",
                    "--skip-external-files"
            }, new PrintStream(verifyOut), new PrintStream(verifyErr));
            assertEquals(0, exit, "cli verify failed: " + verifyErr + verifyOut);
        } finally {
            server.stop(0);
        }
    }

    @Test
    void p2_3_buildRulesConfigRejectsInvalidOptionalGroupGraphs() throws Exception {
        // 1. Unknown group_id in requires
        JsonValue unknownReq = StrictJsonParser.parse("""
                [
                  { "id": "a", "name": { "en_us": "A" }, "paths": ["shaderpacks/a.zip"], "requires": ["missing_id"] }
                ]
                """);
        CliException ex1 = assertThrows(CliException.class,
                () -> dev.chiffonupdater.cli.build.BuildRulesConfig.parseOptionalGroups(unknownReq, "test"));
        assertTrue(ex1.getMessage().contains("unknown group_id 'missing_id'"), ex1.getMessage());

        // 2. Unknown group_id in conflicts
        JsonValue unknownConf = StrictJsonParser.parse("""
                [
                  { "id": "a", "name": { "en_us": "A" }, "paths": ["shaderpacks/a.zip"], "conflicts": ["ghost"] }
                ]
                """);
        CliException ex2 = assertThrows(CliException.class,
                () -> dev.chiffonupdater.cli.build.BuildRulesConfig.parseOptionalGroups(unknownConf, "test"));
        assertTrue(ex2.getMessage().contains("unknown group_id 'ghost'"), ex2.getMessage());

        // 3. Self-dependency
        JsonValue selfReq = StrictJsonParser.parse("""
                [
                  { "id": "a", "name": { "en_us": "A" }, "paths": ["shaderpacks/a.zip"], "requires": ["a"] }
                ]
                """);
        CliException ex3 = assertThrows(CliException.class,
                () -> dev.chiffonupdater.cli.build.BuildRulesConfig.parseOptionalGroups(selfReq, "test"));
        assertTrue(ex3.getMessage().contains("require itself"), ex3.getMessage());

        // 4. Self-conflict
        JsonValue selfConf = StrictJsonParser.parse("""
                [
                  { "id": "a", "name": { "en_us": "A" }, "paths": ["shaderpacks/a.zip"], "conflicts": ["a"] }
                ]
                """);
        CliException ex4 = assertThrows(CliException.class,
                () -> dev.chiffonupdater.cli.build.BuildRulesConfig.parseOptionalGroups(selfConf, "test"));
        assertTrue(ex4.getMessage().contains("conflict with itself"), ex4.getMessage());

        // 5. Same group in both requires and conflicts
        JsonValue contradictory = StrictJsonParser.parse("""
                [
                  { "id": "a", "name": { "en_us": "A" }, "paths": ["shaderpacks/a.zip"], "requires": ["b"], "conflicts": ["b"] },
                  { "id": "b", "name": { "en_us": "B" }, "paths": ["shaderpacks/b.zip"] }
                ]
                """);
        CliException ex5 = assertThrows(CliException.class,
                () -> dev.chiffonupdater.cli.build.BuildRulesConfig.parseOptionalGroups(contradictory, "test"));
        assertTrue(ex5.getMessage().contains("both 'requires' and 'conflicts'"), ex5.getMessage());

        // 6. Circular requires cycle (a -> b -> c -> a)
        JsonValue cycle = StrictJsonParser.parse("""
                [
                  { "id": "a", "name": { "en_us": "A" }, "paths": ["shaderpacks/a.zip"], "requires": ["b"] },
                  { "id": "b", "name": { "en_us": "B" }, "paths": ["shaderpacks/b.zip"], "requires": ["c"] },
                  { "id": "c", "name": { "en_us": "C" }, "paths": ["shaderpacks/c.zip"], "requires": ["a"] }
                ]
                """);
        CliException ex6 = assertThrows(CliException.class,
                () -> dev.chiffonupdater.cli.build.BuildRulesConfig.parseOptionalGroups(cycle, "test"));
        assertTrue(ex6.getMessage().contains("Circular 'requires' dependency"), ex6.getMessage());

        // 7. Valid DAG with requires & conflicts passes cleanly
        JsonValue validDag = StrictJsonParser.parse("""
                [
                  { "id": "iris", "name": { "en_us": "Iris" }, "paths": ["mods/iris.jar"] },
                  { "id": "bsl", "name": { "en_us": "BSL" }, "paths": ["shaderpacks/bsl.zip"], "requires": ["iris"], "conflicts": ["comp"] },
                  { "id": "comp", "name": { "en_us": "Comp" }, "paths": ["shaderpacks/comp.zip"], "requires": ["iris"], "conflicts": ["bsl"] }
                ]
                """);
        assertEquals(3, dev.chiffonupdater.cli.build.BuildRulesConfig.parseOptionalGroups(validDag, "test").size());
    }

    private static void signRelease(Path outDir, KeyPair keyA) throws IOException {
        byte[] raw = Files.readAllBytes(outDir.resolve("release.json"));
        String sig = Ed25519Signer.signBase64(raw, keyA.getPrivate());
        Files.writeString(outDir.resolve("release.json.sig"), sig + "\n", StandardCharsets.UTF_8);
    }

    private static void createSamplePackWithOptionalFiles(Path packDir, String buildRulesJson) throws IOException {
        Files.createDirectories(packDir.resolve("mods"));
        Files.createDirectories(packDir.resolve("shaderpacks"));
        Files.createDirectories(packDir.resolve("resourcepacks"));

        Map<String, byte[]> files = Map.of(
                "mods/core-mod.jar", "CORE-MOD-BYTES-12345".getBytes(StandardCharsets.UTF_8),
                "shaderpacks/BSL.zip", "BSL-SHADER-DATA-0123456789".getBytes(StandardCharsets.UTF_8),
                "shaderpacks/Complementary.zip", "COMPLEMENTARY-SHADER-PAYLOAD-ABCDEFGHIJ".getBytes(StandardCharsets.UTF_8),
                "resourcepacks/HD-Textures.zip", "HD-TEXTURE-PACK-BIG-PAYLOAD-0000111122223333".getBytes(StandardCharsets.UTF_8),
                "resourcepacks/Default-UI.zip", "REQUIRED-UI-PACK".getBytes(StandardCharsets.UTF_8)
        );

        StringBuilder idx = new StringBuilder("hash-format = \"sha256\"\n");
        for (Map.Entry<String, byte[]> e : files.entrySet()) {
            Path p = packDir.resolve(e.getKey());
            Files.write(p, e.getValue());
            idx.append("\n[[files]]\n")
                    .append("file = \"").append(e.getKey()).append("\"\n")
                    .append("hash = \"").append(HashUtil.sha256Hex(e.getValue())).append("\"\n");
        }
        byte[] idxBytes = idx.toString().getBytes(StandardCharsets.UTF_8);
        Files.write(packDir.resolve("index.toml"), idxBytes);

        String packToml = """
                name = "Stage11Pack"
                version = "1.0.0"
                pack-format = "packwiz:1.1.0"

                [index]
                file = "index.toml"
                hash-format = "sha256"
                hash = "%s"
                """.formatted(HashUtil.sha256Hex(idxBytes));
        Files.writeString(packDir.resolve("pack.toml"), packToml, StandardCharsets.UTF_8);
        Files.writeString(packDir.resolve(".chiffon-build.json"), buildRulesJson, StandardCharsets.UTF_8);
    }
}
