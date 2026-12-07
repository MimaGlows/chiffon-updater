package dev.chiffonupdater.cli;

import com.sun.net.httpserver.HttpServer;
import dev.chiffonupdater.cli.build.ReleaseBuilder;
import dev.chiffonupdater.core.crypto.Ed25519Keys;
import dev.chiffonupdater.core.crypto.Ed25519Signer;
import dev.chiffonupdater.core.crypto.HashUtil;
import dev.chiffonupdater.core.json.JsonValue;
import dev.chiffonupdater.core.json.StrictJsonParser;
import dev.chiffonupdater.core.manifest.OptionalCategory;
import dev.chiffonupdater.core.manifest.OptionalItemSpec;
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
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.OptionalLong;
import java.util.concurrent.Executors;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * v0.2.1 CLI tests covering folder-level {@code optional_categories[]} / {@code optional_items[]}
 * emission in {@code release.json}, hard server-index isolation (even for optional {@code both}-side mods),
 * zero {@code installedState} in release manifests, and {@code cli verify} tamper rejection.
 */
class OptionalItemsAndMigrationTest {

    @Test
    void cliBuildEmitsOptionalCategoriesAndItemsExcludesOptionalBothModFromServerIndexAndVerifies(@TempDir Path tempDir) throws Exception {
        Path packDir = tempDir.resolve("pack");
        Path outDir = tempDir.resolve("out");
        createPackWithOptionalShaderRpAndBothMod(packDir);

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
                            packDir, outDir, baseUrl, "key-v021", "0.2.1", "stable",
                            "2026-12-07T12:00:00+08:00", Map.of(), Map.of(), null, null,
                            OptionalLong.empty(), 100L * 1024 * 1024, null, true, true, false
                    ),
                    new PrintStream(new ByteArrayOutputStream()),
                    new PrintStream(new ByteArrayOutputStream())
            );

            // 1. Parse release.json and verify optional_categories + optional_items + NO installedState
            byte[] releaseBytes = Files.readAllBytes(outDir.resolve("release.json"));
            String releaseJsonStr = new String(releaseBytes, StandardCharsets.UTF_8);
            assertFalse(releaseJsonStr.contains("installedState"), "release.json must never contain installedState");
            assertFalse(releaseJsonStr.contains("installed_state"), "release.json must never contain installed_state");

            JsonValue.JsonObject releaseObj = StrictJsonParser.parseObject(releaseBytes);
            ReleaseManifest manifest = ReleaseManifestParser.parse(releaseObj, URI::create);

            assertFalse(manifest.optionalCategories().isEmpty(), "Expected optional_categories[]");
            assertEquals(3, manifest.optionalItems().size(), "Expected 3 optional items (shader + rp + optional both mod)");

            Map<String, OptionalItemSpec> itemsByPath = new LinkedHashMap<>();
            for (OptionalItemSpec item : manifest.optionalItems()) {
                itemsByPath.put(item.targetRelPath(), item);
            }
            assertEquals(OptionalCategory.SHADERPACK, itemsByPath.get("shaderpacks/Complementary.zip").category());
            assertEquals(OptionalCategory.RESOURCEPACK, itemsByPath.get("resourcepacks/HD-UI.zip").category());
            assertEquals(OptionalCategory.MOD, itemsByPath.get("mods/opt-both-mod.jar").category());

            // 2. Client index tags optional files with both group AND optional-item-id
            IndexToml clientIdx = IndexTomlParser.parse(
                    Files.readAllBytes(outDir.resolve(built.indexFileName())),
                    new PathSafetyPolicy()
            );
            Map<String, IndexFileEntry> clientByPath = new LinkedHashMap<>();
            for (IndexFileEntry e : clientIdx.files()) {
                clientByPath.put(e.effectiveLocalRelativePath(), e);
            }
            assertNull(clientByPath.get("mods/required-core.jar").optionalItemId());
            assertNotNull(clientByPath.get("shaderpacks/Complementary.zip").optionalItemId());
            assertNotNull(clientByPath.get("resourcepacks/HD-UI.zip").optionalItemId());
            assertNotNull(clientByPath.get("mods/opt-both-mod.jar").optionalItemId());
            assertEquals(
                    itemsByPath.get("mods/opt-both-mod.jar").id(),
                    clientByPath.get("mods/opt-both-mod.jar").optionalItemId()
            );

            // 3. Server index HARD ISOLATION: must contain required-core.jar, MUST NOT contain opt-both-mod.jar!
            IndexToml serverIdx = IndexTomlParser.parse(
                    Files.readAllBytes(outDir.resolve(built.serverIndexFileName())),
                    new PathSafetyPolicy()
            );
            boolean hasRequired = false;
            for (IndexFileEntry e : serverIdx.files()) {
                assertNull(e.group(), "server index must never carry optional group");
                assertNull(e.optionalItemId(), "server index must never carry optional-item-id");
                assertFalse("mods/opt-both-mod.jar".equals(e.effectiveLocalRelativePath()),
                        "Optional both-side mod MUST NEVER leak into server index!");
                if ("mods/required-core.jar".equals(e.effectiveLocalRelativePath())) {
                    hasRequired = true;
                }
            }
            assertTrue(hasRequired, "Required both-side mod must remain in server index");

            // 4. Sign & verify passes cleanly
            signRelease(outDir, keyA);
            String pubB64 = Ed25519Keys.encodePublicKeyBase64(keyA.getPublic());
            ByteArrayOutputStream verifyOut = new ByteArrayOutputStream();
            ByteArrayOutputStream verifyErr = new ByteArrayOutputStream();
            int exit = CliApp.run(new String[]{
                    "verify",
                    "--release-url", baseUrl + "release.json",
                    "--key-id", "key-v021",
                    "--public-key", pubB64
            }, new PrintStream(verifyOut), new PrintStream(verifyErr));
            assertEquals(0, exit, "cli verify failed: " + verifyErr + verifyOut);
            assertTrue(verifyOut.toString(StandardCharsets.UTF_8).contains("optional_items   : 3 item(s)"));

            // 5. Tamper test A: corrupt optional_categories item_count -> cli verify MUST reject!
            String tampered = releaseJsonStr.replace("\"item_count\": 1", "\"item_count\": 77");
            assertNotEquals(releaseJsonStr, tampered);
            Files.writeString(outDir.resolve("release.json"), tampered, StandardCharsets.UTF_8);
            signRelease(outDir, keyA);

            ByteArrayOutputStream tamperErr = new ByteArrayOutputStream();
            int tamperExit = CliApp.run(new String[]{
                    "verify",
                    "--release-url", baseUrl + "release.json",
                    "--key-id", "key-v021",
                    "--public-key", pubB64
            }, new PrintStream(new ByteArrayOutputStream()), new PrintStream(tamperErr));
            assertNotEquals(0, tamperExit, "cli verify must reject tampered optional_categories item_count");
            assertTrue(tamperErr.toString(StandardCharsets.UTF_8).contains("item_count"),
                    "Expected item_count mismatch error, got: " + tamperErr);

            // 6. Tamper test B (P2-07): remove an optional item from index-client.toml while keeping it in release.json -> verify MUST reject!
            Files.write(outDir.resolve("release.json"), releaseBytes);
            Path clientIdxPath = outDir.resolve(built.indexFileName());
            String origIdx = Files.readString(clientIdxPath, StandardCharsets.UTF_8);
            // Strip the Complementary.zip [[files]] block from index-client.toml and re-hash pack.toml -> release.json
            int pathHit = origIdx.indexOf("shaderpacks/Complementary.zip");
            assertTrue(pathHit > 0, "Expected Complementary.zip entry in index-client.toml");
            int blockStart = origIdx.lastIndexOf("[[files]]", pathHit);
            int nextBlock = origIdx.indexOf("[[files]]", pathHit);
            String strippedIdx = nextBlock >= 0
                    ? origIdx.substring(0, blockStart) + origIdx.substring(nextBlock)
                    : origIdx.substring(0, blockStart);
            byte[] strippedIdxBytes = strippedIdx.getBytes(StandardCharsets.UTF_8);
            Files.write(clientIdxPath, strippedIdxBytes);
            String newIdxSha = HashUtil.sha256Hex(strippedIdxBytes);

            Path packTomlPath = outDir.resolve("pack.toml");
            String updatedPack = Files.readString(packTomlPath, StandardCharsets.UTF_8)
                    .replace(built.indexSha256(), newIdxSha);
            byte[] updatedPackBytes = updatedPack.getBytes(StandardCharsets.UTF_8);
            Files.write(packTomlPath, updatedPackBytes);
            String newPackSha = HashUtil.sha256Hex(updatedPackBytes);

            // Remove optional_groups so optional_items reverse coverage check is exercised directly
            String ghostRelease = releaseJsonStr
                    .replace(built.packSha256(), newPackSha)
                    .replace("\"file_count\": 1", "\"file_count\": -1");
            Files.writeString(outDir.resolve("release.json"), ghostRelease, StandardCharsets.UTF_8);
            signRelease(outDir, keyA);

            ByteArrayOutputStream ghostErr = new ByteArrayOutputStream();
            int ghostExit = CliApp.run(new String[]{
                    "verify",
                    "--release-url", baseUrl + "release.json",
                    "--key-id", "key-v021",
                    "--public-key", pubB64
            }, new PrintStream(new ByteArrayOutputStream()), new PrintStream(ghostErr));
            assertNotEquals(0, ghostExit, "cli verify must reject optional_item missing from index-client.toml");
        } finally {
            server.stop(0);
        }
    }

    @Test
    void p2_02_cliBuildExplicitlyRejectsOptionalGroupsTargetingSaves(@TempDir Path tempDir) throws Exception {
        Path packDir = tempDir.resolve("pack-saves");
        Path outDir = tempDir.resolve("out-saves");
        Files.createDirectories(packDir.resolve("saves/MyWorld"));
        byte[] lvl = "LEVEL-NBT".getBytes(StandardCharsets.UTF_8);
        Files.write(packDir.resolve("saves/MyWorld/level.dat"), lvl);
        String idx = """
                hash-format = "sha256"

                [[files]]
                file = "saves/MyWorld/level.dat"
                hash = "%s"
                """.formatted(HashUtil.sha256Hex(lvl));
        Files.writeString(packDir.resolve("index.toml"), idx, StandardCharsets.UTF_8);
        String packToml = """
                name = "cli-saves-reject"
                author = "tester"
                version = "0.2.2"
                pack-format = "packwiz:1.1.0"

                [index]
                file = "index.toml"
                hash-format = "sha256"
                hash = "%s"

                [versions]
                minecraft = "1.21.1"
                neoforge = "21.1.140"
                """.formatted(HashUtil.sha256Hex(idx.getBytes(StandardCharsets.UTF_8)));
        Files.writeString(packDir.resolve("pack.toml"), packToml, StandardCharsets.UTF_8);
        Files.writeString(packDir.resolve(".chiffon-build.json"), """
                {
                  "exclude_paths": [],
                  "optional_groups": [
                    {
                      "id": "client_saves",
                      "name": { "zh_cn": "存档", "en_us": "Saves" },
                      "default_enabled": false,
                      "paths": ["saves/**"]
                    }
                  ]
                }
                """, StandardCharsets.UTF_8);

        ReleaseBuilder builder = new ReleaseBuilder();
        CliException ex = org.junit.jupiter.api.Assertions.assertThrows(CliException.class, () -> builder.build(
                new ReleaseBuilder.BuildRequest(
                        packDir, outDir, "https://cdn.example.com/pack/", "key-v022", "0.2.2", "stable",
                        "2026-12-07T14:00:00+08:00", Map.of(), Map.of(), null, null,
                        OptionalLong.empty(), 100L * 1024 * 1024, null, true, true, false
                ),
                new PrintStream(new ByteArrayOutputStream()),
                new PrintStream(new ByteArrayOutputStream())
        ));
        assertTrue(ex.getMessage().contains("saves/") || ex.getMessage().contains("SAVES"),
                "Expected explicit SAVES rejection message, got: " + ex.getMessage());
    }

    private static void createPackWithOptionalShaderRpAndBothMod(Path packDir) throws IOException {
        Files.createDirectories(packDir.resolve("mods"));
        Files.createDirectories(packDir.resolve("shaderpacks"));
        Files.createDirectories(packDir.resolve("resourcepacks"));

        byte[] reqMod = "REQUIRED-CORE-MOD-BYTES".getBytes(StandardCharsets.UTF_8);
        byte[] optBothMod = "OPTIONAL-BOTH-MOD-BYTES".getBytes(StandardCharsets.UTF_8);
        byte[] shader = "COMPLEMENTARY-SHADER-BYTES".getBytes(StandardCharsets.UTF_8);
        byte[] rp = "HD-UI-RESOURCEPACK-BYTES".getBytes(StandardCharsets.UTF_8);

        Files.write(packDir.resolve("mods/required-core.jar"), reqMod);
        Files.write(packDir.resolve("mods/opt-both-mod.jar"), optBothMod);
        Files.write(packDir.resolve("shaderpacks/Complementary.zip"), shader);
        Files.write(packDir.resolve("resourcepacks/HD-UI.zip"), rp);

        String idx = """
                hash-format = "sha256"

                [[files]]
                file = "mods/required-core.jar"
                hash = "%s"

                [[files]]
                file = "mods/opt-both-mod.jar"
                hash = "%s"

                [[files]]
                file = "shaderpacks/Complementary.zip"
                hash = "%s"

                [[files]]
                file = "resourcepacks/HD-UI.zip"
                hash = "%s"
                """.formatted(
                HashUtil.sha256Hex(reqMod),
                HashUtil.sha256Hex(optBothMod),
                HashUtil.sha256Hex(shader),
                HashUtil.sha256Hex(rp)
        );
        Files.writeString(packDir.resolve("index.toml"), idx, StandardCharsets.UTF_8);

        String packToml = """
                name = "v021-cli-test"
                author = "tester"
                version = "0.2.1"
                pack-format = "packwiz:1.1.0"

                [index]
                file = "index.toml"
                hash-format = "sha256"
                hash = "%s"

                [versions]
                minecraft = "1.21.1"
                neoforge = "21.1.140"
                """.formatted(HashUtil.sha256Hex(idx.getBytes(StandardCharsets.UTF_8)));
        Files.writeString(packDir.resolve("pack.toml"), packToml, StandardCharsets.UTF_8);

        String buildCfg = """
                {
                  "optional_groups": [
                    {
                      "id": "shaders",
                      "name": { "zh_cn": "光影", "en_us": "Shaders" },
                      "default_enabled": false,
                      "paths": ["shaderpacks/**"]
                    },
                    {
                      "id": "hd_rp",
                      "name": { "zh_cn": "高清材质", "en_us": "HD RP" },
                      "default_enabled": true,
                      "paths": ["resourcepacks/HD-UI.zip"]
                    },
                    {
                      "id": "opt_mods",
                      "name": { "zh_cn": "可选模组", "en_us": "Optional Mods" },
                      "default_enabled": false,
                      "paths": ["mods/opt-both-mod.jar"]
                    }
                  ]
                }
                """;
        Files.writeString(packDir.resolve(".chiffon-build.json"), buildCfg, StandardCharsets.UTF_8);
    }

    private static void signRelease(Path outDir, KeyPair keyA) throws IOException {
        byte[] releaseBytes = Files.readAllBytes(outDir.resolve("release.json"));
        String sig = Ed25519Signer.signBase64(releaseBytes, keyA.getPrivate());
        Files.writeString(outDir.resolve("release.json.sig"), sig + "\n", StandardCharsets.UTF_8);
    }
}
