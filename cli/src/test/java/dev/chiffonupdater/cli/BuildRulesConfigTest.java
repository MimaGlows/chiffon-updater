package dev.chiffonupdater.cli;

import dev.chiffonupdater.cli.build.BuildRulesConfig;
import dev.chiffonupdater.cli.build.PackPreFlightChecker;
import dev.chiffonupdater.cli.build.ReleaseBuilder;
import dev.chiffonupdater.core.crypto.HashUtil;
import dev.chiffonupdater.core.json.JsonValue;
import dev.chiffonupdater.core.json.StrictJsonParser;
import dev.chiffonupdater.core.manifest.ApplyMode;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.io.ByteArrayOutputStream;
import java.io.PrintStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Map;
import java.util.OptionalLong;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * Unit tests for {@link BuildRulesConfig}, {@link PackPreFlightChecker}, and {@link ReleaseBuilder}
 * validating {@code mcef_runtime} build declarations and rejection of invalid configurations.
 */
class BuildRulesConfigTest {
    private static final String HASH_A = "a".repeat(64);
    private static final String HASH_B = "b".repeat(64);

    @Test
    void parsesValidMcefRuntimeInBuildRulesAndEmitsIntoReleaseJson(@TempDir Path tempDir) throws Exception {
        Path packDir = tempDir.resolve("pack");
        Path outDir = tempDir.resolve("out");
        createMinimalPack(packDir, """
                {
                  "use_defaults": true,
                  "optional_groups": [
                    {
                      "id": "web_background",
                      "name": { "zh_cn": "网页背景", "en_us": "Web Background" },
                      "default_enabled": false,
                      "apply_mode": "reload_resources",
                      "paths": ["mods/sample.jar"]
                    }
                  ],
                  "mcef_runtime": {
                    "win32-x64": {
                      "version": "2.1.6",
                      "url": "https://cdn.example.com/mcef/windows_amd64.tar.gz",
                      "archive_sha256": "%s",
                      "archive_bytes": 1048576,
                      "uncompressed_bytes": 4194304,
                      "target_dir": "mods/mcef-libraries/windows_amd64",
                      "checksum_file": "mods/mcef-libraries/windows_amd64.tar.gz.sha256",
                      "required_files": {
                        "d3dcompiler_47.dll": "%s"
                      },
                      "group": "web_background",
                      "fallback_mirror": "https://mirror.example.com/mcef",
                      "manage_mcef_properties": true
                    }
                  }
                }
                """.formatted(HASH_A, HASH_B), """
                {
                  "allowed_hosts": ["cdn.example.com", "mirror.example.com"]
                }
                """);

        BuildRulesConfig loaded = BuildRulesConfig.loadForPack(packDir);
        assertEquals(1, loaded.mcefRuntime().size());
        assertEquals("2.1.6", loaded.mcefRuntime().get("win32-x64").version());

        ByteArrayOutputStream outBuf = new ByteArrayOutputStream();
        ByteArrayOutputStream errBuf = new ByteArrayOutputStream();
        ReleaseBuilder builder = new ReleaseBuilder();
        ReleaseBuilder.BuildResult result = builder.build(
                new ReleaseBuilder.BuildRequest(
                        packDir,
                        outDir,
                        "https://cdn.example.com/pack",
                        "maintainer-2026",
                        "5.4.0",
                        "stable",
                        "2026-12-02T20:00:00+08:00",
                        Map.of(),
                        Map.of(),
                        null,
                        null,
                        OptionalLong.empty(),
                        128L * 1024L * 1024L,
                        null,
                        true,
                        true,
                        false,
                        null,
                        null,
                        null,
                        true
                ),
                new PrintStream(outBuf, true, StandardCharsets.UTF_8),
                new PrintStream(errBuf, true, StandardCharsets.UTF_8)
        );

        JsonValue.JsonObject releaseJson = StrictJsonParser.parseObject(Files.readAllBytes(result.releaseJsonPath()));
        JsonValue mcefVal = releaseJson.get("mcef_runtime");
        assertNotNull(mcefVal);
        JsonValue.JsonObject mcefObj = (JsonValue.JsonObject) mcefVal;
        assertTrue(mcefObj.containsKey("win32-x64"));

        // Bound optional group must have been upgraded to apply_mode = "restart"
        JsonValue.JsonArray groupsArr = (JsonValue.JsonArray) releaseJson.get("optional_groups");
        JsonValue.JsonObject grp0 = (JsonValue.JsonObject) groupsArr.get(0);
        assertEquals(ApplyMode.RESTART.jsonValue(), ((JsonValue.JsonString) grp0.get("apply_mode")).value());
    }

    @Test
    void rejectsNonHttpsOutOfBoundsTargetEmptyRequiredFilesInvalidHashUnknownGroupAndDisallowedHost(@TempDir Path tempDir) throws Exception {
        // 1. Non-HTTPS URL
        Path p1 = tempDir.resolve("bad-http");
        writeBuildRules(p1, mcefBuildRules("http://cdn.example.com/mcef.zip", "mods/mcef-libraries/windows_amd64",
                "\"d3dcompiler_47.dll\": \"" + HASH_B + "\"", null));
        assertThrows(CliException.class, () -> BuildRulesConfig.loadForPack(p1));

        // 2. target_dir outside mods/mcef-libraries/
        Path p2 = tempDir.resolve("bad-target");
        writeBuildRules(p2, mcefBuildRules("https://cdn.example.com/mcef.zip", "config/evil",
                "\"d3dcompiler_47.dll\": \"" + HASH_B + "\"", null));
        assertThrows(CliException.class, () -> BuildRulesConfig.loadForPack(p2));

        // 3. empty required_files
        Path p3 = tempDir.resolve("empty-req");
        writeBuildRules(p3, mcefBuildRules("https://cdn.example.com/mcef.zip", "mods/mcef-libraries/windows_amd64",
                "", null));
        assertThrows(CliException.class, () -> BuildRulesConfig.loadForPack(p3));

        // 4. invalid SHA-256 hash
        Path p4 = tempDir.resolve("bad-hash");
        writeBuildRules(p4, mcefBuildRules("https://cdn.example.com/mcef.zip", "mods/mcef-libraries/windows_amd64",
                "\"d3dcompiler_47.dll\": \"12345\"", null));
        assertThrows(CliException.class, () -> BuildRulesConfig.loadForPack(p4));

        // 5. unknown group reference
        Path p5 = tempDir.resolve("unknown-group");
        writeBuildRules(p5, mcefBuildRules("https://cdn.example.com/mcef.zip", "mods/mcef-libraries/windows_amd64",
                "\"d3dcompiler_47.dll\": \"" + HASH_B + "\"", "missing_group"));
        assertThrows(CliException.class, () -> BuildRulesConfig.loadForPack(p5));

        // 6. URL host not in pack's config/chiffon-updater.json allowed_hosts -> caught by PackPreFlightChecker
        Path p6 = tempDir.resolve("bad-host");
        createMinimalPack(p6, mcefBuildRules("https://untrusted.example.org/mcef.zip", "mods/mcef-libraries/windows_amd64",
                "\"d3dcompiler_47.dll\": \"" + HASH_B + "\"", null), """
                {
                  "allowed_hosts": ["cdn.example.com"]
                }
                """);
        CliException hostEx = assertThrows(
                CliException.class,
                () -> new PackPreFlightChecker().check(p6, null, true)
        );
        assertTrue(hostEx.getMessage().contains("allowed_hosts"));
    }

    private static void writeBuildRules(Path dir, String json) throws Exception {
        Files.createDirectories(dir);
        Files.writeString(dir.resolve(".chiffon-build.json"), json, StandardCharsets.UTF_8);
    }

    private static void createMinimalPack(Path packDir, String buildRulesJson, String updaterConfigJson) throws Exception {
        Files.createDirectories(packDir.resolve("mods"));
        Files.createDirectories(packDir.resolve("config"));
        byte[] modBytes = "SAMPLE-MOD-BYTES".getBytes(StandardCharsets.UTF_8);
        Files.write(packDir.resolve("mods/sample.jar"), modBytes);
        String modSha = HashUtil.sha256Hex(modBytes);

        if (updaterConfigJson != null) {
            Files.writeString(packDir.resolve("config/chiffon-updater.json"), updaterConfigJson, StandardCharsets.UTF_8);
        }
        String indexToml = """
                hash-format = "sha256"

                [[files]]
                file = "mods/sample.jar"
                hash = "%s"
                """.formatted(modSha);
        byte[] indexBytes = indexToml.getBytes(StandardCharsets.UTF_8);
        Files.write(packDir.resolve("index.toml"), indexBytes);
        String packToml = """
                name = "Test Pack"
                version = "5.4.0"
                pack-format = "packwiz:1.1.0"

                [index]
                file = "index.toml"
                hash-format = "sha256"
                hash = "%s"
                """.formatted(HashUtil.sha256Hex(indexBytes));
        Files.writeString(packDir.resolve("pack.toml"), packToml, StandardCharsets.UTF_8);
        Files.writeString(packDir.resolve(".chiffon-build.json"), buildRulesJson, StandardCharsets.UTF_8);
    }

    private static String mcefBuildRules(String url, String targetDir, String requiredFilesInner, String groupId) {
        String groupLine = groupId == null ? "" : ",\"group\": \"" + groupId + "\"";
        return """
                {
                  "use_defaults": true,
                  "mcef_runtime": {
                    "win32-x64": {
                      "version": "2.1.6",
                      "url": "%s",
                      "archive_sha256": "%s",
                      "target_dir": "%s",
                      "required_files": { %s }%s
                    }
                  }
                }
                """.formatted(url, HASH_A, targetDir, requiredFilesInner, groupLine);
    }
}
