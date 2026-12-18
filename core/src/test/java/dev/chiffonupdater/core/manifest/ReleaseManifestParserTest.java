package dev.chiffonupdater.core.manifest;

import dev.chiffonupdater.core.download.UrlValidator;
import dev.chiffonupdater.core.json.JsonValue;
import dev.chiffonupdater.core.json.StrictJsonParser;
import dev.chiffonupdater.core.security.HostPolicy;
import org.junit.jupiter.api.Test;

import java.nio.charset.StandardCharsets;
import java.util.List;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * Unit tests for {@link ReleaseManifestParser} covering {@code mcef_runtime} parsing, backward
 * compatibility with legacy manifests, and strict security validation.
 */
class ReleaseManifestParserTest {
    private static final String HASH_A = "a".repeat(64);
    private static final String HASH_B = "b".repeat(64);
    private static final String HASH_C = "c".repeat(64);

    private static final HostPolicy POLICY = new HostPolicy(List.of("cdn.example.com", "mirror.example.com"));
    // DNS-free validator: these unit tests must not depend on cdn.example.com resolving.
    private static final UrlValidator VALIDATOR = UrlValidator.fromHostPolicy(POLICY, true, null);

    @Test
    void parsesValidMcefRuntimeAndUpgradesBoundGroupApplyModeToRestart() {
        String json = """
                {
                  "schema_version": 1,
                  "version": "5.4.0",
                  "channel": "stable",
                  "published": "2026-12-02T20:00:00+08:00",
                  "key_id": "maintainer-2026",
                  "pack": {
                    "url": "https://cdn.example.com/pack/pack.toml",
                    "sha256": "%s"
                  },
                  "optional_groups": [
                    {
                      "id": "web_background",
                      "name": { "zh_cn": "网页背景", "en_us": "Web Background" },
                      "default_enabled": false,
                      "apply_mode": "reload_resources"
                    }
                  ],
                  "mcef_runtime": {
                    "win32-x64": {
                      "version": "2.1.6",
                      "url": "https://cdn.example.com/mcef/windows_amd64-2.1.6.tar.gz",
                      "archive_sha256": "%s",
                      "archive_bytes": 94371840,
                      "uncompressed_bytes": 245760000,
                      "target_dir": "mods/mcef-libraries/windows_amd64",
                      "checksum_file": "mods/mcef-libraries/windows_amd64.tar.gz.sha256",
                      "checksum_content": "SHA256-TEST-CONTENT",
                      "required_files": {
                        "d3dcompiler_47.dll": "%s",
                        "libcef.dll": "%s"
                      },
                      "group": "web_background",
                      "fallback_mirror": "https://mirror.example.com/mcef",
                      "manage_mcef_properties": true
                    }
                  }
                }
                """.formatted(HASH_A, HASH_B, HASH_C, HASH_A);

        JsonValue.JsonObject root = StrictJsonParser.parseObject(json.getBytes(StandardCharsets.UTF_8));
        ReleaseManifest manifest = ReleaseManifestParser.parse(root, VALIDATOR);

        assertEquals(1, manifest.mcefRuntime().size());
        McefRuntimeArtifact art = manifest.mcefRuntime().get("win32-x64");
        assertEquals("2.1.6", art.version());
        assertEquals("https://cdn.example.com/mcef/windows_amd64-2.1.6.tar.gz", art.url().toASCIIString());
        assertEquals(HASH_B, art.archiveSha256());
        assertEquals(94371840L, art.archiveBytes().orElseThrow());
        assertEquals(245760000L, art.uncompressedBytes().orElseThrow());
        assertEquals("mods/mcef-libraries/windows_amd64", art.targetDir());
        assertEquals("mods/mcef-libraries/windows_amd64.tar.gz.sha256", art.checksumFile().orElseThrow());
        assertEquals("SHA256-TEST-CONTENT", art.effectiveChecksumContent());
        assertEquals(2, art.requiredFiles().size());
        assertEquals("web_background", art.group().orElseThrow());
        assertEquals("https://mirror.example.com/mcef", art.fallbackMirror().orElseThrow().toASCIIString());
        assertTrue(art.manageMcefProperties());

        // Bound optional group must be forced to ApplyMode.RESTART
        assertEquals(ApplyMode.RESTART, manifest.optionalGroups().get(0).applyMode());
    }

    @Test
    void legacyManifestWithoutMcefRuntimeRemainsBackwardCompatible() {
        String json = """
                {
                  "schema_version": 1,
                  "version": "5.3.8",
                  "channel": "stable",
                  "published": "2026-12-02T20:00:00+08:00",
                  "key_id": "maintainer-2026",
                  "pack": {
                    "url": "https://cdn.example.com/pack/pack.toml",
                    "sha256": "%s"
                  }
                }
                """.formatted(HASH_A);

        ReleaseManifest manifest = ReleaseManifestParser.parse(
                StrictJsonParser.parseObject(json.getBytes(StandardCharsets.UTF_8)),
                VALIDATOR
        );
        assertTrue(manifest.mcefRuntime().isEmpty());
    }

    @Test
    void rejectsNonHttpsUrlAndDisallowedHost() {
        String httpUrlJson = manifestWithMcef(
                "http://cdn.example.com/mcef/windows_amd64.zip",
                "mods/mcef-libraries/windows_amd64",
                "\"d3dcompiler_47.dll\": \"" + HASH_C + "\"",
                null
        );
        SignatureChainException httpEx = assertThrows(
                SignatureChainException.class,
                () -> ReleaseManifestParser.parse(StrictJsonParser.parseObject(httpUrlJson.getBytes(StandardCharsets.UTF_8)), VALIDATOR)
        );
        assertEquals(SignatureChainException.ErrorCode.URL_POLICY_VIOLATION, httpEx.getErrorCode());

        String badHostJson = manifestWithMcef(
                "https://evil.example.org/mcef/windows_amd64.zip",
                "mods/mcef-libraries/windows_amd64",
                "\"d3dcompiler_47.dll\": \"" + HASH_C + "\"",
                null
        );
        SignatureChainException hostEx = assertThrows(
                SignatureChainException.class,
                () -> ReleaseManifestParser.parse(StrictJsonParser.parseObject(badHostJson.getBytes(StandardCharsets.UTF_8)), VALIDATOR)
        );
        assertEquals(SignatureChainException.ErrorCode.URL_POLICY_VIOLATION, hostEx.getErrorCode());
    }

    @Test
    void rejectsOutOfBoundsTargetDirEmptyRequiredFilesInvalidHashAndUnknownGroup() {
        // 1. target_dir outside mods/mcef-libraries/
        String badTargetDir = manifestWithMcef(
                "https://cdn.example.com/mcef/windows_amd64.zip",
                "mods/other-dir",
                "\"d3dcompiler_47.dll\": \"" + HASH_C + "\"",
                null
        );
        assertThrows(
                SignatureChainException.class,
                () -> ReleaseManifestParser.parse(StrictJsonParser.parseObject(badTargetDir.getBytes(StandardCharsets.UTF_8)), VALIDATOR)
        );

        // 2. target_dir equal to mods/mcef-libraries root (must be platform subdir)
        String rootTargetDir = manifestWithMcef(
                "https://cdn.example.com/mcef/windows_amd64.zip",
                "mods/mcef-libraries",
                "\"d3dcompiler_47.dll\": \"" + HASH_C + "\"",
                null
        );
        assertThrows(
                SignatureChainException.class,
                () -> ReleaseManifestParser.parse(StrictJsonParser.parseObject(rootTargetDir.getBytes(StandardCharsets.UTF_8)), VALIDATOR)
        );

        // 3. empty required_files
        String emptyRequired = manifestWithMcef(
                "https://cdn.example.com/mcef/windows_amd64.zip",
                "mods/mcef-libraries/windows_amd64",
                "",
                null
        );
        assertThrows(
                SignatureChainException.class,
                () -> ReleaseManifestParser.parse(StrictJsonParser.parseObject(emptyRequired.getBytes(StandardCharsets.UTF_8)), VALIDATOR)
        );

        // 4. invalid 64-hex hash
        String badHash = manifestWithMcef(
                "https://cdn.example.com/mcef/windows_amd64.zip",
                "mods/mcef-libraries/windows_amd64",
                "\"d3dcompiler_47.dll\": \"not-a-sha256\"",
                null
        );
        assertThrows(
                SignatureChainException.class,
                () -> ReleaseManifestParser.parse(StrictJsonParser.parseObject(badHash.getBytes(StandardCharsets.UTF_8)), VALIDATOR)
        );

        // 5. unknown group id
        String unknownGroup = manifestWithMcef(
                "https://cdn.example.com/mcef/windows_amd64.zip",
                "mods/mcef-libraries/windows_amd64",
                "\"d3dcompiler_47.dll\": \"" + HASH_C + "\"",
                "non_existent_group"
        );
        SignatureChainException groupEx = assertThrows(
                SignatureChainException.class,
                () -> ReleaseManifestParser.parse(StrictJsonParser.parseObject(unknownGroup.getBytes(StandardCharsets.UTF_8)), VALIDATOR)
        );
        assertFalse(groupEx.getMessage().isBlank());
        assertTrue(groupEx.getMessage().contains("non_existent_group"));
    }

    private static String manifestWithMcef(
            String url,
            String targetDir,
            String requiredFilesInner,
            String groupId
    ) {
        String groupLine = groupId == null ? "" : ",\"group\": \"" + groupId + "\"";
        return """
                {
                  "schema_version": 1,
                  "version": "5.4.0",
                  "channel": "stable",
                  "published": "2026-12-02T20:00:00+08:00",
                  "key_id": "maintainer-2026",
                  "pack": {
                    "url": "https://cdn.example.com/pack/pack.toml",
                    "sha256": "%s"
                  },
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
                """.formatted(HASH_A, url, HASH_B, targetDir, requiredFilesInner, groupLine);
    }
}
