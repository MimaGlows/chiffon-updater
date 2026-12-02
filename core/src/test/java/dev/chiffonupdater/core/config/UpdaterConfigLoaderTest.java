package dev.chiffonupdater.core.config;

import dev.chiffonupdater.core.TestKeyFixtures;
import dev.chiffonupdater.core.crypto.Ed25519Keys;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

class UpdaterConfigLoaderTest {

    @Test
    void loadsCompleteValidConfigWithVerifyFieldsFromDisk(@TempDir Path tempDir) throws IOException {
        TestKeyFixtures.EphemeralKey keyA = TestKeyFixtures.generateIn(tempDir, "maintainer-2026-01");
        TestKeyFixtures.EphemeralKey keyB = TestKeyFixtures.generateIn(tempDir, "handshake-2026-01");

        String json = """
                {
                  "config_version": 1,
                  "pack_name": "Example Modpack",
                  "release_url": "https://cdn.example.com/pack/release.json",
                  "trusted_keys": [
                    { "key_id": "maintainer-2026-01", "public_key": "%s" }
                  ],
                  "allowed_hosts": ["cdn.example.com", "cdn.modrinth.com", "registry.npmmirror.com"],
                  "mirrors": ["https://cdn.modrinth.com/pack"],
                  "concurrency": 6,
                  "optional_groups": true,
                  "theme": { "accent": "#2E70D8" },
                  "restart_after_update": true,
                  "channel": "stable",
                  "verify_url": "https://mc.example.com/pack/handshake",
                  "verify_public_key": "%s",
                  "verify_required": false
                }
                """.formatted(keyA.publicKeySpkiBase64(), keyB.publicKeySpkiBase64());

        Path configFile = tempDir.resolve("config").resolve("chiffon-updater.json");
        Files.createDirectories(configFile.getParent());
        Files.writeString(configFile, json, StandardCharsets.UTF_8);

        UpdaterConfig config = UpdaterConfigLoader.load(configFile);
        assertEquals(1, config.configVersion());
        assertEquals("Example Modpack", config.packName());
        assertEquals("https://cdn.example.com/pack/release.json", config.releaseUrl().toString());
        assertEquals(1, config.trustedKeys().size());
        assertEquals("maintainer-2026-01", config.trustedKeys().get(0).keyId());
        assertEquals(Ed25519Keys.fingerprint(keyA.publicKey()), config.trustedKeys().get(0).fingerprint());
        assertEquals(6, config.concurrency());
        assertTrue(config.optionalGroups());
        assertEquals("#2E70D8", config.theme().accent());
        assertTrue(config.restartAfterUpdate());
        assertEquals("stable", config.channel());
        assertTrue(config.verify().isConfigured());
        assertFalse(config.verify().verifyRequired());
        assertEquals("https://mc.example.com/pack/handshake", config.verify().verifyUrl().orElseThrow().toString());
        assertEquals(Ed25519Keys.fingerprint(keyB.publicKey()), config.verify().verifyPublicKeyFingerprint().orElseThrow());
    }

    @Test
    void loadsMinimalConfigWithDefaults(@TempDir Path tempDir) throws IOException {
        TestKeyFixtures.EphemeralKey keyA = TestKeyFixtures.generateIn(tempDir, "key-a");
        String json = """
                {
                  "config_version": 1,
                  "pack_name": "Minimal Pack",
                  "release_url": "https://cdn.example.com/release.json",
                  "trusted_keys": [{ "key_id": "key-a", "public_key": "%s" }],
                  "allowed_hosts": ["CDN.EXAMPLE.COM"]
                }
                """.formatted(keyA.publicKeyRawBase64());

        UpdaterConfig config = UpdaterConfigLoader.parse(json);
        assertEquals(UpdaterConfig.DEFAULT_CONCURRENCY, config.concurrency());
        assertFalse(config.optionalGroups());
        assertEquals(ThemeConfig.DEFAULT_ACCENT, config.theme().accent());
        assertTrue(config.restartAfterUpdate());
        assertEquals("stable", config.channel());
        assertFalse(config.verify().isConfigured());
        assertFalse(config.verify().verifyRequired());
        assertEquals("cdn.example.com", config.allowedHosts().get(0));
    }

    @Test
    void rejectsMissingRequiredFieldsWithExactFieldNames(@TempDir Path tempDir) throws IOException {
        TestKeyFixtures.EphemeralKey keyA = TestKeyFixtures.generateIn(tempDir, "key-a");

        ConfigValidationException ex = assertThrows(ConfigValidationException.class, () ->
                UpdaterConfigLoader.parse("{}")
        );
        assertTrue(ex.hasViolation("config_version", ConfigErrorCode.MISSING_FIELD));
        assertTrue(ex.hasViolation("pack_name", ConfigErrorCode.MISSING_FIELD));
        assertTrue(ex.hasViolation("release_url", ConfigErrorCode.MISSING_FIELD));
        assertTrue(ex.hasViolation("trusted_keys", ConfigErrorCode.MISSING_FIELD));
        assertTrue(ex.hasViolation("allowed_hosts", ConfigErrorCode.MISSING_FIELD));

        String missingKeyId = """
                {
                  "config_version": 1,
                  "pack_name": "Pack",
                  "release_url": "https://cdn.example.com/release.json",
                  "trusted_keys": [{ "public_key": "%s" }],
                  "allowed_hosts": ["cdn.example.com"]
                }
                """.formatted(keyA.publicKeySpkiBase64());
        ConfigValidationException keyIdEx = assertThrows(ConfigValidationException.class, () ->
                UpdaterConfigLoader.parse(missingKeyId)
        );
        assertEquals("trusted_keys[0].key_id", keyIdEx.getField());
        assertEquals(ConfigErrorCode.MISSING_FIELD, keyIdEx.getErrorCode());
    }

    @Test
    void rejectsUnsupportedConfigVersionAndInvalidFieldValues(@TempDir Path tempDir) throws IOException {
        TestKeyFixtures.EphemeralKey keyA = TestKeyFixtures.generateIn(tempDir, "key-a");
        String json = """
                {
                  "config_version": 2,
                  "pack_name": "Pack",
                  "release_url": "http://cdn.example.com/release.json",
                  "trusted_keys": [{ "key_id": "key-a", "public_key": "not-valid-base64!!" }],
                  "allowed_hosts": ["cdn.example.com"],
                  "concurrency": 99,
                  "theme": { "accent": "blue" }
                }
                """;
        ConfigValidationException ex = assertThrows(ConfigValidationException.class, () ->
                UpdaterConfigLoader.parse(json)
        );
        assertTrue(ex.hasViolation("config_version", ConfigErrorCode.UNSUPPORTED_VERSION));
        assertTrue(ex.hasViolation("release_url", ConfigErrorCode.INVALID_URL));
        assertTrue(ex.hasViolation("trusted_keys[0].public_key", ConfigErrorCode.INVALID_PUBLIC_KEY));
        assertTrue(ex.hasViolation("concurrency", ConfigErrorCode.INVALID_VALUE));
        assertTrue(ex.hasViolation("theme.accent", ConfigErrorCode.INVALID_VALUE));

        // Also test release_url host outside allowed_hosts
        String disallowedHostJson = """
                {
                  "config_version": 1,
                  "pack_name": "Pack",
                  "release_url": "https://evil.example.net/release.json",
                  "trusted_keys": [{ "key_id": "key-a", "public_key": "%s" }],
                  "allowed_hosts": ["cdn.example.com"]
                }
                """.formatted(keyA.publicKeySpkiBase64());
        ConfigValidationException hostEx = assertThrows(ConfigValidationException.class, () ->
                UpdaterConfigLoader.parse(disallowedHostJson)
        );
        assertEquals("release_url", hostEx.getField());
        assertEquals(ConfigErrorCode.HOST_NOT_ALLOWED, hostEx.getErrorCode());
    }

    @Test
    void a28_rejectsVerifyPublicKeyEqualToAnyTrustedReleaseKey(@TempDir Path tempDir) throws IOException {
        TestKeyFixtures.EphemeralKey keyA1 = TestKeyFixtures.generateIn(tempDir, "release-2026-01");
        TestKeyFixtures.EphemeralKey keyA2 = TestKeyFixtures.generateIn(tempDir, "release-2026-02");

        // Exact same Base64 SPKI encoding collision
        String sameSpkiJson = """
                {
                  "config_version": 1,
                  "pack_name": "Pack",
                  "release_url": "https://cdn.example.com/release.json",
                  "trusted_keys": [
                    { "key_id": "release-2026-01", "public_key": "%s" },
                    { "key_id": "release-2026-02", "public_key": "%s" }
                  ],
                  "allowed_hosts": ["cdn.example.com"],
                  "verify_url": "https://mc.example.com/pack/handshake",
                  "verify_public_key": "%s",
                  "verify_required": true
                }
                """.formatted(keyA1.publicKeySpkiBase64(), keyA2.publicKeySpkiBase64(), keyA2.publicKeySpkiBase64());

        ConfigValidationException ex1 = assertThrows(ConfigValidationException.class, () ->
                UpdaterConfigLoader.parse(sameSpkiJson)
        );
        assertEquals("verify_public_key", ex1.getField());
        assertEquals(ConfigErrorCode.DUPLICATE_RELEASE_AND_VERIFY_KEY, ex1.getErrorCode());

        // Cross-encoding collision: trusted_keys uses SPKI (44B) while verify_public_key uses raw (32B) of the SAME key
        String crossEncodingJson = """
                {
                  "config_version": 1,
                  "pack_name": "Pack",
                  "release_url": "https://cdn.example.com/release.json",
                  "trusted_keys": [
                    { "key_id": "release-2026-01", "public_key": "%s" }
                  ],
                  "allowed_hosts": ["cdn.example.com"],
                  "verify_url": "https://mc.example.com/pack/handshake",
                  "verify_public_key": "%s",
                  "verify_required": false
                }
                """.formatted(keyA1.publicKeySpkiBase64(), keyA1.publicKeyRawBase64());

        ConfigValidationException ex2 = assertThrows(ConfigValidationException.class, () ->
                UpdaterConfigLoader.parse(crossEncodingJson)
        );
        assertEquals("verify_public_key", ex2.getField());
        assertEquals(ConfigErrorCode.DUPLICATE_RELEASE_AND_VERIFY_KEY, ex2.getErrorCode());
    }

    @Test
    void rejectsIncompleteOrInsecureVerifyConfig(@TempDir Path tempDir) throws IOException {
        TestKeyFixtures.EphemeralKey keyA = TestKeyFixtures.generateIn(tempDir, "key-a");
        TestKeyFixtures.EphemeralKey keyB = TestKeyFixtures.generateIn(tempDir, "key-b");

        String missingVerifyFieldsWhenRequired = """
                {
                  "config_version": 1,
                  "pack_name": "Pack",
                  "release_url": "https://cdn.example.com/release.json",
                  "trusted_keys": [{ "key_id": "key-a", "public_key": "%s" }],
                  "allowed_hosts": ["cdn.example.com"],
                  "verify_required": true
                }
                """.formatted(keyA.publicKeySpkiBase64());

        ConfigValidationException reqEx = assertThrows(ConfigValidationException.class, () ->
                UpdaterConfigLoader.parse(missingVerifyFieldsWhenRequired)
        );
        assertTrue(reqEx.hasViolation("verify_url", ConfigErrorCode.INCOMPLETE_VERIFY_CONFIG));
        assertTrue(reqEx.hasViolation("verify_public_key", ConfigErrorCode.INCOMPLETE_VERIFY_CONFIG));

        String insecureVerifyUrl = """
                {
                  "config_version": 1,
                  "pack_name": "Pack",
                  "release_url": "https://cdn.example.com/release.json",
                  "trusted_keys": [{ "key_id": "key-a", "public_key": "%s" }],
                  "allowed_hosts": ["cdn.example.com"],
                  "verify_url": "http://mc.example.com/pack/handshake",
                  "verify_public_key": "%s",
                  "verify_required": false
                }
                """.formatted(keyA.publicKeySpkiBase64(), keyB.publicKeySpkiBase64());

        ConfigValidationException httpEx = assertThrows(ConfigValidationException.class, () ->
                UpdaterConfigLoader.parse(insecureVerifyUrl)
        );
        assertEquals("verify_url", httpEx.getField());
        assertEquals(ConfigErrorCode.INVALID_URL, httpEx.getErrorCode());
    }

    @Test
    void rejectsDuplicateJsonKeysAndMissingFile(@TempDir Path tempDir) throws IOException {
        TestKeyFixtures.EphemeralKey keyA = TestKeyFixtures.generateIn(tempDir, "key-a");
        String duplicateKeyJson = """
                {
                  "config_version": 1,
                  "config_version": 1,
                  "pack_name": "Pack",
                  "release_url": "https://cdn.example.com/release.json",
                  "trusted_keys": [{ "key_id": "key-a", "public_key": "%s" }],
                  "allowed_hosts": ["cdn.example.com"]
                }
                """.formatted(keyA.publicKeySpkiBase64());

        ConfigValidationException dupEx = assertThrows(ConfigValidationException.class, () ->
                UpdaterConfigLoader.parse(duplicateKeyJson)
        );
        assertEquals(ConfigErrorCode.SYNTAX_ERROR, dupEx.getErrorCode());

        Path missing = tempDir.resolve("does-not-exist.json");
        ConfigValidationException fileEx = assertThrows(ConfigValidationException.class, () ->
                UpdaterConfigLoader.load(missing)
        );
        assertEquals(ConfigErrorCode.FILE_NOT_FOUND, fileEx.getErrorCode());
    }

    @Test
    void p1_5_rejectsMirrorsNotInAllowedHosts(@TempDir Path tempDir) throws IOException {
        TestKeyFixtures.EphemeralKey keyA = TestKeyFixtures.generateIn(tempDir, "key-a");

        String unlistedObjectMirror = """
                {
                  "config_version": 1,
                  "pack_name": "Pack",
                  "release_url": "https://cdn.example.com/release.json",
                  "trusted_keys": [{ "key_id": "key-a", "public_key": "%s" }],
                  "allowed_hosts": ["cdn.example.com"],
                  "mirrors": [
                    { "id": "m1", "label": "Rogue Mirror", "base_url": "https://unlisted.example.org/pack" }
                  ]
                }
                """.formatted(keyA.publicKeySpkiBase64());
        ConfigValidationException objEx = assertThrows(ConfigValidationException.class, () ->
                UpdaterConfigLoader.parse(unlistedObjectMirror)
        );
        assertTrue(objEx.hasViolation("mirrors[0].base_url", ConfigErrorCode.HOST_NOT_ALLOWED));

        String unlistedStringMirror = """
                {
                  "config_version": 1,
                  "pack_name": "Pack",
                  "release_url": "https://cdn.example.com/release.json",
                  "trusted_keys": [{ "key_id": "key-a", "public_key": "%s" }],
                  "allowed_hosts": ["cdn.example.com"],
                  "mirrors": ["https://unlisted.example.org/pack"]
                }
                """.formatted(keyA.publicKeySpkiBase64());
        ConfigValidationException strEx = assertThrows(ConfigValidationException.class, () ->
                UpdaterConfigLoader.parse(unlistedStringMirror)
        );
        assertTrue(strEx.hasViolation("mirrors[0]", ConfigErrorCode.HOST_NOT_ALLOWED));

        // Listed mirror succeeds
        String listedMirror = """
                {
                  "config_version": 1,
                  "pack_name": "Pack",
                  "release_url": "https://cdn.example.com/release.json",
                  "trusted_keys": [{ "key_id": "key-a", "public_key": "%s" }],
                  "allowed_hosts": ["cdn.example.com", "mirror.example.com"],
                  "mirrors": [
                    { "id": "m1", "label": "Allowed Mirror", "base_url": "https://mirror.example.com/pack" }
                  ]
                }
                """.formatted(keyA.publicKeySpkiBase64());
        UpdaterConfig ok = UpdaterConfigLoader.parse(listedMirror);
        assertEquals(1, ok.mirrorSpecs().size());
    }
}
