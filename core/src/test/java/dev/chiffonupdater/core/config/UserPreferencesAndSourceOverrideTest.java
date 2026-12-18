package dev.chiffonupdater.core.config;

import dev.chiffonupdater.core.crypto.Ed25519Keys;
import dev.chiffonupdater.core.crypto.Ed25519Signer;
import dev.chiffonupdater.core.download.UrlValidator;
import dev.chiffonupdater.core.manifest.SignatureChainException;
import dev.chiffonupdater.core.manifest.SignatureChainVerifier;
import dev.chiffonupdater.core.manifest.VerifiedRelease;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.KeyPair;
import java.util.List;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * Part C core tests covering {@code config/chiffon-updater-user.json} parsing, bounds fallback,
 * structured {@code mirrors}, and high-risk {@code source_override} key/verification invariants.
 */
class UserPreferencesAndSourceOverrideTest {

    @Test
    void missingMalformedAndOutOfRangeUserPreferencesFallbackSafely(@TempDir Path tempDir) throws Exception {
        // 1. Missing file -> defaults identical to legacy behavior
        UserPreferencesStore.LoadResult missing = UserPreferencesStore.load(tempDir);
        assertFalse(missing.existed());
        assertTrue(missing.warnings().isEmpty());
        assertEquals("", missing.preferences().preferredMirrorId());
        assertEquals(4, missing.preferences().effectiveConcurrency(4));
        assertEquals(0L, missing.preferences().bandwidthLimitKbps());
        assertFalse(missing.preferences().autoRestartAfterUpdate());
        assertFalse(missing.preferences().sourceOverride().enabled());

        // 2. Malformed JSON syntax -> never throws, logs warning and falls back to defaults
        Path userFile = UserPreferencesStore.userConfigPath(tempDir);
        Files.createDirectories(userFile.getParent());
        Files.writeString(userFile, "{ broken json !!!", StandardCharsets.UTF_8);
        UserPreferencesStore.LoadResult malformed = UserPreferencesStore.load(tempDir);
        assertTrue(malformed.existed());
        assertFalse(malformed.warnings().isEmpty());
        assertEquals(0L, malformed.preferences().bandwidthLimitKbps());
        assertFalse(malformed.preferences().autoRestartAfterUpdate());

        // 3. Out-of-range concurrency (99 -> clamped 8, 0 -> clamped 1) & negative bandwidth (-50 -> 0)
        Files.writeString(userFile, """
                {
                  "preferred_mirror_id": "cn-edge",
                  "max_concurrency": 99,
                  "bandwidth_limit_kbps": -50,
                  "auto_restart_after_update": false
                }
                """, StandardCharsets.UTF_8);
        UserPreferencesStore.LoadResult clampedHigh = UserPreferencesStore.load(tempDir);
        assertEquals("cn-edge", clampedHigh.preferences().preferredMirrorId());
        assertEquals(8, clampedHigh.preferences().effectiveConcurrency(4));
        assertEquals(0L, clampedHigh.preferences().bandwidthLimitKbps());
        assertFalse(clampedHigh.preferences().autoRestartAfterUpdate());
        assertEquals(2, clampedHigh.warnings().size());

        Files.writeString(userFile, """
                {
                  "max_concurrency": 0,
                  "bandwidth_limit_kbps": 2048
                }
                """, StandardCharsets.UTF_8);
        UserPreferencesStore.LoadResult clampedLow = UserPreferencesStore.load(tempDir);
        assertEquals(1, clampedLow.preferences().effectiveConcurrency(4));
        assertEquals(2048L, clampedLow.preferences().bandwidthLimitKbps());
    }

    @Test
    void structuredMirrorsAndSourceOverrideEnforceNewKeysAndRejectVerifyKeyCollision() throws Exception {
        KeyPair origKey = Ed25519Keys.generateKeyPair();
        KeyPair thirdPartyKey = Ed25519Keys.generateKeyPair();
        KeyPair verifyKeyB = Ed25519Keys.generateKeyPair();

        String bundledJson = """
                {
                  "config_version": 1,
                  "pack_name": "Bundled Pack",
                  "release_url": "https://origin.example.com/pack/release.json",
                  "trusted_keys": [
                    { "key_id": "orig-key", "public_key": "%s" }
                  ],
                  "allowed_hosts": ["origin.example.com", "cn-mirror.example.net"],
                  "mirrors": [
                    { "id": "cn", "label": "国内优化源", "base_url": "https://cn-mirror.example.net/pack" }
                  ],
                  "concurrency": 4,
                  "channel": "stable"
                }
                """.formatted(Ed25519Keys.encodePublicKeyBase64(origKey.getPublic()));
        UpdaterConfig bundled = UpdaterConfigLoader.parse(bundledJson);
        assertEquals(1, bundled.mirrorSpecs().size());
        assertEquals("cn", bundled.mirrorSpecs().get(0).id());
        assertEquals("国内优化源", bundled.mirrorSpecs().get(0).label());
        assertTrue(bundled.hostPolicy().isHostAllowed("cn-mirror.example.net"));

        // 1. Custom source_override with verify_public_key == trusted_keys MUST be rejected (FR-3.13 / A28)
        String thirdPartyPubB64 = Ed25519Keys.encodePublicKeyBase64(thirdPartyKey.getPublic());
        UserPreferences collidingVerifyPrefs = new UserPreferences(
                "",
                4,
                0L,
                true,
                new SourceOverrideConfig(
                        true,
                        "https://thirdparty.example.org/pack/release.json",
                        List.of(new SourceOverrideConfig.TrustedKeyEntry("tp-key", thirdPartyPubB64)),
                        List.of(),
                        "https://verify.thirdparty.example.org/pack/handshake",
                        thirdPartyPubB64, // Collides with trusted_keys!
                        true,
                        ""
                )
        );
        ConfigValidationException collisionEx = assertThrows(ConfigValidationException.class, () ->
                EffectiveConfigResolver.resolve(bundled, collidingVerifyPrefs)
        );
        assertTrue(collisionEx.hasViolation("source_override.verify_public_key", ConfigErrorCode.DUPLICATE_RELEASE_AND_VERIFY_KEY));

        // 2. Valid third-party source_override switches Ed25519 verification strictly to thirdPartyKey (rejecting origKey!)
        SourceOverrideConfig validOverride = new SourceOverrideConfig(
                true,
                "https://thirdparty.example.org/pack/release.json",
                List.of(new SourceOverrideConfig.TrustedKeyEntry("tp-key", thirdPartyPubB64)),
                List.of(),
                "https://verify.thirdparty.example.org/pack/handshake",
                Ed25519Keys.encodePublicKeyBase64(verifyKeyB.getPublic()),
                false,
                ""
        );
        String expectedSourceId = EffectiveConfigResolver.computeSourceIdFromOverride(validOverride, false);
        UserPreferences confirmedPrefs = UserPreferences.defaults().withSourceOverride(new SourceOverrideConfig(
                true,
                validOverride.releaseUrl(),
                validOverride.trustedKeys(),
                validOverride.allowedHosts(),
                validOverride.verifyUrl(),
                validOverride.verifyPublicKey(),
                validOverride.verifyRequired(),
                expectedSourceId
        ));
        EffectiveConfigResolver.EffectiveUpdaterConfig effective = EffectiveConfigResolver.resolve(bundled, confirmedPrefs);
        assertTrue(effective.usingSourceOverride());
        assertTrue(effective.sourceSwitchConfirmed());
        assertEquals(expectedSourceId, effective.sourceId());
        assertTrue(effective.effectiveConfig().hostPolicy().isHostAllowed("thirdparty.example.org"));
        assertFalse(effective.effectiveConfig().hostPolicy().isHostAllowed("origin.example.com"));

        byte[] releaseBytes = """
                {
                  "schema_version": 1,
                  "version": "1.0.0",
                  "channel": "stable",
                  "published": "2026-12-01T00:00:00Z",
                  "key_id": "tp-key",
                  "pack": {
                    "url": "https://thirdparty.example.org/pack/pack.toml",
                    "sha256": "%s"
                  }
                }
                """.formatted("b".repeat(64)).getBytes(StandardCharsets.UTF_8);

        SignatureChainVerifier verifier = new SignatureChainVerifier();
        UpdaterConfig effectiveConfig = effective.effectiveConfig();
        // Fixture hostnames are not registered in public DNS; inject a DNS-free validator so the
        // assertion exercises key selection and manifest parsing instead of network resolution.
        UrlValidator validator = UrlValidator.fromHostPolicy(effectiveConfig.hostPolicy(), true, null);
        String sigByOrig = Ed25519Signer.signBase64(releaseBytes, origKey.getPrivate());
        assertThrows(SignatureChainException.class, () ->
                verifier.verifyRelease(releaseBytes, sigByOrig, effectiveConfig, validator)
        );

        String sigByThirdParty = Ed25519Signer.signBase64(releaseBytes, thirdPartyKey.getPrivate());
        VerifiedRelease verified = verifier.verifyRelease(releaseBytes, sigByThirdParty, effectiveConfig, validator);
        assertEquals("1.0.0", verified.manifest().version());
        assertEquals("tp-key", verified.signingKey().keyId());
    }

    @Test
    void p3_2_migratesLegacyChiffonOptionsIntoUserPreferencesAndDeletesLegacyFile(@TempDir Path tempDir) throws Exception {
        dev.chiffonupdater.core.options.OptionalGroupStore.save(
                tempDir,
                dev.chiffonupdater.core.options.OptionalGroupSelection.of(java.util.Set.of("shaders"))
        );
        Path legacyFile = dev.chiffonupdater.core.options.OptionalGroupStore.optionsFilePath(tempDir);
        assertTrue(Files.exists(legacyFile));

        List<dev.chiffonupdater.core.manifest.OptionalGroupSpec> specs = List.of(
                new dev.chiffonupdater.core.manifest.OptionalGroupSpec(
                        "shaders", Map.of("en_us", "Shaders"), Map.of(), false, 1, 1024L,
                        dev.chiffonupdater.core.manifest.ApplyMode.RELOAD_RESOURCES
                ),
                new dev.chiffonupdater.core.manifest.OptionalGroupSpec(
                        "hd", Map.of("en_us", "HD Pack"), Map.of(), true, 1, 2048L,
                        dev.chiffonupdater.core.manifest.ApplyMode.RELOAD_RESOURCES
                )
        );

        UserPreferences migrated = UserPreferencesStore.migrateLegacyOptionsIfPresent(tempDir, specs);
        assertFalse(Files.exists(legacyFile), "Legacy .chiffon-options.json must be removed after one-time migration");
        assertEquals(Boolean.TRUE, migrated.optionalGroupSelections().get("shaders"));
        assertEquals(Boolean.FALSE, migrated.optionalGroupSelections().get("hd"));

        UserPreferences reloaded = UserPreferencesStore.load(tempDir).preferences();
        assertEquals(Boolean.TRUE, reloaded.optionalGroupSelections().get("shaders"));
        assertEquals(Boolean.FALSE, reloaded.optionalGroupSelections().get("hd"));
    }
}
