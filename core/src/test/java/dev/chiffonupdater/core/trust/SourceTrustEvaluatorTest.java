package dev.chiffonupdater.core.trust;

import dev.chiffonupdater.core.config.TrustedSourceRecord;
import dev.chiffonupdater.core.config.UserPreferences;
import dev.chiffonupdater.core.config.UserPreferencesStore;
import dev.chiffonupdater.core.crypto.Ed25519Keys;
import dev.chiffonupdater.core.crypto.HashAlgorithm;
import dev.chiffonupdater.core.crypto.HashUtil;
import dev.chiffonupdater.core.crypto.SignatureVerificationResult;
import dev.chiffonupdater.core.crypto.TrustedKey;
import dev.chiffonupdater.core.manifest.PackReference;
import dev.chiffonupdater.core.manifest.ReleaseManifest;
import dev.chiffonupdater.core.manifest.VerifiedRelease;
import dev.chiffonupdater.core.packwiz.PackFileSpec;
import dev.chiffonupdater.core.security.SecurityErrorCode;
import dev.chiffonupdater.core.security.SecurityPolicyException;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.KeyPair;
import java.time.Instant;
import java.time.OffsetDateTime;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.OptionalLong;
import java.util.Set;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * Pure JUnit 5 coverage for {@link SourceTrustEvaluator}, {@link SourceCompositionSummary},
 * and {@link TrustedSourceRecord} persistence inside {@code config/chiffon-updater-user.json}.
 */
class SourceTrustEvaluatorTest {

    @TempDir
    Path tempDir;

    @Test
    void firstUseRequiresConfirmationAnalyzesCompositionAndPersistsOnlyWhenExplicitlyConfirmed() throws Exception {
        KeyPair keyPairA = Ed25519Keys.generateKeyPair();
        TrustedKey keyA = TrustedKey.fromBase64("srv-key-1", Ed25519Keys.encodePublicKeyBase64(keyPairA.getPublic()));
        URI releaseUrl = URI.create("https://pack.example.com/my-pack/release.json");
        VerifiedRelease verified = buildVerifiedRelease(keyA, "my-pack-id", releaseUrl);

        List<PackFileSpec> filesToSync = List.of(
                packFile("mods/sodium.jar", "https://cdn.modrinth.com/data/AANobbMI/versions/1/sodium.jar"),
                packFile("mods/iris.jar", "https://mod.mcimirror.top/data/YL57xq9U/versions/1/iris.jar"),
                packFile("mods/custom-quest-1.7.10.jar", "https://pack.example.com/my-pack/files/mods/custom-quest-1.7.10.jar"),
                packFile("mods/private-core.jar", "https://files.thirdparty.net/private-core.jar"),
                packFile("config/custom-quest.cfg", "https://pack.example.com/my-pack/files/config/custom-quest.cfg")
        );

        // 1. Fresh player instance -> NEEDS_FIRST_TIME_CONFIRMATION + transparent SourceCompositionSummary
        UserPreferences initialPrefs = UserPreferencesStore.load(tempDir).preferences();
        SourceTrustEvaluator.TrustEvaluationResult eval1 = SourceTrustEvaluator.evaluate(
                verified,
                releaseUrl,
                filesToSync,
                initialPrefs,
                Set.of("mod.mcimirror.top")
        );

        assertEquals(SourceTrustEvaluator.TrustStatus.NEEDS_FIRST_TIME_CONFIRMATION, eval1.status());
        assertTrue(eval1.requiresConfirmation());
        assertEquals("https://pack.example.com", eval1.sourceOrigin());
        assertEquals("https://pack.example.com/my-pack#pack:my-pack-id", eval1.sourceId());
        assertEquals(TrustedSourceRecord.TransportMode.HTTPS, eval1.transportMode());
        assertEquals(keyA.fingerprint(), eval1.currentKeyAFingerprint());
        assertNull(eval1.previousKeyAFingerprint());

        SourceCompositionSummary comp = eval1.composition();
        assertEquals(5, comp.totalFileCount());
        assertEquals(2, comp.modrinthOfficialFileCount());
        assertEquals(3, comp.selfHostedOrThirdPartyFileCount());
        assertEquals(2, comp.selfHostedJarCount());
        assertTrue(comp.hasSelfHostedJars());
        assertEquals(List.of("custom-quest-1.7.10.jar", "private-core.jar"), comp.selfHostedJarSamples());
        assertEquals(2, comp.hostFileCounts().get("pack.example.com"));
        assertEquals(1, comp.hostFileCounts().get("cdn.modrinth.com"));
        assertEquals(1, comp.hostFileCounts().get("mod.mcimirror.top"));

        // 2. Refuses persistence without explicit user confirmation (userExplicitlyConfirmed = false)
        SecurityPolicyException denied = assertThrows(
                SecurityPolicyException.class,
                () -> SourceTrustEvaluator.confirmAndSave(tempDir, eval1, false, Instant.parse("2026-12-14T10:00:00Z"))
        );
        assertEquals(SecurityErrorCode.TRUST_CONFIRMATION_REQUIRED, denied.getErrorCode());
        assertFalse(Files.exists(UserPreferencesStore.userConfigPath(tempDir)));

        // 3. Explicit confirmation persists to config/chiffon-updater-user.json and preserves existing preferences
        UserPreferences preExisting = UserPreferences.defaults()
                .withDownloadSettings("cn-edge", 4, 4096L, false);
        UserPreferencesStore.save(tempDir, preExisting);

        Instant confirmedAt = Instant.parse("2026-12-14T10:15:30Z");
        UserPreferences saved = SourceTrustEvaluator.confirmAndSave(tempDir, eval1, true, confirmedAt);
        assertEquals(1, saved.trustedSources().size());

        // Reload from disk and verify TRUSTED + 0.2.2 fields preserved
        UserPreferencesStore.LoadResult reloaded = UserPreferencesStore.load(tempDir);
        assertTrue(reloaded.existed());
        assertTrue(reloaded.warnings().isEmpty());
        assertEquals("cn-edge", reloaded.preferences().preferredMirrorId());
        assertEquals(4096L, reloaded.preferences().bandwidthLimitKbps());

        TrustedSourceRecord rec = reloaded.preferences().trustedSources().get(eval1.sourceId());
        assertNotNull(rec);
        assertEquals(keyA.fingerprint(), rec.keyAFingerprint());
        assertEquals("https://pack.example.com", rec.sourceOrigin());
        assertEquals(TrustedSourceRecord.TransportMode.HTTPS, rec.transportMode());
        assertEquals(confirmedAt, rec.confirmedAt());
        assertEquals(TrustedSourceRecord.CURRENT_SCHEMA_VERSION, rec.schemaVersion());

        SourceTrustEvaluator.TrustEvaluationResult evalAfterConfirm = SourceTrustEvaluator.evaluate(
                verified,
                releaseUrl,
                filesToSync,
                reloaded.preferences(),
                Set.of("mod.mcimirror.top")
        );
        assertEquals(SourceTrustEvaluator.TrustStatus.TRUSTED, evalAfterConfirm.status());
        assertFalse(evalAfterConfirm.requiresConfirmation());
    }

    @Test
    void keyChangeForcesReconfirmationAndDifferentServerTriggersFirstTimeConfirmation() throws Exception {
        KeyPair keyPair1 = Ed25519Keys.generateKeyPair();
        KeyPair keyPair2 = Ed25519Keys.generateKeyPair();
        TrustedKey key1 = TrustedKey.fromBase64("srv-k1", Ed25519Keys.encodePublicKeyBase64(keyPair1.getPublic()));
        TrustedKey key2 = TrustedKey.fromBase64("srv-k2", Ed25519Keys.encodePublicKeyBase64(keyPair2.getPublic()));

        URI signedHttpUrl = URI.create("http://frp.example.net:23456/pack/release.json");
        VerifiedRelease releaseWithKey1 = buildVerifiedRelease(key1, "frp-pack", signedHttpUrl);

        SourceTrustEvaluator.TrustEvaluationResult first = SourceTrustEvaluator.evaluate(
                releaseWithKey1, signedHttpUrl, List.of(), UserPreferences.defaults()
        );
        assertEquals(SourceTrustEvaluator.TrustStatus.NEEDS_FIRST_TIME_CONFIRMATION, first.status());
        assertEquals(TrustedSourceRecord.TransportMode.SIGNED_HTTP, first.transportMode());

        UserPreferences confirmedPrefs = SourceTrustEvaluator.confirmAndSave(
                tempDir, first, true, Instant.parse("2026-12-14T11:00:00Z")
        );

        // 1. Same server origin + pack_id, but Key A fingerprint changed -> NEEDS_RECONFIRMATION_KEY_CHANGED
        VerifiedRelease releaseWithKey2 = buildVerifiedRelease(key2, "frp-pack", signedHttpUrl);
        SourceTrustEvaluator.TrustEvaluationResult keyChanged = SourceTrustEvaluator.evaluate(
                releaseWithKey2, signedHttpUrl, List.of(), confirmedPrefs
        );
        assertEquals(SourceTrustEvaluator.TrustStatus.NEEDS_RECONFIRMATION_KEY_CHANGED, keyChanged.status());
        assertTrue(keyChanged.requiresConfirmation());
        assertEquals(key1.fingerprint(), keyChanged.previousKeyAFingerprint());
        assertEquals(key2.fingerprint(), keyChanged.currentKeyAFingerprint());

        // Re-confirming updates the stored fingerprint cleanly
        UserPreferences reconfirmed = SourceTrustEvaluator.confirmAndSave(
                tempDir, keyChanged, true, Instant.parse("2026-12-14T12:00:00Z")
        );
        SourceTrustEvaluator.TrustEvaluationResult afterReconfirm = SourceTrustEvaluator.evaluate(
                releaseWithKey2, signedHttpUrl, List.of(), reconfirmed
        );
        assertEquals(SourceTrustEvaluator.TrustStatus.TRUSTED, afterReconfirm.status());

        // 2. Switching to a different server host -> NEEDS_FIRST_TIME_CONFIRMATION even with same key
        URI otherServerUrl = URI.create("https://other-server.example.org/pack/release.json");
        VerifiedRelease otherServerRelease = buildVerifiedRelease(key2, "frp-pack", otherServerUrl);
        SourceTrustEvaluator.TrustEvaluationResult otherEval = SourceTrustEvaluator.evaluate(
                otherServerRelease, otherServerUrl, List.of(), reconfirmed
        );
        assertEquals(SourceTrustEvaluator.TrustStatus.NEEDS_FIRST_TIME_CONFIRMATION, otherEval.status());
        assertNull(otherEval.previousKeyAFingerprint());
    }

    @Test
    void userPreferencesStoreTolerantlySkipsMalformedTrustedSourcesEntries() throws Exception {
        Path userFile = UserPreferencesStore.userConfigPath(tempDir);
        Files.createDirectories(userFile.getParent());
        String validFp = HashUtil.sha256Hex("valid-key".getBytes(StandardCharsets.UTF_8));
        Files.writeString(userFile, """
                {
                  "preferred_mirror_id": "origin",
                  "trusted_sources": {
                    "https://good.example.com/pack": {
                      "key_a_fingerprint": "%s",
                      "source_origin": "https://good.example.com",
                      "transport_mode": "https",
                      "confirmed_at": "2026-12-14T08:00:00Z",
                      "schema_version": 1
                    },
                    "https://corrupt.example.com/pack": {
                      "key_a_fingerprint": "not-a-valid-sha256",
                      "source_origin": "https://corrupt.example.com",
                      "transport_mode": "https"
                    }
                  }
                }
                """.formatted(validFp), StandardCharsets.UTF_8);

        UserPreferencesStore.LoadResult res = UserPreferencesStore.load(tempDir);
        assertTrue(res.existed());
        assertEquals(1, res.preferences().trustedSources().size());
        assertTrue(res.preferences().trustedSources().containsKey("https://good.example.com/pack"));
        assertFalse(res.warnings().isEmpty());
    }

    @Test
    void knownPublicModrinthMirrorRecognizedEvenWithoutExplicitConfigWhileArbitraryHostsStaySelfHosted() {
        List<PackFileSpec> filesToSync = List.of(
                packFile("mods/mcim-mod.jar", "https://mod.mcimirror.top/data/AANobbMI/versions/1/sodium.jar"),
                packFile("mods/mcim-non-data.jar", "https://mod.mcimirror.top/custom/untrusted.jar"),
                packFile("mods/evil-spoof.jar", "https://evil.example.com/data/AANobbMI/versions/1/fake.jar"),
                packFile("mods/official.jar", "https://cdn.modrinth.com/data/YL57xq9U/versions/1/iris.jar")
        );

        // Even when caller passes Set.of() (default client path), https://mod.mcimirror.top/data/... is recognized
        SourceCompositionSummary comp = SourceTrustEvaluator.analyzeComposition(filesToSync, Set.of());
        assertEquals(4, comp.totalFileCount());
        assertEquals(2, comp.modrinthOfficialFileCount());
        assertEquals(2, comp.selfHostedOrThirdPartyFileCount());
        assertEquals(2, comp.selfHostedJarCount());
        assertEquals(List.of("evil-spoof.jar", "mcim-non-data.jar"), comp.selfHostedJarSamples());
        assertEquals(2, comp.hostFileCounts().get("mod.mcimirror.top"));
        assertEquals(1, comp.hostFileCounts().get("cdn.modrinth.com"));
        assertEquals(1, comp.hostFileCounts().get("evil.example.com"));
    }

    private static VerifiedRelease buildVerifiedRelease(TrustedKey key, String packId, URI releaseUrl) {
        String packSha = HashUtil.sha256Hex("pack".getBytes(StandardCharsets.UTF_8));
        ReleaseManifest manifest = new ReleaseManifest(
                1,
                "1.0.0",
                "stable",
                OffsetDateTime.parse("2026-12-14T10:00:00+08:00"),
                "2026-12-14T10:00:00+08:00",
                key.keyId(),
                new PackReference(releaseUrl.resolve("pack.toml"), packSha),
                Optional.empty(),
                Map.of(),
                OptionalLong.empty(),
                List.of(),
                Optional.empty(),
                Optional.empty(),
                Optional.empty(),
                Optional.ofNullable(packId)
        );
        byte[] raw = "{\"schema_version\":1}".getBytes(StandardCharsets.UTF_8);
        String relSha = HashUtil.sha256Hex(raw);
        return new VerifiedRelease(
                manifest,
                raw,
                relSha,
                key,
                SignatureVerificationResult.verified(key, relSha)
        );
    }

    private static PackFileSpec packFile(String relPath, String url) {
        return new PackFileSpec(
                relPath,
                URI.create(url),
                List.of(),
                HashAlgorithm.SHA256,
                HashUtil.sha256Hex(relPath.getBytes(StandardCharsets.UTF_8)),
                false,
                false,
                null,
                1024L
        );
    }
}
