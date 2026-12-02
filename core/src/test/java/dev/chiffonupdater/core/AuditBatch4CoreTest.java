package dev.chiffonupdater.core;

import dev.chiffonupdater.core.bootstrap.BootstrapManifest;
import dev.chiffonupdater.core.bootstrap.BootstrapManifestParser;
import dev.chiffonupdater.core.config.EffectiveConfigResolver;
import dev.chiffonupdater.core.config.SourceOverrideConfig;
import dev.chiffonupdater.core.config.UpdaterConfig;
import dev.chiffonupdater.core.config.UpdaterConfigLoader;
import dev.chiffonupdater.core.config.UpdaterConfigWriter;
import dev.chiffonupdater.core.config.UserPreferences;
import dev.chiffonupdater.core.config.UserPreferencesStore;
import dev.chiffonupdater.core.crypto.Ed25519Keys;
import dev.chiffonupdater.core.crypto.Ed25519Signer;
import dev.chiffonupdater.core.crypto.TrustedKey;
import dev.chiffonupdater.core.handshake.HandshakePayload;
import dev.chiffonupdater.core.handshake.HandshakeVerificationException;
import dev.chiffonupdater.core.handshake.HandshakeVerifier;
import dev.chiffonupdater.core.security.PathSafetyPolicy;
import dev.chiffonupdater.core.security.SecurityPolicyException;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.nio.charset.StandardCharsets;
import java.nio.file.Path;
import java.security.KeyPair;
import java.time.Instant;
import java.util.Base64;
import java.util.List;
import java.util.Optional;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * Batch 4 core regressions:
 * - Handshake forward-compatibility {@code extensions} channel (allows benign objects, rejects URL-like strings & deep nesting)
 * - {@code pack_id} propagation through {@code chiffon.json} -> {@code UpdaterConfigWriter} -> {@code UpdaterConfigLoader}
 * - {@code source_override.pack_id} isolation from bundled {@code pack_id}
 * - Scheme A default {@code auto_restart_after_update = false} and {@code .chiffon-mcef-guard.json} path protection
 */
class AuditBatch4CoreTest {

    @Test
    void handshakeExtensionsAcceptedAndRejectsUrlLikeValues() throws Exception {
        KeyPair keyB = Ed25519Keys.generateKeyPair();
        Instant now = Instant.parse("2026-12-02T10:00:00Z");
        long nowSec = now.getEpochSecond();

        String validPayload = """
                {
                  "schema_version": 1,
                  "version": "2.0.0",
                  "channel": "stable",
                  "release_sha256": "%s",
                  "published": "2026-12-02T09:50:00Z",
                  "issued_at": %d,
                  "expires_at": %d,
                  "nonce": "ext-nonce-1",
                  "extensions": {
                    "future_feature": true,
                    "meta": { "tier": "beta", "tags": ["a", "b"] }
                  }
                }
                """.formatted("a".repeat(64), nowSec - 10, nowSec + 300);

        HandshakePayload verified = HandshakeVerifier.verifyEnvelope(
                signEnvelope(validPayload, keyB), keyB.getPublic(), now, "ext-nonce-1"
        );
        assertEquals("2.0.0", verified.version());

        // URL-like string inside extensions MUST be rejected (FR-3.14)
        String urlInExt = """
                {
                  "schema_version": 1,
                  "version": "2.0.0",
                  "channel": "stable",
                  "release_sha256": "%s",
                  "published": "2026-12-02T09:50:00Z",
                  "issued_at": %d,
                  "expires_at": %d,
                  "nonce": "ext-nonce-2",
                  "extensions": {
                    "nested": { "redirect": "https://evil.example/payload.jar" }
                  }
                }
                """.formatted("a".repeat(64), nowSec - 10, nowSec + 300);
        HandshakeVerificationException urlEx = assertThrows(
                HandshakeVerificationException.class,
                () -> HandshakeVerifier.verifyEnvelope(signEnvelope(urlInExt, keyB), keyB.getPublic(), now, "ext-nonce-2")
        );
        assertEquals(HandshakeVerificationException.ErrorCode.FORBIDDEN_FIELD_VIOLATION, urlEx.errorCode());

        // Nesting deeper than MAX_EXTENSIONS_DEPTH (4) MUST be rejected
        String deepExt = """
                {
                  "schema_version": 1,
                  "version": "2.0.0",
                  "channel": "stable",
                  "release_sha256": "%s",
                  "published": "2026-12-02T09:50:00Z",
                  "extensions": { "a": { "b": { "c": { "d": { "e": 1 } } } } }
                }
                """.formatted("a".repeat(64));
        HandshakeVerificationException deepEx = assertThrows(
                HandshakeVerificationException.class,
                () -> HandshakeVerifier.verifyEnvelope(signEnvelope(deepExt, keyB), keyB.getPublic(), now, null)
        );
        assertEquals(HandshakeVerificationException.ErrorCode.INVALID_PAYLOAD, deepEx.errorCode());
    }

    @Test
    void bootstrapManifestPropagatesPackIdAndConfigWriterRoundTrips(@TempDir Path tempDir) throws Exception {
        KeyPair keyA = Ed25519Keys.generateKeyPair();
        KeyPair keyB = Ed25519Keys.generateKeyPair();
        String bootstrapJson = """
                {
                  "schema_version": 1,
                  "pack_name": "Chiffon SMP",
                  "pack_id": "chiffon-smp-main",
                  "key_id": "key-a-2026",
                  "release_url": "https://cdn.example.com/release.json",
                  "allowed_hosts": ["cdn.example.com", "verify.example.com"],
                  "verify_url": "https://verify.example.com/pack/handshake",
                  "verify_public_key": "%s",
                  "verify_required": true
                }
                """.formatted(Ed25519Keys.encodePublicKeyBase64(keyB.getPublic()));

        BootstrapManifest manifest = BootstrapManifestParser.parseAndValidate(
                bootstrapJson.getBytes(StandardCharsets.UTF_8), keyA.getPublic()
        );
        assertEquals(Optional.of("chiffon-smp-main"), manifest.packId());

        UpdaterConfig config = manifest.toUpdaterConfig(keyA.getPublic());
        assertEquals(Optional.of("chiffon-smp-main"), config.packId());

        Path configPath = tempDir.resolve("config/chiffon-updater.json");
        UpdaterConfigWriter.writeAtomically(configPath, config);
        UpdaterConfig reloaded = UpdaterConfigLoader.load(configPath);
        assertEquals(Optional.of("chiffon-smp-main"), reloaded.packId());
    }

    @Test
    void sourceOverridePackIdIsolatesSwitchedPackFromBundledPackId(@TempDir Path tempDir) throws Exception {
        KeyPair keyA = Ed25519Keys.generateKeyPair();
        KeyPair keyA2 = Ed25519Keys.generateKeyPair();

        UpdaterConfig bundled = UpdaterConfigLoader.parse("""
                {
                  "config_version": 1,
                  "pack_name": "Main Pack",
                  "pack_id": "main-pack-id",
                  "release_url": "https://cdn.example.com/main/release.json",
                  "trusted_keys": [
                    { "key_id": "k1", "public_key": "%s" }
                  ],
                  "allowed_hosts": ["cdn.example.com"]
                }
                """.formatted(Ed25519Keys.encodePublicKeyBase64(keyA.getPublic())).getBytes(StandardCharsets.UTF_8));

        // Override specifying its own pack_id -> uses override's pack_id
        SourceOverrideConfig.TrustedKeyEntry k2Entry = new SourceOverrideConfig.TrustedKeyEntry(
                "k2", Ed25519Keys.encodePublicKeyBase64(keyA2.getPublic())
        );
        SourceOverrideConfig withOwnId = new SourceOverrideConfig(
                true,
                "https://alt.example.com/other/release.json",
                List.of(k2Entry),
                List.of("alt.example.com"),
                null,
                null,
                false,
                "",
                "other-pack-id"
        );
        UserPreferences prefsOwn = UserPreferences.defaults().withSourceOverride(withOwnId);
        UserPreferencesStore.save(tempDir, prefsOwn);
        UserPreferences reloadedOwn = UserPreferencesStore.load(tempDir).preferences();
        assertEquals("other-pack-id", reloadedOwn.sourceOverride().packId());
        assertEquals(Optional.of("other-pack-id"),
                EffectiveConfigResolver.resolve(bundled, reloadedOwn).effectiveConfig().packId());

        // Override without pack_id -> MUST NOT inherit bundled pack_id (prevents self-lock when switching packs)
        SourceOverrideConfig withoutId = new SourceOverrideConfig(
                true,
                "https://alt.example.com/other/release.json",
                List.of(k2Entry),
                List.of("alt.example.com"),
                null,
                null,
                false,
                "",
                ""
        );
        UserPreferences prefsNoId = UserPreferences.defaults().withSourceOverride(withoutId);
        assertTrue(EffectiveConfigResolver.resolve(bundled, prefsNoId).effectiveConfig().packId().isEmpty());
    }

    @Test
    void schemeADefaultAutoRestartIsFalseAndMcefGuardPathProtected() {
        assertFalse(UserPreferences.DEFAULT_AUTO_RESTART);
        assertFalse(UserPreferences.defaults().autoRestartAfterUpdate());
        PathSafetyPolicy policy = new PathSafetyPolicy();
        assertTrue(policy.isProtectedPath(".chiffon-mcef-guard.json"));
        assertThrows(SecurityPolicyException.class,
                () -> policy.enforceNotProtectedPath(".chiffon-mcef-guard.json"));
    }

    private static byte[] signEnvelope(String payloadJson, KeyPair keyB) {
        byte[] payloadBytes = payloadJson.getBytes(StandardCharsets.UTF_8);
        String payloadB64 = Base64.getEncoder().encodeToString(payloadBytes);
        String sigB64 = Ed25519Signer.signBase64(payloadBytes, keyB.getPrivate());
        String env = """
                {
                  "schema_version": 1,
                  "payload_b64": "%s",
                  "sig": "%s"
                }
                """.formatted(payloadB64, sigB64);
        return env.getBytes(StandardCharsets.UTF_8);
    }
}
