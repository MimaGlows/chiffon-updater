package dev.chiffonupdater.core.crypto;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * Unit tests for {@link EncryptedKeyStore} (PBKDF2WithHmacSHA256 + AES-256-GCM local Key A keystore).
 */
class EncryptedKeyStoreTest {
    @TempDir
    Path tempDir;

    @Test
    void generateSaveUnlockAndSignVerifiesWithEd25519Verifier() throws Exception {
        assertEquals(600_000, EncryptedKeyStore.DEFAULT_PBKDF2_ITERATIONS);

        Path storePath = tempDir.resolve("key-a.enc.json");
        char[] password = "CorrectHorseBattery9!".toCharArray();

        EncryptedKeyStore.KeyStoreMetadata meta = EncryptedKeyStore.generateAndSave(
                storePath,
                "standalone-key-1",
                password,
                EncryptedKeyStore.MIN_PBKDF2_ITERATIONS
        );

        assertTrue(Files.isRegularFile(storePath));
        assertEquals(EncryptedKeyStore.CURRENT_SCHEMA_VERSION, meta.schemaVersion());
        assertEquals("standalone-key-1", meta.keyId());
        assertEquals(EncryptedKeyStore.KDF_ALGORITHM, meta.kdfAlgorithm());
        assertEquals(EncryptedKeyStore.CIPHER_ALGORITHM, meta.cipherAlgorithm());

        String rawJson = Files.readString(storePath, StandardCharsets.UTF_8);
        assertTrue(rawJson.contains("PBKDF2WithHmacSHA256"));
        assertTrue(rawJson.contains("AES/GCM/NoPadding"));
        assertTrue(rawJson.contains("salt_base64"));
        assertTrue(rawJson.contains("iv_base64"));
        assertTrue(rawJson.contains("ciphertext_base64"));
        assertFalse(rawJson.contains("PRIVATE KEY"), "Plaintext private key material must never be written to disk");

        // Non-secret metadata is readable without unlocking
        EncryptedKeyStore.KeyStoreMetadata loadedMeta = EncryptedKeyStore.loadMetadata(storePath);
        assertEquals(meta.fingerprint(), loadedMeta.fingerprint());
        assertEquals(meta.publicKeyBase64(), loadedMeta.publicKeyBase64());

        // Unlock with correct password and produce Ed25519 signature verified by existing Ed25519Verifier
        byte[] payload = "{\"version\":\"0.2.0-alpha.1\",\"channel\":\"stable\"}".getBytes(StandardCharsets.UTF_8);
        String sigBase64;
        byte[] sigRaw;
        try (EncryptedKeyStore.UnlockedKeyHandle handle = EncryptedKeyStore.unlock(storePath, password)) {
            assertTrue(handle.isUnlocked());
            assertEquals("standalone-key-1", handle.keyId());
            assertEquals(meta.fingerprint(), handle.fingerprint());

            sigBase64 = handle.signBase64(payload);
            sigRaw = handle.sign(payload);
            assertTrue(Ed25519Verifier.verifyBase64(payload, sigBase64, loadedMeta.publicKey()));
            assertTrue(Ed25519Verifier.verify(payload, sigRaw, loadedMeta.publicKey()));
            assertFalse(Ed25519Verifier.verifyBase64("tampered".getBytes(StandardCharsets.UTF_8), sigBase64, loadedMeta.publicKey()));
        }

        // Handle is unusable after close()
        EncryptedKeyStore.UnlockedKeyHandle closedHandle = EncryptedKeyStore.unlock(storePath, password);
        closedHandle.close();
        assertFalse(closedHandle.isUnlocked());
        assertThrows(IllegalStateException.class, () -> closedHandle.signBase64(payload));
    }

    @Test
    void wrongPasswordRejectedWithUnlockException() throws Exception {
        Path storePath = tempDir.resolve("key-a.enc.json");
        EncryptedKeyStore.generateAndSave(
                storePath,
                "k1",
                "RightPass1234!".toCharArray(),
                EncryptedKeyStore.MIN_PBKDF2_ITERATIONS
        );

        assertThrows(
                EncryptedKeyStore.KeyStoreUnlockException.class,
                () -> EncryptedKeyStore.unlock(storePath, "WrongPass1234!".toCharArray())
        );
    }

    @Test
    void weakPasswordUnderEightCharactersRejected() throws Exception {
        Path storePath = tempDir.resolve("weak.enc.json");

        assertThrows(
                IllegalArgumentException.class,
                () -> EncryptedKeyStore.generateAndSave(storePath, "k1", "".toCharArray(), EncryptedKeyStore.MIN_PBKDF2_ITERATIONS)
        );
        assertThrows(
                IllegalArgumentException.class,
                () -> EncryptedKeyStore.generateAndSave(storePath, "k1", "1234567".toCharArray(), EncryptedKeyStore.MIN_PBKDF2_ITERATIONS)
        );
        assertThrows(
                IllegalArgumentException.class,
                () -> EncryptedKeyStore.generateAndSave(storePath, "k1", null, EncryptedKeyStore.MIN_PBKDF2_ITERATIONS)
        );
        assertFalse(Files.exists(storePath), "Keystore file must not be created for rejected weak passwords");

        // Valid save, then unlock attempt with < 8 chars fails with KeyStoreUnlockException
        EncryptedKeyStore.generateAndSave(storePath, "k1", "StrongPass8".toCharArray(), EncryptedKeyStore.MIN_PBKDF2_ITERATIONS);
        assertThrows(
                EncryptedKeyStore.KeyStoreUnlockException.class,
                () -> EncryptedKeyStore.unlock(storePath, "short7!".toCharArray())
        );
    }

    @Test
    void tamperedMetadataOrCiphertextFailsAeadAuthentication() throws Exception {
        Path storePath = tempDir.resolve("tamper.enc.json");
        char[] password = "AnotherStrongPass99".toCharArray();
        EncryptedKeyStore.generateAndSave(storePath, "original-id", password, EncryptedKeyStore.MIN_PBKDF2_ITERATIONS);

        // Tamper key_id (bound into GCM AAD) -> AEADBadTagException wrapped as KeyStoreUnlockException
        String json = Files.readString(storePath, StandardCharsets.UTF_8);
        String tamperedMeta = json.replace("\"original-id\"", "\"forged-id\"");
        Path tamperedMetaPath = tempDir.resolve("tamper-meta.enc.json");
        Files.writeString(tamperedMetaPath, tamperedMeta, StandardCharsets.UTF_8);
        assertThrows(
                EncryptedKeyStore.KeyStoreUnlockException.class,
                () -> EncryptedKeyStore.unlock(tamperedMetaPath, password)
        );
    }
}
