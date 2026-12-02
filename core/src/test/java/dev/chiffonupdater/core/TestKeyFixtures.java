package dev.chiffonupdater.core;

import dev.chiffonupdater.core.crypto.Ed25519Keys;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.KeyPair;
import java.security.PrivateKey;
import java.security.PublicKey;

/**
 * Dynamically generates ephemeral Ed25519 key pairs inside JUnit {@code @TempDir} directories.
 * No test keys are ever committed to the repository.
 */
public final class TestKeyFixtures {
    public record EphemeralKey(
            String keyId,
            KeyPair keyPair,
            String publicKeySpkiBase64,
            String publicKeyRawBase64,
            String privateKeyBase64,
            Path publicKeyFile,
            Path privateKeyFile
    ) {
        public PublicKey publicKey() {
            return keyPair.getPublic();
        }

        public PrivateKey privateKey() {
            return keyPair.getPrivate();
        }
    }

    private TestKeyFixtures() {
    }

    public static EphemeralKey generateIn(Path tempDir, String keyId) throws IOException {
        Path keyDir = tempDir.resolve("keys");
        Files.createDirectories(keyDir);

        KeyPair pair = Ed25519Keys.generateKeyPair();
        String pubSpki = Ed25519Keys.encodePublicKeyBase64(pair.getPublic());
        String pubRaw = Ed25519Keys.encodeRawPublicKeyBase64(pair.getPublic());
        String priv = Ed25519Keys.encodePrivateKeyBase64(pair.getPrivate());

        Path pubFile = keyDir.resolve(keyId + ".pub");
        Path privFile = keyDir.resolve(keyId + ".key");
        Files.writeString(pubFile, pubSpki, StandardCharsets.UTF_8);
        Files.writeString(privFile, priv, StandardCharsets.UTF_8);

        return new EphemeralKey(keyId, pair, pubSpki, pubRaw, priv, pubFile, privFile);
    }
}
