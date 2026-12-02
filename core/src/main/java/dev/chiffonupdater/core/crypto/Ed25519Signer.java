package dev.chiffonupdater.core.crypto;

import java.security.GeneralSecurityException;
import java.security.PrivateKey;
import java.security.Signature;
import java.util.Base64;
import java.util.Objects;

/**
 * Raw-byte Ed25519 signer using exclusively Java 21 native {@code Signature.getInstance("Ed25519")}.
 * Signs the exact raw wire bytes without any JSON re-serialization or canonicalization (FR-3.3).
 */
public final class Ed25519Signer {
    private Ed25519Signer() {
    }

    public static byte[] sign(byte[] rawBytes, PrivateKey privateKey) {
        Objects.requireNonNull(rawBytes, "rawBytes");
        Objects.requireNonNull(privateKey, "privateKey");
        try {
            Signature signature = Signature.getInstance(Ed25519Keys.ALGORITHM);
            signature.initSign(privateKey);
            signature.update(rawBytes);
            byte[] sig = signature.sign();
            if (sig.length != Ed25519Keys.SIGNATURE_LENGTH) {
                throw new IllegalStateException("Unexpected Ed25519 signature length: " + sig.length);
            }
            return sig;
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException("Failed to sign raw bytes with Ed25519", e);
        }
    }

    public static String signBase64(byte[] rawBytes, PrivateKey privateKey) {
        return Base64.getEncoder().encodeToString(sign(rawBytes, privateKey));
    }
}
