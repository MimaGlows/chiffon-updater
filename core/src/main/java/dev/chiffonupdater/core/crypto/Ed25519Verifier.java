package dev.chiffonupdater.core.crypto;

import java.security.GeneralSecurityException;
import java.security.PublicKey;
import java.security.Signature;
import java.util.Base64;
import java.util.Objects;

/**
 * Raw-byte Ed25519 verifier using exclusively Java 21 native {@code Signature.getInstance("Ed25519")}.
 * Strictly verifies exact raw payload bytes (FR-3.3, FR-3.11a, A21, A33).
 */
public final class Ed25519Verifier {
    private Ed25519Verifier() {
    }

    public static boolean verify(byte[] rawBytes, byte[] signatureBytes, PublicKey publicKey) {
        Objects.requireNonNull(rawBytes, "rawBytes");
        Objects.requireNonNull(publicKey, "publicKey");
        if (signatureBytes == null || signatureBytes.length != Ed25519Keys.SIGNATURE_LENGTH) {
            return false;
        }
        try {
            Signature signature = Signature.getInstance(Ed25519Keys.ALGORITHM);
            signature.initVerify(publicKey);
            signature.update(rawBytes);
            return signature.verify(signatureBytes);
        } catch (GeneralSecurityException e) {
            return false;
        }
    }

    public static boolean verifyBase64(byte[] rawBytes, String signatureBase64, PublicKey publicKey) {
        Objects.requireNonNull(rawBytes, "rawBytes");
        Objects.requireNonNull(publicKey, "publicKey");
        byte[] sigBytes = decodeSignatureBase64OrNull(signatureBase64);
        if (sigBytes == null) {
            return false;
        }
        return verify(rawBytes, sigBytes, publicKey);
    }

    public static byte[] decodeSignatureBase64OrNull(String signatureBase64) {
        if (signatureBase64 == null) {
            return null;
        }
        String trimmed = signatureBase64.trim();
        if (trimmed.isEmpty()) {
            return null;
        }
        try {
            byte[] decoded = Base64.getDecoder().decode(trimmed);
            return decoded.length == Ed25519Keys.SIGNATURE_LENGTH ? decoded : null;
        } catch (IllegalArgumentException e) {
            return null;
        }
    }
}
