package dev.chiffonupdater.core.crypto;

import java.security.PublicKey;
import java.util.Objects;

/**
 * Immutable trusted Ed25519 release public key entry identified by {@code key_id}.
 */
public record TrustedKey(
        String keyId,
        String publicKeyBase64,
        PublicKey publicKey,
        String fingerprint,
        String shortFingerprint
) {
    public TrustedKey {
        Objects.requireNonNull(keyId, "keyId");
        Objects.requireNonNull(publicKeyBase64, "publicKeyBase64");
        Objects.requireNonNull(publicKey, "publicKey");
        Objects.requireNonNull(fingerprint, "fingerprint");
        Objects.requireNonNull(shortFingerprint, "shortFingerprint");
    }

    public static TrustedKey of(String keyId, PublicKey publicKey) {
        Objects.requireNonNull(keyId, "keyId");
        Objects.requireNonNull(publicKey, "publicKey");
        String canonicalBase64 = Ed25519Keys.encodePublicKeyBase64(publicKey);
        String fp = Ed25519Keys.fingerprint(publicKey);
        String shortFp = fp.substring(0, Ed25519Keys.SHORT_FINGERPRINT_LENGTH);
        return new TrustedKey(keyId, canonicalBase64, publicKey, fp, shortFp);
    }

    public static TrustedKey fromBase64(String keyId, String publicKeyBase64) {
        PublicKey key = Ed25519Keys.decodePublicKeyBase64(publicKeyBase64);
        String fp = Ed25519Keys.fingerprint(key);
        String shortFp = fp.substring(0, Ed25519Keys.SHORT_FINGERPRINT_LENGTH);
        return new TrustedKey(keyId, Ed25519Keys.encodePublicKeyBase64(key), key, fp, shortFp);
    }
}
