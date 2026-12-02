package dev.chiffonupdater.core.crypto;

import java.security.PublicKey;
import java.util.Collection;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;

/**
 * Immutable multi-key Ed25519 keyring supporting {@code key_id} lookup, fingerprint lookup,
 * and raw-byte signature verification for key rotation (FR-3.3, FR-3.4, §3.3).
 */
public final class TrustedKeyRing {
    private final List<TrustedKey> keys;
    private final Map<String, TrustedKey> byKeyId;
    private final Map<String, TrustedKey> byFingerprint;

    public TrustedKeyRing(Collection<TrustedKey> keys) {
        Objects.requireNonNull(keys, "keys");
        if (keys.isEmpty()) {
            throw new IllegalArgumentException("TrustedKeyRing must contain at least one key");
        }
        Map<String, TrustedKey> idMap = new LinkedHashMap<>();
        Map<String, TrustedKey> fpMap = new LinkedHashMap<>();
        for (TrustedKey key : keys) {
            Objects.requireNonNull(key, "key");
            if (idMap.put(key.keyId(), key) != null) {
                throw new IllegalArgumentException("Duplicate key_id in TrustedKeyRing: " + key.keyId());
            }
            if (fpMap.put(key.fingerprint(), key) != null) {
                throw new IllegalArgumentException("Duplicate public key material in TrustedKeyRing for key_id: " + key.keyId());
            }
        }
        this.keys = List.copyOf(keys);
        this.byKeyId = Collections.unmodifiableMap(idMap);
        this.byFingerprint = Collections.unmodifiableMap(fpMap);
    }

    public List<TrustedKey> keys() {
        return keys;
    }

    public Optional<TrustedKey> findByKeyId(String keyId) {
        if (keyId == null) {
            return Optional.empty();
        }
        return Optional.ofNullable(byKeyId.get(keyId));
    }

    public Optional<TrustedKey> findByFingerprint(String fingerprint) {
        if (fingerprint == null) {
            return Optional.empty();
        }
        return Optional.ofNullable(byFingerprint.get(fingerprint.toLowerCase(Locale.ROOT)));
    }

    public boolean containsKeyId(String keyId) {
        return keyId != null && byKeyId.containsKey(keyId);
    }

    public boolean containsPublicKey(PublicKey publicKey) {
        if (publicKey == null) {
            return false;
        }
        for (TrustedKey key : keys) {
            if (Ed25519Keys.samePublicKey(key.publicKey(), publicKey)) {
                return true;
            }
        }
        return false;
    }

    /**
     * Verifies {@code rawBytes} against {@code signatureBase64} using the trusted key matching {@code keyId}.
     * Never transforms or re-serializes {@code rawBytes}.
     */
    public SignatureVerificationResult verifyWithKeyId(String keyId, byte[] rawBytes, String signatureBase64) {
        Objects.requireNonNull(rawBytes, "rawBytes");
        String payloadSha256 = HashUtil.sha256Hex(rawBytes);

        if (keyId == null || keyId.isBlank()) {
            return SignatureVerificationResult.failed(
                    keyId,
                    null,
                    payloadSha256,
                    SignatureVerificationResult.FailureReason.MISSING_KEY_ID,
                    "Missing key_id for signature verification"
            );
        }

        TrustedKey trustedKey = byKeyId.get(keyId);
        if (trustedKey == null) {
            return SignatureVerificationResult.failed(
                    keyId,
                    null,
                    payloadSha256,
                    SignatureVerificationResult.FailureReason.UNKNOWN_KEY_ID,
                    "key_id '" + keyId + "' is not present in trusted_keys"
            );
        }

        byte[] sigBytes = Ed25519Verifier.decodeSignatureBase64OrNull(signatureBase64);
        if (sigBytes == null) {
            return SignatureVerificationResult.failed(
                    keyId,
                    trustedKey,
                    payloadSha256,
                    SignatureVerificationResult.FailureReason.MALFORMED_SIGNATURE,
                    "Signature is missing or not a valid 64-byte Base64 Ed25519 signature"
            );
        }

        boolean ok = Ed25519Verifier.verify(rawBytes, sigBytes, trustedKey.publicKey());
        if (!ok) {
            return SignatureVerificationResult.failed(
                    keyId,
                    trustedKey,
                    payloadSha256,
                    SignatureVerificationResult.FailureReason.INVALID_SIGNATURE,
                    "Ed25519 signature verification failed for raw bytes under key_id '" + keyId + "'"
            );
        }

        return SignatureVerificationResult.verified(trustedKey, payloadSha256);
    }

    /**
     * Verifies {@code rawBytes} against {@code signatureBase64} by trying all trusted keys in this ring.
     * Useful when raw signed artifacts (such as {@code chiffon.json}) do not carry a top-level {@code key_id}
     * or when upstream public keys are configured without explicit IDs.
     */
    public SignatureVerificationResult verifyAny(byte[] rawBytes, String signatureBase64) {
        Objects.requireNonNull(rawBytes, "rawBytes");
        String payloadSha256 = HashUtil.sha256Hex(rawBytes);
        byte[] sigBytes = Ed25519Verifier.decodeSignatureBase64OrNull(signatureBase64);
        if (sigBytes == null) {
            return SignatureVerificationResult.failed(
                    null,
                    null,
                    payloadSha256,
                    SignatureVerificationResult.FailureReason.MALFORMED_SIGNATURE,
                    "Signature is missing or not a valid 64-byte Base64 Ed25519 signature"
            );
        }
        for (TrustedKey key : keys) {
            if (Ed25519Verifier.verify(rawBytes, sigBytes, key.publicKey())) {
                return SignatureVerificationResult.verified(key, payloadSha256);
            }
        }
        return SignatureVerificationResult.failed(
                null,
                null,
                payloadSha256,
                SignatureVerificationResult.FailureReason.INVALID_SIGNATURE,
                "Ed25519 signature verification failed against all trusted keys"
        );
    }
}
