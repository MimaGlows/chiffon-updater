package dev.chiffonupdater.core.crypto;

import java.util.Objects;

/**
 * Structured audit record of an Ed25519 signature verification attempt (FR-3.11).
 */
public record SignatureVerificationResult(
        boolean valid,
        String keyId,
        String fingerprint,
        String shortFingerprint,
        String payloadSha256,
        FailureReason failureReason,
        String detail
) {
    public enum FailureReason {
        MISSING_KEY_ID,
        UNKNOWN_KEY_ID,
        MALFORMED_SIGNATURE,
        INVALID_SIGNATURE
    }

    public SignatureVerificationResult {
        Objects.requireNonNull(payloadSha256, "payloadSha256");
        Objects.requireNonNull(detail, "detail");
        if (valid && failureReason != null) {
            throw new IllegalArgumentException("Valid verification result must not have a failureReason");
        }
        if (!valid && failureReason == null) {
            throw new IllegalArgumentException("Invalid verification result must have a failureReason");
        }
    }

    public static SignatureVerificationResult verified(TrustedKey key, String payloadSha256) {
        return new SignatureVerificationResult(
                true,
                key.keyId(),
                key.fingerprint(),
                key.shortFingerprint(),
                payloadSha256,
                null,
                "Ed25519 signature verified with key_id=" + key.keyId() + " (" + key.shortFingerprint() + ")"
        );
    }

    public static SignatureVerificationResult failed(
            String keyId,
            TrustedKey matchedKey,
            String payloadSha256,
            FailureReason reason,
            String detail
    ) {
        return new SignatureVerificationResult(
                false,
                keyId,
                matchedKey != null ? matchedKey.fingerprint() : null,
                matchedKey != null ? matchedKey.shortFingerprint() : null,
                payloadSha256,
                reason,
                detail
        );
    }
}
