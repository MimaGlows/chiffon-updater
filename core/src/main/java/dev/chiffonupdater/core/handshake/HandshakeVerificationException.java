package dev.chiffonupdater.core.handshake;

import java.util.Objects;

/**
 * Thrown when second-anchor handshake verification fails and {@code verify_required = true}
 * (FR-3.14, FR-3.15, FR-3.16, A27, A29, A30).
 */
public final class HandshakeVerificationException extends RuntimeException {
    public enum ErrorCode {
        TIMEOUT_OR_UNREACHABLE,
        HTTP_ERROR,
        INVALID_ENVELOPE,
        INVALID_SIGNATURE,
        FORBIDDEN_FIELD_VIOLATION,
        INVALID_PAYLOAD,
        HANDSHAKE_EXPIRED,
        CLOCK_SKEW,
        NONCE_MISMATCH,
        VERSION_MISMATCH,
        CHANNEL_MISMATCH,
        RELEASE_SHA256_MISMATCH
    }

    private final ErrorCode errorCode;
    private final String expectedFingerprint;
    private final String actualFingerprint;

    public HandshakeVerificationException(ErrorCode errorCode, String message) {
        this(errorCode, message, null, null, null);
    }

    public HandshakeVerificationException(ErrorCode errorCode, String message, Throwable cause) {
        this(errorCode, message, null, null, cause);
    }

    public HandshakeVerificationException(
            ErrorCode errorCode,
            String message,
            String expectedFingerprint,
            String actualFingerprint,
            Throwable cause
    ) {
        super(message, cause);
        this.errorCode = Objects.requireNonNull(errorCode, "errorCode");
        this.expectedFingerprint = expectedFingerprint;
        this.actualFingerprint = actualFingerprint;
    }

    public ErrorCode errorCode() {
        return errorCode;
    }

    public String expectedFingerprint() {
        return expectedFingerprint;
    }

    public String actualFingerprint() {
        return actualFingerprint;
    }
}
