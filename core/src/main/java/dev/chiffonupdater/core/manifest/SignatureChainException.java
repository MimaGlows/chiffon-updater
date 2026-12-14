package dev.chiffonupdater.core.manifest;

import dev.chiffonupdater.core.crypto.SignatureVerificationResult;

import java.util.Objects;

/**
 * Structured exception raised when any stage of the signature chain
 * ({@code release.json + .sig -> pack.toml sha256 -> index.toml sha256}) fails.
 */
public final class SignatureChainException extends RuntimeException {
    public enum ChainStage {
        RELEASE_SIGNATURE,
        RELEASE_MANIFEST,
        PACK_TOML,
        INDEX_TOML,
        LAUNCHER_SIGNATURE,
        LAUNCHER_MANIFEST
    }

    public enum ErrorCode {
        INVALID_RELEASE_JSON,
        SIGNATURE_VERIFICATION_FAILED,
        INVALID_RELEASE_MANIFEST,
        CHANNEL_MISMATCH,
        PACK_ID_MISMATCH,
        URL_POLICY_VIOLATION,
        PACK_HASH_MISMATCH,
        INVALID_PACK_TOML,
        UNSUPPORTED_INDEX_HASH_FORMAT,
        INVALID_INDEX_PATH,
        INDEX_HASH_MISMATCH,
        INVALID_LAUNCHER_JSON,
        INVALID_LAUNCHER_MANIFEST
    }

    private final ChainStage stage;
    private final ErrorCode errorCode;
    private final String expectedHash;
    private final String actualHash;
    private final SignatureVerificationResult signatureResult;

    public SignatureChainException(ChainStage stage, ErrorCode errorCode, String message) {
        this(stage, errorCode, message, null, null, null, null);
    }

    public SignatureChainException(ChainStage stage, ErrorCode errorCode, String message, Throwable cause) {
        this(stage, errorCode, message, null, null, null, cause);
    }

    public SignatureChainException(
            ChainStage stage,
            ErrorCode errorCode,
            String message,
            SignatureVerificationResult signatureResult
    ) {
        this(stage, errorCode, message, null, null, signatureResult, null);
    }

    public SignatureChainException(
            ChainStage stage,
            ErrorCode errorCode,
            String message,
            String expectedHash,
            String actualHash
    ) {
        this(stage, errorCode, message, expectedHash, actualHash, null, null);
    }

    private SignatureChainException(
            ChainStage stage,
            ErrorCode errorCode,
            String message,
            String expectedHash,
            String actualHash,
            SignatureVerificationResult signatureResult,
            Throwable cause
    ) {
        super("[" + Objects.requireNonNull(stage, "stage") + "/" + Objects.requireNonNull(errorCode, "errorCode") + "] " + message, cause);
        this.stage = stage;
        this.errorCode = errorCode;
        this.expectedHash = expectedHash;
        this.actualHash = actualHash;
        this.signatureResult = signatureResult;
    }

    public ChainStage getStage() {
        return stage;
    }

    public ErrorCode getErrorCode() {
        return errorCode;
    }

    public String getExpectedHash() {
        return expectedHash;
    }

    public String getActualHash() {
        return actualHash;
    }

    public SignatureVerificationResult getSignatureResult() {
        return signatureResult;
    }
}
