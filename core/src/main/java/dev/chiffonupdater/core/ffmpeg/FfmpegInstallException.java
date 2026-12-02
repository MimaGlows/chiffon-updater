package dev.chiffonupdater.core.ffmpeg;

import java.io.IOException;
import java.util.Objects;

/**
 * Structured failure exception thrown by {@link FfmpegInstaller} (FR-6.6, A16).
 */
public final class FfmpegInstallException extends IOException {
    public enum ErrorCode {
        PLATFORM_NOT_IN_MANIFEST,
        UNSUPPORTED_ARCHIVE_FORMAT,
        ARCHIVE_DOWNLOAD_OR_HASH_FAILED,
        BINARY_ENTRY_NOT_FOUND,
        BINARY_HASH_MISMATCH,
        EXTRACTION_FAILED,
        SECURITY_POLICY_REJECTED
    }

    private final ErrorCode errorCode;
    private final String expectedHash;
    private final String actualHash;

    public FfmpegInstallException(ErrorCode errorCode, String message) {
        this(errorCode, message, null, null, null);
    }

    public FfmpegInstallException(ErrorCode errorCode, String message, Throwable cause) {
        this(errorCode, message, null, null, cause);
    }

    public FfmpegInstallException(
            ErrorCode errorCode,
            String message,
            String expectedHash,
            String actualHash,
            Throwable cause
    ) {
        super(message, cause);
        this.errorCode = Objects.requireNonNull(errorCode, "errorCode");
        this.expectedHash = expectedHash;
        this.actualHash = actualHash;
    }

    public ErrorCode errorCode() {
        return errorCode;
    }

    public String expectedHash() {
        return expectedHash;
    }

    public String actualHash() {
        return actualHash;
    }
}
