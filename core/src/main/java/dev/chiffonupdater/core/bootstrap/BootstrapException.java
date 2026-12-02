package dev.chiffonupdater.core.bootstrap;

import java.util.Objects;

/**
 * Typed exception thrown when resolving, fetching, verifying, or validating a {@code chiffon://} bootstrap source fails.
 */
public final class BootstrapException extends RuntimeException {
    private final BootstrapErrorCode errorCode;
    private final int httpStatus;

    public BootstrapException(BootstrapErrorCode errorCode, String message) {
        this(errorCode, message, -1, null);
    }

    public BootstrapException(BootstrapErrorCode errorCode, String message, Throwable cause) {
        this(errorCode, message, -1, cause);
    }

    public BootstrapException(BootstrapErrorCode errorCode, String message, int httpStatus) {
        this(errorCode, message, httpStatus, null);
    }

    public BootstrapException(BootstrapErrorCode errorCode, String message, int httpStatus, Throwable cause) {
        super(Objects.requireNonNull(message, "message"), cause);
        this.errorCode = Objects.requireNonNull(errorCode, "errorCode");
        this.httpStatus = httpStatus;
    }

    public BootstrapErrorCode errorCode() {
        return errorCode;
    }

    public int httpStatus() {
        return httpStatus;
    }
}
