package dev.chiffonupdater.core.modrinth;

import java.util.Objects;

/**
 * Structured exception thrown by {@link ModrinthApiClient}.
 */
public final class ModrinthApiException extends RuntimeException {
    public enum ErrorCode {
        INSECURE_SCHEME,
        SSRF_BLOCKED,
        INVALID_URL,
        HTTP_ERROR,
        RATE_LIMITED,
        PARSE_ERROR,
        NETWORK_ERROR
    }

    private final ErrorCode errorCode;
    private final int httpStatus;

    public ModrinthApiException(ErrorCode errorCode, String message) {
        this(errorCode, -1, message, null);
    }

    public ModrinthApiException(ErrorCode errorCode, String message, Throwable cause) {
        this(errorCode, -1, message, cause);
    }

    public ModrinthApiException(ErrorCode errorCode, int httpStatus, String message) {
        this(errorCode, httpStatus, message, null);
    }

    public ModrinthApiException(ErrorCode errorCode, int httpStatus, String message, Throwable cause) {
        super(message, cause);
        this.errorCode = Objects.requireNonNull(errorCode, "errorCode");
        this.httpStatus = httpStatus;
    }

    public ErrorCode errorCode() {
        return errorCode;
    }

    public int httpStatus() {
        return httpStatus;
    }
}
