package dev.chiffonupdater.core.auth;

import dev.chiffonupdater.core.handshake.MaintenanceStatus;

import java.io.IOException;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;

/**
 * Structured failure thrown by {@link DownloadAuthorizer} when download authorization fails,
 * requires a user passcode, rejects an invalid passcode, hits HTTP 429 rate limiting,
 * or encounters HTTP 503 server maintenance mode.
 */
public final class DownloadAuthException extends IOException {
    public enum ErrorCode {
        PASSCODE_REQUIRED,
        INVALID_PASSCODE,
        RATE_LIMITED_429,
        GLOBAL_RATE_LIMITED_429,
        MAINTENANCE_MODE_503,
        PLAINTEXT_AUTH_FORBIDDEN,
        AUTH_FAILED
    }

    private final ErrorCode errorCode;
    private final int remainingAttempts;
    private final int retryAfterSeconds;
    private final Map<String, String> passcodeHints;
    private final MaintenanceStatus maintenanceStatus;

    public DownloadAuthException(
            ErrorCode errorCode,
            String message,
            int remainingAttempts,
            int retryAfterSeconds,
            Map<String, String> passcodeHints,
            Throwable cause
    ) {
        this(errorCode, message, remainingAttempts, retryAfterSeconds, passcodeHints, null, cause);
    }

    public DownloadAuthException(
            ErrorCode errorCode,
            String message,
            int remainingAttempts,
            int retryAfterSeconds,
            Map<String, String> passcodeHints,
            MaintenanceStatus maintenanceStatus,
            Throwable cause
    ) {
        super(message, cause);
        this.errorCode = Objects.requireNonNull(errorCode, "errorCode");
        this.remainingAttempts = remainingAttempts;
        this.retryAfterSeconds = retryAfterSeconds;
        this.passcodeHints = passcodeHints == null || passcodeHints.isEmpty()
                ? Map.of()
                : Collections.unmodifiableMap(new LinkedHashMap<>(passcodeHints));
        this.maintenanceStatus = maintenanceStatus;
    }

    public static DownloadAuthException passcodeRequired(String message, Map<String, String> hints) {
        return new DownloadAuthException(ErrorCode.PASSCODE_REQUIRED, message, -1, -1, hints, null, null);
    }

    public static DownloadAuthException invalidPasscode(String message, int remainingAttempts, Map<String, String> hints) {
        return new DownloadAuthException(ErrorCode.INVALID_PASSCODE, message, remainingAttempts, -1, hints, null, null);
    }

    public static DownloadAuthException rateLimited(String message, int retryAfterSeconds, Map<String, String> hints) {
        return new DownloadAuthException(ErrorCode.RATE_LIMITED_429, message, 0, Math.max(1, retryAfterSeconds), hints, null, null);
    }

    public static DownloadAuthException globalRateLimited(String message, int retryAfterSeconds) {
        return new DownloadAuthException(ErrorCode.GLOBAL_RATE_LIMITED_429, message, -1, Math.max(1, retryAfterSeconds), Map.of(), null, null);
    }

    public static DownloadAuthException maintenanceMode(String message, MaintenanceStatus maintenanceStatus) {
        MaintenanceStatus effective = maintenanceStatus != null ? maintenanceStatus : MaintenanceStatus.of(true, Map.of(), null);
        return new DownloadAuthException(ErrorCode.MAINTENANCE_MODE_503, message, -1, -1, Map.of(), effective, null);
    }

    public static DownloadAuthException plaintextAuthForbidden(String message) {
        return new DownloadAuthException(ErrorCode.PLAINTEXT_AUTH_FORBIDDEN, message, -1, -1, Map.of(), null, null);
    }

    public static DownloadAuthException authFailed(String message, Throwable cause) {
        return new DownloadAuthException(ErrorCode.AUTH_FAILED, message, -1, -1, Map.of(), null, cause);
    }

    public ErrorCode errorCode() {
        return errorCode;
    }

    public int remainingAttempts() {
        return remainingAttempts;
    }

    public int retryAfterSeconds() {
        return retryAfterSeconds;
    }

    public Map<String, String> passcodeHints() {
        return passcodeHints;
    }

    public Optional<MaintenanceStatus> maintenanceStatus() {
        return Optional.ofNullable(maintenanceStatus);
    }
}
