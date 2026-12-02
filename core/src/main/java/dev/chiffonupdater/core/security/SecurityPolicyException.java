package dev.chiffonupdater.core.security;

import java.util.Objects;

/**
 * Structured exception thrown when a security policy check fails.
 */
public final class SecurityPolicyException extends RuntimeException {
    private final SecurityErrorCode errorCode;
    private final String target;

    public SecurityPolicyException(SecurityErrorCode errorCode, String target, String message) {
        super("[" + Objects.requireNonNull(errorCode, "errorCode") + "] " + message);
        this.errorCode = errorCode;
        this.target = target;
    }

    public SecurityPolicyException(SecurityErrorCode errorCode, String target, String message, Throwable cause) {
        super("[" + Objects.requireNonNull(errorCode, "errorCode") + "] " + message, cause);
        this.errorCode = errorCode;
        this.target = target;
    }

    public SecurityErrorCode getErrorCode() {
        return errorCode;
    }

    public String getTarget() {
        return target;
    }
}
