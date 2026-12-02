package dev.chiffonupdater.core.config;

import java.util.Objects;

/**
 * Single structured configuration validation error pinpointing the exact field path (FR-2.2).
 */
public record FieldViolation(String field, ConfigErrorCode code, String message) {
    public FieldViolation {
        Objects.requireNonNull(field, "field");
        Objects.requireNonNull(code, "code");
        Objects.requireNonNull(message, "message");
    }

    @Override
    public String toString() {
        return field + " [" + code + "]: " + message;
    }
}
