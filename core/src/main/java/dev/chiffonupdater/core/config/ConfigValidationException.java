package dev.chiffonupdater.core.config;

import java.util.List;
import java.util.Objects;
import java.util.stream.Collectors;

/**
 * Structured exception thrown when {@code config/chiffon-updater.json} is missing or invalid (FR-2.2).
 * Always exposes the exact field name(s) so error screens can diagnose without initiating network I/O.
 */
public final class ConfigValidationException extends RuntimeException {
    private final String field;
    private final ConfigErrorCode errorCode;
    private final List<FieldViolation> violations;

    public ConfigValidationException(String field, ConfigErrorCode errorCode, String message) {
        this(List.of(new FieldViolation(field, errorCode, message)), null);
    }

    public ConfigValidationException(String field, ConfigErrorCode errorCode, String message, Throwable cause) {
        this(List.of(new FieldViolation(field, errorCode, message)), cause);
    }

    public ConfigValidationException(List<FieldViolation> violations) {
        this(violations, null);
    }

    private ConfigValidationException(List<FieldViolation> violations, Throwable cause) {
        super(formatMessage(violations), cause);
        this.violations = List.copyOf(violations);
        FieldViolation primary = this.violations.get(0);
        this.field = primary.field();
        this.errorCode = primary.code();
    }

    public String getField() {
        return field;
    }

    public ConfigErrorCode getErrorCode() {
        return errorCode;
    }

    public List<FieldViolation> getViolations() {
        return violations;
    }

    public boolean hasViolation(String fieldName, ConfigErrorCode code) {
        return violations.stream().anyMatch(v -> v.field().equals(fieldName) && v.code() == code);
    }

    private static String formatMessage(List<FieldViolation> violations) {
        Objects.requireNonNull(violations, "violations");
        if (violations.isEmpty()) {
            throw new IllegalArgumentException("violations must not be empty");
        }
        return "Invalid chiffon-updater configuration: " + violations.stream()
                .map(FieldViolation::toString)
                .collect(Collectors.joining("; "));
    }
}
