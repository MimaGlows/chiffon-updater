package dev.chiffonupdater.core.config;

/**
 * Structured validation error codes for {@code config/chiffon-updater.json} (FR-2.2, FR-2.6, FR-3.13).
 */
public enum ConfigErrorCode {
    FILE_NOT_FOUND,
    SYNTAX_ERROR,
    MISSING_FIELD,
    INVALID_TYPE,
    INVALID_VALUE,
    UNSUPPORTED_VERSION,
    INVALID_URL,
    HOST_NOT_ALLOWED,
    INVALID_PUBLIC_KEY,
    DUPLICATE_KEY_ID,
    DUPLICATE_PUBLIC_KEY,
    DUPLICATE_RELEASE_AND_VERIFY_KEY,
    INCOMPLETE_VERIFY_CONFIG
}
