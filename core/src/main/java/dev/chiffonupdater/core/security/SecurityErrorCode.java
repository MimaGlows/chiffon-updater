package dev.chiffonupdater.core.security;

/**
 * Structured error codes for all security policy rejections.
 */
public enum SecurityErrorCode {
    INVALID_URL,
    INSECURE_SCHEME,
    HOST_NOT_ALLOWED,
    SSRF_BLOCKED,
    INVALID_VERSION,
    DOWNGRADE_BLOCKED,
    TOFU_UNTRUSTED_KEY,
    TOFU_KEY_CHANGED,
    EMPTY_PATH,
    ABSOLUTE_PATH,
    PATH_TRAVERSAL,
    ILLEGAL_PATH_CHAR,
    WINDOWS_RESERVED_NAME,
    PATH_TOO_LONG,
    SYMLINK_DETECTED,
    DISALLOWED_DIRECTORY,
    PROTECTED_PATH,
    EXECUTABLE_NOT_ALLOWED
}
