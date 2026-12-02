package dev.chiffonupdater.core.tx;

/**
 * Human-readable commit failure categories (FR-5.11, A35, A36).
 */
public enum CommitFailureCategory {
    FILE_LOCKED_OR_ACCESS_DENIED,
    STAGING_FILE_MISSING,
    STAGING_CORRUPTED,
    SECURITY_POLICY_VIOLATION,
    SAME_VERSION_UPDATE_LOOP,
    IO_ERROR
}
