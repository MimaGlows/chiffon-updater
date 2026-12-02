package dev.chiffonupdater.core.download;

/**
 * Structured failure classification for download operations (FR-4.5, FR-8.6, FR-9.9).
 */
public enum DownloadFailureReason {
    HOST_NOT_ALLOWED,
    SIZE_LIMIT_EXCEEDED,
    HASH_MISMATCH_POSSIBLE_STALE_CDN,
    HTTP_ERROR,
    NETWORK_ERROR,
    IO_ERROR,
    INSUFFICIENT_DISK_SPACE
}
