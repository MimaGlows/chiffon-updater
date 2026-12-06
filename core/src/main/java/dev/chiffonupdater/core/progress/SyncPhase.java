package dev.chiffonupdater.core.progress;

/**
 * High-level lifecycle phases of the Chiffon Updater sync engine for UI rendering (NFR-4).
 */
public enum SyncPhase {
    IDLE,
    CHECKING_RECOVERY,
    VERIFYING_SIGNATURES,
    RESOLVING_MANIFEST,
    PLANNING,
    STAGING_DOWNLOADS,
    EXTRACTING_ARCHIVES,
    PREPARING_FFMPEG,
    PREPARING_MCEF,
    WRITING_JOURNAL,
    COMMITTING,
    PENDING_HELPER_COMMIT,
    COMPLETED,
    FAILED,
    CIRCUIT_BROKEN
}
