package dev.chiffonupdater.core.tx;

/**
 * Planned action kinds produced during the {@code plan} phase.
 */
public enum OperationType {
    ADD,
    UPDATE,
    DELETE,
    EXTRACT_ZIP,
    INSTALL_FFMPEG,
    INSTALL_MCEF_RUNTIME,
    REMOVE_MCEF_RUNTIME
}
