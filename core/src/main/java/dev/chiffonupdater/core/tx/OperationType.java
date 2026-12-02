package dev.chiffonupdater.core.tx;

/**
 * Planned action kinds produced during the {@code plan} phase.
 */
public enum OperationType {
    ADD,
    UPDATE,
    DELETE,
    EXTRACT_ZIP,
    INSTALL_FFMPEG
}
