package dev.chiffonupdater.core.packwiz;

/**
 * Thrown when a Packwiz {@code index.toml} or {@code .pw.toml} file is malformed or fails validation.
 */
public final class PackwizParseException extends RuntimeException {
    public PackwizParseException(String message) {
        super(message);
    }

    public PackwizParseException(String message, Throwable cause) {
        super(message, cause);
    }
}
