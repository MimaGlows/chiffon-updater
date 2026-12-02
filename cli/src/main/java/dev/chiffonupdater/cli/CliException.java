package dev.chiffonupdater.cli;

/**
 * Structured CLI execution error carrying a deterministic process exit code.
 */
public final class CliException extends RuntimeException {
    public static final int EXIT_FAILURE = 1;
    public static final int EXIT_USAGE = 2;

    private final int exitCode;

    public CliException(int exitCode, String message) {
        super(message);
        this.exitCode = exitCode;
    }

    public CliException(int exitCode, String message, Throwable cause) {
        super(message, cause);
        this.exitCode = exitCode;
    }

    public static CliException usage(String message) {
        return new CliException(EXIT_USAGE, message);
    }

    public static CliException failure(String message) {
        return new CliException(EXIT_FAILURE, message);
    }

    public static CliException failure(String message, Throwable cause) {
        return new CliException(EXIT_FAILURE, message, cause);
    }

    public int exitCode() {
        return exitCode;
    }
}
