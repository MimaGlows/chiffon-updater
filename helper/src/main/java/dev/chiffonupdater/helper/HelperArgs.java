package dev.chiffonupdater.helper;

import java.nio.file.Path;
import java.util.Objects;

/**
 * Parsed command-line arguments for {@link Main}.
 *
 * <p>Supported options:
 * <ul>
 *   <li>{@code --journal <path>} (required): path to {@code <instance>/.chiffon-journal.json}</li>
 *   <li>{@code --pid <pid>} (optional): PID of the exiting game process to wait for</li>
 *   <li>{@code --relaunch <commandFile>} (optional): UTF-8 JSON file describing the relaunch command</li>
 *   <li>{@code --wait-timeout-ms <ms>} (optional, default 60000): maximum time to wait for {@code --pid}</li>
 *   <li>{@code --poll-interval-ms <ms>} (optional, default 200): fallback poll interval while waiting</li>
 *   <li>{@code --post-exit-grace-ms <ms>} (optional, default 200): brief grace delay after process exit</li>
 * </ul>
 */
public record HelperArgs(
        Path journalPath,
        Long pid,
        Path relaunchCommandFile,
        long waitTimeoutMs,
        long pollIntervalMs,
        long postExitGraceMs,
        boolean noUi
) {
    public static final long DEFAULT_WAIT_TIMEOUT_MS = 60_000L;
    public static final long DEFAULT_POLL_INTERVAL_MS = 200L;
    public static final long DEFAULT_POST_EXIT_GRACE_MS = 200L;

    public HelperArgs(
            Path journalPath,
            Long pid,
            Path relaunchCommandFile,
            long waitTimeoutMs,
            long pollIntervalMs,
            long postExitGraceMs
    ) {
        this(journalPath, pid, relaunchCommandFile, waitTimeoutMs, pollIntervalMs, postExitGraceMs, false);
    }

    public HelperArgs {
        Objects.requireNonNull(journalPath, "journalPath");
        journalPath = journalPath.toAbsolutePath().normalize();
        if (journalPath.getParent() == null) {
            throw new IllegalArgumentException("--journal path must have a parent instance directory: " + journalPath);
        }
        if (pid != null && pid <= 0L) {
            throw new IllegalArgumentException("--pid must be a positive integer, got: " + pid);
        }
        if (relaunchCommandFile != null) {
            relaunchCommandFile = relaunchCommandFile.toAbsolutePath().normalize();
        }
        if (waitTimeoutMs < 0L) {
            throw new IllegalArgumentException("--wait-timeout-ms must not be negative, got: " + waitTimeoutMs);
        }
        if (pollIntervalMs <= 0L) {
            throw new IllegalArgumentException("--poll-interval-ms must be positive, got: " + pollIntervalMs);
        }
        if (postExitGraceMs < 0L) {
            throw new IllegalArgumentException("--post-exit-grace-ms must not be negative, got: " + postExitGraceMs);
        }
    }

    public Path instanceRoot() {
        return journalPath.getParent();
    }

    public static HelperArgs parse(String[] args) {
        Objects.requireNonNull(args, "args");
        Path journal = null;
        Long pid = null;
        Path relaunch = null;
        long waitTimeoutMs = DEFAULT_WAIT_TIMEOUT_MS;
        long pollIntervalMs = DEFAULT_POLL_INTERVAL_MS;
        long postExitGraceMs = DEFAULT_POST_EXIT_GRACE_MS;
        boolean noUi = false;

        for (int i = 0; i < args.length; i++) {
            String flag = args[i];
            switch (flag) {
                case "--journal" -> journal = Path.of(requireValue(args, ++i, "--journal"));
                case "--pid" -> pid = parseLong(requireValue(args, ++i, "--pid"), "--pid");
                case "--relaunch" -> relaunch = Path.of(requireValue(args, ++i, "--relaunch"));
                case "--wait-timeout-ms" -> waitTimeoutMs = parseLong(requireValue(args, ++i, "--wait-timeout-ms"), "--wait-timeout-ms");
                case "--poll-interval-ms" -> pollIntervalMs = parseLong(requireValue(args, ++i, "--poll-interval-ms"), "--poll-interval-ms");
                case "--post-exit-grace-ms" -> postExitGraceMs = parseLong(requireValue(args, ++i, "--post-exit-grace-ms"), "--post-exit-grace-ms");
                case "--no-ui" -> noUi = true;
                default -> throw new IllegalArgumentException("Unknown argument: " + flag);
            }
        }

        if (journal == null) {
            throw new IllegalArgumentException("Missing required argument: --journal <path>");
        }
        return new HelperArgs(journal, pid, relaunch, waitTimeoutMs, pollIntervalMs, postExitGraceMs, noUi);
    }

    public static String usage() {
        return "Usage: java -jar chiffon-helper.jar "
                + "--journal <path> [--pid <pid>] [--relaunch <commandFile>] "
                + "[--wait-timeout-ms <ms>] [--poll-interval-ms <ms>] [--post-exit-grace-ms <ms>] [--no-ui]";
    }

    private static String requireValue(String[] args, int index, String flag) {
        if (index >= args.length || args[index] == null || args[index].isBlank()) {
            throw new IllegalArgumentException("Missing value for " + flag);
        }
        return args[index];
    }

    private static long parseLong(String value, String flag) {
        try {
            return Long.parseLong(value.trim());
        } catch (NumberFormatException e) {
            throw new IllegalArgumentException("Invalid integer value for " + flag + ": " + value, e);
        }
    }
}
