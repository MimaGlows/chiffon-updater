package dev.chiffonupdater.core.download;

import java.io.IOException;
import java.nio.file.FileStore;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;
import java.util.Locale;
import java.util.Objects;

/**
 * Pre-flight disk space checker enforcing the P1 {@code required * 1.2} safety margin (FR-9.7).
 */
public final class DiskSpaceChecker {
    public static final double SAFETY_MULTIPLIER = 1.2;

    @FunctionalInterface
    public interface UsableSpaceProvider {
        long usableSpaceBytes(Path directory) throws IOException;
    }

    public static final UsableSpaceProvider SYSTEM_PROVIDER = dir -> {
        Path existing = dir.toAbsolutePath().normalize();
        while (existing != null && Files.notExists(existing)) {
            existing = existing.getParent();
        }
        if (existing == null) {
            throw new IOException("Cannot determine FileStore for path: " + dir);
        }
        FileStore store = Files.getFileStore(existing);
        return store.getUsableSpace();
    };

    private final UsableSpaceProvider spaceProvider;
    private final double multiplier;

    public DiskSpaceChecker() {
        this(SYSTEM_PROVIDER, SAFETY_MULTIPLIER);
    }

    public DiskSpaceChecker(UsableSpaceProvider spaceProvider, double multiplier) {
        this.spaceProvider = Objects.requireNonNull(spaceProvider, "spaceProvider");
        if (multiplier < 1.0) {
            throw new IllegalArgumentException("multiplier must be >= 1.0, got " + multiplier);
        }
        this.multiplier = multiplier;
    }

    public long requiredBytesWithMargin(long estimatedDownloadBytes) {
        if (estimatedDownloadBytes <= 0L) {
            return 0L;
        }
        double scaled = Math.ceil(estimatedDownloadBytes * multiplier);
        return scaled >= Long.MAX_VALUE ? Long.MAX_VALUE : (long) scaled;
    }

    /**
     * Ensures {@code targetDirectory}'s filesystem has at least {@code ceil(estimatedBytes * 1.2)} usable bytes.
     *
     * @throws DownloadException with {@link DownloadFailureReason#INSUFFICIENT_DISK_SPACE} when space is insufficient
     */
    public void verifySufficientSpace(Path targetDirectory, long estimatedDownloadBytes) throws IOException {
        Objects.requireNonNull(targetDirectory, "targetDirectory");
        if (estimatedDownloadBytes <= 0L) {
            return;
        }
        long requiredBytes = requiredBytesWithMargin(estimatedDownloadBytes);
        long usableBytes = spaceProvider.usableSpaceBytes(targetDirectory);
        if (usableBytes < requiredBytes) {
            String msg = String.format(
                    Locale.ROOT,
                    "Insufficient disk space in %s: need %s (%.1fx of %s), available %s",
                    targetDirectory,
                    formatBytes(requiredBytes),
                    multiplier,
                    formatBytes(estimatedDownloadBytes),
                    formatBytes(usableBytes)
            );
            String hint = String.format(
                    Locale.ROOT,
                    "磁盘剩余空间不足：至少需要 %s（预计下载 %s × 1.2），当前仅剩 %s，请清理磁盘后重试",
                    formatBytes(requiredBytes),
                    formatBytes(estimatedDownloadBytes),
                    formatBytes(usableBytes)
            );
            throw new DownloadException(
                    DownloadFailureReason.INSUFFICIENT_DISK_SPACE,
                    msg,
                    List.of(),
                    -1,
                    null,
                    null,
                    0L,
                    hint,
                    null
            );
        }
    }

    public static String formatBytes(long bytes) {
        if (bytes >= 1024L * 1024 * 1024) {
            return String.format(Locale.ROOT, "%.2f GB", bytes / (1024.0 * 1024.0 * 1024.0));
        }
        if (bytes >= 1024L * 1024) {
            return String.format(Locale.ROOT, "%.1f MB", bytes / (1024.0 * 1024.0));
        }
        if (bytes >= 1024L) {
            return String.format(Locale.ROOT, "%.1f KB", bytes / 1024.0);
        }
        return bytes + " B";
    }
}
