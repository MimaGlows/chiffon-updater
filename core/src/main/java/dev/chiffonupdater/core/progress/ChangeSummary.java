package dev.chiffonupdater.core.progress;

import java.util.Locale;

/**
 * Structured change summary for UI display: {@code +N 新增 / ~M 更新 / -K 移除 / 共 X MB} (FR-9.13, A42).
 */
public record ChangeSummary(
        int addedCount,
        int updatedCount,
        int removedCount,
        int preservedCount,
        int upToDateCount,
        int skippedUserModifiedCount,
        boolean ffmpegChanged,
        long totalBytes,
        int unknownSizeCount
) {
    public static final ChangeSummary EMPTY = new ChangeSummary(0, 0, 0, 0, 0, 0, false, 0L, 0);

    public ChangeSummary(
            int addedCount,
            int updatedCount,
            int removedCount,
            int preservedCount,
            int upToDateCount,
            int skippedUserModifiedCount,
            boolean ffmpegChanged,
            long totalBytes
    ) {
        this(
                addedCount,
                updatedCount,
                removedCount,
                preservedCount,
                upToDateCount,
                skippedUserModifiedCount,
                ffmpegChanged,
                totalBytes,
                0
        );
    }

    public ChangeSummary {
        if (unknownSizeCount < 0) {
            unknownSizeCount = 0;
        }
    }

    public boolean hasChanges() {
        return addedCount > 0 || updatedCount > 0 || removedCount > 0 || ffmpegChanged;
    }

    public int totalActionCount() {
        return addedCount + updatedCount + removedCount + (ffmpegChanged ? 1 : 0);
    }

    public ChangeSummary withTotalBytes(long newTotalBytes) {
        return new ChangeSummary(
                addedCount,
                updatedCount,
                removedCount,
                preservedCount,
                upToDateCount,
                skippedUserModifiedCount,
                ffmpegChanged,
                newTotalBytes,
                0
        );
    }

    public ChangeSummary withAdditionalKnownBytes(long deltaBytes) {
        if (deltaBytes <= 0) {
            return this;
        }
        long nextBytes = totalBytes < 0 ? deltaBytes : totalBytes + deltaBytes;
        int nextUnknown = Math.max(0, unknownSizeCount - 1);
        return new ChangeSummary(
                addedCount,
                updatedCount,
                removedCount,
                preservedCount,
                upToDateCount,
                skippedUserModifiedCount,
                ffmpegChanged,
                nextBytes,
                nextUnknown
        );
    }

    public String formatZhCn() {
        String sizePart;
        if (totalBytes >= 0 && unknownSizeCount == 0) {
            sizePart = String.format(Locale.ROOT, "共 %.2f MB", totalBytes / (1024.0 * 1024.0));
        } else if (totalBytes > 0 && unknownSizeCount > 0) {
            sizePart = String.format(Locale.ROOT, "共约 %.2f MB（%d 项大小未知）",
                    totalBytes / (1024.0 * 1024.0), unknownSizeCount);
        } else if (unknownSizeCount > 0) {
            sizePart = String.format(Locale.ROOT, "正在下载（%d 项大小未知）", unknownSizeCount);
        } else {
            sizePart = "正在下载…";
        }
        return String.format(Locale.ROOT, "+%d 新增 / ~%d 更新 / -%d 移除 / %s",
                addedCount, updatedCount, removedCount, sizePart);
    }

    public String formatEnUs() {
        String sizePart;
        if (totalBytes >= 0 && unknownSizeCount == 0) {
            sizePart = String.format(Locale.ROOT, "%.2f MB total", totalBytes / (1024.0 * 1024.0));
        } else if (totalBytes > 0 && unknownSizeCount > 0) {
            sizePart = String.format(Locale.ROOT, "~%.2f MB (%d unknown size)",
                    totalBytes / (1024.0 * 1024.0), unknownSizeCount);
        } else if (unknownSizeCount > 0) {
            sizePart = String.format(Locale.ROOT, "downloading (%d unknown size)", unknownSizeCount);
        } else {
            sizePart = "downloading...";
        }
        return String.format(Locale.ROOT, "+%d added / ~%d updated / -%d removed / %s",
                addedCount, updatedCount, removedCount, sizePart);
    }
}
