package dev.chiffonupdater.core.state;

import dev.chiffonupdater.core.crypto.HashUtil;

import java.nio.file.attribute.BasicFileAttributes;
import java.time.Instant;
import java.util.Objects;

/**
 * Recorded FFmpeg runtime binary state persisted inside {@code .chiffon-state.json} (FR-6.2, FR-6.5).
 */
public record InstalledFfmpegRecord(
        String platform,
        String version,
        String relativePath,
        long size,
        long mtimeEpochSecond,
        int mtimeNano,
        String binarySha256
) {
    public InstalledFfmpegRecord {
        Objects.requireNonNull(platform, "platform");
        Objects.requireNonNull(version, "version");
        Objects.requireNonNull(relativePath, "relativePath");
        if (size < 0) {
            throw new IllegalArgumentException("FFmpeg binary size must not be negative");
        }
        if (mtimeNano < 0 || mtimeNano > 999_999_999) {
            throw new IllegalArgumentException("mtimeNano out of range: " + mtimeNano);
        }
        binarySha256 = HashUtil.normalizeSha256Hex(binarySha256);
    }

    public static InstalledFfmpegRecord fromAttributes(
            String platform,
            String version,
            String relativePath,
            BasicFileAttributes attrs,
            String binarySha256
    ) {
        Instant mtime = attrs.lastModifiedTime().toInstant();
        return new InstalledFfmpegRecord(
                platform,
                version,
                relativePath,
                attrs.size(),
                mtime.getEpochSecond(),
                mtime.getNano(),
                binarySha256
        );
    }

    public boolean matchesStat(BasicFileAttributes attrs) {
        if (attrs == null || !attrs.isRegularFile() || attrs.size() != size) {
            return false;
        }
        Instant actual = attrs.lastModifiedTime().toInstant();
        return actual.getEpochSecond() == mtimeEpochSecond && actual.getNano() == mtimeNano;
    }
}
