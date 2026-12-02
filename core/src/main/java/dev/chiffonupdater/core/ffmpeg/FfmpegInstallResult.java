package dev.chiffonupdater.core.ffmpeg;

import java.nio.file.Path;
import java.util.Objects;

/**
 * Result of installing, upgrading, or verifying the local FFmpeg runtime binary (FR-6.1~6.6).
 */
public record FfmpegInstallResult(
        RuntimePlatform platform,
        String version,
        String relativePath,
        Path installedPath,
        String binarySha256,
        long sizeBytes,
        boolean skippedUpToDate
) {
    public FfmpegInstallResult {
        Objects.requireNonNull(platform, "platform");
        Objects.requireNonNull(version, "version");
        Objects.requireNonNull(relativePath, "relativePath");
        Objects.requireNonNull(installedPath, "installedPath");
        Objects.requireNonNull(binarySha256, "binarySha256");
    }
}
