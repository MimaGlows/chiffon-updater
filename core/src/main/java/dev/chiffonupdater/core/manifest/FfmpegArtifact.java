package dev.chiffonupdater.core.manifest;

import dev.chiffonupdater.core.crypto.HashUtil;

import java.net.URI;
import java.util.Objects;

/**
 * Signed platform-specific FFmpeg artifact descriptor from {@code release.json} (§6, §12.2).
 */
public record FfmpegArtifact(
        String version,
        URI url,
        String archiveSha256,
        String binaryPathInArchive,
        String binarySha256
) {
    public FfmpegArtifact {
        Objects.requireNonNull(version, "version");
        Objects.requireNonNull(url, "url");
        archiveSha256 = HashUtil.normalizeSha256Hex(archiveSha256);
        Objects.requireNonNull(binaryPathInArchive, "binaryPathInArchive");
        binarySha256 = HashUtil.normalizeSha256Hex(binarySha256);
    }
}
