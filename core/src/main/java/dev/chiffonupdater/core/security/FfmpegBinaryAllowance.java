package dev.chiffonupdater.core.security;

import dev.chiffonupdater.core.crypto.HashUtil;

import java.util.Objects;

/**
 * Manifest-signed allowance permitting an FFmpeg binary to bypass the executable extension block
 * only when both path and verified SHA-256 match (FR-3.9).
 */
public record FfmpegBinaryAllowance(String normalizedRelativePath, String expectedSha256) {
    public FfmpegBinaryAllowance {
        Objects.requireNonNull(normalizedRelativePath, "normalizedRelativePath");
        expectedSha256 = HashUtil.normalizeSha256Hex(expectedSha256);
    }
}
