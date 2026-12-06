package dev.chiffonupdater.core.tx;

import dev.chiffonupdater.core.crypto.HashAlgorithm;
import dev.chiffonupdater.core.crypto.HashUtil;

import java.util.Objects;

/**
 * Verifiable operation entry persisted inside {@code .chiffon-journal.json} (FR-5.6).
 */
public record JournalOperation(
        Type type,
        String targetRelativePath,
        String stagedRelativePath,
        HashAlgorithm hashFormat,
        String expectedHash,
        long sizeBytes,
        String ffmpegVersion,
        String manifestRelativePath
) {
    public enum Type {
        REPLACE,
        REPLACE_EXECUTABLE,
        REPLACE_DIR,
        DELETE,
        REPLACE_MCEF_DIR,
        DELETE_MCEF_RUNTIME,
        UPDATE_MCEF_PROPERTIES
    }

    public JournalOperation(
            Type type,
            String targetRelativePath,
            String stagedRelativePath,
            HashAlgorithm hashFormat,
            String expectedHash,
            long sizeBytes,
            String ffmpegVersion
    ) {
        this(type, targetRelativePath, stagedRelativePath, hashFormat, expectedHash, sizeBytes, ffmpegVersion, null);
    }

    public JournalOperation {
        Objects.requireNonNull(type, "type");
        Objects.requireNonNull(targetRelativePath, "targetRelativePath");
        Objects.requireNonNull(hashFormat, "hashFormat");
        expectedHash = HashUtil.normalizeHex(hashFormat, expectedHash);
        if (type != Type.DELETE
                && type != Type.DELETE_MCEF_RUNTIME
                && (stagedRelativePath == null || stagedRelativePath.isBlank())) {
            throw new IllegalArgumentException("Required string field 'staged_path' is missing or blank for " + type);
        }
        if (type == Type.REPLACE_EXECUTABLE && (ffmpegVersion == null || ffmpegVersion.isBlank())) {
            throw new IllegalArgumentException("Required string field 'ffmpeg_version' is missing or blank for REPLACE_EXECUTABLE");
        }
        if ((type == Type.REPLACE_DIR || type == Type.REPLACE_MCEF_DIR || type == Type.DELETE_MCEF_RUNTIME)
                && (manifestRelativePath == null || manifestRelativePath.isBlank())) {
            throw new IllegalArgumentException("Required string field 'manifest_path' is missing or blank for " + type);
        }
        if (sizeBytes < 0) {
            throw new IllegalArgumentException("'size_bytes' must not be negative");
        }
    }
}
