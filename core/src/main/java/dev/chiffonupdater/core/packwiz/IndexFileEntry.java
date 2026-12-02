package dev.chiffonupdater.core.packwiz;

import dev.chiffonupdater.core.crypto.HashAlgorithm;
import dev.chiffonupdater.core.crypto.HashUtil;

import java.util.Objects;

/**
 * Single {@code [[files]]} entry in a Packwiz {@code index.toml}.
 */
public record IndexFileEntry(
        String file,
        HashAlgorithm hashFormat,
        String hash,
        boolean metafile,
        boolean preserve,
        String alias,
        boolean extract,
        String extractDir,
        long sizeBytes,
        String group
) {
    public IndexFileEntry(
            String file,
            HashAlgorithm hashFormat,
            String hash,
            boolean metafile,
            boolean preserve,
            String alias,
            boolean extract,
            String extractDir,
            long sizeBytes
    ) {
        this(file, hashFormat, hash, metafile, preserve, alias, extract, extractDir, sizeBytes, null);
    }

    public IndexFileEntry(
            String file,
            HashAlgorithm hashFormat,
            String hash,
            boolean metafile,
            boolean preserve,
            String alias,
            boolean extract,
            String extractDir
    ) {
        this(file, hashFormat, hash, metafile, preserve, alias, extract, extractDir, -1L, null);
    }

    public IndexFileEntry {
        Objects.requireNonNull(file, "file");
        Objects.requireNonNull(hashFormat, "hashFormat");
        hash = HashUtil.normalizeHex(hashFormat, hash);
        if (sizeBytes < -1L) {
            sizeBytes = -1L;
        }
        if (group != null && group.isBlank()) {
            group = null;
        } else if (group != null) {
            group = group.trim();
        }
    }

    public String effectiveLocalRelativePath() {
        return (alias != null && !alias.isBlank()) ? alias : file;
    }
}
