package dev.chiffonupdater.core.packwiz;

import dev.chiffonupdater.core.crypto.HashAlgorithm;
import dev.chiffonupdater.core.crypto.HashUtil;

import java.util.Objects;

/**
 * Parsed Packwiz {@code .pw.toml} metadata file.
 */
public record PwTomlMeta(
        String name,
        String filename,
        ModSide side,
        String downloadUrl,
        HashAlgorithm hashFormat,
        String hash,
        String downloadMode,
        boolean optional,
        boolean optionDefault,
        long downloadSize
) {
    public PwTomlMeta(
            String name,
            String filename,
            ModSide side,
            String downloadUrl,
            HashAlgorithm hashFormat,
            String hash,
            String downloadMode,
            boolean optional,
            boolean optionDefault
    ) {
        this(name, filename, side, downloadUrl, hashFormat, hash, downloadMode, optional, optionDefault, -1L);
    }

    public PwTomlMeta {
        Objects.requireNonNull(filename, "filename");
        Objects.requireNonNull(side, "side");
        Objects.requireNonNull(hashFormat, "hashFormat");
        hash = HashUtil.normalizeHex(hashFormat, hash);
        if (downloadSize < -1L) {
            downloadSize = -1L;
        }
    }
}
