package dev.chiffonupdater.core.manifest;

import java.util.Objects;

/**
 * SHA-256 verified {@code index.toml} raw bytes.
 */
public record VerifiedIndexToml(
        String indexFile,
        byte[] rawBytes,
        String indexSha256
) {
    public VerifiedIndexToml {
        Objects.requireNonNull(indexFile, "indexFile");
        rawBytes = Objects.requireNonNull(rawBytes, "rawBytes").clone();
        Objects.requireNonNull(indexSha256, "indexSha256");
    }

    @Override
    public byte[] rawBytes() {
        return rawBytes.clone();
    }
}
