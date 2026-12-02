package dev.chiffonupdater.core.manifest;

import java.util.Objects;

/**
 * SHA-256 verified {@code pack.toml} raw bytes and parsed {@code [index]} pointer.
 */
public record VerifiedPackToml(
        PackTomlIndexInfo indexInfo,
        byte[] rawBytes,
        String packSha256
) {
    public VerifiedPackToml {
        Objects.requireNonNull(indexInfo, "indexInfo");
        rawBytes = Objects.requireNonNull(rawBytes, "rawBytes").clone();
        Objects.requireNonNull(packSha256, "packSha256");
    }

    @Override
    public byte[] rawBytes() {
        return rawBytes.clone();
    }
}
