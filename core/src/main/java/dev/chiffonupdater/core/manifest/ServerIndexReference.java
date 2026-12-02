package dev.chiffonupdater.core.manifest;

import dev.chiffonupdater.core.crypto.HashUtil;

import java.net.URI;
import java.util.Objects;

/**
 * Optional server-side Packwiz index reference embedded in {@code release.json} under {@code server_index}.
 */
public record ServerIndexReference(
        URI url,
        String sha256,
        int fileCount
) {
    public ServerIndexReference {
        Objects.requireNonNull(url, "url");
        sha256 = HashUtil.normalizeSha256Hex(Objects.requireNonNull(sha256, "sha256"));
        if (fileCount < 0) {
            throw new IllegalArgumentException("fileCount must not be negative, got " + fileCount);
        }
    }
}
