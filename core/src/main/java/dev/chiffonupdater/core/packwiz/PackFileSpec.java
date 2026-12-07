package dev.chiffonupdater.core.packwiz;

import dev.chiffonupdater.core.crypto.HashAlgorithm;
import dev.chiffonupdater.core.crypto.HashUtil;

import java.net.URI;
import java.util.List;
import java.util.Objects;

/**
 * Resolved client-applicable file specification produced from Packwiz {@code index.toml} and {@code .pw.toml}.
 */
public record PackFileSpec(
        String relativePath,
        URI primaryUrl,
        List<URI> mirrorUrls,
        HashAlgorithm hashFormat,
        String expectedHash,
        boolean preserve,
        boolean extractZip,
        String extractDir,
        long sizeBytes,
        String group,
        String optionalItemId
) {
    public PackFileSpec(
            String relativePath,
            URI primaryUrl,
            List<URI> mirrorUrls,
            HashAlgorithm hashFormat,
            String expectedHash,
            boolean preserve,
            boolean extractZip,
            String extractDir,
            long sizeBytes,
            String group
    ) {
        this(relativePath, primaryUrl, mirrorUrls, hashFormat, expectedHash, preserve, extractZip, extractDir, sizeBytes, group, null);
    }

    public PackFileSpec(
            String relativePath,
            URI primaryUrl,
            List<URI> mirrorUrls,
            HashAlgorithm hashFormat,
            String expectedHash,
            boolean preserve,
            boolean extractZip,
            String extractDir,
            long sizeBytes
    ) {
        this(relativePath, primaryUrl, mirrorUrls, hashFormat, expectedHash, preserve, extractZip, extractDir, sizeBytes, null, null);
    }

    public PackFileSpec(
            String relativePath,
            URI primaryUrl,
            List<URI> mirrorUrls,
            HashAlgorithm hashFormat,
            String expectedHash,
            boolean preserve,
            boolean extractZip,
            String extractDir
    ) {
        this(relativePath, primaryUrl, mirrorUrls, hashFormat, expectedHash, preserve, extractZip, extractDir, -1L, null, null);
    }

    public PackFileSpec {
        Objects.requireNonNull(relativePath, "relativePath");
        Objects.requireNonNull(primaryUrl, "primaryUrl");
        mirrorUrls = List.copyOf(Objects.requireNonNull(mirrorUrls, "mirrorUrls"));
        Objects.requireNonNull(hashFormat, "hashFormat");
        expectedHash = HashUtil.normalizeHex(hashFormat, expectedHash);
        if (sizeBytes < -1L) {
            sizeBytes = -1L;
        }
        if (group != null && group.isBlank()) {
            group = null;
        } else if (group != null) {
            group = group.trim();
        }
        if (optionalItemId != null && optionalItemId.isBlank()) {
            optionalItemId = null;
        } else if (optionalItemId != null) {
            optionalItemId = optionalItemId.trim();
        }
    }
}
