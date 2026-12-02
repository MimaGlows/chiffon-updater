package dev.chiffonupdater.core.download;

import dev.chiffonupdater.core.auth.AuthorizationGrant;
import dev.chiffonupdater.core.crypto.HashAlgorithm;
import dev.chiffonupdater.core.crypto.HashUtil;

import java.net.URI;
import java.nio.file.Path;
import java.util.List;
import java.util.Objects;

/**
 * Single verified file download request submitted to {@link DownloadEngine}.
 */
public record DownloadRequest(
        String label,
        URI primaryUrl,
        List<URI> mirrorUrls,
        Path destination,
        HashAlgorithm hashAlgorithm,
        String expectedHash,
        long maxFileBytes,
        String authPathKey,
        long expectedSizeBytes
) {
    public DownloadRequest(
            String label,
            URI primaryUrl,
            List<URI> mirrorUrls,
            Path destination,
            HashAlgorithm hashAlgorithm,
            String expectedHash,
            long maxFileBytes
    ) {
        this(label, primaryUrl, mirrorUrls, destination, hashAlgorithm, expectedHash, maxFileBytes,
                label != null ? AuthorizationGrant.normalizePathKey(label) : null, -1L);
    }

    public DownloadRequest(
            String label,
            URI primaryUrl,
            List<URI> mirrorUrls,
            Path destination,
            HashAlgorithm hashAlgorithm,
            String expectedHash,
            long maxFileBytes,
            String authPathKey
    ) {
        this(label, primaryUrl, mirrorUrls, destination, hashAlgorithm, expectedHash, maxFileBytes, authPathKey, -1L);
    }

    public DownloadRequest {
        Objects.requireNonNull(label, "label");
        Objects.requireNonNull(primaryUrl, "primaryUrl");
        mirrorUrls = List.copyOf(Objects.requireNonNull(mirrorUrls, "mirrorUrls"));
        Objects.requireNonNull(destination, "destination");
        Objects.requireNonNull(hashAlgorithm, "hashAlgorithm");
        expectedHash = HashUtil.normalizeHex(hashAlgorithm, expectedHash);
        if (maxFileBytes <= 0) {
            throw new IllegalArgumentException("maxFileBytes must be positive: " + maxFileBytes);
        }
        authPathKey = (authPathKey == null || authPathKey.isBlank())
                ? AuthorizationGrant.normalizePathKey(label)
                : AuthorizationGrant.normalizePathKey(authPathKey);
        if (expectedSizeBytes < -1L) {
            expectedSizeBytes = -1L;
        }
    }
}
