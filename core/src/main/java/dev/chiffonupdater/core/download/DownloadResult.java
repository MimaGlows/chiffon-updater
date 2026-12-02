package dev.chiffonupdater.core.download;

import dev.chiffonupdater.core.crypto.HashAlgorithm;

import java.net.URI;
import java.nio.file.Path;
import java.util.Objects;

/**
 * Verified download outcome returned by {@link DownloadEngine}.
 */
public record DownloadResult(
        String label,
        Path destination,
        URI resolvedUrl,
        HashAlgorithm hashAlgorithm,
        String verifiedHash,
        long bytesDownloaded,
        int attemptsUsed,
        boolean usedCacheBuster,
        boolean usedMirror,
        long elapsedMillis
) {
    public DownloadResult {
        Objects.requireNonNull(label, "label");
        Objects.requireNonNull(destination, "destination");
        Objects.requireNonNull(resolvedUrl, "resolvedUrl");
        Objects.requireNonNull(hashAlgorithm, "hashAlgorithm");
        Objects.requireNonNull(verifiedHash, "verifiedHash");
    }
}
