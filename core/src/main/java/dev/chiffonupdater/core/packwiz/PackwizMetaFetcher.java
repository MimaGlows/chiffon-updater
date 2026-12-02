package dev.chiffonupdater.core.packwiz;

import dev.chiffonupdater.core.crypto.HashAlgorithm;

import java.io.IOException;
import java.net.URI;
import java.util.List;

/**
 * Fetches and hash-verifies small Packwiz metadata files (such as {@code .pw.toml}) during manifest resolution.
 */
@FunctionalInterface
public interface PackwizMetaFetcher {
    byte[] fetchVerifiedBytes(URI primaryUrl, List<URI> mirrorUrls, HashAlgorithm hashAlgorithm, String expectedHash)
            throws IOException;
}
