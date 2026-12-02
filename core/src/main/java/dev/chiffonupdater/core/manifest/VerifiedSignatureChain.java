package dev.chiffonupdater.core.manifest;

import java.util.Objects;

/**
 * Complete verified offline signature chain result:
 * {@code release.json + .sig -> pack.toml sha256 -> index.toml sha256}.
 */
public record VerifiedSignatureChain(
        VerifiedRelease release,
        VerifiedPackToml packToml,
        VerifiedIndexToml indexToml
) {
    public VerifiedSignatureChain {
        Objects.requireNonNull(release, "release");
        Objects.requireNonNull(packToml, "packToml");
        Objects.requireNonNull(indexToml, "indexToml");
    }
}
