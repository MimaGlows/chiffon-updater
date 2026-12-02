package dev.chiffonupdater.core.manifest;

import dev.chiffonupdater.core.crypto.HashUtil;

import java.net.URI;
import java.util.Objects;

/**
 * Signed reference to {@code pack.toml} inside {@code release.json} (§12.2).
 */
public record PackReference(URI url, String sha256) {
    public PackReference {
        Objects.requireNonNull(url, "url");
        sha256 = HashUtil.normalizeSha256Hex(sha256);
    }
}
