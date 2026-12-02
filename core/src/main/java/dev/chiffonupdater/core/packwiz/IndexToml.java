package dev.chiffonupdater.core.packwiz;

import dev.chiffonupdater.core.crypto.HashAlgorithm;

import java.util.List;
import java.util.Objects;

/**
 * Parsed Packwiz {@code index.toml}.
 */
public record IndexToml(HashAlgorithm defaultHashFormat, List<IndexFileEntry> files) {
    public IndexToml {
        Objects.requireNonNull(defaultHashFormat, "defaultHashFormat");
        files = List.copyOf(Objects.requireNonNull(files, "files"));
    }
}
