package dev.chiffonupdater.core.manifest;

import dev.chiffonupdater.core.crypto.HashUtil;

import java.net.URI;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;
import java.util.OptionalLong;

/**
 * Platform-specific MCEF native runtime artifact declaration inside signed {@code release.json}.
 */
public record McefRuntimeArtifact(
        String version,
        URI url,
        String archiveSha256,
        OptionalLong archiveBytes,
        OptionalLong uncompressedBytes,
        String targetDir,
        Optional<String> checksumFile,
        Optional<String> checksumContent,
        Map<String, String> requiredFiles,
        Optional<String> group,
        Optional<URI> fallbackMirror,
        boolean manageMcefProperties
) {
    public McefRuntimeArtifact {
        if (version == null || version.isBlank()) {
            throw new IllegalArgumentException("version must not be blank");
        }
        Objects.requireNonNull(url, "url");
        archiveSha256 = HashUtil.normalizeSha256Hex(Objects.requireNonNull(archiveSha256, "archiveSha256"));
        archiveBytes = Objects.requireNonNullElse(archiveBytes, OptionalLong.empty());
        if (archiveBytes.isPresent() && archiveBytes.getAsLong() < 0) {
            throw new IllegalArgumentException("archiveBytes must not be negative");
        }
        uncompressedBytes = Objects.requireNonNullElse(uncompressedBytes, OptionalLong.empty());
        if (uncompressedBytes.isPresent() && uncompressedBytes.getAsLong() < 0) {
            throw new IllegalArgumentException("uncompressedBytes must not be negative");
        }
        if (targetDir == null || targetDir.isBlank()) {
            throw new IllegalArgumentException("targetDir must not be blank");
        }
        checksumFile = Objects.requireNonNullElse(checksumFile, Optional.empty());
        checksumContent = Objects.requireNonNullElse(checksumContent, Optional.empty());
        Objects.requireNonNull(requiredFiles, "requiredFiles");
        if (requiredFiles.isEmpty()) {
            throw new IllegalArgumentException("requiredFiles must not be empty");
        }
        Map<String, String> normalizedRequired = new LinkedHashMap<>(requiredFiles.size());
        for (Map.Entry<String, String> entry : requiredFiles.entrySet()) {
            if (entry.getKey() == null || entry.getKey().isBlank()) {
                throw new IllegalArgumentException("requiredFiles key must not be blank");
            }
            normalizedRequired.put(entry.getKey(), HashUtil.normalizeSha256Hex(entry.getValue()));
        }
        requiredFiles = Collections.unmodifiableMap(normalizedRequired);
        group = Objects.requireNonNullElse(group, Optional.empty());
        fallbackMirror = Objects.requireNonNullElse(fallbackMirror, Optional.empty());
    }

    /**
     * Effective content to write atomically to {@link #checksumFile()} after all required files
     * pass SHA-256 verification. Falls back to {@code archiveSha256 + "\n"} when {@code checksum_content}
     * is omitted but {@code checksum_file} is configured.
     */
    public String effectiveChecksumContent() {
        return checksumContent.orElse(archiveSha256 + "\n");
    }
}
