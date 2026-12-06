package dev.chiffonupdater.core.security;

import dev.chiffonupdater.core.crypto.HashUtil;

import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;

/**
 * Signed-manifest allowance permitting native library files inside a verified MCEF runtime
 * directory ({@code mods/mcef-libraries/<platformDir>/}) without relaxing the global executable
 * extension block for normal modpack files.
 */
public record McefRuntimeAllowance(
        String normalizedTargetDir,
        Optional<String> normalizedChecksumFile,
        String expectedArchiveSha256,
        Map<String, String> requiredFileHashes
) {
    public McefRuntimeAllowance {
        Objects.requireNonNull(normalizedTargetDir, "normalizedTargetDir");
        normalizedChecksumFile = Objects.requireNonNullElse(normalizedChecksumFile, Optional.empty());
        expectedArchiveSha256 = HashUtil.normalizeSha256Hex(Objects.requireNonNull(expectedArchiveSha256, "expectedArchiveSha256"));
        Objects.requireNonNull(requiredFileHashes, "requiredFileHashes");
        if (requiredFileHashes.isEmpty()) {
            throw new IllegalArgumentException("requiredFileHashes must not be empty");
        }
        Map<String, String> copy = new LinkedHashMap<>(requiredFileHashes.size());
        for (Map.Entry<String, String> entry : requiredFileHashes.entrySet()) {
            copy.put(
                    Objects.requireNonNull(entry.getKey(), "requiredFile path"),
                    HashUtil.normalizeSha256Hex(Objects.requireNonNull(entry.getValue(), "requiredFile hash"))
            );
        }
        requiredFileHashes = Collections.unmodifiableMap(copy);
    }
}
