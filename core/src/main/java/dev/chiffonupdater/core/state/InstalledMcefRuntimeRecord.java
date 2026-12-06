package dev.chiffonupdater.core.state;

import dev.chiffonupdater.core.crypto.HashUtil;

import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;

/**
 * Persisted state record for a Chiffon-managed MCEF native runtime installation inside
 * {@code .chiffon-state.json}.
 */
public record InstalledMcefRuntimeRecord(
        String version,
        String platform,
        String groupId,
        String targetDir,
        String checksumFile,
        String archiveSha256,
        Map<String, String> requiredFiles,
        List<String> managedFiles,
        boolean managedProperties,
        String fallbackMirror
) {
    public InstalledMcefRuntimeRecord {
        if (version == null || version.isBlank()) {
            throw new IllegalArgumentException("version must not be blank");
        }
        if (platform == null || platform.isBlank()) {
            throw new IllegalArgumentException("platform must not be blank");
        }
        if (groupId != null && groupId.isBlank()) {
            groupId = null;
        }
        if (targetDir == null || targetDir.isBlank()) {
            throw new IllegalArgumentException("targetDir must not be blank");
        }
        if (checksumFile != null && checksumFile.isBlank()) {
            checksumFile = null;
        }
        archiveSha256 = HashUtil.normalizeSha256Hex(Objects.requireNonNull(archiveSha256, "archiveSha256"));
        Map<String, String> reqCopy = new LinkedHashMap<>();
        if (requiredFiles != null) {
            for (Map.Entry<String, String> entry : requiredFiles.entrySet()) {
                reqCopy.put(
                        Objects.requireNonNull(entry.getKey(), "requiredFiles key"),
                        HashUtil.normalizeSha256Hex(entry.getValue())
                );
            }
        }
        requiredFiles = Collections.unmodifiableMap(reqCopy);
        managedFiles = List.copyOf(Objects.requireNonNull(managedFiles, "managedFiles"));
        if (fallbackMirror != null && fallbackMirror.isBlank()) {
            fallbackMirror = null;
        }
    }
}
