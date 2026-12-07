package dev.chiffonupdater.core.manifest;

import dev.chiffonupdater.core.crypto.HashUtil;

import java.net.URI;
import java.util.List;
import java.util.Objects;

/**
 * Item-level optional downloadable content specification declared in {@code release.json}
 * {@code optional_items[]} (v0.2.1 UX-OPT-001).
 *
 * <p>Intentionally contains NO {@code installedState} field — local installation state is computed
 * exclusively on the client side.
 */
public record OptionalItemSpec(
        String id,
        OptionalCategory category,
        String name,
        String filename,
        String targetRelPath,
        long sizeBytes,
        String sha256,
        String sha512,
        boolean defaultEnabled,
        ApplyMode applyMode,
        OptionalArchiveFormat archiveFormat,
        String legacyGroupId,
        URI downloadUrl,
        String worldFolderName,
        List<String> requires,
        List<String> conflicts
) {
    public OptionalItemSpec(
            String id,
            OptionalCategory category,
            String name,
            String filename,
            String targetRelPath,
            long sizeBytes,
            String sha256,
            String sha512,
            boolean defaultEnabled,
            ApplyMode applyMode,
            OptionalArchiveFormat archiveFormat,
            String legacyGroupId
    ) {
        this(
                id,
                category,
                name,
                filename,
                targetRelPath,
                sizeBytes,
                sha256,
                sha512,
                defaultEnabled,
                applyMode,
                archiveFormat,
                legacyGroupId,
                null,
                null,
                List.of(),
                List.of()
        );
    }

    public OptionalItemSpec {
        Objects.requireNonNull(id, "id");
        id = id.trim();
        if (id.isEmpty()) {
            throw new IllegalArgumentException("OptionalItemSpec.id must not be blank");
        }
        Objects.requireNonNull(category, "category");
        filename = filename == null ? "" : filename.trim();
        name = (name == null || name.isBlank()) ? (filename.isEmpty() ? id : filename) : name.trim();
        Objects.requireNonNull(targetRelPath, "targetRelPath");
        targetRelPath = targetRelPath.trim();
        if (targetRelPath.isEmpty()) {
            throw new IllegalArgumentException("OptionalItemSpec.targetRelPath must not be blank");
        }
        if (sizeBytes < -1L) {
            sizeBytes = -1L;
        }
        if (sha256 != null && !sha256.isBlank()) {
            sha256 = HashUtil.normalizeSha256Hex(sha256);
        } else {
            sha256 = null;
        }
        if (sha512 != null && !sha512.isBlank()) {
            sha512 = HashUtil.normalizeHex(dev.chiffonupdater.core.crypto.HashAlgorithm.SHA512, sha512);
        } else {
            sha512 = null;
        }
        applyMode = applyMode != null ? applyMode : category.defaultApplyMode();
        archiveFormat = archiveFormat != null
                ? archiveFormat
                : (category == OptionalCategory.SAVES ? OptionalArchiveFormat.ZIP_DIR : OptionalArchiveFormat.RAW);
        if (legacyGroupId != null && legacyGroupId.isBlank()) {
            legacyGroupId = null;
        } else if (legacyGroupId != null) {
            legacyGroupId = legacyGroupId.trim();
        }
        if (worldFolderName != null && worldFolderName.isBlank()) {
            worldFolderName = null;
        } else if (worldFolderName != null) {
            worldFolderName = worldFolderName.trim();
        }
        requires = requires == null ? List.of() : List.copyOf(requires);
        conflicts = conflicts == null ? List.of() : List.copyOf(conflicts);
    }

    public boolean isSaveArchive() {
        return category == OptionalCategory.SAVES && archiveFormat == OptionalArchiveFormat.ZIP_DIR;
    }

    public String effectiveWorldFolderName() {
        if (worldFolderName != null && !worldFolderName.isBlank()) {
            return worldFolderName;
        }
        if (targetRelPath.toLowerCase(java.util.Locale.ROOT).startsWith("saves/")) {
            String tail = targetRelPath.substring("saves/".length());
            int slash = tail.indexOf('/');
            return slash > 0 ? tail.substring(0, slash) : tail;
        }
        return filename.endsWith(".zip") ? filename.substring(0, filename.length() - 4) : filename;
    }

    public OptionalItemSpec withApplyMode(ApplyMode nextApplyMode) {
        return new OptionalItemSpec(
                id,
                category,
                name,
                filename,
                targetRelPath,
                sizeBytes,
                sha256,
                sha512,
                defaultEnabled,
                nextApplyMode,
                archiveFormat,
                legacyGroupId,
                downloadUrl,
                worldFolderName,
                requires,
                conflicts
        );
    }
}
