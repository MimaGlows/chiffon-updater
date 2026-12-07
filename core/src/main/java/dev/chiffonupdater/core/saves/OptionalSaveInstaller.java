package dev.chiffonupdater.core.saves;

import dev.chiffonupdater.core.crypto.HashAlgorithm;
import dev.chiffonupdater.core.crypto.HashUtil;
import dev.chiffonupdater.core.download.AtomicFileOps;
import dev.chiffonupdater.core.manifest.OptionalCategory;
import dev.chiffonupdater.core.manifest.OptionalItemSpec;
import dev.chiffonupdater.core.security.PathSafetyPolicy;
import dev.chiffonupdater.core.security.SecurityErrorCode;
import dev.chiffonupdater.core.security.SecurityPolicyException;

import java.io.BufferedInputStream;
import java.io.IOException;
import java.io.OutputStream;
import java.nio.file.AtomicMoveNotSupportedException;
import java.nio.file.DirectoryStream;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.util.Objects;
import java.util.Optional;
import java.util.UUID;
import java.util.zip.ZipEntry;
import java.util.zip.ZipInputStream;

/**
 * Dedicated, non-destructive installer for client-downloadable singleplayer save packages
 * ({@link OptionalCategory#SAVES}).
 *
 * <p>Key safety invariants:
 * <ul>
 *   <li>Does NOT add {@code saves/} to {@link PathSafetyPolicy#DEFAULT_ALLOWED_DIRECTORIES}.</li>
 *   <li>Verifies archive SHA-256 before opening the ZIP.</li>
 *   <li>Rejects Zip Slip, POSIX symlinks, executable extensions, missing {@code level.dat}, and zip bombs.</li>
 *   <li>NEVER overwrites an existing world folder; appends a safe suffix ({@code " (整合包)"}) on name collision.</li>
 *   <li>Judges local installation strictly via folder existence + {@code level.dat} + {@code .chiffon-managed-save.json},
 *       so gameplay edits never trigger re-download.</li>
 *   <li>Unchecking a save item NEVER deletes the world; deletion occurs only via explicit secondary confirmation
 *       calling {@link #deleteManagedSaveIfConfirmed(Path, String)}.</li>
 * </ul>
 */
public final class OptionalSaveInstaller {
    public static final String DEFAULT_CONFLICT_SUFFIX = " (整合包)";

    public record InstalledSaveLocation(
            Path worldDirectory,
            String folderName,
            ManagedSaveMarker marker
    ) {
    }

    public record InstallResult(
            boolean alreadyInstalled,
            String installedFolderName,
            Path worldDirectory,
            int extractedFileCount,
            long extractedBytes
    ) {
    }

    private final PathSafetyPolicy pathPolicy;
    private final long maxUncompressedBytes;
    private final int maxEntries;

    public OptionalSaveInstaller() {
        this(
                new PathSafetyPolicy(),
                SaveArchiveInspector.DEFAULT_MAX_UNCOMPRESSED_BYTES,
                SaveArchiveInspector.DEFAULT_MAX_ENTRIES
        );
    }

    public OptionalSaveInstaller(PathSafetyPolicy pathPolicy, long maxUncompressedBytes, int maxEntries) {
        this.pathPolicy = Objects.requireNonNull(pathPolicy, "pathPolicy");
        this.maxUncompressedBytes = maxUncompressedBytes;
        this.maxEntries = maxEntries;
    }

    /**
     * Checks whether the given optional save {@code itemId} is already installed locally under {@code saves/}.
     *
     * <p>Matches strictly by directory existence + {@code level.dat} + {@link ManagedSaveMarker#itemId()} —
     * intentionally ignores chunk/NBT modifications caused by player gameplay.
     */
    public Optional<InstalledSaveLocation> findInstalledSave(Path instanceRoot, String itemId) {
        Objects.requireNonNull(instanceRoot, "instanceRoot");
        if (itemId == null || itemId.isBlank()) {
            return Optional.empty();
        }
        String targetId = itemId.trim();
        Path savesDir = instanceRoot.toAbsolutePath().normalize().resolve("saves");
        if (!Files.isDirectory(savesDir) || Files.isSymbolicLink(savesDir)) {
            return Optional.empty();
        }
        try (DirectoryStream<Path> stream = Files.newDirectoryStream(savesDir)) {
            for (Path child : stream) {
                if (!Files.isDirectory(child) || Files.isSymbolicLink(child)) {
                    continue;
                }
                if (!Files.isRegularFile(child.resolve("level.dat"))) {
                    continue;
                }
                Optional<ManagedSaveMarker> markerOpt = ManagedSaveMarker.read(child);
                if (markerOpt.isPresent() && targetId.equals(markerOpt.get().itemId())) {
                    return Optional.of(new InstalledSaveLocation(
                            child,
                            child.getFileName().toString(),
                            markerOpt.get()
                    ));
                }
            }
        } catch (IOException ignored) {
            return Optional.empty();
        }
        return Optional.empty();
    }

    /**
     * Verifies and installs a singleplayer save ZIP into {@code <instanceRoot>/saves/<safeWorldFolder>/}.
     *
     * <p>If a managed world with matching {@code item.id()} already exists under {@code saves/}, returns immediately
     * without overwriting or re-downloading. If a different world already occupies {@code saves/<safeWorldName>/},
     * allocates a non-conflicting folder name such as {@code <safeWorldName> (整合包)}.
     */
    public InstallResult installSaveArchive(
            Path instanceRoot,
            OptionalItemSpec item,
            Path zipFile
    ) throws IOException {
        Objects.requireNonNull(instanceRoot, "instanceRoot");
        Objects.requireNonNull(item, "item");
        Objects.requireNonNull(zipFile, "zipFile");
        if (!item.isSaveArchive()) {
            throw new IllegalArgumentException("Item '" + item.id() + "' is not a SAVES zip_dir optional item");
        }
        if (item.sha256() == null || !HashUtil.isValidSha256Hex(item.sha256())) {
            throw new IllegalArgumentException("SAVES item '" + item.id() + "' is missing required SHA-256 hash");
        }

        // 1. If already installed as a managed world for this item_id, NEVER overwrite player progress
        Optional<InstalledSaveLocation> existing = findInstalledSave(instanceRoot, item.id());
        if (existing.isPresent()) {
            return new InstallResult(
                    true,
                    existing.get().folderName(),
                    existing.get().worldDirectory(),
                    0,
                    0L
            );
        }

        // 2. Verify archive SHA-256 before parsing ZIP
        String actualSha256 = HashUtil.sha256Hex(zipFile);
        if (!HashUtil.constantTimeEqualsHex(item.sha256(), actualSha256)) {
            throw new IOException("Save archive SHA-256 mismatch for '" + item.id()
                    + "': expected " + item.sha256() + ", got " + actualSha256);
        }

        // 3. Inspect ZIP safely (symlinks, Zip Slip, executable ban, caps, level.dat hierarchy)
        String nameHint = item.effectiveWorldFolderName();
        SaveArchiveInspector.InspectionResult inspection = SaveArchiveInspector.inspect(
                zipFile,
                nameHint,
                pathPolicy,
                maxUncompressedBytes,
                maxEntries
        );

        String preferredWorldName = PathSafetyPolicy.sanitizeWorldFolderName(
                (item.worldFolderName() != null && !item.worldFolderName().isBlank())
                        ? item.worldFolderName()
                        : inspection.suggestedWorldFolderName()
        );
        preferredWorldName = pathPolicy.validateSingleSaveFolderName(preferredWorldName);

        // 4. Ensure saves/ root exists and is not a symlink
        Path savesRoot = pathPolicy.resolveSavesRootDirectory(instanceRoot);
        Files.createDirectories(savesRoot);
        pathPolicy.verifyDirectoryNotSymlink(savesRoot);

        // 5. Resolve non-destructive target world directory (never overwrite existing world)
        String actualFolderName = allocateNonConflictingFolderName(savesRoot, preferredWorldName);
        Path finalWorldDir = pathPolicy.resolveManagedSaveDirectory(instanceRoot, actualFolderName);

        // 6. Stage extraction in isolated staging directory first
        Path stagingBase = instanceRoot.toAbsolutePath().normalize()
                .resolve(".chiffon-staging")
                .resolve("saves");
        Files.createDirectories(stagingBase);
        pathPolicy.verifyDirectoryNotSymlink(stagingBase);

        Path stagedWorldDir = stagingBase.resolve("world-" + UUID.randomUUID());
        Files.createDirectories(stagedWorldDir);
        boolean committed = false;
        int extractedFiles = 0;
        long extractedBytes = 0L;
        byte[] buffer = new byte[16 * 1024];

        try {
            String stripPrefix = inspection.stripPrefix();
            try (ZipInputStream zis = new ZipInputStream(new BufferedInputStream(Files.newInputStream(zipFile)))) {
                ZipEntry entry;
                int entryCount = 0;
                while ((entry = zis.getNextEntry()) != null) {
                    entryCount++;
                    if (entryCount > maxEntries) {
                        throw new SecurityPolicyException(
                                SecurityErrorCode.PATH_TOO_LONG,
                                entry.getName(),
                                "Save archive exceeds maximum entry count of " + maxEntries
                        );
                    }
                    String normalized = SaveArchiveInspector.validateAndNormalizeRawEntryName(
                            entry.getName(),
                            entry.isDirectory(),
                            pathPolicy
                    );
                    if (normalized.isEmpty() || SaveArchiveInspector.isMacOsMetadataEntry(normalized)) {
                        extractedBytes = drainSkippedEntryBounded(zis, buffer, extractedBytes, maxUncompressedBytes, entry.getName());
                        zis.closeEntry();
                        continue;
                    }

                    String relInsideWorld;
                    if (stripPrefix.isEmpty()) {
                        relInsideWorld = normalized;
                    } else if (normalized.equals(stripPrefix.substring(0, stripPrefix.length() - 1))) {
                        zis.closeEntry();
                        continue;
                    } else if (normalized.startsWith(stripPrefix)) {
                        relInsideWorld = normalized.substring(stripPrefix.length());
                    } else {
                        zis.closeEntry();
                        continue;
                    }

                    if (relInsideWorld.isEmpty()) {
                        zis.closeEntry();
                        continue;
                    }

                    // Never let an archive pre-seed our managed marker file
                    if (ManagedSaveMarker.MARKER_FILE_NAME.equalsIgnoreCase(relInsideWorld)) {
                        zis.closeEntry();
                        continue;
                    }

                    if (entry.isDirectory()) {
                        Path dirPath = pathPolicy.resolveInsideTrustedDir(stagedWorldDir, relInsideWorld);
                        Files.createDirectories(dirPath);
                        zis.closeEntry();
                        continue;
                    }

                    pathPolicy.enforceNoExecutableExtensionForArchiveEntry(relInsideWorld);
                    Path outFile = pathPolicy.resolveInsideTrustedDir(stagedWorldDir, relInsideWorld);
                    Path parent = outFile.getParent();
                    if (parent != null) {
                        Files.createDirectories(parent);
                    }

                    try (OutputStream os = Files.newOutputStream(outFile)) {
                        int read;
                        while ((read = zis.read(buffer)) >= 0) {
                            extractedBytes += read;
                            if (extractedBytes > maxUncompressedBytes) {
                                throw new SecurityPolicyException(
                                        SecurityErrorCode.PATH_TOO_LONG,
                                        relInsideWorld,
                                        "Save archive decompressed size exceeds limit of " + maxUncompressedBytes + " bytes"
                                );
                            }
                            os.write(buffer, 0, read);
                        }
                    }
                    extractedFiles++;
                    zis.closeEntry();
                }
            }

            if (!Files.isRegularFile(stagedWorldDir.resolve("level.dat"))) {
                throw new IOException("Normalized save extraction did not produce level.dat");
            }

            ManagedSaveMarker marker = ManagedSaveMarker.create(
                    item.id(),
                    preferredWorldName,
                    actualFolderName,
                    actualSha256
            );
            ManagedSaveMarker.write(stagedWorldDir, marker);

            // Re-verify target does not exist immediately prior to move (TOCTOU guard)
            if (Files.exists(finalWorldDir)) {
                actualFolderName = allocateNonConflictingFolderName(savesRoot, preferredWorldName);
                finalWorldDir = pathPolicy.resolveManagedSaveDirectory(instanceRoot, actualFolderName);
                marker = ManagedSaveMarker.create(item.id(), preferredWorldName, actualFolderName, actualSha256);
                ManagedSaveMarker.write(stagedWorldDir, marker);
            }

            try {
                Files.move(stagedWorldDir, finalWorldDir, StandardCopyOption.ATOMIC_MOVE);
            } catch (AtomicMoveNotSupportedException e) {
                Files.move(stagedWorldDir, finalWorldDir);
            }
            committed = true;

            return new InstallResult(
                    false,
                    actualFolderName,
                    finalWorldDir,
                    extractedFiles,
                    extractedBytes
            );
        } finally {
            if (!committed) {
                AtomicFileOps.deleteRecursivelyQuietly(stagedWorldDir);
            }
        }
    }

    /**
     * Deletes a managed save folder ONLY when the player explicitly confirms deletion.
     * Refuses to delete any folder that is a symlink, outside {@code saves/}, or lacks a matching
     * {@link ManagedSaveMarker} for {@code itemId}.
     */
    public boolean deleteManagedSaveIfConfirmed(Path instanceRoot, String itemId) throws IOException {
        Objects.requireNonNull(instanceRoot, "instanceRoot");
        if (itemId == null || itemId.isBlank()) {
            return false;
        }
        Optional<InstalledSaveLocation> installed = findInstalledSave(instanceRoot, itemId);
        if (installed.isEmpty()) {
            return false;
        }
        String folderName = installed.get().folderName();
        Path verifiedDir = pathPolicy.resolveManagedSaveDirectory(instanceRoot, folderName);
        if (!Files.isDirectory(verifiedDir) || Files.isSymbolicLink(verifiedDir)) {
            return false;
        }
        Optional<ManagedSaveMarker> marker = ManagedSaveMarker.read(verifiedDir);
        if (marker.isEmpty() || !itemId.trim().equals(marker.get().itemId())) {
            return false;
        }
        AtomicFileOps.deleteRecursivelyQuietly(verifiedDir);
        return !Files.exists(verifiedDir);
    }

    private String allocateNonConflictingFolderName(Path savesRoot, String preferredName) {
        if (!Files.exists(savesRoot.resolve(preferredName))) {
            return preferredName;
        }
        String baseSuffix = preferredName + DEFAULT_CONFLICT_SUFFIX;
        String candidate = truncateFolderName(baseSuffix);
        if (!Files.exists(savesRoot.resolve(candidate))) {
            return pathPolicy.validateSingleSaveFolderName(candidate);
        }
        for (int i = 2; i <= 999; i++) {
            String numbered = truncateFolderName(preferredName + " (整合包 " + i + ")");
            if (!Files.exists(savesRoot.resolve(numbered))) {
                return pathPolicy.validateSingleSaveFolderName(numbered);
            }
        }
        throw new IllegalStateException("Unable to allocate unique save folder name for '" + preferredName + "'");
    }

    private static long drainSkippedEntryBounded(
            ZipInputStream zis,
            byte[] buffer,
            long currentTotal,
            long maxUncompressedBytes,
            String entryName
    ) throws IOException {
        long total = currentTotal;
        int read;
        while ((read = zis.read(buffer)) != -1) {
            total += read;
            if (total > maxUncompressedBytes) {
                throw new SecurityPolicyException(
                        SecurityErrorCode.PATH_TOO_LONG,
                        entryName,
                        "Save archive uncompressed size exceeds limit of " + maxUncompressedBytes + " bytes"
                );
            }
        }
        return total;
    }

    private static String truncateFolderName(String raw) {
        String trimmed = raw.trim();
        if (trimmed.length() <= 96) {
            return trimmed;
        }
        trimmed = trimmed.substring(0, 96).trim();
        while (trimmed.endsWith(".") || trimmed.endsWith(" ")) {
            trimmed = trimmed.substring(0, trimmed.length() - 1);
        }
        return trimmed;
    }
}
