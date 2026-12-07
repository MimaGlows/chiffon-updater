package dev.chiffonupdater.core.options;

import dev.chiffonupdater.core.crypto.HashAlgorithm;
import dev.chiffonupdater.core.crypto.HashUtil;
import dev.chiffonupdater.core.manifest.OptionalCategory;
import dev.chiffonupdater.core.manifest.OptionalItemSpec;
import dev.chiffonupdater.core.saves.OptionalSaveInstaller;
import dev.chiffonupdater.core.state.LocalState;
import dev.chiffonupdater.core.state.ManagedFileRecord;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.Path;
import java.nio.file.attribute.BasicFileAttributes;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;
import java.util.concurrent.ConcurrentHashMap;

/**
 * Client-local installation state calculator for {@link OptionalItemSpec} entries (v0.2.1 UX-OPT-001).
 *
 * <p>Installation state is NEVER stored in {@code release.json}; it is computed strictly locally:
 * <ul>
 *   <li>{@link OptionalCategory#SAVES}: directory existence + {@code level.dat} + {@code .chiffon-managed-save.json}
 *       (never hashes world chunks, so gameplay progress never invalidates installed state).</li>
 *   <li>Regular files: fast {@code size + mtime} check against {@link LocalState#managedFiles()} first,
 *       falling back to a stat-keyed SHA-256/SHA-512 hash cache.</li>
 * </ul>
 */
public final class OptionalItemInstallStatusChecker {
    public enum InstallStatus {
        INSTALLED,
        NOT_INSTALLED
    }

    public record ItemInstallState(
            InstallStatus status,
            String installedSaveFolder
    ) {
        public static final ItemInstallState NOT_INSTALLED_STATE = new ItemInstallState(InstallStatus.NOT_INSTALLED, null);
        public static final ItemInstallState INSTALLED_FILE_STATE = new ItemInstallState(InstallStatus.INSTALLED, null);

        public boolean isInstalled() {
            return status == InstallStatus.INSTALLED;
        }
    }

    private record HashCacheKey(String relPath, long size, long mtimeSec, int mtimeNano, HashAlgorithm algo) {
    }

    private final OptionalSaveInstaller saveInstaller;
    private final Map<HashCacheKey, String> hashCache = new ConcurrentHashMap<>();

    public OptionalItemInstallStatusChecker() {
        this(new OptionalSaveInstaller());
    }

    public OptionalItemInstallStatusChecker(OptionalSaveInstaller saveInstaller) {
        this.saveInstaller = Objects.requireNonNull(saveInstaller, "saveInstaller");
    }

    public Map<String, ItemInstallState> checkAll(
            Path instanceRoot,
            List<OptionalItemSpec> items,
            LocalState localState
    ) {
        Objects.requireNonNull(instanceRoot, "instanceRoot");
        Map<String, ItemInstallState> result = new LinkedHashMap<>();
        if (items == null || items.isEmpty()) {
            return result;
        }
        Map<String, ManagedFileRecord> managed = localState != null ? localState.managedFiles() : Map.of();
        for (OptionalItemSpec item : items) {
            result.put(item.id(), checkOne(instanceRoot, item, managed));
        }
        return result;
    }

    public ItemInstallState checkOne(
            Path instanceRoot,
            OptionalItemSpec item,
            Map<String, ManagedFileRecord> managedFiles
    ) {
        Objects.requireNonNull(instanceRoot, "instanceRoot");
        Objects.requireNonNull(item, "item");

        if (item.isSaveArchive()) {
            Optional<OptionalSaveInstaller.InstalledSaveLocation> loc =
                    saveInstaller.findInstalledSave(instanceRoot, item.id());
            if (loc.isPresent()) {
                return new ItemInstallState(InstallStatus.INSTALLED, loc.get().folderName());
            }
            return ItemInstallState.NOT_INSTALLED_STATE;
        }

        Path normalizedRoot = instanceRoot.toAbsolutePath().normalize();
        Path localFile = normalizedRoot.resolve(item.targetRelPath()).normalize();
        if (!localFile.startsWith(normalizedRoot)) {
            return ItemInstallState.NOT_INSTALLED_STATE;
        }
        if (!Files.isRegularFile(localFile, LinkOption.NOFOLLOW_LINKS)) {
            return ItemInstallState.NOT_INSTALLED_STATE;
        }

        BasicFileAttributes attrs;
        try {
            attrs = Files.readAttributes(localFile, BasicFileAttributes.class, LinkOption.NOFOLLOW_LINKS);
        } catch (IOException e) {
            return ItemInstallState.NOT_INSTALLED_STATE;
        }

        // Determine expected hash algorithm & digest if declared
        HashAlgorithm expectedAlgo = null;
        String expectedHash = null;
        if (item.sha256() != null) {
            expectedAlgo = HashAlgorithm.SHA256;
            expectedHash = item.sha256();
        } else if (item.sha512() != null) {
            expectedAlgo = HashAlgorithm.SHA512;
            expectedHash = item.sha512();
        }

        // Fast-path: size + mtime match against LocalState.managedFiles (zero disk hash)
        if (managedFiles != null && !managedFiles.isEmpty()) {
            ManagedFileRecord rec = findManagedRecord(managedFiles, item.targetRelPath());
            if (rec != null && rec.matchesStat(attrs)) {
                if (expectedAlgo == null
                        || (rec.hashFormat() == expectedAlgo
                        && HashUtil.constantTimeEqualsHex(expectedHash, rec.hash()))) {
                    return ItemInstallState.INSTALLED_FILE_STATE;
                }
            }
        }

        // No declared hash -> regular file presence suffices
        if (expectedAlgo == null) {
            return ItemInstallState.INSTALLED_FILE_STATE;
        }

        // Fallback: cached full-file hash check
        long mtimeSec = attrs.lastModifiedTime().toInstant().getEpochSecond();
        int mtimeNano = attrs.lastModifiedTime().toInstant().getNano();
        HashCacheKey cacheKey = new HashCacheKey(
                item.targetRelPath().toLowerCase(Locale.ROOT),
                attrs.size(),
                mtimeSec,
                mtimeNano,
                expectedAlgo
        );
        String actualHash = hashCache.get(cacheKey);
        if (actualHash == null) {
            try {
                actualHash = HashUtil.hashHex(expectedAlgo, localFile);
                hashCache.put(cacheKey, actualHash);
            } catch (IOException e) {
                return ItemInstallState.NOT_INSTALLED_STATE;
            }
        }
        return HashUtil.constantTimeEqualsHex(expectedHash, actualHash)
                ? ItemInstallState.INSTALLED_FILE_STATE
                : ItemInstallState.NOT_INSTALLED_STATE;
    }

    private static ManagedFileRecord findManagedRecord(
            Map<String, ManagedFileRecord> managedFiles,
            String targetRelPath
    ) {
        ManagedFileRecord exact = managedFiles.get(targetRelPath);
        if (exact != null) {
            return exact;
        }
        String lower = targetRelPath.toLowerCase(Locale.ROOT);
        for (Map.Entry<String, ManagedFileRecord> e : managedFiles.entrySet()) {
            if (e.getKey() != null && e.getKey().toLowerCase(Locale.ROOT).equals(lower)) {
                return e.getValue();
            }
        }
        return null;
    }
}
