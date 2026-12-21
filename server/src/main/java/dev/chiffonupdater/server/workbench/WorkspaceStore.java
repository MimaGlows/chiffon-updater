package dev.chiffonupdater.server.workbench;

import dev.chiffonupdater.core.crypto.HashUtil;
import dev.chiffonupdater.core.download.AtomicFileOps;
import dev.chiffonupdater.core.json.JsonParseException;
import dev.chiffonupdater.core.json.JsonValue;
import dev.chiffonupdater.core.json.JsonWriter;
import dev.chiffonupdater.core.json.StrictJsonParser;
import dev.chiffonupdater.core.manifest.ApplyMode;
import dev.chiffonupdater.core.mod.UniversalModMetadata;
import dev.chiffonupdater.core.mod.UniversalModMetadataParser;
import dev.chiffonupdater.core.mrpack.MrpackBootstrapAssembler;
import dev.chiffonupdater.core.packwiz.GlobPathMatcher;
import dev.chiffonupdater.core.packwiz.ModSide;
import dev.chiffonupdater.core.saves.SaveArchiveInspector;
import dev.chiffonupdater.core.security.PathSafetyPolicy;
import dev.chiffonupdater.core.security.SensitiveFilePolicy;

import java.io.IOException;
import java.io.InputStream;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.text.Normalizer;
import java.time.Clock;
import java.time.Instant;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;
import java.util.Set;
import java.util.UUID;
import java.util.function.UnaryOperator;
import java.util.regex.Pattern;

/**
 * Thread-safe persistent store for {@code <data_dir>/workspace/workspace.json} and managed asset copies.
 *
 * <p>Enforces:
 * <ul>
 *   <li>Atomic persistence via {@link AtomicFileOps}</li>
 *   <li>Strict path containment, filename sanitization, and symlink blocking</li>
 *   <li>Bi-directional consistency between per-mod {@code /config/*} settings and the global config view</li>
 *   <li>Hard security blocking on {@link SensitiveFilePolicy} paths during un-ignore</li>
 *   <li>Optional group dependency/conflict cycle validation</li>
 * </ul>
 */
public final class WorkspaceStore {
    public static final long MAX_MOD_UPLOAD_BYTES = 64L * 1024 * 1024;
    public static final long MAX_PACK_ITEM_UPLOAD_BYTES = 256L * 1024 * 1024;
    public static final long MAX_SAVE_UPLOAD_BYTES = 512L * 1024 * 1024;
    public static final long MAX_MODPACK_UPLOAD_BYTES = 4096L * 1024 * 1024;
    public static final long MAX_LOGO_UPLOAD_BYTES = 4L * 1024 * 1024;
    public static final long MAX_UPDATER_MOD_UPLOAD_BYTES = 32L * 1024 * 1024;
    public static final long MAX_UPDATER_MOD_ASSETS_TOTAL_BYTES = 128L * 1024 * 1024;

    /**
     * Raised when an admin attempts to mark a {@code both}-side mod as optional without explicit confirmation.
     */
    public static final class BothSideModConfirmationRequiredException extends RuntimeException {
        private final String modId;
        private final String displayName;
        private final String filename;

        public BothSideModConfirmationRequiredException(String modId, String displayName, String filename) {
            super("Mod '" + displayName + "' (" + filename
                    + ") is marked both-side; making it optional may prevent players who uncheck it from joining the server");
            this.modId = modId;
            this.displayName = displayName;
            this.filename = filename;
        }

        public String modId() {
            return modId;
        }

        public String displayName() {
            return displayName;
        }

        public String filename() {
            return filename;
        }
    }

    private static final Pattern GROUP_ID_PATTERN = Pattern.compile("^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$");
    private static final Set<String> WINDOWS_RESERVED_NAMES = Set.of(
            "CON", "PRN", "AUX", "NUL",
            "COM1", "COM2", "COM3", "COM4", "COM5", "COM6", "COM7", "COM8", "COM9",
            "LPT1", "LPT2", "LPT3", "LPT4", "LPT5", "LPT6", "LPT7", "LPT8", "LPT9"
    );

    private final Path workspaceDir;
    private final Path workspaceFile;
    private final Path assetsDir;
    private final Path stagingDir;
    private final Path releasesDir;
    private final Clock clock;
    private final Object lock = new Object();

    public WorkspaceStore(Path dataDir, Clock clock) {
        Objects.requireNonNull(dataDir, "dataDir");
        this.workspaceDir = dataDir.toAbsolutePath().normalize().resolve("workspace");
        this.workspaceFile = workspaceDir.resolve("workspace.json");
        this.assetsDir = workspaceDir.resolve("assets");
        this.stagingDir = workspaceDir.resolve("staging");
        this.releasesDir = workspaceDir.resolve("releases");
        this.clock = Objects.requireNonNull(clock, "clock");
    }

    public Path workspaceDir() {
        return workspaceDir;
    }

    public Path workspaceFile() {
        return workspaceFile;
    }

    public Path assetsDir() {
        return assetsDir;
    }

    public Path stagingDir() {
        return stagingDir;
    }

    public Path releasesDir() {
        return releasesDir;
    }

    public boolean exists() {
        return Files.isRegularFile(workspaceFile, LinkOption.NOFOLLOW_LINKS);
    }

    public WorkspaceModels.WorkspaceState load() throws IOException {
        synchronized (lock) {
            return loadLocked();
        }
    }

    public WorkspaceModels.WorkspaceState update(UnaryOperator<WorkspaceModels.WorkspaceState> mutator) throws IOException {
        Objects.requireNonNull(mutator, "mutator");
        synchronized (lock) {
            WorkspaceModels.WorkspaceState current = loadLocked();
            WorkspaceModels.WorkspaceState updated = Objects.requireNonNull(mutator.apply(current), "mutator result");
            WorkspaceModels.WorkspaceState stamped = new WorkspaceModels.WorkspaceState(
                    WorkspaceModels.CURRENT_SCHEMA_VERSION,
                    Instant.now(clock).toString(),
                    updated.setup(),
                    updated.pack(),
                    updated.mods(),
                    updated.configs(),
                    updated.optionalGroups(),
                    updated.extraItems(),
                    updated.denseDirectories(),
                    updated.ignores(),
                    updated.branding(),
                    updated.launcher(),
                    updated.status(),
                    updated.bundles()
            );
            saveLocked(stamped);
            return stamped;
        }
    }

    public Path resolveAssetPath(String assetRelPath) {
        Objects.requireNonNull(assetRelPath, "assetRelPath");
        return PathSafetyPolicy.resolveInsideDirectoryNoSymlinks(assetsDir, GlobPathMatcher.normalizePath(assetRelPath));
    }

    /**
     * Imports a local mod JAR file (already staged on disk, e.g. from streaming upload or read-only local path)
     * into {@code workspace/assets/mods/} without loading the entire JAR into heap memory.
     */
    public WorkspaceModels.WorkspaceMod addLocalModFromFile(
            Path stagedSourceFile,
            String rawFilename,
            String optionalGroupId
    ) throws IOException {
        String filename = sanitizeFilename(rawFilename);
        if (!filename.toLowerCase(Locale.ROOT).endsWith(".jar")) {
            throw new IllegalArgumentException("Mod file must have .jar extension: " + filename);
        }
        assertRegularNonSymlinkBounded(stagedSourceFile, MAX_MOD_UPLOAD_BYTES, "Mod JAR");
        assertZipMagic(stagedSourceFile, filename);

        long size = Files.size(stagedSourceFile);
        String sha256 = HashUtil.sha256Hex(stagedSourceFile);
        String sha512 = HashUtil.sha512Hex(stagedSourceFile);
        String id = "mod-" + UUID.randomUUID().toString().replace("-", "").substring(0, 10);
        String assetRel = "mods/" + id + "-" + filename;

        UniversalModMetadata parsed = UniversalModMetadataParser.parseJar(stagedSourceFile, filename, false);
        String modId = !parsed.degradedFallback() ? parsed.modId() : stripJarExtension(filename);
        String displayName = !parsed.degradedFallback() ? parsed.displayName() : filename;
        String version = parsed.version();
        ModSide side = parsed.toPackwizSide();
        boolean serverOnly = parsed.serverOnlyHint();

        synchronized (lock) {
            WorkspaceModels.WorkspaceState current = loadLocked();
            if (optionalGroupId != null && !optionalGroupId.isBlank()) {
                assertGroupExists(current, optionalGroupId);
            }
            List<WorkspaceModels.WorkspaceMod> nextMods = new ArrayList<>(current.mods());
            int existingIdx = findModIndexByFilenameIgnoreCase(nextMods, filename);
            WorkspaceModels.WorkspaceMod existingMod = existingIdx >= 0 ? nextMods.get(existingIdx) : null;
            String effectiveId = existingMod != null ? existingMod.id() : id;
            String effectiveAssetRel = "mods/" + effectiveId + "-" + filename;
            Path dest = resolveAssetPath(effectiveAssetRel);
            Files.createDirectories(dest.getParent());
            Files.copy(stagedSourceFile, dest, StandardCopyOption.REPLACE_EXISTING);
            if (existingMod != null && existingMod.assetRelPath() != null
                    && !existingMod.assetRelPath().equals(effectiveAssetRel)) {
                AtomicFileOps.deleteQuietly(resolveAssetPath(existingMod.assetRelPath()));
            }

            String effectiveGroup = (optionalGroupId != null && !optionalGroupId.isBlank())
                    ? optionalGroupId.trim()
                    : (existingMod != null ? existingMod.optionalGroupId() : null);
            WorkspaceModels.WorkspaceMod rec = new WorkspaceModels.WorkspaceMod(
                    effectiveId, modId, displayName, version, filename, side,
                    WorkspaceModels.ContentSourceType.LOCAL, effectiveAssetRel,
                    sha256, sha512, size, effectiveGroup, serverOnly, null,
                    effectiveGroup != null || (existingMod != null && existingMod.optional()),
                    existingMod != null && existingMod.optionalDefaultEnabled(),
                    existingMod != null ? existingMod.optionalApplyMode() : ApplyMode.RESTART,
                    existingMod != null ? existingMod.optionalRequires() : List.of(),
                    existingMod != null ? existingMod.optionalConflicts() : List.of(),
                    parsed.loaderType(),
                    parsed.sourceDescriptorPath()
            );
            if (existingIdx >= 0) {
                nextMods.set(existingIdx, rec);
            } else {
                nextMods.add(rec);
            }
            saveStateWithTimestampLocked(current, nextMods, current.configs(), current.optionalGroups(), current.extraItems());
            return rec;
        }
    }

    public WorkspaceModels.WorkspaceMod addModrinthMod(
            String modId,
            String displayName,
            String version,
            String filename,
            ModSide side,
            String sha512,
            long sizeBytes,
            String optionalGroupId,
            WorkspaceModels.ModrinthRef modrinthRef
    ) throws IOException {
        String cleanFilename = sanitizeFilename(filename);
        synchronized (lock) {
            WorkspaceModels.WorkspaceState current = loadLocked();
            if (optionalGroupId != null && !optionalGroupId.isBlank()) {
                assertGroupExists(current, optionalGroupId);
            }
            List<WorkspaceModels.WorkspaceMod> nextMods = new ArrayList<>(current.mods());
            int existingIdx = findModIndexByFilenameIgnoreCase(nextMods, cleanFilename);
            WorkspaceModels.WorkspaceMod existingMod = existingIdx >= 0 ? nextMods.get(existingIdx) : null;
            String id = existingMod != null
                    ? existingMod.id()
                    : "mod-" + UUID.randomUUID().toString().replace("-", "").substring(0, 10);
            if (existingMod != null && existingMod.assetRelPath() != null) {
                AtomicFileOps.deleteQuietly(resolveAssetPath(existingMod.assetRelPath()));
            }
            String effectiveGroup = (optionalGroupId != null && !optionalGroupId.isBlank())
                    ? optionalGroupId.trim()
                    : (existingMod != null ? existingMod.optionalGroupId() : null);
            WorkspaceModels.WorkspaceMod rec = new WorkspaceModels.WorkspaceMod(
                    id,
                    (modId == null || modId.isBlank()) ? stripJarExtension(cleanFilename) : modId,
                    displayName,
                    version,
                    cleanFilename,
                    side != null ? side : ModSide.BOTH,
                    WorkspaceModels.ContentSourceType.MODRINTH,
                    null,
                    null,
                    sha512,
                    sizeBytes,
                    effectiveGroup,
                    side == ModSide.SERVER,
                    modrinthRef,
                    effectiveGroup != null || (existingMod != null && existingMod.optional()),
                    existingMod != null && existingMod.optionalDefaultEnabled(),
                    existingMod != null ? existingMod.optionalApplyMode() : ApplyMode.RESTART,
                    existingMod != null ? existingMod.optionalRequires() : List.of(),
                    existingMod != null ? existingMod.optionalConflicts() : List.of(),
                    current.pack().loaderType(),
                    null
            );
            if (existingIdx >= 0) {
                nextMods.set(existingIdx, rec);
            } else {
                nextMods.add(rec);
            }
            saveStateWithTimestampLocked(current, nextMods, current.configs(), current.optionalGroups(), current.extraItems());
            return rec;
        }
    }

    public Optional<WorkspaceModels.WorkspaceMod> deleteMod(String id) throws IOException {
        synchronized (lock) {
            WorkspaceModels.WorkspaceState current = loadLocked();
            List<WorkspaceModels.WorkspaceMod> nextMods = new ArrayList<>(current.mods());
            WorkspaceModels.WorkspaceMod removed = null;
            for (int i = 0; i < nextMods.size(); i++) {
                if (nextMods.get(i).id().equals(id)) {
                    removed = nextMods.remove(i);
                    break;
                }
            }
            if (removed == null) {
                return Optional.empty();
            }
            if (removed.assetRelPath() != null) {
                AtomicFileOps.deleteQuietly(resolveAssetPath(removed.assetRelPath()));
            }
            // Unlink any configs previously linked to this mod (keeping them in shared config pool)
            List<WorkspaceModels.WorkspaceConfigEntry> nextConfigs = new ArrayList<>(current.configs().size());
            for (WorkspaceModels.WorkspaceConfigEntry cfg : current.configs()) {
                if (removed.id().equals(cfg.linkedModId())) {
                    nextConfigs.add(cfg.withLink(null, false));
                } else {
                    nextConfigs.add(cfg);
                }
            }
            saveStateWithTimestampLocked(current, nextMods, nextConfigs, current.optionalGroups(), current.extraItems());
            return Optional.of(removed);
        }
    }

    /**
     * Updates a mod's linked {@code /config/*} strategies, manual bindings/unbindings, and optional group membership
     * atomically against the single source of truth ({@code workspace.configs} and {@code workspace.mods}).
     */
    public WorkspaceModels.WorkspaceState updateModConfigsAndMembership(
            String modEntryId,
            Map<String, WorkspaceModels.ConfigSyncStrategy> strategyUpdates,
            List<String> bindConfigPaths,
            List<String> unbindConfigPaths,
            boolean updateOptionalGroup,
            String nextOptionalGroupId
    ) throws IOException {
        synchronized (lock) {
            WorkspaceModels.WorkspaceState current = loadLocked();
            int modIdx = -1;
            for (int i = 0; i < current.mods().size(); i++) {
                if (current.mods().get(i).id().equals(modEntryId)) {
                    modIdx = i;
                    break;
                }
            }
            if (modIdx < 0) {
                throw new IllegalArgumentException("Mod not found: " + modEntryId);
            }

            List<WorkspaceModels.WorkspaceMod> nextMods = new ArrayList<>(current.mods());
            if (updateOptionalGroup) {
                String cleanGroup = (nextOptionalGroupId == null || nextOptionalGroupId.isBlank()) ? null : nextOptionalGroupId.trim();
                if (cleanGroup != null) {
                    assertGroupExists(current, cleanGroup);
                }
                nextMods.set(modIdx, nextMods.get(modIdx).withOptionalGroupId(cleanGroup));
            }

            Map<String, WorkspaceModels.WorkspaceConfigEntry> byPath = new LinkedHashMap<>();
            for (WorkspaceModels.WorkspaceConfigEntry c : current.configs()) {
                byPath.put(c.relativePath().toLowerCase(Locale.ROOT), c);
            }

            if (bindConfigPaths != null) {
                for (String rawPath : bindConfigPaths) {
                    String norm = normalizeConfigPath(rawPath);
                    assertNotHardSensitive(norm);
                    String key = norm.toLowerCase(Locale.ROOT);
                    WorkspaceModels.WorkspaceConfigEntry existing = byPath.get(key);
                    if (existing != null) {
                        byPath.put(key, existing.withLink(modEntryId, true));
                    } else {
                        byPath.put(key, new WorkspaceModels.WorkspaceConfigEntry(
                                norm,
                                WorkspaceModels.ConfigSyncStrategy.PRESERVE,
                                modEntryId,
                                true,
                                false,
                                WorkspaceIgnoreRules.resolveDeliveryChannel(norm),
                                null,
                                null,
                                0L
                        ));
                    }
                }
            }

            if (unbindConfigPaths != null) {
                for (String rawPath : unbindConfigPaths) {
                    String norm = normalizeConfigPath(rawPath);
                    String key = norm.toLowerCase(Locale.ROOT);
                    WorkspaceModels.WorkspaceConfigEntry existing = byPath.get(key);
                    if (existing != null && modEntryId.equals(existing.linkedModId())) {
                        byPath.put(key, existing.withLink(null, false));
                    }
                }
            }

            if (strategyUpdates != null) {
                for (Map.Entry<String, WorkspaceModels.ConfigSyncStrategy> e : strategyUpdates.entrySet()) {
                    String norm = normalizeConfigPath(e.getKey());
                    assertNotHardSensitive(norm);
                    String key = norm.toLowerCase(Locale.ROOT);
                    WorkspaceModels.WorkspaceConfigEntry existing = byPath.get(key);
                    if (existing != null) {
                        byPath.put(key, existing.withStrategy(e.getValue()));
                    } else {
                        byPath.put(key, new WorkspaceModels.WorkspaceConfigEntry(
                                norm,
                                e.getValue(),
                                modEntryId,
                                true,
                                false,
                                WorkspaceIgnoreRules.resolveDeliveryChannel(norm),
                                null,
                                null,
                                0L
                        ));
                    }
                }
            }

            return saveStateWithTimestampLocked(current, nextMods, new ArrayList<>(byPath.values()),
                    current.optionalGroups(), current.extraItems());
        }
    }

    public WorkspaceModels.WorkspaceState updateConfigsAndDenseDirs(
            Map<String, WorkspaceModels.ConfigSyncStrategy> strategyUpdates,
            Map<String, Boolean> denseDirPackFlags
    ) throws IOException {
        return updateConfigsAndDenseDirs(strategyUpdates, denseDirPackFlags, null);
    }

    public WorkspaceModels.WorkspaceState updateConfigsAndDenseDirs(
            Map<String, WorkspaceModels.ConfigSyncStrategy> strategyUpdates,
            Map<String, Boolean> denseDirPackFlags,
            WorkspaceModels.WorkspaceBundleConfig bundleConfigOverride
    ) throws IOException {
        synchronized (lock) {
            WorkspaceModels.WorkspaceState current = loadLocked();
            Map<String, WorkspaceModels.WorkspaceConfigEntry> byPath = new LinkedHashMap<>();
            for (WorkspaceModels.WorkspaceConfigEntry c : current.configs()) {
                byPath.put(c.relativePath().toLowerCase(Locale.ROOT), c);
            }
            if (strategyUpdates != null) {
                for (Map.Entry<String, WorkspaceModels.ConfigSyncStrategy> e : strategyUpdates.entrySet()) {
                    String norm = GlobPathMatcher.normalizePath(e.getKey());
                    assertNotHardSensitive(norm);
                    String key = norm.toLowerCase(Locale.ROOT);
                    WorkspaceModels.WorkspaceConfigEntry existing = byPath.get(key);
                    if (existing != null) {
                        byPath.put(key, existing.withStrategy(e.getValue()));
                    }
                }
            }
            List<WorkspaceModels.DenseDirectoryEntry> nextDense = new ArrayList<>(current.denseDirectories().size());
            for (WorkspaceModels.DenseDirectoryEntry d : current.denseDirectories()) {
                if (denseDirPackFlags != null && denseDirPackFlags.containsKey(d.dirName())) {
                    nextDense.add(d.withPackAsArchive(Boolean.TRUE.equals(denseDirPackFlags.get(d.dirName()))));
                } else {
                    nextDense.add(d);
                }
            }
            WorkspaceModels.WorkspaceState stamped = new WorkspaceModels.WorkspaceState(
                    WorkspaceModels.CURRENT_SCHEMA_VERSION,
                    Instant.now(clock).toString(),
                    current.setup(),
                    current.pack(),
                    current.mods(),
                    new ArrayList<>(byPath.values()),
                    current.optionalGroups(),
                    current.extraItems(),
                    nextDense,
                    current.ignores(),
                    current.branding(),
                    current.launcher(),
                    current.status(),
                    bundleConfigOverride != null ? bundleConfigOverride : current.bundles()
            );
            saveLocked(stamped);
            return stamped;
        }
    }

    // ==================== Auto-Ignore & Manual Un-ignore ====================

    public WorkspaceModels.WorkspaceState unignorePath(String rawPath) throws IOException {
        String norm = WorkspaceIgnoreRules.assertCanUnignore(rawPath);
        synchronized (lock) {
            WorkspaceModels.WorkspaceState current = loadLocked();
            List<String> unignored = new ArrayList<>(current.ignores().unignoredPaths());
            boolean already = unignored.stream().anyMatch(p -> p.equalsIgnoreCase(norm));
            if (!already) {
                unignored.add(norm);
            }
            WorkspaceModels.WorkspaceIgnores nextIgnores = new WorkspaceModels.WorkspaceIgnores(
                    unignored, current.ignores().customPatterns()
            );

            Map<String, WorkspaceModels.WorkspaceConfigEntry> byPath = new LinkedHashMap<>();
            for (WorkspaceModels.WorkspaceConfigEntry c : current.configs()) {
                byPath.put(c.relativePath().toLowerCase(Locale.ROOT), c);
            }
            String key = norm.toLowerCase(Locale.ROOT);
            WorkspaceModels.WorkspaceConfigEntry existing = byPath.get(key);
            if (existing != null) {
                byPath.put(key, existing.withManuallyUnignored(true, WorkspaceModels.ConfigSyncStrategy.PRESERVE));
            } else {
                byPath.put(key, new WorkspaceModels.WorkspaceConfigEntry(
                        norm,
                        WorkspaceModels.ConfigSyncStrategy.PRESERVE,
                        null,
                        false,
                        true,
                        WorkspaceIgnoreRules.resolveDeliveryChannel(norm),
                        null,
                        null,
                        0L
                ));
            }

            WorkspaceModels.WorkspaceState stamped = new WorkspaceModels.WorkspaceState(
                    WorkspaceModels.CURRENT_SCHEMA_VERSION,
                    Instant.now(clock).toString(),
                    current.setup(),
                    current.pack(),
                    current.mods(),
                    new ArrayList<>(byPath.values()),
                    current.optionalGroups(),
                    current.extraItems(),
                    current.denseDirectories(),
                    nextIgnores,
                    current.branding(),
                    current.launcher(),
                    current.status(),
                    current.bundles()
            );
            saveLocked(stamped);
            return stamped;
        }
    }

    public WorkspaceModels.WorkspaceState restoreIgnore(String rawPath) throws IOException {
        if (rawPath == null || rawPath.isBlank()) {
            throw new IllegalArgumentException("Path is required");
        }
        String norm = GlobPathMatcher.normalizePath(rawPath);
        synchronized (lock) {
            WorkspaceModels.WorkspaceState current = loadLocked();
            List<String> unignored = current.ignores().unignoredPaths().stream()
                    .filter(p -> !p.equalsIgnoreCase(norm))
                    .toList();
            WorkspaceModels.WorkspaceIgnores nextIgnores = new WorkspaceModels.WorkspaceIgnores(
                    unignored, current.ignores().customPatterns()
            );
            List<WorkspaceModels.WorkspaceConfigEntry> nextConfigs = new ArrayList<>();
            for (WorkspaceModels.WorkspaceConfigEntry c : current.configs()) {
                if (c.relativePath().equalsIgnoreCase(norm)) {
                    if (c.assetRelPath() != null) {
                        nextConfigs.add(c.withManuallyUnignored(false, WorkspaceModels.ConfigSyncStrategy.EXCLUDE));
                    }
                    // If it had no local asset and was only created by unignore, drop it cleanly
                } else {
                    nextConfigs.add(c);
                }
            }
            WorkspaceModels.WorkspaceState stamped = new WorkspaceModels.WorkspaceState(
                    WorkspaceModels.CURRENT_SCHEMA_VERSION,
                    Instant.now(clock).toString(),
                    current.setup(),
                    current.pack(),
                    current.mods(),
                    nextConfigs,
                    current.optionalGroups(),
                    current.extraItems(),
                    current.denseDirectories(),
                    nextIgnores,
                    current.branding(),
                    current.launcher(),
                    current.status(),
                    current.bundles()
            );
            saveLocked(stamped);
            return stamped;
        }
    }

    public WorkspaceModels.WorkspaceState addCustomIgnorePattern(String rawPattern) throws IOException {
        if (rawPattern == null || rawPattern.isBlank()) {
            throw new IllegalArgumentException("Pattern must not be blank");
        }
        String pattern = rawPattern.trim();
        new GlobPathMatcher(pattern);
        synchronized (lock) {
            WorkspaceModels.WorkspaceState current = loadLocked();
            List<String> custom = new ArrayList<>(current.ignores().customPatterns());
            if (!custom.contains(pattern)) {
                custom.add(pattern);
            }
            WorkspaceModels.WorkspaceState stamped = new WorkspaceModels.WorkspaceState(
                    WorkspaceModels.CURRENT_SCHEMA_VERSION,
                    Instant.now(clock).toString(),
                    current.setup(),
                    current.pack(),
                    current.mods(),
                    current.configs(),
                    current.optionalGroups(),
                    current.extraItems(),
                    current.denseDirectories(),
                    new WorkspaceModels.WorkspaceIgnores(current.ignores().unignoredPaths(), custom),
                    current.branding(),
                    current.launcher(),
                    current.status(),
                    current.bundles()
            );
            saveLocked(stamped);
            return stamped;
        }
    }

    public WorkspaceModels.WorkspaceState removeCustomIgnorePattern(String rawPattern) throws IOException {
        if (rawPattern == null || rawPattern.isBlank()) {
            throw new IllegalArgumentException("Pattern must not be blank");
        }
        String pattern = rawPattern.trim();
        synchronized (lock) {
            WorkspaceModels.WorkspaceState current = loadLocked();
            List<String> custom = current.ignores().customPatterns().stream()
                    .filter(p -> !p.equals(pattern))
                    .toList();
            WorkspaceModels.WorkspaceState stamped = new WorkspaceModels.WorkspaceState(
                    WorkspaceModels.CURRENT_SCHEMA_VERSION,
                    Instant.now(clock).toString(),
                    current.setup(),
                    current.pack(),
                    current.mods(),
                    current.configs(),
                    current.optionalGroups(),
                    current.extraItems(),
                    current.denseDirectories(),
                    new WorkspaceModels.WorkspaceIgnores(current.ignores().unignoredPaths(), custom),
                    current.branding(),
                    current.launcher(),
                    current.status(),
                    current.bundles()
            );
            saveLocked(stamped);
            return stamped;
        }
    }

    // ==================== Optional Groups & Items ====================

    public WorkspaceModels.WorkspaceOptionalGroup createOptionalGroup(WorkspaceModels.WorkspaceOptionalGroup group) throws IOException {
        validateGroupId(group.id());
        synchronized (lock) {
            WorkspaceModels.WorkspaceState current = loadLocked();
            for (WorkspaceModels.WorkspaceOptionalGroup g : current.optionalGroups()) {
                if (g.id().equals(group.id())) {
                    throw new IllegalArgumentException("Optional group id already exists: " + group.id());
                }
            }
            List<WorkspaceModels.WorkspaceOptionalGroup> nextGroups = new ArrayList<>(current.optionalGroups());
            nextGroups.add(group);
            validateOptionalGroupGraph(nextGroups);
            saveStateWithTimestampLocked(current, current.mods(), current.configs(), nextGroups, current.extraItems());
            return group;
        }
    }

    public WorkspaceModels.WorkspaceOptionalGroup updateOptionalGroup(WorkspaceModels.WorkspaceOptionalGroup group) throws IOException {
        validateGroupId(group.id());
        synchronized (lock) {
            WorkspaceModels.WorkspaceState current = loadLocked();
            List<WorkspaceModels.WorkspaceOptionalGroup> nextGroups = new ArrayList<>(current.optionalGroups());
            int idx = -1;
            for (int i = 0; i < nextGroups.size(); i++) {
                if (nextGroups.get(i).id().equals(group.id())) {
                    idx = i;
                    break;
                }
            }
            if (idx < 0) {
                throw new IllegalArgumentException("Optional group not found: " + group.id());
            }
            nextGroups.set(idx, group);
            validateOptionalGroupGraph(nextGroups);
            saveStateWithTimestampLocked(current, current.mods(), current.configs(), nextGroups, current.extraItems());
            return group;
        }
    }

    public boolean deleteOptionalGroup(String groupId, boolean moveModsBackToRequired) throws IOException {
        synchronized (lock) {
            WorkspaceModels.WorkspaceState current = loadLocked();
            List<WorkspaceModels.WorkspaceOptionalGroup> nextGroups = new ArrayList<>();
            boolean found = false;
            for (WorkspaceModels.WorkspaceOptionalGroup g : current.optionalGroups()) {
                if (g.id().equals(groupId)) {
                    found = true;
                } else {
                    List<String> cleanReq = g.requires().stream().filter(r -> !r.equals(groupId)).toList();
                    List<String> cleanConf = g.conflicts().stream().filter(c -> !c.equals(groupId)).toList();
                    nextGroups.add(new WorkspaceModels.WorkspaceOptionalGroup(
                            g.id(), g.name(), g.description(), g.defaultEnabled(), g.applyMode(), cleanReq, cleanConf
                    ));
                }
            }
            if (!found) {
                return false;
            }
            List<WorkspaceModels.WorkspaceMod> nextMods = new ArrayList<>();
            for (WorkspaceModels.WorkspaceMod m : current.mods()) {
                if (groupId.equals(m.optionalGroupId())) {
                    if (moveModsBackToRequired) {
                        nextMods.add(m.withOptionalGroupId(null));
                    } else if (m.assetRelPath() != null) {
                        AtomicFileOps.deleteQuietly(resolveAssetPath(m.assetRelPath()));
                    }
                } else {
                    nextMods.add(m);
                }
            }
            List<WorkspaceModels.WorkspaceExtraItem> nextExtras = new ArrayList<>();
            for (WorkspaceModels.WorkspaceExtraItem item : current.extraItems()) {
                if (groupId.equals(item.optionalGroupId())) {
                    if (item.assetRelPath() != null) {
                        AtomicFileOps.deleteQuietly(resolveAssetPath(item.assetRelPath()));
                    }
                } else {
                    nextExtras.add(item);
                }
            }
            saveStateWithTimestampLocked(current, nextMods, current.configs(), nextGroups, nextExtras);
            return true;
        }
    }

    public WorkspaceModels.WorkspaceExtraItem addLocalExtraItemFromFile(
            Path stagedSourceFile,
            String rawFilename,
            WorkspaceModels.ExtraItemCategory category,
            String optionalGroupId
    ) throws IOException {
        if (category == WorkspaceModels.ExtraItemCategory.MOD) {
            throw new IllegalArgumentException("Use addLocalModFromFile for MOD items");
        }
        String filename = sanitizeFilename(rawFilename);
        assertRegularNonSymlinkBounded(stagedSourceFile, MAX_PACK_ITEM_UPLOAD_BYTES, category.name());
        if (filename.toLowerCase(Locale.ROOT).endsWith(".zip")) {
            assertZipMagic(stagedSourceFile, filename);
        }
        long size = Files.size(stagedSourceFile);
        String sha256 = HashUtil.sha256Hex(stagedSourceFile);
        String sha512 = HashUtil.sha512Hex(stagedSourceFile);
        String id = "item-" + UUID.randomUUID().toString().replace("-", "").substring(0, 10);
        String assetRel = category.targetDir() + "/" + id + "-" + filename;
        String targetRel = category.targetDir() + "/" + filename;

        synchronized (lock) {
            WorkspaceModels.WorkspaceState current = loadLocked();
            if (optionalGroupId != null && !optionalGroupId.isBlank()) {
                assertGroupExists(current, optionalGroupId);
            }
            List<WorkspaceModels.WorkspaceExtraItem> nextExtras = new ArrayList<>(current.extraItems());
            int existingIdx = findExtraIndexByTargetIgnoreCase(nextExtras, targetRel);
            WorkspaceModels.WorkspaceExtraItem existingItem = existingIdx >= 0 ? nextExtras.get(existingIdx) : null;
            String effectiveId = existingItem != null ? existingItem.id() : id;
            String effectiveAssetRel = category.targetDir() + "/" + effectiveId + "-" + filename;
            Path dest = resolveAssetPath(effectiveAssetRel);
            Files.createDirectories(dest.getParent());
            Files.copy(stagedSourceFile, dest, StandardCopyOption.REPLACE_EXISTING);
            if (existingItem != null && existingItem.assetRelPath() != null
                    && !existingItem.assetRelPath().equals(effectiveAssetRel)) {
                AtomicFileOps.deleteQuietly(resolveAssetPath(existingItem.assetRelPath()));
            }
            String effectiveGroup = (optionalGroupId != null && !optionalGroupId.isBlank())
                    ? optionalGroupId.trim()
                    : (existingItem != null ? existingItem.optionalGroupId() : null);

            WorkspaceModels.WorkspaceExtraItem rec = existingItem != null
                    ? new WorkspaceModels.WorkspaceExtraItem(
                            effectiveId, category, targetRel, filename, WorkspaceModels.ContentSourceType.LOCAL,
                            effectiveAssetRel, sha256, sha512, size, effectiveGroup, null,
                            existingItem.displayName(),
                            effectiveGroup != null || existingItem.optional(),
                            existingItem.optionalDefaultEnabled(), existingItem.optionalApplyMode(),
                            existingItem.archiveFormat(), existingItem.worldFolderName(),
                            existingItem.optionalRequires(), existingItem.optionalConflicts()
                    )
                    : new WorkspaceModels.WorkspaceExtraItem(
                            effectiveId, category, targetRel, filename, WorkspaceModels.ContentSourceType.LOCAL,
                            effectiveAssetRel, sha256, sha512, size, effectiveGroup, null
                    );
            if (existingIdx >= 0) {
                nextExtras.set(existingIdx, rec);
            } else {
                nextExtras.add(rec);
            }
            saveStateWithTimestampLocked(current, current.mods(), current.configs(), current.optionalGroups(), nextExtras);
            return rec;
        }
    }

    public WorkspaceModels.WorkspaceExtraItem addModrinthExtraItem(
            WorkspaceModels.ExtraItemCategory category,
            String filename,
            String sha512,
            long sizeBytes,
            String optionalGroupId,
            WorkspaceModels.ModrinthRef modrinthRef
    ) throws IOException {
        if (category == WorkspaceModels.ExtraItemCategory.MOD) {
            throw new IllegalArgumentException("Use addModrinthMod for MOD items");
        }
        String cleanFilename = sanitizeFilename(filename);
        String targetRel = category.targetDir() + "/" + cleanFilename;
        synchronized (lock) {
            WorkspaceModels.WorkspaceState current = loadLocked();
            if (optionalGroupId != null && !optionalGroupId.isBlank()) {
                assertGroupExists(current, optionalGroupId);
            }
            List<WorkspaceModels.WorkspaceExtraItem> nextExtras = new ArrayList<>(current.extraItems());
            int existingIdx = findExtraIndexByTargetIgnoreCase(nextExtras, targetRel);
            WorkspaceModels.WorkspaceExtraItem existingItem = existingIdx >= 0 ? nextExtras.get(existingIdx) : null;
            String id = existingItem != null
                    ? existingItem.id()
                    : "item-" + UUID.randomUUID().toString().replace("-", "").substring(0, 10);
            if (existingItem != null && existingItem.assetRelPath() != null) {
                AtomicFileOps.deleteQuietly(resolveAssetPath(existingItem.assetRelPath()));
            }
            String effectiveGroup = (optionalGroupId != null && !optionalGroupId.isBlank())
                    ? optionalGroupId.trim()
                    : (existingItem != null ? existingItem.optionalGroupId() : null);
            WorkspaceModels.WorkspaceExtraItem rec = existingItem != null
                    ? new WorkspaceModels.WorkspaceExtraItem(
                            id, category, targetRel, cleanFilename, WorkspaceModels.ContentSourceType.MODRINTH,
                            null, null, sha512, sizeBytes, effectiveGroup, modrinthRef,
                            existingItem.displayName(),
                            effectiveGroup != null || existingItem.optional(),
                            existingItem.optionalDefaultEnabled(), existingItem.optionalApplyMode(),
                            existingItem.archiveFormat(), existingItem.worldFolderName(),
                            existingItem.optionalRequires(), existingItem.optionalConflicts()
                    )
                    : new WorkspaceModels.WorkspaceExtraItem(
                            id, category, targetRel, cleanFilename, WorkspaceModels.ContentSourceType.MODRINTH,
                            null, null, sha512, sizeBytes, effectiveGroup, modrinthRef
                    );
            if (existingIdx >= 0) {
                nextExtras.set(existingIdx, rec);
            } else {
                nextExtras.add(rec);
            }
            saveStateWithTimestampLocked(current, current.mods(), current.configs(), current.optionalGroups(), nextExtras);
            return rec;
        }
    }

    public boolean removeOptionalGroupItem(String groupId, String itemId, boolean moveModToRequired) throws IOException {
        synchronized (lock) {
            WorkspaceModels.WorkspaceState current = loadLocked();
            // Check mods first
            List<WorkspaceModels.WorkspaceMod> nextMods = new ArrayList<>(current.mods());
            for (int i = 0; i < nextMods.size(); i++) {
                WorkspaceModels.WorkspaceMod m = nextMods.get(i);
                if (m.id().equals(itemId) && groupId.equals(m.optionalGroupId())) {
                    if (moveModToRequired) {
                        nextMods.set(i, m.withOptionalGroupId(null));
                    } else {
                        nextMods.remove(i);
                        if (m.assetRelPath() != null) {
                            AtomicFileOps.deleteQuietly(resolveAssetPath(m.assetRelPath()));
                        }
                    }
                    saveStateWithTimestampLocked(current, nextMods, current.configs(), current.optionalGroups(), current.extraItems());
                    return true;
                }
            }
            // Check extra items
            List<WorkspaceModels.WorkspaceExtraItem> nextExtras = new ArrayList<>(current.extraItems());
            for (int i = 0; i < nextExtras.size(); i++) {
                WorkspaceModels.WorkspaceExtraItem item = nextExtras.get(i);
                if (item.id().equals(itemId) && groupId.equals(item.optionalGroupId())) {
                    nextExtras.remove(i);
                    if (item.assetRelPath() != null) {
                        AtomicFileOps.deleteQuietly(resolveAssetPath(item.assetRelPath()));
                    }
                    saveStateWithTimestampLocked(current, current.mods(), current.configs(), current.optionalGroups(), nextExtras);
                    return true;
                }
            }
            return false;
        }
    }

    // ==================== v0.2.1 Folder-Level Optional Content (UX-OPT-001) ====================

    public WorkspaceModels.WorkspaceMod addOptionalModFromFile(
            Path stagedSourceFile,
            String rawFilename,
            String displayNameOverride,
            boolean defaultEnabled,
            ApplyMode applyMode,
            String optionalGroupId,
            boolean forceBothSide
    ) throws IOException {
        String filename = sanitizeFilename(rawFilename);
        if (!filename.toLowerCase(Locale.ROOT).endsWith(".jar")) {
            throw new IllegalArgumentException("Mod file must end with .jar: " + filename);
        }
        assertRegularNonSymlinkBounded(stagedSourceFile, MAX_MOD_UPLOAD_BYTES, "Mod JAR");
        assertZipMagic(stagedSourceFile, filename);

        UniversalModMetadata parsed = UniversalModMetadataParser.parseJar(stagedSourceFile, filename, false);
        String modId = !parsed.degradedFallback() ? parsed.modId() : stripJarExtension(filename);
        String displayName = (displayNameOverride != null && !displayNameOverride.isBlank())
                ? displayNameOverride.trim()
                : (!parsed.degradedFallback() ? parsed.displayName() : filename);
        String version = parsed.version();
        ModSide side = parsed.toPackwizSide();
        boolean serverOnly = parsed.serverOnlyHint();

        if (side == ModSide.SERVER) {
            throw new IllegalArgumentException("Server-only mod '" + displayName + "' cannot be added to client optional mods");
        }
        if (side == ModSide.BOTH && !forceBothSide) {
            throw new BothSideModConfirmationRequiredException(modId, displayName, filename);
        }

        long size = Files.size(stagedSourceFile);
        String sha256 = HashUtil.sha256Hex(stagedSourceFile);
        String sha512 = HashUtil.sha512Hex(stagedSourceFile);
        String id = "mod-" + UUID.randomUUID().toString().replace("-", "").substring(0, 10);
        String assetRel = "mods/" + id + "-" + filename;

        synchronized (lock) {
            WorkspaceModels.WorkspaceState current = loadLocked();
            String cleanGroup = (optionalGroupId == null || optionalGroupId.isBlank()) ? null : optionalGroupId.trim();
            if (cleanGroup != null) {
                assertGroupExists(current, cleanGroup);
            }
            assertUniqueOptionalTargetPath(current, "mods/" + filename, null);
            Path dest = resolveAssetPath(assetRel);
            Files.createDirectories(dest.getParent());
            Files.copy(stagedSourceFile, dest, StandardCopyOption.REPLACE_EXISTING);

            WorkspaceModels.WorkspaceMod rec = new WorkspaceModels.WorkspaceMod(
                    id, modId, displayName, version, filename, side,
                    WorkspaceModels.ContentSourceType.LOCAL, assetRel,
                    sha256, sha512, size, cleanGroup, serverOnly, null,
                    true, defaultEnabled,
                    applyMode != null ? applyMode : ApplyMode.RESTART,
                    List.of(), List.of(),
                    parsed.loaderType(),
                    parsed.sourceDescriptorPath()
            );
            List<WorkspaceModels.WorkspaceMod> nextMods = new ArrayList<>(current.mods());
            nextMods.add(rec);
            saveStateWithTimestampLocked(current, nextMods, current.configs(), current.optionalGroups(), current.extraItems());
            return rec;
        }
    }

    public WorkspaceModels.WorkspaceMod addOptionalModrinthMod(
            String modId,
            String displayName,
            String version,
            String filename,
            ModSide side,
            String sha512,
            long sizeBytes,
            boolean defaultEnabled,
            String optionalGroupId,
            boolean forceBothSide,
            WorkspaceModels.ModrinthRef modrinthRef
    ) throws IOException {
        ModSide effectiveSide = side != null ? side : ModSide.BOTH;
        if (effectiveSide == ModSide.SERVER) {
            throw new IllegalArgumentException("Server-only mod cannot be installed as optional client mod");
        }
        if (effectiveSide == ModSide.BOTH && !forceBothSide) {
            throw new BothSideModConfirmationRequiredException(modId, displayName, filename);
        }
        String cleanFilename = sanitizeFilename(filename);
        synchronized (lock) {
            WorkspaceModels.WorkspaceState current = loadLocked();
            String cleanGroup = (optionalGroupId == null || optionalGroupId.isBlank()) ? null : optionalGroupId.trim();
            if (cleanGroup != null) {
                assertGroupExists(current, cleanGroup);
            }
            assertUniqueOptionalTargetPath(current, "mods/" + cleanFilename, null);
            String id = "mod-" + UUID.randomUUID().toString().replace("-", "").substring(0, 10);
            WorkspaceModels.WorkspaceMod rec = new WorkspaceModels.WorkspaceMod(
                    id,
                    (modId == null || modId.isBlank()) ? stripJarExtension(cleanFilename) : modId,
                    displayName,
                    version,
                    cleanFilename,
                    effectiveSide,
                    WorkspaceModels.ContentSourceType.MODRINTH,
                    null,
                    null,
                    sha512,
                    sizeBytes,
                    cleanGroup,
                    false,
                    modrinthRef,
                    true,
                    defaultEnabled,
                    ApplyMode.RESTART,
                    List.of(),
                    List.of()
            );
            List<WorkspaceModels.WorkspaceMod> nextMods = new ArrayList<>(current.mods());
            nextMods.add(rec);
            saveStateWithTimestampLocked(current, nextMods, current.configs(), current.optionalGroups(), current.extraItems());
            return rec;
        }
    }

    public WorkspaceModels.WorkspaceMod moveExistingModToOptional(
            String modEntryId,
            boolean defaultEnabled,
            ApplyMode applyMode,
            String optionalGroupId,
            boolean forceBothSide
    ) throws IOException {
        synchronized (lock) {
            WorkspaceModels.WorkspaceState current = loadLocked();
            int idx = -1;
            for (int i = 0; i < current.mods().size(); i++) {
                if (current.mods().get(i).id().equals(modEntryId)) {
                    idx = i;
                    break;
                }
            }
            if (idx < 0) {
                throw new IllegalArgumentException("Mod not found: " + modEntryId);
            }
            WorkspaceModels.WorkspaceMod target = current.mods().get(idx);
            if (target.side() == ModSide.SERVER) {
                throw new IllegalArgumentException("Server-only mod '" + target.displayName() + "' cannot be moved to optional mods");
            }
            if (target.side() == ModSide.BOTH && !forceBothSide) {
                throw new BothSideModConfirmationRequiredException(target.modId(), target.displayName(), target.filename());
            }
            String cleanGroup = (optionalGroupId == null || optionalGroupId.isBlank()) ? null : optionalGroupId.trim();
            if (cleanGroup != null) {
                assertGroupExists(current, cleanGroup);
            }
            assertUniqueOptionalTargetPath(current, "mods/" + target.filename(), target.id());
            WorkspaceModels.WorkspaceMod updated = target.withOptionalSettings(
                    target.displayName(),
                    true,
                    defaultEnabled,
                    applyMode != null ? applyMode : ApplyMode.RESTART,
                    cleanGroup,
                    target.optionalRequires(),
                    target.optionalConflicts()
            );
            List<WorkspaceModels.WorkspaceMod> nextMods = new ArrayList<>(current.mods());
            nextMods.set(idx, updated);
            saveStateWithTimestampLocked(current, nextMods, current.configs(), current.optionalGroups(), current.extraItems());
            return updated;
        }
    }

    public WorkspaceModels.WorkspaceExtraItem addOptionalExtraItemFromFile(
            Path stagedSourceFile,
            String rawFilename,
            WorkspaceModels.ExtraItemCategory category,
            String displayNameOverride,
            boolean defaultEnabled,
            ApplyMode applyMode,
            String optionalGroupId
    ) throws IOException {
        if (category == WorkspaceModels.ExtraItemCategory.MOD) {
            throw new IllegalArgumentException("Use addOptionalModFromFile for MOD items");
        }
        String filename = sanitizeFilename(rawFilename);
        String worldFolderName = null;
        String targetRel;
        String archiveFormat;
        ApplyMode effectiveApplyMode;

        if (category == WorkspaceModels.ExtraItemCategory.SAVES) {
            if (!filename.toLowerCase(Locale.ROOT).endsWith(".zip")) {
                throw new IllegalArgumentException("Optional save archive must be a .zip file: " + filename);
            }
            assertRegularNonSymlinkBounded(stagedSourceFile, MAX_SAVE_UPLOAD_BYTES, "Save ZIP");
            assertZipMagic(stagedSourceFile, filename);
            SaveArchiveInspector.InspectionResult inspected = SaveArchiveInspector.inspect(
                    stagedSourceFile,
                    filename
            );
            worldFolderName = inspected.suggestedWorldFolderName();
            targetRel = "saves/" + worldFolderName;
            archiveFormat = "zip_dir";
            effectiveApplyMode = applyMode != null ? applyMode : ApplyMode.IMMEDIATE;
        } else {
            assertRegularNonSymlinkBounded(stagedSourceFile, MAX_PACK_ITEM_UPLOAD_BYTES, category.name());
            if (filename.toLowerCase(Locale.ROOT).endsWith(".zip")) {
                assertZipMagic(stagedSourceFile, filename);
            }
            targetRel = category.targetDir() + "/" + filename;
            archiveFormat = "raw";
            effectiveApplyMode = applyMode != null ? applyMode : category.toOptionalCategory().defaultApplyMode();
        }

        long size = Files.size(stagedSourceFile);
        String sha256 = HashUtil.sha256Hex(stagedSourceFile);
        String sha512 = HashUtil.sha512Hex(stagedSourceFile);
        String id = "item-" + UUID.randomUUID().toString().replace("-", "").substring(0, 10);
        String assetRel = category.targetDir() + "/" + id + "-" + filename;
        String displayName = (displayNameOverride != null && !displayNameOverride.isBlank())
                ? displayNameOverride.trim()
                : (worldFolderName != null ? worldFolderName : filename);

        synchronized (lock) {
            WorkspaceModels.WorkspaceState current = loadLocked();
            String cleanGroup = (optionalGroupId == null || optionalGroupId.isBlank()) ? null : optionalGroupId.trim();
            if (cleanGroup != null) {
                assertGroupExists(current, cleanGroup);
            }
            assertUniqueOptionalTargetPath(current, targetRel, null);
            Path dest = resolveAssetPath(assetRel);
            Files.createDirectories(dest.getParent());
            Files.copy(stagedSourceFile, dest, StandardCopyOption.REPLACE_EXISTING);

            WorkspaceModels.WorkspaceExtraItem rec = new WorkspaceModels.WorkspaceExtraItem(
                    id, category, targetRel, filename, WorkspaceModels.ContentSourceType.LOCAL,
                    assetRel, sha256, sha512, size, cleanGroup, null,
                    displayName, true, defaultEnabled, effectiveApplyMode,
                    archiveFormat, worldFolderName, List.of(), List.of()
            );
            List<WorkspaceModels.WorkspaceExtraItem> nextExtras = new ArrayList<>(current.extraItems());
            nextExtras.add(rec);
            saveStateWithTimestampLocked(current, current.mods(), current.configs(), current.optionalGroups(), nextExtras);
            return rec;
        }
    }

    public WorkspaceModels.WorkspaceExtraItem addOptionalModrinthExtraItem(
            WorkspaceModels.ExtraItemCategory category,
            String displayName,
            String filename,
            String sha512,
            long sizeBytes,
            boolean defaultEnabled,
            String optionalGroupId,
            WorkspaceModels.ModrinthRef modrinthRef
    ) throws IOException {
        if (category == WorkspaceModels.ExtraItemCategory.MOD || category == WorkspaceModels.ExtraItemCategory.SAVES) {
            throw new IllegalArgumentException("Modrinth extra items only support SHADERPACK and RESOURCEPACK");
        }
        String cleanFilename = sanitizeFilename(filename);
        String id = "item-" + UUID.randomUUID().toString().replace("-", "").substring(0, 10);
        String targetRel = category.targetDir() + "/" + cleanFilename;
        synchronized (lock) {
            WorkspaceModels.WorkspaceState current = loadLocked();
            String cleanGroup = (optionalGroupId == null || optionalGroupId.isBlank()) ? null : optionalGroupId.trim();
            if (cleanGroup != null) {
                assertGroupExists(current, cleanGroup);
            }
            assertUniqueOptionalTargetPath(current, targetRel, null);
            WorkspaceModels.WorkspaceExtraItem rec = new WorkspaceModels.WorkspaceExtraItem(
                    id, category, targetRel, cleanFilename, WorkspaceModels.ContentSourceType.MODRINTH,
                    null, null, sha512, sizeBytes, cleanGroup, modrinthRef,
                    (displayName != null && !displayName.isBlank()) ? displayName.trim() : cleanFilename,
                    true, defaultEnabled, category.toOptionalCategory().defaultApplyMode(),
                    "raw", null, List.of(), List.of()
            );
            List<WorkspaceModels.WorkspaceExtraItem> nextExtras = new ArrayList<>(current.extraItems());
            nextExtras.add(rec);
            saveStateWithTimestampLocked(current, current.mods(), current.configs(), current.optionalGroups(), nextExtras);
            return rec;
        }
    }

    public record UpdatedOptionalItem(
            WorkspaceModels.WorkspaceMod mod,
            WorkspaceModels.WorkspaceExtraItem extraItem
    ) {
    }

    public Optional<UpdatedOptionalItem> updateOptionalItem(
            String itemId,
            String name,
            Boolean defaultEnabled,
            ApplyMode applyMode,
            boolean updateLegacyGroup,
            String legacyGroupId,
            List<String> requires,
            List<String> conflicts,
            String worldFolderName
    ) throws IOException {
        synchronized (lock) {
            WorkspaceModels.WorkspaceState current = loadLocked();
            String cleanGroup = (legacyGroupId == null || legacyGroupId.isBlank()) ? null : legacyGroupId.trim();
            if (updateLegacyGroup && cleanGroup != null) {
                assertGroupExists(current, cleanGroup);
            }

            List<WorkspaceModels.WorkspaceMod> nextMods = new ArrayList<>(current.mods());
            for (int i = 0; i < nextMods.size(); i++) {
                WorkspaceModels.WorkspaceMod m = nextMods.get(i);
                if (m.id().equals(itemId) && m.isOptional()) {
                    WorkspaceModels.WorkspaceMod updated = m.withOptionalSettings(
                            name != null ? name : m.displayName(),
                            true,
                            defaultEnabled != null ? defaultEnabled : m.optionalDefaultEnabled(),
                            applyMode != null ? applyMode : m.optionalApplyMode(),
                            updateLegacyGroup ? cleanGroup : m.optionalGroupId(),
                            requires != null ? requires : m.optionalRequires(),
                            conflicts != null ? conflicts : m.optionalConflicts()
                    );
                    nextMods.set(i, updated);
                    saveStateWithTimestampLocked(current, nextMods, current.configs(), current.optionalGroups(), current.extraItems());
                    return Optional.of(new UpdatedOptionalItem(updated, null));
                }
            }

            List<WorkspaceModels.WorkspaceExtraItem> nextExtras = new ArrayList<>(current.extraItems());
            for (int i = 0; i < nextExtras.size(); i++) {
                WorkspaceModels.WorkspaceExtraItem item = nextExtras.get(i);
                if (item.id().equals(itemId) && item.isOptional()) {
                    String safeWorld = null;
                    if (item.category() == WorkspaceModels.ExtraItemCategory.SAVES
                            && worldFolderName != null && !worldFolderName.isBlank()) {
                        safeWorld = new PathSafetyPolicy().validateSingleSaveFolderName(
                                PathSafetyPolicy.sanitizeWorldFolderName(worldFolderName)
                        );
                    }
                    WorkspaceModels.WorkspaceExtraItem updated = item.withOptionalSettings(
                            name != null ? name : item.displayName(),
                            defaultEnabled != null ? defaultEnabled : item.optionalDefaultEnabled(),
                            applyMode != null ? applyMode : item.optionalApplyMode(),
                            updateLegacyGroup ? cleanGroup : item.optionalGroupId(),
                            requires != null ? requires : item.optionalRequires(),
                            conflicts != null ? conflicts : item.optionalConflicts(),
                            safeWorld
                    );
                    nextExtras.set(i, updated);
                    saveStateWithTimestampLocked(current, current.mods(), current.configs(), current.optionalGroups(), nextExtras);
                    return Optional.of(new UpdatedOptionalItem(null, updated));
                }
            }
            return Optional.empty();
        }
    }

    public boolean deleteOptionalItem(String itemId, boolean moveModToRequired) throws IOException {
        synchronized (lock) {
            WorkspaceModels.WorkspaceState current = loadLocked();
            List<WorkspaceModels.WorkspaceMod> nextMods = new ArrayList<>(current.mods());
            for (int i = 0; i < nextMods.size(); i++) {
                WorkspaceModels.WorkspaceMod m = nextMods.get(i);
                if (m.id().equals(itemId) && m.isOptional()) {
                    if (moveModToRequired) {
                        nextMods.set(i, m.withOptionalSettings(
                                m.displayName(), false, false, ApplyMode.RESTART, null, List.of(), List.of()
                        ));
                    } else {
                        nextMods.remove(i);
                        if (m.assetRelPath() != null) {
                            AtomicFileOps.deleteQuietly(resolveAssetPath(m.assetRelPath()));
                        }
                    }
                    saveStateWithTimestampLocked(current, nextMods, current.configs(), current.optionalGroups(), current.extraItems());
                    return true;
                }
            }
            List<WorkspaceModels.WorkspaceExtraItem> nextExtras = new ArrayList<>(current.extraItems());
            for (int i = 0; i < nextExtras.size(); i++) {
                WorkspaceModels.WorkspaceExtraItem item = nextExtras.get(i);
                if (item.id().equals(itemId) && item.isOptional()) {
                    nextExtras.remove(i);
                    if (item.assetRelPath() != null) {
                        AtomicFileOps.deleteQuietly(resolveAssetPath(item.assetRelPath()));
                    }
                    saveStateWithTimestampLocked(current, current.mods(), current.configs(), current.optionalGroups(), nextExtras);
                    return true;
                }
            }
            return false;
        }
    }

    public int setCategoryDefaultEnabled(WorkspaceModels.ExtraItemCategory category, boolean defaultEnabled) throws IOException {
        synchronized (lock) {
            WorkspaceModels.WorkspaceState current = loadLocked();
            int updatedCount = 0;
            List<WorkspaceModels.WorkspaceMod> nextMods = new ArrayList<>(current.mods());
            List<WorkspaceModels.WorkspaceExtraItem> nextExtras = new ArrayList<>(current.extraItems());
            if (category == WorkspaceModels.ExtraItemCategory.MOD) {
                for (int i = 0; i < nextMods.size(); i++) {
                    WorkspaceModels.WorkspaceMod m = nextMods.get(i);
                    if (m.isOptional()) {
                        nextMods.set(i, m.withOptionalSettings(
                                m.displayName(), true, defaultEnabled, m.optionalApplyMode(),
                                m.optionalGroupId(), m.optionalRequires(), m.optionalConflicts()
                        ));
                        updatedCount++;
                    }
                }
            } else {
                for (int i = 0; i < nextExtras.size(); i++) {
                    WorkspaceModels.WorkspaceExtraItem item = nextExtras.get(i);
                    if (item.isOptional() && item.category() == category) {
                        nextExtras.set(i, item.withOptionalSettings(
                                item.displayName(), defaultEnabled, item.optionalApplyMode(),
                                item.optionalGroupId(), item.optionalRequires(), item.optionalConflicts(),
                                item.worldFolderName()
                        ));
                        updatedCount++;
                    }
                }
            }
            if (updatedCount > 0) {
                saveStateWithTimestampLocked(current, nextMods, current.configs(), current.optionalGroups(), nextExtras);
            }
            return updatedCount;
        }
    }

    public String storeBrandingImageFromFile(Path stagedImageFile, String rawFilename, String slot) throws IOException {
        String cleanName = sanitizeFilename(rawFilename);
        String lower = cleanName.toLowerCase(Locale.ROOT);
        if (!lower.endsWith(".png") && !lower.endsWith(".jpg") && !lower.endsWith(".jpeg") && !lower.endsWith(".webp")) {
            throw new IllegalArgumentException("Branding image must be .png, .jpg, .jpeg, or .webp");
        }
        assertRegularNonSymlinkBounded(stagedImageFile, MAX_LOGO_UPLOAD_BYTES, "Branding image");
        assertImageMagic(stagedImageFile, lower);

        String prefix = (slot != null && !slot.isBlank()) ? slot.trim().toLowerCase(Locale.ROOT) : "logo";
        String assetRel = "branding/" + prefix + "-" + UUID.randomUUID().toString().substring(0, 8) + "-" + cleanName;
        synchronized (lock) {
            Path dest = resolveAssetPath(assetRel);
            Files.createDirectories(dest.getParent());
            Files.copy(stagedImageFile, dest, StandardCopyOption.REPLACE_EXISTING);
            return assetRel;
        }
    }

    public String storeUpdaterModJarFromFile(Path stagedJarFile, String rawFilename) throws IOException {
        String cleanName = sanitizeFilename(rawFilename);
        if (!cleanName.toLowerCase(Locale.ROOT).endsWith(".jar")) {
            throw new IllegalArgumentException("Updater mod file must be a .jar");
        }
        assertRegularNonSymlinkBounded(stagedJarFile, MAX_UPDATER_MOD_UPLOAD_BYTES, "Updater Mod JAR");

        // Stage into a controlled private temporary file first so validation and immutable atomic publish
        // operate on the exact same verified bytes (no TOCTOU, no in-place overwrite of active assets).
        Files.createDirectories(stagingDir);
        Path controlledTemp = Files.createTempFile(stagingDir, "updater-mod-upload-", ".jar");
        boolean movedToDest = false;
        try {
            Files.copy(stagedJarFile, controlledTemp, StandardCopyOption.REPLACE_EXISTING);
            assertRegularNonSymlinkBounded(controlledTemp, MAX_UPDATER_MOD_UPLOAD_BYTES, "Updater Mod JAR");
            MrpackBootstrapAssembler.validateChiffonUpdaterJar(controlledTemp);
            String sha256 = HashUtil.sha256Hex(controlledTemp);
            String immutableFilename = sha256.substring(0, 12) + "-" + UUID.randomUUID().toString().substring(0, 8) + "-" + cleanName;
            String assetRel = "updater-mod/" + immutableFilename;

            synchronized (lock) {
                Path dest = resolveAssetPath(assetRel);
                Path updaterModDir = dest.getParent();
                Files.createDirectories(updaterModDir);

                long incomingSize = Files.size(controlledTemp);
                if (incomingSize > MAX_UPDATER_MOD_ASSETS_TOTAL_BYTES) {
                    throw new IllegalArgumentException("Updater Mod JAR exceeds total updater-mod asset budget");
                }

                // Publish atomically to a brand-new immutable path (never REPLACE_EXISTING on active file).
                AtomicFileOps.moveAtomicallyWithFallback(controlledTemp, dest);
                movedToDest = true;

                WorkspaceModels.WorkspaceState current = loadLocked();
                WorkspaceModels.WorkspaceSetup nextSetup = new WorkspaceModels.WorkspaceSetup(
                        current.setup().publicBaseUrl(),
                        current.setup().allowOfflineFallback(),
                        current.setup().modrinthMirrorHost(),
                        current.setup().modrinthRewriteDownloads(),
                        assetRel
                );
                WorkspaceModels.WorkspaceState stamped = new WorkspaceModels.WorkspaceState(
                        WorkspaceModels.CURRENT_SCHEMA_VERSION,
                        Instant.now(clock).toString(),
                        nextSetup,
                        current.pack(),
                        current.mods(),
                        current.configs(),
                        current.optionalGroups(),
                        current.extraItems(),
                        current.denseDirectories(),
                        current.ignores(),
                        current.branding(),
                        current.launcher(),
                        current.status(),
                        current.bundles()
                );
                saveLocked(stamped);

                // Clean up unreferenced historical JARs and enforce total asset directory budget.
                cleanupUnreferencedUpdaterModAssetsQuietly(updaterModDir, dest);
                return assetRel;
            }
        } finally {
            if (!movedToDest) {
                AtomicFileOps.deleteQuietly(controlledTemp);
            }
        }
    }

    private static void cleanupUnreferencedUpdaterModAssetsQuietly(Path updaterModDir, Path activeFile) {
        if (updaterModDir == null || !Files.isDirectory(updaterModDir, LinkOption.NOFOLLOW_LINKS)) {
            return;
        }
        Path normalizedActive = activeFile.toAbsolutePath().normalize();
        try (var stream = Files.list(updaterModDir)) {
            for (Path candidate : stream.toList()) {
                Path norm = candidate.toAbsolutePath().normalize();
                if (!norm.equals(normalizedActive) && Files.isRegularFile(norm, LinkOption.NOFOLLOW_LINKS)) {
                    AtomicFileOps.deleteQuietly(norm);
                }
            }
        } catch (IOException ignored) {
        }
    }

    public WorkspaceModels.WorkspaceState updateLauncherAndStatus(
            WorkspaceModels.WorkspaceLauncherConfig nextLauncher,
            WorkspaceModels.WorkspaceStatusConfig nextStatus
    ) throws IOException {
        return update(cur -> cur.withLauncherAndStatus(nextLauncher, nextStatus));
    }

    // ==================== Internal Helpers ====================

    private WorkspaceModels.WorkspaceState loadLocked() throws IOException {
        if (!Files.isRegularFile(workspaceFile, LinkOption.NOFOLLOW_LINKS)) {
            return WorkspaceModels.WorkspaceState.empty(Instant.now(clock).toString());
        }
        try {
            JsonValue.JsonObject root = StrictJsonParser.parseObject(Files.readAllBytes(workspaceFile));
            return WorkspaceModels.WorkspaceState.fromJson(root);
        } catch (JsonParseException | IllegalArgumentException e) {
            throw new IOException("Corrupt workspace.json: " + e.getMessage(), e);
        }
    }

    private void saveLocked(WorkspaceModels.WorkspaceState state) throws IOException {
        Files.createDirectories(workspaceDir);
        AtomicFileOps.writeAtomically(workspaceFile, JsonWriter.writePrettyBytes(state.toJson()));
    }

    private WorkspaceModels.WorkspaceState saveStateWithTimestampLocked(
            WorkspaceModels.WorkspaceState current,
            List<WorkspaceModels.WorkspaceMod> mods,
            List<WorkspaceModels.WorkspaceConfigEntry> configs,
            List<WorkspaceModels.WorkspaceOptionalGroup> groups,
            List<WorkspaceModels.WorkspaceExtraItem> extras
    ) throws IOException {
        WorkspaceModels.WorkspaceState stamped = new WorkspaceModels.WorkspaceState(
                WorkspaceModels.CURRENT_SCHEMA_VERSION,
                Instant.now(clock).toString(),
                current.setup(),
                current.pack(),
                mods,
                configs,
                groups,
                extras,
                current.denseDirectories(),
                current.ignores(),
                current.branding(),
                current.launcher(),
                current.status(),
                current.bundles()
        );
        saveLocked(stamped);
        return stamped;
    }

    public static void validateOptionalGroupGraph(List<WorkspaceModels.WorkspaceOptionalGroup> groups) {
        Map<String, WorkspaceModels.WorkspaceOptionalGroup> byId = new LinkedHashMap<>();
        for (WorkspaceModels.WorkspaceOptionalGroup g : groups) {
            validateGroupId(g.id());
            if (byId.put(g.id(), g) != null) {
                throw new IllegalArgumentException("Duplicate optional group id: " + g.id());
            }
        }
        for (WorkspaceModels.WorkspaceOptionalGroup g : groups) {
            Set<String> reqs = new LinkedHashSet<>();
            for (String r : g.requires()) {
                if (g.id().equals(r)) {
                    throw new IllegalArgumentException("Optional group '" + g.id() + "' must not require itself");
                }
                if (!byId.containsKey(r)) {
                    throw new IllegalArgumentException("Optional group '" + g.id() + "' requires unknown group '" + r + "'");
                }
                reqs.add(r);
            }
            for (String c : g.conflicts()) {
                if (g.id().equals(c)) {
                    throw new IllegalArgumentException("Optional group '" + g.id() + "' must not conflict with itself");
                }
                if (!byId.containsKey(c)) {
                    throw new IllegalArgumentException("Optional group '" + g.id() + "' conflicts with unknown group '" + c + "'");
                }
                if (reqs.contains(c)) {
                    throw new IllegalArgumentException("Optional group '" + g.id() + "' cannot both require and conflict with '" + c + "'");
                }
            }
        }
        Map<String, Integer> visitState = new LinkedHashMap<>();
        for (WorkspaceModels.WorkspaceOptionalGroup g : groups) {
            if (visitState.getOrDefault(g.id(), 0) == 0) {
                detectCycle(g.id(), byId, visitState);
            }
        }
    }

    private static void detectCycle(
            String id,
            Map<String, WorkspaceModels.WorkspaceOptionalGroup> byId,
            Map<String, Integer> state
    ) {
        state.put(id, 1);
        for (String req : byId.get(id).requires()) {
            int s = state.getOrDefault(req, 0);
            if (s == 1) {
                throw new IllegalArgumentException("Circular dependency detected in optional_groups involving '" + req + "'");
            }
            if (s == 0) {
                detectCycle(req, byId, state);
            }
        }
        state.put(id, 2);
    }

    private static void assertGroupExists(WorkspaceModels.WorkspaceState state, String groupId) {
        boolean found = state.optionalGroups().stream().anyMatch(g -> g.id().equals(groupId));
        if (!found) {
            throw new IllegalArgumentException("Optional group does not exist: " + groupId);
        }
    }

    public static void validateGroupId(String id) {
        if (id == null || !GROUP_ID_PATTERN.matcher(id.trim()).matches()) {
            throw new IllegalArgumentException("Invalid optional group id '" + id + "' (must match [A-Za-z0-9][A-Za-z0-9._-]{0,63})");
        }
    }

    public static String normalizeConfigPath(String rawPath) {
        if (rawPath == null || rawPath.isBlank()) {
            throw new IllegalArgumentException("Config path must not be blank");
        }
        String norm = GlobPathMatcher.normalizePath(rawPath);
        if (norm.contains(":") || hasTraversalSegment(norm)) {
            throw new IllegalArgumentException("Unsafe config path: " + rawPath);
        }
        if (!norm.toLowerCase(Locale.ROOT).startsWith("config/") && !norm.equalsIgnoreCase("options.txt")) {
            throw new IllegalArgumentException("Config path must reside under 'config/' (got '" + norm + "')");
        }
        return norm;
    }

    private static void assertNotHardSensitive(String relativePath) {
        String hit = SensitiveFilePolicy.checkHardBlockedSensitivePath(relativePath);
        if (hit != null) {
            throw new WorkspaceIgnoreRules.ForbiddenUnignoreException("Forbidden sensitive path: " + hit);
        }
    }

    private static boolean hasTraversalSegment(String normalizedSlashPath) {
        if (normalizedSlashPath == null || normalizedSlashPath.isEmpty()) {
            return false;
        }
        for (String seg : normalizedSlashPath.split("/", -1)) {
            if (".".equals(seg) || "..".equals(seg)) {
                return true;
            }
        }
        return false;
    }

    private static void assertUniqueOptionalTargetPath(
            WorkspaceModels.WorkspaceState state,
            String candidateTargetRelPath,
            String excludeItemId
    ) {
        if (candidateTargetRelPath == null || candidateTargetRelPath.isBlank()) {
            return;
        }
        String candidateLower = candidateTargetRelPath.trim().toLowerCase(Locale.ROOT);
        for (WorkspaceModels.WorkspaceMod m : state.mods()) {
            if (excludeItemId != null && excludeItemId.equals(m.id())) {
                continue;
            }
            if (("mods/" + m.filename()).toLowerCase(Locale.ROOT).equals(candidateLower)) {
                throw new IllegalArgumentException("An item targeting '" + candidateTargetRelPath + "' already exists in workspace");
            }
        }
        for (WorkspaceModels.WorkspaceExtraItem item : state.extraItems()) {
            if (excludeItemId != null && excludeItemId.equals(item.id())) {
                continue;
            }
            if (item.targetRelPath() != null && item.targetRelPath().toLowerCase(Locale.ROOT).equals(candidateLower)) {
                throw new IllegalArgumentException("An item targeting '" + candidateTargetRelPath + "' already exists in workspace");
            }
        }
    }

    private static int findModIndexByFilenameIgnoreCase(List<WorkspaceModels.WorkspaceMod> mods, String filename) {
        String targetLower = filename.toLowerCase(Locale.ROOT);
        for (int i = 0; i < mods.size(); i++) {
            if (mods.get(i).filename().toLowerCase(Locale.ROOT).equals(targetLower)) {
                return i;
            }
        }
        return -1;
    }

    private static int findExtraIndexByTargetIgnoreCase(List<WorkspaceModels.WorkspaceExtraItem> extras, String targetRelPath) {
        String targetLower = targetRelPath.toLowerCase(Locale.ROOT);
        for (int i = 0; i < extras.size(); i++) {
            String existing = extras.get(i).targetRelPath();
            if (existing != null && existing.toLowerCase(Locale.ROOT).equals(targetLower)) {
                return i;
            }
        }
        return -1;
    }

    public static String sanitizeFilename(String raw) {
        if (raw == null || raw.isBlank()) {
            throw new IllegalArgumentException("Filename is required");
        }
        String name = Normalizer.normalize(raw.trim(), Normalizer.Form.NFC);
        if (name.length() > 128) {
            throw new IllegalArgumentException("Filename exceeds 128 characters");
        }
        if (name.contains("/") || name.contains("\\") || ".".equals(name) || "..".equals(name)
                || name.endsWith(".") || name.endsWith(" ")) {
            throw new IllegalArgumentException("Illegal filename: " + name);
        }
        for (int i = 0; i < name.length(); i++) {
            char c = name.charAt(i);
            if (c < 0x20 || c == 0x7F || c == '<' || c == '>' || c == ':' || c == '"'
                    || c == '|' || c == '?' || c == '*') {
                throw new IllegalArgumentException("Filename contains illegal character");
            }
        }
        int dot = name.indexOf('.');
        String stem = (dot >= 0 ? name.substring(0, dot) : name).toUpperCase(Locale.ROOT);
        if (WINDOWS_RESERVED_NAMES.contains(stem)) {
            throw new IllegalArgumentException("Filename uses reserved Windows device name: " + name);
        }
        return name;
    }

    public static void assertRegularNonSymlinkBounded(Path file, long maxBytes, String label) throws IOException {
        if (file == null || Files.isSymbolicLink(file) || !Files.isRegularFile(file, LinkOption.NOFOLLOW_LINKS)) {
            throw new IllegalArgumentException(label + " does not exist or is a symbolic link");
        }
        long size = Files.size(file);
        if (size <= 0L) {
            throw new IllegalArgumentException(label + " must not be empty");
        }
        if (size > maxBytes) {
            throw new IllegalArgumentException(label + " exceeds maximum allowed size (" + maxBytes + " bytes)");
        }
    }

    public static void assertZipMagic(Path file, String label) throws IOException {
        byte[] header = new byte[4];
        int n;
        try (InputStream in = Files.newInputStream(file)) {
            n = in.readNBytes(header, 0, 4);
        }
        boolean ok = n >= 4
                && header[0] == 0x50 && header[1] == 0x4B
                && ((header[2] == 0x03 && header[3] == 0x04) || (header[2] == 0x05 && header[3] == 0x06));
        if (!ok) {
            throw new IllegalArgumentException("File '" + label + "' does not have a valid ZIP/JAR header");
        }
    }

    private static void assertImageMagic(Path file, String lowerFilename) throws IOException {
        byte[] hdr = new byte[12];
        int n;
        try (InputStream in = Files.newInputStream(file)) {
            n = in.readNBytes(hdr, 0, 12);
        }
        if (lowerFilename.endsWith(".png")) {
            boolean png = n >= 8 && (hdr[0] & 0xFF) == 0x89 && hdr[1] == 0x50 && hdr[2] == 0x4E && hdr[3] == 0x47;
            if (!png) throw new IllegalArgumentException("Invalid PNG header");
        } else if (lowerFilename.endsWith(".jpg") || lowerFilename.endsWith(".jpeg")) {
            boolean jpg = n >= 3 && (hdr[0] & 0xFF) == 0xFF && (hdr[1] & 0xFF) == 0xD8 && (hdr[2] & 0xFF) == 0xFF;
            if (!jpg) throw new IllegalArgumentException("Invalid JPEG header");
        } else if (lowerFilename.endsWith(".webp")) {
            boolean webp = n >= 12 && hdr[0] == 'R' && hdr[1] == 'I' && hdr[2] == 'F' && hdr[3] == 'F'
                    && hdr[8] == 'W' && hdr[9] == 'E' && hdr[10] == 'B' && hdr[11] == 'P';
            if (!webp) throw new IllegalArgumentException("Invalid WebP header");
        }
    }

    private static String stripJarExtension(String filename) {
        String lower = filename.toLowerCase(Locale.ROOT);
        if (lower.endsWith(".jar")) {
            return filename.substring(0, filename.length() - 4).toLowerCase(Locale.ROOT);
        }
        return lower;
    }
}
