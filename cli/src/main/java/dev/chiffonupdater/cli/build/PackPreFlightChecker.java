package dev.chiffonupdater.cli.build;

import dev.chiffonupdater.cli.CliException;
import dev.chiffonupdater.core.crypto.HashAlgorithm;
import dev.chiffonupdater.core.crypto.HashUtil;
import dev.chiffonupdater.core.manifest.PackTomlIndexInfo;
import dev.chiffonupdater.core.manifest.PackTomlParser;
import dev.chiffonupdater.core.manifest.SignatureChainException;
import dev.chiffonupdater.core.packwiz.IndexFileEntry;
import dev.chiffonupdater.core.packwiz.IndexToml;
import dev.chiffonupdater.core.packwiz.IndexTomlParser;
import dev.chiffonupdater.core.packwiz.PackwizParseException;
import dev.chiffonupdater.core.packwiz.PwTomlMeta;
import dev.chiffonupdater.core.packwiz.PwTomlParser;
import dev.chiffonupdater.core.security.PathSafetyPolicy;
import dev.chiffonupdater.core.security.SecurityPolicyException;

import java.io.IOException;
import java.nio.file.FileVisitResult;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.Path;
import java.nio.file.SimpleFileVisitor;
import java.nio.file.attribute.BasicFileAttributes;
import java.text.Normalizer;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Objects;
import java.util.Set;
import java.util.zip.ZipEntry;
import java.util.zip.ZipInputStream;

/**
 * Pre-flight static analyzer for {@code chiffon-updater-cli build} covering:
 * <ul>
 *   <li>Hardcoded sensitive file &amp; symlink leak guard ({@link SensitiveFileGuard})</li>
 *   <li>Dual-target (Plan B) 5-tier classification via {@link BuildRulesConfig} &amp; {@code .packwizignore}</li>
 *   <li>{@code server-mods/} local server JAR discovery mapped to {@code mods/<filename>}</li>
 *   <li>FR-7.2: Case-insensitive duplicate path &amp; directory segment collision detection (A15)</li>
 *   <li>FR-7.3: Relative path &le; 160 chars &amp; total resolved path &le; 220 chars (A15)</li>
 *   <li>FR-7.4: Windows reserved device names, illegal characters, symlinks, allowed directories, executables (A15)</li>
 *   <li>Disk existence &amp; declared hash consistency verification</li>
 *   <li>FR-9.9: Largest single file size measurement</li>
 * </ul>
 */
public final class PackPreFlightChecker {
    public record CheckedEntry(
            IndexFileEntry indexEntry,
            Path sourceDiskPath,
            String clientTargetPath,
            String serverTargetPath,
            String sha256,
            long byteSize,
            PwTomlMeta pwMeta,
            BuildRulesConfig.TargetClassification classification,
            String classificationReason
    ) {
    }

    public record ExcludedItem(
            String relativePath,
            String reason
    ) {
    }

    public record PreFlightReport(
            PackTomlIndexInfo packToml,
            BuildRulesConfig buildRules,
            List<CheckedEntry> entries,
            List<ExcludedItem> excludedItems,
            int bothCount,
            int clientOnlyCount,
            int serverOnlyCount,
            int excludedCount,
            String largestFilePath,
            long largestFileBytes
    ) {
    }

    /**
     * Strict build-time relative path length cap (P1-8): guarantees modpack entries remain compact
     * even when players install instances in deep OneDrive / PCL2 / Chinese directory paths on Windows.
     */
    public static final int BUILD_MAX_RELATIVE_LENGTH = 140;

    private final PathSafetyPolicy pathPolicy;

    public PackPreFlightChecker() {
        this(new PathSafetyPolicy(
                PathSafetyPolicy.DEFAULT_ALLOWED_DIRECTORIES,
                BUILD_MAX_RELATIVE_LENGTH,
                PathSafetyPolicy.WINDOWS_MAX_TOTAL_LENGTH
        ));
    }

    public PackPreFlightChecker(PathSafetyPolicy pathPolicy) {
        this.pathPolicy = Objects.requireNonNull(pathPolicy, "pathPolicy");
    }

    public PreFlightReport check(
            Path packDir,
            Path assumedInstanceRoot,
            boolean rehash
    ) throws IOException {
        Objects.requireNonNull(packDir, "packDir");
        Path normalizedPackDir = packDir.toAbsolutePath().normalize();
        if (!Files.isDirectory(normalizedPackDir)) {
            throw CliException.failure("Pack directory does not exist or is not a directory: " + normalizedPackDir);
        }

        // 1. Tier 1: Hardcoded sensitive file & symlink leak guard across the entire pack directory FIRST
        SensitiveFileGuard.assertNoSensitiveFiles(normalizedPackDir, List.of());

        // 2. Load optional .chiffon-build.json + .packwizignore (never packaged, never uploaded)
        BuildRulesConfig rules = BuildRulesConfig.loadForPack(normalizedPackDir);

        // 3. Parse pack.toml and locate index.toml
        Path packTomlPath = normalizedPackDir.resolve("pack.toml");
        if (!Files.isRegularFile(packTomlPath, LinkOption.NOFOLLOW_LINKS)) {
            throw CliException.failure("Missing required pack.toml in pack directory: " + packTomlPath);
        }
        PackTomlIndexInfo packInfo;
        try {
            packInfo = PackTomlParser.parse(Files.readAllBytes(packTomlPath));
        } catch (SignatureChainException e) {
            throw CliException.failure("Failed to parse pack.toml: " + e.getMessage(), e);
        }

        String normalizedIndexRel;
        try {
            normalizedIndexRel = pathPolicy.validateManifestRelativePath(packInfo.file());
        } catch (SecurityPolicyException e) {
            throw CliException.failure("Unsafe index.file in pack.toml '" + packInfo.file() + "': " + e.getMessage(), e);
        }

        Path indexPath = normalizedPackDir.resolve(normalizedIndexRel);
        if (!Files.isRegularFile(indexPath, LinkOption.NOFOLLOW_LINKS)) {
            throw CliException.failure("Referenced index file does not exist: " + indexPath);
        }

        byte[] indexRawBytes = Files.readAllBytes(indexPath);

        // Parse index.toml via core's IndexTomlParser (enforces PathSafetyPolicy on file/alias/extract-dir)
        IndexToml indexToml;
        try {
            indexToml = IndexTomlParser.parse(indexRawBytes, pathPolicy);
        } catch (PackwizParseException e) {
            throw CliException.failure("Pre-flight index.toml check failed (A15 / path policy): " + e.getMessage(), e);
        }

        // Check manifest paths against sensitive file rules too (defense in depth)
        List<String> manifestPaths = new ArrayList<>();
        for (IndexFileEntry entry : indexToml.files()) {
            manifestPaths.add(entry.file());
            if (entry.alias() != null) {
                manifestPaths.add(entry.alias());
            }
        }
        SensitiveFileGuard.assertNoSensitiveFiles(normalizedPackDir, manifestPaths);

        List<String> violations = new ArrayList<>();
        List<ExcludedItem> excludedItems = new ArrayList<>();
        Set<String> recordedExcludedLower = new LinkedHashSet<>();

        // 4. Scan subdirectories on disk for case-insensitive duplicates / invalid names (skipping excluded paths)
        scanDiskSubdirectories(normalizedPackDir, assumedInstanceRoot, rules, excludedItems, recordedExcludedLower, violations);

        // 4b. Validate optional mcef_runtime contract integrity (allowed_hosts, target_dir, checksum_file, required_files, group)
        validateMcefRuntimeRules(normalizedPackDir, rules, violations);

        // 5. Validate & classify every entry in index.toml
        Map<String, String> seenSourceLower = new LinkedHashMap<>();
        Map<String, String> seenClientTargetLower = new LinkedHashMap<>();
        Map<String, String> seenServerTargetLower = new LinkedHashMap<>();
        Map<String, String> seenClientDirLower = new LinkedHashMap<>();
        Map<String, String> seenServerDirLower = new LinkedHashMap<>();
        List<CheckedEntry> checkedEntries = new ArrayList<>(indexToml.files().size());

        int bothCount = 0;
        int clientOnlyCount = 0;
        int serverOnlyCount = 0;
        String largestFilePath = null;
        long largestFileBytes = 0L;

        String serverModsPrefix = rules.serverModsDir().map(d -> d + "/").orElse(null);

        for (IndexFileEntry entry : indexToml.files()) {
            String sourceRel = Normalizer.normalize(entry.file(), Normalizer.Form.NFC);
            recordCaseCheck(sourceRel, seenSourceLower, seenClientDirLower, "index entry", violations);

            Path sourceDiskPath = normalizedPackDir.resolve(sourceRel).normalize();
            if (!sourceDiskPath.startsWith(normalizedPackDir)) {
                violations.add("Path traversal escaped pack directory: " + sourceRel);
                continue;
            }
            if (Files.isSymbolicLink(sourceDiskPath)) {
                violations.add("Symbolic link forbidden in pack: " + sourceRel);
                continue;
            }
            if (!Files.isRegularFile(sourceDiskPath, LinkOption.NOFOLLOW_LINKS)) {
                violations.add("Tracked file missing on disk: " + sourceRel);
                continue;
            }

            long size = Files.size(sourceDiskPath);
            String sha256 = HashUtil.sha256Hex(sourceDiskPath);

            if (!rehash) {
                String actualDeclaredAlgoHash = switch (entry.hashFormat()) {
                    case SHA256 -> sha256;
                    case SHA512 -> HashUtil.sha512Hex(sourceDiskPath);
                };
                if (!HashUtil.constantTimeEqualsHex(entry.hash(), actualDeclaredAlgoHash)) {
                    violations.add("Hash mismatch for '" + sourceRel + "' (declared "
                            + entry.hashFormat().packwizName() + "=" + entry.hash()
                            + ", disk=" + actualDeclaredAlgoHash + "; run packwiz refresh or pass --rehash)");
                }
            }

            if (entry.metafile()) {
                byte[] pwBytes = Files.readAllBytes(sourceDiskPath);
                PwTomlMeta meta;
                try {
                    meta = PwTomlParser.parse(pwBytes, sourceRel);
                } catch (PackwizParseException e) {
                    violations.add("Invalid .pw.toml '" + sourceRel + "': " + e.getMessage());
                    continue;
                }

                String resolvedTarget = resolveMetaTargetPath(entry, meta);
                BuildRulesConfig.ClassificationResult cls = rules.classify(sourceRel, resolvedTarget, meta.side());
                if (cls.classification() == BuildRulesConfig.TargetClassification.EXCLUDED) {
                    addExcludedUnique(sourceRel, cls.reason(), excludedItems, recordedExcludedLower);
                    continue;
                }

                // Validate versioned metafile remote path (<= 160 chars & valid segments)
                String versionedMetaRel = versionedMetafilePath(sourceRel, sha256);
                validateRemoteManifestPath(versionedMetaRel, violations);

                String clientTarget = null;
                String serverTarget = null;
                if (cls.classification().includeInClient()) {
                    clientTarget = resolvedTarget;
                    validateLengthAndPath(clientTarget, normalizedPackDir, assumedInstanceRoot, true, violations);
                    recordCaseCheck(clientTarget, seenClientTargetLower, seenClientDirLower, "client target (.pw.toml)", violations);
                }
                if (cls.classification().includeInServer()) {
                    serverTarget = resolvedTarget;
                    if (!Objects.equals(serverTarget, clientTarget)) {
                        validateLengthAndPath(serverTarget, normalizedPackDir, assumedInstanceRoot, true, violations);
                    }
                    recordCaseCheck(serverTarget, seenServerTargetLower, seenServerDirLower, "server target (.pw.toml)", violations);
                }

                if (size > largestFileBytes) {
                    largestFileBytes = size;
                    largestFilePath = sourceRel;
                }
                switch (cls.classification()) {
                    case BOTH -> bothCount++;
                    case CLIENT_ONLY -> clientOnlyCount++;
                    case SERVER_ONLY -> serverOnlyCount++;
                    case EXCLUDED -> {}
                }
                checkedEntries.add(new CheckedEntry(
                        entry, sourceDiskPath, clientTarget, serverTarget, sha256, size, meta,
                        cls.classification(), cls.reason()
                ));
            } else {
                String defaultTarget = Normalizer.normalize(entry.effectiveLocalRelativePath(), Normalizer.Form.NFC);
                // If an index.toml entry comes from server-mods/, map its server target to mods/<filename>
                String mappedServerTarget = mapServerModsTarget(sourceRel, defaultTarget, serverModsPrefix);

                BuildRulesConfig.ClassificationResult cls = rules.classify(sourceRel, defaultTarget, null);
                if (cls.classification() == BuildRulesConfig.TargetClassification.EXCLUDED) {
                    addExcludedUnique(sourceRel, cls.reason(), excludedItems, recordedExcludedLower);
                    continue;
                }

                String clientTarget = null;
                String serverTarget = null;
                if (entry.extract()) {
                    String effectiveExtractDir = resolveEffectiveExtractDir(entry, defaultTarget, violations);
                    if (cls.classification().includeInClient()) {
                        clientTarget = defaultTarget;
                        validateLengthAndPath(clientTarget, normalizedPackDir, assumedInstanceRoot, false, violations);
                        recordCaseCheck(clientTarget, seenClientTargetLower, seenClientDirLower, "client target (archive)", violations);
                    }
                    if (cls.classification().includeInServer()) {
                        serverTarget = mappedServerTarget;
                        if (!Objects.equals(serverTarget, clientTarget)) {
                            validateLengthAndPath(serverTarget, normalizedPackDir, assumedInstanceRoot, false, violations);
                        }
                        recordCaseCheck(serverTarget, seenServerTargetLower, seenServerDirLower, "server target (archive)", violations);
                    }
                    if (effectiveExtractDir != null) {
                        validateExtractDirectoryAndArchiveEntries(
                                sourceDiskPath,
                                sourceRel,
                                effectiveExtractDir,
                                normalizedPackDir,
                                assumedInstanceRoot,
                                violations
                        );
                    }
                } else {
                    if (cls.classification().includeInClient()) {
                        clientTarget = defaultTarget;
                        validateLengthAndPath(clientTarget, normalizedPackDir, assumedInstanceRoot, true, violations);
                        recordCaseCheck(clientTarget, seenClientTargetLower, seenClientDirLower, "client target", violations);
                    }
                    if (cls.classification().includeInServer()) {
                        serverTarget = mappedServerTarget;
                        if (!Objects.equals(serverTarget, clientTarget)) {
                            validateLengthAndPath(serverTarget, normalizedPackDir, assumedInstanceRoot, true, violations);
                        }
                        recordCaseCheck(serverTarget, seenServerTargetLower, seenServerDirLower, "server target", violations);
                    }
                }

                // Validate content-addressed remote path: files/<sha256前16>/<原名> (<= 160 chars)
                String contentAddressedRel = contentAddressedPath(sourceRel, sha256);
                validateRemoteManifestPath(contentAddressedRel, violations);

                if (size > largestFileBytes) {
                    largestFileBytes = size;
                    largestFilePath = sourceRel;
                }
                switch (cls.classification()) {
                    case BOTH -> bothCount++;
                    case CLIENT_ONLY -> clientOnlyCount++;
                    case SERVER_ONLY -> serverOnlyCount++;
                    case EXCLUDED -> {}
                }
                checkedEntries.add(new CheckedEntry(
                        entry, sourceDiskPath, clientTarget, serverTarget, sha256, size, null,
                        cls.classification(), cls.reason()
                ));
            }
        }

        // 6. Discover additional local server-only mods under <server_mods_dir>/ not already in index.toml
        if (rules.serverModsDir().isPresent()) {
            Path serverModsPath = normalizedPackDir.resolve(rules.serverModsDir().get()).normalize();
            if (Files.isDirectory(serverModsPath, LinkOption.NOFOLLOW_LINKS)) {
                List<Path> discoveredServerMods = new ArrayList<>();
                Files.walkFileTree(serverModsPath, new SimpleFileVisitor<>() {
                    @Override
                    public FileVisitResult visitFile(Path file, BasicFileAttributes attrs) {
                        discoveredServerMods.add(file);
                        return FileVisitResult.CONTINUE;
                    }
                });
                discoveredServerMods.sort(Comparator.comparing(p -> toForwardSlashRelative(normalizedPackDir, p)));

                for (Path modFile : discoveredServerMods) {
                    String sourceRel = Normalizer.normalize(toForwardSlashRelative(normalizedPackDir, modFile), Normalizer.Form.NFC);
                    if (seenSourceLower.containsKey(sourceRel.toLowerCase(Locale.ROOT))) {
                        continue; // Already tracked in index.toml
                    }
                    if (Files.isSymbolicLink(modFile)) {
                        violations.add("Symbolic link forbidden in server_mods_dir: " + sourceRel);
                        continue;
                    }
                    if (!Files.isRegularFile(modFile, LinkOption.NOFOLLOW_LINKS)) {
                        continue;
                    }

                    String fileName = modFile.getFileName().toString();
                    String mappedTarget = Normalizer.normalize("mods/" + fileName, Normalizer.Form.NFC);
                    BuildRulesConfig.ClassificationResult cls = rules.classify(sourceRel, mappedTarget, null);
                    if (cls.classification() == BuildRulesConfig.TargetClassification.EXCLUDED) {
                        addExcludedUnique(sourceRel, cls.reason(), excludedItems, recordedExcludedLower);
                        continue;
                    }
                    if (cls.classification() != BuildRulesConfig.TargetClassification.SERVER_ONLY) {
                        // Files inside server_mods_dir are strictly server-only
                        cls = new BuildRulesConfig.ClassificationResult(
                                BuildRulesConfig.TargetClassification.SERVER_ONLY,
                                "server_mods_dir(" + rules.serverModsDir().get() + ")"
                        );
                    }

                    long size = Files.size(modFile);
                    String sha256 = HashUtil.sha256Hex(modFile);

                    validateLengthAndPath(mappedTarget, normalizedPackDir, assumedInstanceRoot, true, violations);
                    recordCaseCheck(mappedTarget, seenServerTargetLower, seenServerDirLower, "server-mods target", violations);

                    String contentAddressedRel = contentAddressedPath(sourceRel, sha256);
                    validateRemoteManifestPath(contentAddressedRel, violations);

                    if (size > largestFileBytes) {
                        largestFileBytes = size;
                        largestFilePath = sourceRel;
                    }

                    IndexFileEntry synthetic = new IndexFileEntry(
                            sourceRel,
                            HashAlgorithm.SHA256,
                            sha256,
                            false,
                            false,
                            mappedTarget,
                            false,
                            null,
                            size
                    );
                    serverOnlyCount++;
                    checkedEntries.add(new CheckedEntry(
                            synthetic,
                            modFile,
                            null,
                            mappedTarget,
                            sha256,
                            size,
                            null,
                            BuildRulesConfig.TargetClassification.SERVER_ONLY,
                            cls.reason()
                    ));
                }
            }
        }

        if (!violations.isEmpty()) {
            List<String> uniqueViolations = new ArrayList<>(new LinkedHashSet<>(violations));
            StringBuilder sb = new StringBuilder();
            sb.append("Pre-flight build checks failed with ").append(uniqueViolations.size()).append(" violation(s):\n");
            for (String v : uniqueViolations) {
                sb.append("  - ").append(v).append('\n');
            }
            throw CliException.failure(sb.toString());
        }

        return new PreFlightReport(
                packInfo,
                rules,
                List.copyOf(checkedEntries),
                List.copyOf(excludedItems),
                bothCount,
                clientOnlyCount,
                serverOnlyCount,
                excludedItems.size(),
                largestFilePath,
                largestFileBytes
        );
    }

    private void validateMcefRuntimeRules(Path normalizedPackDir, BuildRulesConfig rules, List<String> violations) {
        if (rules.mcefRuntime().isEmpty()) {
            return;
        }
        Set<String> declaredGroupIds = new LinkedHashSet<>();
        for (BuildRulesConfig.BuildOptionalGroupRule g : rules.optionalGroups()) {
            declaredGroupIds.add(g.id());
        }
        dev.chiffonupdater.core.security.HostPolicy configHostPolicy = tryLoadPackAllowedHostsPolicy(normalizedPackDir);
        for (Map.Entry<String, dev.chiffonupdater.core.manifest.McefRuntimeArtifact> entry : rules.mcefRuntime().entrySet()) {
            String prefix = "mcef_runtime." + entry.getKey();
            dev.chiffonupdater.core.manifest.McefRuntimeArtifact art = entry.getValue();
            try {
                pathPolicy.validateMcefLibraryPath(art.targetDir());
            } catch (SecurityPolicyException e) {
                violations.add(prefix + ".target_dir rejected: " + e.getMessage());
            }
            if (art.checksumFile().isPresent()) {
                try {
                    pathPolicy.validateMcefLibraryPath(art.checksumFile().get());
                } catch (SecurityPolicyException e) {
                    violations.add(prefix + ".checksum_file rejected: " + e.getMessage());
                }
            }
            if (art.requiredFiles().isEmpty()) {
                violations.add(prefix + ".required_files must not be empty");
            }
            if (art.group().isPresent() && !declaredGroupIds.contains(art.group().get())) {
                violations.add(prefix + ".group references unknown optional_groups[].id '" + art.group().get() + "'");
            }
            if (configHostPolicy != null) {
                try {
                    configHostPolicy.validateAllowedUrl(art.url().toASCIIString());
                } catch (SecurityPolicyException e) {
                    violations.add(prefix + ".url not allowed by config/chiffon-updater.json allowed_hosts: " + e.getMessage());
                }
                if (art.fallbackMirror().isPresent()) {
                    try {
                        configHostPolicy.validateAllowedUrl(art.fallbackMirror().get().toASCIIString());
                    } catch (SecurityPolicyException e) {
                        violations.add(prefix + ".fallback_mirror not allowed by config/chiffon-updater.json allowed_hosts: " + e.getMessage());
                    }
                }
            }
        }
    }

    static dev.chiffonupdater.core.security.HostPolicy tryLoadPackAllowedHostsPolicy(Path packDir) {
        Path cfgPath = packDir.resolve("config").resolve("chiffon-updater.json");
        if (!Files.isRegularFile(cfgPath, LinkOption.NOFOLLOW_LINKS)) {
            return null;
        }
        try {
            byte[] raw = Files.readAllBytes(cfgPath);
            dev.chiffonupdater.core.json.JsonValue.JsonObject obj =
                    dev.chiffonupdater.core.json.StrictJsonParser.parseObject(raw);
            dev.chiffonupdater.core.json.JsonValue hostsVal = obj.get("allowed_hosts");
            if (hostsVal instanceof dev.chiffonupdater.core.json.JsonValue.JsonArray arr && !arr.isEmpty()) {
                Set<String> hosts = new LinkedHashSet<>();
                for (int i = 0; i < arr.size(); i++) {
                    if (arr.get(i) instanceof dev.chiffonupdater.core.json.JsonValue.JsonString s && !s.value().isBlank()) {
                        hosts.add(s.value().trim());
                    }
                }
                if (!hosts.isEmpty()) {
                    return new dev.chiffonupdater.core.security.HostPolicy(hosts);
                }
            }
        } catch (IOException | dev.chiffonupdater.core.json.JsonParseException | SecurityPolicyException ignored) {
            return null;
        }
        return null;
    }

    public static String contentAddressedPath(String sourceRelativePath, String sha256Hex) {
        int lastSlash = sourceRelativePath.lastIndexOf('/');
        String originalName = lastSlash >= 0 ? sourceRelativePath.substring(lastSlash + 1) : sourceRelativePath;
        return "files/" + sha256Hex.substring(0, 16) + "/" + originalName;
    }

    public static String versionedMetafilePath(String sourceRelativePath, String sha256Hex) {
        String hash8 = sha256Hex.substring(0, 8);
        String suffix = ".pw.toml";
        if (sourceRelativePath.toLowerCase(Locale.ROOT).endsWith(suffix)) {
            String stem = sourceRelativePath.substring(0, sourceRelativePath.length() - suffix.length());
            if (stem.endsWith("-" + hash8)) {
                return sourceRelativePath;
            }
            return stem + "-" + hash8 + suffix;
        }
        int dot = sourceRelativePath.lastIndexOf('.');
        if (dot > sourceRelativePath.lastIndexOf('/')) {
            return sourceRelativePath.substring(0, dot) + "-" + hash8 + sourceRelativePath.substring(dot);
        }
        return sourceRelativePath + "-" + hash8;
    }

    private static String mapServerModsTarget(String sourceRel, String defaultTarget, String serverModsPrefix) {
        if (serverModsPrefix == null) {
            return defaultTarget;
        }
        String normSource = BuildGlobMatcher.normalizePath(sourceRel);
        if (normSource.toLowerCase(Locale.ROOT).startsWith(serverModsPrefix.toLowerCase(Locale.ROOT))) {
            int lastSlash = normSource.lastIndexOf('/');
            String fileName = lastSlash >= 0 ? normSource.substring(lastSlash + 1) : normSource;
            return Normalizer.normalize("mods/" + fileName, Normalizer.Form.NFC);
        }
        return defaultTarget;
    }

    private static void addExcludedUnique(
            String relPath,
            String reason,
            List<ExcludedItem> excludedItems,
            Set<String> recordedExcludedLower
    ) {
        if (recordedExcludedLower.add(relPath.toLowerCase(Locale.ROOT))) {
            excludedItems.add(new ExcludedItem(relPath, reason));
        }
    }

    private void scanDiskSubdirectories(
            Path packDir,
            Path assumedInstanceRoot,
            BuildRulesConfig rules,
            List<ExcludedItem> excludedItems,
            Set<String> recordedExcludedLower,
            List<String> violations
    ) throws IOException {
        Map<String, String> diskPathsLower = new LinkedHashMap<>();
        Map<String, String> diskDirsLower = new LinkedHashMap<>();

        Files.walkFileTree(packDir, new SimpleFileVisitor<>() {
            @Override
            public FileVisitResult preVisitDirectory(Path dir, BasicFileAttributes attrs) {
                if (dir.equals(packDir)) {
                    return FileVisitResult.CONTINUE;
                }
                String name = dir.getFileName().toString();
                if (".git".equalsIgnoreCase(name) || "chiffon-updater".equalsIgnoreCase(name)) {
                    return FileVisitResult.SKIP_SUBTREE;
                }
                String rel = toForwardSlashRelative(packDir, dir);
                String nfc = Normalizer.normalize(rel, Normalizer.Form.NFC);
                if (rules.isExcluded(nfc)) {
                    addExcludedUnique(nfc + "/", "exclude_dir", excludedItems, recordedExcludedLower);
                    return FileVisitResult.SKIP_SUBTREE;
                }
                String lower = nfc.toLowerCase(Locale.ROOT);
                String existing = diskDirsLower.putIfAbsent(lower, nfc);
                if (existing != null && !existing.equals(nfc)) {
                    violations.add("Case-insensitive directory collision on disk (FR-7.2): '" + existing + "' vs '" + nfc + "'");
                }
                return FileVisitResult.CONTINUE;
            }

            @Override
            public FileVisitResult visitFile(Path file, BasicFileAttributes attrs) {
                String rel = toForwardSlashRelative(packDir, file);
                String nfc = Normalizer.normalize(rel, Normalizer.Form.NFC);
                if (rules.isExcluded(nfc)) {
                    addExcludedUnique(nfc, "exclude_file", excludedItems, recordedExcludedLower);
                    return FileVisitResult.CONTINUE;
                }
                Path parent = file.getParent();
                if (parent != null && parent.equals(packDir)) {
                    // Root metadata files (pack.toml, index.toml, .packwizignore, etc.) are not managed client files
                    return FileVisitResult.CONTINUE;
                }
                String lower = nfc.toLowerCase(Locale.ROOT);
                String existing = diskPathsLower.putIfAbsent(lower, nfc);
                if (existing != null && !existing.equals(nfc)) {
                    violations.add("Case-insensitive duplicate file on disk (FR-7.2): '" + existing + "' vs '" + nfc + "'");
                }
                // Check disk path lengths and characters for all non-excluded files in pack subdirectories
                validateLengthAndPath(nfc, packDir, assumedInstanceRoot, false, violations);
                return FileVisitResult.CONTINUE;
            }
        });
    }

    private void validateRemoteManifestPath(String rawRelPath, List<String> violations) {
        try {
            pathPolicy.validateManifestRelativePath(rawRelPath);
        } catch (SecurityPolicyException e) {
            violations.add("Remote path '" + rawRelPath + "': " + e.getMessage());
        }
    }

    private void validateLengthAndPath(
            String rawRelPath,
            Path packDir,
            Path assumedInstanceRoot,
            boolean requireManagedDir,
            List<String> violations
    ) {
        try {
            if (requireManagedDir) {
                pathPolicy.resolveManagedFile(packDir, rawRelPath);
                if (assumedInstanceRoot != null) {
                    pathPolicy.resolveManagedFile(assumedInstanceRoot, rawRelPath);
                }
            } else {
                String normalized = pathPolicy.validateManifestRelativePath(rawRelPath);
                Path resolvedInPack = packDir.resolve(normalized).normalize();
                if (resolvedInPack.toString().length() > PathSafetyPolicy.DEFAULT_MAX_TOTAL_LENGTH) {
                    violations.add("Total path length " + resolvedInPack.toString().length()
                            + " exceeds " + PathSafetyPolicy.DEFAULT_MAX_TOTAL_LENGTH + " chars: " + rawRelPath);
                }
                if (assumedInstanceRoot != null) {
                    Path resolvedAssumed = assumedInstanceRoot.toAbsolutePath().normalize().resolve(normalized).normalize();
                    if (resolvedAssumed.toString().length() > PathSafetyPolicy.DEFAULT_MAX_TOTAL_LENGTH) {
                        violations.add("Assumed total path length " + resolvedAssumed.toString().length()
                                + " exceeds " + PathSafetyPolicy.DEFAULT_MAX_TOTAL_LENGTH + " chars: " + rawRelPath);
                    }
                }
            }
        } catch (SecurityPolicyException e) {
            violations.add(e.getMessage());
        }
    }

    private static void recordCaseCheck(
            String nfcPath,
            Map<String, String> seenPathsLower,
            Map<String, String> seenDirsLower,
            String label,
            List<String> violations
    ) {
        String lower = nfcPath.toLowerCase(Locale.ROOT);
        String previous = seenPathsLower.putIfAbsent(lower, nfcPath);
        if (previous != null) {
            if (previous.equals(nfcPath)) {
                violations.add("Duplicate " + label + " path: '" + nfcPath + "'");
            } else {
                violations.add("Case-insensitive duplicate " + label + " (FR-7.2): '" + previous + "' vs '" + nfcPath + "'");
            }
        }

        // Also check parent directory segments for case-only divergence (e.g. "Config/a.toml" vs "config/b.toml")
        String[] segments = nfcPath.split("/");
        StringBuilder prefix = new StringBuilder();
        for (int i = 0; i < segments.length - 1; i++) {
            if (i > 0) {
                prefix.append('/');
            }
            prefix.append(segments[i]);
            String dirPath = prefix.toString();
            String dirLower = dirPath.toLowerCase(Locale.ROOT);
            String prevDir = seenDirsLower.putIfAbsent(dirLower, dirPath);
            if (prevDir != null && !prevDir.equals(dirPath)) {
                violations.add("Case-insensitive directory conflict (FR-7.2): '" + prevDir + "' vs '" + dirPath
                        + "' (via '" + nfcPath + "')");
            }
        }
    }

    private static String resolveMetaTargetPath(IndexFileEntry entry, PwTomlMeta meta) {
        if (entry.alias() != null && !entry.alias().isBlank()) {
            return Normalizer.normalize(entry.alias(), Normalizer.Form.NFC);
        }
        String metaFile = entry.file();
        int lastSlash = metaFile.lastIndexOf('/');
        String parentDir = lastSlash >= 0 ? metaFile.substring(0, lastSlash + 1) : "";
        return Normalizer.normalize(parentDir + meta.filename(), Normalizer.Form.NFC);
    }

    private static String toForwardSlashRelative(Path root, Path target) {
        Path rel = root.relativize(target);
        StringBuilder sb = new StringBuilder();
        for (int i = 0; i < rel.getNameCount(); i++) {
            if (i > 0) {
                sb.append('/');
            }
            sb.append(rel.getName(i).toString());
        }
        return sb.toString();
    }

    private static String resolveEffectiveExtractDir(IndexFileEntry entry, String targetPath, List<String> violations) {
        if (entry.extractDir() != null && !entry.extractDir().isBlank()) {
            return Normalizer.normalize(entry.extractDir().trim(), Normalizer.Form.NFC);
        }
        int lastSlash = targetPath.lastIndexOf('/');
        if (lastSlash <= 0) {
            violations.add("Extractable archive '" + entry.file()
                    + "' at pack root must specify 'extract-dir' (e.g. extract-dir = \"tacz\")");
            return null;
        }
        return targetPath.substring(0, lastSlash);
    }

    private void validateExtractDirectoryAndArchiveEntries(
            Path zipDiskPath,
            String sourceRel,
            String extractDir,
            Path packDir,
            Path assumedInstanceRoot,
            List<String> violations
    ) {
        String normalizedBaseDir;
        try {
            normalizedBaseDir = pathPolicy.validateAllowedDirectoryPath(extractDir);
            pathPolicy.resolveManagedDirectory(packDir, normalizedBaseDir);
            if (assumedInstanceRoot != null) {
                pathPolicy.resolveManagedDirectory(assumedInstanceRoot, normalizedBaseDir);
            }
        } catch (SecurityPolicyException e) {
            violations.add("Invalid extract-dir '" + extractDir + "' for '" + sourceRel + "': " + e.getMessage());
            return;
        }

        // Pre-flight inspect ZIP entries so disallowed paths, Zip Slip, or executable entries fail at build time
        int entryCount = 0;
        try (ZipInputStream zis = new ZipInputStream(Files.newInputStream(zipDiskPath))) {
            ZipEntry ze;
            while ((ze = zis.getNextEntry()) != null) {
                entryCount++;
                if (entryCount > dev.chiffonupdater.core.download.SafeZipExtractor.DEFAULT_MAX_ENTRIES) {
                    violations.add("Archive '" + sourceRel + "' exceeds maximum entry count of "
                            + dev.chiffonupdater.core.download.SafeZipExtractor.DEFAULT_MAX_ENTRIES);
                    break;
                }
                String rawName = ze.getName();
                if (rawName == null || rawName.isBlank()) {
                    violations.add("Archive '" + sourceRel + "' contains empty entry name");
                    continue;
                }
                if (rawName.startsWith("/") || rawName.startsWith("\\") || rawName.contains("\\")) {
                    violations.add("Archive '" + sourceRel + "' contains forbidden path separator/leading slash: " + rawName);
                    continue;
                }
                boolean isDir = ze.isDirectory() || rawName.endsWith("/");
                String trimmed = rawName;
                while (trimmed.endsWith("/")) {
                    trimmed = trimmed.substring(0, trimmed.length() - 1);
                }
                if (trimmed.isEmpty()) {
                    continue;
                }
                String combinedRel = normalizedBaseDir + "/" + Normalizer.normalize(trimmed, Normalizer.Form.NFC);
                try {
                    if (isDir) {
                        pathPolicy.validateManifestRelativePath(combinedRel);
                    } else {
                        pathPolicy.resolveManagedFile(packDir, combinedRel);
                        if (assumedInstanceRoot != null) {
                            pathPolicy.resolveManagedFile(assumedInstanceRoot, combinedRel);
                        }
                    }
                } catch (SecurityPolicyException e) {
                    violations.add("Archive '" + sourceRel + "' entry '" + rawName
                            + "' (extracted to '" + combinedRel + "') rejected: " + e.getMessage());
                    if (violations.size() > 50) {
                        break;
                    }
                }
            }
        } catch (IOException e) {
            violations.add("Failed to inspect extractable ZIP archive '" + sourceRel + "': " + e.getMessage());
        }
    }
}
