package dev.chiffonupdater.cli.cmd;

import dev.chiffonupdater.cli.CliArgs;
import dev.chiffonupdater.cli.CliException;
import dev.chiffonupdater.cli.util.PrefetchUrlCollector;
import dev.chiffonupdater.core.bundle.BundleSpec;
import dev.chiffonupdater.core.crypto.HashUtil;
import dev.chiffonupdater.core.download.AtomicFileOps;
import dev.chiffonupdater.core.json.JsonParseException;
import dev.chiffonupdater.core.json.JsonValue;
import dev.chiffonupdater.core.json.StrictJsonParser;
import dev.chiffonupdater.core.manifest.FfmpegArtifact;
import dev.chiffonupdater.core.manifest.McefRuntimeArtifact;
import dev.chiffonupdater.core.manifest.OptionalItemSpec;
import dev.chiffonupdater.core.manifest.PackTomlIndexInfo;
import dev.chiffonupdater.core.manifest.PackTomlParser;
import dev.chiffonupdater.core.manifest.ReleaseManifest;
import dev.chiffonupdater.core.manifest.ReleaseManifestParser;
import dev.chiffonupdater.core.packwiz.IndexFileEntry;
import dev.chiffonupdater.core.packwiz.IndexToml;
import dev.chiffonupdater.core.packwiz.IndexTomlParser;
import dev.chiffonupdater.core.packwiz.PackUrlEncoder;
import dev.chiffonupdater.core.security.PathSafetyPolicy;

import java.io.IOException;
import java.io.PrintStream;
import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.Path;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.stream.Stream;

/**
 * {@code chiffon-updater-tools prune}: safely identifies and optionally removes unreferenced
 * content-addressed artifacts and stale empty directories from a static {@code pack/} directory.
 *
 * <p>Defaults to read-only dry-run mode; pass {@code --apply} to delete files and empty directories.
 */
public final class PruneCommand {
    private static final Set<String> VALUE_OPTIONS = Set.of(
            "--pack-dir",
            "--keep-release",
            "--keep-handshake-state",
            "--emit-delete-list",
            "--remote-listing"
    );
    private static final Set<String> BOOLEAN_FLAGS = Set.of(
            "--apply"
    );

    private static final Set<String> ALWAYS_KEEP_RELATIVE = Set.of(
            "release.json",
            "release.json.sig",
            "pack.toml",
            "chiffon-launcher.json",
            "chiffon-launcher.json.sig",
            ".well-known/chiffon.json",
            ".well-known/chiffon.json.sig",
            ".well-known/chiffon-launcher.json",
            ".well-known/chiffon-launcher.json.sig"
    );

    private record FileItem(String relPath, long sizeBytes) {
    }

    private record CategoryStats(int count, long bytes) {
        CategoryStats add(long size) {
            return new CategoryStats(count + 1, bytes + size);
        }
    }

    private PruneCommand() {
    }

    public static void execute(String[] rawArgs, PrintStream out) throws IOException {
        CliArgs args = CliArgs.parse(rawArgs, BOOLEAN_FLAGS);
        if (args.hasHelp()) {
            out.println(usage());
            return;
        }
        args.rejectUnknownOptions(VALUE_OPTIONS, BOOLEAN_FLAGS);

        Path packDir = args.getRequiredPath("--pack-dir").toAbsolutePath().normalize();
        if (!Files.isDirectory(packDir)) {
            throw CliException.failure("--pack-dir does not exist or is not a directory: " + packDir);
        }
        boolean apply = args.hasFlag("--apply");
        Optional<Path> remoteListingOpt = args.getOptionalPath("--remote-listing");
        if (apply && remoteListingOpt.isPresent()) {
            throw CliException.usage("--apply cannot be combined with --remote-listing (use --emit-delete-list for remote listings)");
        }
        Optional<Path> emitDeleteListOpt = args.getOptionalPath("--emit-delete-list");
        Optional<Path> handshakeStateOpt = args.getOptionalPath("--keep-handshake-state");
        List<Path> keepReleasePaths = new ArrayList<>();
        for (String rawKeep : args.getAll("--keep-release")) {
            keepReleasePaths.add(Path.of(rawKeep).toAbsolutePath().normalize());
        }

        Path liveReleasePath = packDir.resolve("release.json");
        if (!Files.isRegularFile(liveReleasePath)) {
            throw CliException.failure("release.json not found in --pack-dir: " + liveReleasePath);
        }
        byte[] liveReleaseBytes = Files.readAllBytes(liveReleasePath);
        String liveReleaseSha = HashUtil.sha256Hex(liveReleaseBytes);

        // Collect SHA-256 of all explicitly kept releases (including live release.json)
        Set<String> keptReleaseShas = new LinkedHashSet<>();
        keptReleaseShas.add(liveReleaseSha);
        for (Path kp : keepReleasePaths) {
            if (!Files.isRegularFile(kp)) {
                throw CliException.failure("--keep-release file does not exist: " + kp);
            }
            keptReleaseShas.add(HashUtil.sha256Hex(Files.readAllBytes(kp)));
        }

        // Optional handshake-state.json consistency & grace-window check
        String graceWarning = null;
        if (handshakeStateOpt.isPresent()) {
            Path hsPath = handshakeStateOpt.get().toAbsolutePath().normalize();
            if (!Files.isRegularFile(hsPath)) {
                throw CliException.failure("--keep-handshake-state file does not exist: " + hsPath);
            }
            graceWarning = validateHandshakeState(hsPath, liveReleaseSha, keptReleaseShas, apply);
        }

        PathSafetyPolicy pathPolicy = new PathSafetyPolicy();
        Set<String> keepSet = new LinkedHashSet<>(ALWAYS_KEEP_RELATIVE);

        // 1. Collect all referenced paths from live release.json + pack.toml
        ReleaseManifest liveManifest = parseLocalRelease(liveReleaseBytes, liveReleasePath);
        URI liveBaseUri = PackUrlEncoder.parentDirectoryUri(liveManifest.pack().url());
        collectReferencesFromRelease(packDir, liveManifest, liveBaseUri, true, pathPolicy, keepSet);

        // 2. Collect referenced paths from any additional --keep-release snapshots
        for (Path kp : keepReleasePaths) {
            byte[] bytes = Files.readAllBytes(kp);
            ReleaseManifest m = parseLocalRelease(bytes, kp);
            URI baseUri = PackUrlEncoder.parentDirectoryUri(m.pack().url());
            collectReferencesFromRelease(packDir, m, baseUri, false, pathPolicy, keepSet);
        }

        // 3. Also protect any self-hosted assets referenced by chiffon-launcher.json if present
        Path launcherJsonPath = packDir.resolve("chiffon-launcher.json");
        if (Files.isRegularFile(launcherJsonPath)) {
            collectLauncherLocalAssets(launcherJsonPath, liveBaseUri, keepSet);
        }

        // 4. Enumerate candidate files (either from --remote-listing or local walk of packDir)
        List<FileItem> allFiles = remoteListingOpt.isPresent()
                ? readRemoteListing(remoteListingOpt.get().toAbsolutePath().normalize())
                : walkLocalPackDir(packDir);

        Set<String> keepLower = new LinkedHashSet<>();
        for (String k : keepSet) {
            keepLower.add(normalizeRel(k).toLowerCase(Locale.ROOT));
        }

        List<FileItem> toDelete = new ArrayList<>();
        int keptCount = 0;
        long keptBytes = 0L;
        long deleteBytes = 0L;
        Map<String, CategoryStats> categories = new LinkedHashMap<>();

        for (FileItem item : allFiles) {
            String normRel = normalizeRel(item.relPath());
            if (keepSet.contains(normRel) || keepLower.contains(normRel.toLowerCase(Locale.ROOT))) {
                keptCount++;
                keptBytes += item.sizeBytes();
                continue;
            }
            toDelete.add(new FileItem(normRel, item.sizeBytes()));
            deleteBytes += item.sizeBytes();
            String cat = classifyCategory(normRel);
            categories.compute(cat, (k, v) -> (v == null ? new CategoryStats(0, 0L) : v).add(item.sizeBytes()));
        }
        toDelete.sort(Comparator.comparing(FileItem::relPath));

        if (emitDeleteListOpt.isPresent()) {
            Path listOut = emitDeleteListOpt.get().toAbsolutePath().normalize();
            StringBuilder sb = new StringBuilder(toDelete.size() * 48);
            for (FileItem f : toDelete) {
                sb.append(f.relPath()).append('\n');
            }
            Path parent = listOut.getParent();
            if (parent != null) {
                Files.createDirectories(parent);
            }
            AtomicFileOps.writeAtomically(listOut, sb.toString().getBytes(StandardCharsets.UTF_8));
        }

        int deletedFiles = 0;
        int deletedEmptyDirs = 0;
        if (apply) {
            for (FileItem f : toDelete) {
                Path target = packDir.resolve(f.relPath()).normalize();
                if (!target.startsWith(packDir) || target.equals(packDir)) {
                    throw CliException.failure("Refusing to delete path outside --pack-dir: " + f.relPath());
                }
                if (Files.isSymbolicLink(target)) {
                    throw CliException.failure("Refusing to delete symlink inside --pack-dir: " + f.relPath());
                }
                if (Files.deleteIfExists(target)) {
                    deletedFiles++;
                }
            }
            deletedEmptyDirs = pruneEmptySubdirectories(packDir);
        }

        if (graceWarning != null) {
            out.println("[WARN] " + graceWarning);
        }
        out.println(apply
                ? "Pruned unreferenced artifacts (--apply):"
                : "Prune dry-run summary (no files deleted; pass --apply to delete):");
        out.println("  pack_dir          : " + packDir);
        out.println("  live_version      : " + liveManifest.version() + " (sha256_16=" + liveReleaseSha.substring(0, 16) + ")");
        out.println("  kept_releases     : " + (1 + keepReleasePaths.size()));
        out.println("  kept_files        : " + keptCount + " (" + keptBytes + " bytes)");
        out.println("  unreferenced_files: " + toDelete.size() + " (" + deleteBytes + " bytes)");
        if (!categories.isEmpty()) {
            out.println("  breakdown         :");
            for (Map.Entry<String, CategoryStats> e : categories.entrySet()) {
                out.println("    - " + e.getKey() + ": " + e.getValue().count()
                        + " file(s), " + e.getValue().bytes() + " bytes");
            }
        }
        if (emitDeleteListOpt.isPresent()) {
            out.println("  delete_list       : " + emitDeleteListOpt.get().toAbsolutePath().normalize());
        }
        if (apply) {
            out.println("  deleted_files     : " + deletedFiles);
            out.println("  deleted_empty_dirs: " + deletedEmptyDirs);
            out.println("  reclaimed_bytes   : " + deleteBytes);
        }
    }

    private static String validateHandshakeState(
            Path hsPath,
            String liveReleaseSha,
            Set<String> keptReleaseShas,
            boolean apply
    ) throws IOException {
        JsonValue.JsonObject root;
        try {
            root = StrictJsonParser.parseObject(Files.readAllBytes(hsPath));
        } catch (JsonParseException e) {
            throw CliException.failure("Invalid JSON in --keep-handshake-state: " + e.getMessage(), e);
        }
        if (root.get("release_sha256") instanceof JsonValue.JsonString s && !s.value().isBlank()) {
            String stateSha = s.value().trim();
            if (!HashUtil.constantTimeEqualsHex(stateSha, liveReleaseSha)) {
                throw CliException.failure("Safety abort: --pack-dir release.json SHA-256 ("
                        + liveReleaseSha.substring(0, 16) + "...) does not match live handshake-state.json ("
                        + stateSha.substring(0, Math.min(16, stateSha.length())) + "...). "
                        + "Sync/push before pruning.");
            }
        }
        if (root.get("previous_release") instanceof JsonValue.JsonObject prevObj) {
            String prevSha = prevObj.get("release_sha256") instanceof JsonValue.JsonString ps ? ps.value().trim() : null;
            String prevVer = prevObj.get("version") instanceof JsonValue.JsonString pv ? pv.value().trim() : "unknown";
            long validUntil = prevObj.get("valid_until_epoch") instanceof JsonValue.JsonNumber n && n.isInteger()
                    ? n.asLongExact() : 0L;
            long now = Instant.now().getEpochSecond();
            if (prevSha != null && !prevSha.isBlank() && validUntil > now) {
                boolean protectedPrev = keptReleaseShas.stream().anyMatch(h -> HashUtil.constantTimeEqualsHex(h, prevSha));
                if (!protectedPrev) {
                    long remSec = validUntil - now;
                    String msg = "handshake-state.json has an active previous_release grace window for version '"
                            + prevVer + "' (" + remSec + "s remaining) without a matching --keep-release snapshot";
                    if (apply) {
                        throw CliException.failure("Safety abort: " + msg
                                + ". Pass --keep-release <previous-release.json> or wait until the grace window expires.");
                    }
                    return msg + "; pass --keep-release <previous-release.json> before running --apply.";
                }
            }
        }
        return null;
    }

    private static ReleaseManifest parseLocalRelease(byte[] bytes, Path path) {
        try {
            return ReleaseManifestParser.parse(
                    StrictJsonParser.parseObject(bytes),
                    PrefetchUrlCollector.offlineHttpUrlValidator()
            );
        } catch (RuntimeException e) {
            throw CliException.failure("Failed to parse release.json at " + path + ": " + e.getMessage(), e);
        }
    }

    private static void collectReferencesFromRelease(
            Path packDir,
            ReleaseManifest manifest,
            URI baseUri,
            boolean isPrimaryPackDirRelease,
            PathSafetyPolicy pathPolicy,
            Set<String> keepSet
    ) throws IOException {
        // 1. Client index via pack.toml (for primary) or matching pack.toml hash if present
        String packRel = PrefetchUrlCollector.extractRelativePathUnderBase(baseUri, manifest.pack().url());
        if (packRel != null) {
            keepSet.add(normalizeRel(packRel));
            Path packTomlPath = packDir.resolve(packRel).normalize();
            if (packTomlPath.startsWith(packDir) && Files.isRegularFile(packTomlPath)) {
                byte[] packBytes = Files.readAllBytes(packTomlPath);
                boolean hashMatches = HashUtil.constantTimeEqualsHex(manifest.pack().sha256(), HashUtil.sha256Hex(packBytes));
                if (isPrimaryPackDirRelease || hashMatches) {
                    PackTomlIndexInfo packInfo = PackTomlParser.parse(packBytes);
                    addIndexAndEntries(packDir, packInfo.file(), pathPolicy, keepSet);
                }
            }
        }

        // 2. Server index
        if (manifest.serverIndex().isPresent()) {
            String serverIdxRel = PrefetchUrlCollector.extractRelativePathUnderBase(baseUri, manifest.serverIndex().get().url());
            if (serverIdxRel != null) {
                addIndexAndEntries(packDir, serverIdxRel, pathPolicy, keepSet);
            }
        }

        // 3. Agreement file
        if (manifest.agreement().isPresent()) {
            keepSet.add(normalizeRel(manifest.agreement().get().contentFile()));
        }

        // 4. Client & server bundles
        for (BundleSpec b : manifest.bundles()) {
            addUrlRelIfUnderBase(baseUri, b.url(), keepSet);
        }
        for (BundleSpec b : manifest.serverBundles()) {
            addUrlRelIfUnderBase(baseUri, b.url(), keepSet);
        }

        // 5. MCEF runtimes & FFmpeg
        for (McefRuntimeArtifact art : manifest.mcefRuntime().values()) {
            addUrlRelIfUnderBase(baseUri, art.url(), keepSet);
        }
        for (FfmpegArtifact art : manifest.ffmpeg().values()) {
            addUrlRelIfUnderBase(baseUri, art.url(), keepSet);
        }

        // 6. Optional SAVES archives
        for (OptionalItemSpec item : manifest.optionalItems()) {
            if (item.downloadUrl() != null) {
                addUrlRelIfUnderBase(baseUri, item.downloadUrl(), keepSet);
            }
        }
    }

    private static void addIndexAndEntries(
            Path packDir,
            String indexRel,
            PathSafetyPolicy pathPolicy,
            Set<String> keepSet
    ) throws IOException {
        String normIdx = normalizeRel(indexRel);
        keepSet.add(normIdx);
        Path idxPath = packDir.resolve(normIdx).normalize();
        if (!idxPath.startsWith(packDir) || !Files.isRegularFile(idxPath)) {
            return;
        }
        IndexToml indexToml = IndexTomlParser.parse(Files.readAllBytes(idxPath), pathPolicy);
        for (IndexFileEntry entry : indexToml.files()) {
            keepSet.add(normalizeRel(entry.file()));
        }
    }

    private static void collectLauncherLocalAssets(Path launcherJsonPath, URI baseUri, Set<String> keepSet) {
        try {
            JsonValue.JsonObject root = StrictJsonParser.parseObject(Files.readAllBytes(launcherJsonPath));
            collectUrlsRecursively(root, baseUri, keepSet);
        } catch (Exception ignored) {
            // Best-effort asset discovery
        }
    }

    private static void collectUrlsRecursively(JsonValue value, URI baseUri, Set<String> keepSet) {
        if (value instanceof JsonValue.JsonString s) {
            String v = s.value().trim();
            if (v.startsWith("https://") || v.startsWith("http://")) {
                try {
                    addUrlRelIfUnderBase(baseUri, URI.create(v), keepSet);
                } catch (IllegalArgumentException ignored) {
                }
            }
        } else if (value instanceof JsonValue.JsonObject obj) {
            for (JsonValue child : obj.members().values()) {
                collectUrlsRecursively(child, baseUri, keepSet);
            }
        } else if (value instanceof JsonValue.JsonArray arr) {
            for (JsonValue child : arr.elements()) {
                collectUrlsRecursively(child, baseUri, keepSet);
            }
        }
    }

    private static void addUrlRelIfUnderBase(URI baseUri, URI targetUrl, Set<String> keepSet) {
        String rel = PrefetchUrlCollector.extractRelativePathUnderBase(baseUri, targetUrl);
        if (rel != null) {
            keepSet.add(normalizeRel(rel));
        }
    }

    private static List<FileItem> walkLocalPackDir(Path packDir) throws IOException {
        List<FileItem> items = new ArrayList<>();
        try (Stream<Path> stream = Files.walk(packDir)) {
            List<Path> paths = stream.toList();
            for (Path p : paths) {
                if (p.equals(packDir) || Files.isDirectory(p, LinkOption.NOFOLLOW_LINKS)) {
                    continue;
                }
                if (Files.isSymbolicLink(p)) {
                    continue;
                }
                String rel = normalizeRel(packDir.relativize(p).toString());
                items.add(new FileItem(rel, Files.size(p)));
            }
        }
        return items;
    }

    private static List<FileItem> readRemoteListing(Path listingPath) throws IOException {
        if (!Files.isRegularFile(listingPath)) {
            throw CliException.failure("--remote-listing file does not exist: " + listingPath);
        }
        List<FileItem> items = new ArrayList<>();
        List<String> lines = Files.readAllLines(listingPath, StandardCharsets.UTF_8);
        for (String raw : lines) {
            String line = raw.trim();
            if (line.isEmpty()) {
                continue;
            }
            int tab = line.indexOf('\t');
            long size = 0L;
            String rel;
            if (tab > 0) {
                try {
                    size = Long.parseLong(line.substring(0, tab).trim());
                } catch (NumberFormatException ignored) {
                    size = 0L;
                }
                rel = line.substring(tab + 1).trim();
            } else {
                rel = line;
            }
            while (rel.startsWith("./")) {
                rel = rel.substring(2);
            }
            if (!rel.isEmpty()) {
                items.add(new FileItem(normalizeRel(rel), Math.max(size, 0L)));
            }
        }
        return items;
    }

    private static int pruneEmptySubdirectories(Path packDir) throws IOException {
        List<Path> dirs;
        try (Stream<Path> stream = Files.walk(packDir)) {
            dirs = stream
                    .filter(p -> !p.equals(packDir))
                    .filter(p -> Files.isDirectory(p, LinkOption.NOFOLLOW_LINKS))
                    .sorted(Comparator.comparingInt(Path::getNameCount).reversed())
                    .toList();
        }
        int removed = 0;
        for (Path dir : dirs) {
            try (Stream<Path> children = Files.list(dir)) {
                if (children.findAny().isEmpty()) {
                    Files.deleteIfExists(dir);
                    removed++;
                }
            }
        }
        return removed;
    }

    private static String classifyCategory(String rel) {
        String lower = rel.toLowerCase(Locale.ROOT);
        if (lower.startsWith("files/")) {
            return "files/";
        }
        if (lower.startsWith("kubejs/_files/")) {
            return "kubejs/_files/";
        }
        if (lower.startsWith("bundles/")) {
            return "bundles/";
        }
        if (lower.startsWith("mods/")) {
            return "mods/";
        }
        if (lower.startsWith("runtimes/")) {
            return "runtimes/";
        }
        if (lower.startsWith("index-") && lower.endsWith(".toml")) {
            return "old indexes";
        }
        return "other";
    }

    private static String normalizeRel(String raw) {
        String s = raw.replace('\\', '/');
        while (s.startsWith("./")) {
            s = s.substring(2);
        }
        while (s.startsWith("/")) {
            s = s.substring(1);
        }
        return s;
    }

    public static String usage() {
        return """
                Usage: chiffon-updater-tools prune --pack-dir <dir> [options]

                Options:
                  --pack-dir <dir>                 Static pack directory containing release.json (required)
                  --keep-release <release.json>    Additional release.json snapshot to retain (repeatable)
                  --keep-handshake-state <file>    Validate live handshake-state.json & guard active grace window
                  --emit-delete-list <file>        Write unreferenced relative paths (one per line) for remote scripts
                  --remote-listing <file>          Compute delete list against a 'size\\trelpath' listing (dry-run only)
                  --apply                          Actually delete unreferenced files and empty subdirectories

                Defaults to dry-run mode (read-only). Never touches symlinks or files outside --pack-dir.""";
    }
}
