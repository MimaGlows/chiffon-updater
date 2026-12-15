package dev.chiffonupdater.core.bundle;

import dev.chiffonupdater.core.crypto.HashUtil;
import dev.chiffonupdater.core.download.AtomicFileOps;
import dev.chiffonupdater.core.packwiz.PackUrlEncoder;
import dev.chiffonupdater.core.security.PathSafetyPolicy;
import dev.chiffonupdater.core.security.SecurityPolicyException;
import dev.chiffonupdater.core.security.SensitiveFilePolicy;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.URI;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Objects;
import java.util.Set;
import java.util.TreeMap;
import java.util.UUID;
import java.util.zip.ZipEntry;
import java.util.zip.ZipOutputStream;

/**
 * Deterministic build-side sharded archive packer ({@code bundles/bundle-<sha256前16>.zip}).
 *
 * <p>Guarantees:
 * <ul>
 *   <li>Fixed lexicographical ordering + epoch-0 ZIP entry timestamps for bit-for-bit reproducible hashes</li>
 *   <li>Strict scope isolation: files from different {@code optional_group} or {@code optional_item_id}
 *       values are NEVER mixed into the same shard, and optional files NEVER mix with required files</li>
 *   <li>Hard security exclusion: {@code saves/}, protected client paths, executables, symlinks, and
 *       {@link SensitiveFilePolicy} paths are never packaged into bundles</li>
 * </ul>
 */
public final class BundlePacker {
    public static final String BUNDLES_DIR = "bundles";
    private static final int COPY_BUFFER_BYTES = 16 * 1024;

    public record PackInput(
            String targetRelativePath,
            Path sourceDiskPath,
            String sha256,
            long sizeBytes,
            String optionalGroup,
            String optionalItemId
    ) {
        public PackInput {
            Objects.requireNonNull(targetRelativePath, "targetRelativePath");
            Objects.requireNonNull(sourceDiskPath, "sourceDiskPath");
            sha256 = HashUtil.normalizeSha256Hex(sha256);
            optionalGroup = (optionalGroup == null || optionalGroup.isBlank()) ? null : optionalGroup.trim();
            optionalItemId = (optionalItemId == null || optionalItemId.isBlank()) ? null : optionalItemId.trim();
        }
    }

    private record ScopeKey(String optionalGroup, String optionalItemId) implements Comparable<ScopeKey> {
        @Override
        public int compareTo(ScopeKey other) {
            String aGroup = this.optionalGroup != null ? this.optionalGroup : "";
            String bGroup = other.optionalGroup != null ? other.optionalGroup : "";
            int c = aGroup.compareTo(bGroup);
            if (c != 0) {
                return c;
            }
            String aItem = this.optionalItemId != null ? this.optionalItemId : "";
            String bItem = other.optionalItemId != null ? other.optionalItemId : "";
            return aItem.compareTo(bItem);
        }
    }

    private BundlePacker() {
    }

    /**
     * Packs eligible local files into deterministic content-addressed shards under
     * {@code <outputRootDir>/bundles/bundle-<sha256前16>.zip}. When {@code outputRootDir} is {@code null}
     * (dry-run), computes deterministic {@link BundleSpec} metadata in memory without writing to disk.
     */
    public static List<BundleSpec> pack(
            List<PackInput> candidates,
            Path outputRootDir,
            URI packBaseUri,
            BundlePackConfig config,
            PathSafetyPolicy pathPolicy
    ) throws IOException {
        Objects.requireNonNull(candidates, "candidates");
        Objects.requireNonNull(packBaseUri, "packBaseUri");
        BundlePackConfig cfg = config != null ? config : BundlePackConfig.defaults();
        PathSafetyPolicy policy = pathPolicy != null ? pathPolicy : new PathSafetyPolicy();

        if (!cfg.enabled() || candidates.isEmpty()) {
            return List.of();
        }

        // 1. Detect duplicate target paths with conflicting scope/hash across all candidates and exclude them
        //    so a bundle can never disagree with index-*.toml on optional scope or content hash.
        Map<String, PackInput> firstSeenByLower = new java.util.LinkedHashMap<>();
        Set<String> conflictingLowerPaths = new LinkedHashSet<>();
        for (PackInput input : candidates) {
            if (input == null || input.targetRelativePath() == null) {
                continue;
            }
            String normTarget;
            try {
                normTarget = policy.validateManifestRelativePath(input.targetRelativePath());
            } catch (SecurityPolicyException e) {
                continue;
            }
            String lower = normTarget.toLowerCase(Locale.ROOT);
            PackInput prev = firstSeenByLower.putIfAbsent(lower, input);
            if (prev != null) {
                boolean sameScopeAndHash = Objects.equals(prev.sha256(), input.sha256())
                        && Objects.equals(prev.optionalGroup(), input.optionalGroup())
                        && Objects.equals(prev.optionalItemId(), input.optionalItemId());
                if (!sameScopeAndHash) {
                    conflictingLowerPaths.add(lower);
                }
            }
        }

        // 2. Filter eligible files and partition strictly by (optionalGroup, optionalItemId)
        Map<ScopeKey, List<PackInput>> partitions = new TreeMap<>();
        Set<String> seenLowerPaths = new LinkedHashSet<>();

        for (PackInput input : candidates) {
            if (!isEligible(input, cfg, policy)) {
                continue;
            }
            String normalizedTarget = policy.validateManifestRelativePath(input.targetRelativePath());
            String lower = normalizedTarget.toLowerCase(Locale.ROOT);
            if (conflictingLowerPaths.contains(lower) || !seenLowerPaths.add(lower)) {
                continue;
            }
            PackInput normalizedInput = normalizedTarget.equals(input.targetRelativePath())
                    ? input
                    : new PackInput(
                            normalizedTarget,
                            input.sourceDiskPath(),
                            input.sha256(),
                            input.sizeBytes(),
                            input.optionalGroup(),
                            input.optionalItemId()
                    );
            ScopeKey key = new ScopeKey(normalizedInput.optionalGroup(), normalizedInput.optionalItemId());
            partitions.computeIfAbsent(key, ignored -> new ArrayList<>()).add(normalizedInput);
        }

        if (partitions.isEmpty()) {
            return List.of();
        }

        Path bundlesDir = null;
        if (outputRootDir != null) {
            bundlesDir = outputRootDir.toAbsolutePath().normalize().resolve(BUNDLES_DIR);
            Files.createDirectories(bundlesDir);
        }

        List<BundleSpec> results = new ArrayList<>();
        for (Map.Entry<ScopeKey, List<PackInput>> part : partitions.entrySet()) {
            ScopeKey scope = part.getKey();
            List<PackInput> items = part.getValue();
            if (items.size() < cfg.minFilesPerBundle()) {
                continue;
            }
            items.sort(Comparator.comparing(PackInput::targetRelativePath));

            List<List<PackInput>> shards = splitIntoShards(items, cfg);
            for (List<PackInput> shard : shards) {
                if (shard.size() < cfg.minFilesPerBundle()) {
                    continue;
                }
                results.add(emitShard(shard, scope, bundlesDir, packBaseUri));
            }
        }

        return List.copyOf(results);
    }

    private static boolean isEligible(PackInput input, BundlePackConfig cfg, PathSafetyPolicy policy) {
        if (input == null || input.sourceDiskPath() == null) {
            return false;
        }
        if (input.sizeBytes() < 0L || input.sizeBytes() > cfg.maxSingleFileBytes()) {
            return false;
        }
        Path disk = input.sourceDiskPath();
        if (Files.isSymbolicLink(disk) || !Files.isRegularFile(disk, LinkOption.NOFOLLOW_LINKS)) {
            return false;
        }
        String rawPath = input.targetRelativePath();
        if (SensitiveFilePolicy.isHardBlockedSensitivePath(rawPath)
                || SensitiveFilePolicy.checkPackManifestPath(rawPath) != null
                || SensitiveFilePolicy.checkSuspectedCredentialPath(rawPath) != null
                || SensitiveFilePolicy.checkSuspectedCredentialContent(disk) != null) {
            return false;
        }
        String normalized;
        try {
            normalized = policy.validateManifestRelativePath(rawPath);
            if (policy.isProtectedPath(normalized)) {
                return false;
            }
            int slash = normalized.indexOf('/');
            if (slash <= 0) {
                return false;
            }
            String topDir = normalized.substring(0, slash).toLowerCase(Locale.ROOT);
            if ("saves".equals(topDir) || !policy.allowedTopLevelDirectories().contains(topDir)) {
                return false;
            }
            policy.enforceNoExecutableExtensionForArchiveEntry(normalized);
        } catch (SecurityPolicyException e) {
            return false;
        }
        return true;
    }

    private static List<List<PackInput>> splitIntoShards(List<PackInput> sortedItems, BundlePackConfig cfg) {
        List<List<PackInput>> shards = new ArrayList<>();
        List<PackInput> current = new ArrayList<>();
        long currentBytes = 0L;

        for (PackInput item : sortedItems) {
            boolean exceedsBytes = !current.isEmpty() && (currentBytes + item.sizeBytes() > cfg.targetShardBytes());
            boolean exceedsEntries = current.size() >= cfg.maxEntriesPerBundle();
            if (exceedsBytes || exceedsEntries) {
                shards.add(current);
                current = new ArrayList<>();
                currentBytes = 0L;
            }
            current.add(item);
            currentBytes += item.sizeBytes();
        }
        if (!current.isEmpty()) {
            shards.add(current);
        }
        return shards;
    }

    private static BundleSpec emitShard(
            List<PackInput> shard,
            ScopeKey scope,
            Path bundlesDir,
            URI packBaseUri
    ) throws IOException {
        List<BundleSpec.Entry> entries = new ArrayList<>(shard.size());
        long uncompressedTotal = 0L;
        for (PackInput item : shard) {
            entries.add(new BundleSpec.Entry(item.targetRelativePath(), item.sha256(), item.sizeBytes()));
            uncompressedTotal += item.sizeBytes();
        }

        String bundleSha256;
        long zipSize;
        if (bundlesDir != null) {
            Path tmpZip = bundlesDir.resolve(".bundle-" + UUID.randomUUID() + ".tmp");
            boolean completed = false;
            try {
                try (OutputStream out = Files.newOutputStream(tmpZip)) {
                    writeDeterministicZip(shard, out);
                }
                AtomicFileOps.fsyncFile(tmpZip);
                bundleSha256 = HashUtil.sha256Hex(tmpZip);
                zipSize = Files.size(tmpZip);

                String bundleFileName = "bundle-" + bundleSha256.substring(0, 16) + ".zip";
                Path finalZip = bundlesDir.resolve(bundleFileName);
                if (Files.isRegularFile(finalZip, LinkOption.NOFOLLOW_LINKS)) {
                    AtomicFileOps.deleteQuietly(tmpZip);
                } else {
                    AtomicFileOps.moveAtomicallyWithFallback(tmpZip, finalZip);
                }
                completed = true;
            } finally {
                if (!completed) {
                    AtomicFileOps.deleteQuietly(tmpZip);
                }
            }
        } else {
            ByteArrayOutputStream baos = new ByteArrayOutputStream();
            writeDeterministicZip(shard, baos);
            byte[] zipBytes = baos.toByteArray();
            bundleSha256 = HashUtil.sha256Hex(zipBytes);
            zipSize = zipBytes.length;
        }

        String sha16 = bundleSha256.substring(0, 16);
        String bundleId = "bundle-" + sha16;
        String relPath = BUNDLES_DIR + "/" + bundleId + ".zip";
        URI url = PackUrlEncoder.resolveRelative(packBaseUri, relPath);

        return new BundleSpec(
                bundleId,
                relPath,
                url,
                bundleSha256,
                zipSize,
                uncompressedTotal,
                scope.optionalGroup(),
                scope.optionalItemId(),
                entries
        );
    }

    private static void writeDeterministicZip(List<PackInput> shard, OutputStream target) throws IOException {
        byte[] buf = new byte[COPY_BUFFER_BYTES];
        try (ZipOutputStream zos = new ZipOutputStream(target)) {
            for (PackInput item : shard) {
                ZipEntry ze = new ZipEntry(item.targetRelativePath());
                ze.setTime(0L); // Deterministic UTC epoch timestamp
                zos.putNextEntry(ze);
                try (InputStream in = Files.newInputStream(item.sourceDiskPath())) {
                    int n;
                    while ((n = in.read(buf)) != -1) {
                        zos.write(buf, 0, n);
                    }
                }
                zos.closeEntry();
            }
        }
    }
}
