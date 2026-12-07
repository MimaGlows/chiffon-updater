package dev.chiffonupdater.core.packwiz;

import dev.chiffonupdater.core.security.PathSafetyPolicy;

import java.io.IOException;
import java.net.URI;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;

/**
 * Resolves a verified Packwiz {@code index.toml} (and its referenced {@code .pw.toml} metafiles) into
 * validated client-applicable {@link PackFileSpec} entries (FR-9.3, A14).
 *
 * <p>Skips {@code side = "server"} entries, honors {@code preserve = true} and {@code alias},
 * and validates every target path against {@link PathSafetyPolicy}.
 */
public final class PackwizResolver {
    private final PathSafetyPolicy pathPolicy;

    public PackwizResolver(PathSafetyPolicy pathPolicy) {
        this.pathPolicy = Objects.requireNonNull(pathPolicy, "pathPolicy");
    }

    public List<PackFileSpec> resolve(
            Path instanceRoot,
            URI packTomlUri,
            List<URI> mirrorBaseUris,
            IndexToml indexToml,
            PackwizMetaFetcher metaFetcher
    ) throws IOException {
        return resolve(instanceRoot, packTomlUri, mirrorBaseUris, indexToml, metaFetcher, ModSide.CLIENT);
    }

    public List<PackFileSpec> resolve(
            Path instanceRoot,
            URI packTomlUri,
            List<URI> mirrorBaseUris,
            IndexToml indexToml,
            PackwizMetaFetcher metaFetcher,
            ModSide targetSide
    ) throws IOException {
        Objects.requireNonNull(instanceRoot, "instanceRoot");
        Objects.requireNonNull(packTomlUri, "packTomlUri");
        Objects.requireNonNull(mirrorBaseUris, "mirrorBaseUris");
        Objects.requireNonNull(indexToml, "indexToml");
        Objects.requireNonNull(metaFetcher, "metaFetcher");
        Objects.requireNonNull(targetSide, "targetSide");

        URI packBaseUri = PackUrlEncoder.parentDirectoryUri(packTomlUri);
        Map<String, PackFileSpec> resolvedByPath = new LinkedHashMap<>();
        Map<String, String> seenLowerTargets = new LinkedHashMap<>();

        for (IndexFileEntry entry : indexToml.files()) {
            if (entry.metafile()) {
                URI metaPrimaryUrl = PackUrlEncoder.resolveRelative(packBaseUri, entry.file());
                List<URI> metaMirrors = resolveMirrors(mirrorBaseUris, entry.file());
                byte[] pwBytes = metaFetcher.fetchVerifiedBytes(
                        metaPrimaryUrl,
                        metaMirrors,
                        entry.hashFormat(),
                        entry.hash()
                );
                PwTomlMeta meta = PwTomlParser.parse(pwBytes, entry.file());
                if (!meta.side().appliesTo(targetSide)) {
                    // FR-9.3: skip mods not applicable to the target side
                    continue;
                }

                String targetRelPath = resolveMetaTargetPath(entry, meta);
                String normalizedRelPath = pathPolicy.validateManifestRelativePath(targetRelPath);
                String extractDir = resolveExtractDir(entry, normalizedRelPath);
                if (entry.extract()) {
                    pathPolicy.enforceNotProtectedPath(normalizedRelPath);
                    pathPolicy.resolveManagedDirectory(instanceRoot, extractDir);
                } else {
                    // Ensure target path is inside an allowed directory and not an executable
                    pathPolicy.resolveManagedFile(instanceRoot, normalizedRelPath);
                }

                URI downloadUrl = URI.create(meta.downloadUrl());
                List<URI> fileMirrors = resolveMirrors(mirrorBaseUris, normalizedRelPath);

                long resolvedSize = entry.sizeBytes() >= 0L ? entry.sizeBytes() : meta.downloadSize();
                PackFileSpec spec = new PackFileSpec(
                        normalizedRelPath,
                        downloadUrl,
                        fileMirrors,
                        meta.hashFormat(),
                        meta.hash(),
                        entry.preserve(),
                        entry.extract(),
                        extractDir,
                        resolvedSize,
                        entry.group(),
                        entry.optionalItemId()
                );
                String lowerKey = normalizedRelPath.toLowerCase(java.util.Locale.ROOT);
                String existingTarget = seenLowerTargets.putIfAbsent(lowerKey, normalizedRelPath);
                if (existingTarget != null || resolvedByPath.put(normalizedRelPath, spec) != null) {
                    throw new PackwizParseException("Duplicate or case-colliding target path in Packwiz index: '"
                            + normalizedRelPath + "' conflicts with '" + (existingTarget != null ? existingTarget : normalizedRelPath) + "'");
                }
            } else {
                String targetRelPath = entry.effectiveLocalRelativePath();
                String normalizedRelPath = pathPolicy.validateManifestRelativePath(targetRelPath);
                String extractDir = resolveExtractDir(entry, normalizedRelPath);
                if (entry.extract()) {
                    pathPolicy.enforceNotProtectedPath(normalizedRelPath);
                    pathPolicy.resolveManagedDirectory(instanceRoot, extractDir);
                } else {
                    pathPolicy.resolveManagedFile(instanceRoot, normalizedRelPath);
                }

                URI primaryUrl = PackUrlEncoder.resolveRelative(packBaseUri, entry.file());
                List<URI> fileMirrors = resolveMirrors(mirrorBaseUris, entry.file());

                PackFileSpec spec = new PackFileSpec(
                        normalizedRelPath,
                        primaryUrl,
                        fileMirrors,
                        entry.hashFormat(),
                        entry.hash(),
                        entry.preserve(),
                        entry.extract(),
                        extractDir,
                        entry.sizeBytes(),
                        entry.group(),
                        entry.optionalItemId()
                );
                String lowerKey = normalizedRelPath.toLowerCase(java.util.Locale.ROOT);
                String existingTarget = seenLowerTargets.putIfAbsent(lowerKey, normalizedRelPath);
                if (existingTarget != null || resolvedByPath.put(normalizedRelPath, spec) != null) {
                    throw new PackwizParseException("Duplicate or case-colliding target path in Packwiz index: '"
                            + normalizedRelPath + "' conflicts with '" + (existingTarget != null ? existingTarget : normalizedRelPath) + "'");
                }
            }
        }

        return List.copyOf(resolvedByPath.values());
    }

    private static String resolveMetaTargetPath(IndexFileEntry entry, PwTomlMeta meta) {
        if (entry.alias() != null && !entry.alias().isBlank()) {
            return entry.alias();
        }
        String metaFile = entry.file();
        int lastSlash = metaFile.lastIndexOf('/');
        String parentDir = lastSlash >= 0 ? metaFile.substring(0, lastSlash + 1) : "";
        return parentDir + meta.filename();
    }

    private static String resolveExtractDir(IndexFileEntry entry, String targetRelPath) {
        if (!entry.extract()) {
            return null;
        }
        if (entry.extractDir() != null && !entry.extractDir().isBlank()) {
            return entry.extractDir();
        }
        int lastSlash = targetRelPath.lastIndexOf('/');
        if (lastSlash <= 0) {
            throw new PackwizParseException("Extractable zip '" + targetRelPath + "' must reside in a subdirectory or set extract-dir");
        }
        return targetRelPath.substring(0, lastSlash);
    }

    private static List<URI> resolveMirrors(List<URI> mirrorBaseUris, String relativePath) {
        if (mirrorBaseUris.isEmpty()) {
            return List.of();
        }
        List<URI> mirrors = new ArrayList<>(mirrorBaseUris.size());
        for (URI mirrorBase : mirrorBaseUris) {
            mirrors.add(PackUrlEncoder.resolveRelative(mirrorBase, relativePath));
        }
        return mirrors;
    }
}
