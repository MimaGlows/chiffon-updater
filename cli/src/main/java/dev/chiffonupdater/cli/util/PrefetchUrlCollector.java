package dev.chiffonupdater.cli.util;

import dev.chiffonupdater.core.bundle.BundleSpec;
import dev.chiffonupdater.core.download.AtomicFileOps;
import dev.chiffonupdater.core.download.UrlValidator;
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
import dev.chiffonupdater.core.packwiz.PackFileSpec;
import dev.chiffonupdater.core.packwiz.PackUrlEncoder;
import dev.chiffonupdater.core.security.PathSafetyPolicy;
import dev.chiffonupdater.core.security.SecurityErrorCode;
import dev.chiffonupdater.core.security.SecurityPolicyException;

import java.io.IOException;
import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Objects;

/**
 * Collects, filters, and prioritizes self-hosted CDN prefetch URLs from a release.
 *
 * <p>Ordering rules:
 * <ol>
 *   <li>Self-hosted key manifests ({@code pack.toml}, client &amp; server indexes, agreement).
 *       Mutable no-cache manifests ({@code release.json}, {@code release.json.sig}) are excluded.</li>
 *   <li>Pinned heavy artifacts ({@code mcef_runtime}, {@code ffmpeg}, {@code bundles}, {@code server_bundles},
 *       optional save archives) under the pack's own origin, sorted by size descending.</li>
 *   <li>Self-hosted content files with size &gt;= {@code minBytes}, sorted by size descending.
 *       External third-party URLs (e.g. Modrinth / mirrors) are always excluded.</li>
 * </ol>
 */
public final class PrefetchUrlCollector {
    public static final long DEFAULT_MIN_BYTES = 1024L * 1024L;

    public record UrlCandidate(URI url, long sizeBytes, int tier) {
    }

    public record PrefetchResult(
            List<URI> urls,
            int manifestCount,
            int pinnedArtifactCount,
            int contentFileCount,
            long totalKnownBytes
    ) {
    }

    private PrefetchUrlCollector() {
    }

    /**
     * Offline URL validator for parsing local {@code release.json} without outbound DNS/SSRF probes.
     */
    public static UrlValidator offlineHttpUrlValidator() {
        return rawUrl -> {
            if (rawUrl == null || rawUrl.isBlank()) {
                throw new SecurityPolicyException(SecurityErrorCode.INVALID_URL, "", "URL must not be blank");
            }
            URI uri;
            try {
                uri = URI.create(rawUrl.trim());
            } catch (IllegalArgumentException e) {
                throw new SecurityPolicyException(SecurityErrorCode.INVALID_URL, rawUrl, "Invalid URL: " + rawUrl, e);
            }
            String scheme = uri.getScheme();
            if (!"https".equalsIgnoreCase(scheme) && !"http".equalsIgnoreCase(scheme)) {
                throw new SecurityPolicyException(SecurityErrorCode.INSECURE_SCHEME, rawUrl, "Unsupported URL scheme: " + scheme);
            }
            if (uri.getHost() == null || uri.getHost().isBlank()) {
                throw new SecurityPolicyException(SecurityErrorCode.INVALID_URL, rawUrl, "URL missing host: " + rawUrl);
            }
            return uri;
        };
    }

    /**
     * Collects prefetch URLs from a locally built release directory ({@code build} output).
     */
    public static PrefetchResult collectFromLocalReleaseDir(Path releaseDir, long minBytes) throws IOException {
        Objects.requireNonNull(releaseDir, "releaseDir");
        if (minBytes < 0) {
            throw new IllegalArgumentException("minBytes must be >= 0");
        }
        Path root = releaseDir.toAbsolutePath().normalize();
        Path releaseJsonPath = root.resolve("release.json");
        if (!Files.isRegularFile(releaseJsonPath)) {
            throw new IOException("release.json not found in " + root);
        }

        PathSafetyPolicy pathPolicy = new PathSafetyPolicy();
        ReleaseManifest manifest = ReleaseManifestParser.parse(
                StrictJsonParser.parseObject(Files.readAllBytes(releaseJsonPath)),
                offlineHttpUrlValidator()
        );
        URI packBaseUri = PackUrlEncoder.parentDirectoryUri(manifest.pack().url());

        Path packTomlPath = root.resolve("pack.toml");
        PackTomlIndexInfo packToml = Files.isRegularFile(packTomlPath)
                ? PackTomlParser.parse(Files.readAllBytes(packTomlPath))
                : null;

        IndexToml clientIndex = null;
        if (packToml != null) {
            Path clientIdxPath = root.resolve(packToml.file());
            if (Files.isRegularFile(clientIdxPath)) {
                clientIndex = IndexTomlParser.parse(Files.readAllBytes(clientIdxPath), pathPolicy);
            }
        }

        IndexToml serverIndex = null;
        if (manifest.serverIndex().isPresent()) {
            String serverRel = extractRelativePathUnderBase(packBaseUri, manifest.serverIndex().get().url());
            if (serverRel != null) {
                Path serverIdxPath = root.resolve(serverRel);
                if (Files.isRegularFile(serverIdxPath)) {
                    serverIndex = IndexTomlParser.parse(Files.readAllBytes(serverIdxPath), pathPolicy);
                }
            }
        }

        Map<String, Long> localSizesByUrl = new LinkedHashMap<>();
        List<UrlCandidate> contentCandidates = new ArrayList<>();
        collectIndexLocalCandidates(root, packBaseUri, clientIndex, localSizesByUrl, contentCandidates);
        collectIndexLocalCandidates(root, packBaseUri, serverIndex, localSizesByUrl, contentCandidates);
        // Probe local disk sizes for pinned runtimes/ffmpeg if stored in releaseDir
        recordLocalArtifactSize(root, packBaseUri, manifest, localSizesByUrl);

        String clientIndexRelFile = packToml != null ? packToml.file() : null;
        return assembleWithIndexFile(manifest, clientIndexRelFile, packBaseUri, contentCandidates, localSizesByUrl, minBytes);
    }

    /**
     * Collects prefetch URLs from verified remote release metadata ({@code verify} output).
     */
    public static PrefetchResult collectFromVerifiedRelease(
            ReleaseManifest manifest,
            String clientIndexRelFile,
            List<PackFileSpec> clientSpecs,
            List<PackFileSpec> serverSpecs,
            IndexToml clientIndex,
            IndexToml serverIndex,
            Map<String, Long> observedSizesByUrl,
            long minBytes
    ) {
        Objects.requireNonNull(manifest, "manifest");
        if (minBytes < 0) {
            throw new IllegalArgumentException("minBytes must be >= 0");
        }
        URI packBaseUri = PackUrlEncoder.parentDirectoryUri(manifest.pack().url());

        List<UrlCandidate> contentCandidates = new ArrayList<>();
        addPackSpecs(packBaseUri, clientSpecs, observedSizesByUrl, contentCandidates);
        addPackSpecs(packBaseUri, serverSpecs, observedSizesByUrl, contentCandidates);
        if (minBytes == 0L) {
            addSelfHostedMetafiles(packBaseUri, clientIndex, observedSizesByUrl, contentCandidates);
            addSelfHostedMetafiles(packBaseUri, serverIndex, observedSizesByUrl, contentCandidates);
        }

        return assembleWithIndexFile(manifest, clientIndexRelFile, packBaseUri, contentCandidates, observedSizesByUrl, minBytes);
    }

    public static void writePlainUrlList(Path outputPath, PrefetchResult result) throws IOException {
        Objects.requireNonNull(outputPath, "outputPath");
        Objects.requireNonNull(result, "result");
        StringBuilder sb = new StringBuilder(result.urls().size() * 80);
        for (URI uri : result.urls()) {
            sb.append(uri.toASCIIString()).append('\n');
        }
        Path norm = outputPath.toAbsolutePath().normalize();
        Path parent = norm.getParent();
        if (parent != null) {
            Files.createDirectories(parent);
        }
        AtomicFileOps.writeAtomically(norm, sb.toString().getBytes(StandardCharsets.UTF_8));
    }

    private static void recordLocalArtifactSize(
            Path root,
            URI packBaseUri,
            ReleaseManifest manifest,
            Map<String, Long> sizesByUrl
    ) throws IOException {
        for (McefRuntimeArtifact art : manifest.mcefRuntime().values()) {
            recordLocalFileIfPresent(root, packBaseUri, art.url(), sizesByUrl);
        }
        for (FfmpegArtifact art : manifest.ffmpeg().values()) {
            recordLocalFileIfPresent(root, packBaseUri, art.url(), sizesByUrl);
        }
        for (BundleSpec b : manifest.bundles()) {
            recordLocalFileIfPresent(root, packBaseUri, b.url(), sizesByUrl);
        }
        for (BundleSpec b : manifest.serverBundles()) {
            recordLocalFileIfPresent(root, packBaseUri, b.url(), sizesByUrl);
        }
    }

    private static void recordLocalFileIfPresent(
            Path root,
            URI packBaseUri,
            URI url,
            Map<String, Long> sizesByUrl
    ) throws IOException {
        String rel = extractRelativePathUnderBase(packBaseUri, url);
        if (rel == null) {
            return;
        }
        Path p = root.resolve(rel).normalize();
        if (p.startsWith(root) && Files.isRegularFile(p)) {
            sizesByUrl.put(url.toASCIIString(), Files.size(p));
        }
    }

    private static void collectIndexLocalCandidates(
            Path root,
            URI packBaseUri,
            IndexToml indexToml,
            Map<String, Long> sizesByUrl,
            List<UrlCandidate> out
    ) throws IOException {
        if (indexToml == null) {
            return;
        }
        for (IndexFileEntry entry : indexToml.files()) {
            Path localFile = root.resolve(entry.file()).normalize();
            if (!localFile.startsWith(root) || !Files.isRegularFile(localFile)) {
                continue;
            }
            long size = Files.size(localFile);
            URI url = PackUrlEncoder.resolveRelative(packBaseUri, entry.file());
            sizesByUrl.put(url.toASCIIString(), size);
            out.add(new UrlCandidate(url, size, 2));
        }
    }

    private static void addPackSpecs(
            URI packBaseUri,
            List<PackFileSpec> specs,
            Map<String, Long> observedSizesByUrl,
            List<UrlCandidate> out
    ) {
        if (specs == null) {
            return;
        }
        for (PackFileSpec spec : specs) {
            URI url = spec.primaryUrl();
            if (!isUnderBase(packBaseUri, url)) {
                continue;
            }
            long size = spec.sizeBytes();
            if (size < 0 && observedSizesByUrl != null) {
                size = observedSizesByUrl.getOrDefault(url.toASCIIString(), -1L);
            }
            out.add(new UrlCandidate(url, Math.max(size, 0L), 2));
        }
    }

    private static void addSelfHostedMetafiles(
            URI packBaseUri,
            IndexToml indexToml,
            Map<String, Long> observedSizesByUrl,
            List<UrlCandidate> out
    ) {
        if (indexToml == null) {
            return;
        }
        for (IndexFileEntry entry : indexToml.files()) {
            if (!entry.metafile()) {
                continue;
            }
            URI url = PackUrlEncoder.resolveRelative(packBaseUri, entry.file());
            long size = observedSizesByUrl != null ? observedSizesByUrl.getOrDefault(url.toASCIIString(), 0L) : 0L;
            out.add(new UrlCandidate(url, Math.max(size, 0L), 2));
        }
    }

    private static PrefetchResult assembleWithIndexFile(
            ReleaseManifest manifest,
            String clientIndexRelFile,
            URI packBaseUri,
            List<UrlCandidate> contentCandidates,
            Map<String, Long> observedSizesByUrl,
            long minBytes
    ) {
        Map<String, UrlCandidate> ordered = new LinkedHashMap<>();

        // Tier 0: Pinned manifests (pack.toml, client/server indexes, agreement)
        addIfUnderBase(ordered, packBaseUri, manifest.pack().url(), 0L, 0);
        if (clientIndexRelFile != null && !clientIndexRelFile.isBlank()) {
            addIfUnderBase(ordered, packBaseUri, PackUrlEncoder.resolveRelative(packBaseUri, clientIndexRelFile), 0L, 0);
        }
        if (manifest.serverIndex().isPresent()) {
            addIfUnderBase(ordered, packBaseUri, manifest.serverIndex().get().url(), 0L, 0);
        }
        if (manifest.agreement().isPresent()) {
            addIfUnderBase(ordered, packBaseUri,
                    PackUrlEncoder.resolveRelative(packBaseUri, manifest.agreement().get().contentFile()), 0L, 0);
        }
        int manifestCount = ordered.size();

        // Tier 1: Pinned heavy artifacts (mcef_runtime, ffmpeg, bundles, server_bundles, saves) sorted by size desc
        List<UrlCandidate> pinned = new ArrayList<>();
        for (McefRuntimeArtifact art : manifest.mcefRuntime().values()) {
            if (isUnderBase(packBaseUri, art.url())) {
                long size = art.archiveBytes().orElseGet(() ->
                        observedSizesByUrl != null ? observedSizesByUrl.getOrDefault(art.url().toASCIIString(), 0L) : 0L);
                pinned.add(new UrlCandidate(art.url(), Math.max(size, 0L), 1));
            }
        }
        for (FfmpegArtifact art : manifest.ffmpeg().values()) {
            if (isUnderBase(packBaseUri, art.url())) {
                long size = observedSizesByUrl != null ? observedSizesByUrl.getOrDefault(art.url().toASCIIString(), 0L) : 0L;
                pinned.add(new UrlCandidate(art.url(), Math.max(size, 0L), 1));
            }
        }
        for (BundleSpec b : manifest.bundles()) {
            if (isUnderBase(packBaseUri, b.url())) {
                pinned.add(new UrlCandidate(b.url(), Math.max(b.sizeBytes(), 0L), 1));
            }
        }
        for (BundleSpec b : manifest.serverBundles()) {
            if (isUnderBase(packBaseUri, b.url())) {
                pinned.add(new UrlCandidate(b.url(), Math.max(b.sizeBytes(), 0L), 1));
            }
        }
        for (OptionalItemSpec item : manifest.optionalItems()) {
            if (item.isSaveArchive() && item.downloadUrl() != null && isUnderBase(packBaseUri, item.downloadUrl())) {
                pinned.add(new UrlCandidate(item.downloadUrl(), Math.max(item.sizeBytes(), 0L), 1));
            }
        }
        pinned.sort(Comparator.comparingLong(UrlCandidate::sizeBytes).reversed()
                .thenComparing(c -> c.url().toASCIIString()));
        int beforePinned = ordered.size();
        for (UrlCandidate c : pinned) {
            ordered.putIfAbsent(c.url().toASCIIString(), c);
        }
        int pinnedCount = ordered.size() - beforePinned;

        // Tier 2: Self-hosted content files >= minBytes, sorted by size desc
        List<UrlCandidate> filteredContent = new ArrayList<>();
        for (UrlCandidate c : contentCandidates) {
            if (!isUnderBase(packBaseUri, c.url())) {
                continue;
            }
            if (c.sizeBytes() >= minBytes) {
                filteredContent.add(c);
            }
        }
        filteredContent.sort(Comparator.comparingLong(UrlCandidate::sizeBytes).reversed()
                .thenComparing(c -> c.url().toASCIIString()));
        int beforeContent = ordered.size();
        for (UrlCandidate c : filteredContent) {
            ordered.putIfAbsent(c.url().toASCIIString(), c);
        }
        int contentCount = ordered.size() - beforeContent;

        List<URI> urls = new ArrayList<>(ordered.size());
        long totalBytes = 0L;
        for (UrlCandidate c : ordered.values()) {
            urls.add(c.url());
            totalBytes += Math.max(c.sizeBytes(), 0L);
        }
        return new PrefetchResult(List.copyOf(urls), manifestCount, pinnedCount, contentCount, totalBytes);
    }

    private static void addIfUnderBase(Map<String, UrlCandidate> ordered, URI base, URI candidate, long size, int tier) {
        if (candidate != null && isUnderBase(base, candidate)) {
            ordered.putIfAbsent(candidate.toASCIIString(), new UrlCandidate(candidate, size, tier));
        }
    }

    public static boolean isUnderBase(URI baseDirUri, URI targetUri) {
        if (baseDirUri == null || targetUri == null) {
            return false;
        }
        if (!String.valueOf(baseDirUri.getScheme()).equalsIgnoreCase(String.valueOf(targetUri.getScheme()))) {
            return false;
        }
        if (!String.valueOf(baseDirUri.getHost()).equalsIgnoreCase(String.valueOf(targetUri.getHost()))) {
            return false;
        }
        int basePort = effectivePort(baseDirUri);
        int targetPort = effectivePort(targetUri);
        if (basePort != targetPort) {
            return false;
        }
        String basePath = normalizeDirPath(baseDirUri.getRawPath());
        String targetPath = targetUri.getRawPath() == null ? "/" : targetUri.getRawPath();
        return targetPath.startsWith(basePath);
    }

    public static String extractRelativePathUnderBase(URI baseDirUri, URI targetUri) {
        if (!isUnderBase(baseDirUri, targetUri)) {
            return null;
        }
        String basePath = normalizeDirPath(baseDirUri.getRawPath());
        String targetPath = targetUri.getRawPath();
        String rel = targetPath.substring(basePath.length());
        while (rel.startsWith("/")) {
            rel = rel.substring(1);
        }
        return rel.isEmpty() ? null : rel;
    }

    public static URI rewriteUrlToOrigin(URI publicBaseDirUri, URI originBaseDirUri, URI targetUri) {
        if (originBaseDirUri == null || targetUri == null) {
            return targetUri;
        }
        String rel = extractRelativePathUnderBase(publicBaseDirUri, targetUri);
        if (rel == null) {
            return targetUri;
        }
        String originBaseStr = originBaseDirUri.toASCIIString();
        if (!originBaseStr.endsWith("/")) {
            originBaseStr = originBaseStr + "/";
        }
        return URI.create(originBaseStr + rel);
    }

    public static URI ensureDirectoryUri(URI uri) {
        String s = uri.toASCIIString();
        if (s.endsWith("/")) {
            return uri;
        }
        return URI.create(s + "/");
    }

    private static String normalizeDirPath(String rawPath) {
        if (rawPath == null || rawPath.isEmpty()) {
            return "/";
        }
        return rawPath.endsWith("/") ? rawPath : rawPath + "/";
    }

    private static int effectivePort(URI uri) {
        if (uri.getPort() > 0) {
            return uri.getPort();
        }
        String scheme = uri.getScheme() == null ? "" : uri.getScheme().toLowerCase(Locale.ROOT);
        return "https".equals(scheme) ? 443 : 80;
    }
}
