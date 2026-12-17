package dev.chiffonupdater.core.mrpack;

import dev.chiffonupdater.core.download.AtomicFileOps;
import dev.chiffonupdater.core.env.EnvironmentSpec;
import dev.chiffonupdater.core.json.JsonValue;
import dev.chiffonupdater.core.json.JsonWriter;
import dev.chiffonupdater.core.json.StrictJsonParser;
import dev.chiffonupdater.core.mod.ModLoaderType;
import dev.chiffonupdater.core.modrinth.ModrinthApiClient;
import dev.chiffonupdater.core.modrinth.ModrinthApiException;
import dev.chiffonupdater.core.modrinth.ModrinthClientConfig;
import dev.chiffonupdater.core.modrinth.ModrinthModels;
import dev.chiffonupdater.core.mrpack.MrpackModels.OfficialUpdaterResolutionException;
import dev.chiffonupdater.core.mrpack.MrpackModels.OfficialUpdaterResolutionException.ErrorCode;
import dev.chiffonupdater.core.mrpack.MrpackModels.ResolvedOfficialUpdater;
import dev.chiffonupdater.core.packwiz.PackUrlEncoder;
import dev.chiffonupdater.core.security.HostPolicy;

import java.net.URI;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Objects;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;
import java.util.regex.Pattern;

/**
 * Resolves the official Chiffon Updater Mod release from Modrinth's hardcoded
 * {@link ChiffonOfficialReleaseSpec#MODRINTH_PROJECT_ID}, with optional whitelisted public mirror fallback,
 * strict anti-poisoning URL/hash validation, and lightweight TTL caching.
 */
public final class ModrinthOfficialUpdaterResolver {
    public static final Duration DEFAULT_CACHE_TTL = Duration.ofMinutes(10);

    private static final Pattern HEX_SHA512 = Pattern.compile("^[0-9a-f]{128}$");
    private static final Pattern HEX_SHA1 = Pattern.compile("^[0-9a-f]{40}$");
    private static final Pattern SAFE_VERSION_ID = Pattern.compile("^[A-Za-z0-9_-]{4,32}$");
    private static final Pattern SAFE_JAR_FILENAME = Pattern.compile("^[A-Za-z0-9._+-]+\\.jar$");

    private final String pinnedProjectId;
    private final ModrinthApiClient injectedPrimaryClient;
    private volatile ModrinthApiClient lazyPrimaryClient;
    private final ModrinthApiClient customMirrorClient;
    private final Set<String> whitelistedMirrorHosts;
    private final Clock clock;
    private final Duration cacheTtl;
    private final Path diskCacheFile;
    private final Map<CacheKey, CachedEntry> memoryCache = new ConcurrentHashMap<>();

    public ModrinthOfficialUpdaterResolver() {
        this(null, DEFAULT_CACHE_TTL);
    }

    public ModrinthOfficialUpdaterResolver(Path diskCacheFile, Duration cacheTtl) {
        this(
                ChiffonOfficialReleaseSpec.MODRINTH_PROJECT_ID,
                null,
                null,
                ModrinthClientConfig.KNOWN_MODRINTH_MIRROR_HOSTS,
                Clock.systemUTC(),
                cacheTtl != null ? cacheTtl : DEFAULT_CACHE_TTL,
                diskCacheFile
        );
    }

    /**
     * Package-private test constructor allowing deterministic offline JUnit 5 tests to inject a simulated
     * {@code projectId} and local mock {@link ModrinthApiClient} instances without exposing any production
     * configuration or environment override backdoor.
     */
    ModrinthOfficialUpdaterResolver(
            String pinnedProjectId,
            ModrinthApiClient primaryOfficialClient,
            ModrinthApiClient customMirrorClient,
            Set<String> whitelistedMirrorHosts,
            Clock clock,
            Duration cacheTtl,
            Path diskCacheFile
    ) {
        this.pinnedProjectId = Objects.requireNonNull(pinnedProjectId, "pinnedProjectId");
        this.injectedPrimaryClient = primaryOfficialClient;
        this.customMirrorClient = customMirrorClient;
        Set<String> normalizedMirrors = new LinkedHashSet<>();
        if (whitelistedMirrorHosts != null) {
            for (String h : whitelistedMirrorHosts) {
                if (h != null && !h.isBlank()) {
                    normalizedMirrors.add(HostPolicy.normalizeAndValidateHost(h));
                }
            }
        }
        this.whitelistedMirrorHosts = Set.copyOf(normalizedMirrors);
        this.clock = clock != null ? clock : Clock.systemUTC();
        this.cacheTtl = (cacheTtl != null && !cacheTtl.isNegative()) ? cacheTtl : DEFAULT_CACHE_TTL;
        this.diskCacheFile = diskCacheFile;
    }

    /**
     * Test factory restricted to package/test callers within {@code dev.chiffonupdater.core.mrpack}
     * (or explicitly used by cross-module unit tests in {@code :server} / {@code :cli}).
     */
    public static ModrinthOfficialUpdaterResolver createForTesting(
            String testProjectId,
            ModrinthApiClient primaryOfficialClient,
            ModrinthApiClient mirrorClient,
            Set<String> whitelistedMirrorHosts,
            Clock clock,
            Duration cacheTtl,
            Path diskCacheFile
    ) {
        return new ModrinthOfficialUpdaterResolver(
                testProjectId,
                primaryOfficialClient,
                mirrorClient,
                whitelistedMirrorHosts,
                clock,
                cacheTtl,
                diskCacheFile
        );
    }

    public boolean isOfficialProjectIdConfigured() {
        return ChiffonOfficialReleaseSpec.isValidConfiguredProjectId(pinnedProjectId);
    }

    public String pinnedProjectId() {
        return pinnedProjectId;
    }

    public ResolvedOfficialUpdater resolve(
            EnvironmentSpec env,
            String requestedVersionNumber,
            String optionalMirrorHost
    ) {
        if (env == null || env.minecraft().isEmpty() || env.loader().isEmpty()) {
            throw new OfficialUpdaterResolutionException(
                    ErrorCode.UNSUPPORTED_ENVIRONMENT,
                    "Missing Minecraft version or loader declaration in environment specification. "
                            + "Supported in-game Mod targets: " + ChiffonOfficialReleaseSpec.supportedTargetsSummary()
            );
        }
        return resolve(env.minecraft().get(), env.loader().get().type(), requestedVersionNumber, optionalMirrorHost);
    }

    public ResolvedOfficialUpdater resolve(
            String mcVersion,
            ModLoaderType loaderType,
            String requestedVersionNumber,
            String optionalMirrorHost
    ) {
        // 1. Pre-flight guard: unsupported environment (never silently bundle incompatible JAR)
        if (!ChiffonOfficialReleaseSpec.isInGameModSupported(mcVersion, loaderType)) {
            String mcLabel = (mcVersion == null || mcVersion.isBlank()) ? "unknown" : mcVersion.trim();
            String loaderLabel = loaderType != null ? loaderType.displayName() : "Unknown";
            throw new OfficialUpdaterResolutionException(
                    ErrorCode.UNSUPPORTED_ENVIRONMENT,
                    "In-game Chiffon Updater Mod does not support MC " + mcLabel + " (" + loaderLabel + "). "
                            + "Supported in-game Mod matrix: " + ChiffonOfficialReleaseSpec.supportedTargetsSummary() + ". "
                            + "Legacy or Vanilla environments require the upcoming standalone Chiffon Launcher."
            );
        }

        // 2. Pre-flight guard: placeholder project_id (NEVER send 404 request or silently downgrade to local JAR)
        if (!isOfficialProjectIdConfigured()) {
            throw new OfficialUpdaterResolutionException(
                    ErrorCode.PROJECT_ID_NOT_CONFIGURED,
                    "This pre-release build still uses placeholder Modrinth project ID ("
                            + ChiffonOfficialReleaseSpec.PLACEHOLDER_MODRINTH_PROJECT_ID
                            + "). Default modrinth_official export is blocked until Modrinth review assigns the permanent ID. "
                            + "For offline or pre-release local testing, explicitly enable local_override (Workbench checkbox) "
                            + "or pass --allow-local-updater-jar <path> (CLI)."
            );
        }

        String normMc = mcVersion.trim();
        String normReqVer = (requestedVersionNumber == null || requestedVersionNumber.isBlank())
                ? ""
                : requestedVersionNumber.trim();
        String effectiveMirrorHost = normalizeWhitelistedMirror(optionalMirrorHost);

        CacheKey key = new CacheKey(pinnedProjectId, normMc, loaderType.jsonValue(), normReqVer, effectiveMirrorHost);
        ResolvedOfficialUpdater cached = readCache(key);
        if (cached != null) {
            return cached;
        }

        // 3. Query official Modrinth API first; fallback to whitelisted public mirror ONLY on network/HTTP failure
        List<ModrinthModels.VersionInfo> versions;
        String metadataSource = "official_api";
        try {
            versions = getPrimaryOfficialClient().getProjectVersions(pinnedProjectId, normMc, loaderType);
        } catch (ModrinthApiException primaryEx) {
            MirrorClient fallback = resolveMirrorClient(effectiveMirrorHost);
            if (fallback == null) {
                throw new OfficialUpdaterResolutionException(
                        ErrorCode.NETWORK_ERROR,
                        "Failed to query official Modrinth API for Chiffon Updater: " + primaryEx.getMessage(),
                        primaryEx
                );
            }
            try {
                versions = fallback.client().getProjectVersions(pinnedProjectId, normMc, loaderType);
                metadataSource = "mirror_api:" + fallback.host();
            } catch (ModrinthApiException mirrorEx) {
                throw new OfficialUpdaterResolutionException(
                        ErrorCode.NETWORK_ERROR,
                        "Failed to query both official Modrinth API (" + primaryEx.getMessage()
                                + ") and mirror fallback (" + mirrorEx.getMessage() + ")",
                        mirrorEx
                );
            }
        }

        // 4. Deterministic version selection
        ModrinthModels.VersionInfo selected = selectVersion(versions, normMc, loaderType, normReqVer);

        // 5. Mandatory anti-poisoning validation & canonical download URL locking (before caching!)
        ResolvedOfficialUpdater validated = validateAndCanonicalize(
                selected, normMc, loaderType, effectiveMirrorHost, metadataSource
        );

        writeCache(key, validated);
        return validated;
    }

    public void clearCache() {
        memoryCache.clear();
    }

    private ModrinthModels.VersionInfo selectVersion(
            List<ModrinthModels.VersionInfo> versions,
            String mcVersion,
            ModLoaderType loaderType,
            String requestedVersionNumber
    ) {
        String loaderSlug = loaderType.modrinthLoaderSlug();
        List<ModrinthModels.VersionInfo> compatible = new ArrayList<>();
        for (ModrinthModels.VersionInfo v : versions) {
            if (v == null) {
                continue;
            }
            boolean mcMatch = v.gameVersions().stream().anyMatch(gv -> gv != null && gv.trim().equalsIgnoreCase(mcVersion));
            boolean loaderMatch = loaderSlug != null
                    && v.loaders().stream().anyMatch(l -> l != null && l.trim().equalsIgnoreCase(loaderSlug));
            if (mcMatch && loaderMatch) {
                compatible.add(v);
            }
        }

        if (!requestedVersionNumber.isEmpty()) {
            for (ModrinthModels.VersionInfo v : compatible) {
                if (requestedVersionNumber.equalsIgnoreCase(v.versionNumber())
                        || requestedVersionNumber.equals(v.id())) {
                    return v;
                }
            }
            throw new OfficialUpdaterResolutionException(
                    ErrorCode.NO_MATCHING_VERSION,
                    "Requested official Chiffon Updater version '" + requestedVersionNumber
                            + "' was not found for MC " + mcVersion + " (" + loaderType.displayName() + ")."
            );
        }

        List<ModrinthModels.VersionInfo> releases = compatible.stream()
                .filter(v -> "release".equalsIgnoreCase(v.versionType()))
                .sorted(Comparator
                        .comparing((ModrinthModels.VersionInfo v) -> parsePublishedEpochMillis(v.datePublished()), Comparator.reverseOrder())
                        .thenComparing(v -> v.datePublished() != null ? v.datePublished() : "", Comparator.reverseOrder())
                        .thenComparing(v -> v.id() != null ? v.id() : "", Comparator.reverseOrder()))
                .toList();

        if (releases.isEmpty()) {
            throw new OfficialUpdaterResolutionException(
                    ErrorCode.NO_MATCHING_VERSION,
                    "No official stable ('release') Chiffon Updater version found on Modrinth for MC "
                            + mcVersion + " (" + loaderType.displayName() + ")."
            );
        }
        return releases.get(0);
    }

    private ResolvedOfficialUpdater validateAndCanonicalize(
            ModrinthModels.VersionInfo version,
            String mcVersion,
            ModLoaderType loaderType,
            String effectiveMirrorHost,
            String metadataSource
    ) {
        if (!pinnedProjectId.equals(version.projectId())) {
            throw new OfficialUpdaterResolutionException(
                    ErrorCode.UNTRUSTED_METADATA,
                    "Modrinth metadata project_id mismatch: expected '" + pinnedProjectId
                            + "', got '" + version.projectId() + "'."
            );
        }
        String versionId = version.id() != null ? version.id().trim() : "";
        if (!SAFE_VERSION_ID.matcher(versionId).matches()) {
            throw new OfficialUpdaterResolutionException(
                    ErrorCode.UNTRUSTED_METADATA,
                    "Modrinth metadata contains invalid version_id: '" + versionId + "'."
            );
        }

        ModrinthModels.VersionFile primary = version.primaryFile();
        if (primary == null) {
            throw new OfficialUpdaterResolutionException(
                    ErrorCode.UNTRUSTED_METADATA,
                    "Modrinth version '" + versionId + "' has no primary file."
            );
        }
        if (primary.size() <= 0L) {
            throw new OfficialUpdaterResolutionException(
                    ErrorCode.UNTRUSTED_METADATA,
                    "Modrinth version '" + versionId + "' primary file has invalid size: " + primary.size()
            );
        }

        String filename = primary.filename().trim();
        if (!SAFE_JAR_FILENAME.matcher(filename).matches() || filename.contains("..")) {
            throw new OfficialUpdaterResolutionException(
                    ErrorCode.UNTRUSTED_METADATA,
                    "Modrinth primary file has unsafe filename: '" + filename + "'."
            );
        }

        String sha512 = primary.sha512() != null ? primary.sha512().trim().toLowerCase(Locale.ROOT) : "";
        String sha1 = primary.sha1() != null ? primary.sha1().trim().toLowerCase(Locale.ROOT) : "";
        if (!HEX_SHA512.matcher(sha512).matches()) {
            throw new OfficialUpdaterResolutionException(
                    ErrorCode.UNTRUSTED_METADATA,
                    "Modrinth primary file is missing a valid 128-char hex SHA-512 digest."
            );
        }
        if (!HEX_SHA1.matcher(sha1).matches()) {
            throw new OfficialUpdaterResolutionException(
                    ErrorCode.UNTRUSTED_METADATA,
                    "Modrinth primary file is missing a valid 40-char hex SHA-1 digest."
            );
        }

        // Anti-poisoning URL validation & forced canonicalization to https://cdn.modrinth.com/data/<projectId>/versions/<versionId>/...
        String canonicalPath = validateAndExtractCanonicalCdnPath(primary.url(), versionId);
        String canonicalOfficialUrl = "https://" + ChiffonOfficialReleaseSpec.OFFICIAL_CDN_HOST + canonicalPath;

        // Re-parse canonicalOfficialUrl as final defense-in-depth invariant
        URI verifiedOfficial = parseStrictHttpsUri(canonicalOfficialUrl);
        if (!ChiffonOfficialReleaseSpec.OFFICIAL_CDN_HOST.equals(verifiedOfficial.getHost().toLowerCase(Locale.ROOT))
                || !verifiedOfficial.getRawPath().startsWith("/data/" + pinnedProjectId + "/versions/" + versionId + "/")) {
            throw new OfficialUpdaterResolutionException(
                    ErrorCode.UNTRUSTED_METADATA,
                    "Canonical official download URL failed post-normalization verification."
            );
        }

        List<String> downloads = new ArrayList<>(2);
        downloads.add(canonicalOfficialUrl);
        if (!effectiveMirrorHost.isEmpty() && isPureAsciiPath(canonicalPath)) {
            downloads.add("https://" + effectiveMirrorHost + canonicalPath);
        }

        return new ResolvedOfficialUpdater(
                pinnedProjectId,
                versionId,
                version.versionNumber(),
                version.versionType(),
                version.datePublished(),
                mcVersion,
                loaderType,
                filename,
                primary.size(),
                sha1,
                sha512,
                downloads,
                metadataSource
        );
    }

    private String validateAndExtractCanonicalCdnPath(String rawUrl, String versionId) {
        if (rawUrl == null || rawUrl.isBlank()) {
            throw new OfficialUpdaterResolutionException(
                    ErrorCode.UNTRUSTED_METADATA,
                    "Modrinth primary file URL is blank."
            );
        }
        String normalized;
        try {
            normalized = PackUrlEncoder.normalizeRedirectLocation(rawUrl.trim());
        } catch (IllegalArgumentException e) {
            throw new OfficialUpdaterResolutionException(
                    ErrorCode.UNTRUSTED_METADATA,
                    "Malformed download URL in Modrinth metadata: " + rawUrl,
                    e
            );
        }

        URI uri = parseStrictHttpsUri(normalized);
        String host = uri.getHost().toLowerCase(Locale.ROOT);
        boolean allowedHost = ChiffonOfficialReleaseSpec.OFFICIAL_CDN_HOST.equals(host)
                || whitelistedMirrorHosts.contains(host);
        if (!allowedHost) {
            throw new OfficialUpdaterResolutionException(
                    ErrorCode.UNTRUSTED_METADATA,
                    "Rejected untrusted download host in Modrinth metadata: '" + host
                            + "' (only '" + ChiffonOfficialReleaseSpec.OFFICIAL_CDN_HOST
                            + "' or whitelisted public mirrors are accepted)."
            );
        }

        String rawPath = uri.getRawPath();
        if (rawPath == null || rawPath.isBlank()) {
            throw new OfficialUpdaterResolutionException(
                    ErrorCode.UNTRUSTED_METADATA,
                    "Modrinth download URL has empty path."
            );
        }
        String lowerPath = rawPath.toLowerCase(Locale.ROOT);
        if (lowerPath.contains("..")
                || lowerPath.contains("//")
                || lowerPath.contains("\\")
                || lowerPath.contains("%2e")
                || lowerPath.contains("%2f")
                || lowerPath.contains("%5c")
                || lowerPath.contains("%00")) {
            throw new OfficialUpdaterResolutionException(
                    ErrorCode.UNTRUSTED_METADATA,
                    "Rejected download URL path containing traversal or encoded delimiter sequence: " + rawPath
            );
        }

        String expectedPrefix = "/data/" + pinnedProjectId + "/versions/" + versionId + "/";
        if (!rawPath.startsWith(expectedPrefix)) {
            throw new OfficialUpdaterResolutionException(
                    ErrorCode.UNTRUSTED_METADATA,
                    "Rejected download URL path '" + rawPath + "' (must start with '" + expectedPrefix + "')."
            );
        }
        String tail = rawPath.substring(expectedPrefix.length());
        if (tail.isEmpty() || tail.contains("/") || !lowerPath.endsWith(".jar")) {
            throw new OfficialUpdaterResolutionException(
                    ErrorCode.UNTRUSTED_METADATA,
                    "Rejected download URL path with unexpected file segment: " + rawPath
            );
        }
        return rawPath;
    }

    private static URI parseStrictHttpsUri(String url) {
        URI uri;
        try {
            uri = URI.create(url);
        } catch (IllegalArgumentException e) {
            throw new OfficialUpdaterResolutionException(
                    ErrorCode.UNTRUSTED_METADATA,
                    "Invalid URI syntax in Modrinth metadata: " + url,
                    e
            );
        }
        if (!"https".equalsIgnoreCase(uri.getScheme())) {
            throw new OfficialUpdaterResolutionException(
                    ErrorCode.UNTRUSTED_METADATA,
                    "Rejected non-HTTPS download URL in Modrinth metadata: " + url
            );
        }
        if (uri.getHost() == null || uri.getHost().isBlank()) {
            throw new OfficialUpdaterResolutionException(
                    ErrorCode.UNTRUSTED_METADATA,
                    "Download URL in Modrinth metadata has no host: " + url
            );
        }
        if (uri.getRawUserInfo() != null || uri.getPort() != -1 || uri.getRawQuery() != null || uri.getRawFragment() != null) {
            throw new OfficialUpdaterResolutionException(
                    ErrorCode.UNTRUSTED_METADATA,
                    "Rejected download URL with userinfo, explicit port, query, or fragment: " + url
            );
        }
        return uri;
    }

    private String normalizeWhitelistedMirror(String optionalMirrorHost) {
        if (optionalMirrorHost == null || optionalMirrorHost.isBlank()) {
            return "";
        }
        String trimmed = optionalMirrorHost.trim();
        if (trimmed.regionMatches(true, 0, "https://", 0, 8)) {
            URI parsed = URI.create(trimmed);
            trimmed = parsed.getHost() != null ? parsed.getHost() : trimmed;
        } else if (trimmed.regionMatches(true, 0, "http://", 0, 7)) {
            throw new OfficialUpdaterResolutionException(
                    ErrorCode.UNTRUSTED_METADATA,
                    "Modrinth mirror host must use HTTPS (no http://): " + optionalMirrorHost
            );
        }
        String normalized = HostPolicy.normalizeAndValidateHost(trimmed);
        if (!whitelistedMirrorHosts.contains(normalized)) {
            throw new OfficialUpdaterResolutionException(
                    ErrorCode.UNTRUSTED_METADATA,
                    "Mirror host '" + normalized + "' is not in the whitelisted public Modrinth mirrors "
                            + whitelistedMirrorHosts + "."
            );
        }
        return normalized;
    }

    private ModrinthApiClient getPrimaryOfficialClient() {
        if (injectedPrimaryClient != null) {
            return injectedPrimaryClient;
        }
        ModrinthApiClient client = lazyPrimaryClient;
        if (client == null) {
            synchronized (this) {
                client = lazyPrimaryClient;
                if (client == null) {
                    client = new ModrinthApiClient(ModrinthClientConfig.defaults());
                    lazyPrimaryClient = client;
                }
            }
        }
        return client;
    }

    private MirrorClient resolveMirrorClient(String effectiveMirrorHost) {
        if (customMirrorClient != null) {
            String host = (effectiveMirrorHost != null && !effectiveMirrorHost.isBlank())
                    ? effectiveMirrorHost
                    : (whitelistedMirrorHosts.isEmpty()
                            ? "custom"
                            : whitelistedMirrorHosts.iterator().next());
            return new MirrorClient(customMirrorClient, host);
        }
        if (effectiveMirrorHost != null && !effectiveMirrorHost.isBlank()) {
            return new MirrorClient(
                    new ModrinthApiClient(ModrinthClientConfig.withMirror(effectiveMirrorHost, false)),
                    effectiveMirrorHost
            );
        }
        // Default fallback to built-in known public mirror (mod.mcimirror.top) if official API fails
        if (!whitelistedMirrorHosts.isEmpty()) {
            String firstMirror = whitelistedMirrorHosts.iterator().next();
            return new MirrorClient(
                    new ModrinthApiClient(ModrinthClientConfig.withMirror(firstMirror, false)),
                    firstMirror
            );
        }
        return null;
    }

    private record MirrorClient(ModrinthApiClient client, String host) {
    }

    private ResolvedOfficialUpdater readCache(CacheKey key) {
        if (cacheTtl.isZero()) {
            return null;
        }
        long nowMs = clock.millis();
        CachedEntry mem = memoryCache.get(key);
        if (mem != null && nowMs < mem.expiresAtMs()) {
            return mem.value();
        }
        if (diskCacheFile != null && Files.isRegularFile(diskCacheFile)) {
            try {
                JsonValue.JsonObject root = StrictJsonParser.parseObject(Files.readAllBytes(diskCacheFile));
                if (root.get(key.storageKey()) instanceof JsonValue.JsonObject entryObj) {
                    long expiresAt = optLong(entryObj, "expires_at_ms", 0L);
                    if (nowMs < expiresAt && entryObj.get("value") instanceof JsonValue.JsonObject valObj) {
                        ResolvedOfficialUpdater restored = restoreAndRevalidateFromCache(valObj, key);
                        if (restored != null) {
                            memoryCache.put(key, new CachedEntry(restored, expiresAt));
                            return restored;
                        }
                    }
                }
            } catch (Exception ignored) {
                // Corrupted or stale disk cache is safely ignored and re-fetched
            }
        }
        return null;
    }

    private void writeCache(CacheKey key, ResolvedOfficialUpdater value) {
        if (cacheTtl.isZero()) {
            return;
        }
        long expiresAt = clock.millis() + cacheTtl.toMillis();
        memoryCache.put(key, new CachedEntry(value, expiresAt));
        if (diskCacheFile != null) {
            try {
                Map<String, JsonValue> all = new LinkedHashMap<>();
                if (Files.isRegularFile(diskCacheFile)) {
                    try {
                        JsonValue.JsonObject existing = StrictJsonParser.parseObject(Files.readAllBytes(diskCacheFile));
                        all.putAll(existing.members());
                    } catch (Exception ignored) {
                    }
                }
                Map<String, JsonValue> entry = new LinkedHashMap<>();
                entry.put("expires_at_ms", JsonValue.JsonNumber.of(expiresAt));
                entry.put("value", value.toPreviewJson());
                all.put(key.storageKey(), new JsonValue.JsonObject(entry));
                AtomicFileOps.writeAtomically(diskCacheFile, JsonWriter.writePrettyBytes(new JsonValue.JsonObject(all)));
            } catch (Exception ignored) {
                // Best-effort disk cache write
            }
        }
    }

    private ResolvedOfficialUpdater restoreAndRevalidateFromCache(JsonValue.JsonObject obj, CacheKey key) {
        try {
            String proj = reqStr(obj, "project_id");
            String verId = reqStr(obj, "version_id");
            String verNum = reqStr(obj, "version_number");
            String verType = reqStr(obj, "version_type");
            String datePub = optStr(obj, "date_published", "");
            String filename = reqStr(obj, "filename");
            long fileSize = optLong(obj, "file_size", -1L);
            String sha1 = reqStr(obj, "sha1");
            String sha512 = reqStr(obj, "sha512");
            List<String> downloads = new ArrayList<>();
            if (obj.get("downloads") instanceof JsonValue.JsonArray arr) {
                for (JsonValue v : arr.elements()) {
                    if (v instanceof JsonValue.JsonString s) {
                        downloads.add(s.value());
                    }
                }
            }
            if (downloads.isEmpty()) {
                return null;
            }
            ModLoaderType loader = ModLoaderType.parseDeclared(key.loader());
            ModrinthModels.VersionInfo synthetic = new ModrinthModels.VersionInfo(
                    verId, proj, verNum, verNum, verType, datePub,
                    List.of(key.mcVersion()), List.of(loader.modrinthLoaderSlug()), List.of(),
                    List.of(new ModrinthModels.VersionFile(filename, downloads.get(0), fileSize, true, sha512, sha1))
            );
            return validateAndCanonicalize(synthetic, key.mcVersion(), loader, key.mirrorHost(), "cache");
        } catch (Exception e) {
            return null;
        }
    }

    private static long parsePublishedEpochMillis(String isoTimestamp) {
        if (isoTimestamp == null || isoTimestamp.isBlank()) {
            return Long.MIN_VALUE;
        }
        try {
            return Instant.parse(isoTimestamp.trim()).toEpochMilli();
        } catch (Exception ignored) {
            return Long.MIN_VALUE;
        }
    }

    private static boolean isPureAsciiPath(String rawPath) {
        for (int i = 0; i < rawPath.length(); i++) {
            char c = rawPath.charAt(i);
            if (c >= 0x80) {
                return false;
            }
            if (c == '%' && i + 2 < rawPath.length()) {
                int hi = Character.digit(rawPath.charAt(i + 1), 16);
                int lo = Character.digit(rawPath.charAt(i + 2), 16);
                if (hi >= 8 && lo >= 0) {
                    return false;
                }
            }
        }
        return true;
    }

    private static String reqStr(JsonValue.JsonObject obj, String key) {
        JsonValue v = obj.get(key);
        if (v instanceof JsonValue.JsonString s && !s.value().isBlank()) {
            return s.value();
        }
        throw new IllegalArgumentException("Missing string field: " + key);
    }

    private static String optStr(JsonValue.JsonObject obj, String key, String fallback) {
        JsonValue v = obj.get(key);
        return (v instanceof JsonValue.JsonString s) ? s.value() : fallback;
    }

    private static long optLong(JsonValue.JsonObject obj, String key, long fallback) {
        JsonValue v = obj.get(key);
        if (v instanceof JsonValue.JsonNumber n && n.isInteger()) {
            try {
                return n.asLongExact();
            } catch (NumberFormatException ignored) {
            }
        }
        return fallback;
    }

    private record CacheKey(
            String projectId,
            String mcVersion,
            String loader,
            String requestedVersion,
            String mirrorHost
    ) {
        String storageKey() {
            return projectId + "|" + mcVersion + "|" + loader + "|" + requestedVersion + "|" + mirrorHost;
        }
    }

    private record CachedEntry(ResolvedOfficialUpdater value, long expiresAtMs) {
    }
}
