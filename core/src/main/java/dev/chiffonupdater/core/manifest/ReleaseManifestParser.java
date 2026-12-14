package dev.chiffonupdater.core.manifest;

import dev.chiffonupdater.core.bundle.BundleSpec;
import dev.chiffonupdater.core.crypto.HashUtil;
import dev.chiffonupdater.core.download.UrlValidator;
import dev.chiffonupdater.core.env.EnvironmentSpec;
import dev.chiffonupdater.core.env.EnvironmentVersion;
import dev.chiffonupdater.core.env.LoaderSpec;
import dev.chiffonupdater.core.ffmpeg.RuntimePlatform;
import dev.chiffonupdater.core.json.JsonValue;
import dev.chiffonupdater.core.mcef.McefPlatformSpec;
import dev.chiffonupdater.core.mod.ModLoaderType;
import dev.chiffonupdater.core.security.HostPolicy;
import dev.chiffonupdater.core.security.PackVersion;
import dev.chiffonupdater.core.security.PathSafetyPolicy;
import dev.chiffonupdater.core.security.SecurityPolicyException;
import dev.chiffonupdater.core.security.SensitiveFilePolicy;

import java.net.URI;
import java.time.OffsetDateTime;
import java.time.format.DateTimeParseException;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;
import java.util.OptionalInt;
import java.util.OptionalLong;
import java.util.Set;

/**
 * Strict parser and validator for {@code release.json} (§12.2 &amp; §12.4).
 * Should only be invoked on bytes whose Ed25519 signature has already been verified.
 */
public final class ReleaseManifestParser {
    private ReleaseManifestParser() {
    }

    public static ReleaseManifest parse(JsonValue.JsonObject root, HostPolicy hostPolicy) {
        Objects.requireNonNull(hostPolicy, "hostPolicy");
        return parse(root, UrlValidator.fromHostPolicy(hostPolicy));
    }

    public static ReleaseManifest parse(JsonValue.JsonObject root, UrlValidator urlValidator) {
        Objects.requireNonNull(root, "root");
        Objects.requireNonNull(urlValidator, "urlValidator");

        int schemaVersion = requireInt(root, "schema_version");
        if (schemaVersion != ReleaseManifest.CURRENT_SCHEMA_VERSION) {
            throw manifestError("Unsupported schema_version " + schemaVersion
                    + " (expected " + ReleaseManifest.CURRENT_SCHEMA_VERSION + ")");
        }

        String version = requireNonBlankString(root, "version");
        try {
            PackVersion.parse(version);
        } catch (SecurityPolicyException e) {
            throw manifestError("Invalid 'version': " + e.getMessage(), e);
        }

        String channel = requireNonBlankString(root, "channel");
        String publishedRaw = requireNonBlankString(root, "published");
        OffsetDateTime published;
        try {
            published = OffsetDateTime.parse(publishedRaw);
        } catch (DateTimeParseException e) {
            throw manifestError("Invalid ISO-8601 timestamp in 'published': " + publishedRaw, e);
        }

        String keyId = requireNonBlankString(root, "key_id");
        PackReference pack = parsePackReference(root, urlValidator);
        Optional<AnnouncementContent> announcement = parseAnnouncement(root);
        Map<String, FfmpegArtifact> ffmpeg = parseFfmpegMap(root, urlValidator);
        OptionalLong maxFileBytes = parseMaxFileBytes(root);
        List<OptionalGroupSpec> optionalGroups = parseOptionalGroups(root);
        List<OptionalCategorySpec> optionalCategories = parseOptionalCategories(root);
        List<OptionalItemSpec> optionalItems = parseOptionalItems(root, urlValidator);
        Optional<ServerIndexReference> serverIndex = parseServerIndexReference(root, urlValidator);
        Optional<AgreementManifest> agreement = parseAgreement(root);
        Optional<EnvironmentSpec> environment = parseEnvironment(root);
        Optional<String> packId = parseOptionalPackId(root);
        Map<String, McefRuntimeArtifact> mcefRuntime = parseMcefRuntimeMap(root, urlValidator, optionalGroups, optionalItems);
        List<OptionalGroupSpec> effectiveOptionalGroups = enforceRestartModeForMcefGroups(optionalGroups, mcefRuntime);
        List<OptionalItemSpec> effectiveOptionalItems = enforceRestartModeForMcefItems(optionalItems, mcefRuntime);
        List<BundleSpec> bundles = parseBundles(root, "bundles", urlValidator);
        List<BundleSpec> serverBundles = parseBundles(root, "server_bundles", urlValidator);

        return new ReleaseManifest(
                schemaVersion,
                version,
                channel,
                published,
                publishedRaw,
                keyId,
                pack,
                announcement,
                ffmpeg,
                maxFileBytes,
                effectiveOptionalGroups,
                serverIndex,
                agreement,
                environment,
                packId,
                mcefRuntime,
                optionalCategories,
                effectiveOptionalItems,
                bundles,
                serverBundles
        );
    }

    private static final java.util.regex.Pattern PACK_ID_PATTERN =
            java.util.regex.Pattern.compile("^[A-Za-z0-9._-]{1,64}$");

    private static Optional<String> parseOptionalPackId(JsonValue.JsonObject root) {
        JsonValue val = root.get("pack_id");
        if (val == null || val instanceof JsonValue.JsonNull) {
            return Optional.empty();
        }
        if (!(val instanceof JsonValue.JsonString str)) {
            throw manifestError("'pack_id' must be a string");
        }
        if (str.value().isBlank()) {
            return Optional.empty();
        }
        String trimmed = str.value().trim();
        if (!PACK_ID_PATTERN.matcher(trimmed).matches()) {
            throw manifestError("'pack_id' must match [A-Za-z0-9._-]{1,64}, got '" + trimmed + "'");
        }
        return Optional.of(trimmed);
    }

    private static Optional<EnvironmentSpec> parseEnvironment(JsonValue.JsonObject root) {
        JsonValue val = root.get("environment");
        if (val == null || val instanceof JsonValue.JsonNull) {
            return Optional.empty();
        }
        if (!(val instanceof JsonValue.JsonObject obj)) {
            throw manifestError("'environment' must be an object");
        }

        Optional<String> minecraftLegacy = parseOptionalMcVersionField(obj, "minecraft");
        Optional<String> minecraftStd = parseOptionalMcVersionField(obj, "minecraft_version");
        if (minecraftLegacy.isPresent() && minecraftStd.isPresent()
                && !minecraftLegacy.get().equalsIgnoreCase(minecraftStd.get())) {
            throw manifestError("Conflicting 'environment.minecraft' (" + minecraftLegacy.get()
                    + ") and 'environment.minecraft_version' (" + minecraftStd.get() + ")");
        }
        Optional<String> minecraft = minecraftStd.isPresent() ? minecraftStd : minecraftLegacy;

        Optional<LoaderSpec> loader = Optional.empty();
        JsonValue loaderVal = obj.get("loader");
        if (loaderVal != null && !(loaderVal instanceof JsonValue.JsonNull)) {
            if (!(loaderVal instanceof JsonValue.JsonObject loaderObj)) {
                throw manifestError("'environment.loader' must be an object");
            }
            String rawType = requireNonBlankString(loaderObj, "type", "environment.loader.type");
            ModLoaderType loaderType;
            try {
                loaderType = ModLoaderType.parseDeclared(rawType);
            } catch (IllegalArgumentException e) {
                throw manifestError("Invalid 'environment.loader.type': " + e.getMessage(), e);
            }
            String loaderVer = "";
            JsonValue lvVal = loaderObj.get("version");
            if (lvVal != null && !(lvVal instanceof JsonValue.JsonNull)) {
                if (!(lvVal instanceof JsonValue.JsonString lvStr)) {
                    throw manifestError("'environment.loader.version' must be a string");
                }
                loaderVer = lvStr.value().trim();
            }
            if (!loaderVer.isEmpty()) {
                try {
                    EnvironmentVersion.validateMinecraftVersion(loaderVer);
                } catch (IllegalArgumentException e) {
                    throw manifestError("Invalid 'environment.loader.version': " + e.getMessage(), e);
                }
            }
            loader = Optional.of(new LoaderSpec(loaderType, loaderVer));
        }

        Optional<String> neoforgeLegacyVersion = Optional.empty();
        JsonValue nfVerVal = obj.get("neoforge_version");
        if (nfVerVal != null && !(nfVerVal instanceof JsonValue.JsonNull)) {
            if (!(nfVerVal instanceof JsonValue.JsonString nfStr)) {
                throw manifestError("'environment.neoforge_version' must be a string");
            }
            if (!nfStr.value().isBlank()) {
                try {
                    neoforgeLegacyVersion = Optional.of(EnvironmentVersion.parse(nfStr.value().trim()).raw());
                } catch (IllegalArgumentException e) {
                    throw manifestError("Invalid 'environment.neoforge_version': " + e.getMessage(), e);
                }
            }
        }

        Optional<String> neoforgeMin = Optional.empty();
        EnvironmentVersion parsedMin = null;
        JsonValue nfMinVal = obj.get("neoforge_min");
        if (nfMinVal != null && !(nfMinVal instanceof JsonValue.JsonNull)) {
            if (!(nfMinVal instanceof JsonValue.JsonString nfStr)) {
                throw manifestError("'environment.neoforge_min' must be a string");
            }
            if (!nfStr.value().isBlank()) {
                try {
                    parsedMin = EnvironmentVersion.parse(nfStr.value().trim());
                    neoforgeMin = Optional.of(parsedMin.raw());
                } catch (IllegalArgumentException e) {
                    throw manifestError("Invalid 'environment.neoforge_min': " + e.getMessage(), e);
                }
            }
        }
        if (neoforgeMin.isEmpty() && neoforgeLegacyVersion.isPresent()) {
            neoforgeMin = neoforgeLegacyVersion;
            parsedMin = EnvironmentVersion.parse(neoforgeLegacyVersion.get());
        }

        Optional<String> neoforgeMax = Optional.empty();
        EnvironmentVersion parsedMax = null;
        JsonValue nfMaxVal = obj.get("neoforge_max");
        if (nfMaxVal != null && !(nfMaxVal instanceof JsonValue.JsonNull)) {
            if (!(nfMaxVal instanceof JsonValue.JsonString nfStr)) {
                throw manifestError("'environment.neoforge_max' must be a string");
            }
            if (!nfStr.value().isBlank()) {
                try {
                    parsedMax = EnvironmentVersion.parse(nfStr.value().trim());
                    neoforgeMax = Optional.of(parsedMax.raw());
                } catch (IllegalArgumentException e) {
                    throw manifestError("Invalid 'environment.neoforge_max': " + e.getMessage(), e);
                }
            }
        }

        if (parsedMin != null && parsedMax != null && parsedMin.compareTo(parsedMax) > 0) {
            throw manifestError("'environment.neoforge_min' (" + parsedMin.raw()
                    + ") must not exceed 'environment.neoforge_max' (" + parsedMax.raw() + ")");
        }

        OptionalInt javaMin = parseOptionalJavaMajorField(obj, "java_min");
        OptionalInt javaMajor = parseOptionalJavaMajorField(obj, "java_major");

        Optional<URI> upgradeGuideUrl = Optional.empty();
        JsonValue guideVal = obj.get("upgrade_guide_url");
        if (guideVal != null && !(guideVal instanceof JsonValue.JsonNull)) {
            if (!(guideVal instanceof JsonValue.JsonString guideStr)) {
                throw manifestError("'environment.upgrade_guide_url' must be an HTTPS URL string");
            }
            if (!guideStr.value().isBlank()) {
                try {
                    upgradeGuideUrl = Optional.of(HostPolicy.validateHttpsUrl(guideStr.value().trim()));
                } catch (SecurityPolicyException e) {
                    throw manifestError("Invalid HTTPS URL in 'environment.upgrade_guide_url': " + e.getMessage(), e);
                }
            }
        }

        EnvironmentSpec spec = new EnvironmentSpec(
                minecraft, loader, neoforgeMin, neoforgeMax, javaMin, javaMajor, upgradeGuideUrl
        );
        return spec.isEmpty() ? Optional.empty() : Optional.of(spec);
    }

    private static Optional<String> parseOptionalMcVersionField(JsonValue.JsonObject obj, String field) {
        JsonValue mcVal = obj.get(field);
        if (mcVal == null || mcVal instanceof JsonValue.JsonNull) {
            return Optional.empty();
        }
        if (!(mcVal instanceof JsonValue.JsonString mcStr)) {
            throw manifestError("'environment." + field + "' must be a string");
        }
        if (mcStr.value().isBlank()) {
            return Optional.empty();
        }
        try {
            return Optional.of(EnvironmentVersion.validateMinecraftVersion(mcStr.value().trim()));
        } catch (IllegalArgumentException e) {
            throw manifestError("Invalid 'environment." + field + "': " + e.getMessage(), e);
        }
    }

    private static OptionalInt parseOptionalJavaMajorField(JsonValue.JsonObject obj, String field) {
        JsonValue javaVal = obj.get(field);
        if (javaVal == null || javaVal instanceof JsonValue.JsonNull) {
            return OptionalInt.empty();
        }
        if (!(javaVal instanceof JsonValue.JsonNumber num) || !num.isInteger()) {
            throw manifestError("'environment." + field + "' must be a positive integer");
        }
        int parsed;
        try {
            parsed = num.asIntExact();
        } catch (NumberFormatException e) {
            throw manifestError("'environment." + field + "' out of integer range", e);
        }
        if (parsed <= 0 || parsed > 999) {
            throw manifestError("'environment." + field + "' must be between 1 and 999, got " + parsed);
        }
        return OptionalInt.of(parsed);
    }

    private static Optional<AgreementManifest> parseAgreement(JsonValue.JsonObject root) {
        JsonValue val = root.get("agreement");
        if (val == null || val instanceof JsonValue.JsonNull) {
            return Optional.empty();
        }
        if (!(val instanceof JsonValue.JsonObject obj)) {
            throw manifestError("'agreement' must be an object");
        }
        String version = requireNonBlankString(obj, "version", "agreement.version");
        Map<String, String> title = parseLocalizedMap(obj.get("title"), "agreement.title");
        String contentFile = requireNonBlankString(obj, "content_file", "agreement.content_file");
        if (contentFile.contains("..") || contentFile.startsWith("/") || contentFile.contains("\\") || contentFile.contains(":")) {
            throw manifestError("'agreement.content_file' must be a safe relative path, got: " + contentFile);
        }
        String sha256 = requireSha256(obj, "sha256", "agreement.sha256");

        List<AgreementManifest.ExternalLink> links = new ArrayList<>();
        JsonValue linksVal = obj.get("external_links");
        if (linksVal != null && !(linksVal instanceof JsonValue.JsonNull)) {
            if (!(linksVal instanceof JsonValue.JsonArray arr)) {
                throw manifestError("'agreement.external_links' must be an array");
            }
            for (int i = 0; i < arr.size(); i++) {
                String path = "agreement.external_links[" + i + "]";
                if (!(arr.get(i) instanceof JsonValue.JsonObject lo)) {
                    throw manifestError("'" + path + "' must be an object");
                }
                Map<String, String> label;
                JsonValue labelVal = lo.get("label");
                if (labelVal instanceof JsonValue.JsonString ls) {
                    label = Map.of("zh_cn", ls.value(), "en_us", ls.value());
                } else {
                    label = parseLocalizedMap(labelVal, path + ".label");
                }
                String rawUrl = requireNonBlankString(lo, "url", path + ".url");
                URI parsedUrl;
                try {
                    parsedUrl = HostPolicy.validateHttpsUrl(rawUrl);
                } catch (SecurityPolicyException e) {
                    throw manifestError("Invalid HTTPS URL in '" + path + ".url': " + e.getMessage(), e);
                }
                links.add(new AgreementManifest.ExternalLink(label, parsedUrl));
            }
        }
        return Optional.of(new AgreementManifest(version, title, contentFile, sha256, links));
    }

    private static Optional<ServerIndexReference> parseServerIndexReference(JsonValue.JsonObject root, UrlValidator urlValidator) {
        JsonValue val = root.get("server_index");
        if (val == null || val instanceof JsonValue.JsonNull) {
            return Optional.empty();
        }
        if (!(val instanceof JsonValue.JsonObject obj)) {
            throw manifestError("'server_index' must be an object");
        }
        String rawUrl = requireNonBlankString(obj, "url", "server_index.url");
        URI url = validateHostUrl(rawUrl, "server_index.url", urlValidator);
        String sha256 = requireSha256(obj, "sha256", "server_index.sha256");
        int fileCount = requireNonNegativeInt(obj, "file_count", "server_index.file_count");
        return Optional.of(new ServerIndexReference(url, sha256, fileCount));
    }

    private static int requireNonNegativeInt(JsonValue.JsonObject obj, String key, String fieldPath) {
        JsonValue val = obj.get(key);
        if (val == null || val instanceof JsonValue.JsonNull) {
            throw manifestError("Required integer field '" + fieldPath + "' is missing");
        }
        if (!(val instanceof JsonValue.JsonNumber num) || !num.isInteger()) {
            throw manifestError("Field '" + fieldPath + "' must be a non-negative integer");
        }
        int parsed;
        try {
            parsed = num.asIntExact();
        } catch (NumberFormatException e) {
            throw manifestError("Field '" + fieldPath + "' is out of integer range", e);
        }
        if (parsed < 0) {
            throw manifestError("Field '" + fieldPath + "' must not be negative, got " + parsed);
        }
        return parsed;
    }

    private static PackReference parsePackReference(JsonValue.JsonObject root, UrlValidator urlValidator) {
        JsonValue packVal = root.get("pack");
        if (!(packVal instanceof JsonValue.JsonObject packObj)) {
            throw manifestError("Required object field 'pack' is missing or invalid");
        }
        String rawUrl = requireNonBlankString(packObj, "url", "pack.url");
        URI url = validateHostUrl(rawUrl, "pack.url", urlValidator);
        String sha256 = requireSha256(packObj, "sha256", "pack.sha256");
        return new PackReference(url, sha256);
    }

    private static Optional<AnnouncementContent> parseAnnouncement(JsonValue.JsonObject root) {
        JsonValue val = root.get("announcement");
        if (val == null || val instanceof JsonValue.JsonNull) {
            return Optional.empty();
        }
        if (!(val instanceof JsonValue.JsonObject obj)) {
            throw manifestError("'announcement' must be an object");
        }
        Map<String, String> title = parseLocalizedMap(obj.get("title"), "announcement.title");
        Map<String, String> body = parseLocalizedMap(obj.get("body"), "announcement.body");
        return Optional.of(new AnnouncementContent(title, body));
    }

    private static Map<String, String> parseLocalizedMap(JsonValue val, String fieldPath) {
        if (val == null || val instanceof JsonValue.JsonNull) {
            return Map.of();
        }
        if (!(val instanceof JsonValue.JsonObject obj)) {
            throw manifestError("'" + fieldPath + "' must be an object mapping locale to text");
        }
        Map<String, String> map = new LinkedHashMap<>();
        for (Map.Entry<String, JsonValue> entry : obj.members().entrySet()) {
            if (!(entry.getValue() instanceof JsonValue.JsonString str)) {
                throw manifestError("'" + fieldPath + "." + entry.getKey() + "' must be a string");
            }
            map.put(entry.getKey(), str.value());
        }
        return map;
    }

    private static Map<String, FfmpegArtifact> parseFfmpegMap(JsonValue.JsonObject root, UrlValidator urlValidator) {
        JsonValue val = root.get("ffmpeg");
        if (val == null || val instanceof JsonValue.JsonNull) {
            return Map.of();
        }
        if (!(val instanceof JsonValue.JsonObject obj)) {
            throw manifestError("'ffmpeg' must be an object");
        }
        Map<String, FfmpegArtifact> map = new LinkedHashMap<>();
        for (Map.Entry<String, JsonValue> entry : obj.members().entrySet()) {
            String platform = entry.getKey();
            String prefix = "ffmpeg." + platform;
            if (!(entry.getValue() instanceof JsonValue.JsonObject spec)) {
                throw manifestError("'" + prefix + "' must be an object");
            }
            String version = requireNonBlankString(spec, "version", prefix + ".version");
            String rawUrl = requireNonBlankString(spec, "url", prefix + ".url");
            URI url = validateHostUrl(rawUrl, prefix + ".url", urlValidator);
            String archiveSha = requireSha256(spec, "archive_sha256", prefix + ".archive_sha256");
            String binaryPath = requireNonBlankString(spec, "binary_path_in_archive", prefix + ".binary_path_in_archive");
            validateArchiveEntryPath(binaryPath, prefix + ".binary_path_in_archive");
            String binarySha = requireSha256(spec, "binary_sha256", prefix + ".binary_sha256");
            map.put(platform, new FfmpegArtifact(version, url, archiveSha, binaryPath, binarySha));
        }
        return map;
    }

    private static Map<String, McefRuntimeArtifact> parseMcefRuntimeMap(
            JsonValue.JsonObject root,
            UrlValidator urlValidator,
            List<OptionalGroupSpec> optionalGroups,
            List<OptionalItemSpec> optionalItems
    ) {
        JsonValue val = root.get("mcef_runtime");
        if (val == null || val instanceof JsonValue.JsonNull) {
            return Map.of();
        }
        if (!(val instanceof JsonValue.JsonObject obj)) {
            throw manifestError("'mcef_runtime' must be an object");
        }
        Set<String> validBindingIds = new LinkedHashSet<>();
        for (OptionalGroupSpec g : optionalGroups) {
            validBindingIds.add(g.id());
        }
        for (OptionalItemSpec item : optionalItems) {
            validBindingIds.add(item.id());
            if (item.legacyGroupId() != null) {
                validBindingIds.add(item.legacyGroupId());
            }
        }
        PathSafetyPolicy pathPolicy = new PathSafetyPolicy();
        Map<String, McefRuntimeArtifact> map = new LinkedHashMap<>();
        for (Map.Entry<String, JsonValue> entry : obj.members().entrySet()) {
            String platformKey = entry.getKey();
            String prefix = "mcef_runtime." + platformKey;
            RuntimePlatform runtimePlatform;
            try {
                runtimePlatform = RuntimePlatform.fromManifestKey(platformKey);
            } catch (IllegalArgumentException e) {
                throw manifestError("Unsupported platform key in '" + prefix + "': " + platformKey, e);
            }
            if (!(entry.getValue() instanceof JsonValue.JsonObject spec)) {
                throw manifestError("'" + prefix + "' must be an object");
            }

            String version = requireNonBlankString(spec, "version", prefix + ".version").trim();
            String rawUrl = requireNonBlankString(spec, "url", prefix + ".url").trim();
            URI url = validateHostUrl(rawUrl, prefix + ".url", urlValidator);
            String archiveSha = requireSha256(spec, "archive_sha256", prefix + ".archive_sha256");
            OptionalLong archiveBytes = parseOptionalNonNegativeLong(spec, "archive_bytes", prefix + ".archive_bytes");
            OptionalLong uncompressedBytes = parseOptionalNonNegativeLong(spec, "uncompressed_bytes", prefix + ".uncompressed_bytes");

            String targetDir = McefPlatformSpec.defaultTargetDir(runtimePlatform);
            JsonValue targetDirVal = spec.get("target_dir");
            if (targetDirVal != null && !(targetDirVal instanceof JsonValue.JsonNull)) {
                if (!(targetDirVal instanceof JsonValue.JsonString s) || s.value().isBlank()) {
                    throw manifestError("Field '" + prefix + ".target_dir' must be a non-blank string");
                }
                targetDir = s.value().trim();
            }
            try {
                targetDir = pathPolicy.validateMcefLibraryPath(targetDir);
            } catch (SecurityPolicyException e) {
                throw manifestError("Invalid '" + prefix + ".target_dir': " + e.getMessage(), e);
            }

            Optional<String> checksumContent = Optional.empty();
            JsonValue checksumContentVal = spec.get("checksum_content");
            if (checksumContentVal != null && !(checksumContentVal instanceof JsonValue.JsonNull)) {
                if (!(checksumContentVal instanceof JsonValue.JsonString s)) {
                    throw manifestError("Field '" + prefix + ".checksum_content' must be a string");
                }
                if (!s.value().isEmpty()) {
                    checksumContent = Optional.of(s.value());
                }
            }

            Optional<String> checksumFile = Optional.empty();
            JsonValue checksumFileVal = spec.get("checksum_file");
            if (checksumFileVal != null && !(checksumFileVal instanceof JsonValue.JsonNull)) {
                if (!(checksumFileVal instanceof JsonValue.JsonString s) || s.value().isBlank()) {
                    throw manifestError("Field '" + prefix + ".checksum_file' must be a non-blank string");
                }
                String normalizedChecksum;
                try {
                    normalizedChecksum = pathPolicy.validateMcefLibraryPath(s.value().trim());
                } catch (SecurityPolicyException e) {
                    throw manifestError("Invalid '" + prefix + ".checksum_file': " + e.getMessage(), e);
                }
                checksumFile = Optional.of(normalizedChecksum);
            } else if (checksumContent.isPresent()) {
                checksumFile = Optional.of(McefPlatformSpec.defaultChecksumFile(runtimePlatform));
            }
            if (checksumFile.isPresent()) {
                String lowerCs = checksumFile.get().toLowerCase(Locale.ROOT);
                String lowerTarget = targetDir.toLowerCase(Locale.ROOT);
                if (lowerCs.equals(lowerTarget) || lowerCs.startsWith(lowerTarget + "/")) {
                    throw manifestError("Field '" + prefix + ".checksum_file' must not overlap '" + prefix + ".target_dir'");
                }
            }

            JsonValue reqVal = spec.get("required_files");
            if (!(reqVal instanceof JsonValue.JsonObject reqObj) || reqObj.members().isEmpty()) {
                throw manifestError("Field '" + prefix + ".required_files' must be a non-empty object mapping relative paths to SHA-256 hashes");
            }
            Map<String, String> requiredFiles = new LinkedHashMap<>();
            for (Map.Entry<String, JsonValue> reqEntry : reqObj.members().entrySet()) {
                String relKey = reqEntry.getKey();
                String normalizedRel;
                try {
                    normalizedRel = pathPolicy.validateMcefRelativeSubpath(relKey);
                    pathPolicy.validateMcefLibraryPath(targetDir + "/" + normalizedRel);
                } catch (SecurityPolicyException e) {
                    throw manifestError("Invalid path '" + relKey + "' in '" + prefix + ".required_files': " + e.getMessage(), e);
                }
                if (!(reqEntry.getValue() instanceof JsonValue.JsonString hashStr)
                        || !HashUtil.isValidSha256Hex(hashStr.value())) {
                    throw manifestError("Field '" + prefix + ".required_files." + relKey
                            + "' must be a 64-character SHA-256 hex digest");
                }
                requiredFiles.put(normalizedRel, HashUtil.normalizeSha256Hex(hashStr.value()));
            }

            Optional<String> group = Optional.empty();
            JsonValue groupVal = spec.get("group");
            if (groupVal != null && !(groupVal instanceof JsonValue.JsonNull)) {
                if (!(groupVal instanceof JsonValue.JsonString gs) || gs.value().isBlank()) {
                    throw manifestError("Field '" + prefix + ".group' must be a non-blank string");
                }
                String groupId = gs.value().trim();
                if (!validBindingIds.contains(groupId)) {
                    throw manifestError("Field '" + prefix + ".group' references unknown optional group or item '" + groupId + "'");
                }
                group = Optional.of(groupId);
            }

            Optional<URI> fallbackMirror = Optional.empty();
            JsonValue mirrorVal = spec.get("fallback_mirror");
            if (mirrorVal != null && !(mirrorVal instanceof JsonValue.JsonNull)) {
                if (!(mirrorVal instanceof JsonValue.JsonString ms) || ms.value().isBlank()) {
                    throw manifestError("Field '" + prefix + ".fallback_mirror' must be a non-blank HTTPS URL");
                }
                fallbackMirror = Optional.of(validateHostUrl(ms.value().trim(), prefix + ".fallback_mirror", urlValidator));
            }

            boolean manageMcefProperties = true;
            JsonValue manageVal = spec.get("manage_mcef_properties");
            if (manageVal != null && !(manageVal instanceof JsonValue.JsonNull)) {
                if (!(manageVal instanceof JsonValue.JsonBoolean mb)) {
                    throw manifestError("Field '" + prefix + ".manage_mcef_properties' must be a boolean");
                }
                manageMcefProperties = mb.value();
            }

            map.put(runtimePlatform.manifestKey(), new McefRuntimeArtifact(
                    version,
                    url,
                    archiveSha,
                    archiveBytes,
                    uncompressedBytes,
                    targetDir,
                    checksumFile,
                    checksumContent,
                    requiredFiles,
                    group,
                    fallbackMirror,
                    manageMcefProperties
            ));
        }
        return map;
    }

    private static List<OptionalGroupSpec> enforceRestartModeForMcefGroups(
            List<OptionalGroupSpec> optionalGroups,
            Map<String, McefRuntimeArtifact> mcefRuntime
    ) {
        if (optionalGroups.isEmpty() || mcefRuntime.isEmpty()) {
            return optionalGroups;
        }
        Set<String> mcefGroupIds = new LinkedHashSet<>();
        for (McefRuntimeArtifact artifact : mcefRuntime.values()) {
            artifact.group().ifPresent(mcefGroupIds::add);
        }
        if (mcefGroupIds.isEmpty()) {
            return optionalGroups;
        }
        List<OptionalGroupSpec> updated = new ArrayList<>(optionalGroups.size());
        for (OptionalGroupSpec g : optionalGroups) {
            if (mcefGroupIds.contains(g.id()) && g.applyMode() != ApplyMode.RESTART) {
                updated.add(new OptionalGroupSpec(
                        g.id(),
                        g.label(),
                        g.name(),
                        g.description(),
                        g.defaultEnabled(),
                        g.fileCount(),
                        g.totalBytes(),
                        g.pathPrefixes(),
                        g.requires(),
                        g.conflicts(),
                        ApplyMode.RESTART
                ));
            } else {
                updated.add(g);
            }
        }
        return updated;
    }

    private static List<OptionalItemSpec> enforceRestartModeForMcefItems(
            List<OptionalItemSpec> optionalItems,
            Map<String, McefRuntimeArtifact> mcefRuntime
    ) {
        if (optionalItems.isEmpty() || mcefRuntime.isEmpty()) {
            return optionalItems;
        }
        Set<String> mcefBindingIds = new LinkedHashSet<>();
        for (McefRuntimeArtifact artifact : mcefRuntime.values()) {
            artifact.group().ifPresent(mcefBindingIds::add);
        }
        if (mcefBindingIds.isEmpty()) {
            return optionalItems;
        }
        List<OptionalItemSpec> updated = new ArrayList<>(optionalItems.size());
        for (OptionalItemSpec item : optionalItems) {
            boolean bound = mcefBindingIds.contains(item.id())
                    || (item.legacyGroupId() != null && mcefBindingIds.contains(item.legacyGroupId()));
            if (bound && item.applyMode() != ApplyMode.RESTART) {
                updated.add(item.withApplyMode(ApplyMode.RESTART));
            } else {
                updated.add(item);
            }
        }
        return updated;
    }

    private static List<OptionalCategorySpec> parseOptionalCategories(JsonValue.JsonObject root) {
        JsonValue val = root.get("optional_categories");
        if (val == null || val instanceof JsonValue.JsonNull) {
            return List.of();
        }
        if (!(val instanceof JsonValue.JsonArray arr)) {
            throw manifestError("'optional_categories' must be an array");
        }
        List<OptionalCategorySpec> list = new ArrayList<>(arr.size());
        Set<OptionalCategory> seen = new LinkedHashSet<>();
        for (int i = 0; i < arr.size(); i++) {
            String prefix = "optional_categories[" + i + "]";
            if (!(arr.get(i) instanceof JsonValue.JsonObject obj)) {
                throw manifestError("'" + prefix + "' must be an object");
            }
            String idRaw = requireNonBlankString(obj, "id", prefix + ".id").trim();
            OptionalCategory category;
            try {
                category = OptionalCategory.parse(idRaw);
            } catch (IllegalArgumentException e) {
                throw manifestError("Field '" + prefix + ".id': " + e.getMessage(), e);
            }
            if (!seen.add(category)) {
                throw manifestError("Duplicate optional category '" + category.jsonValue() + "' in 'optional_categories'");
            }
            Map<String, String> nameMap = Map.of();
            JsonValue nameVal = obj.get("name");
            if (nameVal != null && !(nameVal instanceof JsonValue.JsonNull)) {
                if (nameVal instanceof JsonValue.JsonString ns && !ns.value().isBlank()) {
                    nameMap = Map.of("en_us", ns.value().trim());
                } else {
                    nameMap = parseLocalizedMap(nameVal, prefix + ".name");
                }
            }
            Map<String, String> descMap = parseLocalizedMap(obj.get("description"), prefix + ".description");
            int itemCount = 0;
            JsonValue icVal = obj.get("item_count");
            if (icVal != null && !(icVal instanceof JsonValue.JsonNull)) {
                itemCount = requireNonNegativeInt(obj, "item_count", prefix + ".item_count");
            }
            long totalBytes = -1L;
            JsonValue tbVal = obj.get("total_bytes");
            if (tbVal != null && !(tbVal instanceof JsonValue.JsonNull)) {
                totalBytes = requireTotalBytesOrUnknown(obj, "total_bytes", prefix + ".total_bytes");
            }
            list.add(new OptionalCategorySpec(category, nameMap, descMap, itemCount, totalBytes));
        }
        return list;
    }

    private static List<OptionalItemSpec> parseOptionalItems(JsonValue.JsonObject root, UrlValidator urlValidator) {
        JsonValue val = root.get("optional_items");
        if (val == null || val instanceof JsonValue.JsonNull) {
            return List.of();
        }
        if (!(val instanceof JsonValue.JsonArray arr)) {
            throw manifestError("'optional_items' must be an array");
        }
        PathSafetyPolicy pathPolicy = new PathSafetyPolicy();
        List<OptionalItemSpec> list = new ArrayList<>(arr.size());
        Set<String> seenIds = new LinkedHashSet<>();
        Set<String> seenTargetsLower = new LinkedHashSet<>();
        for (int i = 0; i < arr.size(); i++) {
            String prefix = "optional_items[" + i + "]";
            if (!(arr.get(i) instanceof JsonValue.JsonObject obj)) {
                throw manifestError("'" + prefix + "' must be an object");
            }
            if (obj.get("installedState") != null || obj.get("installed_state") != null) {
                throw manifestError("Field '" + prefix + "' must not contain client-local 'installedState'");
            }
            String id = requireNonBlankString(obj, "id", prefix + ".id").trim();
            if (!seenIds.add(id)) {
                throw manifestError("Duplicate optional item id '" + id + "' in 'optional_items'");
            }
            String catRaw = requireNonBlankString(obj, "category", prefix + ".category").trim();
            OptionalCategory category;
            try {
                category = OptionalCategory.parse(catRaw);
            } catch (IllegalArgumentException e) {
                throw manifestError("Field '" + prefix + ".category': " + e.getMessage(), e);
            }
            String name = requireNonBlankString(obj, "name", prefix + ".name").trim();
            String filename = "";
            JsonValue fnVal = obj.get("filename");
            if (fnVal != null && !(fnVal instanceof JsonValue.JsonNull)) {
                if (!(fnVal instanceof JsonValue.JsonString fs)) {
                    throw manifestError("Field '" + prefix + ".filename' must be a string");
                }
                filename = fs.value().trim();
            }
            String targetRelPath = requireNonBlankString(obj, "target_rel_path", prefix + ".target_rel_path").trim();
            try {
                targetRelPath = pathPolicy.validateManifestRelativePath(targetRelPath);
            } catch (SecurityPolicyException e) {
                throw manifestError("Invalid '" + prefix + ".target_rel_path': " + e.getMessage(), e);
            }
            if (!seenTargetsLower.add(targetRelPath.toLowerCase(Locale.ROOT))) {
                throw manifestError("Duplicate or case-conflicting target_rel_path '" + targetRelPath + "' in 'optional_items'");
            }

            long sizeBytes = -1L;
            JsonValue sizeVal = obj.get("size_bytes");
            if (sizeVal != null && !(sizeVal instanceof JsonValue.JsonNull)) {
                sizeBytes = requireTotalBytesOrUnknown(obj, "size_bytes", prefix + ".size_bytes");
            }

            String sha256 = null;
            JsonValue sha256Val = obj.get("sha256");
            if (sha256Val != null && !(sha256Val instanceof JsonValue.JsonNull)) {
                if (!(sha256Val instanceof JsonValue.JsonString s) || !HashUtil.isValidSha256Hex(s.value())) {
                    throw manifestError("Field '" + prefix + ".sha256' must be a 64-character SHA-256 hex digest");
                }
                sha256 = HashUtil.normalizeSha256Hex(s.value());
            }

            String sha512 = null;
            JsonValue sha512Val = obj.get("sha512");
            if (sha512Val != null && !(sha512Val instanceof JsonValue.JsonNull)) {
                if (!(sha512Val instanceof JsonValue.JsonString s)
                        || !HashUtil.isValidHex(dev.chiffonupdater.core.crypto.HashAlgorithm.SHA512, s.value())) {
                    throw manifestError("Field '" + prefix + ".sha512' must be a 128-character SHA-512 hex digest");
                }
                sha512 = HashUtil.normalizeHex(dev.chiffonupdater.core.crypto.HashAlgorithm.SHA512, s.value());
            }

            boolean defaultEnabled = false;
            JsonValue defVal = obj.get("default_enabled");
            if (defVal != null && !(defVal instanceof JsonValue.JsonNull)) {
                if (!(defVal instanceof JsonValue.JsonBoolean b)) {
                    throw manifestError("Field '" + prefix + ".default_enabled' must be a boolean");
                }
                defaultEnabled = b.value();
            }

            ApplyMode applyMode = category.defaultApplyMode();
            JsonValue modeVal = obj.get("apply_mode");
            if (modeVal != null && !(modeVal instanceof JsonValue.JsonNull)) {
                if (!(modeVal instanceof JsonValue.JsonString ms) || ms.value().isBlank()) {
                    throw manifestError("Field '" + prefix + ".apply_mode' must be a string");
                }
                try {
                    applyMode = ApplyMode.parse(ms.value());
                } catch (IllegalArgumentException e) {
                    throw manifestError("Field '" + prefix + ".apply_mode': " + e.getMessage(), e);
                }
            }

            OptionalArchiveFormat archiveFormat = category == OptionalCategory.SAVES
                    ? OptionalArchiveFormat.ZIP_DIR
                    : OptionalArchiveFormat.RAW;
            JsonValue fmtVal = obj.get("archive_format");
            if (fmtVal != null && !(fmtVal instanceof JsonValue.JsonNull)) {
                if (!(fmtVal instanceof JsonValue.JsonString fs) || fs.value().isBlank()) {
                    throw manifestError("Field '" + prefix + ".archive_format' must be a string (raw | zip_dir)");
                }
                try {
                    archiveFormat = OptionalArchiveFormat.parse(fs.value());
                } catch (IllegalArgumentException e) {
                    throw manifestError("Field '" + prefix + ".archive_format': " + e.getMessage(), e);
                }
            }

            String legacyGroupId = null;
            JsonValue lgVal = obj.get("legacy_group_id");
            if (lgVal != null && !(lgVal instanceof JsonValue.JsonNull)) {
                if (!(lgVal instanceof JsonValue.JsonString lgs)) {
                    throw manifestError("Field '" + prefix + ".legacy_group_id' must be a string");
                }
                if (!lgs.value().isBlank()) {
                    legacyGroupId = lgs.value().trim();
                }
            }

            URI downloadUrl = null;
            JsonValue urlVal = obj.get("download_url");
            if (urlVal != null && !(urlVal instanceof JsonValue.JsonNull)) {
                if (!(urlVal instanceof JsonValue.JsonString us) || us.value().isBlank()) {
                    throw manifestError("Field '" + prefix + ".download_url' must be a non-blank URL string");
                }
                downloadUrl = validateHostUrl(us.value().trim(), prefix + ".download_url", urlValidator);
            }

            String worldFolderName = null;
            JsonValue wfVal = obj.get("world_folder_name");
            if (wfVal != null && !(wfVal instanceof JsonValue.JsonNull)) {
                if (!(wfVal instanceof JsonValue.JsonString wfs)) {
                    throw manifestError("Field '" + prefix + ".world_folder_name' must be a string");
                }
                if (!wfs.value().isBlank()) {
                    worldFolderName = wfs.value().trim();
                }
            }

            List<String> requires = requireStringList(obj, "requires", prefix + ".requires", false);
            List<String> conflicts = requireStringList(obj, "conflicts", prefix + ".conflicts", false);

            if (category == OptionalCategory.SAVES) {
                if (archiveFormat != OptionalArchiveFormat.ZIP_DIR) {
                    throw manifestError("Field '" + prefix + ".archive_format' must be 'zip_dir' for SAVES items");
                }
                if (!targetRelPath.toLowerCase(Locale.ROOT).startsWith("saves/")) {
                    throw manifestError("Field '" + prefix + ".target_rel_path' must start with 'saves/' for SAVES items");
                }
                String folderSeg = targetRelPath.substring("saves/".length());
                if (folderSeg.isEmpty() || folderSeg.indexOf('/') >= 0) {
                    throw manifestError("Field '" + prefix + ".target_rel_path' must be single-level 'saves/<worldName>'");
                }
                if (worldFolderName == null) {
                    worldFolderName = folderSeg;
                } else {
                    try {
                        pathPolicy.validateSingleSaveFolderName(worldFolderName);
                    } catch (SecurityPolicyException e) {
                        throw manifestError("Invalid '" + prefix + ".world_folder_name': " + e.getMessage(), e);
                    }
                }
                if (sha256 == null) {
                    throw manifestError("Field '" + prefix + ".sha256' is required for SAVES items");
                }
                if (downloadUrl == null) {
                    throw manifestError("Field '" + prefix + ".download_url' is required for SAVES items");
                }
            } else if (targetRelPath.toLowerCase(Locale.ROOT).startsWith("saves/")) {
                throw manifestError("Non-SAVES optional item '" + id + "' is forbidden from targeting 'saves/'");
            }

            list.add(new OptionalItemSpec(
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
                    downloadUrl,
                    worldFolderName,
                    requires,
                    conflicts
            ));
        }
        return list;
    }

    private static OptionalLong parseOptionalNonNegativeLong(
            JsonValue.JsonObject obj,
            String key,
            String fieldPath
    ) {
        JsonValue val = obj.get(key);
        if (val == null || val instanceof JsonValue.JsonNull) {
            return OptionalLong.empty();
        }
        if (!(val instanceof JsonValue.JsonNumber num) || !num.isInteger()) {
            throw manifestError("Field '" + fieldPath + "' must be a non-negative integer");
        }
        long parsed;
        try {
            parsed = num.asLongExact();
        } catch (NumberFormatException e) {
            throw manifestError("Field '" + fieldPath + "' is out of long range", e);
        }
        if (parsed < 0L) {
            throw manifestError("Field '" + fieldPath + "' must not be negative, got " + parsed);
        }
        return OptionalLong.of(parsed);
    }

    private static OptionalLong parseMaxFileBytes(JsonValue.JsonObject root) {
        JsonValue val = root.get("max_file_bytes");
        if (val == null || val instanceof JsonValue.JsonNull) {
            return OptionalLong.empty();
        }
        if (!(val instanceof JsonValue.JsonNumber num) || !num.isInteger()) {
            throw manifestError("'max_file_bytes' must be a positive integer");
        }
        long bytes;
        try {
            bytes = num.asLongExact();
        } catch (NumberFormatException e) {
            throw manifestError("'max_file_bytes' is out of long range", e);
        }
        if (bytes <= 0) {
            throw manifestError("'max_file_bytes' must be positive, got " + bytes);
        }
        return OptionalLong.of(bytes);
    }

    private static List<OptionalGroupSpec> parseOptionalGroups(JsonValue.JsonObject root) {
        JsonValue val = root.get("optional_groups");
        if (val == null || val instanceof JsonValue.JsonNull) {
            return List.of();
        }
        if (!(val instanceof JsonValue.JsonArray arr)) {
            throw manifestError("'optional_groups' must be an array");
        }
        List<OptionalGroupSpec> list = new ArrayList<>(arr.size());
        java.util.Set<String> seenIds = new java.util.LinkedHashSet<>();
        for (int i = 0; i < arr.size(); i++) {
            String prefix = "optional_groups[" + i + "]";
            if (!(arr.get(i) instanceof JsonValue.JsonObject obj)) {
                throw manifestError("'" + prefix + "' must be an object");
            }
            String id = requireNonBlankString(obj, "id", prefix + ".id").trim();
            if (!seenIds.add(id)) {
                throw manifestError("Duplicate optional group id '" + id + "' in 'optional_groups'");
            }

            // Stage 11 localized name ({zh_cn, en_us}) OR legacy single-string label
            Map<String, String> nameMap = Map.of();
            JsonValue nameVal = obj.get("name");
            if (nameVal != null && !(nameVal instanceof JsonValue.JsonNull)) {
                if (nameVal instanceof JsonValue.JsonString ns && !ns.value().isBlank()) {
                    nameMap = Map.of("en_us", ns.value());
                } else {
                    nameMap = parseLocalizedMap(nameVal, prefix + ".name");
                }
            }
            String label = null;
            JsonValue labelVal = obj.get("label");
            if (labelVal != null && !(labelVal instanceof JsonValue.JsonNull)) {
                if (!(labelVal instanceof JsonValue.JsonString ls) || ls.value().isBlank()) {
                    throw manifestError("Field '" + prefix + ".label' must be a non-blank string");
                }
                label = ls.value();
            }
            if (nameMap.isEmpty() && (label == null || label.isBlank())) {
                throw manifestError("Field '" + prefix + ".name' (or legacy '" + prefix + ".label') is required");
            }

            Map<String, String> descriptionMap = parseLocalizedMap(obj.get("description"), prefix + ".description");

            boolean defaultEnabled = false;
            JsonValue defVal = obj.get("default_enabled");
            if (defVal != null && !(defVal instanceof JsonValue.JsonNull)) {
                if (!(defVal instanceof JsonValue.JsonBoolean b)) {
                    throw manifestError("Field '" + prefix + ".default_enabled' must be a boolean");
                }
                defaultEnabled = b.value();
            }

            int fileCount = -1;
            JsonValue fcVal = obj.get("file_count");
            if (fcVal != null && !(fcVal instanceof JsonValue.JsonNull)) {
                fileCount = requireNonNegativeInt(obj, "file_count", prefix + ".file_count");
            }

            long totalBytes = -1L;
            JsonValue tbVal = obj.get("total_bytes");
            if (tbVal != null && !(tbVal instanceof JsonValue.JsonNull)) {
                totalBytes = requireTotalBytesOrUnknown(obj, "total_bytes", prefix + ".total_bytes");
            }

            List<String> pathPrefixes = requireStringList(obj, "path_prefixes", prefix + ".path_prefixes", false);
            List<String> requires = requireStringList(obj, "requires", prefix + ".requires", false);
            List<String> conflicts = requireStringList(obj, "conflicts", prefix + ".conflicts", false);
            ApplyMode applyMode = pathPrefixes.isEmpty()
                    ? ApplyMode.RELOAD_RESOURCES
                    : ApplyMode.inferFromPrefixes(pathPrefixes);
            JsonValue modeVal = obj.get("apply_mode");
            if (modeVal != null && !(modeVal instanceof JsonValue.JsonNull)) {
                if (!(modeVal instanceof JsonValue.JsonString modeStr) || modeStr.value().isBlank()) {
                    throw manifestError("Field '" + prefix + ".apply_mode' must be a string (restart | reload_resources | immediate)");
                }
                try {
                    applyMode = ApplyMode.parse(modeStr.value());
                } catch (IllegalArgumentException e) {
                    throw manifestError("Field '" + prefix + ".apply_mode': " + e.getMessage(), e);
                }
            }
            list.add(new OptionalGroupSpec(
                    id,
                    label,
                    nameMap,
                    descriptionMap,
                    defaultEnabled,
                    fileCount,
                    totalBytes,
                    pathPrefixes,
                    requires,
                    conflicts,
                    applyMode
            ));
        }
        return list;
    }

    private static List<BundleSpec> parseBundles(
            JsonValue.JsonObject root,
            String fieldName,
            UrlValidator urlValidator
    ) {
        JsonValue val = root.get(fieldName);
        if (val == null || val instanceof JsonValue.JsonNull) {
            return List.of();
        }
        if (!(val instanceof JsonValue.JsonArray arr)) {
            throw manifestError("'" + fieldName + "' must be an array");
        }
        PathSafetyPolicy pathPolicy = new PathSafetyPolicy();
        List<BundleSpec> out = new ArrayList<>(arr.size());
        Set<String> seenIds = new LinkedHashSet<>();
        for (int i = 0; i < arr.size(); i++) {
            String prefix = fieldName + "[" + i + "]";
            if (!(arr.get(i) instanceof JsonValue.JsonObject obj)) {
                throw manifestError("'" + prefix + "' must be an object");
            }
            String id = requireNonBlankString(obj, "id", prefix + ".id").trim();
            if (!seenIds.add(id)) {
                throw manifestError("Duplicate bundle id '" + id + "' in '" + fieldName + "'");
            }
            String path = requireNonBlankString(obj, "path", prefix + ".path").trim();
            validateArchiveEntryPath(path, prefix + ".path");
            if (!path.startsWith("bundles/")) {
                throw manifestError("Field '" + prefix + ".path' must reside under 'bundles/', got: " + path);
            }
            String rawUrl = requireNonBlankString(obj, "url", prefix + ".url").trim();
            URI url = validateHostUrl(rawUrl, prefix + ".url", urlValidator);
            String sha256 = requireSha256(obj, "sha256", prefix + ".sha256");
            long sizeBytes = requireNonNegativeLong(obj, "size_bytes", prefix + ".size_bytes");
            long uncompressedBytes = parseOptionalNonNegativeLong(obj, "uncompressed_bytes", prefix + ".uncompressed_bytes")
                    .orElse(sizeBytes);

            String optionalGroup = null;
            JsonValue ogVal = obj.get("optional_group");
            if (ogVal != null && !(ogVal instanceof JsonValue.JsonNull)) {
                if (!(ogVal instanceof JsonValue.JsonString s)) {
                    throw manifestError("Field '" + prefix + ".optional_group' must be a string");
                }
                if (!s.value().isBlank()) {
                    optionalGroup = s.value().trim();
                }
            }

            String optionalItemId = null;
            JsonValue oiVal = obj.get("optional_item_id");
            if (oiVal != null && !(oiVal instanceof JsonValue.JsonNull)) {
                if (!(oiVal instanceof JsonValue.JsonString s)) {
                    throw manifestError("Field '" + prefix + ".optional_item_id' must be a string");
                }
                if (!s.value().isBlank()) {
                    optionalItemId = s.value().trim();
                }
            }

            JsonValue entriesVal = obj.get("entries");
            if (!(entriesVal instanceof JsonValue.JsonArray entriesArr) || entriesArr.isEmpty()) {
                throw manifestError("Field '" + prefix + ".entries' must be a non-empty array");
            }
            List<BundleSpec.Entry> entries = new ArrayList<>(entriesArr.size());
            Set<String> seenEntryLower = new LinkedHashSet<>();
            for (int j = 0; j < entriesArr.size(); j++) {
                String ePrefix = prefix + ".entries[" + j + "]";
                if (!(entriesArr.get(j) instanceof JsonValue.JsonObject eo)) {
                    throw manifestError("'" + ePrefix + "' must be an object");
                }
                String rawEntryPath = requireNonBlankString(eo, "path", ePrefix + ".path").trim();
                String normEntryPath;
                try {
                    normEntryPath = pathPolicy.validateManifestRelativePath(rawEntryPath);
                    pathPolicy.enforceNotProtectedPath(normEntryPath);
                } catch (SecurityPolicyException e) {
                    throw manifestError("Invalid '" + ePrefix + ".path': " + e.getMessage(), e);
                }
                if (normEntryPath.toLowerCase(Locale.ROOT).startsWith("saves/")) {
                    throw manifestError("Field '" + ePrefix + ".path' cannot reference saves/: " + normEntryPath);
                }
                if (SensitiveFilePolicy.isHardBlockedSensitivePath(normEntryPath)) {
                    throw manifestError("Field '" + ePrefix + ".path' references forbidden sensitive file: " + normEntryPath);
                }
                if (!seenEntryLower.add(normEntryPath.toLowerCase(Locale.ROOT))) {
                    throw manifestError("Duplicate entry path '" + normEntryPath + "' in '" + prefix + ".entries'");
                }
                String entrySha = requireSha256(eo, "sha256", ePrefix + ".sha256");
                long entrySize = parseOptionalNonNegativeLong(eo, "size_bytes", ePrefix + ".size_bytes").orElse(0L);
                entries.add(new BundleSpec.Entry(normEntryPath, entrySha, entrySize));
            }

            out.add(new BundleSpec(
                    id, path, url, sha256, sizeBytes, uncompressedBytes, optionalGroup, optionalItemId, entries
            ));
        }
        return out;
    }

    private static long requireNonNegativeLong(JsonValue.JsonObject obj, String key, String fieldPath) {
        JsonValue val = obj.get(key);
        if (val == null || val instanceof JsonValue.JsonNull) {
            throw manifestError("Required integer field '" + fieldPath + "' is missing");
        }
        if (!(val instanceof JsonValue.JsonNumber num) || !num.isInteger()) {
            throw manifestError("Field '" + fieldPath + "' must be a non-negative integer");
        }
        long parsed;
        try {
            parsed = num.asLongExact();
        } catch (NumberFormatException e) {
            throw manifestError("Field '" + fieldPath + "' is out of long range", e);
        }
        if (parsed < 0L) {
            throw manifestError("Field '" + fieldPath + "' must not be negative, got " + parsed);
        }
        return parsed;
    }

    private static long requireTotalBytesOrUnknown(JsonValue.JsonObject obj, String key, String fieldPath) {
        JsonValue val = obj.get(key);
        if (val == null || val instanceof JsonValue.JsonNull) {
            throw manifestError("Required integer field '" + fieldPath + "' is missing");
        }
        if (!(val instanceof JsonValue.JsonNumber num) || !num.isInteger()) {
            throw manifestError("Field '" + fieldPath + "' must be an integer >= -1");
        }
        long parsed;
        try {
            parsed = num.asLongExact();
        } catch (NumberFormatException e) {
            throw manifestError("Field '" + fieldPath + "' is out of long range", e);
        }
        if (parsed < -1L) {
            throw manifestError("Field '" + fieldPath + "' must be >= -1 (-1 means unknown size), got " + parsed);
        }
        return parsed;
    }

    private static List<String> requireStringList(JsonValue.JsonObject obj, String key, String fieldPath, boolean required) {
        JsonValue val = obj.get(key);
        if (val == null || val instanceof JsonValue.JsonNull) {
            if (required) {
                throw manifestError("Required array field '" + fieldPath + "' is missing");
            }
            return List.of();
        }
        if (!(val instanceof JsonValue.JsonArray arr)) {
            throw manifestError("'" + fieldPath + "' must be an array of strings");
        }
        List<String> result = new ArrayList<>(arr.size());
        for (int i = 0; i < arr.size(); i++) {
            if (!(arr.get(i) instanceof JsonValue.JsonString str) || str.value().isBlank()) {
                throw manifestError("'" + fieldPath + "[" + i + "]' must be a non-blank string");
            }
            result.add(str.value());
        }
        return result;
    }

    private static URI validateHostUrl(String rawUrl, String fieldPath, UrlValidator urlValidator) {
        try {
            return urlValidator.validate(rawUrl);
        } catch (SecurityPolicyException e) {
            throw new SignatureChainException(
                    SignatureChainException.ChainStage.RELEASE_MANIFEST,
                    SignatureChainException.ErrorCode.URL_POLICY_VIOLATION,
                    "Field '" + fieldPath + "' rejected by host policy: " + e.getMessage(),
                    e
            );
        }
    }

    private static void validateArchiveEntryPath(String path, String fieldPath) {
        if (path.startsWith("/") || path.startsWith("\\") || path.indexOf('\\') >= 0 || path.indexOf('\0') >= 0) {
            throw manifestError("'" + fieldPath + "' must be a relative forward-slash archive path: " + path);
        }
        for (String seg : path.split("/", -1)) {
            if (seg.isEmpty() || ".".equals(seg) || "..".equals(seg)) {
                throw manifestError("'" + fieldPath + "' contains forbidden path segment: " + path);
            }
        }
    }

    private static int requireInt(JsonValue.JsonObject obj, String key) {
        JsonValue val = obj.get(key);
        if (val == null || val instanceof JsonValue.JsonNull) {
            throw manifestError("Required integer field '" + key + "' is missing");
        }
        if (!(val instanceof JsonValue.JsonNumber num) || !num.isInteger()) {
            throw manifestError("Field '" + key + "' must be an integer");
        }
        try {
            return num.asIntExact();
        } catch (NumberFormatException e) {
            throw manifestError("Field '" + key + "' is out of integer range", e);
        }
    }

    private static String requireNonBlankString(JsonValue.JsonObject obj, String key) {
        return requireNonBlankString(obj, key, key);
    }

    private static String requireNonBlankString(JsonValue.JsonObject obj, String key, String fieldPath) {
        JsonValue val = obj.get(key);
        if (val == null || val instanceof JsonValue.JsonNull) {
            throw manifestError("Required string field '" + fieldPath + "' is missing");
        }
        if (!(val instanceof JsonValue.JsonString str) || str.value().isBlank()) {
            throw manifestError("Field '" + fieldPath + "' must be a non-blank string");
        }
        return str.value();
    }

    private static String requireSha256(JsonValue.JsonObject obj, String key, String fieldPath) {
        String hex = requireNonBlankString(obj, key, fieldPath);
        if (!HashUtil.isValidSha256Hex(hex)) {
            throw manifestError("Field '" + fieldPath + "' must be a 64-character SHA-256 hex digest");
        }
        return HashUtil.normalizeSha256Hex(hex);
    }

    private static SignatureChainException manifestError(String message) {
        return new SignatureChainException(
                SignatureChainException.ChainStage.RELEASE_MANIFEST,
                SignatureChainException.ErrorCode.INVALID_RELEASE_MANIFEST,
                message
        );
    }

    private static SignatureChainException manifestError(String message, Throwable cause) {
        return new SignatureChainException(
                SignatureChainException.ChainStage.RELEASE_MANIFEST,
                SignatureChainException.ErrorCode.INVALID_RELEASE_MANIFEST,
                message,
                cause
        );
    }
}
