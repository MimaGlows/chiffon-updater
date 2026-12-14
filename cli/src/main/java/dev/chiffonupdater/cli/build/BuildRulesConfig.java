package dev.chiffonupdater.cli.build;

import dev.chiffonupdater.cli.CliException;
import dev.chiffonupdater.core.crypto.HashUtil;
import dev.chiffonupdater.core.env.EnvironmentSpec;
import dev.chiffonupdater.core.env.EnvironmentVersion;
import dev.chiffonupdater.core.env.LoaderSpec;
import dev.chiffonupdater.core.ffmpeg.RuntimePlatform;
import dev.chiffonupdater.core.json.JsonParseException;
import dev.chiffonupdater.core.json.JsonValue;
import dev.chiffonupdater.core.json.StrictJsonParser;
import dev.chiffonupdater.core.manifest.ApplyMode;
import dev.chiffonupdater.core.manifest.McefRuntimeArtifact;
import dev.chiffonupdater.core.mcef.McefPlatformSpec;
import dev.chiffonupdater.core.mod.ModLoaderType;
import dev.chiffonupdater.core.packwiz.ModSide;
import dev.chiffonupdater.core.security.HostPolicy;
import dev.chiffonupdater.core.security.PathSafetyPolicy;
import dev.chiffonupdater.core.security.SecurityPolicyException;

import java.io.IOException;
import java.net.URI;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Collections;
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
import java.util.regex.Pattern;

/**
 * Dual-target (Plan B) build classification rules loaded from optional {@code <packDir>/.chiffon-build.json}
 * and {@code <packDir>/.packwizignore}. Never packaged or uploaded.
 *
 * <p>Strict 5-tier classification priority (first match wins):
 * <ol>
 *   <li>Hardcoded sensitive file forbidden zone (immediate abort, never bypassable)</li>
 *   <li>{@code exclude_paths} / {@code .packwizignore} -> {@link TargetClassification#EXCLUDED}</li>
 *   <li>Explicit {@code client_only_paths} / {@code server_only_paths} (conflict if both match -> abort)</li>
 *   <li>Packwiz {@code .pw.toml} {@code side} field ({@code client} / {@code server} / {@code both})</li>
 *   <li>Default -> {@link TargetClassification#BOTH}</li>
 * </ol>
 */
public final class BuildRulesConfig {
    public static final String BUILD_RULES_FILENAME = ".chiffon-build.json";
    public static final String DEFAULT_SERVER_MODS_DIR = "server-mods";

    public static final List<String> DEFAULT_EXCLUDE_PATHS = List.of(
            ".agents/**",
            ".chiffon-build.json",
            "config/chiffon-updater-user.json",
            "mods/mcef-libraries/**",
            "mods/mcef-cache/**",
            "saves/**",
            "world/**",
            "logs/**",
            "crash-reports/**",
            "screenshots/**",
            "config/fancymenu/local_cache/**",
            "config/fancymenu/backups/**",
            "config/drippyloadingscreen/early_window_reference.properties",
            "config/mcef/mcef.properties"
    );

    /**
     * Default paths that mods rewrite at runtime (window size, timestamps, auto-populated defaults)
     * and therefore automatically receive {@code preserve = true} during {@code build} so first-time
     * installs get the modpack defaults without causing repeated same-version update loops.
     */
    public static final List<String> DEFAULT_PRESERVE_PATHS = List.of(
            "config/fml.toml",
            "config/neoforge-common.toml",
            "config/fancymenu/**",
            "config/drippyloadingscreen/**"
    );

    public static final List<String> DEFAULT_CLIENT_ONLY_PATHS = List.of(
            "resourcepacks/**",
            "shaderpacks/**",
            "config/fancymenu/**",
            "config/defaultoptions/**",
            "config/chiffon-updater/**",
            "config/chiffon-updater.json",
            "config/*-client.toml",
            "config/**/*-client.toml"
    );

    public static final List<String> DEFAULT_SERVER_ONLY_PATHS = List.of(
            "config/*-server.toml",
            "config/**/*-server.toml",
            "server-mods/**"
    );

    public enum TargetClassification {
        BOTH,
        CLIENT_ONLY,
        SERVER_ONLY,
        EXCLUDED;

        public boolean includeInClient() {
            return this == BOTH || this == CLIENT_ONLY;
        }

        public boolean includeInServer() {
            return this == BOTH || this == SERVER_ONLY;
        }
    }

    public record ClassificationResult(
            TargetClassification classification,
            String reason
    ) {
    }

    public record BuildOptionalGroupRule(
            String id,
            Map<String, String> name,
            Map<String, String> description,
            boolean defaultEnabled,
            List<String> paths,
            List<BuildGlobMatcher> matchers,
            ApplyMode applyMode,
            List<String> requires,
            List<String> conflicts
    ) {
        public BuildOptionalGroupRule {
            Objects.requireNonNull(id, "id");
            name = Collections.unmodifiableMap(new LinkedHashMap<>(Objects.requireNonNull(name, "name")));
            description = Collections.unmodifiableMap(new LinkedHashMap<>(Objects.requireNonNull(description, "description")));
            paths = List.copyOf(Objects.requireNonNull(paths, "paths"));
            matchers = List.copyOf(Objects.requireNonNull(matchers, "matchers"));
            applyMode = applyMode != null ? applyMode : ApplyMode.inferFromPrefixes(paths);
            requires = List.copyOf(Objects.requireNonNullElse(requires, List.of()));
            conflicts = List.copyOf(Objects.requireNonNullElse(conflicts, List.of()));
        }

        public Optional<String> firstMatchingPattern(String clientRelativePath) {
            for (BuildGlobMatcher m : matchers) {
                if (m.matches(clientRelativePath)) {
                    return Optional.of(m.rawPattern());
                }
            }
            return Optional.empty();
        }
    }

    private static final Pattern OPTIONAL_GROUP_ID_PATTERN = Pattern.compile("^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$");

    private final List<BuildGlobMatcher> excludeMatchers;
    private final List<BuildGlobMatcher> clientOnlyMatchers;
    private final List<BuildGlobMatcher> serverOnlyMatchers;
    private final List<BuildGlobMatcher> preserveMatchers;
    private final List<String> clientOnlyPatterns;
    private final List<String> serverOnlyPatterns;
    private final List<String> preservePatterns;
    private final String serverModsDir;
    private final Optional<EnvironmentSpec> environmentOverride;
    private final List<BuildOptionalGroupRule> optionalGroups;
    private final Map<String, McefRuntimeArtifact> mcefRuntime;

    private BuildRulesConfig(
            List<BuildGlobMatcher> excludeMatchers,
            List<BuildGlobMatcher> clientOnlyMatchers,
            List<BuildGlobMatcher> serverOnlyMatchers,
            List<BuildGlobMatcher> preserveMatchers,
            List<String> clientOnlyPatterns,
            List<String> serverOnlyPatterns,
            List<String> preservePatterns,
            String serverModsDir,
            Optional<EnvironmentSpec> environmentOverride,
            List<BuildOptionalGroupRule> optionalGroups,
            Map<String, McefRuntimeArtifact> mcefRuntime
    ) {
        this.excludeMatchers = List.copyOf(excludeMatchers);
        this.clientOnlyMatchers = List.copyOf(clientOnlyMatchers);
        this.serverOnlyMatchers = List.copyOf(serverOnlyMatchers);
        this.preserveMatchers = List.copyOf(preserveMatchers);
        this.clientOnlyPatterns = List.copyOf(clientOnlyPatterns);
        this.serverOnlyPatterns = List.copyOf(serverOnlyPatterns);
        this.preservePatterns = List.copyOf(preservePatterns);
        this.serverModsDir = serverModsDir;
        this.environmentOverride = Objects.requireNonNullElse(environmentOverride, Optional.empty());
        this.optionalGroups = List.copyOf(Objects.requireNonNullElse(optionalGroups, List.of()));
        this.mcefRuntime = Collections.unmodifiableMap(new LinkedHashMap<>(Objects.requireNonNullElse(mcefRuntime, Map.of())));
    }

    public static BuildRulesConfig defaults() {
        return fromLists(
                DEFAULT_EXCLUDE_PATHS,
                DEFAULT_CLIENT_ONLY_PATHS,
                DEFAULT_SERVER_ONLY_PATHS,
                DEFAULT_PRESERVE_PATHS,
                List.of(),
                DEFAULT_SERVER_MODS_DIR
        );
    }

    public static BuildRulesConfig loadForPack(Path packDir) throws IOException {
        Objects.requireNonNull(packDir, "packDir");
        Path normalizedPack = packDir.toAbsolutePath().normalize();
        List<BuildGlobMatcher> packwizIgnore = BuildGlobMatcher.loadPackwizIgnore(normalizedPack);
        Path rulesFile = normalizedPack.resolve(BUILD_RULES_FILENAME);
        if (Files.notExists(rulesFile)) {
            return fromLists(
                    DEFAULT_EXCLUDE_PATHS,
                    DEFAULT_CLIENT_ONLY_PATHS,
                    DEFAULT_SERVER_ONLY_PATHS,
                    DEFAULT_PRESERVE_PATHS,
                    packwizIgnore,
                    DEFAULT_SERVER_MODS_DIR
            );
        }
        if (Files.isSymbolicLink(rulesFile)) {
            throw CliException.failure("[SECURITY ABORT] Symbolic link forbidden for " + BUILD_RULES_FILENAME);
        }
        return loadFromFile(rulesFile, packwizIgnore);
    }

    public static BuildRulesConfig loadFromFile(Path rulesFile, List<BuildGlobMatcher> extraIgnore) throws IOException {
        JsonValue.JsonObject root;
        try {
            byte[] raw = Files.readAllBytes(rulesFile);
            if (raw.length >= 3
                    && (raw[0] & 0xFF) == 0xEF
                    && (raw[1] & 0xFF) == 0xBB
                    && (raw[2] & 0xFF) == 0xBF) {
                byte[] stripped = new byte[raw.length - 3];
                System.arraycopy(raw, 3, stripped, 0, stripped.length);
                raw = stripped;
            }
            root = StrictJsonParser.parseObject(raw);
        } catch (JsonParseException e) {
            throw CliException.failure("Invalid JSON in " + rulesFile + ": " + e.getMessage(), e);
        }

        boolean useDefaults = true;
        JsonValue useDefaultsVal = root.get("use_defaults");
        if (useDefaultsVal != null && !(useDefaultsVal instanceof JsonValue.JsonNull)) {
            if (!(useDefaultsVal instanceof JsonValue.JsonBoolean b)) {
                throw CliException.failure("'use_defaults' in " + rulesFile + " must be a boolean");
            }
            useDefaults = b.value();
        }

        Set<String> excludes = new LinkedHashSet<>();
        // Mandatory local-only exclusions that must never be packaged
        excludes.add(BUILD_RULES_FILENAME);
        excludes.add("config/chiffon-updater-user.json");
        if (useDefaults) {
            excludes.addAll(DEFAULT_EXCLUDE_PATHS);
        }
        excludes.addAll(parseStringArray(root, "exclude_paths", rulesFile));

        Set<String> clientOnly = new LinkedHashSet<>();
        if (useDefaults) {
            clientOnly.addAll(DEFAULT_CLIENT_ONLY_PATHS);
        }
        clientOnly.addAll(parseStringArray(root, "client_only_paths", rulesFile));

        Set<String> serverOnly = new LinkedHashSet<>();
        if (useDefaults) {
            serverOnly.addAll(DEFAULT_SERVER_ONLY_PATHS);
        }
        serverOnly.addAll(parseStringArray(root, "server_only_paths", rulesFile));

        Set<String> preservePaths = new LinkedHashSet<>();
        if (useDefaults) {
            preservePaths.addAll(DEFAULT_PRESERVE_PATHS);
        }
        preservePaths.addAll(parseStringArray(root, "preserve_paths", rulesFile));

        // Tier 1 check: reject any rule explicitly attempting to route sensitive forbidden files into client/server
        assertNoSensitiveRuleTargets(clientOnly, "client_only_paths");
        assertNoSensitiveRuleTargets(serverOnly, "server_only_paths");

        String serverModsDir = DEFAULT_SERVER_MODS_DIR;
        JsonValue smdVal = root.get("server_mods_dir");
        if (smdVal != null && !(smdVal instanceof JsonValue.JsonNull)) {
            if (!(smdVal instanceof JsonValue.JsonString s)) {
                throw CliException.failure("'server_mods_dir' in " + rulesFile + " must be a string");
            }
            String norm = BuildGlobMatcher.normalizePath(s.value().trim());
            while (norm.endsWith("/")) {
                norm = norm.substring(0, norm.length() - 1);
            }
            if (norm.isEmpty()) {
                serverModsDir = null;
            } else {
                if (norm.contains("..") || norm.contains(":") || norm.startsWith("/")) {
                    throw CliException.failure("Unsafe 'server_mods_dir' path in " + rulesFile + ": " + s.value());
                }
                String sensitiveHit = SensitiveFileGuard.checkManifestPath(norm);
                if (sensitiveHit != null) {
                    throw CliException.failure("[SECURITY ABORT] 'server_mods_dir' targets forbidden sensitive path: " + sensitiveHit);
                }
                serverModsDir = norm;
                serverOnly.add(norm + "/**");
            }
        }

        Optional<EnvironmentSpec> envOverride = parseEnvironmentOverride(root.get("environment"), rulesFile);
        List<BuildOptionalGroupRule> optionalGroups = parseOptionalGroups(root.get("optional_groups"), rulesFile.toString());
        Set<String> declaredGroupIds = new LinkedHashSet<>();
        for (BuildOptionalGroupRule g : optionalGroups) {
            declaredGroupIds.add(g.id());
        }
        Map<String, McefRuntimeArtifact> mcefRuntime = parseMcefRuntime(root.get("mcef_runtime"), declaredGroupIds, rulesFile.toString());

        return fromLists(
                List.copyOf(excludes),
                List.copyOf(clientOnly),
                List.copyOf(serverOnly),
                List.copyOf(preservePaths),
                extraIgnore != null ? extraIgnore : List.of(),
                serverModsDir,
                envOverride,
                optionalGroups,
                mcefRuntime
        );
    }

    private static BuildRulesConfig fromLists(
            List<String> excludes,
            List<String> clientOnly,
            List<String> serverOnly,
            List<String> preservePaths,
            List<BuildGlobMatcher> extraIgnore,
            String serverModsDir
    ) {
        return fromLists(excludes, clientOnly, serverOnly, preservePaths, extraIgnore, serverModsDir, Optional.empty(), List.of(), Map.of());
    }

    private static BuildRulesConfig fromLists(
            List<String> excludes,
            List<String> clientOnly,
            List<String> serverOnly,
            List<String> preservePaths,
            List<BuildGlobMatcher> extraIgnore,
            String serverModsDir,
            Optional<EnvironmentSpec> environmentOverride,
            List<BuildOptionalGroupRule> optionalGroups,
            Map<String, McefRuntimeArtifact> mcefRuntime
    ) {
        List<BuildGlobMatcher> exMatchers = new ArrayList<>(excludes.size() + extraIgnore.size());
        for (String p : excludes) {
            exMatchers.add(new BuildGlobMatcher(p));
        }
        exMatchers.addAll(extraIgnore);

        List<BuildGlobMatcher> cMatchers = new ArrayList<>(clientOnly.size());
        for (String p : clientOnly) {
            cMatchers.add(new BuildGlobMatcher(p));
        }

        List<BuildGlobMatcher> sMatchers = new ArrayList<>(serverOnly.size());
        for (String p : serverOnly) {
            sMatchers.add(new BuildGlobMatcher(p));
        }

        List<BuildGlobMatcher> pMatchers = new ArrayList<>(preservePaths.size());
        for (String p : preservePaths) {
            pMatchers.add(new BuildGlobMatcher(p));
        }

        return new BuildRulesConfig(
                exMatchers, cMatchers, sMatchers, pMatchers,
                clientOnly, serverOnly, preservePaths,
                serverModsDir, environmentOverride, optionalGroups, mcefRuntime
        );
    }

    public List<BuildOptionalGroupRule> optionalGroups() {
        return optionalGroups;
    }

    public Map<String, McefRuntimeArtifact> mcefRuntime() {
        return mcefRuntime;
    }

    /**
     * Parses and validates an {@code mcef_runtime} JSON object (from {@code .chiffon-build.json} or
     * {@code --mcef-runtime}). When {@code validGroupIds} is non-null, verifies any {@code group}
     * reference exists in the declared {@code optional_groups}.
     */
    public static Map<String, McefRuntimeArtifact> parseMcefRuntime(
            JsonValue val,
            Set<String> validGroupIds,
            String sourceLabel
    ) {
        if (val == null || val instanceof JsonValue.JsonNull) {
            return Map.of();
        }
        if (!(val instanceof JsonValue.JsonObject obj)) {
            throw CliException.failure("'mcef_runtime' in " + sourceLabel + " must be a JSON object");
        }
        PathSafetyPolicy pathPolicy = new PathSafetyPolicy();
        Map<String, McefRuntimeArtifact> result = new LinkedHashMap<>();
        for (Map.Entry<String, JsonValue> entry : obj.members().entrySet()) {
            String platformKey = entry.getKey();
            String prefix = "mcef_runtime." + platformKey;
            RuntimePlatform runtimePlatform;
            try {
                runtimePlatform = RuntimePlatform.fromManifestKey(platformKey);
            } catch (IllegalArgumentException e) {
                throw CliException.failure("Unsupported platform key '" + platformKey + "' in " + sourceLabel, e);
            }
            if (!(entry.getValue() instanceof JsonValue.JsonObject spec)) {
                throw CliException.failure("'" + prefix + "' in " + sourceLabel + " must be a JSON object");
            }

            String version = requireNonBlankStringField(spec, "version", prefix + ".version", sourceLabel).trim();
            String rawUrl = requireNonBlankStringField(spec, "url", prefix + ".url", sourceLabel).trim();
            URI url;
            try {
                url = HostPolicy.validateHttpsUrl(rawUrl);
            } catch (SecurityPolicyException e) {
                throw CliException.failure("Invalid HTTPS URL in '" + prefix + ".url' (" + sourceLabel + "): " + e.getMessage(), e);
            }

            String archiveSha = requireNonBlankStringField(spec, "archive_sha256", prefix + ".archive_sha256", sourceLabel).trim();
            if (!HashUtil.isValidSha256Hex(archiveSha)) {
                throw CliException.failure("'" + prefix + ".archive_sha256' in " + sourceLabel + " must be a 64-character SHA-256 hex digest");
            }
            archiveSha = HashUtil.normalizeSha256Hex(archiveSha);

            OptionalLong archiveBytes = parseOptionalNonNegativeLong(spec, "archive_bytes", prefix + ".archive_bytes", sourceLabel);
            OptionalLong uncompressedBytes = parseOptionalNonNegativeLong(spec, "uncompressed_bytes", prefix + ".uncompressed_bytes", sourceLabel);

            String targetDir = McefPlatformSpec.defaultTargetDir(runtimePlatform);
            JsonValue tdVal = spec.get("target_dir");
            if (tdVal != null && !(tdVal instanceof JsonValue.JsonNull)) {
                if (!(tdVal instanceof JsonValue.JsonString s) || s.value().isBlank()) {
                    throw CliException.failure("'" + prefix + ".target_dir' in " + sourceLabel + " must be a non-blank string");
                }
                targetDir = s.value().trim();
            }
            try {
                targetDir = pathPolicy.validateMcefLibraryPath(targetDir);
            } catch (SecurityPolicyException e) {
                throw CliException.failure("Invalid '" + prefix + ".target_dir' in " + sourceLabel + ": " + e.getMessage(), e);
            }

            Optional<String> checksumContent = Optional.empty();
            JsonValue ccVal = spec.get("checksum_content");
            if (ccVal != null && !(ccVal instanceof JsonValue.JsonNull)) {
                if (!(ccVal instanceof JsonValue.JsonString s)) {
                    throw CliException.failure("'" + prefix + ".checksum_content' in " + sourceLabel + " must be a string");
                }
                if (!s.value().isEmpty()) {
                    checksumContent = Optional.of(s.value());
                }
            }

            Optional<String> checksumFile = Optional.empty();
            JsonValue cfVal = spec.get("checksum_file");
            if (cfVal != null && !(cfVal instanceof JsonValue.JsonNull)) {
                if (!(cfVal instanceof JsonValue.JsonString s) || s.value().isBlank()) {
                    throw CliException.failure("'" + prefix + ".checksum_file' in " + sourceLabel + " must be a non-blank string");
                }
                try {
                    checksumFile = Optional.of(pathPolicy.validateMcefLibraryPath(s.value().trim()));
                } catch (SecurityPolicyException e) {
                    throw CliException.failure("Invalid '" + prefix + ".checksum_file' in " + sourceLabel + ": " + e.getMessage(), e);
                }
            } else if (checksumContent.isPresent()) {
                checksumFile = Optional.of(McefPlatformSpec.defaultChecksumFile(runtimePlatform));
            }
            if (checksumFile.isPresent()) {
                String lowerCs = checksumFile.get().toLowerCase(Locale.ROOT);
                String lowerTd = targetDir.toLowerCase(Locale.ROOT);
                if (lowerCs.equals(lowerTd) || lowerCs.startsWith(lowerTd + "/")) {
                    throw CliException.failure("'" + prefix + ".checksum_file' must not overlap '" + prefix + ".target_dir' in " + sourceLabel);
                }
            }

            JsonValue reqVal = spec.get("required_files");
            if (!(reqVal instanceof JsonValue.JsonObject reqObj) || reqObj.members().isEmpty()) {
                throw CliException.failure("'" + prefix + ".required_files' in " + sourceLabel + " must be a non-empty object");
            }
            Map<String, String> requiredFiles = new LinkedHashMap<>();
            for (Map.Entry<String, JsonValue> reqEntry : reqObj.members().entrySet()) {
                String relKey = reqEntry.getKey();
                String normalizedRel;
                try {
                    normalizedRel = pathPolicy.validateMcefRelativeSubpath(relKey);
                    pathPolicy.validateMcefLibraryPath(targetDir + "/" + normalizedRel);
                } catch (SecurityPolicyException e) {
                    throw CliException.failure("Invalid path '" + relKey + "' in '" + prefix + ".required_files' (" + sourceLabel + "): " + e.getMessage(), e);
                }
                if (!(reqEntry.getValue() instanceof JsonValue.JsonString hs) || !HashUtil.isValidSha256Hex(hs.value())) {
                    throw CliException.failure("'" + prefix + ".required_files." + relKey + "' in " + sourceLabel + " must be a 64-character SHA-256 hex digest");
                }
                requiredFiles.put(normalizedRel, HashUtil.normalizeSha256Hex(hs.value()));
            }

            Optional<String> group = Optional.empty();
            JsonValue grpVal = spec.get("group");
            if (grpVal != null && !(grpVal instanceof JsonValue.JsonNull)) {
                if (!(grpVal instanceof JsonValue.JsonString gs) || gs.value().isBlank()) {
                    throw CliException.failure("'" + prefix + ".group' in " + sourceLabel + " must be a non-blank string");
                }
                String gid = gs.value().trim();
                if (validGroupIds != null && !validGroupIds.contains(gid)) {
                    throw CliException.failure("'" + prefix + ".group' in " + sourceLabel
                            + " references unknown optional_groups[].id '" + gid + "'");
                }
                group = Optional.of(gid);
            }

            Optional<URI> fallbackMirror = Optional.empty();
            JsonValue fmVal = spec.get("fallback_mirror");
            if (fmVal != null && !(fmVal instanceof JsonValue.JsonNull)) {
                if (!(fmVal instanceof JsonValue.JsonString ms) || ms.value().isBlank()) {
                    throw CliException.failure("'" + prefix + ".fallback_mirror' in " + sourceLabel + " must be a non-blank HTTPS URL");
                }
                try {
                    fallbackMirror = Optional.of(HostPolicy.validateHttpsUrl(ms.value().trim()));
                } catch (SecurityPolicyException e) {
                    throw CliException.failure("Invalid HTTPS URL in '" + prefix + ".fallback_mirror' (" + sourceLabel + "): " + e.getMessage(), e);
                }
            }

            boolean manageMcefProperties = true;
            JsonValue mpVal = spec.get("manage_mcef_properties");
            if (mpVal != null && !(mpVal instanceof JsonValue.JsonNull)) {
                if (!(mpVal instanceof JsonValue.JsonBoolean mb)) {
                    throw CliException.failure("'" + prefix + ".manage_mcef_properties' in " + sourceLabel + " must be a boolean");
                }
                manageMcefProperties = mb.value();
            }

            result.put(runtimePlatform.manifestKey(), new McefRuntimeArtifact(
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
        return result;
    }

    public static JsonValue.JsonObject serializeMcefRuntime(Map<String, McefRuntimeArtifact> mcefRuntime) {
        Map<String, JsonValue> root = new LinkedHashMap<>();
        for (Map.Entry<String, McefRuntimeArtifact> entry : mcefRuntime.entrySet()) {
            McefRuntimeArtifact art = entry.getValue();
            Map<String, JsonValue> spec = new LinkedHashMap<>();
            spec.put("version", new JsonValue.JsonString(art.version()));
            spec.put("url", new JsonValue.JsonString(art.url().toASCIIString()));
            spec.put("archive_sha256", new JsonValue.JsonString(art.archiveSha256()));
            if (art.archiveBytes().isPresent()) {
                spec.put("archive_bytes", JsonValue.JsonNumber.of(art.archiveBytes().getAsLong()));
            }
            if (art.uncompressedBytes().isPresent()) {
                spec.put("uncompressed_bytes", JsonValue.JsonNumber.of(art.uncompressedBytes().getAsLong()));
            }
            spec.put("target_dir", new JsonValue.JsonString(art.targetDir()));
            if (art.checksumFile().isPresent()) {
                spec.put("checksum_file", new JsonValue.JsonString(art.checksumFile().get()));
            }
            if (art.checksumContent().isPresent()) {
                spec.put("checksum_content", new JsonValue.JsonString(art.checksumContent().get()));
            }
            Map<String, JsonValue> reqMap = new LinkedHashMap<>();
            for (Map.Entry<String, String> req : art.requiredFiles().entrySet()) {
                reqMap.put(req.getKey(), new JsonValue.JsonString(req.getValue()));
            }
            spec.put("required_files", new JsonValue.JsonObject(reqMap));
            if (art.group().isPresent()) {
                spec.put("group", new JsonValue.JsonString(art.group().get()));
            }
            if (art.fallbackMirror().isPresent()) {
                spec.put("fallback_mirror", new JsonValue.JsonString(art.fallbackMirror().get().toASCIIString()));
            }
            spec.put("manage_mcef_properties", JsonValue.JsonBoolean.of(art.manageMcefProperties()));
            root.put(entry.getKey(), new JsonValue.JsonObject(spec));
        }
        return new JsonValue.JsonObject(root);
    }

    private static String requireNonBlankStringField(
            JsonValue.JsonObject obj,
            String key,
            String fieldPath,
            String sourceLabel
    ) {
        JsonValue val = obj.get(key);
        if (!(val instanceof JsonValue.JsonString s) || s.value().isBlank()) {
            throw CliException.failure("Required string field '" + fieldPath + "' is missing or blank in " + sourceLabel);
        }
        return s.value();
    }

    private static OptionalLong parseOptionalNonNegativeLong(
            JsonValue.JsonObject obj,
            String key,
            String fieldPath,
            String sourceLabel
    ) {
        JsonValue val = obj.get(key);
        if (val == null || val instanceof JsonValue.JsonNull) {
            return OptionalLong.empty();
        }
        if (!(val instanceof JsonValue.JsonNumber num) || !num.isInteger()) {
            throw CliException.failure("'" + fieldPath + "' in " + sourceLabel + " must be a non-negative integer");
        }
        long parsed;
        try {
            parsed = num.asLongExact();
        } catch (NumberFormatException e) {
            throw CliException.failure("'" + fieldPath + "' in " + sourceLabel + " is out of long range", e);
        }
        if (parsed < 0L) {
            throw CliException.failure("'" + fieldPath + "' in " + sourceLabel + " must not be negative, got " + parsed);
        }
        return OptionalLong.of(parsed);
    }

    /**
     * Resolves which optional group (if any) owns {@code clientRelativePath}.
     * Aborts the build with a clear conflict error if the file matches more than one optional group.
     */
    public Optional<String> matchOptionalGroup(String clientRelativePath) {
        return matchOptionalGroup(clientRelativePath, this.optionalGroups);
    }

    public static Optional<String> matchOptionalGroup(String clientRelativePath, List<BuildOptionalGroupRule> rules) {
        if (rules == null || rules.isEmpty() || clientRelativePath == null || clientRelativePath.isBlank()) {
            return Optional.empty();
        }
        List<String> hits = new ArrayList<>();
        String matchedId = null;
        for (BuildOptionalGroupRule rule : rules) {
            Optional<String> pattern = rule.firstMatchingPattern(clientRelativePath);
            if (pattern.isPresent()) {
                matchedId = rule.id();
                hits.add(rule.id() + " ('" + pattern.get() + "')");
            }
        }
        if (hits.size() > 1) {
            throw CliException.failure(
                    "Optional group rule conflict for '" + clientRelativePath
                            + "': file matched multiple optional_groups: " + String.join(", ", hits)
            );
        }
        return Optional.ofNullable(matchedId);
    }

    public static List<BuildOptionalGroupRule> parseOptionalGroups(JsonValue val, String sourceLabel) {
        if (val == null || val instanceof JsonValue.JsonNull) {
            return List.of();
        }
        if (!(val instanceof JsonValue.JsonArray arr)) {
            throw CliException.failure("'optional_groups' in " + sourceLabel + " must be a JSON array");
        }
        List<BuildOptionalGroupRule> result = new ArrayList<>(arr.size());
        Set<String> seenIds = new LinkedHashSet<>();
        for (int i = 0; i < arr.size(); i++) {
            String pfx = "optional_groups[" + i + "]";
            if (!(arr.get(i) instanceof JsonValue.JsonObject obj)) {
                throw CliException.failure("'" + pfx + "' in " + sourceLabel + " must be a JSON object");
            }
            JsonValue idVal = obj.get("id");
            if (!(idVal instanceof JsonValue.JsonString idStr) || idStr.value().isBlank()) {
                throw CliException.failure("'" + pfx + ".id' in " + sourceLabel + " must be a non-blank string");
            }
            String id = idStr.value().trim();
            if (!OPTIONAL_GROUP_ID_PATTERN.matcher(id).matches()) {
                throw CliException.failure("Invalid '" + pfx + ".id' '" + id + "' in " + sourceLabel
                        + ": must match [A-Za-z0-9][A-Za-z0-9._-]{0,63}");
            }
            if (!seenIds.add(id)) {
                throw CliException.failure("Duplicate optional group id '" + id + "' in " + sourceLabel);
            }

            Map<String, String> nameMap = parseLocalizedStrings(obj.get("name"), pfx + ".name", sourceLabel, true);
            Map<String, String> descMap = parseLocalizedStrings(obj.get("description"), pfx + ".description", sourceLabel, false);

            boolean defaultEnabled = false;
            JsonValue defVal = obj.get("default_enabled");
            if (defVal != null && !(defVal instanceof JsonValue.JsonNull)) {
                if (!(defVal instanceof JsonValue.JsonBoolean b)) {
                    throw CliException.failure("'" + pfx + ".default_enabled' in " + sourceLabel + " must be a boolean");
                }
                defaultEnabled = b.value();
            }

            JsonValue pathsVal = obj.get("paths");
            if (!(pathsVal instanceof JsonValue.JsonArray pathsArr) || pathsArr.isEmpty()) {
                throw CliException.failure("'" + pfx + ".paths' in " + sourceLabel + " must be a non-empty array of glob patterns");
            }
            List<String> paths = new ArrayList<>(pathsArr.size());
            List<BuildGlobMatcher> matchers = new ArrayList<>(pathsArr.size());
            for (int j = 0; j < pathsArr.size(); j++) {
                if (!(pathsArr.get(j) instanceof JsonValue.JsonString ps) || ps.value().isBlank()) {
                    throw CliException.failure("'" + pfx + ".paths[" + j + "]' in " + sourceLabel + " must be a non-blank glob string");
                }
                String pat = ps.value().trim();
                paths.add(pat);
                matchers.add(new BuildGlobMatcher(pat));
            }
            assertNoSensitiveRuleTargets(new LinkedHashSet<>(paths), pfx + ".paths");

            ApplyMode applyMode = ApplyMode.inferFromPrefixes(paths);
            JsonValue modeVal = obj.get("apply_mode");
            if (modeVal != null && !(modeVal instanceof JsonValue.JsonNull)) {
                if (!(modeVal instanceof JsonValue.JsonString ms) || ms.value().isBlank()) {
                    throw CliException.failure("'" + pfx + ".apply_mode' in " + sourceLabel + " must be a string");
                }
                try {
                    applyMode = ApplyMode.parse(ms.value());
                } catch (IllegalArgumentException e) {
                    throw CliException.failure("'" + pfx + ".apply_mode' in " + sourceLabel + ": " + e.getMessage(), e);
                }
            }

            List<String> requires = parseOptionalStringArray(obj.get("requires"), pfx + ".requires", sourceLabel);
            List<String> conflicts = parseOptionalStringArray(obj.get("conflicts"), pfx + ".conflicts", sourceLabel);

            result.add(new BuildOptionalGroupRule(id, nameMap, descMap, defaultEnabled, paths, matchers, applyMode, requires, conflicts));
        }
        validateOptionalGroupGraph(result, sourceLabel);
        return List.copyOf(result);
    }

    /**
     * Validates the {@code optional_groups} dependency and mutual-exclusion graph (P2-3):
     * blocks unknown group IDs, self-dependencies/self-conflicts, direct contradictions
     * (same group in both {@code requires} and {@code conflicts}), and circular {@code requires} cycles.
     */
    public static void validateOptionalGroupGraph(List<BuildOptionalGroupRule> rules, String sourceLabel) {
        if (rules == null || rules.isEmpty()) {
            return;
        }
        Map<String, BuildOptionalGroupRule> byId = new LinkedHashMap<>();
        for (BuildOptionalGroupRule rule : rules) {
            byId.put(rule.id(), rule);
        }

        for (BuildOptionalGroupRule rule : rules) {
            String id = rule.id();
            Set<String> reqSet = new LinkedHashSet<>();
            for (String req : rule.requires()) {
                if (id.equals(req)) {
                    throw CliException.failure("Invalid optional group '" + id + "' in " + sourceLabel
                            + ": group must not require itself");
                }
                if (!byId.containsKey(req)) {
                    throw CliException.failure("Invalid optional group '" + id + "' in " + sourceLabel
                            + ": 'requires' references unknown group_id '" + req + "'");
                }
                reqSet.add(req);
            }
            for (String conf : rule.conflicts()) {
                if (id.equals(conf)) {
                    throw CliException.failure("Invalid optional group '" + id + "' in " + sourceLabel
                            + ": group must not conflict with itself");
                }
                if (!byId.containsKey(conf)) {
                    throw CliException.failure("Invalid optional group '" + id + "' in " + sourceLabel
                            + ": 'conflicts' references unknown group_id '" + conf + "'");
                }
                if (reqSet.contains(conf)) {
                    throw CliException.failure("Invalid optional group '" + id + "' in " + sourceLabel
                            + ": group '" + conf + "' cannot appear in both 'requires' and 'conflicts'");
                }
            }
        }

        // Cycle detection in directed requires graph (0 = unvisited, 1 = visiting, 2 = visited)
        Map<String, Integer> state = new LinkedHashMap<>();
        List<String> path = new ArrayList<>();
        for (BuildOptionalGroupRule rule : rules) {
            if (state.getOrDefault(rule.id(), 0) == 0) {
                detectRequiresCycle(rule.id(), byId, state, path, sourceLabel);
            }
        }
    }

    private static void detectRequiresCycle(
            String currentId,
            Map<String, BuildOptionalGroupRule> byId,
            Map<String, Integer> state,
            List<String> path,
            String sourceLabel
    ) {
        state.put(currentId, 1);
        path.add(currentId);
        BuildOptionalGroupRule rule = byId.get(currentId);
        if (rule != null) {
            for (String nextId : rule.requires()) {
                int st = state.getOrDefault(nextId, 0);
                if (st == 1) {
                    int cycleStart = path.indexOf(nextId);
                    List<String> cycle = new ArrayList<>(path.subList(cycleStart, path.size()));
                    cycle.add(nextId);
                    throw CliException.failure("Circular 'requires' dependency detected in optional_groups ("
                            + sourceLabel + "): " + String.join(" -> ", cycle));
                }
                if (st == 0) {
                    detectRequiresCycle(nextId, byId, state, path, sourceLabel);
                }
            }
        }
        path.remove(path.size() - 1);
        state.put(currentId, 2);
    }

    private static Map<String, String> parseLocalizedStrings(
            JsonValue val,
            String fieldPath,
            String sourceLabel,
            boolean required
    ) {
        if (val == null || val instanceof JsonValue.JsonNull) {
            if (required) {
                throw CliException.failure("Missing required object '" + fieldPath + "' in " + sourceLabel);
            }
            return Map.of();
        }
        if (!(val instanceof JsonValue.JsonObject obj)) {
            throw CliException.failure("'" + fieldPath + "' in " + sourceLabel + " must be a localized JSON object (e.g. {\"zh_cn\": ..., \"en_us\": ...})");
        }
        Map<String, String> map = new LinkedHashMap<>();
        boolean hasNonBlank = false;
        for (Map.Entry<String, JsonValue> entry : obj.members().entrySet()) {
            if (!(entry.getValue() instanceof JsonValue.JsonString s)) {
                throw CliException.failure("'" + fieldPath + "." + entry.getKey() + "' in " + sourceLabel + " must be a string");
            }
            String locale = entry.getKey().trim().toLowerCase(Locale.ROOT);
            if (!locale.isEmpty()) {
                map.put(locale, s.value());
                if (!s.value().isBlank()) {
                    hasNonBlank = true;
                }
            }
        }
        if (required && !hasNonBlank) {
            throw CliException.failure("'" + fieldPath + "' in " + sourceLabel + " must contain at least one non-blank localized string");
        }
        return map;
    }

    private static List<String> parseOptionalStringArray(JsonValue val, String fieldPath, String sourceLabel) {
        if (val == null || val instanceof JsonValue.JsonNull) {
            return List.of();
        }
        if (!(val instanceof JsonValue.JsonArray arr)) {
            throw CliException.failure("'" + fieldPath + "' in " + sourceLabel + " must be an array of strings");
        }
        List<String> out = new ArrayList<>(arr.size());
        for (int i = 0; i < arr.size(); i++) {
            if (!(arr.get(i) instanceof JsonValue.JsonString s) || s.value().isBlank()) {
                throw CliException.failure("'" + fieldPath + "[" + i + "]' in " + sourceLabel + " must be a non-blank string");
            }
            out.add(s.value().trim());
        }
        return out;
    }

    public Optional<EnvironmentSpec> environmentOverride() {
        return environmentOverride;
    }

    public Optional<String> serverModsDir() {
        return Optional.ofNullable(serverModsDir);
    }

    public List<String> clientOnlyPatterns() {
        return clientOnlyPatterns;
    }

    public List<String> serverOnlyPatterns() {
        return serverOnlyPatterns;
    }

    public List<String> preservePatterns() {
        return preservePatterns;
    }

    public boolean isExcluded(String relativePath) {
        return findFirstMatch(excludeMatchers, relativePath) != null;
    }

    public boolean isPreserved(String relativePath) {
        return relativePath != null && findFirstMatch(preserveMatchers, relativePath) != null;
    }

    public Optional<String> matchingPreservePattern(String relativePath) {
        return relativePath == null ? Optional.empty() : Optional.ofNullable(findFirstMatch(preserveMatchers, relativePath));
    }

    public Optional<String> matchingClientOnlyPattern(String relativePath) {
        return Optional.ofNullable(findFirstMatch(clientOnlyMatchers, relativePath));
    }

    public Optional<String> matchingServerOnlyPattern(String relativePath) {
        return Optional.ofNullable(findFirstMatch(serverOnlyMatchers, relativePath));
    }

    /**
     * Classifies a relative path using the strict 5-tier priority order.
     *
     * @param sourceRelPath normalized forward-slash relative path in pack directory
     * @param targetRelPath normalized target path on client/server (may equal sourceRelPath)
     * @param pwSide        optional Packwiz {@code .pw.toml} side value (null for non-metafiles)
     */
    public ClassificationResult classify(String sourceRelPath, String targetRelPath, ModSide pwSide) {
        String normSource = BuildGlobMatcher.normalizePath(sourceRelPath);
        String normTarget = targetRelPath != null ? BuildGlobMatcher.normalizePath(targetRelPath) : normSource;

        // Tier 1: Hardcoded sensitive file forbidden zone (cannot be bypassed by any rule)
        String sensitiveSource = SensitiveFileGuard.checkManifestPath(normSource);
        if (sensitiveSource != null) {
            throw CliException.failure("[SECURITY ABORT] Forbidden sensitive file cannot be packaged or ruled: " + sensitiveSource);
        }
        if (!normTarget.equals(normSource)) {
            String sensitiveTarget = SensitiveFileGuard.checkManifestPath(normTarget);
            if (sensitiveTarget != null) {
                throw CliException.failure("[SECURITY ABORT] Forbidden sensitive target path cannot be packaged or ruled: " + sensitiveTarget);
            }
        }

        // Tier 2: exclude_paths / .packwizignore
        String exHit = findFirstMatch(excludeMatchers, normSource);
        if (exHit == null && !normTarget.equals(normSource)) {
            exHit = findFirstMatch(excludeMatchers, normTarget);
        }
        if (exHit != null) {
            return new ClassificationResult(TargetClassification.EXCLUDED, "exclude(" + exHit + ")");
        }

        // Tier 3: Explicit client_only_paths / server_only_paths (conflict if both match!)
        String clientHit = findFirstMatch(clientOnlyMatchers, normSource);
        if (clientHit == null && !normTarget.equals(normSource)) {
            clientHit = findFirstMatch(clientOnlyMatchers, normTarget);
        }
        String serverHit = findFirstMatch(serverOnlyMatchers, normSource);
        if (serverHit == null && !normTarget.equals(normSource)) {
            serverHit = findFirstMatch(serverOnlyMatchers, normTarget);
        }
        if (clientHit != null && serverHit != null) {
            throw CliException.failure(
                    "Build rule conflict for '" + normSource + "': matched BOTH client_only_paths ('"
                            + clientHit + "') and server_only_paths ('" + serverHit + "')"
            );
        }
        if (clientHit != null) {
            return new ClassificationResult(TargetClassification.CLIENT_ONLY, "client_only(" + clientHit + ")");
        }
        if (serverHit != null) {
            return new ClassificationResult(TargetClassification.SERVER_ONLY, "server_only(" + serverHit + ")");
        }

        // Tier 4: Packwiz .pw.toml side field
        if (pwSide != null) {
            return switch (pwSide) {
                case CLIENT -> new ClassificationResult(TargetClassification.CLIENT_ONLY, "pw.side=client");
                case SERVER -> new ClassificationResult(TargetClassification.SERVER_ONLY, "pw.side=server");
                case BOTH -> new ClassificationResult(TargetClassification.BOTH, "pw.side=both");
            };
        }

        // Tier 5: Default both
        return new ClassificationResult(TargetClassification.BOTH, "default=both");
    }

    private static String findFirstMatch(List<BuildGlobMatcher> matchers, String path) {
        for (BuildGlobMatcher m : matchers) {
            if (m.matches(path)) {
                return m.rawPattern();
            }
        }
        return null;
    }

    private static List<String> parseStringArray(JsonValue.JsonObject root, String field, Path file) {
        JsonValue val = root.get(field);
        if (val == null || val instanceof JsonValue.JsonNull) {
            return List.of();
        }
        if (!(val instanceof JsonValue.JsonArray arr)) {
            throw CliException.failure("'" + field + "' in " + file + " must be an array of glob strings");
        }
        List<String> out = new ArrayList<>(arr.size());
        for (int i = 0; i < arr.size(); i++) {
            if (!(arr.get(i) instanceof JsonValue.JsonString s) || s.value().isBlank()) {
                throw CliException.failure("'" + field + "[" + i + "]' in " + file + " must be a non-blank string");
            }
            out.add(s.value().trim());
        }
        return out;
    }

    private static Optional<EnvironmentSpec> parseEnvironmentOverride(JsonValue val, Path rulesFile) {
        if (val == null || val instanceof JsonValue.JsonNull) {
            return Optional.empty();
        }
        if (!(val instanceof JsonValue.JsonObject obj)) {
            throw CliException.failure("'environment' in " + rulesFile + " must be a JSON object");
        }
        Optional<String> minecraft = Optional.empty();
        JsonValue mcVal = obj.get("minecraft_version") != null ? obj.get("minecraft_version") : obj.get("minecraft");
        if (mcVal != null && !(mcVal instanceof JsonValue.JsonNull)) {
            if (!(mcVal instanceof JsonValue.JsonString s)) {
                throw CliException.failure("'environment.minecraft' in " + rulesFile + " must be a string");
            }
            if (!s.value().isBlank()) {
                try {
                    minecraft = Optional.of(EnvironmentVersion.validateMinecraftVersion(s.value().trim()));
                } catch (IllegalArgumentException e) {
                    throw CliException.failure("Invalid 'environment.minecraft' in " + rulesFile + ": " + e.getMessage(), e);
                }
            }
        }

        Optional<LoaderSpec> loader = Optional.empty();
        JsonValue loaderVal = obj.get("loader");
        if (loaderVal != null && !(loaderVal instanceof JsonValue.JsonNull)) {
            if (!(loaderVal instanceof JsonValue.JsonObject lObj)) {
                throw CliException.failure("'environment.loader' in " + rulesFile + " must be a JSON object");
            }
            JsonValue typeVal = lObj.get("type");
            if (!(typeVal instanceof JsonValue.JsonString ts) || ts.value().isBlank()) {
                throw CliException.failure("'environment.loader.type' in " + rulesFile + " must be a non-blank string");
            }
            ModLoaderType lt;
            try {
                lt = ModLoaderType.parseDeclared(ts.value());
            } catch (IllegalArgumentException e) {
                throw CliException.failure("Invalid 'environment.loader.type' in " + rulesFile + ": " + e.getMessage(), e);
            }
            String lVer = "";
            JsonValue lvVal = lObj.get("version");
            if (lvVal != null && !(lvVal instanceof JsonValue.JsonNull)) {
                if (!(lvVal instanceof JsonValue.JsonString lvs)) {
                    throw CliException.failure("'environment.loader.version' in " + rulesFile + " must be a string");
                }
                lVer = lvs.value().trim();
            }
            loader = Optional.of(new LoaderSpec(lt, lVer));
        }

        Optional<String> neoforgeMin = Optional.empty();
        EnvironmentVersion parsedMin = null;
        JsonValue minVal = obj.get("neoforge_min");
        if (minVal != null && !(minVal instanceof JsonValue.JsonNull)) {
            if (!(minVal instanceof JsonValue.JsonString s)) {
                throw CliException.failure("'environment.neoforge_min' in " + rulesFile + " must be a string");
            }
            if (!s.value().isBlank()) {
                try {
                    parsedMin = EnvironmentVersion.parse(s.value().trim());
                    neoforgeMin = Optional.of(parsedMin.raw());
                } catch (IllegalArgumentException e) {
                    throw CliException.failure("Invalid 'environment.neoforge_min' in " + rulesFile + ": " + e.getMessage(), e);
                }
            }
        }

        Optional<String> neoforgeMax = Optional.empty();
        EnvironmentVersion parsedMax = null;
        JsonValue maxVal = obj.get("neoforge_max");
        if (maxVal != null && !(maxVal instanceof JsonValue.JsonNull)) {
            if (!(maxVal instanceof JsonValue.JsonString s)) {
                throw CliException.failure("'environment.neoforge_max' in " + rulesFile + " must be a string");
            }
            if (!s.value().isBlank()) {
                try {
                    parsedMax = EnvironmentVersion.parse(s.value().trim());
                    neoforgeMax = Optional.of(parsedMax.raw());
                } catch (IllegalArgumentException e) {
                    throw CliException.failure("Invalid 'environment.neoforge_max' in " + rulesFile + ": " + e.getMessage(), e);
                }
            }
        }

        if (parsedMin != null && parsedMax != null && parsedMin.compareTo(parsedMax) > 0) {
            throw CliException.failure("'environment.neoforge_min' (" + parsedMin.raw()
                    + ") must not exceed 'environment.neoforge_max' (" + parsedMax.raw() + ") in " + rulesFile);
        }

        OptionalInt javaMin = OptionalInt.empty();
        JsonValue javaVal = obj.get("java_min");
        if (javaVal != null && !(javaVal instanceof JsonValue.JsonNull)) {
            if (!(javaVal instanceof JsonValue.JsonNumber n) || !n.isInteger()) {
                throw CliException.failure("'environment.java_min' in " + rulesFile + " must be a positive integer");
            }
            try {
                int j = n.asIntExact();
                if (j <= 0 || j > 999) {
                    throw CliException.failure("'environment.java_min' in " + rulesFile + " must be in [1, 999]");
                }
                javaMin = OptionalInt.of(j);
            } catch (NumberFormatException e) {
                throw CliException.failure("'environment.java_min' in " + rulesFile + " out of range", e);
            }
        }

        OptionalInt javaMajor = OptionalInt.empty();
        JsonValue jmVal = obj.get("java_major");
        if (jmVal != null && !(jmVal instanceof JsonValue.JsonNull)) {
            if (!(jmVal instanceof JsonValue.JsonNumber n) || !n.isInteger()) {
                throw CliException.failure("'environment.java_major' in " + rulesFile + " must be a positive integer");
            }
            try {
                int j = n.asIntExact();
                if (j <= 0 || j > 999) {
                    throw CliException.failure("'environment.java_major' in " + rulesFile + " must be in [1, 999]");
                }
                javaMajor = OptionalInt.of(j);
            } catch (NumberFormatException e) {
                throw CliException.failure("'environment.java_major' in " + rulesFile + " out of range", e);
            }
        }

        Optional<URI> upgradeGuideUrl = Optional.empty();
        JsonValue guideVal = obj.get("upgrade_guide_url");
        if (guideVal != null && !(guideVal instanceof JsonValue.JsonNull)) {
            if (!(guideVal instanceof JsonValue.JsonString s)) {
                throw CliException.failure("'environment.upgrade_guide_url' in " + rulesFile + " must be an HTTPS URL string");
            }
            if (!s.value().isBlank()) {
                try {
                    upgradeGuideUrl = Optional.of(HostPolicy.validateHttpsUrl(s.value().trim()));
                } catch (SecurityPolicyException e) {
                    throw CliException.failure("Invalid HTTPS URL in 'environment.upgrade_guide_url' in " + rulesFile + ": " + e.getMessage(), e);
                }
            }
        }

        EnvironmentSpec spec = new EnvironmentSpec(minecraft, loader, neoforgeMin, neoforgeMax, javaMin, javaMajor, upgradeGuideUrl);
        return spec.isEmpty() ? Optional.empty() : Optional.of(spec);
    }

    private static void assertNoSensitiveRuleTargets(Set<String> patterns, String fieldName) {
        for (String pattern : patterns) {
            String hit = SensitiveFileGuard.checkManifestPath(pattern);
            if (hit != null) {
                throw CliException.failure(
                        "[SECURITY ABORT] '" + fieldName + "' attempts to include forbidden sensitive path '"
                                + pattern + "': " + hit
                );
            }
        }
    }
}
