package dev.chiffonupdater.cli.build;

import dev.chiffonupdater.cli.CliException;
import dev.chiffonupdater.core.env.EnvironmentSpec;
import dev.chiffonupdater.core.json.JsonValue;
import dev.chiffonupdater.core.json.StrictJsonParser;

import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.PrintStream;
import java.nio.charset.StandardCharsets;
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
import java.util.Set;
import java.util.jar.Manifest;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import java.util.zip.ZipEntry;
import java.util.zip.ZipFile;
import java.util.zip.ZipInputStream;

/**
 * Build-time NeoForge Mod dependency &amp; incompatibility closure checker.
 *
 * <p>Inspects every local mod JAR ({@code META-INF/neoforge.mods.toml}, {@code META-INF/mods.toml},
 * and nested Jar-in-Jar entries via {@code META-INF/jarjar/metadata.json}), collects provided
 * {@code modId -> version} pairs alongside built-in {@code minecraft} / {@code neoforge} / {@code java}
 * versions, and validates:
 * <ul>
 *   <li>{@code type = "required"}: fails build on version mismatch (or missing mod when no uninspected external {@code .pw.toml} mods exist; warns when external {@code .pw.toml} mods could provide it).</li>
 *   <li>{@code type = "incompatible"}: fails build when the incompatible mod is present within the forbidden range.</li>
 *   <li>{@code type = "optional"} / {@code "discouraged"}: emits build warnings only.</li>
 * </ul>
 */
public final class ModDependencyChecker {
    private static final int MAX_JAR_IN_JAR_DEPTH = 3;
    private static final Set<String> BUILTIN_MOD_IDS = Set.of(
            "minecraft", "neoforge", "forge", "fabric", "fabricloader", "java", "fml"
    );

    public record ModInfo(String modId, String version, String sourceFile) {
    }

    public record ModDependency(
            String ownerModId,
            String targetModId,
            String type,
            String versionRange,
            String side,
            String sourceFile,
            boolean fromLegacyModsToml
    ) {
        public ModDependency(
                String ownerModId,
                String targetModId,
                String type,
                String versionRange,
                String side,
                String sourceFile
        ) {
            this(ownerModId, targetModId, type, versionRange, side, sourceFile, false);
        }
    }

    public record CheckReport(
            int inspectedJars,
            int externalMetafileMods,
            List<String> errors,
            List<String> warnings
    ) {
        public boolean hasErrors() {
            return !errors.isEmpty();
        }
    }

    private ModDependencyChecker() {
    }

    /**
     * Checks client-side mod dependency closure for all entries in {@code preFlightReport}.
     * Throws {@link CliException} on hard dependency errors; prints warnings to {@code err}.
     */
    public static CheckReport checkAndEnforce(
            PackPreFlightChecker.PreFlightReport preFlightReport,
            Optional<EnvironmentSpec> environmentSpec,
            PrintStream err
    ) {
        CheckReport report = check(preFlightReport, environmentSpec);
        if (err != null) {
            for (String w : report.warnings()) {
                err.println("[WARN][dep-check] " + w);
            }
        }
        if (report.hasErrors()) {
            StringBuilder sb = new StringBuilder();
            sb.append("Mod dependency closure check failed with ")
                    .append(report.errors().size())
                    .append(" conflict(s) (pass --skip-dep-check to bypass):\n");
            for (String e : report.errors()) {
                sb.append("  - ").append(e).append('\n');
            }
            throw CliException.failure(sb.toString());
        }
        return report;
    }

    public static CheckReport check(
            PackPreFlightChecker.PreFlightReport preFlightReport,
            Optional<EnvironmentSpec> environmentSpec
    ) {
        Objects.requireNonNull(preFlightReport, "preFlightReport");
        Map<String, ModInfo> provided = new LinkedHashMap<>();
        List<ModDependency> dependencies = new ArrayList<>();
        int inspectedJars = 0;
        int externalMetafileMods = 0;
        List<String> warnings = new ArrayList<>();
        List<String> errors = new ArrayList<>();

        // Register built-in runtime versions from pack.toml [versions] and resolved environment
        registerBuiltins(preFlightReport, environmentSpec, provided);

        // Scan client-included mods
        for (PackPreFlightChecker.CheckedEntry entry : preFlightReport.entries()) {
            if (!entry.classification().includeInClient()) {
                continue;
            }
            String targetPath = entry.clientTargetPath();
            if (targetPath == null) {
                continue;
            }
            String lowerTarget = targetPath.toLowerCase(Locale.ROOT);
            if (!lowerTarget.startsWith("mods/") || !lowerTarget.endsWith(".jar")) {
                continue;
            }
            if (entry.indexEntry().metafile()) {
                externalMetafileMods++;
                continue;
            }
            if (inspectLocalJar(entry.sourceDiskPath(), targetPath, provided, dependencies)) {
                inspectedJars++;
            }
        }

        if (inspectedJars == 0) {
            return new CheckReport(0, externalMetafileMods, List.of(), List.of());
        }

        Set<String> seenErrors = new LinkedHashSet<>();
        Set<String> seenWarnings = new LinkedHashSet<>();
        boolean neoForge205OrNewer = isNeoForge205OrNewer(provided);

        for (ModDependency dep : dependencies) {
            // Only enforce dependencies applicable to CLIENT (BOTH or CLIENT)
            if ("SERVER".equalsIgnoreCase(dep.side())) {
                continue;
            }
            String reqId = dep.targetModId().toLowerCase(Locale.ROOT);
            String depType = dep.type().toLowerCase(Locale.ROOT);
            ModInfo actual = provided.get(reqId);
            boolean legacyIgnoredByLoader = dep.fromLegacyModsToml() && neoForge205OrNewer;

            if ("required".equals(depType)) {
                if (actual == null) {
                    if (BUILTIN_MOD_IDS.contains(reqId)) {
                        // Built-in version not declared in pack.toml/environment -> skip rather than false-positive
                        continue;
                    }
                    if (legacyIgnoredByLoader) {
                        seenWarnings.add("Legacy META-INF/mods.toml in '" + dep.ownerModId() + "' (" + dep.sourceFile()
                                + ") requires '" + reqId + "' " + formatRange(dep.versionRange())
                                + ", not found in local JARs (ignored by NeoForge 20.5+ which uses neoforge.mods.toml)");
                    } else if (externalMetafileMods > 0) {
                        seenWarnings.add("Mod '" + dep.ownerModId() + "' (" + dep.sourceFile()
                                + ") requires '" + reqId + "' " + formatRange(dep.versionRange())
                                + ", not found in local JARs (may be provided by one of "
                                + externalMetafileMods + " external .pw.toml mod(s))");
                    } else {
                        seenErrors.add("Missing required dependency: mod '" + reqId
                                + "' requested by '" + dep.ownerModId() + "' (" + dep.sourceFile()
                                + "), expected " + formatRange(dep.versionRange()));
                    }
                } else if (actual.version() != null && !actual.version().isBlank() && !"*".equals(actual.version())) {
                    String rangeSpec = dep.versionRange();
                    if (isUnexpandedPlaceholder(rangeSpec)) {
                        seenWarnings.add("Unexpanded versionRange placeholder '" + rangeSpec
                                + "' in '" + dep.ownerModId() + "' (" + dep.sourceFile()
                                + ") for dependency '" + reqId + "' (actual " + actual.version() + "); skipping strict check");
                    } else if (isMalformedBracketRange(rangeSpec)) {
                        seenWarnings.add("Malformed Maven versionRange '" + rangeSpec
                                + "' in '" + dep.ownerModId() + "' (" + dep.sourceFile()
                                + ") for dependency '" + reqId + "' (actual " + actual.version() + "); skipping strict check");
                    } else if (!matchesVersionRangeForMod(reqId, actual.version(), rangeSpec)) {
                        if (legacyIgnoredByLoader) {
                            seenWarnings.add("Legacy META-INF/mods.toml version mismatch in '" + dep.ownerModId()
                                    + "' (" + dep.sourceFile() + ") for '" + reqId + "': declared "
                                    + formatRange(rangeSpec) + ", actual " + actual.version()
                                    + " (ignored by NeoForge 20.5+)");
                        } else if (isBareSoftVersion(rangeSpec)) {
                            seenWarnings.add("Soft Maven version recommendation in '" + dep.ownerModId()
                                    + "' (" + dep.sourceFile() + ") for '" + reqId + "': recommends "
                                    + formatRange(rangeSpec) + ", actual " + actual.version());
                        } else if (isLooseSemVerComparator(rangeSpec)) {
                            seenWarnings.add("Non-Maven versionRange syntax '" + rangeSpec
                                    + "' in '" + dep.ownerModId() + "' (" + dep.sourceFile()
                                    + ") for '" + reqId + "', actual " + actual.version());
                        } else {
                            seenErrors.add("Unsupported dependency version: mod '" + reqId
                                    + "' requested by '" + dep.ownerModId() + "' (" + dep.sourceFile()
                                    + "), expected " + formatRange(rangeSpec)
                                    + ", actual " + actual.version() + " (" + actual.sourceFile() + ")");
                        }
                    }
                }
            } else if ("incompatible".equals(depType)) {
                if (actual != null && actual.version() != null && !actual.version().isBlank() && !"*".equals(actual.version())) {
                    boolean rangeUnspecified = dep.versionRange() == null || dep.versionRange().isBlank()
                            || "*".equals(dep.versionRange().trim());
                    if (rangeUnspecified || matchesVersionRange(actual.version(), dep.versionRange())) {
                        if (legacyIgnoredByLoader) {
                            seenWarnings.add("Legacy META-INF/mods.toml incompatibility in '" + dep.ownerModId()
                                    + "' (" + dep.sourceFile() + ") with '" + reqId + "' " + formatRange(dep.versionRange())
                                    + ", actual " + actual.version() + " (ignored by NeoForge 20.5+)");
                        } else {
                            seenErrors.add("Incompatible mods: '" + dep.ownerModId() + "' (" + dep.sourceFile()
                                    + ") is incompatible with '" + reqId + "' " + formatRange(dep.versionRange())
                                    + ", actual " + actual.version() + " (" + actual.sourceFile() + ")");
                        }
                    }
                }
            } else if ("optional".equals(depType) || "discouraged".equals(depType)) {
                if (actual != null && actual.version() != null && !actual.version().isBlank() && !"*".equals(actual.version())) {
                    if ("discouraged".equals(depType) && matchesVersionRange(actual.version(), dep.versionRange())) {
                        seenWarnings.add("Discouraged mod combination: '" + dep.ownerModId()
                                + "' discourages '" + reqId + "' " + formatRange(dep.versionRange())
                                + " (actual " + actual.version() + ")");
                    } else if ("optional".equals(depType) && !matchesVersionRangeForMod(reqId, actual.version(), dep.versionRange())) {
                        seenWarnings.add("Optional dependency version mismatch: '" + dep.ownerModId()
                                + "' recommends '" + reqId + "' " + formatRange(dep.versionRange())
                                + ", actual " + actual.version());
                    }
                }
            }
        }

        errors.addAll(seenErrors);
        warnings.addAll(seenWarnings);
        return new CheckReport(inspectedJars, externalMetafileMods, List.copyOf(errors), List.copyOf(warnings));
    }

    private static void registerBuiltins(
            PackPreFlightChecker.PreFlightReport report,
            Optional<EnvironmentSpec> envOpt,
            Map<String, ModInfo> provided
    ) {
        Map<String, String> versions = report.packToml().versions();
        String mc = envOpt != null && envOpt.isPresent() && envOpt.get().minecraft().isPresent()
                ? envOpt.get().minecraft().get()
                : versions.get("minecraft");
        if (mc != null && !mc.isBlank()) {
            provided.put("minecraft", new ModInfo("minecraft", mc.trim(), "pack.toml"));
        }
        String nf = envOpt != null && envOpt.isPresent() && envOpt.get().neoforgeMin().isPresent()
                ? envOpt.get().neoforgeMin().get()
                : versions.get("neoforge");
        if (nf != null && !nf.isBlank()) {
            provided.put("neoforge", new ModInfo("neoforge", nf.trim(), "pack.toml"));
        }
        String fg = versions.get("forge");
        if ((fg == null || fg.isBlank()) && envOpt != null && envOpt.isPresent()
                && envOpt.get().loader().isPresent()
                && envOpt.get().loader().get().type() == dev.chiffonupdater.core.mod.ModLoaderType.FORGE) {
            fg = envOpt.get().loader().get().version();
        }
        if (fg != null && !fg.isBlank()) {
            provided.put("forge", new ModInfo("forge", fg.trim(), "pack.toml"));
        }
        String fb = versions.get("fabric") != null ? versions.get("fabric") : versions.get("fabric-loader");
        if ((fb == null || fb.isBlank()) && envOpt != null && envOpt.isPresent()
                && envOpt.get().loader().isPresent()
                && envOpt.get().loader().get().type() == dev.chiffonupdater.core.mod.ModLoaderType.FABRIC) {
            fb = envOpt.get().loader().get().version();
        }
        if (fb != null && !fb.isBlank()) {
            provided.put("fabric", new ModInfo("fabric", fb.trim(), "pack.toml"));
            provided.put("fabricloader", new ModInfo("fabricloader", fb.trim(), "pack.toml"));
        }
        String javaVer = envOpt != null && envOpt.isPresent()
                ? Integer.toString(envOpt.get().effectiveJavaMajor())
                : Integer.toString(EnvironmentSpec.inferDefaultJavaMajor(mc));
        provided.put("java", new ModInfo("java", javaVer, "runtime"));
        provided.put("fml", new ModInfo("fml", "*", "runtime"));
    }

    private static boolean inspectLocalJar(
            Path jarPath,
            String sourceLabel,
            Map<String, ModInfo> provided,
            List<ModDependency> dependencies
    ) {
        Optional<dev.chiffonupdater.core.mod.NeoForgeModMetadata> parsedOpt =
                dev.chiffonupdater.core.mod.NeoForgeModMetadataParser.parseJar(jarPath, sourceLabel, true);
        if (parsedOpt.isEmpty()) {
            return false;
        }
        dev.chiffonupdater.core.mod.NeoForgeModMetadata meta = parsedOpt.get();
        for (dev.chiffonupdater.core.mod.NeoForgeModMetadata.ModEntry m : meta.mods()) {
            provided.putIfAbsent(m.modId(), new ModInfo(m.modId(), m.version(), m.sourceLabel()));
        }
        for (dev.chiffonupdater.core.mod.NeoForgeModMetadata.ModEntry embedded : meta.embeddedJarInJarMods()) {
            provided.putIfAbsent(embedded.modId(), new ModInfo(embedded.modId(), embedded.version(), embedded.sourceLabel()));
        }
        for (dev.chiffonupdater.core.mod.NeoForgeModMetadata.DependencyEntry d : meta.dependencies()) {
            dependencies.add(new ModDependency(
                    d.ownerModId(),
                    d.targetModId(),
                    d.type(),
                    d.versionRange(),
                    d.side(),
                    d.sourceLabel(),
                    d.fromLegacyModsToml()
            ));
        }
        return true;
    }

    static void parseModsToml(
            String tomlText,
            String manifestImplVersion,
            String sourceFile,
            boolean isNeoForgeToml,
            Map<String, ModInfo> provided,
            List<ModDependency> dependencies,
            boolean collectDependencies
    ) {
        dev.chiffonupdater.core.mod.NeoForgeModMetadataParser.ParsedToml parsed =
                dev.chiffonupdater.core.mod.NeoForgeModMetadataParser.parseModsTomlText(
                        tomlText, manifestImplVersion, sourceFile, isNeoForgeToml
                );
        for (dev.chiffonupdater.core.mod.NeoForgeModMetadata.ModEntry m : parsed.mods()) {
            provided.putIfAbsent(m.modId(), new ModInfo(m.modId(), m.version(), m.sourceLabel()));
        }
        if (collectDependencies) {
            for (dev.chiffonupdater.core.mod.NeoForgeModMetadata.DependencyEntry d : parsed.dependencies()) {
                dependencies.add(new ModDependency(
                        d.ownerModId(),
                        d.targetModId(),
                        d.type(),
                        d.versionRange(),
                        d.side(),
                        d.sourceLabel(),
                        d.fromLegacyModsToml()
                ));
            }
        }
    }

    /**
     * Evaluates a version range against a specific {@code modId}, applying NeoForge's official
     * {@code VersionSupportMatrix} backward-compatibility rules strictly to built-in {@code minecraft}
     * and {@code neoforge} dependencies only. Third-party mod dependencies are ALWAYS checked strictly
     * against their exact actual version without patch-compatibility fallback.
     */
    public static boolean matchesVersionRangeForMod(String modId, String actualVersion, String rangeSpec) {
        if (actualVersion == null || actualVersion.isBlank()) {
            return true;
        }
        String normalizedId = modId == null ? "" : modId.trim().toLowerCase(Locale.ROOT);
        for (String candidate : compatibleVersionsForBuiltin(normalizedId, actualVersion.trim())) {
            if (matchesVersionRange(candidate, rangeSpec)) {
                return true;
            }
        }
        return false;
    }

    /**
     * Returns compatible runtime versions aligned with NeoForge's {@code VersionSupportMatrix}.
     * Scoped strictly to {@code minecraft} and {@code neoforge}; all other mod IDs return only
     * {@code List.of(actualVersion)}.
     */
    static List<String> compatibleVersionsForBuiltin(String modId, String actualVersion) {
        if ("minecraft".equals(modId)) {
            return switch (actualVersion) {
                case "1.21.1" -> List.of("1.21.1", "1.21", "1.21.0");
                case "1.20.4" -> List.of("1.20.4", "1.20.3");
                case "1.20.6" -> List.of("1.20.6", "1.20.5");
                case "1.21.3" -> List.of("1.21.3", "1.21.2");
                default -> List.of(actualVersion);
            };
        }
        if ("neoforge".equals(modId)) {
            if (actualVersion.equals("21.1") || actualVersion.startsWith("21.1.")) {
                return List.of(actualVersion, "21.0", "21.0.167");
            }
            if (actualVersion.equals("20.6") || actualVersion.startsWith("20.6.")) {
                return List.of(actualVersion, "20.5", "20.5.21");
            }
            if (actualVersion.equals("21.3") || actualVersion.startsWith("21.3.")) {
                return List.of(actualVersion, "21.2", "21.2.1");
            }
            return List.of(actualVersion);
        }
        return List.of(actualVersion);
    }

    private static boolean isNeoForge205OrNewer(Map<String, ModInfo> provided) {
        ModInfo nf = provided.get("neoforge");
        if (nf != null && nf.version() != null && !nf.version().isBlank() && !"*".equals(nf.version())) {
            if (compareVersions(nf.version(), "20.5") >= 0) {
                return true;
            }
        }
        ModInfo mc = provided.get("minecraft");
        if (mc != null && mc.version() != null && !mc.version().isBlank() && !"*".equals(mc.version())) {
            return compareVersions(mc.version(), "1.20.5") >= 0;
        }
        return false;
    }

    private static boolean isUnexpandedPlaceholder(String rangeSpec) {
        return rangeSpec != null && rangeSpec.contains("${");
    }

    private static boolean isLooseSemVerComparator(String rangeSpec) {
        if (rangeSpec == null) {
            return false;
        }
        String t = rangeSpec.trim();
        return t.startsWith(">=") || t.startsWith("<=") || t.startsWith(">")
                || t.startsWith("<") || t.startsWith("~") || t.startsWith("^");
    }

    private static boolean isBareSoftVersion(String rangeSpec) {
        if (rangeSpec == null || rangeSpec.isBlank()) {
            return false;
        }
        String t = rangeSpec.trim();
        if ("*".equals(t) || isUnexpandedPlaceholder(t) || isLooseSemVerComparator(t)) {
            return false;
        }
        return !t.startsWith("[") && !t.startsWith("(");
    }

    private static boolean isMalformedBracketRange(String rangeSpec) {
        if (rangeSpec == null || rangeSpec.isBlank()) {
            return false;
        }
        String t = rangeSpec.trim();
        if (!t.startsWith("[") && !t.startsWith("(")) {
            return false;
        }
        return splitIntervals(t).isEmpty();
    }

    /**
     * Evaluates Maven / NeoForge {@code VersionRange} specifications against an actual version string.
     * Supports single intervals ({@code [3.1.7,)}, {@code [1.47.0,1.47.0]}, {@code (1.0,2.0]}),
     * comma-separated unions ({@code [1.0,2.0),[3.0,)}), exact brackets ({@code [1.47.0]}),
     * wildcard ({@code *}), loose SemVer comparators ({@code >=1.21}), and bare soft versions.
     */
    public static boolean matchesVersionRange(String actualVersion, String rangeSpec) {
        if (rangeSpec == null || rangeSpec.isBlank() || "*".equals(rangeSpec.trim())) {
            return true;
        }
        if (actualVersion == null || actualVersion.isBlank()) {
            return true;
        }
        String trimmed = rangeSpec.trim();
        if (isUnexpandedPlaceholder(trimmed)) {
            return true;
        }
        if (trimmed.startsWith(">=")) {
            String bound = trimmed.substring(2).trim();
            return bound.isEmpty() || compareVersions(actualVersion, bound) >= 0;
        }
        if (trimmed.startsWith("<=")) {
            String bound = trimmed.substring(2).trim();
            return bound.isEmpty() || compareVersions(actualVersion, bound) <= 0;
        }
        if (trimmed.startsWith(">")) {
            String bound = trimmed.substring(1).trim();
            return bound.isEmpty() || compareVersions(actualVersion, bound) > 0;
        }
        if (trimmed.startsWith("<")) {
            String bound = trimmed.substring(1).trim();
            return bound.isEmpty() || compareVersions(actualVersion, bound) < 0;
        }
        if (!trimmed.startsWith("[") && !trimmed.startsWith("(")) {
            // Bare soft version requirement in Maven means >= version (or match)
            return compareVersions(actualVersion, trimmed) >= 0;
        }

        List<String> intervals = splitIntervals(trimmed);
        if (intervals.isEmpty()) {
            return true;
        }
        for (String interval : intervals) {
            if (matchesSingleInterval(actualVersion, interval)) {
                return true;
            }
        }
        return false;
    }

    private static List<String> splitIntervals(String spec) {
        List<String> result = new ArrayList<>();
        int i = 0;
        int n = spec.length();
        while (i < n) {
            char c = spec.charAt(i);
            if (c == '[' || c == '(') {
                int end = i + 1;
                while (end < n && spec.charAt(end) != ']' && spec.charAt(end) != ')') {
                    end++;
                }
                if (end < n) {
                    result.add(spec.substring(i, end + 1));
                    i = end + 1;
                } else {
                    break;
                }
            } else {
                i++;
            }
        }
        return result;
    }

    private static boolean matchesSingleInterval(String actual, String interval) {
        if (interval.length() < 2) {
            return true;
        }
        boolean lowerInclusive = interval.charAt(0) == '[';
        boolean upperInclusive = interval.charAt(interval.length() - 1) == ']';
        String inner = interval.substring(1, interval.length() - 1).trim();
        int comma = inner.indexOf(',');
        if (comma < 0) {
            // Exact single version [1.47.0]
            if (inner.isEmpty()) {
                return true;
            }
            return compareVersions(actual, inner) == 0;
        }
        String lower = inner.substring(0, comma).trim();
        String upper = inner.substring(comma + 1).trim();
        if (!lower.isEmpty()) {
            int cmpLower = compareVersions(actual, lower);
            if (lowerInclusive ? cmpLower < 0 : cmpLower <= 0) {
                return false;
            }
        }
        if (!upper.isEmpty()) {
            int cmpUpper = compareVersions(actual, upper);
            if (upperInclusive ? cmpUpper > 0 : cmpUpper >= 0) {
                return false;
            }
        }
        return true;
    }

    private static final Pattern TOKEN_PATTERN = Pattern.compile("(\\d+|[A-Za-z]+)");

    /**
     * Compares two mod version strings with Maven-style numeric + qualifier precedence
     * (e.g. {@code 0.6.13 < 0.8.12-beta.1 < 0.8.12}, {@code 3.0.3 < 3.1.7}).
     */
    public static int compareVersions(String v1, String v2) {
        String s1 = stripBuildMetadata(v1);
        String s2 = stripBuildMetadata(v2);
        if (s1.equalsIgnoreCase(s2)) {
            return 0;
        }
        String[] parts1 = splitMainAndQualifier(s1);
        String[] parts2 = splitMainAndQualifier(s2);

        int mainCmp = compareTokenLists(tokenize(parts1[0]), tokenize(parts2[0]));
        if (mainCmp != 0) {
            return mainCmp;
        }
        boolean hasQ1 = !parts1[1].isEmpty();
        boolean hasQ2 = !parts2[1].isEmpty();
        if (!hasQ1 && !hasQ2) {
            return 0;
        }
        // Pre-release qualifier is lower than release (e.g. 0.8.12-beta.1 < 0.8.12)
        if (!hasQ1) {
            return isPreReleaseQualifier(parts2[1]) ? 1 : -1;
        }
        if (!hasQ2) {
            return isPreReleaseQualifier(parts1[1]) ? -1 : 1;
        }
        return compareTokenLists(tokenize(parts1[1]), tokenize(parts2[1]));
    }

    private static final Pattern LOADER_SUFFIX_PATTERN = Pattern.compile("(?i)-(?:neoforge|forge|fabric|quilt)$");

    private static String stripBuildMetadata(String v) {
        String trimmed = v == null ? "" : v.trim();
        int plus = trimmed.indexOf('+');
        String noMeta = plus >= 0 ? trimmed.substring(0, plus) : trimmed;
        return LOADER_SUFFIX_PATTERN.matcher(noMeta).replaceFirst("");
    }

    private static String[] splitMainAndQualifier(String v) {
        int dash = v.indexOf('-');
        if (dash < 0) {
            return new String[]{v, ""};
        }
        return new String[]{v.substring(0, dash), v.substring(dash + 1)};
    }

    private static boolean isPreReleaseQualifier(String q) {
        List<String> tokens = tokenize(q);
        if (tokens.isEmpty()) {
            return false;
        }
        String first = tokens.get(0).toLowerCase(Locale.ROOT);
        return switch (first) {
            case "alpha", "a", "beta", "b", "rc", "cr", "pre", "snapshot", "dev", "milestone", "m" -> true;
            default -> false;
        };
    }

    private static List<String> tokenize(String s) {
        List<String> tokens = new ArrayList<>();
        Matcher m = TOKEN_PATTERN.matcher(s);
        while (m.find()) {
            tokens.add(m.group(1));
        }
        return tokens;
    }

    private static int compareTokenLists(List<String> a, List<String> b) {
        int max = Math.max(a.size(), b.size());
        for (int i = 0; i < max; i++) {
            String ta = i < a.size() ? a.get(i) : "0";
            String tb = i < b.size() ? b.get(i) : "0";
            boolean na = isAllDigits(ta);
            boolean nb = isAllDigits(tb);
            int cmp;
            if (na && nb) {
                cmp = compareNumericStrings(ta, tb);
            } else if (na) {
                cmp = 1;
            } else if (nb) {
                cmp = -1;
            } else {
                cmp = qualifierRank(ta) != qualifierRank(tb)
                        ? Integer.compare(qualifierRank(ta), qualifierRank(tb))
                        : ta.compareToIgnoreCase(tb);
            }
            if (cmp != 0) {
                return cmp;
            }
        }
        return 0;
    }

    private static int qualifierRank(String q) {
        return switch (q.toLowerCase(Locale.ROOT)) {
            case "alpha", "a" -> 1;
            case "beta", "b" -> 2;
            case "milestone", "m" -> 3;
            case "rc", "cr", "pre" -> 4;
            case "snapshot", "dev" -> 5;
            case "ga", "final", "release" -> 6;
            case "sp" -> 7;
            default -> 6;
        };
    }

    private static boolean isAllDigits(String s) {
        if (s.isEmpty()) {
            return false;
        }
        for (int i = 0; i < s.length(); i++) {
            if (!Character.isDigit(s.charAt(i))) {
                return false;
            }
        }
        return true;
    }

    private static int compareNumericStrings(String a, String b) {
        String sa = stripLeadingZeros(a);
        String sb = stripLeadingZeros(b);
        if (sa.length() != sb.length()) {
            return Integer.compare(sa.length(), sb.length());
        }
        return sa.compareTo(sb);
    }

    private static String stripLeadingZeros(String s) {
        int i = 0;
        while (i < s.length() - 1 && s.charAt(i) == '0') {
            i++;
        }
        return s.substring(i);
    }

    private static String formatRange(String range) {
        return (range == null || range.isBlank()) ? "*" : range;
    }

    private static String readManifestImplVersion(ZipFile zipFile) throws IOException {
        byte[] bytes = readEntryBytes(zipFile, "META-INF/MANIFEST.MF");
        return bytes != null ? readManifestImplVersion(bytes) : null;
    }

    private static String readManifestImplVersion(byte[] manifestBytes) {
        try {
            Manifest mf = new Manifest(new ByteArrayInputStream(manifestBytes));
            String v = mf.getMainAttributes().getValue("Implementation-Version");
            if (v == null || v.isBlank()) {
                v = mf.getMainAttributes().getValue("Specification-Version");
            }
            return v != null ? v.trim() : null;
        } catch (IOException ignored) {
            return null;
        }
    }

    private static byte[] readEntryBytes(ZipFile zipFile, String name) throws IOException {
        ZipEntry entry = zipFile.getEntry(name);
        if (entry == null || entry.isDirectory()) {
            return null;
        }
        try (InputStream in = zipFile.getInputStream(entry)) {
            return readAllBounded(in, 32 * 1024 * 1024);
        }
    }

    private static byte[] readAllBounded(InputStream in, int maxBytes) throws IOException {
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        byte[] buf = new byte[8192];
        int total = 0;
        int read;
        while ((read = in.read(buf)) != -1) {
            total += read;
            if (total > maxBytes) {
                throw new IOException("Entry exceeded max size " + maxBytes);
            }
            out.write(buf, 0, read);
        }
        return out.toByteArray();
    }

    private static String stripCommentOutsideQuotes(String line) {
        boolean inDouble = false;
        boolean inSingle = false;
        boolean escaped = false;
        for (int i = 0; i < line.length(); i++) {
            char c = line.charAt(i);
            if (inDouble) {
                if (escaped) {
                    escaped = false;
                } else if (c == '\\') {
                    escaped = true;
                } else if (c == '"') {
                    inDouble = false;
                }
            } else if (inSingle) {
                if (c == '\'') {
                    inSingle = false;
                }
            } else {
                if (c == '"') {
                    inDouble = true;
                } else if (c == '\'') {
                    inSingle = true;
                } else if (c == '#') {
                    return line.substring(0, i);
                }
            }
        }
        return line;
    }

    private static String unquoteSegment(String s) {
        if (s.length() >= 2 && ((s.startsWith("\"") && s.endsWith("\"")) || (s.startsWith("'") && s.endsWith("'")))) {
            return s.substring(1, s.length() - 1);
        }
        return s;
    }

    private static String unquoteValue(String s) {
        String t = s.trim();
        if (t.length() >= 2 && t.startsWith("\"") && t.endsWith("\"")) {
            return t.substring(1, t.length() - 1);
        }
        if (t.length() >= 2 && t.startsWith("'") && t.endsWith("'")) {
            return t.substring(1, t.length() - 1);
        }
        return t;
    }
}
