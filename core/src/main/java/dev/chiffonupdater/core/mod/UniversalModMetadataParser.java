package dev.chiffonupdater.core.mod;

import dev.chiffonupdater.core.json.JsonParseException;
import dev.chiffonupdater.core.json.JsonValue;
import dev.chiffonupdater.core.json.StrictJsonParser;

import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;
import java.util.jar.Manifest;
import java.util.zip.ZipEntry;
import java.util.zip.ZipFile;
import java.util.zip.ZipInputStream;

/**
 * Pure Java 21 {@link ZipFile} unified mod JAR metadata parser spanning four Minecraft eras:
 * <ol>
 *   <li>{@code META-INF/neoforge.mods.toml} &rarr; {@link ModLoaderType#NEOFORGE}</li>
 *   <li>{@code META-INF/mods.toml} &rarr; {@link ModLoaderType#FORGE} (1.13–1.20.1)</li>
 *   <li>{@code fabric.mod.json} &rarr; {@link ModLoaderType#FABRIC}</li>
 *   <li>{@code mcmod.info} &rarr; {@link ModLoaderType#FORGE} (1.7.10–1.12.2, lenient JSON sanitizer)</li>
 * </ol>
 *
 * <p>{@link #parseJar(Path, String)} guarantees safe degradation to filename-derived metadata when
 * descriptors are absent, non-standard, or corrupt so instance scanning never aborts on a bad JAR.
 */
public final class UniversalModMetadataParser {
    public static final String DESCRIPTOR_NEOFORGE_TOML = "META-INF/neoforge.mods.toml";
    public static final String DESCRIPTOR_FORGE_TOML = "META-INF/mods.toml";
    public static final String DESCRIPTOR_FABRIC_JSON = "fabric.mod.json";
    public static final String DESCRIPTOR_MCMOD_INFO = "mcmod.info";

    private static final int MAX_DESCRIPTOR_BYTES = 512 * 1024;
    private static final int MAX_MANIFEST_BYTES = 128 * 1024;
    private static final int MAX_JARJAR_META_BYTES = 256 * 1024;
    private static final int MAX_NESTED_JAR_BYTES = 32 * 1024 * 1024;

    private UniversalModMetadataParser() {
    }

    /**
     * Parses a mod JAR across all four eras. Never throws on malformed or unreadable JARs; instead
     * degrades cleanly to filename-derived metadata ({@link UniversalModMetadata#degradedFallback()} = {@code true}).
     */
    public static UniversalModMetadata parseJar(Path jarPath, String sourceLabel) {
        return parseJar(jarPath, sourceLabel, false);
    }

    public static UniversalModMetadata parseJar(Path jarPath, String sourceLabel, boolean inspectJarInJar) {
        Objects.requireNonNull(jarPath, "jarPath");
        String fileName = jarPath.getFileName() != null ? jarPath.getFileName().toString() : "unknown.jar";
        String label = (sourceLabel == null || sourceLabel.isBlank()) ? fileName : sourceLabel;
        String implVersion = null;
        ModLoaderType hintedLoader = ModLoaderType.UNKNOWN;
        String hintedDescriptor = "";

        try (ZipFile zipFile = new ZipFile(jarPath.toFile())) {
            implVersion = readManifestImplVersion(zipFile);

            // 1. NeoForge: META-INF/neoforge.mods.toml
            byte[] neoToml = readEntryBytes(zipFile, DESCRIPTOR_NEOFORGE_TOML, MAX_DESCRIPTOR_BYTES);
            if (neoToml != null) {
                hintedLoader = ModLoaderType.NEOFORGE;
                hintedDescriptor = DESCRIPTOR_NEOFORGE_TOML;
                Optional<UniversalModMetadata> parsed = parseModsToml(
                        zipFile, neoToml, implVersion, label, true, inspectJarInJar
                );
                if (parsed.isPresent()) {
                    return parsed.get();
                }
            }

            // 2. Modern Forge (1.13-1.20.1): META-INF/mods.toml
            byte[] forgeToml = readEntryBytes(zipFile, DESCRIPTOR_FORGE_TOML, MAX_DESCRIPTOR_BYTES);
            if (forgeToml != null) {
                hintedLoader = ModLoaderType.FORGE;
                hintedDescriptor = DESCRIPTOR_FORGE_TOML;
                Optional<UniversalModMetadata> parsed = parseModsToml(
                        zipFile, forgeToml, implVersion, label, false, inspectJarInJar
                );
                if (parsed.isPresent()) {
                    return parsed.get();
                }
            }

            // 3. Fabric: fabric.mod.json
            byte[] fabricBytes = readEntryBytes(zipFile, DESCRIPTOR_FABRIC_JSON, MAX_DESCRIPTOR_BYTES);
            if (fabricBytes != null) {
                hintedLoader = ModLoaderType.FABRIC;
                hintedDescriptor = DESCRIPTOR_FABRIC_JSON;
                Optional<UniversalModMetadata> parsed = parseFabricModJson(
                        zipFile, fabricBytes, implVersion, label, inspectJarInJar
                );
                if (parsed.isPresent()) {
                    return parsed.get();
                }
            }

            // 4. Legacy Forge (1.7.10-1.12.2): mcmod.info
            byte[] mcmodBytes = readEntryBytes(zipFile, DESCRIPTOR_MCMOD_INFO, MAX_DESCRIPTOR_BYTES);
            if (mcmodBytes != null) {
                hintedLoader = ModLoaderType.FORGE;
                hintedDescriptor = DESCRIPTOR_MCMOD_INFO;
                Optional<UniversalModMetadata> parsed = parseMcmodInfo(mcmodBytes, implVersion, label);
                if (parsed.isPresent()) {
                    return parsed.get();
                }
            }
        } catch (IOException | RuntimeException ignored) {
            // Safely degrade below
        }

        return filenameFallback(fileName, implVersion, label, hintedLoader, hintedDescriptor);
    }

    /**
     * Strict descriptor-only variant returning {@link Optional#empty()} when no valid mod descriptor
     * was parsed (or the archive is corrupt).
     */
    public static Optional<UniversalModMetadata> tryParseDescriptor(
            Path jarPath,
            String sourceLabel,
            boolean inspectJarInJar
    ) {
        UniversalModMetadata meta = parseJar(jarPath, sourceLabel, inspectJarInJar);
        return meta.degradedFallback() ? Optional.empty() : Optional.of(meta);
    }

    private static Optional<UniversalModMetadata> parseModsToml(
            ZipFile zipFile,
            byte[] tomlBytes,
            String implVersion,
            String sourceLabel,
            boolean isNeoForgeToml,
            boolean inspectJarInJar
    ) {
        String text = decodeUtf8StrippingBom(tomlBytes);
        NeoForgeModMetadataParser.ParsedToml parsed = NeoForgeModMetadataParser.parseModsTomlText(
                text, implVersion, sourceLabel, isNeoForgeToml
        );
        if (parsed.mods().isEmpty()) {
            return Optional.empty();
        }

        List<UniversalModMetadata.ModSummary> allMods = new ArrayList<>(parsed.mods().size());
        for (NeoForgeModMetadata.ModEntry m : parsed.mods()) {
            allMods.add(new UniversalModMetadata.ModSummary(
                    m.modId(), m.displayName(), m.version(), m.description(), m.sourceLabel()
            ));
        }

        List<UniversalModMetadata.Dependency> deps = new ArrayList<>(parsed.dependencies().size());
        for (NeoForgeModMetadata.DependencyEntry d : parsed.dependencies()) {
            deps.add(new UniversalModMetadata.Dependency(
                    d.ownerModId(), d.targetModId(), d.type(), d.versionRange(), d.side()
            ));
        }

        List<UniversalModMetadata.ModSummary> embedded = new ArrayList<>();
        if (inspectJarInJar) {
            List<NeoForgeModMetadata.ModEntry> nestedRaw = new ArrayList<>();
            try {
                byte[] jarJarBytes = readEntryBytes(zipFile, "META-INF/jarjar/metadata.json", MAX_JARJAR_META_BYTES);
                if (jarJarBytes != null) {
                    NeoForgeModMetadataParser.inspectJarJarMetadata(jarJarBytes, zipFile, sourceLabel, nestedRaw, 1);
                }
            } catch (IOException | RuntimeException ignored) {
            }
            for (NeoForgeModMetadata.ModEntry em : nestedRaw) {
                embedded.add(new UniversalModMetadata.ModSummary(
                        em.modId(), em.displayName(), em.version(), em.description(), em.sourceLabel()
                ));
            }
        }

        SideResolution sideRes = inferTomlSide(parsed);
        UniversalModMetadata.ModSummary primary = allMods.get(0);
        return Optional.of(new UniversalModMetadata(
                isNeoForgeToml ? ModLoaderType.NEOFORGE : ModLoaderType.FORGE,
                primary.modId(),
                primary.displayName(),
                primary.version(),
                primary.description(),
                sideRes.side(),
                sideRes.serverOnlyHint(),
                deps,
                isNeoForgeToml ? DESCRIPTOR_NEOFORGE_TOML : DESCRIPTOR_FORGE_TOML,
                allMods,
                embedded,
                false
        ));
    }

    private static Optional<UniversalModMetadata> parseFabricModJson(
            ZipFile zipFile,
            byte[] rawBytes,
            String implVersion,
            String sourceLabel,
            boolean inspectJarInJar
    ) {
        JsonValue parsedVal = parseJsonWithLenientFallback(rawBytes);
        if (!(parsedVal instanceof JsonValue.JsonObject root)) {
            return Optional.empty();
        }
        String id = optString(root, "id");
        if (id == null || id.isBlank()) {
            return Optional.empty();
        }
        String normalizedId = id.trim().toLowerCase(Locale.ROOT);
        String name = optString(root, "name");
        if (name == null || name.isBlank()) {
            name = normalizedId;
        }
        String version = resolvePlaceholderVersion(optString(root, "version"), implVersion);
        String description = optString(root, "description");
        if (description == null) {
            description = "";
        }

        String env = optString(root, "environment");
        UniversalModMetadata.Side side = UniversalModMetadata.Side.BOTH;
        boolean serverOnlyHint = false;
        if (env != null && !env.isBlank()) {
            switch (env.trim().toLowerCase(Locale.ROOT)) {
                case "client" -> side = UniversalModMetadata.Side.CLIENT;
                case "server" -> {
                    side = UniversalModMetadata.Side.SERVER;
                    serverOnlyHint = true;
                }
                case "*" -> side = UniversalModMetadata.Side.BOTH;
                default -> side = UniversalModMetadata.Side.UNKNOWN;
            }
        }

        List<UniversalModMetadata.Dependency> deps = new ArrayList<>();
        collectFabricDependencies(root.get("depends"), normalizedId, "required", side, deps);
        collectFabricDependencies(root.get("recommends"), normalizedId, "optional", side, deps);
        collectFabricDependencies(root.get("suggests"), normalizedId, "optional", side, deps);
        collectFabricDependencies(root.get("breaks"), normalizedId, "incompatible", side, deps);
        collectFabricDependencies(root.get("conflicts"), normalizedId, "incompatible", side, deps);

        List<UniversalModMetadata.ModSummary> embedded = new ArrayList<>();
        if (inspectJarInJar && root.get("jars") instanceof JsonValue.JsonArray jarsArr) {
            for (int i = 0; i < jarsArr.size(); i++) {
                if (jarsArr.get(i) instanceof JsonValue.JsonObject jo) {
                    String nestedPath = optString(jo, "file");
                    if (nestedPath != null && !nestedPath.isBlank()) {
                        inspectFabricNestedJar(zipFile, nestedPath.trim(), sourceLabel, embedded);
                    }
                }
            }
        }

        UniversalModMetadata.ModSummary summary = new UniversalModMetadata.ModSummary(
                normalizedId, name, version, description, sourceLabel
        );
        return Optional.of(new UniversalModMetadata(
                ModLoaderType.FABRIC,
                summary.modId(),
                summary.displayName(),
                summary.version(),
                summary.description(),
                side,
                serverOnlyHint,
                deps,
                DESCRIPTOR_FABRIC_JSON,
                List.of(summary),
                embedded,
                false
        ));
    }

    private static void inspectFabricNestedJar(
            ZipFile outerZip,
            String nestedPath,
            String outerLabel,
            List<UniversalModMetadata.ModSummary> embedded
    ) {
        try {
            byte[] nestedBytes = readEntryBytes(outerZip, nestedPath, MAX_NESTED_JAR_BYTES);
            if (nestedBytes == null) {
                return;
            }
            String nestedImpl = null;
            byte[] nestedFabric = null;
            try (ZipInputStream zis = new ZipInputStream(new ByteArrayInputStream(nestedBytes))) {
                ZipEntry entry;
                while ((entry = zis.getNextEntry()) != null) {
                    if (entry.isDirectory()) {
                        continue;
                    }
                    String name = entry.getName();
                    if ("META-INF/MANIFEST.MF".equalsIgnoreCase(name)) {
                        nestedImpl = readManifestImplVersion(readAllBounded(zis, MAX_MANIFEST_BYTES));
                    } else if (DESCRIPTOR_FABRIC_JSON.equals(name)) {
                        nestedFabric = readAllBounded(zis, MAX_DESCRIPTOR_BYTES);
                    }
                }
            }
            if (nestedFabric != null) {
                JsonValue parsed = parseJsonWithLenientFallback(nestedFabric);
                if (parsed instanceof JsonValue.JsonObject obj) {
                    String id = optString(obj, "id");
                    if (id != null && !id.isBlank()) {
                        embedded.add(new UniversalModMetadata.ModSummary(
                                id,
                                optString(obj, "name"),
                                resolvePlaceholderVersion(optString(obj, "version"), nestedImpl),
                                optString(obj, "description"),
                                outerLabel + "!/" + nestedPath
                        ));
                    }
                }
            }
        } catch (IOException | RuntimeException ignored) {
        }
    }

    private static void collectFabricDependencies(
            JsonValue val,
            String ownerModId,
            String depType,
            UniversalModMetadata.Side ownerSide,
            List<UniversalModMetadata.Dependency> out
    ) {
        if (!(val instanceof JsonValue.JsonObject depObj)) {
            return;
        }
        String sideStr = switch (ownerSide) {
            case CLIENT -> "CLIENT";
            case SERVER -> "SERVER";
            case BOTH, UNKNOWN -> "BOTH";
        };
        for (Map.Entry<String, JsonValue> e : depObj.members().entrySet()) {
            String target = e.getKey();
            if (target == null || target.isBlank()) {
                continue;
            }
            String range = "*";
            JsonValue rv = e.getValue();
            if (rv instanceof JsonValue.JsonString s) {
                range = s.value();
            } else if (rv instanceof JsonValue.JsonArray arr && !arr.isEmpty()) {
                List<String> parts = new ArrayList<>(arr.size());
                for (int i = 0; i < arr.size(); i++) {
                    if (arr.get(i) instanceof JsonValue.JsonString s && !s.value().isBlank()) {
                        parts.add(s.value().trim());
                    }
                }
                if (!parts.isEmpty()) {
                    range = String.join(" || ", parts);
                }
            }
            out.add(new UniversalModMetadata.Dependency(ownerModId, target, depType, range, sideStr));
        }
    }

    private static Optional<UniversalModMetadata> parseMcmodInfo(
            byte[] rawBytes,
            String implVersion,
            String sourceLabel
    ) {
        JsonValue parsedVal = parseJsonWithLenientFallback(rawBytes);
        if (parsedVal == null) {
            return Optional.empty();
        }

        List<JsonValue.JsonObject> modObjects = new ArrayList<>();
        if (parsedVal instanceof JsonValue.JsonArray arr) {
            for (int i = 0; i < arr.size(); i++) {
                if (arr.get(i) instanceof JsonValue.JsonObject mo) {
                    modObjects.add(mo);
                }
            }
        } else if (parsedVal instanceof JsonValue.JsonObject obj) {
            JsonValue modListVal = findCaseInsensitive(obj, "modList");
            if (modListVal instanceof JsonValue.JsonArray arr) {
                for (int i = 0; i < arr.size(); i++) {
                    if (arr.get(i) instanceof JsonValue.JsonObject mo) {
                        modObjects.add(mo);
                    }
                }
            } else if (findCaseInsensitive(obj, "modid") instanceof JsonValue.JsonString) {
                modObjects.add(obj);
            }
        }

        if (modObjects.isEmpty()) {
            return Optional.empty();
        }

        List<UniversalModMetadata.ModSummary> allMods = new ArrayList<>(modObjects.size());
        List<UniversalModMetadata.Dependency> deps = new ArrayList<>();
        UniversalModMetadata.Side side = UniversalModMetadata.Side.UNKNOWN;
        boolean serverOnlyHint = false;

        for (JsonValue.JsonObject mo : modObjects) {
            String modId = optStringIgnoreCase(mo, "modid");
            if (modId == null || modId.isBlank()) {
                continue;
            }
            String normId = modId.trim().toLowerCase(Locale.ROOT);
            String displayName = optStringIgnoreCase(mo, "name");
            if (displayName == null || displayName.isBlank()) {
                displayName = normId;
            }
            String version = resolvePlaceholderVersion(optStringIgnoreCase(mo, "version"), implVersion);
            String desc = optStringIgnoreCase(mo, "description");
            if (desc == null) {
                desc = "";
            }
            allMods.add(new UniversalModMetadata.ModSummary(normId, displayName, version, desc, sourceLabel));

            // Optional legacy side hints when present
            if (optBoolIgnoreCase(mo, "serverSideOnly")) {
                side = UniversalModMetadata.Side.SERVER;
                serverOnlyHint = true;
            } else if (optBoolIgnoreCase(mo, "clientSideOnly") && side == UniversalModMetadata.Side.UNKNOWN) {
                side = UniversalModMetadata.Side.CLIENT;
            }

            collectLegacyDeps(findCaseInsensitive(mo, "requiredMods"), normId, "required", deps);
            collectLegacyDeps(findCaseInsensitive(mo, "dependencies"), normId, "optional", deps);
        }

        if (allMods.isEmpty()) {
            return Optional.empty();
        }

        UniversalModMetadata.ModSummary primary = allMods.get(0);
        return Optional.of(new UniversalModMetadata(
                ModLoaderType.FORGE,
                primary.modId(),
                primary.displayName(),
                primary.version(),
                primary.description(),
                side,
                serverOnlyHint,
                deps,
                DESCRIPTOR_MCMOD_INFO,
                allMods,
                List.of(),
                false
        ));
    }

    private static void collectLegacyDeps(
            JsonValue val,
            String ownerModId,
            String defaultType,
            List<UniversalModMetadata.Dependency> out
    ) {
        if (!(val instanceof JsonValue.JsonArray arr)) {
            return;
        }
        for (int i = 0; i < arr.size(); i++) {
            if (!(arr.get(i) instanceof JsonValue.JsonString s) || s.value().isBlank()) {
                continue;
            }
            String token = s.value().trim();
            String type = defaultType;
            int colonIdx = token.indexOf(':');
            if (colonIdx > 0) {
                String prefix = token.substring(0, colonIdx).trim().toLowerCase(Locale.ROOT);
                token = token.substring(colonIdx + 1).trim();
                if (prefix.startsWith("required")) {
                    type = "required";
                }
            }
            String target = token;
            String range = "*";
            int atIdx = token.indexOf('@');
            if (atIdx > 0) {
                target = token.substring(0, atIdx).trim();
                range = token.substring(atIdx + 1).trim();
                if (range.isEmpty()) {
                    range = "*";
                }
            }
            if (!target.isEmpty() && !"*".equals(target)) {
                out.add(new UniversalModMetadata.Dependency(ownerModId, target, type, range, "BOTH"));
            }
        }
    }

    /**
     * Parses JSON strictly first; if strict parsing fails, sanitizes common legacy quirks
     * (UTF-8 BOM, raw unescaped newlines/tabs/control chars inside strings, trailing commas,
     * comments, and stray backslash escapes) and retries via {@link StrictJsonParser}.
     * Returns {@code null} if the text remains unparseable.
     */
    private static JsonValue parseJsonWithLenientFallback(byte[] rawBytes) {
        if (rawBytes == null || rawBytes.length == 0) {
            return null;
        }
        String text = decodeUtf8StrippingBom(rawBytes);
        try {
            return StrictJsonParser.parse(text);
        } catch (JsonParseException firstFail) {
            String sanitized = sanitizeLenientJson(text);
            try {
                return StrictJsonParser.parse(sanitized);
            } catch (JsonParseException secondFail) {
                return null;
            }
        }
    }

    /**
     * Pure Java character-level sanitizer converting non-strict legacy {@code mcmod.info} JSON into
     * RFC 8259 JSON consumable by {@link StrictJsonParser}:
     * <ul>
     *   <li>Strips leading UTF-8 BOM ({@code U+FEFF})</li>
     *   <li>Escapes raw unescaped newlines ({@code \r\n}, {@code \n}, {@code \r}), tabs, and control chars inside strings</li>
     *   <li>Normalizes invalid backslash escapes inside strings (e.g. {@code \'} or raw Windows path separators)</li>
     *   <li>Strips {@code //} line comments and {@code /* ... *&#47;} block comments outside strings</li>
     *   <li>Removes trailing commas immediately preceding {@code ]} or {@code }}</li>
     * </ul>
     */
    public static String sanitizeLenientJson(String rawText) {
        if (rawText == null || rawText.isEmpty()) {
            return "";
        }
        String text = rawText;
        if (!text.isEmpty() && text.charAt(0) == '\uFEFF') {
            text = text.substring(1);
        }

        // Pass 1: sanitize strings & strip comments outside strings
        StringBuilder pass1 = new StringBuilder(text.length() + 32);
        int n = text.length();
        boolean inString = false;
        for (int i = 0; i < n; i++) {
            char c = text.charAt(i);
            if (inString) {
                if (c == '\\') {
                    if (i + 1 < n) {
                        char next = text.charAt(i + 1);
                        if (next == '"' || next == '\\' || next == '/'
                                || next == 'b' || next == 'f' || next == 'n'
                                || next == 'r' || next == 't') {
                            pass1.append('\\').append(next);
                            i++;
                        } else if (next == 'u' && i + 5 < n && isFourHex(text, i + 2)) {
                            pass1.append(text, i, i + 6);
                            i += 5;
                        } else if (next == '\'') {
                            // Common legacy escape \' -> plain '
                            pass1.append('\'');
                            i++;
                        } else if (next == '\r' || next == '\n') {
                            // Line continuation backslash followed by newline -> \n
                            if (next == '\r' && i + 2 < n && text.charAt(i + 2) == '\n') {
                                i += 2;
                            } else {
                                i++;
                            }
                            pass1.append("\\n");
                        } else {
                            // Stray invalid escape (e.g. \a or C:\path) -> double-escape the backslash
                            pass1.append("\\\\");
                        }
                    } else {
                        pass1.append("\\\\");
                    }
                } else if (c == '"') {
                    pass1.append('"');
                    inString = false;
                } else if (c == '\r') {
                    if (i + 1 < n && text.charAt(i + 1) == '\n') {
                        i++;
                    }
                    pass1.append("\\n");
                } else if (c == '\n') {
                    pass1.append("\\n");
                } else if (c == '\t') {
                    pass1.append("\\t");
                } else if (c < 0x20) {
                    pass1.append(String.format(Locale.ROOT, "\\u%04x", (int) c));
                } else {
                    pass1.append(c);
                }
            } else {
                if (c == '"') {
                    inString = true;
                    pass1.append('"');
                } else if (c == '/' && i + 1 < n && text.charAt(i + 1) == '/') {
                    // Single-line comment
                    i += 2;
                    while (i < n && text.charAt(i) != '\n' && text.charAt(i) != '\r') {
                        i++;
                    }
                    if (i < n) {
                        pass1.append('\n');
                    }
                } else if (c == '/' && i + 1 < n && text.charAt(i + 1) == '*') {
                    // Block comment
                    i += 2;
                    while (i + 1 < n && !(text.charAt(i) == '*' && text.charAt(i + 1) == '/')) {
                        i++;
                    }
                    if (i + 1 < n) {
                        i++;
                    }
                    pass1.append(' ');
                } else {
                    pass1.append(c);
                }
            }
        }

        // Pass 2: remove trailing commas before ']' or '}' outside strings
        String intermediate = pass1.toString();
        StringBuilder pass2 = new StringBuilder(intermediate.length());
        int m = intermediate.length();
        boolean inStr2 = false;
        boolean escaped2 = false;
        for (int i = 0; i < m; i++) {
            char c = intermediate.charAt(i);
            if (inStr2) {
                pass2.append(c);
                if (escaped2) {
                    escaped2 = false;
                } else if (c == '\\') {
                    escaped2 = true;
                } else if (c == '"') {
                    inStr2 = false;
                }
            } else {
                if (c == '"') {
                    inStr2 = true;
                    pass2.append(c);
                } else if (c == ',') {
                    int look = i + 1;
                    while (look < m && isJsonWhitespace(intermediate.charAt(look))) {
                        look++;
                    }
                    if (look < m && (intermediate.charAt(look) == ']' || intermediate.charAt(look) == '}')) {
                        // Drop trailing comma
                        continue;
                    }
                    pass2.append(c);
                } else {
                    pass2.append(c);
                }
            }
        }
        return pass2.toString();
    }

    private static UniversalModMetadata filenameFallback(
            String fileName,
            String implVersion,
            String sourceLabel,
            ModLoaderType hintedLoader,
            String hintedDescriptor
    ) {
        String stem = stripJarExtension(fileName);
        String fallbackId = normalizeFallbackId(stem);
        UniversalModMetadata.ModSummary summary = new UniversalModMetadata.ModSummary(
                fallbackId,
                fileName,
                implVersion != null ? implVersion : "",
                "",
                sourceLabel
        );
        return new UniversalModMetadata(
                hintedLoader != null ? hintedLoader : ModLoaderType.UNKNOWN,
                summary.modId(),
                summary.displayName(),
                summary.version(),
                "",
                UniversalModMetadata.Side.UNKNOWN,
                false,
                List.of(),
                hintedDescriptor != null ? hintedDescriptor : "",
                List.of(summary),
                List.of(),
                true
        );
    }

    private record SideResolution(UniversalModMetadata.Side side, boolean serverOnlyHint) {
    }

    private static SideResolution inferTomlSide(NeoForgeModMetadataParser.ParsedToml parsed) {
        if (parsed.rootClientSideOnly()) {
            return new SideResolution(UniversalModMetadata.Side.CLIENT, false);
        }
        String rs = parsed.rootSide() != null ? parsed.rootSide().trim().toUpperCase(Locale.ROOT) : "";
        if ("SERVER".equals(rs)) {
            return new SideResolution(UniversalModMetadata.Side.SERVER, true);
        }
        if ("CLIENT".equals(rs)) {
            return new SideResolution(UniversalModMetadata.Side.CLIENT, false);
        }
        for (NeoForgeModMetadata.ModEntry m : parsed.mods()) {
            if (m.clientSideOnly()) {
                return new SideResolution(UniversalModMetadata.Side.CLIENT, false);
            }
        }
        if (!parsed.dependencies().isEmpty()) {
            boolean allServer = true;
            boolean allClient = true;
            for (NeoForgeModMetadata.DependencyEntry d : parsed.dependencies()) {
                if (!"SERVER".equalsIgnoreCase(d.side())) {
                    allServer = false;
                }
                if (!"CLIENT".equalsIgnoreCase(d.side())) {
                    allClient = false;
                }
            }
            if (allServer) {
                return new SideResolution(UniversalModMetadata.Side.SERVER, true);
            }
            if (allClient) {
                return new SideResolution(UniversalModMetadata.Side.CLIENT, false);
            }
        }
        return new SideResolution(UniversalModMetadata.Side.BOTH, false);
    }

    private static String resolvePlaceholderVersion(String rawVersion, String implVersion) {
        if (rawVersion == null || rawVersion.isBlank()) {
            return implVersion != null ? implVersion : "";
        }
        String trimmed = rawVersion.trim();
        if (trimmed.equalsIgnoreCase("${version}")
                || trimmed.equalsIgnoreCase("${file.jarVersion}")
                || trimmed.equalsIgnoreCase("@VERSION@")
                || trimmed.equalsIgnoreCase("${mod_version}")) {
            return implVersion != null ? implVersion : "";
        }
        return trimmed;
    }

    private static String decodeUtf8StrippingBom(byte[] bytes) {
        int offset = 0;
        if (bytes.length >= 3
                && (bytes[0] & 0xFF) == 0xEF
                && (bytes[1] & 0xFF) == 0xBB
                && (bytes[2] & 0xFF) == 0xBF) {
            offset = 3;
        }
        return new String(bytes, offset, bytes.length - offset, StandardCharsets.UTF_8);
    }

    private static boolean isFourHex(String text, int start) {
        for (int i = start; i < start + 4; i++) {
            char ch = text.charAt(i);
            boolean hex = (ch >= '0' && ch <= '9')
                    || (ch >= 'a' && ch <= 'f')
                    || (ch >= 'A' && ch <= 'F');
            if (!hex) {
                return false;
            }
        }
        return true;
    }

    private static boolean isJsonWhitespace(char ch) {
        return ch == ' ' || ch == '\t' || ch == '\n' || ch == '\r';
    }

    private static String optString(JsonValue.JsonObject obj, String key) {
        JsonValue v = obj.get(key);
        return (v instanceof JsonValue.JsonString s) ? s.value() : null;
    }

    private static JsonValue findCaseInsensitive(JsonValue.JsonObject obj, String key) {
        JsonValue exact = obj.get(key);
        if (exact != null) {
            return exact;
        }
        for (Map.Entry<String, JsonValue> e : obj.members().entrySet()) {
            if (e.getKey().equalsIgnoreCase(key)) {
                return e.getValue();
            }
        }
        return null;
    }

    private static String optStringIgnoreCase(JsonValue.JsonObject obj, String key) {
        JsonValue v = findCaseInsensitive(obj, key);
        return (v instanceof JsonValue.JsonString s) ? s.value() : null;
    }

    private static boolean optBoolIgnoreCase(JsonValue.JsonObject obj, String key) {
        JsonValue v = findCaseInsensitive(obj, key);
        return (v instanceof JsonValue.JsonBoolean b) && b.value();
    }

    private static String stripJarExtension(String filename) {
        String lower = filename.toLowerCase(Locale.ROOT);
        if (lower.endsWith(".jar")) {
            return filename.substring(0, filename.length() - 4);
        }
        return filename;
    }

    private static String normalizeFallbackId(String stem) {
        if (stem == null || stem.isBlank()) {
            return "unknown_mod";
        }
        String cleaned = stem.trim().toLowerCase(Locale.ROOT).replaceAll("[^a-z0-9_.-]+", "_");
        while (cleaned.startsWith("_")) {
            cleaned = cleaned.substring(1);
        }
        while (cleaned.endsWith("_")) {
            cleaned = cleaned.substring(0, cleaned.length() - 1);
        }
        return cleaned.isEmpty() ? "unknown_mod" : cleaned;
    }

    private static String readManifestImplVersion(ZipFile zipFile) throws IOException {
        byte[] bytes = readEntryBytes(zipFile, "META-INF/MANIFEST.MF", MAX_MANIFEST_BYTES);
        return bytes != null ? readManifestImplVersion(bytes) : null;
    }

    private static String readManifestImplVersion(byte[] manifestBytes) {
        if (manifestBytes == null || manifestBytes.length == 0) {
            return null;
        }
        try {
            Manifest mf = new Manifest(new ByteArrayInputStream(manifestBytes));
            String v = mf.getMainAttributes().getValue("Implementation-Version");
            if (v == null || v.isBlank()) {
                v = mf.getMainAttributes().getValue("Specification-Version");
            }
            return (v != null && !v.isBlank()) ? v.trim() : null;
        } catch (IOException ignored) {
            return null;
        }
    }

    private static byte[] readEntryBytes(ZipFile zipFile, String entryName, int maxBytes) throws IOException {
        ZipEntry entry = zipFile.getEntry(entryName);
        if (entry == null || entry.isDirectory()) {
            return null;
        }
        try (InputStream in = zipFile.getInputStream(entry)) {
            return readAllBounded(in, maxBytes);
        }
    }

    private static byte[] readAllBounded(InputStream in, int maxBytes) throws IOException {
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        byte[] buf = new byte[4096];
        int total = 0;
        int n;
        while ((n = in.read(buf)) != -1) {
            int toWrite = Math.min(n, maxBytes - total);
            if (toWrite > 0) {
                out.write(buf, 0, toWrite);
                total += toWrite;
            }
            if (total >= maxBytes) {
                break;
            }
        }
        return out.toByteArray();
    }
}
