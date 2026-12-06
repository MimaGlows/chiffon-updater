package dev.chiffonupdater.core.mod;

import dev.chiffonupdater.core.json.JsonValue;
import dev.chiffonupdater.core.json.StrictJsonParser;
import dev.chiffonupdater.core.packwiz.ModSide;

import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.LinkedHashMap;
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
 * Pure Java 21 {@link ZipFile} reader for NeoForge / Forge mod JAR metadata
 * ({@code META-INF/neoforge.mods.toml}, {@code META-INF/mods.toml}, {@code META-INF/MANIFEST.MF},
 * and bounded nested {@code META-INF/jarjar/metadata.json}).
 */
public final class NeoForgeModMetadataParser {
    private static final int MAX_JAR_IN_JAR_DEPTH = 3;
    private static final int MAX_TOML_BYTES = 512 * 1024;
    private static final int MAX_MANIFEST_BYTES = 128 * 1024;
    private static final int MAX_JARJAR_META_BYTES = 256 * 1024;
    private static final int MAX_NESTED_JAR_BYTES = 32 * 1024 * 1024;

    private NeoForgeModMetadataParser() {
    }

    /**
     * Parses a mod JAR file without modifying it. Returns {@link Optional#empty()} if the file is not
     * a valid ZIP/JAR or contains neither {@code META-INF/neoforge.mods.toml} nor {@code META-INF/mods.toml}.
     */
    public static Optional<NeoForgeModMetadata> parseJar(Path jarPath, String sourceLabel) {
        return parseJar(jarPath, sourceLabel, true);
    }

    public static Optional<NeoForgeModMetadata> parseJar(Path jarPath, String sourceLabel, boolean inspectJarInJar) {
        Objects.requireNonNull(jarPath, "jarPath");
        String label = (sourceLabel == null || sourceLabel.isBlank()) ? jarPath.getFileName().toString() : sourceLabel;
        try (ZipFile zipFile = new ZipFile(jarPath.toFile())) {
            String implVersion = readManifestImplVersion(zipFile);
            byte[] tomlBytes = readEntryBytes(zipFile, "META-INF/neoforge.mods.toml", MAX_TOML_BYTES);
            boolean isNeoForgeToml = tomlBytes != null;
            if (tomlBytes == null) {
                tomlBytes = readEntryBytes(zipFile, "META-INF/mods.toml", MAX_TOML_BYTES);
            }
            if (tomlBytes == null) {
                return Optional.empty();
            }

            ParsedToml parsed = parseModsTomlText(
                    new String(tomlBytes, StandardCharsets.UTF_8),
                    implVersion,
                    label,
                    isNeoForgeToml
            );

            List<NeoForgeModMetadata.ModEntry> embeddedMods = new ArrayList<>();
            if (inspectJarInJar) {
                byte[] jarJarBytes = readEntryBytes(zipFile, "META-INF/jarjar/metadata.json", MAX_JARJAR_META_BYTES);
                if (jarJarBytes != null) {
                    inspectJarJarMetadata(jarJarBytes, zipFile, label, embeddedMods, 1);
                }
            }

            SideInference sideInf = inferSide(parsed);
            return Optional.of(new NeoForgeModMetadata(
                    label,
                    isNeoForgeToml,
                    parsed.mods(),
                    parsed.dependencies(),
                    embeddedMods,
                    sideInf.side(),
                    sideInf.serverOnlyHint()
            ));
        } catch (IOException ignored) {
            return Optional.empty();
        }
    }

    /**
     * Pure text parser for {@code neoforge.mods.toml} / {@code mods.toml}, shared with {@code :cli}'s
     * {@code ModDependencyChecker}.
     */
    public static ParsedToml parseModsTomlText(
            String tomlText,
            String manifestImplVersion,
            String sourceLabel,
            boolean isNeoForgeToml
    ) {
        Objects.requireNonNull(tomlText, "tomlText");
        String label = sourceLabel != null ? sourceLabel : "";
        String currentSection = "";
        String depOwner = null;
        Map<String, String> rootMap = new LinkedHashMap<>();
        Map<String, String> currentMap = rootMap;
        List<Map<String, String>> modBlocks = new ArrayList<>();
        List<Map<String, String>> depBlocks = new ArrayList<>();
        List<String> depOwners = new ArrayList<>();

        String multilineDelim = null;
        String multilineKey = null;
        StringBuilder multilineBuf = null;
        Map<String, String> multilineTargetMap = null;

        String[] lines = tomlText.split("\\r?\\n", -1);
        for (String rawLine : lines) {
            if (multilineDelim != null) {
                int endIdx = rawLine.indexOf(multilineDelim);
                if (endIdx >= 0) {
                    if (multilineBuf != null && multilineTargetMap != null && multilineKey != null) {
                        multilineBuf.append(rawLine, 0, endIdx);
                        multilineTargetMap.put(multilineKey, multilineBuf.toString().trim());
                    }
                    multilineDelim = null;
                    multilineKey = null;
                    multilineBuf = null;
                    multilineTargetMap = null;
                } else if (multilineBuf != null) {
                    multilineBuf.append(rawLine).append('\n');
                }
                continue;
            }
            String trimmed = stripCommentOutsideQuotes(rawLine).trim();
            if (trimmed.isEmpty()) {
                continue;
            }
            if (trimmed.startsWith("[[")) {
                int end = trimmed.indexOf("]]");
                if (end < 0) {
                    continue;
                }
                String name = trimmed.substring(2, end).trim();
                if ("mods".equals(name)) {
                    currentSection = "mods";
                    depOwner = null;
                    currentMap = new LinkedHashMap<>();
                    modBlocks.add(currentMap);
                } else if (name.startsWith("dependencies.")) {
                    currentSection = "dependencies";
                    depOwner = unquoteSegment(name.substring("dependencies.".length()).trim());
                    currentMap = new LinkedHashMap<>();
                    depBlocks.add(currentMap);
                    depOwners.add(depOwner);
                } else {
                    currentSection = "other";
                    depOwner = null;
                    currentMap = null;
                }
                continue;
            }
            if (trimmed.startsWith("[")) {
                currentSection = "other";
                depOwner = null;
                currentMap = null;
                continue;
            }

            int eq = trimmed.indexOf('=');
            if (eq <= 0) {
                continue;
            }
            String key = unquoteSegment(trimmed.substring(0, eq).trim());
            String valRaw = trimmed.substring(eq + 1).trim();

            if (valRaw.startsWith("'''")) {
                int closeIdx = valRaw.indexOf("'''", 3);
                if (closeIdx >= 0) {
                    if (currentMap != null) {
                        currentMap.put(key, valRaw.substring(3, closeIdx).trim());
                    }
                } else {
                    multilineDelim = "'''";
                    multilineKey = key;
                    multilineTargetMap = currentMap;
                    multilineBuf = new StringBuilder(valRaw.substring(3));
                    if (!multilineBuf.isEmpty()) {
                        multilineBuf.append('\n');
                    }
                }
                continue;
            }
            if (valRaw.startsWith("\"\"\"")) {
                int closeIdx = valRaw.indexOf("\"\"\"", 3);
                if (closeIdx >= 0) {
                    if (currentMap != null) {
                        currentMap.put(key, valRaw.substring(3, closeIdx).trim());
                    }
                } else {
                    multilineDelim = "\"\"\"";
                    multilineKey = key;
                    multilineTargetMap = currentMap;
                    multilineBuf = new StringBuilder(valRaw.substring(3));
                    if (!multilineBuf.isEmpty()) {
                        multilineBuf.append('\n');
                    }
                }
                continue;
            }

            if (currentMap != null) {
                currentMap.put(key, unquoteValue(valRaw));
            }
        }

        boolean rootClientSideOnly = "true".equalsIgnoreCase(rootMap.getOrDefault("clientSideOnly", "false"));
        String rootSide = rootMap.getOrDefault("side", "");

        List<NeoForgeModMetadata.ModEntry> mods = new ArrayList<>(modBlocks.size());
        for (Map<String, String> mod : modBlocks) {
            String modId = mod.get("modId");
            if (modId == null || modId.isBlank()) {
                continue;
            }
            String version = mod.getOrDefault("version", "");
            if ("${file.jarVersion}".equals(version) || version.isBlank()) {
                version = manifestImplVersion != null ? manifestImplVersion : "";
            }
            String lowerId = modId.trim().toLowerCase(Locale.ROOT);
            String displayName = mod.getOrDefault("displayName", lowerId);
            String description = mod.getOrDefault("description", "");
            String displayTest = mod.getOrDefault("displayTest", "");
            boolean modClientOnly = rootClientSideOnly
                    || "true".equalsIgnoreCase(mod.getOrDefault("clientSideOnly", "false"));
            mods.add(new NeoForgeModMetadata.ModEntry(
                    lowerId,
                    displayName,
                    version,
                    description,
                    displayTest,
                    modClientOnly,
                    label
            ));
        }

        List<NeoForgeModMetadata.DependencyEntry> dependencies = new ArrayList<>(depBlocks.size());
        for (int i = 0; i < depBlocks.size(); i++) {
            Map<String, String> dep = depBlocks.get(i);
            String targetId = dep.get("modId");
            if (targetId == null || targetId.isBlank()) {
                continue;
            }
            String type = dep.get("type");
            if (type == null || type.isBlank()) {
                String mandatory = dep.get("mandatory");
                if (mandatory != null && !mandatory.isBlank()) {
                    type = "true".equalsIgnoreCase(mandatory.trim()) ? "required" : "optional";
                } else {
                    type = isNeoForgeToml ? "required" : "optional";
                }
            }
            String range = dep.getOrDefault("versionRange", "*");
            String side = dep.getOrDefault("side", "BOTH");
            dependencies.add(new NeoForgeModMetadata.DependencyEntry(
                    depOwners.get(i),
                    targetId.trim(),
                    type.trim().toLowerCase(Locale.ROOT),
                    range.trim(),
                    side.trim().toUpperCase(Locale.ROOT),
                    label,
                    !isNeoForgeToml
            ));
        }

        return new ParsedToml(mods, dependencies, rootClientSideOnly, rootSide);
    }

    public record ParsedToml(
            List<NeoForgeModMetadata.ModEntry> mods,
            List<NeoForgeModMetadata.DependencyEntry> dependencies,
            boolean rootClientSideOnly,
            String rootSide
    ) {
    }

    private record SideInference(ModSide side, boolean serverOnlyHint) {
    }

    private static SideInference inferSide(ParsedToml parsed) {
        if (parsed.rootClientSideOnly()) {
            return new SideInference(ModSide.CLIENT, false);
        }
        String rs = parsed.rootSide() != null ? parsed.rootSide().trim().toUpperCase(Locale.ROOT) : "";
        if ("SERVER".equals(rs)) {
            return new SideInference(ModSide.SERVER, true);
        }
        if ("CLIENT".equals(rs)) {
            return new SideInference(ModSide.CLIENT, false);
        }
        for (NeoForgeModMetadata.ModEntry m : parsed.mods()) {
            if (m.clientSideOnly()) {
                return new SideInference(ModSide.CLIENT, false);
            }
        }
        // Inspect dependency side declarations: if ALL declared dependencies explicitly target SERVER only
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
                return new SideInference(ModSide.SERVER, true);
            }
            if (allClient) {
                return new SideInference(ModSide.CLIENT, false);
            }
        }
        return new SideInference(ModSide.BOTH, false);
    }

    private static void inspectJarJarMetadata(
            byte[] metadataBytes,
            ZipFile outerZip,
            String outerLabel,
            List<NeoForgeModMetadata.ModEntry> embeddedMods,
            int depth
    ) {
        if (depth > MAX_JAR_IN_JAR_DEPTH) {
            return;
        }
        try {
            JsonValue.JsonObject root = StrictJsonParser.parseObject(metadataBytes);
            if (!(root.get("jars") instanceof JsonValue.JsonArray jars)) {
                return;
            }
            for (int i = 0; i < jars.size(); i++) {
                if (!(jars.get(i) instanceof JsonValue.JsonObject jarObj)) {
                    continue;
                }
                String nestedPath = jarObj.get("path") instanceof JsonValue.JsonString s ? s.value() : null;
                if (nestedPath == null || nestedPath.isBlank()) {
                    continue;
                }
                byte[] nestedJarBytes = readEntryBytes(outerZip, nestedPath, MAX_NESTED_JAR_BYTES);
                if (nestedJarBytes != null) {
                    inspectNestedJarBytes(nestedJarBytes, outerLabel + "!/" + nestedPath, embeddedMods, depth);
                }
            }
        } catch (RuntimeException | IOException ignored) {
        }
    }

    private static void inspectNestedJarBytes(
            byte[] jarBytes,
            String sourceLabel,
            List<NeoForgeModMetadata.ModEntry> embeddedMods,
            int depth
    ) throws IOException {
        if (depth > MAX_JAR_IN_JAR_DEPTH) {
            return;
        }
        String implVersion = null;
        byte[] neoToml = null;
        byte[] legacyToml = null;
        byte[] nestedJarJar = null;
        Map<String, byte[]> nestedJars = new LinkedHashMap<>();

        try (ZipInputStream zis = new ZipInputStream(new ByteArrayInputStream(jarBytes))) {
            ZipEntry entry;
            while ((entry = zis.getNextEntry()) != null) {
                if (entry.isDirectory()) {
                    continue;
                }
                String name = entry.getName();
                if ("META-INF/MANIFEST.MF".equalsIgnoreCase(name)) {
                    implVersion = readManifestImplVersion(readAllBounded(zis, MAX_MANIFEST_BYTES));
                } else if ("META-INF/neoforge.mods.toml".equals(name)) {
                    neoToml = readAllBounded(zis, MAX_TOML_BYTES);
                } else if ("META-INF/mods.toml".equals(name)) {
                    legacyToml = readAllBounded(zis, MAX_TOML_BYTES);
                } else if ("META-INF/jarjar/metadata.json".equals(name)) {
                    nestedJarJar = readAllBounded(zis, MAX_JARJAR_META_BYTES);
                } else if (depth < MAX_JAR_IN_JAR_DEPTH && name.startsWith("META-INF/jarjar/") && name.endsWith(".jar")) {
                    nestedJars.put(name, readAllBounded(zis, MAX_NESTED_JAR_BYTES));
                }
            }
        }

        byte[] toml = neoToml != null ? neoToml : legacyToml;
        if (toml != null) {
            ParsedToml parsed = parseModsTomlText(
                    new String(toml, StandardCharsets.UTF_8),
                    implVersion,
                    sourceLabel,
                    neoToml != null
            );
            embeddedMods.addAll(parsed.mods());
        }
        if (nestedJarJar != null && depth < MAX_JAR_IN_JAR_DEPTH) {
            try {
                JsonValue.JsonObject root = StrictJsonParser.parseObject(nestedJarJar);
                if (root.get("jars") instanceof JsonValue.JsonArray arr) {
                    for (int i = 0; i < arr.size(); i++) {
                        if (arr.get(i) instanceof JsonValue.JsonObject obj
                                && obj.get("path") instanceof JsonValue.JsonString ps) {
                            byte[] childBytes = nestedJars.get(ps.value());
                            if (childBytes != null) {
                                inspectNestedJarBytes(childBytes, sourceLabel + "!/" + ps.value(), embeddedMods, depth + 1);
                            }
                        }
                    }
                }
            } catch (RuntimeException ignored) {
            }
        }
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

    private static String stripCommentOutsideQuotes(String line) {
        boolean inDouble = false;
        boolean inSingle = false;
        boolean escaped = false;
        for (int i = 0; i < line.length(); i++) {
            char c = line.charAt(i);
            if (escaped) {
                escaped = false;
                continue;
            }
            if (inDouble) {
                if (c == '\\') {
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

    private static String unquoteValue(String val) {
        if (val.length() >= 2 && val.startsWith("\"") && val.endsWith("\"")) {
            String inner = val.substring(1, val.length() - 1);
            StringBuilder sb = new StringBuilder(inner.length());
            for (int i = 0; i < inner.length(); i++) {
                char c = inner.charAt(i);
                if (c == '\\' && i + 1 < inner.length()) {
                    char next = inner.charAt(++i);
                    switch (next) {
                        case 'n' -> sb.append('\n');
                        case 'r' -> sb.append('\r');
                        case 't' -> sb.append('\t');
                        case '"' -> sb.append('"');
                        case '\\' -> sb.append('\\');
                        default -> sb.append(next);
                    }
                } else {
                    sb.append(c);
                }
            }
            return sb.toString();
        }
        if (val.length() >= 2 && val.startsWith("'") && val.endsWith("'")) {
            return val.substring(1, val.length() - 1);
        }
        return val;
    }
}
