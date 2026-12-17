package dev.chiffonupdater.core.mrpack;

import dev.chiffonupdater.core.ChiffonCore;
import dev.chiffonupdater.core.env.EnvironmentSpec;
import dev.chiffonupdater.core.env.LoaderSpec;
import dev.chiffonupdater.core.json.JsonParseException;
import dev.chiffonupdater.core.json.JsonValue;
import dev.chiffonupdater.core.json.JsonWriter;
import dev.chiffonupdater.core.json.StrictJsonParser;
import dev.chiffonupdater.core.mod.ModLoaderType;
import dev.chiffonupdater.core.mrpack.MrpackModels.ExportMode;
import dev.chiffonupdater.core.mrpack.MrpackModels.MrpackExportRequest;
import dev.chiffonupdater.core.mrpack.MrpackModels.MrpackExportResult;
import dev.chiffonupdater.core.mrpack.MrpackModels.OverrideEntry;
import dev.chiffonupdater.core.mrpack.MrpackModels.ResolvedOfficialUpdater;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Enumeration;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;
import java.util.Set;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import java.util.zip.ZipEntry;
import java.util.zip.ZipException;
import java.util.zip.ZipFile;
import java.util.zip.ZipOutputStream;

/**
 * Pure Java 21, zero-dependency {@code .mrpack} bootstrap archive assembler shared by both
 * {@code :server} Workbench and {@code :cli export-mrpack}.
 *
 * <p>Enforces two explicit export modes:
 * <ul>
 *   <li>{@link ExportMode#MODRINTH_OFFICIAL} (default): writes the official Modrinth file reference
 *       (canonical {@code https://cdn.modrinth.com/data/<projectId>/versions/...}, SHA-1 + SHA-512,
 *       client required / server unsupported) into {@code modrinth.index.json files[]}, and strictly
 *       forbids any {@code overrides/mods/chiffon[-_. ]?updater*} (including {@code chiffonupdater*}) entry.</li>
 *   <li>{@link ExportMode#LOCAL_OVERRIDE} (explicit downgrade only): writes the operator-provided local
 *       Updater JAR into {@code overrides/mods/} and attaches a mandatory security warning.</li>
 * </ul>
 */
public final class MrpackBootstrapAssembler {
    private static final String MODRINTH_INDEX_ENTRY = "modrinth.index.json";
    private static final String UPDATER_CONFIG_OVERRIDE_REL = ChiffonCore.CONFIG_PATH;
    private static final String FABRIC_MOD_JSON_ENTRY = "fabric.mod.json";
    private static final String NEOFORGE_MODS_TOML_ENTRY = "META-INF/neoforge.mods.toml";
    private static final Pattern CHIFFON_UPDATER_FILENAME = Pattern.compile("^chiffon[-_. ]?updater.*");
    private static final Pattern WINDOWS_RESERVED_DEVICE =
            Pattern.compile("^(con|prn|aux|nul|com[1-9]|lpt[1-9])$");
    private static final Pattern TOML_MOD_ID = Pattern.compile("^modId\\s*=\\s*[\"']([^\"']+)[\"']");

    private MrpackBootstrapAssembler() {
    }

    public static MrpackExportResult assemble(MrpackExportRequest request) throws IOException {
        Objects.requireNonNull(request, "request");

        ExportMode mode = request.mode();
        List<String> securityWarnings = new ArrayList<>();
        Optional<ResolvedOfficialUpdater> officialOpt = Optional.empty();
        Path verifiedLocalJar = null;

        if (mode == ExportMode.MODRINTH_OFFICIAL) {
            if (request.officialUpdater() == null) {
                throw new IllegalArgumentException(
                        "MODRINTH_OFFICIAL export requires a validated ResolvedOfficialUpdater");
            }
            officialOpt = Optional.of(request.officialUpdater());
        } else {
            Path localJar = request.localUpdaterJarPath();
            if (localJar == null) {
                throw new IllegalArgumentException(
                        "LOCAL_OVERRIDE export requires an explicit local chiffon-updater JAR path");
            }
            if (!Files.isRegularFile(localJar, LinkOption.NOFOLLOW_LINKS)) {
                throw new IOException("Local updater JAR does not exist or is not a regular file: " + localJar);
            }
            validateChiffonUpdaterJar(localJar, request.environment());
            verifiedLocalJar = localJar;
            securityWarnings.add(MrpackModels.LOCAL_OVERRIDE_SECURITY_WARNING);
        }

        byte[] indexJsonBytes = buildModrinthIndexJson(
                request.packName(),
                request.packVersion(),
                request.summary(),
                request.environment(),
                officialOpt.orElse(null)
        );

        ByteArrayOutputStream baos = new ByteArrayOutputStream(64 * 1024);
        Set<String> writtenEntries = new LinkedHashSet<>();

        try (ZipOutputStream zos = new ZipOutputStream(baos)) {
            writeBytesEntry(zos, writtenEntries, MODRINTH_INDEX_ENTRY, indexJsonBytes);
            writeBytesEntry(zos, writtenEntries, "overrides/" + UPDATER_CONFIG_OVERRIDE_REL, request.updaterConfigBytes());

            if (verifiedLocalJar != null) {
                String jarName = sanitizeJarFilename(verifiedLocalJar.getFileName().toString());
                writeFileEntry(zos, writtenEntries, "overrides/mods/" + jarName, verifiedLocalJar);
            }

            for (OverrideEntry extra : request.extraOverrides()) {
                if (extra == null) {
                    continue;
                }
                String normalizedRel = normalizeAndValidateOverrideRelPath(extra.relativePath());
                if (UPDATER_CONFIG_OVERRIDE_REL.equalsIgnoreCase(normalizedRel)) {
                    throw new IllegalArgumentException(
                            "Override entry cannot overwrite managed '" + UPDATER_CONFIG_OVERRIDE_REL + "'");
                }
                if (mode == ExportMode.MODRINTH_OFFICIAL && isChiffonUpdaterModOverride(normalizedRel)) {
                    throw new IllegalArgumentException(
                            "Forbidden override in MODRINTH_OFFICIAL mode: '" + normalizedRel
                                    + "' (local chiffon-updater JARs must not be placed in overrides/mods/)");
                }
                String zipEntryPath = "overrides/" + normalizedRel;
                if (extra.inlineBytes() != null) {
                    writeBytesEntry(zos, writtenEntries, zipEntryPath, extra.inlineBytes());
                } else {
                    Path src = extra.sourceFile();
                    if (!Files.isRegularFile(src, LinkOption.NOFOLLOW_LINKS)) {
                        throw new IOException("Override source file does not exist or is not a regular file: " + src);
                    }
                    writeFileEntry(zos, writtenEntries, zipEntryPath, src);
                }
            }
        }

        String outFilename = buildSafeMrpackFilename(request.packName(), request.packVersion());
        return new MrpackExportResult(
                outFilename,
                baos.toByteArray(),
                mode,
                officialOpt,
                securityWarnings
        );
    }

    /**
     * Strictly normalizes an override path (relative to {@code overrides/}), rejecting backslashes,
     * traversal ({@code ..}), absolute paths, drive prefixes, control chars, and direct writes to
     * {@code modrinth.index.json}.
     */
    public static String normalizeAndValidateOverrideRelPath(String rawPath) {
        if (rawPath == null || rawPath.isBlank()) {
            throw new IllegalArgumentException("Override relative path must not be blank");
        }
        if (!rawPath.equals(rawPath.trim())) {
            throw new IllegalArgumentException(
                    "Override path must not have leading or trailing whitespace: " + rawPath);
        }
        String trimmed = rawPath;
        if (trimmed.indexOf('\\') >= 0 || trimmed.indexOf('\0') >= 0) {
            throw new IllegalArgumentException("Override path contains forbidden backslash or NUL: " + rawPath);
        }
        if (trimmed.startsWith("/") || (trimmed.length() >= 2 && trimmed.charAt(1) == ':')) {
            throw new IllegalArgumentException("Override path must be relative, not absolute: " + rawPath);
        }
        for (int i = 0; i < trimmed.length(); i++) {
            char c = trimmed.charAt(i);
            if (c < 0x20 || c == 0x7F) {
                throw new IllegalArgumentException("Override path contains control character: " + rawPath);
            }
        }

        String[] rawSegments = trimmed.split("/", -1);
        List<String> cleanSegments = new ArrayList<>(rawSegments.length);
        for (String seg : rawSegments) {
            if (seg.isEmpty() || ".".equals(seg) || "..".equals(seg)) {
                throw new IllegalArgumentException("Override path contains empty or traversal segment: " + rawPath);
            }
            if (seg.endsWith(".") || seg.endsWith(" ")) {
                throw new IllegalArgumentException(
                        "Override path segment must not end with '.' or space: " + rawPath);
            }
            for (int i = 0; i < seg.length(); i++) {
                char c = seg.charAt(i);
                if (c == ':' || c == '*' || c == '?' || c == '"'
                        || c == '<' || c == '>' || c == '|') {
                    throw new IllegalArgumentException(
                            "Override path segment contains a character forbidden on Windows: " + rawPath);
                }
            }
            String lowerSeg = seg.toLowerCase(Locale.ROOT);
            int dot = lowerSeg.indexOf('.');
            String deviceBase = dot >= 0 ? lowerSeg.substring(0, dot) : lowerSeg;
            if (WINDOWS_RESERVED_DEVICE.matcher(deviceBase).matches()) {
                throw new IllegalArgumentException(
                        "Override path segment uses a reserved Windows device name: " + rawPath);
            }
            cleanSegments.add(seg);
        }

        String normalized = String.join("/", cleanSegments);
        if (normalized.equalsIgnoreCase(MODRINTH_INDEX_ENTRY)
                || normalized.toLowerCase(Locale.ROOT).startsWith("overrides/")) {
            throw new IllegalArgumentException(
                    "Override path must be relative inside overrides/ and must not target modrinth.index.json: " + rawPath);
        }
        return normalized;
    }

    static boolean isChiffonUpdaterModOverride(String normalizedRelPath) {
        String lower = normalizedRelPath.toLowerCase(Locale.ROOT);
        if (!lower.startsWith("mods/")) {
            return false;
        }
        int lastSlash = lower.lastIndexOf('/');
        String filename = lastSlash >= 0 ? lower.substring(lastSlash + 1) : lower;
        return CHIFFON_UPDATER_FILENAME.matcher(filename).matches();
    }

    public static String buildSafeMrpackFilename(String packName, String packVersion) {
        String safePack = packName
                .replaceAll("[^A-Za-z0-9._-]+", "_")
                .replaceAll("^[_.-]+|[_.-]+$", "");
        if (safePack.isBlank() || !safePack.matches(".*[A-Za-z0-9].*")) {
            safePack = "chiffon-modpack";
        }
        String safeVer = packVersion
                .replaceAll("[^A-Za-z0-9._-]+", "_")
                .replaceAll("^[_.-]+|[_.-]+$", "");
        if (safeVer.isBlank()) {
            safeVer = "1.0.0";
        }
        return safePack + "-" + safeVer + ".mrpack";
    }

    private static byte[] buildModrinthIndexJson(
            String packName,
            String packVersion,
            String summary,
            EnvironmentSpec env,
            ResolvedOfficialUpdater officialUpdater
    ) {
        Map<String, JsonValue> deps = new LinkedHashMap<>();
        deps.put("minecraft", new JsonValue.JsonString(env.minecraft().orElseThrow()));
        if (env.loader().isPresent()) {
            LoaderSpec loader = env.loader().get();
            String depKey = loader.type().mrpackDependencyKey();
            if (depKey != null && !loader.version().isBlank()) {
                deps.put(depKey, new JsonValue.JsonString(loader.version()));
            }
        }

        List<JsonValue> files = new ArrayList<>();
        if (officialUpdater != null) {
            files.add(officialUpdater.toMrpackFileEntryJson());
        }

        Map<String, JsonValue> root = new LinkedHashMap<>();
        root.put("formatVersion", JsonValue.JsonNumber.of(1));
        root.put("game", new JsonValue.JsonString("minecraft"));
        root.put("versionId", new JsonValue.JsonString(packVersion));
        root.put("name", new JsonValue.JsonString(packName));
        root.put("summary", new JsonValue.JsonString(summary));
        root.put("files", new JsonValue.JsonArray(files));
        root.put("dependencies", new JsonValue.JsonObject(deps));
        return JsonWriter.writePrettyBytes(new JsonValue.JsonObject(root));
    }

    private static String sanitizeJarFilename(String raw) {
        if (raw == null || raw.isBlank()) {
            return "chiffon-updater.jar";
        }
        String cleaned = raw.trim().replaceAll("[^A-Za-z0-9._+-]", "_");
        if (cleaned.contains("..") || cleaned.startsWith(".")) {
            cleaned = "chiffon-updater.jar";
        }
        if (!cleaned.toLowerCase(Locale.ROOT).endsWith(".jar")) {
            cleaned = cleaned + ".jar";
        }
        return cleaned;
    }

    /**
     * Validates that {@code file} is a fully readable ZIP/JAR archive and that it is a Chiffon Updater
     * Mod JAR declaring {@code chiffon_updater} in either {@code fabric.mod.json} or
     * {@code META-INF/neoforge.mods.toml}. Intended for Workbench upload and other reusable callers.
     *
     * @return the detected loader type ({@link ModLoaderType#FABRIC} or {@link ModLoaderType#NEOFORGE})
     * @throws IOException if the file cannot be read or is not a structurally valid ZIP/JAR
     * @throws IllegalArgumentException if the JAR is not a {@code chiffon_updater} Mod JAR or declares an ambiguous loader
     */
    public static ModLoaderType validateChiffonUpdaterJar(Path file) throws IOException {
        Objects.requireNonNull(file, "file");
        if (!Files.isRegularFile(file, LinkOption.NOFOLLOW_LINKS)) {
            throw new IOException("Local updater JAR does not exist or is not a regular file: " + file);
        }
        try (ZipFile zip = new ZipFile(file.toFile())) {
            // Walk every entry and read it to EOF so corrupt local headers/CRCs are rejected, not just
            // a 4-byte "PK\x03\x04" prefix.
            Enumeration<? extends ZipEntry> entries = zip.entries();
            while (entries.hasMoreElements()) {
                ZipEntry entry = entries.nextElement();
                try (InputStream in = zip.getInputStream(entry)) {
                    byte[] buf = new byte[8192];
                    while (in.read(buf) != -1) {
                        // intentionally empty: validation only
                    }
                }
            }

            ZipEntry fabricEntry = zip.getEntry(FABRIC_MOD_JSON_ENTRY);
            ZipEntry neoforgeEntry = zip.getEntry(NEOFORGE_MODS_TOML_ENTRY);
            if (fabricEntry != null && neoforgeEntry != null) {
                throw new IllegalArgumentException(
                        "Local updater JAR contains both fabric.mod.json and " + NEOFORGE_MODS_TOML_ENTRY
                                + "; loader is ambiguous: " + file.getFileName());
            }
            if (fabricEntry != null) {
                String fabricId = readFabricModId(zip, fabricEntry);
                if (!ChiffonCore.MOD_ID.equals(fabricId)) {
                    throw new IllegalArgumentException(
                            "Fabric updater JAR declares id '" + fabricId + "', expected '"
                                    + ChiffonCore.MOD_ID + "': " + file.getFileName());
                }
                return ModLoaderType.FABRIC;
            }
            if (neoforgeEntry != null) {
                String toml = readEntryText(zip, neoforgeEntry);
                if (!neoForgeTomlDeclaresChiffonUpdater(toml)) {
                    throw new IllegalArgumentException(
                            "NeoForge updater JAR does not declare modId '" + ChiffonCore.MOD_ID
                                    + "': " + file.getFileName());
                }
                return ModLoaderType.NEOFORGE;
            }
            throw new IllegalArgumentException(
                    "Local updater JAR is not a Chiffon Updater Mod JAR (missing " + FABRIC_MOD_JSON_ENTRY
                            + " or " + NEOFORGE_MODS_TOML_ENTRY + "): " + file.getFileName());
        } catch (ZipException e) {
            throw new IOException("Local updater JAR is not a valid ZIP/JAR archive: " + file.getFileName(), e);
        }
    }

    /**
     * Validates the updater JAR as above and additionally requires its loader type to strictly match
     * the target {@link EnvironmentSpec#loader()} type. Used by {@link ExportMode#LOCAL_OVERRIDE} so a
     * Fabric JAR can never be bundled into a NeoForge pack (or vice versa).
     */
    public static ModLoaderType validateChiffonUpdaterJar(Path file, EnvironmentSpec env) throws IOException {
        Objects.requireNonNull(env, "env");
        ModLoaderType actual = validateChiffonUpdaterJar(file);
        ModLoaderType target = env.loader().map(LoaderSpec::type).orElse(ModLoaderType.UNKNOWN);
        if (actual != target) {
            throw new IllegalArgumentException(
                    "Local updater JAR loader " + actual.displayName()
                            + " does not match target environment loader " + target.displayName()
                            + " (expected a " + target.displayName() + " Chiffon Updater JAR): "
                            + file.getFileName());
        }
        return actual;
    }

    private static String readFabricModId(ZipFile zip, ZipEntry entry) throws IOException {
        String json = readEntryText(zip, entry);
        try {
            JsonValue.JsonObject root = StrictJsonParser.parseObject(json);
            JsonValue idValue = root.get("id");
            if (idValue instanceof JsonValue.JsonString idString) {
                return idString.value();
            }
            return null;
        } catch (JsonParseException e) {
            throw new IllegalArgumentException(
                    "Invalid fabric.mod.json in local updater JAR", e);
        }
    }

    private static String readEntryText(ZipFile zip, ZipEntry entry) throws IOException {
        try (InputStream in = zip.getInputStream(entry)) {
            return new String(in.readAllBytes(), StandardCharsets.UTF_8);
        }
    }

    private static boolean neoForgeTomlDeclaresChiffonUpdater(String toml) {
        boolean inModsTable = false;
        for (String rawLine : toml.split("\\R")) {
            String line = rawLine.trim();
            if (line.isEmpty() || line.startsWith("#")) {
                continue;
            }
            if (line.startsWith("[")) {
                inModsTable = line.matches("\\[\\[\\s*mods\\s*\\]\\](\\s*#.*)?");
                continue;
            }
            if (!inModsTable) {
                continue;
            }
            Matcher matcher = TOML_MOD_ID.matcher(line);
            if (matcher.find() && ChiffonCore.MOD_ID.equals(matcher.group(1).trim())) {
                return true;
            }
        }
        return false;
    }

    private static void writeBytesEntry(ZipOutputStream zos, Set<String> written, String entryName, byte[] data) throws IOException {
        if (!written.add(entryName)) {
            throw new IllegalArgumentException("Duplicate ZIP entry in .mrpack: " + entryName);
        }
        ZipEntry ze = new ZipEntry(entryName);
        ze.setTime(0L);
        zos.putNextEntry(ze);
        zos.write(data);
        zos.closeEntry();
    }

    private static void writeFileEntry(ZipOutputStream zos, Set<String> written, String entryName, Path file) throws IOException {
        if (!written.add(entryName)) {
            throw new IllegalArgumentException("Duplicate ZIP entry in .mrpack: " + entryName);
        }
        ZipEntry ze = new ZipEntry(entryName);
        ze.setTime(0L);
        zos.putNextEntry(ze);
        byte[] buf = new byte[16 * 1024];
        try (InputStream in = Files.newInputStream(file)) {
            int n;
            while ((n = in.read(buf)) != -1) {
                zos.write(buf, 0, n);
            }
        }
        zos.closeEntry();
    }
}
