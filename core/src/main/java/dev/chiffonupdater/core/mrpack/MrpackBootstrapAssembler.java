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
import java.io.OutputStream;
import java.nio.ByteBuffer;
import java.nio.charset.CharacterCodingException;
import java.nio.charset.CharsetDecoder;
import java.nio.charset.CodingErrorAction;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.Path;
import java.text.Normalizer;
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
import java.util.regex.Pattern;
import java.util.zip.CRC32;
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
            Pattern.compile("^(con|prn|aux|nul|com[1-9\\u00b9\\u00b2\\u00b3]|lpt[1-9\\u00b9\\u00b2\\u00b3])$");

    static final long MAX_UPDATER_JAR_COMPRESSED_BYTES = 32L * 1024L * 1024L;
    static final int MAX_JAR_ENTRIES = 4_096;
    static final long MAX_JAR_ENTRY_UNCOMPRESSED_BYTES = 32L * 1024L * 1024L;
    static final long MAX_JAR_TOTAL_UNCOMPRESSED_BYTES = 64L * 1024L * 1024L;
    static final int MAX_DESCRIPTOR_BYTES = 256 * 1024;
    static final long MAX_MRPACK_TOTAL_BYTES = 128L * 1024L * 1024L;
    private static final int MAX_PATH_SEGMENT_LENGTH = 255;
    private static final int MAX_PATH_TOTAL_LENGTH = 512;
    private static final int MAX_PATH_DEPTH = 32;

    private MrpackBootstrapAssembler() {
    }

    public static MrpackExportResult assemble(MrpackExportRequest request) throws IOException {
        Objects.requireNonNull(request, "request");

        ExportMode mode = request.mode();
        List<String> securityWarnings = new ArrayList<>();
        Optional<ResolvedOfficialUpdater> officialOpt = Optional.empty();
        Path localJarSnapshot = null;
        String localJarOriginalName = null;

        try {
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
                localJarOriginalName = localJar.getFileName() != null ? localJar.getFileName().toString() : "chiffon-updater.jar";
                // Single bounded snapshot eliminates TOCTOU between validation and packing.
                localJarSnapshot = snapshotBoundedFile(localJar, MAX_UPDATER_JAR_COMPRESSED_BYTES, "Local updater JAR");
                validateChiffonUpdaterJarSnapshot(localJarSnapshot, localJarOriginalName, request.environment());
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
            ZipWriteTracker tracker = new ZipWriteTracker(MAX_MRPACK_TOTAL_BYTES);

            try (ZipOutputStream zos = new ZipOutputStream(baos)) {
                writeBytesEntry(zos, tracker, MODRINTH_INDEX_ENTRY, indexJsonBytes);
                writeBytesEntry(zos, tracker, "overrides/" + UPDATER_CONFIG_OVERRIDE_REL, request.updaterConfigBytes());

                if (localJarSnapshot != null) {
                    String jarName = sanitizeJarFilename(localJarOriginalName);
                    writeFileEntry(zos, tracker, "overrides/mods/" + jarName, localJarSnapshot);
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
                    if (isChiffonUpdaterModOverride(normalizedRel)) {
                        throw new IllegalArgumentException(
                                "Forbidden override '" + normalizedRel
                                        + "': chiffon-updater JARs must not be injected via extra overrides");
                    }
                    String zipEntryPath = "overrides/" + normalizedRel;
                    if (isModsJarOverride(normalizedRel)) {
                        Path extraJarSnap = null;
                        try {
                            if (extra.inlineBytes() != null) {
                                if (extra.inlineBytes().length > MAX_UPDATER_JAR_COMPRESSED_BYTES) {
                                    throw new IllegalArgumentException(
                                            "Override mod JAR '" + normalizedRel + "' exceeds inspection size cap");
                                }
                                extraJarSnap = Files.createTempFile("chiffon-override-jar-", ".jar");
                                Files.write(extraJarSnap, extra.inlineBytes());
                            } else {
                                Path src = extra.sourceFile();
                                if (!Files.isRegularFile(src, LinkOption.NOFOLLOW_LINKS)) {
                                    throw new IOException("Override source file does not exist or is not a regular file: " + src);
                                }
                                extraJarSnap = snapshotBoundedFile(src, MAX_UPDATER_JAR_COMPRESSED_BYTES, "Override mod JAR");
                            }
                            if (jarDeclaresChiffonUpdaterFailClosed(extraJarSnap, normalizedRel)) {
                                throw new IllegalArgumentException(
                                        "Forbidden override '" + normalizedRel
                                                + "': mod JAR declares '" + ChiffonCore.MOD_ID
                                                + "' and cannot be injected via extra overrides");
                            }
                            writeFileEntry(zos, tracker, zipEntryPath, extraJarSnap);
                        } finally {
                            deleteTempQuietly(extraJarSnap);
                        }
                    } else if (extra.inlineBytes() != null) {
                        writeBytesEntry(zos, tracker, zipEntryPath, extra.inlineBytes());
                    } else {
                        Path src = extra.sourceFile();
                        if (!Files.isRegularFile(src, LinkOption.NOFOLLOW_LINKS)) {
                            throw new IOException("Override source file does not exist or is not a regular file: " + src);
                        }
                        writeFileEntry(zos, tracker, zipEntryPath, src);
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
        } finally {
            deleteTempQuietly(localJarSnapshot);
        }
    }

    /**
     * Strictly normalizes an override path (relative to {@code overrides/}), rejecting backslashes,
     * traversal ({@code ..}), absolute paths, drive prefixes, C0/C1 control chars, leading/trailing
     * Unicode whitespace, reserved Windows device names (including superscripts), excessive length/depth,
     * and direct writes to {@code modrinth.index.json}.
     */
    public static String normalizeAndValidateOverrideRelPath(String rawPath) {
        if (rawPath == null || rawPath.isBlank()) {
            throw new IllegalArgumentException("Override relative path must not be blank");
        }
        if (hasLeadingOrTrailingUnicodeWhitespace(rawPath)) {
            throw new IllegalArgumentException(
                    "Override path must not have leading or trailing whitespace: " + rawPath);
        }
        String trimmed = rawPath;
        if (trimmed.length() > MAX_PATH_TOTAL_LENGTH) {
            throw new IllegalArgumentException(
                    "Override path exceeds maximum length of " + MAX_PATH_TOTAL_LENGTH + " characters: " + rawPath);
        }
        if (trimmed.indexOf('\\') >= 0 || trimmed.indexOf('\0') >= 0) {
            throw new IllegalArgumentException("Override path contains forbidden backslash or NUL: " + rawPath);
        }
        if (trimmed.startsWith("/") || (trimmed.length() >= 2 && trimmed.charAt(1) == ':')) {
            throw new IllegalArgumentException("Override path must be relative, not absolute: " + rawPath);
        }
        if (hasForbiddenControlChar(trimmed)) {
            throw new IllegalArgumentException("Override path contains control character: " + rawPath);
        }

        String[] rawSegments = trimmed.split("/", -1);
        if (rawSegments.length > MAX_PATH_DEPTH) {
            throw new IllegalArgumentException(
                    "Override path exceeds maximum directory depth of " + MAX_PATH_DEPTH + ": " + rawPath);
        }
        List<String> cleanSegments = new ArrayList<>(rawSegments.length);
        for (String seg : rawSegments) {
            if (seg.isEmpty() || ".".equals(seg) || "..".equals(seg)) {
                throw new IllegalArgumentException("Override path contains empty or traversal segment: " + rawPath);
            }
            if (seg.length() > MAX_PATH_SEGMENT_LENGTH || seg.getBytes(StandardCharsets.UTF_8).length > MAX_PATH_SEGMENT_LENGTH) {
                throw new IllegalArgumentException(
                        "Override path segment exceeds maximum length of " + MAX_PATH_SEGMENT_LENGTH + ": " + rawPath);
            }
            if (hasLeadingOrTrailingUnicodeWhitespace(seg) || seg.endsWith(".")) {
                throw new IllegalArgumentException(
                        "Override path segment must not have leading/trailing whitespace or trailing '.': " + rawPath);
            }
            for (int i = 0; i < seg.length(); i++) {
                char c = seg.charAt(i);
                if (c == ':' || c == '*' || c == '?' || c == '"'
                        || c == '<' || c == '>' || c == '|') {
                    throw new IllegalArgumentException(
                            "Override path segment contains a character forbidden on Windows: " + rawPath);
                }
            }
            if (isReservedWindowsDeviceFilename(seg)) {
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

    private static boolean isModsJarOverride(String normalizedRelPath) {
        String lower = normalizedRelPath.toLowerCase(Locale.ROOT);
        return lower.startsWith("mods/") && lower.endsWith(".jar");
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
        String candidate = safePack + "-" + safeVer + ".mrpack";
        if (isReservedWindowsDeviceFilename(candidate) || isReservedWindowsDeviceFilename(safePack)) {
            candidate = "pack-" + candidate;
        }
        if (candidate.length() > MAX_PATH_SEGMENT_LENGTH) {
            int maxPrefix = Math.max(1, MAX_PATH_SEGMENT_LENGTH - ".mrpack".length());
            candidate = candidate.substring(0, maxPrefix).replaceAll("[._-]+$", "") + ".mrpack";
            if (isReservedWindowsDeviceFilename(candidate)) {
                candidate = "pack-chiffon-modpack.mrpack";
            }
        }
        return candidate;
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
        while (cleaned.startsWith(".") || cleaned.startsWith("_")) {
            cleaned = cleaned.substring(1);
        }
        if (cleaned.isEmpty() || cleaned.contains("..")) {
            cleaned = "chiffon-updater.jar";
        }
        if (!cleaned.toLowerCase(Locale.ROOT).endsWith(".jar")) {
            cleaned = cleaned + ".jar";
        }
        if (isReservedWindowsDeviceFilename(cleaned)) {
            cleaned = "mod-" + cleaned;
        }
        if (cleaned.length() > MAX_PATH_SEGMENT_LENGTH) {
            int maxBase = Math.max(1, MAX_PATH_SEGMENT_LENGTH - ".jar".length());
            cleaned = cleaned.substring(0, maxBase).replaceAll("[._-]+$", "") + ".jar";
            if (isReservedWindowsDeviceFilename(cleaned)) {
                cleaned = "chiffon-updater.jar";
            }
        }
        return cleaned;
    }

    private static boolean isReservedWindowsDeviceFilename(String name) {
        if (name == null || name.isEmpty()) {
            return false;
        }
        String lower = name.toLowerCase(Locale.ROOT);
        int dot = lower.indexOf('.');
        String deviceBase = dot >= 0 ? lower.substring(0, dot) : lower;
        return WINDOWS_RESERVED_DEVICE.matcher(deviceBase).matches();
    }

    private static boolean hasForbiddenControlChar(String s) {
        for (int i = 0; i < s.length(); i++) {
            char c = s.charAt(i);
            if (c < 0x20 || c == 0x7F || (c >= 0x80 && c <= 0x9F)) {
                return true;
            }
        }
        return false;
    }

    private static boolean hasLeadingOrTrailingUnicodeWhitespace(String s) {
        if (s.isEmpty()) {
            return false;
        }
        int first = s.codePointAt(0);
        int last = s.codePointBefore(s.length());
        return isUnicodeSpace(first) || isUnicodeSpace(last);
    }

    private static boolean isUnicodeSpace(int cp) {
        return Character.isWhitespace(cp) || Character.isSpaceChar(cp);
    }

    /**
     * Validates that {@code file} is a fully readable, Zip-Bomb-safe ZIP/JAR archive and that it is a Chiffon Updater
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
        String displayName = file.getFileName() != null ? file.getFileName().toString() : file.toString();
        Path snapshot = snapshotBoundedFile(file, MAX_UPDATER_JAR_COMPRESSED_BYTES, "Local updater JAR");
        try {
            return validateChiffonUpdaterJarSnapshot(snapshot, displayName, null);
        } finally {
            deleteTempQuietly(snapshot);
        }
    }

    /**
     * Validates the updater JAR as above and additionally requires its loader type and declared Minecraft
     * version range to be compatible with the target {@link EnvironmentSpec}.
     */
    public static ModLoaderType validateChiffonUpdaterJar(Path file, EnvironmentSpec env) throws IOException {
        Objects.requireNonNull(file, "file");
        Objects.requireNonNull(env, "env");
        if (!Files.isRegularFile(file, LinkOption.NOFOLLOW_LINKS)) {
            throw new IOException("Local updater JAR does not exist or is not a regular file: " + file);
        }
        String displayName = file.getFileName() != null ? file.getFileName().toString() : file.toString();
        Path snapshot = snapshotBoundedFile(file, MAX_UPDATER_JAR_COMPRESSED_BYTES, "Local updater JAR");
        try {
            return validateChiffonUpdaterJarSnapshot(snapshot, displayName, env);
        } finally {
            deleteTempQuietly(snapshot);
        }
    }

    private record InspectedJarDescriptors(byte[] fabricModJson, byte[] neoforgeModsToml) {
    }

    private static ModLoaderType validateChiffonUpdaterJarSnapshot(
            Path snapshotFile,
            String displayName,
            EnvironmentSpec env
    ) throws IOException {
        InspectedJarDescriptors desc = inspectZipArchiveBounded(snapshotFile, displayName);
        if (desc.fabricModJson() != null && desc.neoforgeModsToml() != null) {
            throw new IllegalArgumentException(
                    "Local updater JAR contains both fabric.mod.json and " + NEOFORGE_MODS_TOML_ENTRY
                            + "; loader is ambiguous: " + displayName);
        }

        ModLoaderType actual;
        if (desc.fabricModJson() != null) {
            FabricDescriptor fabric = parseFabricDescriptor(desc.fabricModJson(), displayName);
            if (!ChiffonCore.MOD_ID.equals(fabric.id())) {
                throw new IllegalArgumentException(
                        "Fabric updater JAR declares id '" + fabric.id() + "', expected '"
                                + ChiffonCore.MOD_ID + "': " + displayName);
            }
            if (fabric.version() == null || fabric.version().isBlank()) {
                throw new IllegalArgumentException(
                        "Fabric updater JAR fabric.mod.json is missing required non-blank 'version': " + displayName);
            }
            if (env != null && env.minecraft().isPresent() && !fabric.minecraftPredicates().isEmpty()) {
                String targetMc = env.minecraft().get().trim();
                if (!matchesAnyFabricMcPredicate(targetMc, fabric.minecraftPredicates())) {
                    throw new IllegalArgumentException(
                            "Fabric updater JAR Minecraft dependency " + fabric.minecraftPredicates()
                                    + " is incompatible with target Minecraft " + targetMc + ": " + displayName);
                }
            }
            actual = ModLoaderType.FABRIC;
        } else if (desc.neoforgeModsToml() != null) {
            NeoForgeDescriptor nf = parseNeoForgeDescriptor(desc.neoforgeModsToml(), displayName);
            if (nf.modLoader() == null || nf.modLoader().isBlank()) {
                throw new IllegalArgumentException(
                        "NeoForge updater JAR " + NEOFORGE_MODS_TOML_ENTRY + " is missing required 'modLoader': " + displayName);
            }
            if (nf.loaderVersion() == null || nf.loaderVersion().isBlank()) {
                throw new IllegalArgumentException(
                        "NeoForge updater JAR " + NEOFORGE_MODS_TOML_ENTRY + " is missing required 'loaderVersion': " + displayName);
            }
            if (!nf.declaresChiffonUpdater()) {
                throw new IllegalArgumentException(
                        "NeoForge updater JAR does not declare modId '" + ChiffonCore.MOD_ID
                                + "': " + displayName);
            }
            if (env != null && env.minecraft().isPresent() && nf.minecraftVersionRange() != null) {
                String targetMc = env.minecraft().get().trim();
                if (!matchesMavenVersionRange(targetMc, nf.minecraftVersionRange())) {
                    throw new IllegalArgumentException(
                            "NeoForge updater JAR Minecraft versionRange '" + nf.minecraftVersionRange()
                                    + "' is incompatible with target Minecraft " + targetMc + ": " + displayName);
                }
            }
            actual = ModLoaderType.NEOFORGE;
        } else {
            throw new IllegalArgumentException(
                    "Local updater JAR is not a Chiffon Updater Mod JAR (missing " + FABRIC_MOD_JSON_ENTRY
                            + " or " + NEOFORGE_MODS_TOML_ENTRY + "): " + displayName);
        }

        if (env != null) {
            ModLoaderType target = env.loader().map(LoaderSpec::type).orElse(ModLoaderType.UNKNOWN);
            if (actual != target) {
                throw new IllegalArgumentException(
                        "Local updater JAR loader " + actual.displayName()
                                + " does not match target environment loader " + target.displayName()
                                + " (expected a " + target.displayName() + " Chiffon Updater JAR): "
                                + displayName);
            }
        }
        return actual;
    }

    private static boolean jarDeclaresChiffonUpdaterFailClosed(Path snapshotFile, String label) {
        try {
            InspectedJarDescriptors desc = inspectZipArchiveBounded(snapshotFile, label);
            if (desc.fabricModJson() != null) {
                FabricDescriptor fabric = parseFabricDescriptor(desc.fabricModJson(), label);
                if (ChiffonCore.MOD_ID.equals(fabric.id())) {
                    return true;
                }
            }
            if (desc.neoforgeModsToml() != null) {
                NeoForgeDescriptor nf = parseNeoForgeDescriptor(desc.neoforgeModsToml(), label);
                if (nf.declaresChiffonUpdater()) {
                    return true;
                }
            }
            return false;
        } catch (IOException | IllegalArgumentException e) {
            // Fail-closed: if a mods/*.jar override cannot be safely inspected, reject it rather than risk
            // smuggling a renamed/crafted chiffon_updater JAR.
            throw new IllegalArgumentException(
                    "Unable to safely inspect mods/*.jar override '" + label + "': " + e.getMessage(), e);
        }
    }

    private static InspectedJarDescriptors inspectZipArchiveBounded(Path zipPath, String displayName) throws IOException {
        long fileSize = Files.size(zipPath);
        if (fileSize <= 0L || fileSize > MAX_UPDATER_JAR_COMPRESSED_BYTES) {
            throw new IOException("JAR archive '" + displayName + "' size " + fileSize
                    + " is out of allowed bounds (1.." + MAX_UPDATER_JAR_COMPRESSED_BYTES + " bytes)");
        }
        try (ZipFile zip = new ZipFile(zipPath.toFile(), StandardCharsets.UTF_8)) {
            int entryCount = 0;
            long totalUncompressed = 0L;
            byte[] fabricBytes = null;
            byte[] neoforgeBytes = null;
            byte[] buf = new byte[8192];

            Enumeration<? extends ZipEntry> entries = zip.entries();
            while (entries.hasMoreElements()) {
                ZipEntry entry = entries.nextElement();
                entryCount++;
                if (entryCount > MAX_JAR_ENTRIES) {
                    throw new IOException("JAR archive '" + displayName + "' exceeds maximum entry count of " + MAX_JAR_ENTRIES);
                }

                String name = entry.getName();
                boolean isFabricDesc = FABRIC_MOD_JSON_ENTRY.equalsIgnoreCase(name);
                boolean isNeoForgeDesc = NEOFORGE_MODS_TOML_ENTRY.equalsIgnoreCase(name);
                if (isFabricDesc && fabricBytes != null) {
                    throw new IllegalArgumentException("Duplicate " + FABRIC_MOD_JSON_ENTRY + " entry in JAR: " + displayName);
                }
                if (isNeoForgeDesc && neoforgeBytes != null) {
                    throw new IllegalArgumentException("Duplicate " + NEOFORGE_MODS_TOML_ENTRY + " entry in JAR: " + displayName);
                }

                long declaredSize = entry.getSize();
                if (declaredSize > MAX_JAR_ENTRY_UNCOMPRESSED_BYTES) {
                    throw new IOException("JAR entry '" + name + "' declared size exceeds cap ("
                            + MAX_JAR_ENTRY_UNCOMPRESSED_BYTES + " bytes)");
                }
                if ((isFabricDesc || isNeoForgeDesc) && declaredSize > MAX_DESCRIPTOR_BYTES) {
                    throw new IOException("Mod descriptor '" + name + "' exceeds maximum allowed size of "
                            + MAX_DESCRIPTOR_BYTES + " bytes");
                }

                CRC32 crc = new CRC32();
                long entryBytes = 0L;
                ByteArrayOutputStream descOut = (isFabricDesc || isNeoForgeDesc)
                        ? new ByteArrayOutputStream(4096)
                        : null;

                try (InputStream in = zip.getInputStream(entry)) {
                    int n;
                    while ((n = in.read(buf)) != -1) {
                        entryBytes += n;
                        totalUncompressed += n;
                        if (entryBytes > MAX_JAR_ENTRY_UNCOMPRESSED_BYTES) {
                            throw new IOException("JAR entry '" + name + "' uncompressed size exceeds cap ("
                                    + MAX_JAR_ENTRY_UNCOMPRESSED_BYTES + " bytes)");
                        }
                        if (totalUncompressed > MAX_JAR_TOTAL_UNCOMPRESSED_BYTES) {
                            throw new IOException("JAR archive '" + displayName + "' total uncompressed size exceeds cap ("
                                    + MAX_JAR_TOTAL_UNCOMPRESSED_BYTES + " bytes)");
                        }
                        crc.update(buf, 0, n);
                        if (descOut != null) {
                            if (entryBytes > MAX_DESCRIPTOR_BYTES) {
                                throw new IOException("Mod descriptor '" + name + "' exceeds maximum allowed size of "
                                        + MAX_DESCRIPTOR_BYTES + " bytes");
                            }
                            descOut.write(buf, 0, n);
                        }
                    }
                }

                if (declaredSize >= 0L && entryBytes != declaredSize) {
                    throw new IOException("JAR entry '" + name + "' actual length (" + entryBytes
                            + ") does not match declared length (" + declaredSize + ")");
                }
                long declaredCrc = entry.getCrc();
                if (declaredCrc >= 0L && crc.getValue() != declaredCrc) {
                    throw new IOException("JAR entry '" + name + "' CRC32 mismatch");
                }

                if (isFabricDesc) {
                    fabricBytes = descOut.toByteArray();
                } else if (isNeoForgeDesc) {
                    neoforgeBytes = descOut.toByteArray();
                }
            }
            return new InspectedJarDescriptors(fabricBytes, neoforgeBytes);
        } catch (ZipException e) {
            throw new IOException("Local updater JAR is not a valid ZIP/JAR archive: " + displayName, e);
        }
    }

    private static Path snapshotBoundedFile(Path source, long maxBytes, String label) throws IOException {
        long declaredSize = Files.size(source);
        if (declaredSize <= 0L || declaredSize > maxBytes) {
            throw new IOException(label + " size " + declaredSize
                    + " is out of allowed bounds (1.." + maxBytes + " bytes): " + source.getFileName());
        }
        Path tmp = Files.createTempFile("chiffon-mrpack-snap-", ".bin");
        boolean ok = false;
        try {
            byte[] buf = new byte[16 * 1024];
            long copied = 0L;
            try (InputStream in = Files.newInputStream(source);
                 OutputStream out = Files.newOutputStream(tmp)) {
                int n;
                while ((n = in.read(buf)) != -1) {
                    copied += n;
                    if (copied > maxBytes) {
                        throw new IOException(label + " exceeded maximum allowed size of " + maxBytes + " bytes");
                    }
                    out.write(buf, 0, n);
                }
            }
            if (copied <= 0L) {
                throw new IOException(label + " is empty: " + source.getFileName());
            }
            ok = true;
            return tmp;
        } finally {
            if (!ok) {
                deleteTempQuietly(tmp);
            }
        }
    }

    private static void deleteTempQuietly(Path tmp) {
        if (tmp != null) {
            try {
                Files.deleteIfExists(tmp);
            } catch (IOException ignored) {
            }
        }
    }

    private static String decodeStrictUtf8(byte[] bytes, String context) {
        CharsetDecoder decoder = StandardCharsets.UTF_8.newDecoder()
                .onMalformedInput(CodingErrorAction.REPORT)
                .onUnmappableCharacter(CodingErrorAction.REPORT);
        try {
            return decoder.decode(ByteBuffer.wrap(bytes)).toString();
        } catch (CharacterCodingException e) {
            throw new IllegalArgumentException("Invalid UTF-8 encoding in " + context, e);
        }
    }

    private record FabricDescriptor(String id, String version, List<String> minecraftPredicates) {
    }

    private static FabricDescriptor parseFabricDescriptor(byte[] rawBytes, String displayName) {
        String json = decodeStrictUtf8(rawBytes, FABRIC_MOD_JSON_ENTRY + " (" + displayName + ")");
        try {
            JsonValue.JsonObject root = StrictJsonParser.parseObject(json);
            String id = (root.get("id") instanceof JsonValue.JsonString s) ? s.value() : null;
            String version = (root.get("version") instanceof JsonValue.JsonString s) ? s.value() : null;
            List<String> mcPredicates = new ArrayList<>();
            JsonValue dependsVal = root.get("depends");
            if (dependsVal != null && !(dependsVal instanceof JsonValue.JsonNull)) {
                if (!(dependsVal instanceof JsonValue.JsonObject depsObj)) {
                    throw new IllegalArgumentException("Invalid 'depends' in fabric.mod.json: " + displayName);
                }
                JsonValue mcVal = depsObj.get("minecraft");
                if (mcVal instanceof JsonValue.JsonString s) {
                    if (s.value().isBlank()) {
                        throw new IllegalArgumentException("Blank 'depends.minecraft' in fabric.mod.json: " + displayName);
                    }
                    mcPredicates.add(s.value().trim());
                } else if (mcVal instanceof JsonValue.JsonArray arr) {
                    if (arr.isEmpty()) {
                        throw new IllegalArgumentException("Empty 'depends.minecraft' array in fabric.mod.json: " + displayName);
                    }
                    for (int i = 0; i < arr.size(); i++) {
                        if (!(arr.get(i) instanceof JsonValue.JsonString s) || s.value().isBlank()) {
                            throw new IllegalArgumentException("Invalid 'depends.minecraft' element in fabric.mod.json: " + displayName);
                        }
                        mcPredicates.add(s.value().trim());
                    }
                } else if (mcVal != null && !(mcVal instanceof JsonValue.JsonNull)) {
                    throw new IllegalArgumentException("Invalid 'depends.minecraft' type in fabric.mod.json: " + displayName);
                }
            }
            return new FabricDescriptor(id, version, List.copyOf(mcPredicates));
        } catch (JsonParseException e) {
            throw new IllegalArgumentException("Invalid fabric.mod.json in JAR: " + displayName, e);
        }
    }

    private record NeoForgeDescriptor(
            String modLoader,
            String loaderVersion,
            boolean declaresChiffonUpdater,
            String minecraftVersionRange
    ) {
    }

    /**
     * Strict lexical TOML scanner for {@code META-INF/neoforge.mods.toml}:
     * properly skips {@code """}/{@code '''} multi-line strings and comments, requires matching open/close
     * quotes, matches {@code modId} verbatim without trimming, validates top-level {@code modLoader} and
     * {@code loaderVersion}, and extracts any {@code minecraft} {@code versionRange} under
     * {@code [[dependencies.chiffon_updater]]}.
     */
    static NeoForgeDescriptor parseNeoForgeDescriptor(byte[] rawBytes, String displayName) {
        String toml = decodeStrictUtf8(rawBytes, NEOFORGE_MODS_TOML_ENTRY + " (" + displayName + ")");
        if (toml.startsWith("\uFEFF")) {
            toml = toml.substring(1);
        }

        String modLoader = null;
        String loaderVersion = null;
        boolean declaresChiffon = false;
        String mcVersionRange = null;

        String currentSection = "";
        String currentDepModId = null;
        String currentDepVersionRange = null;

        int len = toml.length();
        int i = 0;
        while (i < len) {
            // Skip horizontal whitespace and blank lines
            while (i < len && (toml.charAt(i) == ' ' || toml.charAt(i) == '\t' || toml.charAt(i) == '\r' || toml.charAt(i) == '\n')) {
                i++;
            }
            if (i >= len) {
                break;
            }
            char c = toml.charAt(i);
            if (c == '#') {
                while (i < len && toml.charAt(i) != '\n') {
                    i++;
                }
                continue;
            }
            if (c == '[') {
                // Flush previous dependency block before switching section
                if (isChiffonDependencySection(currentSection) && "minecraft".equals(currentDepModId)
                        && currentDepVersionRange != null) {
                    mcVersionRange = currentDepVersionRange;
                }
                currentDepModId = null;
                currentDepVersionRange = null;

                boolean isArrayTable = (i + 1 < len && toml.charAt(i + 1) == '[');
                int start = i + (isArrayTable ? 2 : 1);
                int close = findSectionClose(toml, start, isArrayTable);
                if (close < 0) {
                    throw new IllegalArgumentException("Malformed TOML table header in " + NEOFORGE_MODS_TOML_ENTRY + ": " + displayName);
                }
                String headerBody = toml.substring(start, close).trim();
                currentSection = (isArrayTable ? "[[" : "[") + normalizeTomlTableKey(headerBody) + (isArrayTable ? "]]" : "]");
                i = close + (isArrayTable ? 2 : 1);
                // Consume rest of header line (only whitespace/comment allowed)
                while (i < len && (toml.charAt(i) == ' ' || toml.charAt(i) == '\t')) {
                    i++;
                }
                if (i < len && toml.charAt(i) == '#') {
                    while (i < len && toml.charAt(i) != '\n') {
                        i++;
                    }
                } else if (i < len && toml.charAt(i) != '\r' && toml.charAt(i) != '\n') {
                    throw new IllegalArgumentException("Unexpected trailing tokens after TOML header in " + displayName);
                }
                continue;
            }

            // Parse key = value
            int keyStart = i;
            while (i < len && toml.charAt(i) != '=' && toml.charAt(i) != '\n' && toml.charAt(i) != '\r') {
                i++;
            }
            if (i >= len || toml.charAt(i) != '=') {
                // Skip non-assignment line safely? No, invalid syntax in TOML should fail closed.
                throw new IllegalArgumentException("Malformed TOML line (expected key = value) in " + displayName);
            }
            String key = toml.substring(keyStart, i).trim();
            i++; // skip '='
            while (i < len && (toml.charAt(i) == ' ' || toml.charAt(i) == '\t')) {
                i++;
            }
            if (i >= len) {
                throw new IllegalArgumentException("Missing TOML value for key '" + key + "' in " + displayName);
            }

            TomlValue parsedVal = readTomlValue(toml, i, displayName);
            i = parsedVal.nextIndex();

            if (parsedVal.isString()) {
                String strVal = parsedVal.stringValue();
                if (currentSection.isEmpty()) {
                    if ("modLoader".equals(key)) {
                        modLoader = strVal;
                    } else if ("loaderVersion".equals(key)) {
                        loaderVersion = strVal;
                    }
                } else if ("[[mods]]".equals(currentSection)) {
                    if ("modId".equals(key) && ChiffonCore.MOD_ID.equals(strVal)) {
                        declaresChiffon = true;
                    }
                } else if (isChiffonDependencySection(currentSection)) {
                    if ("modId".equals(key)) {
                        currentDepModId = strVal;
                    } else if ("versionRange".equals(key)) {
                        currentDepVersionRange = strVal;
                    }
                }
            }
        }

        if (isChiffonDependencySection(currentSection) && "minecraft".equals(currentDepModId)
                && currentDepVersionRange != null) {
            mcVersionRange = currentDepVersionRange;
        }
        return new NeoForgeDescriptor(modLoader, loaderVersion, declaresChiffon, mcVersionRange);
    }

    private static boolean isChiffonDependencySection(String section) {
        return "[[dependencies.chiffon_updater]]".equals(section);
    }

    private static int findSectionClose(String s, int start, boolean isArrayTable) {
        boolean inDouble = false;
        boolean inSingle = false;
        int len = s.length();
        for (int i = start; i < len; i++) {
            char c = s.charAt(i);
            if (c == '\n' || c == '\r') {
                return -1;
            }
            if (inDouble) {
                if (c == '\\' && i + 1 < len) {
                    i++;
                } else if (c == '"') {
                    inDouble = false;
                }
                continue;
            }
            if (inSingle) {
                if (c == '\'') {
                    inSingle = false;
                }
                continue;
            }
            if (c == '"') {
                inDouble = true;
            } else if (c == '\'') {
                inSingle = true;
            } else if (c == ']') {
                if (isArrayTable) {
                    if (i + 1 < len && s.charAt(i + 1) == ']') {
                        return i;
                    }
                } else {
                    return i;
                }
            }
        }
        return -1;
    }

    private static String normalizeTomlTableKey(String rawHeader) {
        List<String> parts = new ArrayList<>();
        StringBuilder cur = new StringBuilder();
        boolean inDouble = false;
        boolean inSingle = false;
        for (int i = 0; i < rawHeader.length(); i++) {
            char c = rawHeader.charAt(i);
            if (inDouble) {
                if (c == '\\' && i + 1 < rawHeader.length()) {
                    cur.append(rawHeader.charAt(++i));
                } else if (c == '"') {
                    inDouble = false;
                } else {
                    cur.append(c);
                }
            } else if (inSingle) {
                if (c == '\'') {
                    inSingle = false;
                } else {
                    cur.append(c);
                }
            } else if (c == '"') {
                inDouble = true;
            } else if (c == '\'') {
                inSingle = true;
            } else if (c == '.') {
                parts.add(cur.toString().trim());
                cur.setLength(0);
            } else if (!Character.isWhitespace(c)) {
                cur.append(c);
            }
        }
        parts.add(cur.toString().trim());
        return String.join(".", parts);
    }

    private record TomlValue(boolean isString, String stringValue, int nextIndex) {
    }

    private static TomlValue readTomlValue(String s, int pos, String displayName) {
        int len = s.length();
        char c = s.charAt(pos);
        // Multi-line basic string """..."""
        if (c == '"' && pos + 2 < len && s.charAt(pos + 1) == '"' && s.charAt(pos + 2) == '"') {
            int i = pos + 3;
            if (i < len && s.charAt(i) == '\r') i++;
            if (i < len && s.charAt(i) == '\n') i++;
            StringBuilder sb = new StringBuilder();
            while (i < len) {
                if (s.charAt(i) == '\\' && i + 1 < len) {
                    char next = s.charAt(i + 1);
                    if (next == '\n' || next == '\r' || next == ' ' || next == '\t') {
                        i++;
                        while (i < len && (s.charAt(i) == ' ' || s.charAt(i) == '\t' || s.charAt(i) == '\r' || s.charAt(i) == '\n')) {
                            i++;
                        }
                        continue;
                    }
                    sb.append(unescapeBasicChar(next));
                    i += 2;
                    continue;
                }
                if (s.charAt(i) == '"' && i + 2 < len && s.charAt(i + 1) == '"' && s.charAt(i + 2) == '"') {
                    int end = i + 3;
                    end = consumeTomlLineRest(s, end, displayName);
                    return new TomlValue(true, sb.toString(), end);
                }
                sb.append(s.charAt(i++));
            }
            throw new IllegalArgumentException("Unterminated multi-line basic string in " + NEOFORGE_MODS_TOML_ENTRY + ": " + displayName);
        }
        // Multi-line literal string '''...'''
        if (c == '\'' && pos + 2 < len && s.charAt(pos + 1) == '\'' && s.charAt(pos + 2) == '\'') {
            int i = pos + 3;
            if (i < len && s.charAt(i) == '\r') i++;
            if (i < len && s.charAt(i) == '\n') i++;
            int close = s.indexOf("'''", i);
            if (close < 0) {
                throw new IllegalArgumentException("Unterminated multi-line literal string in " + NEOFORGE_MODS_TOML_ENTRY + ": " + displayName);
            }
            String val = s.substring(i, close);
            int end = consumeTomlLineRest(s, close + 3, displayName);
            return new TomlValue(true, val, end);
        }
        // Single-line basic string "..."
        if (c == '"') {
            int i = pos + 1;
            StringBuilder sb = new StringBuilder();
            while (i < len) {
                char ch = s.charAt(i);
                if (ch == '\n' || ch == '\r') {
                    throw new IllegalArgumentException("Unterminated basic string in " + NEOFORGE_MODS_TOML_ENTRY + ": " + displayName);
                }
                if (ch == '\\') {
                    if (i + 1 >= len) {
                        throw new IllegalArgumentException("Unterminated escape in " + NEOFORGE_MODS_TOML_ENTRY + ": " + displayName);
                    }
                    sb.append(unescapeBasicChar(s.charAt(i + 1)));
                    i += 2;
                    continue;
                }
                if (ch == '"') {
                    int end = consumeTomlLineRest(s, i + 1, displayName);
                    return new TomlValue(true, sb.toString(), end);
                }
                sb.append(ch);
                i++;
            }
            throw new IllegalArgumentException("Unterminated basic string in " + NEOFORGE_MODS_TOML_ENTRY + ": " + displayName);
        }
        // Single-line literal string '...'
        if (c == '\'') {
            int i = pos + 1;
            while (i < len) {
                char ch = s.charAt(i);
                if (ch == '\n' || ch == '\r') {
                    throw new IllegalArgumentException("Unterminated literal string in " + NEOFORGE_MODS_TOML_ENTRY + ": " + displayName);
                }
                if (ch == '\'') {
                    String val = s.substring(pos + 1, i);
                    int end = consumeTomlLineRest(s, i + 1, displayName);
                    return new TomlValue(true, val, end);
                }
                i++;
            }
            throw new IllegalArgumentException("Unterminated literal string in " + NEOFORGE_MODS_TOML_ENTRY + ": " + displayName);
        }
        // Array or inline table value (may span lines)
        if (c == '[' || c == '{') {
            int depth = 0;
            boolean inDouble = false;
            boolean inSingle = false;
            int i = pos;
            while (i < len) {
                char ch = s.charAt(i);
                if (inDouble) {
                    if (ch == '\\' && i + 1 < len) i++;
                    else if (ch == '"') inDouble = false;
                } else if (inSingle) {
                    if (ch == '\'') inSingle = false;
                } else if (ch == '#') {
                    while (i < len && s.charAt(i) != '\n') i++;
                    continue;
                } else if (ch == '"') {
                    inDouble = true;
                } else if (ch == '\'') {
                    inSingle = true;
                } else if (ch == '[' || ch == '{') {
                    depth++;
                } else if (ch == ']' || ch == '}') {
                    depth--;
                    if (depth == 0) {
                        int end = consumeTomlLineRest(s, i + 1, displayName);
                        return new TomlValue(false, null, end);
                    }
                }
                i++;
            }
            throw new IllegalArgumentException("Unterminated TOML array/table value in " + displayName);
        }
        // Bare value (boolean / number) until end of line or comment
        int i = pos;
        while (i < len && s.charAt(i) != '\n' && s.charAt(i) != '\r') {
            i++;
        }
        return new TomlValue(false, null, i);
    }

    private static int consumeTomlLineRest(String s, int pos, String displayName) {
        int i = pos;
        int len = s.length();
        while (i < len && (s.charAt(i) == ' ' || s.charAt(i) == '\t')) {
            i++;
        }
        if (i < len && s.charAt(i) == '#') {
            while (i < len && s.charAt(i) != '\n') {
                i++;
            }
            return i;
        }
        if (i < len && s.charAt(i) != '\r' && s.charAt(i) != '\n') {
            throw new IllegalArgumentException("Unexpected trailing tokens after TOML value in " + displayName);
        }
        return i;
    }

    private static char unescapeBasicChar(char esc) {
        return switch (esc) {
            case 'n' -> '\n';
            case 'r' -> '\r';
            case 't' -> '\t';
            case '"' -> '"';
            case '\\' -> '\\';
            default -> esc;
        };
    }

    private static boolean matchesAnyFabricMcPredicate(String targetMc, List<String> alternatives) {
        for (String alt : alternatives) {
            if (matchesFabricConjunction(targetMc, alt)) {
                return true;
            }
        }
        return false;
    }

    private static boolean matchesFabricConjunction(String targetMc, String conjunction) {
        if (conjunction == null || conjunction.isBlank()) {
            return false;
        }
        String trimmed = conjunction.trim();
        if ("*".equals(trimmed)) {
            return true;
        }
        String[] clauses = trimmed.split("\\s+");
        for (String clause : clauses) {
            if (!matchesSingleFabricClause(targetMc, clause)) {
                return false;
            }
        }
        return true;
    }

    private static boolean matchesSingleFabricClause(String targetMc, String clause) {
        if ("*".equals(clause)) {
            return true;
        }
        if (clause.startsWith(">=")) {
            return compareNumericVersions(targetMc, clause.substring(2)) >= 0;
        }
        if (clause.startsWith("<=")) {
            return compareNumericVersions(targetMc, clause.substring(2)) <= 0;
        }
        if (clause.startsWith(">")) {
            return compareNumericVersions(targetMc, clause.substring(1)) > 0;
        }
        if (clause.startsWith("<")) {
            return compareNumericVersions(targetMc, clause.substring(1)) < 0;
        }
        if (clause.startsWith("=")) {
            return compareNumericVersions(targetMc, clause.substring(1)) == 0;
        }
        if (clause.startsWith("~")) {
            String base = clause.substring(1);
            int[] baseParts = parseVersionTriplet(base);
            if (baseParts == null) return false;
            int[] upper = new int[]{baseParts[0], baseParts[1] + 1, 0};
            return compareNumericVersions(targetMc, base) >= 0 && compareTriplet(targetMc, upper) < 0;
        }
        if (clause.startsWith("^")) {
            String base = clause.substring(1);
            int[] baseParts = parseVersionTriplet(base);
            if (baseParts == null) return false;
            int[] upper = new int[]{baseParts[0] + 1, 0, 0};
            return compareNumericVersions(targetMc, base) >= 0 && compareTriplet(targetMc, upper) < 0;
        }
        if (clause.endsWith(".x") || clause.endsWith(".*")) {
            String prefix = clause.substring(0, clause.length() - 2);
            return targetMc.equals(prefix) || targetMc.startsWith(prefix + ".");
        }
        return compareNumericVersions(targetMc, clause) == 0;
    }

    private static boolean matchesMavenVersionRange(String targetMc, String rangeSpec) {
        if (rangeSpec == null || rangeSpec.isBlank()) {
            return false;
        }
        String trimmed = rangeSpec.trim();
        if (!trimmed.startsWith("[") && !trimmed.startsWith("(")) {
            return compareNumericVersions(targetMc, trimmed) >= 0;
        }
        int idx = 0;
        int len = trimmed.length();
        boolean parsedAny = false;
        while (idx < len) {
            while (idx < len && (trimmed.charAt(idx) == ',' || Character.isWhitespace(trimmed.charAt(idx)))) {
                idx++;
            }
            if (idx >= len) {
                break;
            }
            char open = trimmed.charAt(idx);
            if (open != '[' && open != '(') {
                return false;
            }
            int closeIdx = -1;
            for (int j = idx + 1; j < len; j++) {
                char cj = trimmed.charAt(j);
                if (cj == ']' || cj == ')') {
                    closeIdx = j;
                    break;
                }
            }
            if (closeIdx < 0) {
                return false;
            }
            char close = trimmed.charAt(closeIdx);
            String inside = trimmed.substring(idx + 1, closeIdx);
            parsedAny = true;
            if (matchesSingleMavenInterval(targetMc, open == '[', close == ']', inside)) {
                return true;
            }
            idx = closeIdx + 1;
        }
        return parsedAny && false;
    }

    private static boolean matchesSingleMavenInterval(String targetMc, boolean minInc, boolean maxInc, String inside) {
        int comma = inside.indexOf(',');
        if (comma < 0) {
            String exact = inside.trim();
            return minInc && maxInc && !exact.isEmpty() && compareNumericVersions(targetMc, exact) == 0;
        }
        String lower = inside.substring(0, comma).trim();
        String upper = inside.substring(comma + 1).trim();
        if (!lower.isEmpty()) {
            int cmp = compareNumericVersions(targetMc, lower);
            if (minInc ? cmp < 0 : cmp <= 0) {
                return false;
            }
        }
        if (!upper.isEmpty()) {
            int cmp = compareNumericVersions(targetMc, upper);
            if (maxInc ? cmp > 0 : cmp >= 0) {
                return false;
            }
        }
        return true;
    }

    private static int compareTriplet(String target, int[] other) {
        int[] t = parseVersionTriplet(target);
        if (t == null) {
            return target.compareTo(other[0] + "." + other[1] + "." + other[2]);
        }
        for (int i = 0; i < 3; i++) {
            int cmp = Integer.compare(t[i], other[i]);
            if (cmp != 0) return cmp;
        }
        return 0;
    }

    private static int compareNumericVersions(String a, String b) {
        int[] pa = parseVersionTriplet(a);
        int[] pb = parseVersionTriplet(b);
        if (pa == null || pb == null) {
            return a.trim().compareTo(b.trim());
        }
        for (int i = 0; i < 3; i++) {
            int cmp = Integer.compare(pa[i], pb[i]);
            if (cmp != 0) return cmp;
        }
        return 0;
    }

    private static int[] parseVersionTriplet(String v) {
        if (v == null || v.isBlank()) {
            return null;
        }
        String core = v.trim();
        int dash = core.indexOf('-');
        if (dash >= 0) {
            core = core.substring(0, dash);
        }
        int plus = core.indexOf('+');
        if (plus >= 0) {
            core = core.substring(0, plus);
        }
        String[] parts = core.split("\\.");
        if (parts.length == 0 || parts.length > 3) {
            return null;
        }
        int[] out = new int[3];
        for (int i = 0; i < parts.length; i++) {
            try {
                out[i] = Integer.parseInt(parts[i]);
                if (out[i] < 0) return null;
            } catch (NumberFormatException e) {
                return null;
            }
        }
        return out;
    }

    private static final class ZipWriteTracker {
        private final long maxTotalBytes;
        private long totalWrittenBytes = 0L;
        private final Set<String> filePaths = new LinkedHashSet<>();
        private final Set<String> dirPrefixes = new LinkedHashSet<>();

        ZipWriteTracker(long maxTotalBytes) {
            this.maxTotalBytes = maxTotalBytes;
        }

        void registerFile(String entryName) {
            String normalized = Normalizer.normalize(entryName, Normalizer.Form.NFC).toLowerCase(Locale.ROOT);
            if (filePaths.contains(normalized)) {
                throw new IllegalArgumentException("Duplicate ZIP entry (case/NFC collision) in .mrpack: " + entryName);
            }
            if (dirPrefixes.contains(normalized)) {
                throw new IllegalArgumentException("File/directory prefix conflict in .mrpack: " + entryName);
            }
            int slash = normalized.indexOf('/');
            while (slash > 0) {
                String prefix = normalized.substring(0, slash);
                if (filePaths.contains(prefix)) {
                    throw new IllegalArgumentException("Directory/file prefix conflict in .mrpack: " + entryName);
                }
                dirPrefixes.add(prefix);
                slash = normalized.indexOf('/', slash + 1);
            }
            filePaths.add(normalized);
        }

        void addBytes(long count, String entryName) throws IOException {
            totalWrittenBytes += count;
            if (totalWrittenBytes > maxTotalBytes) {
                throw new IOException(".mrpack total payload exceeded maximum allowed budget ("
                        + maxTotalBytes + " bytes) at entry '" + entryName + "'");
            }
        }
    }

    private static void writeBytesEntry(ZipOutputStream zos, ZipWriteTracker tracker, String entryName, byte[] data) throws IOException {
        tracker.registerFile(entryName);
        tracker.addBytes(data.length, entryName);
        ZipEntry ze = new ZipEntry(entryName);
        ze.setTime(0L);
        zos.putNextEntry(ze);
        zos.write(data);
        zos.closeEntry();
    }

    private static void writeFileEntry(ZipOutputStream zos, ZipWriteTracker tracker, String entryName, Path file) throws IOException {
        tracker.registerFile(entryName);
        ZipEntry ze = new ZipEntry(entryName);
        ze.setTime(0L);
        zos.putNextEntry(ze);
        byte[] buf = new byte[16 * 1024];
        try (InputStream in = Files.newInputStream(file)) {
            int n;
            while ((n = in.read(buf)) != -1) {
                tracker.addBytes(n, entryName);
                zos.write(buf, 0, n);
            }
        }
        zos.closeEntry();
    }
}
