package dev.chiffonupdater.core.mrpack;

import dev.chiffonupdater.core.ChiffonCore;
import dev.chiffonupdater.core.env.EnvironmentSpec;
import dev.chiffonupdater.core.env.LoaderSpec;
import dev.chiffonupdater.core.json.JsonValue;
import dev.chiffonupdater.core.json.JsonWriter;
import dev.chiffonupdater.core.mrpack.MrpackModels.ExportMode;
import dev.chiffonupdater.core.mrpack.MrpackModels.MrpackExportRequest;
import dev.chiffonupdater.core.mrpack.MrpackModels.MrpackExportResult;
import dev.chiffonupdater.core.mrpack.MrpackModels.OverrideEntry;
import dev.chiffonupdater.core.mrpack.MrpackModels.ResolvedOfficialUpdater;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;
import java.util.Set;
import java.util.zip.ZipEntry;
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
 *       forbids any {@code overrides/mods/chiffon-updater*} or {@code overrides/mods/chiffon_updater*} entry.</li>
 *   <li>{@link ExportMode#LOCAL_OVERRIDE} (explicit downgrade only): writes the operator-provided local
 *       Updater JAR into {@code overrides/mods/} and attaches a mandatory security warning.</li>
 * </ul>
 */
public final class MrpackBootstrapAssembler {
    private static final String MODRINTH_INDEX_ENTRY = "modrinth.index.json";
    private static final String UPDATER_CONFIG_OVERRIDE_REL = ChiffonCore.CONFIG_PATH;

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
            assertZipMagic(localJar);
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
        String trimmed = rawPath.trim();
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
        return filename.startsWith("chiffon-updater") || filename.startsWith("chiffon_updater");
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

    private static void assertZipMagic(Path file) throws IOException {
        byte[] header = new byte[4];
        int read;
        try (InputStream in = Files.newInputStream(file)) {
            read = in.readNBytes(header, 0, 4);
        }
        if (read < 4 || header[0] != 'P' || header[1] != 'K' || (header[2] != 3 && header[2] != 5 && header[2] != 7)) {
            throw new IOException("Local updater JAR is not a valid ZIP/JAR archive: " + file.getFileName());
        }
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
