package dev.chiffonupdater.core.mrpack;

import dev.chiffonupdater.core.env.EnvironmentSpec;
import dev.chiffonupdater.core.json.JsonValue;
import dev.chiffonupdater.core.mod.ModLoaderType;

import java.nio.file.Path;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;

/**
 * Pure Java 21 models and structured exceptions for {@code .mrpack} bootstrap export.
 */
public final class MrpackModels {
    private MrpackModels() {
    }

    /**
     * ASCII-only HTTP header warning code emitted when exporting with {@link ExportMode#LOCAL_OVERRIDE}.
     */
    public static final String LOCAL_OVERRIDE_HEADER_WARNING_CODE = "LOCAL_OVERRIDE_UNVERIFIED_UPDATER_JAR";

    /**
     * Human-readable security warning recorded in {@link MrpackExportResult#securityWarnings()} for local override exports.
     */
    public static final String LOCAL_OVERRIDE_SECURITY_WARNING =
            "SECURITY WARNING (local_override): A local chiffon-updater JAR was bundled into overrides/mods/. "
                    + "Players' launchers CANNOT verify the Updater binary against Modrinth official hashes in this mode. "
                    + "Use ONLY for offline or pre-release local testing.";

    public enum ExportMode {
        MODRINTH_OFFICIAL("modrinth_official"),
        LOCAL_OVERRIDE("local_override");

        private final String wireValue;

        ExportMode(String wireValue) {
            this.wireValue = wireValue;
        }

        public String wireValue() {
            return wireValue;
        }

        public static ExportMode parseOrDefault(String raw) {
            if (raw == null || raw.isBlank()) {
                return MODRINTH_OFFICIAL;
            }
            String trimmed = raw.trim().toLowerCase(java.util.Locale.ROOT);
            return switch (trimmed) {
                case "modrinth_official", "official" -> MODRINTH_OFFICIAL;
                case "local_override", "local" -> LOCAL_OVERRIDE;
                default -> throw new IllegalArgumentException(
                        "Invalid mrpack export mode '" + raw + "' (expected modrinth_official or local_override)");
            };
        }
    }

    public record ResolvedOfficialUpdater(
            String projectId,
            String versionId,
            String versionNumber,
            String versionType,
            String datePublished,
            String mcVersion,
            ModLoaderType loaderType,
            String filename,
            long fileSize,
            String sha1,
            String sha512,
            List<String> downloads,
            String metadataSource
    ) {
        public ResolvedOfficialUpdater {
            Objects.requireNonNull(projectId, "projectId");
            Objects.requireNonNull(versionId, "versionId");
            Objects.requireNonNull(versionNumber, "versionNumber");
            Objects.requireNonNull(versionType, "versionType");
            datePublished = datePublished != null ? datePublished : "";
            Objects.requireNonNull(mcVersion, "mcVersion");
            Objects.requireNonNull(loaderType, "loaderType");
            Objects.requireNonNull(filename, "filename");
            if (fileSize <= 0L) {
                throw new IllegalArgumentException("fileSize must be > 0, got " + fileSize);
            }
            Objects.requireNonNull(sha1, "sha1");
            Objects.requireNonNull(sha512, "sha512");
            downloads = List.copyOf(Objects.requireNonNull(downloads, "downloads"));
            if (downloads.isEmpty()) {
                throw new IllegalArgumentException("downloads must not be empty");
            }
            metadataSource = (metadataSource == null || metadataSource.isBlank()) ? "official_api" : metadataSource;
        }

        public JsonValue.JsonObject toMrpackFileEntryJson() {
            Map<String, JsonValue> hashes = new LinkedHashMap<>();
            hashes.put("sha1", new JsonValue.JsonString(sha1));
            hashes.put("sha512", new JsonValue.JsonString(sha512));

            Map<String, JsonValue> env = new LinkedHashMap<>();
            env.put("client", new JsonValue.JsonString("required"));
            env.put("server", new JsonValue.JsonString("unsupported"));

            List<JsonValue> dlArray = downloads.stream()
                    .<JsonValue>map(JsonValue.JsonString::new)
                    .toList();

            Map<String, JsonValue> entry = new LinkedHashMap<>();
            entry.put("path", new JsonValue.JsonString("mods/" + filename));
            entry.put("hashes", new JsonValue.JsonObject(hashes));
            entry.put("env", new JsonValue.JsonObject(env));
            entry.put("downloads", new JsonValue.JsonArray(dlArray));
            entry.put("fileSize", JsonValue.JsonNumber.of(fileSize));
            return new JsonValue.JsonObject(entry);
        }

        public JsonValue.JsonObject toPreviewJson() {
            Map<String, JsonValue> obj = new LinkedHashMap<>();
            obj.put("project_id", new JsonValue.JsonString(projectId));
            obj.put("version_id", new JsonValue.JsonString(versionId));
            obj.put("version_number", new JsonValue.JsonString(versionNumber));
            obj.put("version_type", new JsonValue.JsonString(versionType));
            obj.put("date_published", new JsonValue.JsonString(datePublished));
            obj.put("mc_version", new JsonValue.JsonString(mcVersion));
            obj.put("loader", new JsonValue.JsonString(loaderType.jsonValue()));
            obj.put("filename", new JsonValue.JsonString(filename));
            obj.put("file_size", JsonValue.JsonNumber.of(fileSize));
            obj.put("sha1", new JsonValue.JsonString(sha1));
            obj.put("sha512", new JsonValue.JsonString(sha512));
            obj.put("downloads", new JsonValue.JsonArray(downloads.stream().<JsonValue>map(JsonValue.JsonString::new).toList()));
            obj.put("metadata_source", new JsonValue.JsonString(metadataSource));
            return new JsonValue.JsonObject(obj);
        }
    }

    public record OverrideEntry(
            String relativePath,
            byte[] inlineBytes,
            Path sourceFile
    ) {
        public OverrideEntry {
            Objects.requireNonNull(relativePath, "relativePath");
            if ((inlineBytes == null) == (sourceFile == null)) {
                throw new IllegalArgumentException("Exactly one of inlineBytes or sourceFile must be provided");
            }
            if (inlineBytes != null) {
                inlineBytes = inlineBytes.clone();
            }
        }

        public static OverrideEntry ofBytes(String relativePath, byte[] bytes) {
            return new OverrideEntry(relativePath, Objects.requireNonNull(bytes, "bytes"), null);
        }

        public static OverrideEntry ofFile(String relativePath, Path file) {
            return new OverrideEntry(relativePath, null, Objects.requireNonNull(file, "file"));
        }
    }

    public record MrpackExportRequest(
            String packName,
            String packVersion,
            String summary,
            EnvironmentSpec environment,
            byte[] updaterConfigBytes,
            List<OverrideEntry> extraOverrides,
            ExportMode mode,
            ResolvedOfficialUpdater officialUpdater,
            Path localUpdaterJarPath
    ) {
        public MrpackExportRequest {
            if (packName == null || packName.isBlank()) {
                throw new IllegalArgumentException("packName must not be blank");
            }
            packName = packName.trim();
            packVersion = (packVersion == null || packVersion.isBlank()) ? "1.0.0" : packVersion.trim();
            summary = (summary == null || summary.isBlank())
                    ? ("Chiffon Updater bootstrap modpack for " + packName)
                    : summary.trim();
            Objects.requireNonNull(environment, "environment");
            if (environment.minecraft().isEmpty()) {
                throw new IllegalArgumentException("environment.minecraft_version must be specified for .mrpack export");
            }
            Objects.requireNonNull(updaterConfigBytes, "updaterConfigBytes");
            updaterConfigBytes = updaterConfigBytes.clone();
            extraOverrides = List.copyOf(Objects.requireNonNullElse(extraOverrides, List.of()));
            mode = mode != null ? mode : ExportMode.MODRINTH_OFFICIAL;
        }
    }

    public record MrpackExportResult(
            String filename,
            byte[] zipBytes,
            ExportMode effectiveMode,
            Optional<ResolvedOfficialUpdater> resolvedOfficialUpdater,
            List<String> securityWarnings
    ) {
        public MrpackExportResult {
            Objects.requireNonNull(filename, "filename");
            Objects.requireNonNull(zipBytes, "zipBytes");
            Objects.requireNonNull(effectiveMode, "effectiveMode");
            resolvedOfficialUpdater = Objects.requireNonNullElse(resolvedOfficialUpdater, Optional.empty());
            securityWarnings = List.copyOf(Objects.requireNonNullElse(securityWarnings, List.of()));
        }
    }

    public static final class OfficialUpdaterResolutionException extends RuntimeException {
        public enum ErrorCode {
            PROJECT_ID_NOT_CONFIGURED,
            UNSUPPORTED_ENVIRONMENT,
            NO_MATCHING_VERSION,
            UNTRUSTED_METADATA,
            NETWORK_ERROR
        }

        private final ErrorCode errorCode;

        public OfficialUpdaterResolutionException(ErrorCode errorCode, String message) {
            super(message);
            this.errorCode = Objects.requireNonNull(errorCode, "errorCode");
        }

        public OfficialUpdaterResolutionException(ErrorCode errorCode, String message, Throwable cause) {
            super(message, cause);
            this.errorCode = Objects.requireNonNull(errorCode, "errorCode");
        }

        public ErrorCode errorCode() {
            return errorCode;
        }
    }
}
