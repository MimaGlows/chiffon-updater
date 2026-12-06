package dev.chiffonupdater.core.tx;

import dev.chiffonupdater.core.crypto.HashAlgorithm;
import dev.chiffonupdater.core.crypto.HashUtil;
import dev.chiffonupdater.core.json.JsonParseException;
import dev.chiffonupdater.core.json.JsonValue;
import dev.chiffonupdater.core.json.JsonWriter;
import dev.chiffonupdater.core.json.StrictJsonParser;
import dev.chiffonupdater.core.state.InstalledMcefRuntimeRecord;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;

/**
 * SHA-256 verified sidecar manifest persisted inside staging for {@code REPLACE_MCEF_DIR}
 * and {@code DELETE_MCEF_RUNTIME} journal operations so both POSIX in-process commits and the
 * Windows standalone helper execute identical verified install/uninstall and rollback logic.
 */
public record McefRuntimeCommitManifest(
        Action action,
        String version,
        String platform,
        String groupId,
        String targetDir,
        String checksumFile,
        String stagedChecksumPath,
        String checksumFileSha256,
        String archiveSha256,
        Map<String, String> requiredFiles,
        List<FileEntry> entries,
        List<String> managedFilesToDelete,
        boolean managedProperties,
        String fallbackMirror
) {
    public enum Action {
        INSTALL,
        REMOVE
    }

    public record FileEntry(
            String relativeSubpath,
            String targetRelativePath,
            String sha256,
            long sizeBytes,
            boolean posixExecutable
    ) {
        public FileEntry {
            if (relativeSubpath == null || relativeSubpath.isBlank()) {
                throw new IllegalArgumentException("relativeSubpath must not be blank");
            }
            if (targetRelativePath == null || targetRelativePath.isBlank()) {
                throw new IllegalArgumentException("targetRelativePath must not be blank");
            }
            sha256 = HashUtil.normalizeSha256Hex(Objects.requireNonNull(sha256, "sha256"));
            if (sizeBytes < 0) {
                throw new IllegalArgumentException("sizeBytes must not be negative");
            }
        }
    }

    public McefRuntimeCommitManifest {
        Objects.requireNonNull(action, "action");
        if (version == null || version.isBlank()) {
            throw new IllegalArgumentException("version must not be blank");
        }
        if (platform == null || platform.isBlank()) {
            throw new IllegalArgumentException("platform must not be blank");
        }
        if (groupId != null && groupId.isBlank()) {
            groupId = null;
        }
        if (targetDir == null || targetDir.isBlank()) {
            throw new IllegalArgumentException("targetDir must not be blank");
        }
        if (checksumFile != null && checksumFile.isBlank()) {
            checksumFile = null;
        }
        if (stagedChecksumPath != null && stagedChecksumPath.isBlank()) {
            stagedChecksumPath = null;
        }
        if (checksumFileSha256 != null && !checksumFileSha256.isBlank()) {
            checksumFileSha256 = HashUtil.normalizeSha256Hex(checksumFileSha256);
        } else {
            checksumFileSha256 = null;
        }
        archiveSha256 = HashUtil.normalizeSha256Hex(Objects.requireNonNull(archiveSha256, "archiveSha256"));
        Map<String, String> reqCopy = new LinkedHashMap<>();
        if (requiredFiles != null) {
            for (Map.Entry<String, String> e : requiredFiles.entrySet()) {
                reqCopy.put(e.getKey(), HashUtil.normalizeSha256Hex(e.getValue()));
            }
        }
        requiredFiles = Collections.unmodifiableMap(reqCopy);
        entries = List.copyOf(Objects.requireNonNullElse(entries, List.of()));
        managedFilesToDelete = List.copyOf(Objects.requireNonNullElse(managedFilesToDelete, List.of()));
        if (fallbackMirror != null && fallbackMirror.isBlank()) {
            fallbackMirror = null;
        }
    }

    public InstalledMcefRuntimeRecord toInstalledRecord() {
        List<String> managed = new ArrayList<>(entries.size());
        for (FileEntry entry : entries) {
            managed.add(entry.targetRelativePath());
        }
        return new InstalledMcefRuntimeRecord(
                version,
                platform,
                groupId,
                targetDir,
                checksumFile,
                archiveSha256,
                requiredFiles,
                managed,
                managedProperties,
                fallbackMirror
        );
    }

    public byte[] toJsonBytes() {
        Map<String, JsonValue> root = new LinkedHashMap<>();
        root.put("action", new JsonValue.JsonString(action.name()));
        root.put("version", new JsonValue.JsonString(version));
        root.put("platform", new JsonValue.JsonString(platform));
        putNullableString(root, "group_id", groupId);
        root.put("target_dir", new JsonValue.JsonString(targetDir));
        putNullableString(root, "checksum_file", checksumFile);
        putNullableString(root, "staged_checksum_path", stagedChecksumPath);
        putNullableString(root, "checksum_file_sha256", checksumFileSha256);
        root.put("archive_sha256", new JsonValue.JsonString(archiveSha256));

        Map<String, JsonValue> reqMap = new LinkedHashMap<>();
        for (Map.Entry<String, String> e : requiredFiles.entrySet()) {
            reqMap.put(e.getKey(), new JsonValue.JsonString(e.getValue()));
        }
        root.put("required_files", new JsonValue.JsonObject(reqMap));

        List<JsonValue> entryArr = new ArrayList<>(entries.size());
        for (FileEntry fe : entries) {
            Map<String, JsonValue> obj = new LinkedHashMap<>();
            obj.put("subpath", new JsonValue.JsonString(fe.relativeSubpath()));
            obj.put("target_path", new JsonValue.JsonString(fe.targetRelativePath()));
            obj.put("sha256", new JsonValue.JsonString(fe.sha256()));
            obj.put("size", JsonValue.JsonNumber.of(fe.sizeBytes()));
            obj.put("posix_exec", JsonValue.JsonBoolean.of(fe.posixExecutable()));
            entryArr.add(new JsonValue.JsonObject(obj));
        }
        root.put("entries", new JsonValue.JsonArray(entryArr));

        List<JsonValue> delArr = new ArrayList<>(managedFilesToDelete.size());
        for (String rel : managedFilesToDelete) {
            delArr.add(new JsonValue.JsonString(rel));
        }
        root.put("managed_files_to_delete", new JsonValue.JsonArray(delArr));
        root.put("managed_properties", JsonValue.JsonBoolean.of(managedProperties));
        putNullableString(root, "fallback_mirror", fallbackMirror);

        return JsonWriter.writePrettyBytes(new JsonValue.JsonObject(root));
    }

    public static McefRuntimeCommitManifest loadAndVerify(Path manifestPath, String expectedSha256) throws IOException {
        Objects.requireNonNull(manifestPath, "manifestPath");
        Objects.requireNonNull(expectedSha256, "expectedSha256");
        if (!Files.isRegularFile(manifestPath)) {
            throw new IOException("MCEF runtime commit manifest is missing: " + manifestPath);
        }
        byte[] raw = Files.readAllBytes(manifestPath);
        String actualHash = HashUtil.hashHex(HashAlgorithm.SHA256, raw);
        if (!HashUtil.constantTimeEqualsHex(actualHash, expectedSha256)) {
            throw new IOException("MCEF runtime commit manifest hash mismatch: expected "
                    + expectedSha256 + ", got " + actualHash);
        }
        try {
            JsonValue.JsonObject root = StrictJsonParser.parseObject(raw);
            Action action = Action.valueOf(requireString(root, "action"));
            String version = requireString(root, "version");
            String platform = requireString(root, "platform");
            String groupId = optionalString(root, "group_id");
            String targetDir = requireString(root, "target_dir");
            String checksumFile = optionalString(root, "checksum_file");
            String stagedChecksumPath = optionalString(root, "staged_checksum_path");
            String checksumFileSha256 = optionalString(root, "checksum_file_sha256");
            String archiveSha256 = requireString(root, "archive_sha256");

            Map<String, String> requiredFiles = new LinkedHashMap<>();
            JsonValue reqVal = root.get("required_files");
            if (reqVal instanceof JsonValue.JsonObject reqObj) {
                for (Map.Entry<String, JsonValue> e : reqObj.members().entrySet()) {
                    if (e.getValue() instanceof JsonValue.JsonString s) {
                        requiredFiles.put(e.getKey(), s.value());
                    }
                }
            }

            List<FileEntry> entries = new ArrayList<>();
            JsonValue entriesVal = root.get("entries");
            if (entriesVal instanceof JsonValue.JsonArray arr) {
                for (int i = 0; i < arr.size(); i++) {
                    if (!(arr.get(i) instanceof JsonValue.JsonObject obj)) {
                        throw new IllegalArgumentException("entries[" + i + "] must be an object");
                    }
                    boolean posixExec = obj.get("posix_exec") instanceof JsonValue.JsonBoolean b && b.value();
                    entries.add(new FileEntry(
                            requireString(obj, "subpath"),
                            requireString(obj, "target_path"),
                            requireString(obj, "sha256"),
                            requireLong(obj, "size"),
                            posixExec
                    ));
                }
            }

            List<String> toDelete = new ArrayList<>();
            JsonValue delVal = root.get("managed_files_to_delete");
            if (delVal instanceof JsonValue.JsonArray arr) {
                for (int i = 0; i < arr.size(); i++) {
                    if (arr.get(i) instanceof JsonValue.JsonString s && !s.value().isBlank()) {
                        toDelete.add(s.value());
                    }
                }
            }

            boolean managedProperties = root.get("managed_properties") instanceof JsonValue.JsonBoolean b && b.value();
            String fallbackMirror = optionalString(root, "fallback_mirror");

            return new McefRuntimeCommitManifest(
                    action,
                    version,
                    platform,
                    groupId,
                    targetDir,
                    checksumFile,
                    stagedChecksumPath,
                    checksumFileSha256,
                    archiveSha256,
                    requiredFiles,
                    entries,
                    toDelete,
                    managedProperties,
                    fallbackMirror
            );
        } catch (JsonParseException | IllegalArgumentException e) {
            throw new IOException("Corrupt MCEF runtime commit manifest at " + manifestPath + ": " + e.getMessage(), e);
        }
    }

    private static void putNullableString(Map<String, JsonValue> map, String key, String value) {
        map.put(key, value == null ? JsonValue.JsonNull.INSTANCE : new JsonValue.JsonString(value));
    }

    private static String optionalString(JsonValue.JsonObject obj, String key) {
        JsonValue val = obj.get(key);
        if (val == null || val instanceof JsonValue.JsonNull) {
            return null;
        }
        if (val instanceof JsonValue.JsonString s) {
            return s.value();
        }
        throw new IllegalArgumentException("Field '" + key + "' must be a string or null");
    }

    private static String requireString(JsonValue.JsonObject obj, String key) {
        JsonValue val = obj.get(key);
        if (val instanceof JsonValue.JsonString s) {
            return s.value();
        }
        throw new IllegalArgumentException("Required string field '" + key + "' is missing");
    }

    private static long requireLong(JsonValue.JsonObject obj, String key) {
        JsonValue val = obj.get(key);
        if (val instanceof JsonValue.JsonNumber n) {
            return n.asLongExact();
        }
        throw new IllegalArgumentException("Required long field '" + key + "' is missing");
    }
}
