package dev.chiffonupdater.core.state;

import dev.chiffonupdater.core.crypto.HashAlgorithm;
import dev.chiffonupdater.core.download.AtomicFileOps;
import dev.chiffonupdater.core.json.JsonParseException;
import dev.chiffonupdater.core.json.JsonValue;
import dev.chiffonupdater.core.json.JsonWriter;
import dev.chiffonupdater.core.json.StrictJsonParser;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Instant;
import java.time.format.DateTimeParseException;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;

/**
 * Atomic loader and writer for {@code <instance>/.chiffon-state.json} (§12.4, FR-9.6, FR-9.10).
 *
 * <p>If the state file is missing or corrupted in any way, {@link #load(Path)} gracefully degrades to
 * {@link LocalState#empty()} with status {@link StateLoadResult.Status#MISSING} or {@link StateLoadResult.Status#CORRUPT}
 * so the caller treats the instance as a first install and NEVER triggers file deletions (FR-9.6).
 */
public final class StateStore {
    public static final String STATE_FILENAME = ".chiffon-state.json";
    public static final String STATE_BACKUP_FILENAME = ".chiffon-state.json.bak";

    private StateStore() {
    }

    public static Path stateFilePath(Path instanceRoot) {
        Objects.requireNonNull(instanceRoot, "instanceRoot");
        return instanceRoot.toAbsolutePath().normalize().resolve(STATE_FILENAME);
    }

    public static Path stateBackupFilePath(Path instanceRoot) {
        Objects.requireNonNull(instanceRoot, "instanceRoot");
        return instanceRoot.toAbsolutePath().normalize().resolve(STATE_BACKUP_FILENAME);
    }

    public static StateLoadResult load(Path instanceRoot) {
        Path statePath = stateFilePath(instanceRoot);
        Path backupPath = stateBackupFilePath(instanceRoot);
        if (!Files.exists(statePath)) {
            if (Files.isRegularFile(backupPath)) {
                try {
                    byte[] backupRaw = Files.readAllBytes(backupPath);
                    JsonValue.JsonObject backupRoot = StrictJsonParser.parseObject(backupRaw);
                    LocalState recovered = parseState(backupRoot);
                    return new StateLoadResult(
                            recovered,
                            StateLoadResult.Status.RECOVERED_FROM_BACKUP,
                            "Recovered from " + STATE_BACKUP_FILENAME + " because primary state file was missing"
                    );
                } catch (IOException | JsonParseException | IllegalArgumentException | DateTimeParseException e) {
                    return new StateLoadResult(
                            LocalState.empty(),
                            StateLoadResult.Status.CORRUPT,
                            "Primary state file missing and backup state file is corrupt: " + e.getMessage()
                    );
                }
            }
            return new StateLoadResult(LocalState.empty(), StateLoadResult.Status.MISSING, "State file does not exist");
        }
        String primaryError;
        try {
            byte[] raw = Files.readAllBytes(statePath);
            JsonValue.JsonObject root = StrictJsonParser.parseObject(raw);
            LocalState parsed = parseState(root);
            return new StateLoadResult(parsed, StateLoadResult.Status.LOADED, null);
        } catch (IOException e) {
            primaryError = "Failed to read state file: " + e.getMessage();
        } catch (JsonParseException | IllegalArgumentException | DateTimeParseException e) {
            primaryError = "Corrupt state file: " + e.getMessage();
        }

        // C3 / F-12: Automatically fall back to .chiffon-state.json.bak if primary state is corrupt/unreadable
        // so anti-downgrade baseline (installed_version) and TOFU metadata are preserved while still disabling
        // managed-file deletions via RECOVERED_FROM_BACKUP (FR-9.6).
        if (Files.isRegularFile(backupPath)) {
            try {
                byte[] backupRaw = Files.readAllBytes(backupPath);
                JsonValue.JsonObject backupRoot = StrictJsonParser.parseObject(backupRaw);
                LocalState recovered = parseState(backupRoot);
                return new StateLoadResult(
                        recovered,
                        StateLoadResult.Status.RECOVERED_FROM_BACKUP,
                        "Recovered from " + STATE_BACKUP_FILENAME + " after primary failure (" + primaryError + ")"
                );
            } catch (IOException | JsonParseException | IllegalArgumentException | DateTimeParseException ignored) {
                // Both primary and backup are unusable -> fall through to CORRUPT
            }
        }

        return new StateLoadResult(
                LocalState.empty(),
                StateLoadResult.Status.CORRUPT,
                "Corrupt state file treated as first install: " + primaryError
        );
    }

    /**
     * Strictly read-only query returning the currently installed pack version recorded in
     * {@code <instance>/.chiffon-state.json}. Never creates or modifies any file on disk.
     *
     * <p>Returns {@link Optional#empty()} if the state file is missing, unreadable, corrupt,
     * or has no installed version recorded yet.
     */
    public static Optional<String> readInstalledVersion(Path instanceRoot) {
        StateLoadResult result = load(instanceRoot);
        if (result.status() != StateLoadResult.Status.LOADED
                && result.status() != StateLoadResult.Status.RECOVERED_FROM_BACKUP) {
            return Optional.empty();
        }
        return result.state().installedVersionOptional();
    }

    public static void save(Path instanceRoot, LocalState state) throws IOException {
        Objects.requireNonNull(state, "state");
        Path statePath = stateFilePath(instanceRoot);
        Path backupPath = stateBackupFilePath(instanceRoot);

        JsonValue.JsonObject json = toJson(state);
        byte[] bytes = JsonWriter.writePrettyBytes(json);
        AtomicFileOps.writeAtomically(statePath, bytes);
        // Mirror the newly committed valid state into .chiffon-state.json.bak so even first-install state
        // has a hot backup matching the latest installed_version if primary is later corrupted (C3 / F-12).
        try {
            AtomicFileOps.writeAtomically(backupPath, bytes);
        } catch (IOException ignored) {
            // Backup write is best-effort after primary atomic commit succeeded
        }
    }

    private static LocalState parseState(JsonValue.JsonObject root) {
        int schemaVersion = requireInt(root, "schema_version");
        if (schemaVersion != LocalState.CURRENT_SCHEMA_VERSION) {
            throw new IllegalArgumentException("Unsupported state schema_version: " + schemaVersion);
        }
        String installedVersion = optionalString(root, "installed_version");
        String platform = optionalString(root, "platform");
        String indexHash = optionalString(root, "index_hash");
        String lastKeyId = optionalString(root, "last_key_id");
        String sourceId = optionalString(root, "source_id");
        String acceptedAgreementSha256 = optionalString(root, "accepted_agreement_sha256");

        Map<String, ManagedFileRecord> managedFiles = parseManagedFiles(root.get("managed_files"));
        Optional<InstalledFfmpegRecord> ffmpeg = parseFfmpeg(root.get("ffmpeg"));
        Optional<RestartAttemptRecord> restartAttempts = parseRestartAttempts(root.get("restart_attempts"));
        Optional<SameVersionLoopRecord> sameVersionLoop = parseSameVersionLoop(root.get("same_version_loop"));
        Optional<InstalledMcefRuntimeRecord> mcefRuntime = parseMcefRuntime(root.get("mcef_runtime"));

        return new LocalState(
                schemaVersion,
                installedVersion,
                platform,
                indexHash,
                lastKeyId,
                managedFiles,
                ffmpeg,
                restartAttempts,
                sameVersionLoop,
                sourceId,
                acceptedAgreementSha256,
                mcefRuntime
        );
    }

    private static Map<String, ManagedFileRecord> parseManagedFiles(JsonValue val) {
        if (val == null || val instanceof JsonValue.JsonNull) {
            return Map.of();
        }
        if (!(val instanceof JsonValue.JsonObject obj)) {
            throw new IllegalArgumentException("'managed_files' must be a JSON object");
        }
        Map<String, ManagedFileRecord> result = new LinkedHashMap<>();
        for (Map.Entry<String, JsonValue> entry : obj.members().entrySet()) {
            if (!(entry.getValue() instanceof JsonValue.JsonObject rec)) {
                throw new IllegalArgumentException("managed_files['" + entry.getKey() + "'] must be an object");
            }
            long size = requireLong(rec, "size");
            long mtimeSec = requireLong(rec, "mtime_epoch_sec");
            int mtimeNano = requireInt(rec, "mtime_nano");
            String hashFormatStr = requireString(rec, "hash_format");
            String hash = requireString(rec, "hash");
            HashAlgorithm algo = HashAlgorithm.fromPackwizName(hashFormatStr);
            result.put(entry.getKey(), new ManagedFileRecord(size, mtimeSec, mtimeNano, algo, hash));
        }
        return result;
    }

    private static Optional<InstalledFfmpegRecord> parseFfmpeg(JsonValue val) {
        if (val == null || val instanceof JsonValue.JsonNull) {
            return Optional.empty();
        }
        if (!(val instanceof JsonValue.JsonObject obj)) {
            throw new IllegalArgumentException("'ffmpeg' must be a JSON object");
        }
        return Optional.of(new InstalledFfmpegRecord(
                requireString(obj, "platform"),
                requireString(obj, "version"),
                requireString(obj, "relative_path"),
                requireLong(obj, "size"),
                requireLong(obj, "mtime_epoch_sec"),
                requireInt(obj, "mtime_nano"),
                requireString(obj, "binary_sha256")
        ));
    }

    public static Optional<InstalledMcefRuntimeRecord> parseMcefRuntime(JsonValue val) {
        if (val == null || val instanceof JsonValue.JsonNull) {
            return Optional.empty();
        }
        if (!(val instanceof JsonValue.JsonObject obj)) {
            throw new IllegalArgumentException("'mcef_runtime' must be a JSON object");
        }
        String version = requireString(obj, "version");
        String platform = requireString(obj, "platform");
        String groupId = optionalString(obj, "group_id");
        String targetDir = requireString(obj, "target_dir");
        String checksumFile = optionalString(obj, "checksum_file");
        String archiveSha256 = requireString(obj, "archive_sha256");

        Map<String, String> requiredFiles = new LinkedHashMap<>();
        JsonValue reqVal = obj.get("required_files");
        if (reqVal instanceof JsonValue.JsonObject reqObj) {
            for (Map.Entry<String, JsonValue> entry : reqObj.members().entrySet()) {
                if (entry.getValue() instanceof JsonValue.JsonString hs) {
                    requiredFiles.put(entry.getKey(), hs.value());
                } else {
                    throw new IllegalArgumentException("mcef_runtime.required_files['" + entry.getKey() + "'] must be a string");
                }
            }
        } else if (reqVal != null && !(reqVal instanceof JsonValue.JsonNull)) {
            throw new IllegalArgumentException("'mcef_runtime.required_files' must be a JSON object");
        }

        java.util.List<String> managedFiles = new java.util.ArrayList<>();
        JsonValue mfVal = obj.get("managed_files");
        if (mfVal instanceof JsonValue.JsonArray arr) {
            for (int i = 0; i < arr.size(); i++) {
                if (arr.get(i) instanceof JsonValue.JsonString ms && !ms.value().isBlank()) {
                    managedFiles.add(ms.value());
                } else {
                    throw new IllegalArgumentException("mcef_runtime.managed_files[" + i + "] must be a non-blank string");
                }
            }
        } else if (mfVal != null && !(mfVal instanceof JsonValue.JsonNull)) {
            throw new IllegalArgumentException("'mcef_runtime.managed_files' must be a JSON array");
        }

        boolean managedProperties = false;
        JsonValue mpVal = obj.get("managed_properties");
        if (mpVal instanceof JsonValue.JsonBoolean b) {
            managedProperties = b.value();
        } else if (mpVal != null && !(mpVal instanceof JsonValue.JsonNull)) {
            throw new IllegalArgumentException("'mcef_runtime.managed_properties' must be a boolean");
        }

        String fallbackMirror = optionalString(obj, "fallback_mirror");
        return Optional.of(new InstalledMcefRuntimeRecord(
                version,
                platform,
                groupId,
                targetDir,
                checksumFile,
                archiveSha256,
                requiredFiles,
                managedFiles,
                managedProperties,
                fallbackMirror
        ));
    }

    public static JsonValue.JsonObject mcefRuntimeToJson(InstalledMcefRuntimeRecord rec) {
        Map<String, JsonValue> obj = new LinkedHashMap<>();
        obj.put("version", new JsonValue.JsonString(rec.version()));
        obj.put("platform", new JsonValue.JsonString(rec.platform()));
        putNullableString(obj, "group_id", rec.groupId());
        obj.put("target_dir", new JsonValue.JsonString(rec.targetDir()));
        putNullableString(obj, "checksum_file", rec.checksumFile());
        obj.put("archive_sha256", new JsonValue.JsonString(rec.archiveSha256()));
        Map<String, JsonValue> reqMap = new LinkedHashMap<>();
        for (Map.Entry<String, String> entry : rec.requiredFiles().entrySet()) {
            reqMap.put(entry.getKey(), new JsonValue.JsonString(entry.getValue()));
        }
        obj.put("required_files", new JsonValue.JsonObject(reqMap));
        java.util.List<JsonValue> mfArr = new java.util.ArrayList<>(rec.managedFiles().size());
        for (String mf : rec.managedFiles()) {
            mfArr.add(new JsonValue.JsonString(mf));
        }
        obj.put("managed_files", new JsonValue.JsonArray(mfArr));
        obj.put("managed_properties", JsonValue.JsonBoolean.of(rec.managedProperties()));
        putNullableString(obj, "fallback_mirror", rec.fallbackMirror());
        return new JsonValue.JsonObject(obj);
    }

    private static Optional<RestartAttemptRecord> parseRestartAttempts(JsonValue val) {
        if (val == null || val instanceof JsonValue.JsonNull) {
            return Optional.empty();
        }
        if (!(val instanceof JsonValue.JsonObject obj)) {
            throw new IllegalArgumentException("'restart_attempts' must be a JSON object");
        }
        String targetVersion = requireString(obj, "target_version");
        int attempts = requireInt(obj, "attempts");
        Instant lastAttemptAt = Instant.parse(requireString(obj, "last_attempt_at"));
        String lastFailureCategory = optionalString(obj, "last_failure_category");
        String lastFailedPath = optionalString(obj, "last_failed_path");
        String lastErrorMessage = optionalString(obj, "last_error_message");
        return Optional.of(new RestartAttemptRecord(
                targetVersion,
                attempts,
                lastAttemptAt,
                lastFailureCategory,
                lastFailedPath,
                lastErrorMessage
        ));
    }

    private static Optional<SameVersionLoopRecord> parseSameVersionLoop(JsonValue val) {
        if (val == null || val instanceof JsonValue.JsonNull) {
            return Optional.empty();
        }
        if (!(val instanceof JsonValue.JsonObject obj)) {
            throw new IllegalArgumentException("'same_version_loop' must be a JSON object");
        }
        String version = requireString(obj, "version");
        int cycles = requireInt(obj, "cycles");
        Instant firstAt = Instant.parse(requireString(obj, "first_at"));
        Instant lastAt = Instant.parse(requireString(obj, "last_at"));
        java.util.List<String> paths = new java.util.ArrayList<>();
        JsonValue pathsVal = obj.get("offending_paths");
        if (pathsVal instanceof JsonValue.JsonArray arr) {
            for (int i = 0; i < arr.size(); i++) {
                if (arr.get(i) instanceof JsonValue.JsonString s && !s.value().isBlank()) {
                    paths.add(s.value());
                }
            }
        }
        int totalOffendingCount = paths.size();
        JsonValue totalVal = obj.get("total_offending_count");
        if (totalVal instanceof JsonValue.JsonNumber n) {
            totalOffendingCount = Math.max(n.asIntExact(), paths.size());
        }
        return Optional.of(new SameVersionLoopRecord(version, cycles, firstAt, lastAt, paths, totalOffendingCount));
    }

    private static JsonValue.JsonObject toJson(LocalState state) {
        Map<String, JsonValue> root = new LinkedHashMap<>();
        root.put("schema_version", new JsonValue.JsonNumber(Integer.toString(state.schemaVersion())));

        boolean hasInstallMetadata = state.installedVersion() != null
                || state.platform() != null
                || state.indexHash() != null
                || state.lastKeyId() != null
                || !state.managedFiles().isEmpty()
                || state.ffmpeg().isPresent()
                || state.mcefRuntime().isPresent();

        if (hasInstallMetadata) {
            putNullableString(root, "installed_version", state.installedVersion());
            putNullableString(root, "platform", state.platform());
            putNullableString(root, "index_hash", state.indexHash());
            putNullableString(root, "last_key_id", state.lastKeyId());
        }
        if (state.sourceId() != null) {
            putNullableString(root, "source_id", state.sourceId());
        }
        if (state.acceptedAgreementSha256() != null) {
            putNullableString(root, "accepted_agreement_sha256", state.acceptedAgreementSha256());
        }

        if (hasInstallMetadata) {
            Map<String, JsonValue> filesMap = new LinkedHashMap<>();
            for (Map.Entry<String, ManagedFileRecord> entry : state.managedFiles().entrySet()) {
                ManagedFileRecord r = entry.getValue();
                Map<String, JsonValue> rec = new LinkedHashMap<>();
                rec.put("size", new JsonValue.JsonNumber(Long.toString(r.size())));
                rec.put("mtime_epoch_sec", new JsonValue.JsonNumber(Long.toString(r.mtimeEpochSecond())));
                rec.put("mtime_nano", new JsonValue.JsonNumber(Integer.toString(r.mtimeNano())));
                rec.put("hash_format", new JsonValue.JsonString(r.hashFormat().packwizName()));
                rec.put("hash", new JsonValue.JsonString(r.hash()));
                filesMap.put(entry.getKey(), new JsonValue.JsonObject(rec));
            }
            root.put("managed_files", new JsonValue.JsonObject(filesMap));

            if (state.ffmpeg().isPresent()) {
                InstalledFfmpegRecord ff = state.ffmpeg().get();
                Map<String, JsonValue> ffObj = new LinkedHashMap<>();
                ffObj.put("platform", new JsonValue.JsonString(ff.platform()));
                ffObj.put("version", new JsonValue.JsonString(ff.version()));
                ffObj.put("relative_path", new JsonValue.JsonString(ff.relativePath()));
                ffObj.put("size", new JsonValue.JsonNumber(Long.toString(ff.size())));
                ffObj.put("mtime_epoch_sec", new JsonValue.JsonNumber(Long.toString(ff.mtimeEpochSecond())));
                ffObj.put("mtime_nano", new JsonValue.JsonNumber(Integer.toString(ff.mtimeNano())));
                ffObj.put("binary_sha256", new JsonValue.JsonString(ff.binarySha256()));
                root.put("ffmpeg", new JsonValue.JsonObject(ffObj));
            } else {
                root.put("ffmpeg", JsonValue.JsonNull.INSTANCE);
            }
            if (state.mcefRuntime().isPresent()) {
                root.put("mcef_runtime", mcefRuntimeToJson(state.mcefRuntime().get()));
            }
        }

        if (state.restartAttempts().isPresent()) {
            RestartAttemptRecord ra = state.restartAttempts().get();
            Map<String, JsonValue> raObj = new LinkedHashMap<>();
            raObj.put("target_version", new JsonValue.JsonString(ra.targetVersion()));
            raObj.put("attempts", new JsonValue.JsonNumber(Integer.toString(ra.attempts())));
            raObj.put("last_attempt_at", new JsonValue.JsonString(ra.lastAttemptAt().toString()));
            putNullableString(raObj, "last_failure_category", ra.lastFailureCategory());
            putNullableString(raObj, "last_failed_path", ra.lastFailedPath());
            putNullableString(raObj, "last_error_message", ra.lastErrorMessage());
            root.put("restart_attempts", new JsonValue.JsonObject(raObj));
        } else if (hasInstallMetadata) {
            root.put("restart_attempts", JsonValue.JsonNull.INSTANCE);
        }

        if (state.sameVersionLoop().isPresent()) {
            SameVersionLoopRecord loop = state.sameVersionLoop().get();
            Map<String, JsonValue> loopObj = new LinkedHashMap<>();
            loopObj.put("version", new JsonValue.JsonString(loop.version()));
            loopObj.put("cycles", new JsonValue.JsonNumber(Integer.toString(loop.cycles())));
            loopObj.put("first_at", new JsonValue.JsonString(loop.firstAt().toString()));
            loopObj.put("last_at", new JsonValue.JsonString(loop.lastAt().toString()));
            java.util.List<JsonValue> pathVals = new java.util.ArrayList<>(loop.offendingPaths().size());
            for (String p : loop.offendingPaths()) {
                pathVals.add(new JsonValue.JsonString(p));
            }
            loopObj.put("offending_paths", new JsonValue.JsonArray(pathVals));
            loopObj.put("total_offending_count", new JsonValue.JsonNumber(Integer.toString(loop.totalOffendingCount())));
            root.put("same_version_loop", new JsonValue.JsonObject(loopObj));
        } else if (hasInstallMetadata) {
            root.put("same_version_loop", JsonValue.JsonNull.INSTANCE);
        }

        return new JsonValue.JsonObject(root);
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
        throw new IllegalArgumentException("Required string field '" + key + "' is missing or invalid");
    }

    private static int requireInt(JsonValue.JsonObject obj, String key) {
        JsonValue val = obj.get(key);
        if (val instanceof JsonValue.JsonNumber n) {
            return n.asIntExact();
        }
        throw new IllegalArgumentException("Required integer field '" + key + "' is missing or invalid");
    }

    private static long requireLong(JsonValue.JsonObject obj, String key) {
        JsonValue val = obj.get(key);
        if (val instanceof JsonValue.JsonNumber n) {
            return n.asLongExact();
        }
        throw new IllegalArgumentException("Required long field '" + key + "' is missing or invalid");
    }
}
