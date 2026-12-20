package dev.chiffonupdater.core.tx;

import dev.chiffonupdater.core.crypto.HashAlgorithm;
import dev.chiffonupdater.core.download.AtomicFileOps;
import dev.chiffonupdater.core.ffmpeg.RuntimePlatform;
import dev.chiffonupdater.core.json.JsonParseException;
import dev.chiffonupdater.core.json.JsonValue;
import dev.chiffonupdater.core.json.JsonWriter;
import dev.chiffonupdater.core.json.StrictJsonParser;
import dev.chiffonupdater.core.state.InstalledFfmpegRecord;
import dev.chiffonupdater.core.state.InstalledMcefRuntimeRecord;
import dev.chiffonupdater.core.state.ManagedFileRecord;
import dev.chiffonupdater.core.state.StateStore;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Instant;
import java.time.format.DateTimeParseException;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;
import java.util.Set;

/**
 * Atomic {@code fsync}-backed persistence for {@code <instance>/.chiffon-journal.json} (§5.3, §12.4).
 */
public final class JournalStore {
    public static final String JOURNAL_FILENAME = ".chiffon-journal.json";

    private JournalStore() {
    }

    public static Path journalFilePath(Path instanceRoot) {
        Objects.requireNonNull(instanceRoot, "instanceRoot");
        return instanceRoot.toAbsolutePath().normalize().resolve(JOURNAL_FILENAME);
    }

    public static boolean exists(Path instanceRoot) {
        return Files.exists(journalFilePath(instanceRoot));
    }

    public static Optional<TransactionJournal> load(Path instanceRoot) throws IOException {
        Path path = journalFilePath(instanceRoot);
        if (!Files.exists(path)) {
            return Optional.empty();
        }
        byte[] raw = Files.readAllBytes(path);
        try {
            JsonValue.JsonObject root = StrictJsonParser.parseObject(raw);
            return Optional.of(parseJournal(root));
        } catch (JsonParseException | IllegalArgumentException | DateTimeParseException e) {
            throw new IOException("Corrupt transaction journal at " + path + ": " + e.getMessage(), e);
        }
    }

    public static void save(Path instanceRoot, TransactionJournal journal) throws IOException {
        Objects.requireNonNull(journal, "journal");
        Path path = journalFilePath(instanceRoot);
        byte[] bytes = JsonWriter.writePrettyBytes(toJson(journal));
        // AtomicFileOps.writeAtomically writes to sibling .tmp, calls FileChannel.force(true), and moves atomically
        AtomicFileOps.writeAtomically(path, bytes);
    }

    public static void delete(Path instanceRoot) throws IOException {
        Files.deleteIfExists(journalFilePath(instanceRoot));
    }

    private static TransactionJournal parseJournal(JsonValue.JsonObject root) {
        int schemaVersion = requireInt(root, "schema_version");
        if (schemaVersion != TransactionJournal.CURRENT_SCHEMA_VERSION) {
            throw new IllegalArgumentException("Unsupported journal schema_version: " + schemaVersion);
        }
        String transactionId = requireString(root, "transaction_id");
        String targetVersion = requireString(root, "target_version");
        String platform = RuntimePlatform.fromManifestKey(requireString(root, "platform")).manifestKey();
        String indexHash = requireString(root, "index_hash");
        String keyId = requireString(root, "key_id");
        Instant createdAt = Instant.parse(requireString(root, "created_at"));
        int attempts = requireInt(root, "attempts");
        String stagingDir = validateStagingDir(requireString(root, "staging_dir"));

        List<JournalOperation> ops = parseOperations(root.get("operations"));
        Map<String, ManagedFileRecord> retained = parseRetainedFiles(root.get("retained_managed_files"));
        Optional<InstalledFfmpegRecord> retainedFfmpeg = parseRetainedFfmpeg(root.get("retained_ffmpeg"));
        String sourceId = optionalString(root, "source_id");
        List<BackupMove> backupMoves = parseBackupMoves(root.get("backup_moves"));
        Optional<InstalledMcefRuntimeRecord> retainedMcefRuntime = StateStore.parseMcefRuntime(root.get("retained_mcef_runtime"));
        TransactionJournal.CommitPhase commitPhase = parseCommitPhase(root.get("commit_phase"));
        String rollbackFailureDetail = optionalString(root, "rollback_failure_detail");
        Set<Integer> mergedDirOpIndices = parseIntSet(root.get("merged_dir_op_indices"), "merged_dir_op_indices");

        return new TransactionJournal(
                schemaVersion,
                transactionId,
                targetVersion,
                platform,
                indexHash,
                keyId,
                createdAt,
                attempts,
                stagingDir,
                ops,
                retained,
                retainedFfmpeg,
                sourceId,
                backupMoves,
                retainedMcefRuntime,
                commitPhase,
                rollbackFailureDetail,
                mergedDirOpIndices
        );
    }

    private static TransactionJournal.CommitPhase parseCommitPhase(JsonValue val) {
        if (val == null || val instanceof JsonValue.JsonNull) {
            return TransactionJournal.CommitPhase.STAGED;
        }
        if (!(val instanceof JsonValue.JsonString s) || s.value().isBlank()) {
            throw new IllegalArgumentException("'commit_phase' must be a non-blank string");
        }
        return TransactionJournal.CommitPhase.valueOf(s.value().trim());
    }

    private static Set<Integer> parseIntSet(JsonValue val, String fieldName) {
        if (val == null || val instanceof JsonValue.JsonNull) {
            return Set.of();
        }
        if (!(val instanceof JsonValue.JsonArray arr)) {
            throw new IllegalArgumentException("'" + fieldName + "' must be an array");
        }
        Set<Integer> out = new LinkedHashSet<>();
        for (int i = 0; i < arr.size(); i++) {
            if (!(arr.get(i) instanceof JsonValue.JsonNumber n) || !n.isInteger()) {
                throw new IllegalArgumentException(fieldName + "[" + i + "] must be an integer");
            }
            out.add(n.asIntExact());
        }
        return out;
    }

    private static List<BackupMove> parseBackupMoves(JsonValue val) {
        if (val == null || val instanceof JsonValue.JsonNull) {
            return List.of();
        }
        if (!(val instanceof JsonValue.JsonArray arr)) {
            throw new IllegalArgumentException("'backup_moves' must be an array");
        }
        List<BackupMove> moves = new ArrayList<>(arr.size());
        for (int i = 0; i < arr.size(); i++) {
            if (!(arr.get(i) instanceof JsonValue.JsonObject obj)) {
                throw new IllegalArgumentException("backup_moves[" + i + "] must be an object");
            }
            String sourcePath = requireString(obj, "source_path");
            String targetPath = requireString(obj, "target_path");
            moves.add(new BackupMove(sourcePath, targetPath));
        }
        return moves;
    }

    private static List<JournalOperation> parseOperations(JsonValue val) {
        if (!(val instanceof JsonValue.JsonArray arr)) {
            throw new IllegalArgumentException("'operations' must be an array");
        }
        List<JournalOperation> ops = new ArrayList<>(arr.size());
        for (int i = 0; i < arr.size(); i++) {
            if (!(arr.get(i) instanceof JsonValue.JsonObject obj)) {
                throw new IllegalArgumentException("operations[" + i + "] must be an object");
            }
            JournalOperation.Type type = JournalOperation.Type.valueOf(requireString(obj, "type"));
            String targetPath = requireString(obj, "target_path");
            String stagedPath = optionalString(obj, "staged_path");
            HashAlgorithm algo = HashAlgorithm.fromPackwizName(requireString(obj, "hash_format"));
            String expectedHash = requireString(obj, "expected_hash");
            long sizeBytes = requireLong(obj, "size_bytes");
            String ffmpegVersion = optionalString(obj, "ffmpeg_version");
            String manifestPath = optionalString(obj, "manifest_path");
            ops.add(new JournalOperation(type, targetPath, stagedPath, algo, expectedHash, sizeBytes, ffmpegVersion, manifestPath));
        }
        return ops;
    }

    private static Map<String, ManagedFileRecord> parseRetainedFiles(JsonValue val) {
        if (val == null || val instanceof JsonValue.JsonNull) {
            return Map.of();
        }
        if (!(val instanceof JsonValue.JsonObject obj)) {
            throw new IllegalArgumentException("'retained_managed_files' must be an object");
        }
        Map<String, ManagedFileRecord> map = new LinkedHashMap<>();
        for (Map.Entry<String, JsonValue> entry : obj.members().entrySet()) {
            if (!(entry.getValue() instanceof JsonValue.JsonObject rec)) {
                throw new IllegalArgumentException("retained_managed_files['" + entry.getKey() + "'] must be an object");
            }
            map.put(entry.getKey(), new ManagedFileRecord(
                    requireLong(rec, "size"),
                    requireLong(rec, "mtime_epoch_sec"),
                    requireInt(rec, "mtime_nano"),
                    HashAlgorithm.fromPackwizName(requireString(rec, "hash_format")),
                    requireString(rec, "hash")
            ));
        }
        return map;
    }

    private static Optional<InstalledFfmpegRecord> parseRetainedFfmpeg(JsonValue val) {
        if (val == null || val instanceof JsonValue.JsonNull) {
            return Optional.empty();
        }
        if (!(val instanceof JsonValue.JsonObject obj)) {
            throw new IllegalArgumentException("'retained_ffmpeg' must be an object");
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

    private static JsonValue.JsonObject toJson(TransactionJournal journal) {
        Map<String, JsonValue> root = new LinkedHashMap<>();
        root.put("schema_version", new JsonValue.JsonNumber(Integer.toString(journal.schemaVersion())));
        root.put("transaction_id", new JsonValue.JsonString(journal.transactionId()));
        root.put("target_version", new JsonValue.JsonString(journal.targetVersion()));
        root.put("platform", new JsonValue.JsonString(journal.platform()));
        root.put("index_hash", new JsonValue.JsonString(journal.indexHash()));
        root.put("key_id", new JsonValue.JsonString(journal.keyId()));
        root.put("created_at", new JsonValue.JsonString(journal.createdAt().toString()));
        root.put("attempts", new JsonValue.JsonNumber(Integer.toString(journal.attempts())));
        root.put("staging_dir", new JsonValue.JsonString(journal.stagingRelativeDir()));
        if (journal.sourceId() != null) {
            root.put("source_id", new JsonValue.JsonString(journal.sourceId()));
        }

        if (!journal.backupMoves().isEmpty()) {
            List<JsonValue> bmArr = new ArrayList<>(journal.backupMoves().size());
            for (BackupMove move : journal.backupMoves()) {
                Map<String, JsonValue> obj = new LinkedHashMap<>();
                obj.put("source_path", new JsonValue.JsonString(move.sourceRelativePath()));
                obj.put("target_path", new JsonValue.JsonString(move.targetRelativePath()));
                bmArr.add(new JsonValue.JsonObject(obj));
            }
            root.put("backup_moves", new JsonValue.JsonArray(bmArr));
        }

        List<JsonValue> opsArr = new ArrayList<>(journal.operations().size());
        for (JournalOperation op : journal.operations()) {
            Map<String, JsonValue> obj = new LinkedHashMap<>();
            obj.put("type", new JsonValue.JsonString(op.type().name()));
            obj.put("target_path", new JsonValue.JsonString(op.targetRelativePath()));
            obj.put("staged_path", op.stagedRelativePath() == null
                    ? JsonValue.JsonNull.INSTANCE
                    : new JsonValue.JsonString(op.stagedRelativePath()));
            obj.put("hash_format", new JsonValue.JsonString(op.hashFormat().packwizName()));
            obj.put("expected_hash", new JsonValue.JsonString(op.expectedHash()));
            obj.put("size_bytes", new JsonValue.JsonNumber(Long.toString(op.sizeBytes())));
            obj.put("ffmpeg_version", op.ffmpegVersion() == null
                    ? JsonValue.JsonNull.INSTANCE
                    : new JsonValue.JsonString(op.ffmpegVersion()));
            if (op.manifestRelativePath() != null) {
                obj.put("manifest_path", new JsonValue.JsonString(op.manifestRelativePath()));
            }
            opsArr.add(new JsonValue.JsonObject(obj));
        }
        root.put("operations", new JsonValue.JsonArray(opsArr));

        Map<String, JsonValue> retainedMap = new LinkedHashMap<>();
        for (Map.Entry<String, ManagedFileRecord> entry : journal.retainedManagedFiles().entrySet()) {
            ManagedFileRecord r = entry.getValue();
            Map<String, JsonValue> rec = new LinkedHashMap<>();
            rec.put("size", new JsonValue.JsonNumber(Long.toString(r.size())));
            rec.put("mtime_epoch_sec", new JsonValue.JsonNumber(Long.toString(r.mtimeEpochSecond())));
            rec.put("mtime_nano", new JsonValue.JsonNumber(Integer.toString(r.mtimeNano())));
            rec.put("hash_format", new JsonValue.JsonString(r.hashFormat().packwizName()));
            rec.put("hash", new JsonValue.JsonString(r.hash()));
            retainedMap.put(entry.getKey(), new JsonValue.JsonObject(rec));
        }
        root.put("retained_managed_files", new JsonValue.JsonObject(retainedMap));

        if (journal.retainedFfmpeg().isPresent()) {
            InstalledFfmpegRecord ff = journal.retainedFfmpeg().get();
            Map<String, JsonValue> ffObj = new LinkedHashMap<>();
            ffObj.put("platform", new JsonValue.JsonString(ff.platform()));
            ffObj.put("version", new JsonValue.JsonString(ff.version()));
            ffObj.put("relative_path", new JsonValue.JsonString(ff.relativePath()));
            ffObj.put("size", new JsonValue.JsonNumber(Long.toString(ff.size())));
            ffObj.put("mtime_epoch_sec", new JsonValue.JsonNumber(Long.toString(ff.mtimeEpochSecond())));
            ffObj.put("mtime_nano", new JsonValue.JsonNumber(Integer.toString(ff.mtimeNano())));
            ffObj.put("binary_sha256", new JsonValue.JsonString(ff.binarySha256()));
            root.put("retained_ffmpeg", new JsonValue.JsonObject(ffObj));
        } else {
            root.put("retained_ffmpeg", JsonValue.JsonNull.INSTANCE);
        }
        if (journal.retainedMcefRuntime().isPresent()) {
            root.put("retained_mcef_runtime", StateStore.mcefRuntimeToJson(journal.retainedMcefRuntime().get()));
        }
        if (journal.commitPhase() != TransactionJournal.CommitPhase.STAGED) {
            root.put("commit_phase", new JsonValue.JsonString(journal.commitPhase().name()));
        }
        if (journal.rollbackFailureDetail() != null) {
            root.put("rollback_failure_detail", new JsonValue.JsonString(journal.rollbackFailureDetail()));
        }
        if (!journal.mergedDirOpIndices().isEmpty()) {
            List<JsonValue> mergedArr = new ArrayList<>(journal.mergedDirOpIndices().size());
            for (Integer idx : journal.mergedDirOpIndices()) {
                mergedArr.add(new JsonValue.JsonNumber(Integer.toString(idx)));
            }
            root.put("merged_dir_op_indices", new JsonValue.JsonArray(mergedArr));
        }

        return new JsonValue.JsonObject(root);
    }

    private static String validateStagingDir(String raw) {
        if (raw.isBlank()) {
            throw new IllegalArgumentException("Field 'staging_dir' must not be blank");
        }
        String normalized = raw.replace('\\', '/');
        if (normalized.startsWith("/") || (normalized.length() >= 2 && normalized.charAt(1) == ':')) {
            throw new IllegalArgumentException("Field 'staging_dir' must be a relative path under "
                    + TransactionStager.STAGING_ROOT_DIR + ", got absolute path: " + raw);
        }
        String[] segments = normalized.split("/", -1);
        for (String seg : segments) {
            if (seg.isEmpty() || ".".equals(seg) || "..".equals(seg)) {
                throw new IllegalArgumentException("Field 'staging_dir' contains illegal path segment: " + raw);
            }
        }
        if (!TransactionStager.STAGING_ROOT_DIR.equals(segments[0])) {
            throw new IllegalArgumentException("Field 'staging_dir' must be under "
                    + TransactionStager.STAGING_ROOT_DIR + ", got: " + raw);
        }
        return normalized;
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
