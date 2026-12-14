package dev.chiffonupdater.core.config;

import dev.chiffonupdater.core.download.AtomicFileOps;
import dev.chiffonupdater.core.json.JsonParseException;
import dev.chiffonupdater.core.json.JsonValue;
import dev.chiffonupdater.core.json.JsonWriter;
import dev.chiffonupdater.core.json.StrictJsonParser;
import dev.chiffonupdater.core.manifest.OptionalGroupSpec;
import dev.chiffonupdater.core.options.OptionalGroupSelection;
import dev.chiffonupdater.core.options.OptionalGroupStore;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Instant;
import java.time.format.DateTimeParseException;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;

/**
 * Fault-tolerant loader and atomic writer for {@code <instance>/config/chiffon-updater-user.json}.
 *
 * <p>Malformed JSON syntax or out-of-range fields NEVER crash game startup; instead, warnings are
 * returned for clear diagnostic logging and affected fields safely fall back to defaults.
 */
public final class UserPreferencesStore {
    public static final String USER_CONFIG_RELATIVE_PATH = "config/chiffon-updater-user.json";

    public record LoadResult(
            UserPreferences preferences,
            List<String> warnings,
            boolean existed
    ) {
        public LoadResult {
            Objects.requireNonNull(preferences, "preferences");
            warnings = List.copyOf(Objects.requireNonNull(warnings, "warnings"));
        }
    }

    private UserPreferencesStore() {
    }

    public static Path userConfigPath(Path instanceRoot) {
        Objects.requireNonNull(instanceRoot, "instanceRoot");
        return instanceRoot.toAbsolutePath().normalize().resolve(USER_CONFIG_RELATIVE_PATH);
    }

    public static LoadResult load(Path instanceRoot) {
        Path path = userConfigPath(instanceRoot);
        if (Files.notExists(path)) {
            return new LoadResult(UserPreferences.defaults(), List.of(), false);
        }
        byte[] raw;
        try {
            raw = Files.readAllBytes(path);
        } catch (IOException e) {
            return new LoadResult(
                    UserPreferences.defaults(),
                    List.of("Failed to read " + USER_CONFIG_RELATIVE_PATH + " (" + e.getMessage() + "); falling back to defaults"),
                    true
            );
        }
        return parseTolerant(raw);
    }

    public static LoadResult parseTolerant(byte[] rawBytes) {
        if (rawBytes == null || rawBytes.length == 0) {
            return new LoadResult(
                    UserPreferences.defaults(),
                    List.of(USER_CONFIG_RELATIVE_PATH + " is empty; falling back to defaults"),
                    true
            );
        }
        byte[] cleaned = stripUtf8Bom(rawBytes);
        JsonValue.JsonObject root;
        try {
            root = StrictJsonParser.parseObject(cleaned);
        } catch (JsonParseException e) {
            return new LoadResult(
                    UserPreferences.defaults(),
                    List.of("Invalid JSON syntax in " + USER_CONFIG_RELATIVE_PATH + " (" + e.getMessage() + "); falling back to defaults"),
                    true
            );
        }

        List<String> warnings = new ArrayList<>();

        String preferredMirrorId = "";
        JsonValue mirrorVal = root.get("preferred_mirror_id");
        if (mirrorVal != null && !(mirrorVal instanceof JsonValue.JsonNull)) {
            if (mirrorVal instanceof JsonValue.JsonString s) {
                preferredMirrorId = s.value().trim();
            } else {
                warnings.add("'preferred_mirror_id' must be a string; falling back to default origin");
            }
        }

        Integer maxConcurrency = null;
        JsonValue concVal = root.get("max_concurrency");
        if (concVal != null && !(concVal instanceof JsonValue.JsonNull)) {
            if (concVal instanceof JsonValue.JsonNumber n && n.isInteger()) {
                try {
                    int raw = n.asIntExact();
                    int clamped = Math.max(UpdaterConfig.MIN_CONCURRENCY, Math.min(UpdaterConfig.MAX_CONCURRENCY, raw));
                    if (clamped != raw) {
                        warnings.add("'max_concurrency' value " + raw + " out of range [1, 8]; clamped to " + clamped);
                    }
                    maxConcurrency = clamped;
                } catch (NumberFormatException e) {
                    warnings.add("'max_concurrency' out of integer range; falling back to bundled default");
                }
            } else {
                warnings.add("'max_concurrency' must be an integer [1..8]; falling back to bundled default");
            }
        }

        long bandwidthKbps = UserPreferences.DEFAULT_BANDWIDTH_LIMIT_KBPS;
        JsonValue bwVal = root.get("bandwidth_limit_kbps");
        if (bwVal != null && !(bwVal instanceof JsonValue.JsonNull)) {
            if (bwVal instanceof JsonValue.JsonNumber n && n.isInteger()) {
                try {
                    long raw = n.asLongExact();
                    if (raw < 0L) {
                        warnings.add("'bandwidth_limit_kbps' value " + raw + " is negative; falling back to 0 (unlimited)");
                        bandwidthKbps = 0L;
                    } else {
                        bandwidthKbps = raw;
                    }
                } catch (NumberFormatException e) {
                    warnings.add("'bandwidth_limit_kbps' out of range; falling back to 0 (unlimited)");
                }
            } else {
                warnings.add("'bandwidth_limit_kbps' must be a non-negative integer; falling back to 0 (unlimited)");
            }
        }

        boolean autoRestart = UserPreferences.DEFAULT_AUTO_RESTART;
        JsonValue arVal = root.get("auto_restart_after_update");
        if (arVal != null && !(arVal instanceof JsonValue.JsonNull)) {
            if (arVal instanceof JsonValue.JsonBoolean b) {
                autoRestart = b.value();
            } else {
                warnings.add("'auto_restart_after_update' must be a boolean; falling back to true");
            }
        }

        boolean disableWebBackground = UserPreferences.DEFAULT_DISABLE_WEB_BACKGROUND;
        JsonValue dwbVal = root.get("disable_web_background");
        if (dwbVal != null && !(dwbVal instanceof JsonValue.JsonNull)) {
            if (dwbVal instanceof JsonValue.JsonBoolean b) {
                disableWebBackground = b.value();
            } else {
                warnings.add("'disable_web_background' must be a boolean; falling back to false");
            }
        }

        boolean dismissSetupWizard = UserPreferences.DEFAULT_DISMISS_SETUP_WIZARD;
        JsonValue dswVal = root.get("dismiss_setup_wizard");
        if (dswVal != null && !(dswVal instanceof JsonValue.JsonNull)) {
            if (dswVal instanceof JsonValue.JsonBoolean b) {
                dismissSetupWizard = b.value();
            } else {
                warnings.add("'dismiss_setup_wizard' must be a boolean; falling back to false");
            }
        }

        SourceOverrideConfig sourceOverride = parseSourceOverride(root.get("source_override"), warnings);
        Map<String, Boolean> optionalGroupSelections = parseOptionalGroupSelections(root.get("optional_group_selections"), warnings);
        Map<String, Boolean> optionalItemSelections = parseOptionalGroupSelections(root.get("optional_item_selections"), warnings);
        Map<String, TrustedSourceRecord> trustedSources = parseTrustedSources(root.get("trusted_sources"), warnings);

        return new LoadResult(
                new UserPreferences(
                        preferredMirrorId,
                        maxConcurrency,
                        bandwidthKbps,
                        autoRestart,
                        sourceOverride,
                        disableWebBackground,
                        dismissSetupWizard,
                        optionalGroupSelections,
                        optionalItemSelections,
                        trustedSources
                ),
                warnings,
                true
        );
    }

    public static void save(Path instanceRoot, UserPreferences prefs) throws IOException {
        Objects.requireNonNull(prefs, "prefs");
        Path path = userConfigPath(instanceRoot);
        byte[] bytes = JsonWriter.writePrettyBytes(toJson(prefs));
        AtomicFileOps.writeAtomically(path, bytes);
    }

    /**
     * One-time migration from legacy {@code .chiffon-options.json} into {@code config/chiffon-updater-user.json}
     * ({@code optional_group_selections}), automatically removing the legacy file after successful persistence
     * to prevent dual-track divergence (P3-2).
     *
     * @return the updated {@link UserPreferences} (or current preferences if no legacy file existed)
     */
    public static UserPreferences migrateLegacyOptionsIfPresent(
            Path instanceRoot,
            List<OptionalGroupSpec> declaredSpecs
    ) throws IOException {
        Objects.requireNonNull(instanceRoot, "instanceRoot");
        UserPreferences current = load(instanceRoot).preferences();
        Path legacyPath = OptionalGroupStore.optionsFilePath(instanceRoot);
        if (Files.notExists(legacyPath)) {
            return current;
        }
        OptionalGroupSelection legacy = OptionalGroupStore.load(instanceRoot);
        Map<String, Boolean> merged = new LinkedHashMap<>(current.optionalGroupSelections());
        if (declaredSpecs != null) {
            for (OptionalGroupSpec spec : declaredSpecs) {
                if (!merged.containsKey(spec.id())) {
                    merged.put(spec.id(), legacy.isEnabled(spec.id()));
                }
            }
        }
        for (String enabledId : legacy.enabledGroups()) {
            merged.putIfAbsent(enabledId, Boolean.TRUE);
        }
        UserPreferences migrated = current.withOptionalGroupSelections(merged);
        save(instanceRoot, migrated);
        Files.deleteIfExists(legacyPath);
        return migrated;
    }

    public static JsonValue.JsonObject toJson(UserPreferences prefs) {
        Map<String, JsonValue> root = new LinkedHashMap<>();
        root.put("preferred_mirror_id", new JsonValue.JsonString(prefs.preferredMirrorId()));
        if (prefs.maxConcurrency() != null) {
            root.put("max_concurrency", JsonValue.JsonNumber.of(prefs.maxConcurrency()));
        }
        root.put("bandwidth_limit_kbps", JsonValue.JsonNumber.of(prefs.bandwidthLimitKbps()));
        root.put("auto_restart_after_update", new JsonValue.JsonBoolean(prefs.autoRestartAfterUpdate()));
        root.put("disable_web_background", new JsonValue.JsonBoolean(prefs.disableWebBackground()));
        if (prefs.dismissSetupWizard()) {
            root.put("dismiss_setup_wizard", new JsonValue.JsonBoolean(true));
        }
        if (!prefs.optionalGroupSelections().isEmpty()) {
            Map<String, JsonValue> ogsObj = new LinkedHashMap<>();
            for (Map.Entry<String, Boolean> e : prefs.optionalGroupSelections().entrySet()) {
                ogsObj.put(e.getKey(), new JsonValue.JsonBoolean(Boolean.TRUE.equals(e.getValue())));
            }
            root.put("optional_group_selections", new JsonValue.JsonObject(ogsObj));
        }
        if (!prefs.optionalItemSelections().isEmpty()) {
            Map<String, JsonValue> oisObj = new LinkedHashMap<>();
            for (Map.Entry<String, Boolean> e : prefs.optionalItemSelections().entrySet()) {
                oisObj.put(e.getKey(), new JsonValue.JsonBoolean(Boolean.TRUE.equals(e.getValue())));
            }
            root.put("optional_item_selections", new JsonValue.JsonObject(oisObj));
        }
        if (!prefs.trustedSources().isEmpty()) {
            Map<String, JsonValue> tsObj = new LinkedHashMap<>();
            for (Map.Entry<String, TrustedSourceRecord> e : prefs.trustedSources().entrySet()) {
                TrustedSourceRecord rec = e.getValue();
                Map<String, JsonValue> ro = new LinkedHashMap<>();
                ro.put("schema_version", JsonValue.JsonNumber.of(rec.schemaVersion()));
                ro.put("key_a_fingerprint", new JsonValue.JsonString(rec.keyAFingerprint()));
                ro.put("source_origin", new JsonValue.JsonString(rec.sourceOrigin()));
                ro.put("transport_mode", new JsonValue.JsonString(rec.transportMode().jsonValue()));
                ro.put("confirmed_at", new JsonValue.JsonString(rec.confirmedAt().toString()));
                tsObj.put(e.getKey(), new JsonValue.JsonObject(ro));
            }
            root.put("trusted_sources", new JsonValue.JsonObject(tsObj));
        }

        SourceOverrideConfig so = prefs.sourceOverride();
        Map<String, JsonValue> soObj = new LinkedHashMap<>();
        soObj.put("enabled", new JsonValue.JsonBoolean(so.enabled()));
        if (!so.releaseUrl().isEmpty()) {
            soObj.put("release_url", new JsonValue.JsonString(so.releaseUrl()));
        }
        List<JsonValue> tkArr = new ArrayList<>(so.trustedKeys().size());
        for (SourceOverrideConfig.TrustedKeyEntry e : so.trustedKeys()) {
            Map<String, JsonValue> ko = new LinkedHashMap<>();
            ko.put("key_id", new JsonValue.JsonString(e.keyId()));
            ko.put("public_key", new JsonValue.JsonString(e.publicKeyBase64()));
            tkArr.add(new JsonValue.JsonObject(ko));
        }
        soObj.put("trusted_keys", new JsonValue.JsonArray(tkArr));
        List<JsonValue> hostArr = new ArrayList<>(so.allowedHosts().size());
        for (String h : so.allowedHosts()) {
            hostArr.add(new JsonValue.JsonString(h));
        }
        soObj.put("allowed_hosts", new JsonValue.JsonArray(hostArr));
        if (!so.verifyUrl().isEmpty()) {
            soObj.put("verify_url", new JsonValue.JsonString(so.verifyUrl()));
        }
        if (!so.verifyPublicKey().isEmpty()) {
            soObj.put("verify_public_key", new JsonValue.JsonString(so.verifyPublicKey()));
        }
        if (so.verifyRequired() != null) {
            soObj.put("verify_required", new JsonValue.JsonBoolean(so.verifyRequired()));
        }
        if (!so.confirmedSourceId().isEmpty()) {
            soObj.put("confirmed_source_id", new JsonValue.JsonString(so.confirmedSourceId()));
        }
        if (!so.packId().isEmpty()) {
            soObj.put("pack_id", new JsonValue.JsonString(so.packId()));
        }
        if (so.allowSignedHttp()) {
            soObj.put("allow_signed_http", new JsonValue.JsonBoolean(true));
        }
        if (so.allowOfflineFallback()) {
            soObj.put("allow_offline_fallback", new JsonValue.JsonBoolean(true));
        }
        root.put("source_override", new JsonValue.JsonObject(soObj));
        return new JsonValue.JsonObject(root);
    }

    private static SourceOverrideConfig parseSourceOverride(JsonValue val, List<String> warnings) {
        if (val == null || val instanceof JsonValue.JsonNull) {
            return SourceOverrideConfig.DISABLED;
        }
        if (!(val instanceof JsonValue.JsonObject obj)) {
            warnings.add("'source_override' must be a JSON object; disabled safely");
            return SourceOverrideConfig.DISABLED;
        }

        boolean enabled = false;
        JsonValue enVal = obj.get("enabled");
        if (enVal instanceof JsonValue.JsonBoolean b) {
            enabled = b.value();
        } else if (enVal != null && !(enVal instanceof JsonValue.JsonNull)) {
            warnings.add("'source_override.enabled' must be a boolean; defaulting to false");
        }

        String releaseUrl = optString(obj, "release_url");
        List<SourceOverrideConfig.TrustedKeyEntry> keys = new ArrayList<>();
        JsonValue tkVal = obj.get("trusted_keys");
        if (tkVal instanceof JsonValue.JsonArray arr) {
            for (int i = 0; i < arr.size(); i++) {
                if (arr.get(i) instanceof JsonValue.JsonObject ko) {
                    String kid = optString(ko, "key_id");
                    String pub = optString(ko, "public_key");
                    if (!kid.isEmpty() || !pub.isEmpty()) {
                        keys.add(new SourceOverrideConfig.TrustedKeyEntry(kid, pub));
                    }
                } else {
                    warnings.add("'source_override.trusted_keys[" + i + "]' must be an object");
                }
            }
        } else if (tkVal != null && !(tkVal instanceof JsonValue.JsonNull)) {
            warnings.add("'source_override.trusted_keys' must be an array");
        }

        List<String> allowedHosts = new ArrayList<>();
        JsonValue ahVal = obj.get("allowed_hosts");
        if (ahVal instanceof JsonValue.JsonArray arr) {
            for (int i = 0; i < arr.size(); i++) {
                if (arr.get(i) instanceof JsonValue.JsonString s && !s.value().isBlank()) {
                    allowedHosts.add(s.value().trim());
                }
            }
        } else if (ahVal != null && !(ahVal instanceof JsonValue.JsonNull)) {
            warnings.add("'source_override.allowed_hosts' must be an array of strings");
        }

        String verifyUrl = optString(obj, "verify_url");
        String verifyPubKey = optString(obj, "verify_public_key");
        Boolean verifyRequired = null;
        JsonValue vrVal = obj.get("verify_required");
        if (vrVal instanceof JsonValue.JsonBoolean b) {
            verifyRequired = b.value();
        }
        String confirmedSourceId = optString(obj, "confirmed_source_id");
        String packId = optString(obj, "pack_id");
        boolean allowSignedHttp = false;
        JsonValue ashVal = obj.get("allow_signed_http");
        if (ashVal instanceof JsonValue.JsonBoolean b) {
            allowSignedHttp = b.value();
        } else if (ashVal != null && !(ashVal instanceof JsonValue.JsonNull)) {
            warnings.add("'source_override.allow_signed_http' must be a boolean; defaulting to false");
        }
        boolean allowOfflineFallback = false;
        JsonValue aofVal = obj.get("allow_offline_fallback");
        if (aofVal instanceof JsonValue.JsonBoolean b) {
            allowOfflineFallback = b.value();
        } else if (aofVal != null && !(aofVal instanceof JsonValue.JsonNull)) {
            warnings.add("'source_override.allow_offline_fallback' must be a boolean; defaulting to false");
        }

        return new SourceOverrideConfig(
                enabled,
                releaseUrl,
                keys,
                allowedHosts,
                verifyUrl,
                verifyPubKey,
                verifyRequired,
                confirmedSourceId,
                packId,
                allowSignedHttp,
                allowOfflineFallback
        );
    }

    private static Map<String, Boolean> parseOptionalGroupSelections(JsonValue val, List<String> warnings) {
        if (val == null || val instanceof JsonValue.JsonNull) {
            return Map.of();
        }
        if (!(val instanceof JsonValue.JsonObject obj)) {
            warnings.add("'optional_group_selections' must be a JSON object mapping group id to boolean; falling back to empty");
            return Map.of();
        }
        Map<String, Boolean> result = new LinkedHashMap<>();
        for (Map.Entry<String, JsonValue> entry : obj.members().entrySet()) {
            String id = entry.getKey() != null ? entry.getKey().trim() : "";
            if (id.isEmpty()) {
                continue;
            }
            if (entry.getValue() instanceof JsonValue.JsonBoolean b) {
                result.put(id, b.value());
            } else {
                warnings.add("'optional_group_selections." + id + "' must be a boolean; skipped");
            }
        }
        return result;
    }

    private static Map<String, TrustedSourceRecord> parseTrustedSources(JsonValue val, List<String> warnings) {
        if (val == null || val instanceof JsonValue.JsonNull) {
            return Map.of();
        }
        if (!(val instanceof JsonValue.JsonObject obj)) {
            warnings.add("'trusted_sources' must be a JSON object mapping source_id to trust record; ignored");
            return Map.of();
        }
        Map<String, TrustedSourceRecord> result = new LinkedHashMap<>();
        for (Map.Entry<String, JsonValue> entry : obj.members().entrySet()) {
            String sourceId = entry.getKey() != null ? entry.getKey().trim() : "";
            if (sourceId.isEmpty()) {
                continue;
            }
            if (!(entry.getValue() instanceof JsonValue.JsonObject ro)) {
                warnings.add("'trusted_sources." + sourceId + "' must be a JSON object; skipped");
                continue;
            }
            String fp = optString(ro, "key_a_fingerprint");
            String origin = optString(ro, "source_origin");
            String modeRaw = optString(ro, "transport_mode");
            String confirmedRaw = optString(ro, "confirmed_at");
            int schemaVer = TrustedSourceRecord.CURRENT_SCHEMA_VERSION;
            JsonValue svVal = ro.get("schema_version");
            if (svVal instanceof JsonValue.JsonNumber n && n.isInteger()) {
                try {
                    schemaVer = n.asIntExact();
                } catch (NumberFormatException ignored) {
                }
            }
            try {
                TrustedSourceRecord.TransportMode mode = TrustedSourceRecord.TransportMode.parse(modeRaw);
                Instant confirmedAt = Instant.parse(confirmedRaw);
                result.put(sourceId, new TrustedSourceRecord(fp, origin, mode, confirmedAt, schemaVer));
            } catch (IllegalArgumentException | DateTimeParseException e) {
                warnings.add("'trusted_sources." + sourceId + "' is invalid (" + e.getMessage() + "); skipped");
            }
        }
        return result;
    }

    private static String optString(JsonValue.JsonObject obj, String key) {
        JsonValue val = obj.get(key);
        return (val instanceof JsonValue.JsonString s) ? s.value().trim() : "";
    }

    private static byte[] stripUtf8Bom(byte[] bytes) {
        if (bytes.length >= 3
                && (bytes[0] & 0xFF) == 0xEF
                && (bytes[1] & 0xFF) == 0xBB
                && (bytes[2] & 0xFF) == 0xBF) {
            byte[] stripped = new byte[bytes.length - 3];
            System.arraycopy(bytes, 3, stripped, 0, stripped.length);
            return stripped;
        }
        return bytes;
    }
}
