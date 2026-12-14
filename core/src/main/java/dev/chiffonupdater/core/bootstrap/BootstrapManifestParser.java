package dev.chiffonupdater.core.bootstrap;

import dev.chiffonupdater.core.config.MirrorSpec;
import dev.chiffonupdater.core.config.VerifyConfig;
import dev.chiffonupdater.core.crypto.Ed25519Keys;
import dev.chiffonupdater.core.json.JsonParseException;
import dev.chiffonupdater.core.json.JsonValue;
import dev.chiffonupdater.core.json.StrictJsonParser;
import dev.chiffonupdater.core.launcher.GameEndpoint;
import dev.chiffonupdater.core.security.HostPolicy;
import dev.chiffonupdater.core.security.SecurityErrorCode;
import dev.chiffonupdater.core.security.SecurityPolicyException;
import dev.chiffonupdater.core.security.SignedHttpOrigin;

import java.net.URI;
import java.security.PublicKey;
import java.util.ArrayList;
import java.util.HashSet;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Objects;
import java.util.Optional;
import java.util.Set;
import java.util.regex.Pattern;

/**
 * Strict parser and consistency / key-isolation validator for verified {@code chiffon.json} bytes.
 *
 * <p>Enforces:
 * <ul>
 *   <li>{@code schema_version == 1}</li>
 *   <li>{@code release_url} and every {@code mirrors} entry use {@code https://} and match {@code allowed_hosts}</li>
 *   <li>{@code verify_public_key} (if configured) MUST strictly differ from {@code keyA} ({@code k})</li>
 *   <li>{@code verify_url} (if configured) uses {@code https://} and pairs with {@code verify_public_key}</li>
 * </ul>
 */
public final class BootstrapManifestParser {
    private static final int MAX_PACK_NAME_LENGTH = 128;
    private static final Pattern KEY_ID_PATTERN = Pattern.compile("^[A-Za-z0-9._-]{1,64}$");
    private static final Pattern FEATURE_PATTERN = Pattern.compile("^[a-z0-9_-]{1,48}$");

    private BootstrapManifestParser() {
    }

    public static BootstrapManifest parseAndValidate(byte[] rawUtf8Bytes, PublicKey keyA) {
        return parseAndValidate(rawUtf8Bytes, keyA, false);
    }

    public static BootstrapManifest parseAndValidate(
            byte[] rawUtf8Bytes,
            PublicKey keyA,
            boolean allowLoopbackHttpForTesting
    ) {
        return parseAndValidate(rawUtf8Bytes, keyA, allowLoopbackHttpForTesting, null);
    }

    public static BootstrapManifest parseAndValidate(
            byte[] rawUtf8Bytes,
            PublicKey keyA,
            boolean allowLoopbackHttpForTesting,
            SignedHttpOrigin signedHttpOrigin
    ) {
        Objects.requireNonNull(rawUtf8Bytes, "rawUtf8Bytes");
        Objects.requireNonNull(keyA, "keyA");

        JsonValue.JsonObject root;
        try {
            root = StrictJsonParser.parseObject(stripUtf8Bom(rawUtf8Bytes));
        } catch (JsonParseException e) {
            throw new BootstrapException(
                    BootstrapErrorCode.INVALID_MANIFEST,
                    "chiffon.json is not valid JSON: " + e.getMessage(),
                    e
            );
        }
        return parseAndValidate(root, keyA, allowLoopbackHttpForTesting, signedHttpOrigin);
    }

    public static BootstrapManifest parseAndValidate(
            JsonValue.JsonObject root,
            PublicKey keyA,
            boolean allowLoopbackHttpForTesting
    ) {
        return parseAndValidate(root, keyA, allowLoopbackHttpForTesting, null);
    }

    public static BootstrapManifest parseAndValidate(
            JsonValue.JsonObject root,
            PublicKey keyA,
            boolean allowLoopbackHttpForTesting,
            SignedHttpOrigin signedHttpOrigin
    ) {
        Objects.requireNonNull(root, "root");
        Objects.requireNonNull(keyA, "keyA");

        int schemaVersion = requireInt(root, "schema_version");
        if (schemaVersion != BootstrapManifest.CURRENT_SCHEMA_VERSION) {
            throw new BootstrapException(
                    BootstrapErrorCode.INVALID_MANIFEST,
                    "Unsupported bootstrap schema_version " + schemaVersion
                            + " (expected " + BootstrapManifest.CURRENT_SCHEMA_VERSION + ")"
            );
        }

        String packName = parsePackName(root);
        Optional<String> packId = parseOptionalIdentifier(root, "pack_id");
        Optional<String> keyId = parseOptionalIdentifier(root, "key_id");
        boolean declaredAllowSignedHttp = parseOptionalBoolean(root, "allow_signed_http", false);
        boolean allowOfflineFallback = parseOptionalBoolean(root, "allow_offline_fallback", false);
        if (declaredAllowSignedHttp && signedHttpOrigin == null) {
            throw new BootstrapException(
                    BootstrapErrorCode.INSECURE_SCHEME,
                    "HTTPS chiffon:// bootstrap manifest must not set allow_signed_http=true; use explicit chiffon-http://"
            );
        }
        List<String> allowedHosts = parseAllowedHosts(root);
        HostPolicy hostPolicy = new HostPolicy(allowedHosts);

        String releaseUrlRaw = requireNonBlankString(root, "release_url");
        URI releaseUrl = validateHostAllowedUrl("release_url", releaseUrlRaw, hostPolicy, allowLoopbackHttpForTesting, signedHttpOrigin);

        // Red Line 1: mirrors ALWAYS remain strictly HTTPS even under chiffon-http://
        List<MirrorSpec> mirrors = parseMirrors(root, hostPolicy, allowLoopbackHttpForTesting);
        VerifyConfig verify = parseVerifyConfig(root, keyA, allowLoopbackHttpForTesting, signedHttpOrigin);
        Optional<BootstrapManifest.LauncherPointer> launcher = parseLauncherPointer(
                root.get("launcher"), hostPolicy, allowLoopbackHttpForTesting, signedHttpOrigin
        );

        boolean effectiveAllowSignedHttp = signedHttpOrigin != null || declaredAllowSignedHttp;

        return new BootstrapManifest(
                schemaVersion,
                packName,
                keyId,
                releaseUrl,
                mirrors,
                allowedHosts,
                verify,
                packId,
                effectiveAllowSignedHttp,
                allowOfflineFallback,
                launcher
        );
    }

    private static Optional<BootstrapManifest.LauncherPointer> parseLauncherPointer(
            JsonValue val,
            HostPolicy hostPolicy,
            boolean allowLoopbackHttpForTesting,
            SignedHttpOrigin signedHttpOrigin
    ) {
        if (val == null || val instanceof JsonValue.JsonNull) {
            return Optional.empty();
        }
        if (!(val instanceof JsonValue.JsonObject obj)) {
            throw new BootstrapException(BootstrapErrorCode.INVALID_MANIFEST, "'launcher' must be a JSON object");
        }
        String descriptorRaw = requireNonBlankString(obj, "descriptor_url", "launcher.descriptor_url").trim();
        URI descriptorUrl = validateHostAllowedUrl(
                "launcher.descriptor_url",
                descriptorRaw,
                hostPolicy,
                allowLoopbackHttpForTesting,
                signedHttpOrigin
        );

        Optional<GameEndpoint> gameEndpoint = Optional.empty();
        JsonValue epVal = obj.get("game_endpoint");
        if (epVal != null && !(epVal instanceof JsonValue.JsonNull)) {
            if (!(epVal instanceof JsonValue.JsonObject epObj)) {
                throw new BootstrapException(BootstrapErrorCode.INVALID_MANIFEST, "'launcher.game_endpoint' must be an object");
            }
            try {
                gameEndpoint = Optional.of(GameEndpoint.fromJsonObject(epObj, "launcher.game_endpoint"));
            } catch (IllegalArgumentException e) {
                throw new BootstrapException(BootstrapErrorCode.INVALID_MANIFEST, e.getMessage(), e);
            }
        }

        List<String> features = new ArrayList<>();
        JsonValue featVal = obj.get("features");
        if (featVal != null && !(featVal instanceof JsonValue.JsonNull)) {
            if (!(featVal instanceof JsonValue.JsonArray arr)) {
                throw new BootstrapException(BootstrapErrorCode.INVALID_MANIFEST, "'launcher.features' must be an array of strings");
            }
            Set<String> seen = new LinkedHashSet<>();
            for (int i = 0; i < arr.size(); i++) {
                if (!(arr.get(i) instanceof JsonValue.JsonString fs) || fs.value().isBlank()) {
                    throw new BootstrapException(BootstrapErrorCode.INVALID_MANIFEST,
                            "'launcher.features[" + i + "]' must be a non-blank string");
                }
                String norm = fs.value().trim().toLowerCase(Locale.ROOT);
                if (!FEATURE_PATTERN.matcher(norm).matches()) {
                    throw new BootstrapException(BootstrapErrorCode.INVALID_MANIFEST,
                            "'launcher.features[" + i + "]' must match [a-z0-9_-]{1,48}, got '" + norm + "'");
                }
                if (seen.add(norm)) {
                    features.add(norm);
                }
            }
        }

        return Optional.of(new BootstrapManifest.LauncherPointer(descriptorUrl, gameEndpoint, features));
    }

    private static String parsePackName(JsonValue.JsonObject root) {
        String name = requireNonBlankString(root, "pack_name");
        if (name.length() > MAX_PACK_NAME_LENGTH) {
            throw new BootstrapException(
                    BootstrapErrorCode.INVALID_MANIFEST,
                    "'pack_name' exceeds " + MAX_PACK_NAME_LENGTH + " characters"
            );
        }
        for (int i = 0; i < name.length(); i++) {
            char ch = name.charAt(i);
            if (ch < 0x20 || ch == 0x7F) {
                throw new BootstrapException(
                        BootstrapErrorCode.INVALID_MANIFEST,
                        "'pack_name' must not contain control characters"
                );
            }
        }
        return name;
    }

    private static Optional<String> parseOptionalIdentifier(JsonValue.JsonObject root, String fieldName) {
        JsonValue val = root.get(fieldName);
        if (val == null || val instanceof JsonValue.JsonNull) {
            return Optional.empty();
        }
        if (!(val instanceof JsonValue.JsonString s)) {
            throw new BootstrapException(BootstrapErrorCode.INVALID_MANIFEST, "'" + fieldName + "' must be a string");
        }
        String trimmed = s.value().trim();
        if (trimmed.isEmpty()) {
            return Optional.empty();
        }
        if (!KEY_ID_PATTERN.matcher(trimmed).matches()) {
            throw new BootstrapException(
                    BootstrapErrorCode.INVALID_MANIFEST,
                    "'" + fieldName + "' must match [A-Za-z0-9._-]{1,64}"
            );
        }
        return Optional.of(trimmed);
    }

    private static List<String> parseAllowedHosts(JsonValue.JsonObject root) {
        JsonValue val = root.get("allowed_hosts");
        if (val == null || val instanceof JsonValue.JsonNull) {
            throw new BootstrapException(BootstrapErrorCode.INVALID_MANIFEST, "Missing required field 'allowed_hosts'");
        }
        if (!(val instanceof JsonValue.JsonArray arr) || arr.isEmpty()) {
            throw new BootstrapException(
                    BootstrapErrorCode.INVALID_MANIFEST,
                    "'allowed_hosts' must be a non-empty array of hostnames"
            );
        }
        Set<String> hosts = new LinkedHashSet<>();
        for (int i = 0; i < arr.size(); i++) {
            JsonValue elem = arr.get(i);
            if (!(elem instanceof JsonValue.JsonString s)) {
                throw new BootstrapException(
                        BootstrapErrorCode.INVALID_MANIFEST,
                        "'allowed_hosts[" + i + "]' must be a hostname string"
                );
            }
            try {
                hosts.add(HostPolicy.normalizeAndValidateHost(s.value()));
            } catch (IllegalArgumentException e) {
                throw new BootstrapException(
                        BootstrapErrorCode.INVALID_MANIFEST,
                        "Invalid host in 'allowed_hosts[" + i + "]': " + e.getMessage(),
                        e
                );
            }
        }
        return List.copyOf(hosts);
    }

    private static List<MirrorSpec> parseMirrors(
            JsonValue.JsonObject root,
            HostPolicy hostPolicy,
            boolean allowLoopbackHttpForTesting
    ) {
        JsonValue val = root.get("mirrors");
        if (val == null || val instanceof JsonValue.JsonNull) {
            return List.of();
        }
        if (!(val instanceof JsonValue.JsonArray arr)) {
            throw new BootstrapException(BootstrapErrorCode.INVALID_MANIFEST, "'mirrors' must be an array");
        }
        List<MirrorSpec> out = new ArrayList<>(arr.size());
        Set<String> seenIds = new HashSet<>();
        for (int i = 0; i < arr.size(); i++) {
            String field = "mirrors[" + i + "]";
            JsonValue elem = arr.get(i);
            if (elem instanceof JsonValue.JsonString s) {
                URI uri = validateHostAllowedUrl(field, s.value(), hostPolicy, allowLoopbackHttpForTesting);
                String id = "mirror-" + (i + 1);
                if (!seenIds.add(id)) {
                    id = "mirror-" + (i + 1) + "-" + out.size();
                    seenIds.add(id);
                }
                String label = uri.getHost() != null ? uri.getHost() : id;
                out.add(new MirrorSpec(id, label, uri));
            } else if (elem instanceof JsonValue.JsonObject obj) {
                String id = requireNonBlankString(obj, "id", field + ".id").trim();
                if (!seenIds.add(id)) {
                    throw new BootstrapException(
                            BootstrapErrorCode.INVALID_MANIFEST,
                            "Duplicate mirror id '" + id + "'"
                    );
                }
                String label = requireNonBlankString(obj, "label", field + ".label").trim();
                String rawUrl = requireNonBlankString(obj, "base_url", field + ".base_url");
                URI uri = validateHostAllowedUrl(field + ".base_url", rawUrl, hostPolicy, allowLoopbackHttpForTesting);
                out.add(new MirrorSpec(id, label, uri));
            } else {
                throw new BootstrapException(
                        BootstrapErrorCode.INVALID_MANIFEST,
                        "'" + field + "' must be an HTTPS URL string or {id, label, base_url} object"
                );
            }
        }
        return List.copyOf(out);
    }

    private static VerifyConfig parseVerifyConfig(
            JsonValue.JsonObject root,
            PublicKey keyA,
            boolean allowLoopbackHttpForTesting,
            SignedHttpOrigin signedHttpOrigin
    ) {
        boolean verifyRequired = parseOptionalBoolean(root, "verify_required", false);

        URI verifyUrl = null;
        boolean hasVerifyUrl = false;
        JsonValue urlVal = root.get("verify_url");
        if (urlVal != null && !(urlVal instanceof JsonValue.JsonNull)) {
            if (!(urlVal instanceof JsonValue.JsonString s)) {
                throw new BootstrapException(BootstrapErrorCode.INVALID_MANIFEST, "'verify_url' must be a string");
            }
            if (!s.value().isBlank()) {
                hasVerifyUrl = true;
                verifyUrl = validateHttpsOrAllowedHttp("verify_url", s.value().trim(), allowLoopbackHttpForTesting, signedHttpOrigin);
            }
        }

        PublicKey verifyPublicKey = null;
        boolean hasVerifyKey = false;
        JsonValue keyVal = root.get("verify_public_key");
        if (keyVal != null && !(keyVal instanceof JsonValue.JsonNull)) {
            if (!(keyVal instanceof JsonValue.JsonString s)) {
                throw new BootstrapException(BootstrapErrorCode.INVALID_MANIFEST, "'verify_public_key' must be a string");
            }
            if (!s.value().isBlank()) {
                hasVerifyKey = true;
                try {
                    verifyPublicKey = Ed25519Keys.decodePublicKeyAnyFormat(s.value());
                } catch (IllegalArgumentException e) {
                    throw new BootstrapException(
                            BootstrapErrorCode.INVALID_MANIFEST,
                            "Invalid 'verify_public_key': " + e.getMessage(),
                            e
                    );
                }
            }
        }

        if (verifyPublicKey != null && Ed25519Keys.samePublicKey(keyA, verifyPublicKey)) {
            throw new BootstrapException(
                    BootstrapErrorCode.KEY_SEPARATION_VIOLATION,
                    "verify_public_key MUST NOT equal Key A (bootstrap link parameter 'k')"
            );
        }

        if (verifyRequired && (!hasVerifyUrl || !hasVerifyKey)) {
            throw new BootstrapException(
                    BootstrapErrorCode.INVALID_MANIFEST,
                    "'verify_url' and 'verify_public_key' are both required when 'verify_required' is true"
            );
        }
        if (hasVerifyUrl != hasVerifyKey) {
            throw new BootstrapException(
                    BootstrapErrorCode.INVALID_MANIFEST,
                    "'verify_url' and 'verify_public_key' must be configured together"
            );
        }

        if (verifyUrl != null && verifyPublicKey != null) {
            return VerifyConfig.of(verifyUrl, verifyPublicKey, verifyRequired);
        }
        return VerifyConfig.DISABLED;
    }

    private static URI validateHostAllowedUrl(
            String fieldPath,
            String rawUrl,
            HostPolicy hostPolicy,
            boolean allowLoopbackHttpForTesting
    ) {
        return validateHostAllowedUrl(fieldPath, rawUrl, hostPolicy, allowLoopbackHttpForTesting, null);
    }

    private static URI validateHostAllowedUrl(
            String fieldPath,
            String rawUrl,
            HostPolicy hostPolicy,
            boolean allowLoopbackHttpForTesting,
            SignedHttpOrigin signedHttpOrigin
    ) {
        URI uri = validateHttpsOrAllowedHttp(fieldPath, rawUrl, allowLoopbackHttpForTesting, signedHttpOrigin);
        String host = uri.getHost().toLowerCase(Locale.ROOT);
        if (!hostPolicy.isHostAllowed(host)) {
            throw new BootstrapException(
                    BootstrapErrorCode.HOST_POLICY_VIOLATION,
                    "Field '" + fieldPath + "' host '" + host + "' is not in allowed_hosts: " + hostPolicy.allowedHosts()
            );
        }
        return uri;
    }

    private static URI validateHttpsOrAllowedHttp(
            String fieldPath,
            String rawUrl,
            boolean allowLoopbackHttpForTesting,
            SignedHttpOrigin signedHttpOrigin
    ) {
        try {
            if (allowLoopbackHttpForTesting && rawUrl.regionMatches(true, 0, "http://", 0, 7)) {
                URI equiv = HostPolicy.validateHttpsUrl("https://" + rawUrl.substring(7));
                String host = equiv.getHost().toLowerCase(Locale.ROOT);
                if (!"127.0.0.1".equals(host) && !"localhost".equals(host)) {
                    throw new BootstrapException(
                            BootstrapErrorCode.INSECURE_SCHEME,
                            "Field '" + fieldPath + "' must use https://"
                    );
                }
                return URI.create(rawUrl);
            }
            return HostPolicy.validateHttpOrHttpsUrl(rawUrl, signedHttpOrigin);
        } catch (SecurityPolicyException e) {
            BootstrapErrorCode code = e.getErrorCode() == SecurityErrorCode.INSECURE_SCHEME
                    ? BootstrapErrorCode.INSECURE_SCHEME
                    : BootstrapErrorCode.INVALID_MANIFEST;
            throw new BootstrapException(code, "Invalid URL in '" + fieldPath + "': " + e.getMessage(), e);
        }
    }

    private static int requireInt(JsonValue.JsonObject obj, String key) {
        JsonValue val = obj.get(key);
        if (val == null || val instanceof JsonValue.JsonNull) {
            throw new BootstrapException(BootstrapErrorCode.INVALID_MANIFEST, "Missing required integer field '" + key + "'");
        }
        if (!(val instanceof JsonValue.JsonNumber num) || !num.isInteger()) {
            throw new BootstrapException(BootstrapErrorCode.INVALID_MANIFEST, "Field '" + key + "' must be an integer");
        }
        try {
            return num.asIntExact();
        } catch (NumberFormatException e) {
            throw new BootstrapException(BootstrapErrorCode.INVALID_MANIFEST, "Field '" + key + "' out of integer range", e);
        }
    }

    private static String requireNonBlankString(JsonValue.JsonObject obj, String key) {
        return requireNonBlankString(obj, key, key);
    }

    private static String requireNonBlankString(JsonValue.JsonObject obj, String key, String fieldPath) {
        JsonValue val = obj.get(key);
        if (val == null || val instanceof JsonValue.JsonNull) {
            throw new BootstrapException(BootstrapErrorCode.INVALID_MANIFEST, "Missing required string field '" + fieldPath + "'");
        }
        if (!(val instanceof JsonValue.JsonString s) || s.value().isBlank()) {
            throw new BootstrapException(BootstrapErrorCode.INVALID_MANIFEST, "Field '" + fieldPath + "' must be a non-blank string");
        }
        return s.value();
    }

    private static boolean parseOptionalBoolean(JsonValue.JsonObject obj, String key, boolean defaultValue) {
        JsonValue val = obj.get(key);
        if (val == null || val instanceof JsonValue.JsonNull) {
            return defaultValue;
        }
        if (!(val instanceof JsonValue.JsonBoolean b)) {
            throw new BootstrapException(BootstrapErrorCode.INVALID_MANIFEST, "Field '" + key + "' must be a boolean");
        }
        return b.value();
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
