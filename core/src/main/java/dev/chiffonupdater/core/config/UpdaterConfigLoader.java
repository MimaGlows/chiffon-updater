package dev.chiffonupdater.core.config;

import dev.chiffonupdater.core.crypto.Ed25519Keys;
import dev.chiffonupdater.core.crypto.TrustedKey;
import dev.chiffonupdater.core.json.JsonParseException;
import dev.chiffonupdater.core.json.JsonValue;
import dev.chiffonupdater.core.json.StrictJsonParser;
import dev.chiffonupdater.core.security.HostPolicy;
import dev.chiffonupdater.core.security.SecurityErrorCode;
import dev.chiffonupdater.core.security.SecurityPolicyException;
import dev.chiffonupdater.core.security.SignedHttpOrigin;

import java.io.IOException;
import java.net.URI;
import java.nio.file.Files;
import java.nio.file.Path;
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
 * Strict parser and validator for {@code config/chiffon-updater.json} (FR-2.2, FR-2.6, FR-3.12, FR-3.13, A28).
 * Never initiates any network requests.
 */
public final class UpdaterConfigLoader {
    private static final int MAX_PACK_NAME_LENGTH = 128;
    private static final Pattern KEY_ID_PATTERN = Pattern.compile("^[A-Za-z0-9._-]{1,64}$");
    private static final Pattern CHANNEL_PATTERN = Pattern.compile("^[a-z0-9._-]{1,32}$");
    private static final Pattern HEX_COLOR_PATTERN = Pattern.compile("^#[0-9A-Fa-f]{6}$");

    private UpdaterConfigLoader() {
    }

    public static UpdaterConfig load(Path configPath) throws IOException {
        Objects.requireNonNull(configPath, "configPath");
        if (Files.notExists(configPath)) {
            throw new ConfigValidationException(
                    configPath.toString(),
                    ConfigErrorCode.FILE_NOT_FOUND,
                    "Configuration file does not exist: " + configPath
            );
        }
        return parse(Files.readAllBytes(configPath));
    }

    /**
     * Loads {@code chiffon-updater.json} for local CLI pre-publish verification, permitting {@code http://}
     * strictly for loopback hosts ({@code 127.0.0.1} / {@code localhost}) while still enforcing HTTPS for all
     * non-loopback hosts and full {@code allowed_hosts} / key validation.
     *
     * <p><strong>NEVER</strong> call this from the player Mod runtime; the client Mod must always use {@link #load(Path)}.
     */
    public static UpdaterConfig loadAllowingLoopbackHttp(Path configPath) throws IOException {
        Objects.requireNonNull(configPath, "configPath");
        if (Files.notExists(configPath)) {
            throw new ConfigValidationException(
                    configPath.toString(),
                    ConfigErrorCode.FILE_NOT_FOUND,
                    "Configuration file does not exist: " + configPath
            );
        }
        byte[] utf8Bytes = stripUtf8Bom(Files.readAllBytes(configPath));
        JsonValue.JsonObject root;
        try {
            root = StrictJsonParser.parseObject(utf8Bytes);
        } catch (JsonParseException e) {
            throw new ConfigValidationException("$", ConfigErrorCode.SYNTAX_ERROR, e.getMessage(), e);
        }
        return validate(root, true);
    }

    public static UpdaterConfig parse(byte[] utf8Bytes) {
        Objects.requireNonNull(utf8Bytes, "utf8Bytes");
        JsonValue.JsonObject root;
        try {
            root = StrictJsonParser.parseObject(stripUtf8Bom(utf8Bytes));
        } catch (JsonParseException e) {
            throw new ConfigValidationException("$", ConfigErrorCode.SYNTAX_ERROR, e.getMessage(), e);
        }
        return validate(root, false);
    }

    public static UpdaterConfig parse(String jsonText) {
        Objects.requireNonNull(jsonText, "jsonText");
        JsonValue.JsonObject root;
        try {
            root = StrictJsonParser.parseObject(stripCharBom(jsonText));
        } catch (JsonParseException e) {
            throw new ConfigValidationException("$", ConfigErrorCode.SYNTAX_ERROR, e.getMessage(), e);
        }
        return validate(root, false);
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

    private static String stripCharBom(String text) {
        if (!text.isEmpty() && text.charAt(0) == '\uFEFF') {
            return text.substring(1);
        }
        return text;
    }

    private static UpdaterConfig validate(JsonValue.JsonObject root, boolean allowLoopbackHttp) {
        List<FieldViolation> violations = new ArrayList<>();

        int configVersion = validateConfigVersion(root, violations);
        String packName = validatePackName(root, violations);
        Optional<String> packId = validateOptionalPackId(root, violations);
        boolean allowSignedHttp = validateOptionalBoolean(root, "allow_signed_http", false, violations);
        boolean allowOfflineFallback = validateOptionalBoolean(root, "allow_offline_fallback", false, violations);
        List<String> allowedHosts = validateAllowedHosts(root, violations);
        HostPolicy hostPolicy = allowedHosts.isEmpty() ? null : new HostPolicy(allowedHosts);
        URI releaseUrl = validateReleaseUrl(root, hostPolicy, allowLoopbackHttp, allowSignedHttp, violations);
        SignedHttpOrigin boundSignedOrigin = (allowSignedHttp && releaseUrl != null && "http".equalsIgnoreCase(releaseUrl.getScheme()))
                ? SignedHttpOrigin.fromHttpUri(releaseUrl)
                : null;
        List<TrustedKey> trustedKeys = validateTrustedKeys(root, violations);
        // Red Line 1: mirrors ALWAYS remain HTTPS-only even when allow_signed_http = true
        List<MirrorSpec> mirrorSpecs = validateMirrors(root, hostPolicy, allowLoopbackHttp, violations);
        List<URI> mirrors = mirrorSpecs.stream().map(MirrorSpec::baseUrl).toList();
        int concurrency = validateConcurrency(root, violations);
        boolean optionalGroups = validateOptionalBoolean(root, "optional_groups", false, violations);
        ThemeConfig theme = validateTheme(root, violations);
        boolean restartAfterUpdate = validateOptionalBoolean(root, "restart_after_update", true, violations);
        String channel = validateChannel(root, violations);
        VerifyConfig verifyConfig = validateVerifyConfig(root, trustedKeys, allowLoopbackHttp, boundSignedOrigin, violations);
        BackgroundConfig background = validateBackgroundConfig(root, hostPolicy, allowLoopbackHttp, violations);
        BrandingConfig branding = validateBrandingConfig(root, violations);

        if (!violations.isEmpty()) {
            throw new ConfigValidationException(violations);
        }

        return new UpdaterConfig(
                configVersion,
                packName,
                releaseUrl,
                trustedKeys,
                allowedHosts,
                mirrors,
                concurrency,
                optionalGroups,
                theme,
                restartAfterUpdate,
                channel,
                verifyConfig,
                mirrorSpecs,
                background,
                branding,
                packId,
                allowSignedHttp,
                allowOfflineFallback
        );
    }

    private static Optional<String> validateOptionalPackId(JsonValue.JsonObject root, List<FieldViolation> violations) {
        JsonValue val = root.get("pack_id");
        if (val == null || val instanceof JsonValue.JsonNull) {
            return Optional.empty();
        }
        if (!(val instanceof JsonValue.JsonString str)) {
            violations.add(new FieldViolation("pack_id", ConfigErrorCode.INVALID_TYPE, "'pack_id' must be a string"));
            return Optional.empty();
        }
        if (str.value().isBlank()) {
            return Optional.empty();
        }
        String trimmed = str.value().trim();
        if (!KEY_ID_PATTERN.matcher(trimmed).matches()) {
            violations.add(new FieldViolation("pack_id", ConfigErrorCode.INVALID_VALUE, "'pack_id' must match [A-Za-z0-9._-]{1,64}"));
            return Optional.empty();
        }
        return Optional.of(trimmed);
    }

    private static int validateConfigVersion(JsonValue.JsonObject root, List<FieldViolation> violations) {
        JsonValue val = root.get("config_version");
        if (val == null || val instanceof JsonValue.JsonNull) {
            violations.add(new FieldViolation("config_version", ConfigErrorCode.MISSING_FIELD, "Required field 'config_version' is missing"));
            return -1;
        }
        if (!(val instanceof JsonValue.JsonNumber num) || !num.isInteger()) {
            violations.add(new FieldViolation("config_version", ConfigErrorCode.INVALID_TYPE, "'config_version' must be an integer"));
            return -1;
        }
        int version;
        try {
            version = num.asIntExact();
        } catch (NumberFormatException e) {
            violations.add(new FieldViolation("config_version", ConfigErrorCode.INVALID_VALUE, "'config_version' is out of integer range"));
            return -1;
        }
        if (version != UpdaterConfig.CURRENT_CONFIG_VERSION) {
            violations.add(new FieldViolation(
                    "config_version",
                    ConfigErrorCode.UNSUPPORTED_VERSION,
                    "Unsupported config_version " + version + " (expected " + UpdaterConfig.CURRENT_CONFIG_VERSION + ")"
            ));
            return -1;
        }
        return version;
    }

    private static String validatePackName(JsonValue.JsonObject root, List<FieldViolation> violations) {
        JsonValue val = root.get("pack_name");
        if (val == null || val instanceof JsonValue.JsonNull) {
            violations.add(new FieldViolation("pack_name", ConfigErrorCode.MISSING_FIELD, "Required field 'pack_name' is missing"));
            return "";
        }
        if (!(val instanceof JsonValue.JsonString str)) {
            violations.add(new FieldViolation("pack_name", ConfigErrorCode.INVALID_TYPE, "'pack_name' must be a string"));
            return "";
        }
        String text = str.value();
        if (text.isBlank()) {
            violations.add(new FieldViolation("pack_name", ConfigErrorCode.INVALID_VALUE, "'pack_name' must not be blank"));
            return "";
        }
        if (text.length() > MAX_PACK_NAME_LENGTH) {
            violations.add(new FieldViolation("pack_name", ConfigErrorCode.INVALID_VALUE, "'pack_name' exceeds " + MAX_PACK_NAME_LENGTH + " characters"));
            return "";
        }
        for (int i = 0; i < text.length(); i++) {
            char ch = text.charAt(i);
            if (ch < 0x20 || ch == 0x7F) {
                violations.add(new FieldViolation("pack_name", ConfigErrorCode.INVALID_VALUE, "'pack_name' must not contain control characters"));
                return "";
            }
        }
        return text;
    }

    private static List<String> validateAllowedHosts(JsonValue.JsonObject root, List<FieldViolation> violations) {
        JsonValue val = root.get("allowed_hosts");
        if (val == null || val instanceof JsonValue.JsonNull) {
            violations.add(new FieldViolation("allowed_hosts", ConfigErrorCode.MISSING_FIELD, "Required field 'allowed_hosts' is missing"));
            return List.of();
        }
        if (!(val instanceof JsonValue.JsonArray arr)) {
            violations.add(new FieldViolation("allowed_hosts", ConfigErrorCode.INVALID_TYPE, "'allowed_hosts' must be an array of hostnames"));
            return List.of();
        }
        if (arr.isEmpty()) {
            violations.add(new FieldViolation("allowed_hosts", ConfigErrorCode.INVALID_VALUE, "'allowed_hosts' must contain at least one hostname"));
            return List.of();
        }
        Set<String> hosts = new LinkedHashSet<>();
        for (int i = 0; i < arr.size(); i++) {
            String field = "allowed_hosts[" + i + "]";
            JsonValue elem = arr.get(i);
            if (!(elem instanceof JsonValue.JsonString str)) {
                violations.add(new FieldViolation(field, ConfigErrorCode.INVALID_TYPE, "'" + field + "' must be a hostname string"));
                continue;
            }
            try {
                hosts.add(HostPolicy.normalizeAndValidateHost(str.value()));
            } catch (IllegalArgumentException e) {
                violations.add(new FieldViolation(field, ConfigErrorCode.INVALID_VALUE, e.getMessage()));
            }
        }
        return List.copyOf(hosts);
    }

    private static URI validateReleaseUrl(
            JsonValue.JsonObject root,
            HostPolicy hostPolicy,
            boolean allowLoopbackHttp,
            boolean allowSignedHttp,
            List<FieldViolation> violations
    ) {
        JsonValue val = root.get("release_url");
        if (val == null || val instanceof JsonValue.JsonNull) {
            violations.add(new FieldViolation("release_url", ConfigErrorCode.MISSING_FIELD, "Required field 'release_url' is missing"));
            return null;
        }
        if (!(val instanceof JsonValue.JsonString str)) {
            violations.add(new FieldViolation("release_url", ConfigErrorCode.INVALID_TYPE, "'release_url' must be an HTTPS URL string"));
            return null;
        }
        String rawUrl = str.value();
        if (allowSignedHttp && isLoopbackHttpCandidate(rawUrl)) {
            try {
                URI parsed = HostPolicy.validateUrlStructure(rawUrl);
                if (hostPolicy != null) {
                    String host = parsed.getHost().toLowerCase(Locale.ROOT);
                    if (!hostPolicy.isHostAllowed(host)) {
                        throw new SecurityPolicyException(
                                SecurityErrorCode.HOST_NOT_ALLOWED,
                                rawUrl,
                                "Host '" + host + "' is not in allowed_hosts: " + hostPolicy.allowedHosts()
                        );
                    }
                }
                return parsed;
            } catch (SecurityPolicyException e) {
                ConfigErrorCode code = e.getErrorCode() == SecurityErrorCode.HOST_NOT_ALLOWED
                        ? ConfigErrorCode.HOST_NOT_ALLOWED
                        : ConfigErrorCode.INVALID_URL;
                violations.add(new FieldViolation("release_url", code, e.getMessage()));
                return null;
            }
        }
        return validateUrlField("release_url", rawUrl, hostPolicy, true, allowLoopbackHttp, null, violations);
    }

    private static List<TrustedKey> validateTrustedKeys(JsonValue.JsonObject root, List<FieldViolation> violations) {
        JsonValue val = root.get("trusted_keys");
        if (val == null || val instanceof JsonValue.JsonNull) {
            violations.add(new FieldViolation("trusted_keys", ConfigErrorCode.MISSING_FIELD, "Required field 'trusted_keys' is missing"));
            return List.of();
        }
        if (!(val instanceof JsonValue.JsonArray arr)) {
            violations.add(new FieldViolation("trusted_keys", ConfigErrorCode.INVALID_TYPE, "'trusted_keys' must be a non-empty array"));
            return List.of();
        }
        if (arr.isEmpty()) {
            violations.add(new FieldViolation("trusted_keys", ConfigErrorCode.INVALID_VALUE, "'trusted_keys' must contain at least one trusted key"));
            return List.of();
        }

        List<TrustedKey> result = new ArrayList<>();
        Set<String> seenKeyIds = new HashSet<>();
        Set<String> seenFingerprints = new HashSet<>();

        for (int i = 0; i < arr.size(); i++) {
            String prefix = "trusted_keys[" + i + "]";
            JsonValue elem = arr.get(i);
            if (!(elem instanceof JsonValue.JsonObject keyObj)) {
                violations.add(new FieldViolation(prefix, ConfigErrorCode.INVALID_TYPE, "'" + prefix + "' must be an object"));
                continue;
            }

            String keyId = null;
            JsonValue keyIdVal = keyObj.get("key_id");
            if (keyIdVal == null || keyIdVal instanceof JsonValue.JsonNull) {
                violations.add(new FieldViolation(prefix + ".key_id", ConfigErrorCode.MISSING_FIELD, "Required field '" + prefix + ".key_id' is missing"));
            } else if (!(keyIdVal instanceof JsonValue.JsonString keyIdStr)) {
                violations.add(new FieldViolation(prefix + ".key_id", ConfigErrorCode.INVALID_TYPE, "'" + prefix + ".key_id' must be a string"));
            } else if (!KEY_ID_PATTERN.matcher(keyIdStr.value()).matches()) {
                violations.add(new FieldViolation(prefix + ".key_id", ConfigErrorCode.INVALID_VALUE, "'" + prefix + ".key_id' must match [A-Za-z0-9._-]{1,64}"));
            } else if (!seenKeyIds.add(keyIdStr.value())) {
                violations.add(new FieldViolation(prefix + ".key_id", ConfigErrorCode.DUPLICATE_KEY_ID, "Duplicate key_id '" + keyIdStr.value() + "'"));
            } else {
                keyId = keyIdStr.value();
            }

            PublicKey publicKey = null;
            JsonValue pubVal = keyObj.get("public_key");
            if (pubVal == null || pubVal instanceof JsonValue.JsonNull) {
                violations.add(new FieldViolation(prefix + ".public_key", ConfigErrorCode.MISSING_FIELD, "Required field '" + prefix + ".public_key' is missing"));
            } else if (!(pubVal instanceof JsonValue.JsonString pubStr)) {
                violations.add(new FieldViolation(prefix + ".public_key", ConfigErrorCode.INVALID_TYPE, "'" + prefix + ".public_key' must be a Base64 string"));
            } else {
                try {
                    publicKey = Ed25519Keys.decodePublicKeyBase64(pubStr.value());
                    String fp = Ed25519Keys.fingerprint(publicKey);
                    if (!seenFingerprints.add(fp)) {
                        violations.add(new FieldViolation(
                                prefix + ".public_key",
                                ConfigErrorCode.DUPLICATE_PUBLIC_KEY,
                                "Duplicate Ed25519 public key material in trusted_keys"
                        ));
                        publicKey = null;
                    }
                } catch (IllegalArgumentException e) {
                    violations.add(new FieldViolation(prefix + ".public_key", ConfigErrorCode.INVALID_PUBLIC_KEY, e.getMessage()));
                }
            }

            if (keyId != null && publicKey != null) {
                result.add(TrustedKey.of(keyId, publicKey));
            }
        }
        return List.copyOf(result);
    }

    private static List<MirrorSpec> validateMirrors(
            JsonValue.JsonObject root,
            HostPolicy hostPolicy,
            boolean allowLoopbackHttp,
            List<FieldViolation> violations
    ) {
        JsonValue val = root.get("mirrors");
        if (val == null || val instanceof JsonValue.JsonNull) {
            return List.of();
        }
        if (!(val instanceof JsonValue.JsonArray arr)) {
            violations.add(new FieldViolation("mirrors", ConfigErrorCode.INVALID_TYPE, "'mirrors' must be an array of mirror URLs or mirror objects"));
            return List.of();
        }
        List<MirrorSpec> mirrors = new ArrayList<>(arr.size());
        Set<String> seenIds = new HashSet<>();
        for (int i = 0; i < arr.size(); i++) {
            String field = "mirrors[" + i + "]";
            JsonValue elem = arr.get(i);
            if (elem instanceof JsonValue.JsonString str) {
                // P1-5: Enforce allowed_hosts on legacy string URL mirrors at startup
                URI uri = validateUrlField(field, str.value(), hostPolicy, true, allowLoopbackHttp, violations);
                if (uri != null) {
                    String id = "mirror-" + (i + 1);
                    String label = uri.getHost() != null ? uri.getHost() : id;
                    seenIds.add(id);
                    mirrors.add(new MirrorSpec(id, label, uri));
                }
            } else if (elem instanceof JsonValue.JsonObject obj) {
                String id = null;
                JsonValue idVal = obj.get("id");
                if (idVal == null || idVal instanceof JsonValue.JsonNull) {
                    violations.add(new FieldViolation(field + ".id", ConfigErrorCode.MISSING_FIELD, "Required field '" + field + ".id' is missing"));
                } else if (!(idVal instanceof JsonValue.JsonString idStr) || idStr.value().isBlank()) {
                    violations.add(new FieldViolation(field + ".id", ConfigErrorCode.INVALID_VALUE, "'" + field + ".id' must be a non-blank string"));
                } else if (!seenIds.add(idStr.value().trim())) {
                    violations.add(new FieldViolation(field + ".id", ConfigErrorCode.INVALID_VALUE, "Duplicate mirror id '" + idStr.value().trim() + "'"));
                } else {
                    id = idStr.value().trim();
                }

                String label = null;
                JsonValue labelVal = obj.get("label");
                if (labelVal == null || labelVal instanceof JsonValue.JsonNull) {
                    violations.add(new FieldViolation(field + ".label", ConfigErrorCode.MISSING_FIELD, "Required field '" + field + ".label' is missing"));
                } else if (!(labelVal instanceof JsonValue.JsonString labelStr) || labelStr.value().isBlank()) {
                    violations.add(new FieldViolation(field + ".label", ConfigErrorCode.INVALID_VALUE, "'" + field + ".label' must be a non-blank string"));
                } else {
                    label = labelStr.value().trim();
                }

                URI baseUrl = null;
                JsonValue urlVal = obj.get("base_url");
                if (urlVal == null || urlVal instanceof JsonValue.JsonNull) {
                    violations.add(new FieldViolation(field + ".base_url", ConfigErrorCode.MISSING_FIELD, "Required field '" + field + ".base_url' is missing"));
                } else if (!(urlVal instanceof JsonValue.JsonString urlStr)) {
                    violations.add(new FieldViolation(field + ".base_url", ConfigErrorCode.INVALID_TYPE, "'" + field + ".base_url' must be an HTTPS URL string"));
                } else {
                    // P1-5: Enforce allowed_hosts on structured mirror base_url at startup
                    baseUrl = validateUrlField(field + ".base_url", urlStr.value(), hostPolicy, true, allowLoopbackHttp, violations);
                }

                if (id != null && label != null && baseUrl != null) {
                    mirrors.add(new MirrorSpec(id, label, baseUrl));
                }
            } else {
                violations.add(new FieldViolation(field, ConfigErrorCode.INVALID_TYPE, "'" + field + "' must be an HTTPS URL string or {id, label, base_url} object"));
            }
        }
        return List.copyOf(mirrors);
    }

    private static int validateConcurrency(JsonValue.JsonObject root, List<FieldViolation> violations) {
        JsonValue val = root.get("concurrency");
        if (val == null || val instanceof JsonValue.JsonNull) {
            return UpdaterConfig.DEFAULT_CONCURRENCY;
        }
        if (!(val instanceof JsonValue.JsonNumber num) || !num.isInteger()) {
            violations.add(new FieldViolation("concurrency", ConfigErrorCode.INVALID_TYPE, "'concurrency' must be an integer between 1 and 8"));
            return UpdaterConfig.DEFAULT_CONCURRENCY;
        }
        try {
            int c = num.asIntExact();
            if (c < UpdaterConfig.MIN_CONCURRENCY || c > UpdaterConfig.MAX_CONCURRENCY) {
                violations.add(new FieldViolation(
                        "concurrency",
                        ConfigErrorCode.INVALID_VALUE,
                        "'concurrency' must be in range [" + UpdaterConfig.MIN_CONCURRENCY + ", " + UpdaterConfig.MAX_CONCURRENCY + "], got " + c
                ));
                return UpdaterConfig.DEFAULT_CONCURRENCY;
            }
            return c;
        } catch (NumberFormatException e) {
            violations.add(new FieldViolation("concurrency", ConfigErrorCode.INVALID_VALUE, "'concurrency' is out of range"));
            return UpdaterConfig.DEFAULT_CONCURRENCY;
        }
    }

    private static ThemeConfig validateTheme(JsonValue.JsonObject root, List<FieldViolation> violations) {
        JsonValue val = root.get("theme");
        if (val == null || val instanceof JsonValue.JsonNull) {
            return ThemeConfig.DEFAULT;
        }
        if (!(val instanceof JsonValue.JsonObject obj)) {
            violations.add(new FieldViolation("theme", ConfigErrorCode.INVALID_TYPE, "'theme' must be an object"));
            return ThemeConfig.DEFAULT;
        }
        JsonValue accentVal = obj.get("accent");
        if (accentVal == null || accentVal instanceof JsonValue.JsonNull) {
            return ThemeConfig.DEFAULT;
        }
        if (!(accentVal instanceof JsonValue.JsonString str)) {
            violations.add(new FieldViolation("theme.accent", ConfigErrorCode.INVALID_TYPE, "'theme.accent' must be a #RRGGBB hex color string"));
            return ThemeConfig.DEFAULT;
        }
        if (!HEX_COLOR_PATTERN.matcher(str.value()).matches()) {
            violations.add(new FieldViolation("theme.accent", ConfigErrorCode.INVALID_VALUE, "'theme.accent' must match #RRGGBB, got '" + str.value() + "'"));
            return ThemeConfig.DEFAULT;
        }
        return new ThemeConfig(str.value().toUpperCase(Locale.ROOT));
    }

    private static String validateChannel(JsonValue.JsonObject root, List<FieldViolation> violations) {
        JsonValue val = root.get("channel");
        if (val == null || val instanceof JsonValue.JsonNull) {
            return UpdaterConfig.DEFAULT_CHANNEL;
        }
        if (!(val instanceof JsonValue.JsonString str)) {
            violations.add(new FieldViolation("channel", ConfigErrorCode.INVALID_TYPE, "'channel' must be a string"));
            return UpdaterConfig.DEFAULT_CHANNEL;
        }
        if (!CHANNEL_PATTERN.matcher(str.value()).matches()) {
            violations.add(new FieldViolation("channel", ConfigErrorCode.INVALID_VALUE, "'channel' must match [a-z0-9._-]{1,32}"));
            return UpdaterConfig.DEFAULT_CHANNEL;
        }
        return str.value();
    }

    private static VerifyConfig validateVerifyConfig(
            JsonValue.JsonObject root,
            List<TrustedKey> trustedKeys,
            boolean allowLoopbackHttp,
            SignedHttpOrigin boundSignedOrigin,
            List<FieldViolation> violations
    ) {
        boolean verifyRequired = validateOptionalBoolean(root, "verify_required", false, violations);

        boolean hasVerifyUrlField = false;
        URI verifyUrl = null;
        JsonValue urlVal = root.get("verify_url");
        if (urlVal != null && !(urlVal instanceof JsonValue.JsonNull)) {
            if (!(urlVal instanceof JsonValue.JsonString str)) {
                hasVerifyUrlField = true;
                violations.add(new FieldViolation("verify_url", ConfigErrorCode.INVALID_TYPE, "'verify_url' must be an HTTPS URL string"));
            } else if (!str.value().isBlank()) {
                hasVerifyUrlField = true;
                // Per spec §12.1, verify_url is an explicitly configured handshake endpoint: HTTPS required,
                // OR cleartext HTTP strictly matching the exact bound primary SignedHttpOrigin (Red Line 1).
                verifyUrl = validateUrlField("verify_url", str.value(), null, false, allowLoopbackHttp, boundSignedOrigin, violations);
            }
        }

        boolean hasVerifyKeyField = false;
        List<PublicKey> verifyPublicKeys = new ArrayList<>();
        Set<String> seenVerifyFps = new LinkedHashSet<>();

        JsonValue keyVal = root.get("verify_public_key");
        if (keyVal != null && !(keyVal instanceof JsonValue.JsonNull)) {
            if (!(keyVal instanceof JsonValue.JsonString str)) {
                hasVerifyKeyField = true;
                violations.add(new FieldViolation("verify_public_key", ConfigErrorCode.INVALID_TYPE, "'verify_public_key' must be a Base64 Ed25519 public key string"));
            } else if (!str.value().isBlank()) {
                hasVerifyKeyField = true;
                try {
                    PublicKey decoded = Ed25519Keys.decodePublicKeyBase64(str.value());
                    if (seenVerifyFps.add(Ed25519Keys.fingerprint(decoded))) {
                        verifyPublicKeys.add(decoded);
                    }
                } catch (IllegalArgumentException e) {
                    violations.add(new FieldViolation("verify_public_key", ConfigErrorCode.INVALID_PUBLIC_KEY, e.getMessage()));
                }
            }
        }

        // F-01: Optional verify_public_keys array (up to 2 Key B public keys for zero-downtime rotation)
        JsonValue keysArrVal = root.get("verify_public_keys");
        if (keysArrVal != null && !(keysArrVal instanceof JsonValue.JsonNull)) {
            hasVerifyKeyField = true;
            if (!(keysArrVal instanceof JsonValue.JsonArray arr)) {
                violations.add(new FieldViolation("verify_public_keys", ConfigErrorCode.INVALID_TYPE,
                        "'verify_public_keys' must be an array of Base64 Ed25519 public keys"));
            } else if (arr.isEmpty()) {
                violations.add(new FieldViolation("verify_public_keys", ConfigErrorCode.INVALID_VALUE,
                        "'verify_public_keys' must not be empty when specified"));
            } else {
                for (int i = 0; i < arr.size(); i++) {
                    String field = "verify_public_keys[" + i + "]";
                    if (!(arr.get(i) instanceof JsonValue.JsonString s) || s.value().isBlank()) {
                        violations.add(new FieldViolation(field, ConfigErrorCode.INVALID_TYPE, "'" + field + "' must be a non-blank Base64 string"));
                        continue;
                    }
                    try {
                        PublicKey decoded = Ed25519Keys.decodePublicKeyBase64(s.value());
                        if (seenVerifyFps.add(Ed25519Keys.fingerprint(decoded))) {
                            verifyPublicKeys.add(decoded);
                        }
                    } catch (IllegalArgumentException e) {
                        violations.add(new FieldViolation(field, ConfigErrorCode.INVALID_PUBLIC_KEY, e.getMessage()));
                    }
                }
                if (verifyPublicKeys.size() > VerifyConfig.MAX_VERIFY_PUBLIC_KEYS) {
                    violations.add(new FieldViolation("verify_public_keys", ConfigErrorCode.INVALID_VALUE,
                            "At most " + VerifyConfig.MAX_VERIFY_PUBLIC_KEYS + " Key B public keys may be configured"));
                }
            }
        }

        // FR-3.13 / A28: Every Key B public key MUST NOT match ANY release public key in trusted_keys
        for (PublicKey verifyKey : verifyPublicKeys) {
            for (TrustedKey releaseKey : trustedKeys) {
                if (Ed25519Keys.samePublicKey(releaseKey.publicKey(), verifyKey)) {
                    violations.add(new FieldViolation(
                            "verify_public_key",
                            ConfigErrorCode.DUPLICATE_RELEASE_AND_VERIFY_KEY,
                            "verify_public_key must not equal any release public key in trusted_keys (collides with key_id '"
                                    + releaseKey.keyId() + "')"
                    ));
                    break;
                }
            }
        }

        if (verifyRequired) {
            if (!hasVerifyUrlField) {
                violations.add(new FieldViolation(
                        "verify_url",
                        ConfigErrorCode.INCOMPLETE_VERIFY_CONFIG,
                        "'verify_url' is required when 'verify_required' is true"
                ));
            }
            if (!hasVerifyKeyField) {
                violations.add(new FieldViolation(
                        "verify_public_key",
                        ConfigErrorCode.INCOMPLETE_VERIFY_CONFIG,
                        "'verify_public_key' is required when 'verify_required' is true"
                ));
            }
        } else if (hasVerifyUrlField && !hasVerifyKeyField) {
            violations.add(new FieldViolation(
                    "verify_public_key",
                    ConfigErrorCode.INCOMPLETE_VERIFY_CONFIG,
                    "'verify_public_key' must be configured whenever 'verify_url' is set"
            ));
        } else if (hasVerifyKeyField && !hasVerifyUrlField) {
            violations.add(new FieldViolation(
                    "verify_url",
                    ConfigErrorCode.INCOMPLETE_VERIFY_CONFIG,
                    "'verify_url' must be configured whenever 'verify_public_key' is set"
            ));
        }

        if (verifyUrl != null && !verifyPublicKeys.isEmpty()
                && verifyPublicKeys.size() <= VerifyConfig.MAX_VERIFY_PUBLIC_KEYS) {
            return VerifyConfig.ofKeys(verifyUrl, verifyPublicKeys, verifyRequired);
        }
        return VerifyConfig.DISABLED;
    }

    private static boolean validateOptionalBoolean(
            JsonValue.JsonObject root,
            String field,
            boolean defaultValue,
            List<FieldViolation> violations
    ) {
        JsonValue val = root.get(field);
        if (val == null || val instanceof JsonValue.JsonNull) {
            return defaultValue;
        }
        if (val instanceof JsonValue.JsonBoolean bool) {
            return bool.value();
        }
        violations.add(new FieldViolation(field, ConfigErrorCode.INVALID_TYPE, "'" + field + "' must be a boolean"));
        return defaultValue;
    }

    private static URI validateUrlField(
            String field,
            String rawUrl,
            HostPolicy hostPolicy,
            boolean requireAllowedHost,
            boolean allowLoopbackHttp,
            List<FieldViolation> violations
    ) {
        return validateUrlField(field, rawUrl, hostPolicy, requireAllowedHost, allowLoopbackHttp, null, violations);
    }

    private static URI validateUrlField(
            String field,
            String rawUrl,
            HostPolicy hostPolicy,
            boolean requireAllowedHost,
            boolean allowLoopbackHttp,
            SignedHttpOrigin boundSignedOrigin,
            List<FieldViolation> violations
    ) {
        try {
            // P1-03: Respect boundSignedOrigin before applying loopback-only HTTP shortcut so CLI
            // verify --config / sync-server --config can load signed-HTTP LAN/FRP configs cleanly.
            if (boundSignedOrigin != null && isLoopbackHttpCandidate(rawUrl)) {
                URI candidate = HostPolicy.validateUrlStructure(rawUrl);
                if (boundSignedOrigin.matchesHttpUri(candidate)) {
                    if (requireAllowedHost && hostPolicy != null) {
                        return hostPolicy.validateAllowedUrl(rawUrl, boundSignedOrigin);
                    }
                    return HostPolicy.validateHttpOrHttpsUrl(rawUrl, boundSignedOrigin);
                }
            }
            if (allowLoopbackHttp && isLoopbackHttpCandidate(rawUrl)) {
                URI uri = validateLoopbackHttpUrl(rawUrl);
                if (requireAllowedHost && hostPolicy != null) {
                    String host = uri.getHost().toLowerCase(Locale.ROOT);
                    if (!hostPolicy.isHostAllowed(host)) {
                        throw new SecurityPolicyException(
                                SecurityErrorCode.HOST_NOT_ALLOWED,
                                rawUrl,
                                "Host '" + host + "' is not in allowed_hosts: " + hostPolicy.allowedHosts()
                        );
                    }
                }
                return uri;
            }
            if (requireAllowedHost && hostPolicy != null) {
                return hostPolicy.validateAllowedUrl(rawUrl, boundSignedOrigin);
            }
            return HostPolicy.validateHttpOrHttpsUrl(rawUrl, boundSignedOrigin);
        } catch (SecurityPolicyException e) {
            ConfigErrorCode code = e.getErrorCode() == SecurityErrorCode.HOST_NOT_ALLOWED
                    ? ConfigErrorCode.HOST_NOT_ALLOWED
                    : ConfigErrorCode.INVALID_URL;
            violations.add(new FieldViolation(field, code, e.getMessage()));
            return null;
        }
    }

    private static boolean isLoopbackHttpCandidate(String rawUrl) {
        return rawUrl != null && rawUrl.regionMatches(true, 0, "http://", 0, 7);
    }

    private static URI validateLoopbackHttpUrl(String rawUrl) {
        // Validate structure via HostPolicy by temporarily swapping scheme to https://,
        // then verify the host is strictly loopback (127.0.0.1 or localhost).
        URI httpsEquivalent = HostPolicy.validateHttpsUrl("https://" + rawUrl.substring(7));
        String host = httpsEquivalent.getHost().toLowerCase(Locale.ROOT);
        if (!"127.0.0.1".equals(host) && !"localhost".equals(host)) {
            throw new SecurityPolicyException(
                    SecurityErrorCode.INSECURE_SCHEME,
                    rawUrl,
                    "Only HTTPS URLs are permitted for non-loopback hosts, got scheme 'http'"
            );
        }
        return URI.create(rawUrl);
    }

    private static BackgroundConfig validateBackgroundConfig(
            JsonValue.JsonObject root,
            HostPolicy hostPolicy,
            boolean allowLoopbackHttp,
            List<FieldViolation> violations
    ) {
        JsonValue val = root.get("background");
        if (val == null || val instanceof JsonValue.JsonNull) {
            return BackgroundConfig.EMPTY;
        }
        if (!(val instanceof JsonValue.JsonObject bgObj)) {
            violations.add(new FieldViolation("background", ConfigErrorCode.INVALID_TYPE, "'background' must be a JSON object"));
            return BackgroundConfig.EMPTY;
        }

        Optional<BackgroundConfig.PrimaryMcefConfig> primary = Optional.empty();
        JsonValue primaryVal = bgObj.get("primary");
        if (primaryVal != null && !(primaryVal instanceof JsonValue.JsonNull)) {
            if (!(primaryVal instanceof JsonValue.JsonObject pObj)) {
                violations.add(new FieldViolation("background.primary", ConfigErrorCode.INVALID_TYPE, "'background.primary' must be a JSON object"));
            } else {
                String type = null;
                if (pObj.get("type") instanceof JsonValue.JsonString ts) {
                    type = ts.value().trim().toLowerCase(Locale.ROOT);
                } else {
                    violations.add(new FieldViolation("background.primary.type", ConfigErrorCode.MISSING_FIELD, "Required string 'background.primary.type' is missing"));
                }
                if (type != null && !BackgroundConfig.PrimaryMcefConfig.TYPE_MCEF.equals(type)) {
                    violations.add(new FieldViolation("background.primary.type", ConfigErrorCode.INVALID_VALUE,
                            "Unsupported 'background.primary.type': '" + type + "' (expected 'mcef')"));
                }

                BackgroundConfig.McefMode mode = null;
                if (pObj.get("mode") instanceof JsonValue.JsonString ms) {
                    try {
                        mode = BackgroundConfig.McefMode.fromJson(ms.value());
                    } catch (IllegalArgumentException e) {
                        violations.add(new FieldViolation("background.primary.mode", ConfigErrorCode.INVALID_VALUE, e.getMessage()));
                    }
                } else {
                    violations.add(new FieldViolation("background.primary.mode", ConfigErrorCode.MISSING_FIELD, "Required string 'background.primary.mode' is missing"));
                }

                boolean muted = validateOptionalBoolean(pObj, "muted", BackgroundConfig.PrimaryMcefConfig.DEFAULT_MUTED, violations);
                int fpsLimit = BackgroundConfig.PrimaryMcefConfig.DEFAULT_FPS_LIMIT;
                JsonValue fpsVal = pObj.get("fps_limit");
                if (fpsVal != null && !(fpsVal instanceof JsonValue.JsonNull)) {
                    if (fpsVal instanceof JsonValue.JsonNumber fn && fn.isInteger()) {
                        try {
                            int parsed = fn.asIntExact();
                            if (parsed < BackgroundConfig.PrimaryMcefConfig.MIN_FPS_LIMIT
                                    || parsed > BackgroundConfig.PrimaryMcefConfig.MAX_FPS_LIMIT) {
                                violations.add(new FieldViolation("background.primary.fps_limit", ConfigErrorCode.INVALID_VALUE,
                                        "'background.primary.fps_limit' must be between 5 and 60, got " + parsed));
                            } else {
                                fpsLimit = parsed;
                            }
                        } catch (NumberFormatException e) {
                            violations.add(new FieldViolation("background.primary.fps_limit", ConfigErrorCode.INVALID_VALUE, "'background.primary.fps_limit' out of range"));
                        }
                    } else {
                        violations.add(new FieldViolation("background.primary.fps_limit", ConfigErrorCode.INVALID_TYPE, "'background.primary.fps_limit' must be an integer"));
                    }
                }

                String entry = null;
                URI remoteUrl = null;
                if (mode == BackgroundConfig.McefMode.LOCAL_HTML) {
                    if (pObj.get("entry") instanceof JsonValue.JsonString es) {
                        try {
                            entry = BackgroundConfig.validateLocalAssetRelativePath(es.value(), "background.primary.entry");
                        } catch (IllegalArgumentException e) {
                            violations.add(new FieldViolation("background.primary.entry", ConfigErrorCode.INVALID_VALUE, e.getMessage()));
                        }
                    } else {
                        violations.add(new FieldViolation("background.primary.entry", ConfigErrorCode.MISSING_FIELD,
                                "'background.primary.entry' is required when mode='local_html'"));
                    }
                } else if (mode == BackgroundConfig.McefMode.REMOTE_URL) {
                    if (pObj.get("remote_url") instanceof JsonValue.JsonString rs && !rs.value().isBlank()) {
                        remoteUrl = validateUrlField("background.primary.remote_url", rs.value().trim(), hostPolicy, true, allowLoopbackHttp, violations);
                    } else {
                        violations.add(new FieldViolation("background.primary.remote_url", ConfigErrorCode.MISSING_FIELD,
                                "'background.primary.remote_url' is required when mode='remote_url'"));
                    }
                }

                if (BackgroundConfig.PrimaryMcefConfig.TYPE_MCEF.equals(type) && mode != null
                        && ((mode == BackgroundConfig.McefMode.LOCAL_HTML && entry != null)
                        || (mode == BackgroundConfig.McefMode.REMOTE_URL && remoteUrl != null))) {
                    primary = Optional.of(new BackgroundConfig.PrimaryMcefConfig(type, mode, entry, remoteUrl, muted, fpsLimit));
                }
            }
        }

        Optional<BackgroundConfig.FallbackSlideshowConfig> fallback = Optional.empty();
        JsonValue fbVal = bgObj.get("fallback");
        if (fbVal != null && !(fbVal instanceof JsonValue.JsonNull)) {
            if (!(fbVal instanceof JsonValue.JsonObject fObj)) {
                violations.add(new FieldViolation("background.fallback", ConfigErrorCode.INVALID_TYPE, "'background.fallback' must be a JSON object"));
            } else {
                String type = BackgroundConfig.FallbackSlideshowConfig.TYPE_SLIDESHOW;
                if (fObj.get("type") != null && !(fObj.get("type") instanceof JsonValue.JsonNull)) {
                    if (fObj.get("type") instanceof JsonValue.JsonString ts) {
                        type = ts.value().trim().toLowerCase(Locale.ROOT);
                        if (!BackgroundConfig.FallbackSlideshowConfig.TYPE_SLIDESHOW.equals(type)) {
                            violations.add(new FieldViolation("background.fallback.type", ConfigErrorCode.INVALID_VALUE,
                                    "Unsupported 'background.fallback.type': '" + type + "' (expected 'slideshow')"));
                        }
                    } else {
                        violations.add(new FieldViolation("background.fallback.type", ConfigErrorCode.INVALID_TYPE, "'background.fallback.type' must be a string"));
                    }
                }

                List<String> images = new ArrayList<>();
                JsonValue imgsVal = fObj.get("images");
                if (imgsVal != null && !(imgsVal instanceof JsonValue.JsonNull)) {
                    if (!(imgsVal instanceof JsonValue.JsonArray arr)) {
                        violations.add(new FieldViolation("background.fallback.images", ConfigErrorCode.INVALID_TYPE, "'background.fallback.images' must be an array of paths"));
                    } else {
                        for (int i = 0; i < arr.size(); i++) {
                            String field = "background.fallback.images[" + i + "]";
                            if (arr.get(i) instanceof JsonValue.JsonString s) {
                                try {
                                    images.add(BackgroundConfig.validateLocalAssetRelativePath(s.value(), field));
                                } catch (IllegalArgumentException e) {
                                    violations.add(new FieldViolation(field, ConfigErrorCode.INVALID_VALUE, e.getMessage()));
                                }
                            } else {
                                violations.add(new FieldViolation(field, ConfigErrorCode.INVALID_TYPE, "'" + field + "' must be a string"));
                            }
                        }
                    }
                }

                int intervalSec = BackgroundConfig.FallbackSlideshowConfig.DEFAULT_INTERVAL_SECONDS;
                JsonValue ivVal = fObj.get("interval_seconds");
                if (ivVal != null && !(ivVal instanceof JsonValue.JsonNull)) {
                    if (ivVal instanceof JsonValue.JsonNumber n && n.isInteger()) {
                        try {
                            int parsed = n.asIntExact();
                            if (parsed < BackgroundConfig.FallbackSlideshowConfig.MIN_INTERVAL_SECONDS
                                    || parsed > BackgroundConfig.FallbackSlideshowConfig.MAX_INTERVAL_SECONDS) {
                                violations.add(new FieldViolation("background.fallback.interval_seconds", ConfigErrorCode.INVALID_VALUE,
                                        "'background.fallback.interval_seconds' must be between 2 and 300, got " + parsed));
                            } else {
                                intervalSec = parsed;
                            }
                        } catch (NumberFormatException e) {
                            violations.add(new FieldViolation("background.fallback.interval_seconds", ConfigErrorCode.INVALID_VALUE, "'background.fallback.interval_seconds' out of range"));
                        }
                    } else {
                        violations.add(new FieldViolation("background.fallback.interval_seconds", ConfigErrorCode.INVALID_TYPE, "'background.fallback.interval_seconds' must be an integer"));
                    }
                }

                int fadeMs = BackgroundConfig.FallbackSlideshowConfig.DEFAULT_FADE_MS;
                JsonValue fmVal = fObj.get("fade_ms");
                if (fmVal != null && !(fmVal instanceof JsonValue.JsonNull)) {
                    if (fmVal instanceof JsonValue.JsonNumber n && n.isInteger()) {
                        try {
                            int parsed = n.asIntExact();
                            if (parsed < BackgroundConfig.FallbackSlideshowConfig.MIN_FADE_MS
                                    || parsed > BackgroundConfig.FallbackSlideshowConfig.MAX_FADE_MS) {
                                violations.add(new FieldViolation("background.fallback.fade_ms", ConfigErrorCode.INVALID_VALUE,
                                        "'background.fallback.fade_ms' must be between 0 and 5000, got " + parsed));
                            } else {
                                fadeMs = parsed;
                            }
                        } catch (NumberFormatException e) {
                            violations.add(new FieldViolation("background.fallback.fade_ms", ConfigErrorCode.INVALID_VALUE, "'background.fallback.fade_ms' out of range"));
                        }
                    } else {
                        violations.add(new FieldViolation("background.fallback.fade_ms", ConfigErrorCode.INVALID_TYPE, "'background.fallback.fade_ms' must be an integer"));
                    }
                }

                if (BackgroundConfig.FallbackSlideshowConfig.TYPE_SLIDESHOW.equals(type)) {
                    fallback = Optional.of(new BackgroundConfig.FallbackSlideshowConfig(type, images, intervalSec, fadeMs));
                }
            }
        }

        return new BackgroundConfig(primary, fallback);
    }

    private static BrandingConfig validateBrandingConfig(
            JsonValue.JsonObject root,
            List<FieldViolation> violations
    ) {
        JsonValue val = root.get("branding");
        if (val == null || val instanceof JsonValue.JsonNull) {
            return BrandingConfig.EMPTY;
        }
        if (!(val instanceof JsonValue.JsonObject obj)) {
            violations.add(new FieldViolation("branding", ConfigErrorCode.INVALID_TYPE, "'branding' must be a JSON object"));
            return BrandingConfig.EMPTY;
        }

        Optional<String> icon = Optional.empty();
        JsonValue iconVal = obj.get("icon");
        if (iconVal != null && !(iconVal instanceof JsonValue.JsonNull)) {
            if (iconVal instanceof JsonValue.JsonString s) {
                try {
                    icon = Optional.of(BackgroundConfig.validateLocalAssetRelativePath(s.value(), "branding.icon"));
                } catch (IllegalArgumentException e) {
                    violations.add(new FieldViolation("branding.icon", ConfigErrorCode.INVALID_VALUE, e.getMessage()));
                }
            } else {
                violations.add(new FieldViolation("branding.icon", ConfigErrorCode.INVALID_TYPE, "'branding.icon' must be a string"));
            }
        }

        Optional<String> logo = Optional.empty();
        JsonValue logoVal = obj.get("logo");
        if (logoVal != null && !(logoVal instanceof JsonValue.JsonNull)) {
            if (logoVal instanceof JsonValue.JsonString s) {
                try {
                    logo = Optional.of(BackgroundConfig.validateLocalAssetRelativePath(s.value(), "branding.logo"));
                } catch (IllegalArgumentException e) {
                    violations.add(new FieldViolation("branding.logo", ConfigErrorCode.INVALID_VALUE, e.getMessage()));
                }
            } else {
                violations.add(new FieldViolation("branding.logo", ConfigErrorCode.INVALID_TYPE, "'branding.logo' must be a string"));
            }
        }

        return new BrandingConfig(icon, logo);
    }
}
