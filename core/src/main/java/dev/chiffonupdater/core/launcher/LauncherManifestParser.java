package dev.chiffonupdater.core.launcher;

import dev.chiffonupdater.core.bootstrap.BootstrapException;
import dev.chiffonupdater.core.bootstrap.SsrfGuard;
import dev.chiffonupdater.core.download.UrlValidator;
import dev.chiffonupdater.core.env.EnvironmentSpec;
import dev.chiffonupdater.core.env.EnvironmentVersion;
import dev.chiffonupdater.core.env.LoaderSpec;
import dev.chiffonupdater.core.json.JsonValue;
import dev.chiffonupdater.core.manifest.SignatureChainException;
import dev.chiffonupdater.core.mod.ModLoaderType;
import dev.chiffonupdater.core.security.HostPolicy;
import dev.chiffonupdater.core.security.SecurityPolicyException;

import java.net.URI;
import java.util.ArrayList;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Objects;
import java.util.Optional;
import java.util.OptionalInt;
import java.util.Set;
import java.util.regex.Pattern;

/**
 * Strict parser and URL/SSRF validator for Key A verified {@code chiffon-launcher.json} (L0 Schema v1).
 *
 * <p>Security boundaries:
 * <ul>
 *   <li>All resource, profile, and status URLs pass {@link UrlValidator} (enforcing primary
 *       {@code SignedHttpOrigin} under {@code chiffon-http://} and strict {@code https://} elsewhere).</li>
 *   <li>All clickable outbound external links ({@code links[].url}, {@code banners[].link_url})
 *       MUST strictly use {@code https://} and pass {@link SsrfGuard} when DNS validation is enabled.</li>
 * </ul>
 */
public final class LauncherManifestParser {
    private static final Pattern ID_PATTERN = Pattern.compile("^[A-Za-z0-9._-]{1,64}$");
    private static final Pattern CHANNEL_PATTERN = Pattern.compile("^[a-z0-9._-]{1,32}$");
    private static final Pattern HEX_COLOR_PATTERN = Pattern.compile("^#[0-9A-Fa-f]{6}$");
    private static final int MAX_LINKS = 16;
    private static final int MAX_BANNERS = 16;
    private static final int MAX_PROFILES = 32;

    private LauncherManifestParser() {
    }

    public static LauncherManifest parse(JsonValue.JsonObject root, HostPolicy hostPolicy) {
        return parse(root, UrlValidator.fromHostPolicy(Objects.requireNonNull(hostPolicy, "hostPolicy")), false);
    }

    public static LauncherManifest parse(JsonValue.JsonObject root, UrlValidator urlValidator) {
        return parse(root, urlValidator, false);
    }

    public static LauncherManifest parse(
            JsonValue.JsonObject root,
            UrlValidator urlValidator,
            boolean enforceSsrfOnExternalLinks
    ) {
        java.util.Objects.requireNonNull(root, "root");
        java.util.Objects.requireNonNull(urlValidator, "urlValidator");

        int schemaVersion = requireInt(root, "schema_version");
        if (schemaVersion != LauncherManifest.CURRENT_SCHEMA_VERSION) {
            throw manifestError("Unsupported chiffon-launcher.json schema_version " + schemaVersion
                    + " (expected " + LauncherManifest.CURRENT_SCHEMA_VERSION + ")");
        }

        String keyId = requireIdentifier(root, "key_id");
        String serverId = requireIdentifier(root, "server_id");
        String displayName = requireBoundedString(root, "display_name", 128);
        String tagline = optBoundedString(root, "tagline", 240);
        String description = optBoundedString(root, "description", 4096);

        Optional<URI> iconUrl = parseOptionalManagedUrl(root, "icon_url", urlValidator);
        Optional<URI> bannerUrl = parseOptionalManagedUrl(root, "banner_url", urlValidator);

        String accentColor = LauncherManifest.DEFAULT_ACCENT_COLOR;
        JsonValue colorVal = root.get("accent_color");
        if (colorVal != null && !(colorVal instanceof JsonValue.JsonNull)) {
            if (!(colorVal instanceof JsonValue.JsonString cs) || !HEX_COLOR_PATTERN.matcher(cs.value().trim()).matches()) {
                throw manifestError("Field 'accent_color' must be a 6-digit hex color like #4A90E2");
            }
            accentColor = cs.value().trim();
        }

        List<LauncherManifest.ExternalLink> links = parseLinks(root.get("links"), enforceSsrfOnExternalLinks);
        List<LauncherManifest.BannerCard> banners = parseBanners(root.get("banners"), urlValidator, enforceSsrfOnExternalLinks);
        List<LauncherManifest.ProfileEntry> profiles = parseProfiles(root.get("profiles"), urlValidator);
        Optional<URI> statusUrl = parseOptionalManagedUrl(root, "status_url", urlValidator);

        return new LauncherManifest(
                schemaVersion,
                keyId,
                serverId,
                displayName,
                tagline,
                description,
                iconUrl,
                bannerUrl,
                accentColor,
                links,
                banners,
                profiles,
                statusUrl
        );
    }

    private static List<LauncherManifest.ExternalLink> parseLinks(JsonValue val, boolean enforceSsrf) {
        if (val == null || val instanceof JsonValue.JsonNull) {
            return List.of();
        }
        if (!(val instanceof JsonValue.JsonArray arr)) {
            throw manifestError("Field 'links' must be an array");
        }
        if (arr.size() > MAX_LINKS) {
            throw manifestError("Field 'links' exceeds maximum of " + MAX_LINKS + " entries");
        }
        List<LauncherManifest.ExternalLink> out = new ArrayList<>(arr.size());
        Set<String> seenIds = new LinkedHashSet<>();
        for (int i = 0; i < arr.size(); i++) {
            String prefix = "links[" + i + "]";
            if (!(arr.get(i) instanceof JsonValue.JsonObject obj)) {
                throw manifestError("'" + prefix + "' must be an object");
            }
            String id = requireIdentifier(obj, "id", prefix + ".id");
            if (!seenIds.add(id)) {
                throw manifestError("Duplicate link id '" + id + "' in 'links'");
            }
            String label = requireBoundedString(obj, "label", prefix + ".label", 64);
            String rawUrl = requireNonBlankString(obj, "url", prefix + ".url");
            URI uri = validateStrictHttpsExternalUrl(rawUrl, prefix + ".url", enforceSsrf);
            out.add(new LauncherManifest.ExternalLink(id, label, uri));
        }
        return List.copyOf(out);
    }

    private static List<LauncherManifest.BannerCard> parseBanners(
            JsonValue val,
            UrlValidator urlValidator,
            boolean enforceSsrf
    ) {
        if (val == null || val instanceof JsonValue.JsonNull) {
            return List.of();
        }
        if (!(val instanceof JsonValue.JsonArray arr)) {
            throw manifestError("Field 'banners' must be an array");
        }
        if (arr.size() > MAX_BANNERS) {
            throw manifestError("Field 'banners' exceeds maximum of " + MAX_BANNERS + " entries");
        }
        List<LauncherManifest.BannerCard> out = new ArrayList<>(arr.size());
        Set<String> seenIds = new LinkedHashSet<>();
        for (int i = 0; i < arr.size(); i++) {
            String prefix = "banners[" + i + "]";
            if (!(arr.get(i) instanceof JsonValue.JsonObject obj)) {
                throw manifestError("'" + prefix + "' must be an object");
            }
            String id = requireIdentifier(obj, "id", prefix + ".id");
            if (!seenIds.add(id)) {
                throw manifestError("Duplicate banner id '" + id + "' in 'banners'");
            }
            String title = requireBoundedString(obj, "title", prefix + ".title", 128);
            String subtitle = optBoundedString(obj, "subtitle", 256);
            String imageRaw = requireNonBlankString(obj, "image_url", prefix + ".image_url");
            URI imageUrl = validateManagedUrl(imageRaw, prefix + ".image_url", urlValidator);

            Optional<URI> linkUrl = Optional.empty();
            JsonValue linkVal = obj.get("link_url");
            if (linkVal != null && !(linkVal instanceof JsonValue.JsonNull)) {
                if (!(linkVal instanceof JsonValue.JsonString ls)) {
                    throw manifestError("'" + prefix + ".link_url' must be a string");
                }
                if (!ls.value().isBlank()) {
                    linkUrl = Optional.of(validateStrictHttpsExternalUrl(ls.value().trim(), prefix + ".link_url", enforceSsrf));
                }
            }
            out.add(new LauncherManifest.BannerCard(id, title, subtitle, imageUrl, linkUrl));
        }
        return List.copyOf(out);
    }

    private static List<LauncherManifest.ProfileEntry> parseProfiles(JsonValue val, UrlValidator urlValidator) {
        if (val == null || val instanceof JsonValue.JsonNull) {
            return List.of();
        }
        if (!(val instanceof JsonValue.JsonArray arr)) {
            throw manifestError("Field 'profiles' must be an array");
        }
        if (arr.size() > MAX_PROFILES) {
            throw manifestError("Field 'profiles' exceeds maximum of " + MAX_PROFILES + " entries");
        }
        List<LauncherManifest.ProfileEntry> out = new ArrayList<>(arr.size());
        Set<String> seenIds = new LinkedHashSet<>();
        int defaultCount = 0;
        for (int i = 0; i < arr.size(); i++) {
            String prefix = "profiles[" + i + "]";
            if (!(arr.get(i) instanceof JsonValue.JsonObject obj)) {
                throw manifestError("'" + prefix + "' must be an object");
            }
            String id = requireIdentifier(obj, "id", prefix + ".id");
            if (!seenIds.add(id)) {
                throw manifestError("Duplicate profile id '" + id + "' in 'profiles'");
            }
            String name = requireBoundedString(obj, "name", prefix + ".name", 128);
            String channel = optBoundedString(obj, "channel", 32);
            if (channel.isEmpty()) {
                channel = "stable";
            } else if (!CHANNEL_PATTERN.matcher(channel).matches()) {
                throw manifestError("Invalid '" + prefix + ".channel': must match [a-z0-9._-]{1,32}");
            }
            String relRaw = requireNonBlankString(obj, "release_url", prefix + ".release_url");
            URI releaseUrl = validateManagedUrl(relRaw, prefix + ".release_url", urlValidator);

            Optional<URI> verifyUrl = parseOptionalManagedUrl(obj, "verify_url", prefix + ".verify_url", urlValidator);
            Optional<GameEndpoint> endpoint = Optional.empty();
            JsonValue epVal = obj.get("game_endpoint");
            if (epVal != null && !(epVal instanceof JsonValue.JsonNull)) {
                if (!(epVal instanceof JsonValue.JsonObject epObj)) {
                    throw manifestError("'" + prefix + ".game_endpoint' must be an object");
                }
                try {
                    endpoint = Optional.of(GameEndpoint.fromJsonObject(epObj, prefix + ".game_endpoint"));
                } catch (IllegalArgumentException e) {
                    throw manifestError(e.getMessage(), e);
                }
            }

            Optional<EnvironmentSpec> env = parseOptionalEnvironmentSummary(obj.get("environment"), prefix + ".environment");
            boolean isDefault = parseOptionalBoolean(obj, "default_profile", prefix + ".default_profile", false);
            if (isDefault) {
                defaultCount++;
                if (defaultCount > 1) {
                    throw manifestError("At most one profile may declare 'default_profile': true");
                }
            }

            out.add(new LauncherManifest.ProfileEntry(
                    id, name, channel, releaseUrl, verifyUrl, endpoint, env, isDefault
            ));
        }
        return List.copyOf(out);
    }

    private static Optional<EnvironmentSpec> parseOptionalEnvironmentSummary(JsonValue val, String fieldPath) {
        if (val == null || val instanceof JsonValue.JsonNull) {
            return Optional.empty();
        }
        if (!(val instanceof JsonValue.JsonObject obj)) {
            throw manifestError("'" + fieldPath + "' must be an object");
        }
        Optional<String> mc = Optional.empty();
        JsonValue mcStd = obj.get("minecraft_version");
        JsonValue mcLeg = obj.get("minecraft");
        JsonValue mcPicked = (mcStd != null && !(mcStd instanceof JsonValue.JsonNull)) ? mcStd : mcLeg;
        if (mcPicked != null && !(mcPicked instanceof JsonValue.JsonNull)) {
            if (!(mcPicked instanceof JsonValue.JsonString ms) || ms.value().isBlank()) {
                throw manifestError("'" + fieldPath + ".minecraft_version' must be a non-blank string");
            }
            try {
                EnvironmentVersion.validateMinecraftVersion(ms.value().trim());
            } catch (IllegalArgumentException e) {
                throw manifestError("Invalid '" + fieldPath + ".minecraft_version': " + e.getMessage(), e);
            }
            mc = Optional.of(ms.value().trim());
        }

        Optional<LoaderSpec> loader = Optional.empty();
        JsonValue loaderVal = obj.get("loader");
        if (loaderVal != null && !(loaderVal instanceof JsonValue.JsonNull)) {
            if (!(loaderVal instanceof JsonValue.JsonObject lo)) {
                throw manifestError("'" + fieldPath + ".loader' must be an object");
            }
            String rawType = requireNonBlankString(lo, "type", fieldPath + ".loader.type");
            ModLoaderType lType;
            try {
                lType = ModLoaderType.parseDeclared(rawType);
            } catch (IllegalArgumentException e) {
                throw manifestError("Invalid '" + fieldPath + ".loader.type': " + e.getMessage(), e);
            }
            String lVer = "";
            JsonValue lvVal = lo.get("version");
            if (lvVal != null && !(lvVal instanceof JsonValue.JsonNull)) {
                if (!(lvVal instanceof JsonValue.JsonString lvs)) {
                    throw manifestError("'" + fieldPath + ".loader.version' must be a string");
                }
                lVer = lvs.value().trim();
            }
            loader = Optional.of(new LoaderSpec(lType, lVer));
        } else if (obj.get("neoforge_min") instanceof JsonValue.JsonString nf && !nf.value().isBlank()) {
            loader = Optional.of(LoaderSpec.neoforge(nf.value().trim()));
        } else if (obj.get("neoforge_version") instanceof JsonValue.JsonString nf && !nf.value().isBlank()) {
            loader = Optional.of(LoaderSpec.neoforge(nf.value().trim()));
        }

        OptionalInt javaMajor = OptionalInt.empty();
        JsonValue jmVal = obj.get("java_major");
        if (jmVal == null || jmVal instanceof JsonValue.JsonNull) {
            jmVal = obj.get("java_min");
        }
        if (jmVal != null && !(jmVal instanceof JsonValue.JsonNull)) {
            if (!(jmVal instanceof JsonValue.JsonNumber jn) || !jn.isInteger()) {
                throw manifestError("'" + fieldPath + ".java_major' must be an integer");
            }
            try {
                int jv = jn.asIntExact();
                if (jv <= 0 || jv > 999) {
                    throw manifestError("'" + fieldPath + ".java_major' must be in [1, 999]");
                }
                javaMajor = OptionalInt.of(jv);
            } catch (NumberFormatException e) {
                throw manifestError("'" + fieldPath + ".java_major' out of integer range", e);
            }
        }

        EnvironmentSpec spec = EnvironmentSpec.standardized(
                mc.orElse(null),
                loader.orElse(null),
                javaMajor,
                Optional.empty()
        );
        return spec.isEmpty() ? Optional.empty() : Optional.of(spec);
    }

    private static Optional<URI> parseOptionalManagedUrl(JsonValue.JsonObject obj, String key, UrlValidator urlValidator) {
        return parseOptionalManagedUrl(obj, key, key, urlValidator);
    }

    private static Optional<URI> parseOptionalManagedUrl(
            JsonValue.JsonObject obj,
            String key,
            String fieldPath,
            UrlValidator urlValidator
    ) {
        JsonValue val = obj.get(key);
        if (val == null || val instanceof JsonValue.JsonNull) {
            return Optional.empty();
        }
        if (!(val instanceof JsonValue.JsonString s)) {
            throw manifestError("Field '" + fieldPath + "' must be a string URL");
        }
        if (s.value().isBlank()) {
            return Optional.empty();
        }
        return Optional.of(validateManagedUrl(s.value().trim(), fieldPath, urlValidator));
    }

    private static URI validateManagedUrl(String rawUrl, String fieldPath, UrlValidator urlValidator) {
        try {
            return urlValidator.validate(rawUrl);
        } catch (SecurityPolicyException e) {
            throw new SignatureChainException(
                    SignatureChainException.ChainStage.LAUNCHER_MANIFEST,
                    SignatureChainException.ErrorCode.URL_POLICY_VIOLATION,
                    "Field '" + fieldPath + "' rejected by URL policy: " + e.getMessage(),
                    e
            );
        }
    }

    private static URI validateStrictHttpsExternalUrl(String rawUrl, String fieldPath, boolean enforceSsrf) {
        URI uri;
        try {
            uri = HostPolicy.validateHttpsUrl(rawUrl);
        } catch (SecurityPolicyException e) {
            throw new SignatureChainException(
                    SignatureChainException.ChainStage.LAUNCHER_MANIFEST,
                    SignatureChainException.ErrorCode.URL_POLICY_VIOLATION,
                    "External link '" + fieldPath + "' must use https://: " + e.getMessage(),
                    e
            );
        }
        if (enforceSsrf) {
            try {
                SsrfGuard.validateTargetUrl(uri, false, null, SsrfGuard.SYSTEM_DNS);
            } catch (BootstrapException e) {
                throw new SignatureChainException(
                        SignatureChainException.ChainStage.LAUNCHER_MANIFEST,
                        SignatureChainException.ErrorCode.URL_POLICY_VIOLATION,
                        "External link '" + fieldPath + "' blocked by SSRF guard: " + e.getMessage(),
                        e
                );
            }
        }
        return uri;
    }

    private static int requireInt(JsonValue.JsonObject obj, String key) {
        JsonValue val = obj.get(key);
        if (!(val instanceof JsonValue.JsonNumber num) || !num.isInteger()) {
            throw manifestError("Required integer field '" + key + "' is missing or invalid");
        }
        try {
            return num.asIntExact();
        } catch (NumberFormatException e) {
            throw manifestError("Field '" + key + "' is out of integer range", e);
        }
    }

    private static String requireIdentifier(JsonValue.JsonObject obj, String key) {
        return requireIdentifier(obj, key, key);
    }

    private static String requireIdentifier(JsonValue.JsonObject obj, String key, String fieldPath) {
        String s = requireNonBlankString(obj, key, fieldPath).trim();
        if (!ID_PATTERN.matcher(s).matches()) {
            throw manifestError("Field '" + fieldPath + "' must match [A-Za-z0-9._-]{1,64}");
        }
        return s;
    }

    private static String requireNonBlankString(JsonValue.JsonObject obj, String key, String fieldPath) {
        JsonValue val = obj.get(key);
        if (!(val instanceof JsonValue.JsonString s) || s.value().isBlank()) {
            throw manifestError("Required non-blank string field '" + fieldPath + "' is missing");
        }
        return s.value();
    }

    private static String requireBoundedString(JsonValue.JsonObject obj, String key, int maxLen) {
        return requireBoundedString(obj, key, key, maxLen);
    }

    private static String requireBoundedString(JsonValue.JsonObject obj, String key, String fieldPath, int maxLen) {
        String s = requireNonBlankString(obj, key, fieldPath).trim();
        if (s.length() > maxLen) {
            throw manifestError("Field '" + fieldPath + "' exceeds maximum length of " + maxLen);
        }
        checkNoControlChars(s, fieldPath, false);
        return s;
    }

    private static String optBoundedString(JsonValue.JsonObject obj, String key, int maxLen) {
        JsonValue val = obj.get(key);
        if (val == null || val instanceof JsonValue.JsonNull) {
            return "";
        }
        if (!(val instanceof JsonValue.JsonString s)) {
            throw manifestError("Field '" + key + "' must be a string");
        }
        String trimmed = s.value().trim();
        if (trimmed.length() > maxLen) {
            throw manifestError("Field '" + key + "' exceeds maximum length of " + maxLen);
        }
        checkNoControlChars(trimmed, key, true);
        return trimmed;
    }

    private static void checkNoControlChars(String s, String fieldPath, boolean allowNewlines) {
        for (int i = 0; i < s.length(); i++) {
            char c = s.charAt(i);
            if (allowNewlines && (c == '\n' || c == '\r' || c == '\t')) {
                continue;
            }
            if (c < 0x20 || c == 0x7F) {
                throw manifestError("Field '" + fieldPath + "' must not contain control characters");
            }
        }
    }

    private static boolean parseOptionalBoolean(JsonValue.JsonObject obj, String key, String fieldPath, boolean def) {
        JsonValue val = obj.get(key);
        if (val == null || val instanceof JsonValue.JsonNull) {
            return def;
        }
        if (!(val instanceof JsonValue.JsonBoolean b)) {
            throw manifestError("Field '" + fieldPath + "' must be a boolean");
        }
        return b.value();
    }

    private static SignatureChainException manifestError(String message) {
        return new SignatureChainException(
                SignatureChainException.ChainStage.LAUNCHER_MANIFEST,
                SignatureChainException.ErrorCode.INVALID_LAUNCHER_MANIFEST,
                message
        );
    }

    private static SignatureChainException manifestError(String message, Throwable cause) {
        return new SignatureChainException(
                SignatureChainException.ChainStage.LAUNCHER_MANIFEST,
                SignatureChainException.ErrorCode.INVALID_LAUNCHER_MANIFEST,
                message,
                cause
        );
    }
}
