package dev.chiffonupdater.core.config;

import dev.chiffonupdater.core.crypto.Ed25519Keys;
import dev.chiffonupdater.core.crypto.HashUtil;
import dev.chiffonupdater.core.crypto.TrustedKey;
import dev.chiffonupdater.core.security.HostPolicy;
import dev.chiffonupdater.core.security.SecurityErrorCode;
import dev.chiffonupdater.core.security.SecurityPolicyException;
import dev.chiffonupdater.core.security.SignedHttpOrigin;

import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.security.PublicKey;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.HashSet;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Objects;
import java.util.Optional;
import java.util.Set;
import java.util.regex.Pattern;

/**
 * Merges the read-only bundled {@link UpdaterConfig} ({@code config/chiffon-updater.json}) with
 * local player {@link UserPreferences} ({@code config/chiffon-updater-user.json}) to produce the
 * validated runtime configuration and deterministic {@code source_id}.
 *
 * <p>Signature verification and key separation ({@code verify_public_key != trusted_keys}) remain
 * strictly enforced even when {@code source_override.enabled == true}.
 */
public final class EffectiveConfigResolver {
    private static final Pattern KEY_ID_PATTERN = Pattern.compile("^[A-Za-z0-9._-]{1,64}$");

    public record EffectiveUpdaterConfig(
            UpdaterConfig effectiveConfig,
            UpdaterConfig bundledConfig,
            UserPreferences userPreferences,
            String sourceId,
            boolean usingSourceOverride,
            boolean sourceSwitchConfirmed,
            Optional<MirrorSpec> activeMirror,
            int effectiveConcurrency,
            long bandwidthLimitKbps,
            boolean autoRestartAfterUpdate
    ) {
    }

    private EffectiveConfigResolver() {
    }

    public static EffectiveUpdaterConfig resolve(UpdaterConfig bundled, UserPreferences prefs) {
        return resolve(bundled, prefs, false);
    }

    /**
     * Resolves an effective configuration solely from an enabled {@code source_override} when
     * {@code config/chiffon-updater.json} does not exist on disk.
     * Signature verification and key separation remain strictly enforced.
     */
    public static EffectiveUpdaterConfig resolveFromSourceOverrideOnly(UserPreferences prefs) {
        return resolveFromSourceOverrideOnly(prefs, false);
    }

    public static EffectiveUpdaterConfig resolveFromSourceOverrideOnly(
            UserPreferences prefs,
            boolean allowLoopbackHttp
    ) {
        UserPreferences effectivePrefs = prefs != null ? prefs : UserPreferences.defaults();
        SourceOverrideConfig so = effectivePrefs.sourceOverride();
        if (!so.enabled()) {
            throw new ConfigValidationException(
                    "source_override.enabled",
                    ConfigErrorCode.MISSING_FIELD,
                    "Cannot resolve config without config/chiffon-updater.json when source_override is disabled"
            );
        }
        int concurrency = effectivePrefs.effectiveConcurrency(UpdaterConfig.DEFAULT_CONCURRENCY);
        long bandwidthKbps = effectivePrefs.bandwidthLimitKbps();
        boolean autoRestart = effectivePrefs.autoRestartAfterUpdate();

        List<FieldViolation> violations = new ArrayList<>();
        URI overrideReleaseUrl = validateReleaseUrl("source_override.release_url", so.releaseUrl(), allowLoopbackHttp, so.allowSignedHttp(), violations);
        SignedHttpOrigin boundOrigin = (so.allowSignedHttp() && overrideReleaseUrl != null && "http".equalsIgnoreCase(overrideReleaseUrl.getScheme()))
                ? SignedHttpOrigin.fromHttpUri(overrideReleaseUrl)
                : null;
        List<TrustedKey> overrideKeys = validateOverrideKeys(so.trustedKeys(), violations);

        Set<String> effectiveAllowedHosts = new LinkedHashSet<>();
        if (!so.allowedHosts().isEmpty()) {
            for (int i = 0; i < so.allowedHosts().size(); i++) {
                String rawHost = so.allowedHosts().get(i);
                try {
                    effectiveAllowedHosts.add(HostPolicy.normalizeAndValidateHost(rawHost));
                } catch (IllegalArgumentException e) {
                    violations.add(new FieldViolation("source_override.allowed_hosts[" + i + "]", ConfigErrorCode.INVALID_VALUE, e.getMessage()));
                }
            }
            if (overrideReleaseUrl != null && overrideReleaseUrl.getHost() != null) {
                String releaseHost = HostPolicy.normalizeAndValidateHost(overrideReleaseUrl.getHost());
                if (!effectiveAllowedHosts.contains(releaseHost)) {
                    violations.add(new FieldViolation(
                            "source_override.release_url",
                            ConfigErrorCode.HOST_NOT_ALLOWED,
                            "Custom release_url host '" + releaseHost + "' is not in source_override.allowed_hosts"
                    ));
                }
            }
        } else if (overrideReleaseUrl != null && overrideReleaseUrl.getHost() != null) {
            effectiveAllowedHosts.add(HostPolicy.normalizeAndValidateHost(overrideReleaseUrl.getHost()));
        }

        VerifyConfig overrideVerify = validateOverrideVerify(so, overrideKeys, allowLoopbackHttp, boundOrigin, violations);
        Optional<String> overridePackId = so.packId().isEmpty() ? Optional.empty() : Optional.of(so.packId());
        if (overridePackId.isPresent() && !KEY_ID_PATTERN.matcher(overridePackId.get()).matches()) {
            violations.add(new FieldViolation("source_override.pack_id", ConfigErrorCode.INVALID_VALUE,
                    "'source_override.pack_id' must match [A-Za-z0-9._-]{1,64}"));
        }
        if (!violations.isEmpty()) {
            throw new ConfigValidationException(violations);
        }

        String sourceId = computeSourceId(overrideReleaseUrl, overrideKeys);
        boolean switchConfirmed = !so.confirmedSourceId().isEmpty()
                && so.confirmedSourceId().equalsIgnoreCase(sourceId);
        String packName = overrideReleaseUrl.getHost() != null ? overrideReleaseUrl.getHost() : "Custom Pack";

        UpdaterConfig overridden = new UpdaterConfig(
                UpdaterConfig.CURRENT_CONFIG_VERSION,
                packName,
                overrideReleaseUrl,
                overrideKeys,
                List.copyOf(effectiveAllowedHosts),
                List.of(),
                concurrency,
                false,
                ThemeConfig.DEFAULT,
                autoRestart,
                UpdaterConfig.DEFAULT_CHANNEL,
                overrideVerify,
                List.of(),
                BackgroundConfig.EMPTY,
                BrandingConfig.EMPTY,
                overridePackId,
                so.allowSignedHttp(),
                so.allowOfflineFallback()
        );

        return new EffectiveUpdaterConfig(
                overridden,
                overridden,
                effectivePrefs,
                sourceId,
                true,
                switchConfirmed,
                Optional.empty(),
                concurrency,
                bandwidthKbps,
                autoRestart
        );
    }

    /**
     * Resolves effective runtime config. {@code allowLoopbackHttp} is strictly for unit tests;
     * production client runtime must always call {@link #resolve(UpdaterConfig, UserPreferences)}.
     */
    public static EffectiveUpdaterConfig resolve(
            UpdaterConfig bundled,
            UserPreferences prefs,
            boolean allowLoopbackHttp
    ) {
        Objects.requireNonNull(bundled, "bundled");
        UserPreferences effectivePrefs = prefs != null ? prefs : UserPreferences.defaults();
        int concurrency = effectivePrefs.effectiveConcurrency(bundled.concurrency());
        long bandwidthKbps = effectivePrefs.bandwidthLimitKbps();
        boolean autoRestart = effectivePrefs.autoRestartAfterUpdate() && bundled.restartAfterUpdate();

        SourceOverrideConfig so = effectivePrefs.sourceOverride();
        if (!so.enabled()) {
            Optional<MirrorSpec> activeMirror = bundled.findMirrorById(effectivePrefs.preferredMirrorId());
            String sourceId = computeSourceId(bundled.releaseUrl(), bundled.trustedKeys());
            UpdaterConfig merged = new UpdaterConfig(
                    bundled.configVersion(),
                    bundled.packName(),
                    bundled.releaseUrl(),
                    bundled.trustedKeys(),
                    bundled.allowedHosts(),
                    bundled.mirrors(),
                    concurrency,
                    bundled.optionalGroups(),
                    bundled.theme(),
                    autoRestart,
                    bundled.channel(),
                    bundled.verify(),
                    bundled.mirrorSpecs(),
                    bundled.background(),
                    bundled.branding(),
                    bundled.packId(),
                    bundled.allowSignedHttp(),
                    bundled.allowOfflineFallback()
            );
            // Switching back to bundled default source after restoring from an override is always allowed
            boolean restoreConfirmed = true;
            return new EffectiveUpdaterConfig(
                    merged,
                    bundled,
                    effectivePrefs,
                    sourceId,
                    false,
                    restoreConfirmed,
                    activeMirror,
                    concurrency,
                    bandwidthKbps,
                    autoRestart
            );
        }

        // High-risk source_override.enabled == true: strict validation (NEVER skip Ed25519 verification!)
        List<FieldViolation> violations = new ArrayList<>();

        URI overrideReleaseUrl = validateReleaseUrl("source_override.release_url", so.releaseUrl(), allowLoopbackHttp, so.allowSignedHttp(), violations);
        SignedHttpOrigin boundOrigin = (so.allowSignedHttp() && overrideReleaseUrl != null && "http".equalsIgnoreCase(overrideReleaseUrl.getScheme()))
                ? SignedHttpOrigin.fromHttpUri(overrideReleaseUrl)
                : null;
        List<TrustedKey> overrideKeys = validateOverrideKeys(so.trustedKeys(), violations);

        Set<String> effectiveAllowedHosts = new LinkedHashSet<>();
        if (!so.allowedHosts().isEmpty()) {
            for (int i = 0; i < so.allowedHosts().size(); i++) {
                String rawHost = so.allowedHosts().get(i);
                try {
                    effectiveAllowedHosts.add(HostPolicy.normalizeAndValidateHost(rawHost));
                } catch (IllegalArgumentException e) {
                    violations.add(new FieldViolation("source_override.allowed_hosts[" + i + "]", ConfigErrorCode.INVALID_VALUE, e.getMessage()));
                }
            }
            if (overrideReleaseUrl != null && overrideReleaseUrl.getHost() != null) {
                String releaseHost = HostPolicy.normalizeAndValidateHost(overrideReleaseUrl.getHost());
                if (!effectiveAllowedHosts.contains(releaseHost)) {
                    violations.add(new FieldViolation(
                            "source_override.release_url",
                            ConfigErrorCode.HOST_NOT_ALLOWED,
                            "Custom release_url host '" + releaseHost + "' is not in source_override.allowed_hosts"
                    ));
                }
            }
        } else if (overrideReleaseUrl != null && overrideReleaseUrl.getHost() != null) {
            // Default when source_override.allowed_hosts is empty: allow ONLY release_url host (plus any explicit mirrors)
            effectiveAllowedHosts.add(HostPolicy.normalizeAndValidateHost(overrideReleaseUrl.getHost()));
        }

        VerifyConfig overrideVerify = validateOverrideVerify(so, overrideKeys, allowLoopbackHttp, boundOrigin, violations);

        Optional<String> overridePackId = so.packId().isEmpty() ? Optional.empty() : Optional.of(so.packId());
        if (overridePackId.isPresent() && !KEY_ID_PATTERN.matcher(overridePackId.get()).matches()) {
            violations.add(new FieldViolation("source_override.pack_id", ConfigErrorCode.INVALID_VALUE,
                    "'source_override.pack_id' must match [A-Za-z0-9._-]{1,64}"));
        }

        if (!violations.isEmpty()) {
            throw new ConfigValidationException(violations);
        }

        String sourceId = computeSourceId(overrideReleaseUrl, overrideKeys);
        boolean switchConfirmed = !so.confirmedSourceId().isEmpty()
                && so.confirmedSourceId().equalsIgnoreCase(sourceId);

        UpdaterConfig overridden = new UpdaterConfig(
                bundled.configVersion(),
                bundled.packName(),
                overrideReleaseUrl,
                overrideKeys,
                List.copyOf(effectiveAllowedHosts),
                List.of(),
                concurrency,
                bundled.optionalGroups(),
                bundled.theme(),
                autoRestart,
                bundled.channel(),
                overrideVerify,
                List.of(),
                bundled.background(),
                bundled.branding(),
                overridePackId,
                so.allowSignedHttp(),
                so.allowOfflineFallback()
        );

        return new EffectiveUpdaterConfig(
                overridden,
                bundled,
                effectivePrefs,
                sourceId,
                true,
                switchConfirmed,
                Optional.empty(),
                concurrency,
                bandwidthKbps,
                autoRestart
        );
    }

    /**
     * Computes a deterministic 64-char SHA-256 identity for a release source:
     * {@code sha256(release_url + "\n" + sorted(trusted_keys fingerprints))}.
     */
    public static String computeSourceId(URI releaseUrl, List<TrustedKey> trustedKeys) {
        Objects.requireNonNull(releaseUrl, "releaseUrl");
        Objects.requireNonNull(trustedKeys, "trustedKeys");
        StringBuilder sb = new StringBuilder();
        sb.append(releaseUrl.toASCIIString().trim()).append('\n');
        List<TrustedKey> sorted = new ArrayList<>(trustedKeys);
        sorted.sort(Comparator.comparing(TrustedKey::fingerprint).thenComparing(TrustedKey::keyId));
        for (TrustedKey k : sorted) {
            sb.append(k.keyId()).append(':').append(k.fingerprint()).append('\n');
        }
        return HashUtil.sha256Hex(sb.toString().getBytes(StandardCharsets.UTF_8));
    }

    /**
     * Helper for UI confirmation dialogs to compute the target {@code source_id} before saving.
     */
    public static String computeSourceIdFromOverride(SourceOverrideConfig override, boolean allowLoopbackHttp) {
        List<FieldViolation> violations = new ArrayList<>();
        URI url = validateReleaseUrl("source_override.release_url", override.releaseUrl(), allowLoopbackHttp, override.allowSignedHttp(), violations);
        SignedHttpOrigin boundOrigin = (override.allowSignedHttp() && url != null && "http".equalsIgnoreCase(url.getScheme()))
                ? SignedHttpOrigin.fromHttpUri(url)
                : null;
        List<TrustedKey> keys = validateOverrideKeys(override.trustedKeys(), violations);
        validateOverrideVerify(override, keys, allowLoopbackHttp, boundOrigin, violations);
        if (!violations.isEmpty()) {
            throw new ConfigValidationException(violations);
        }
        return computeSourceId(url, keys);
    }

    private static List<TrustedKey> validateOverrideKeys(
            List<SourceOverrideConfig.TrustedKeyEntry> entries,
            List<FieldViolation> violations
    ) {
        if (entries == null || entries.isEmpty()) {
            violations.add(new FieldViolation(
                    "source_override.trusted_keys",
                    ConfigErrorCode.MISSING_FIELD,
                    "Custom source requires at least one valid Ed25519 trusted key (signature verification cannot be disabled)"
            ));
            return List.of();
        }
        List<TrustedKey> keys = new ArrayList<>();
        Set<String> seenIds = new HashSet<>();
        Set<String> seenFps = new HashSet<>();
        for (int i = 0; i < entries.size(); i++) {
            SourceOverrideConfig.TrustedKeyEntry entry = entries.get(i);
            String prefix = "source_override.trusted_keys[" + i + "]";
            String keyId = null;
            if (entry.keyId().isEmpty()) {
                violations.add(new FieldViolation(prefix + ".key_id", ConfigErrorCode.MISSING_FIELD, "Missing key_id"));
            } else if (!KEY_ID_PATTERN.matcher(entry.keyId()).matches()) {
                violations.add(new FieldViolation(prefix + ".key_id", ConfigErrorCode.INVALID_VALUE, "Invalid key_id '" + entry.keyId() + "'"));
            } else if (!seenIds.add(entry.keyId())) {
                violations.add(new FieldViolation(prefix + ".key_id", ConfigErrorCode.DUPLICATE_KEY_ID, "Duplicate key_id '" + entry.keyId() + "'"));
            } else {
                keyId = entry.keyId();
            }

            PublicKey pub = null;
            if (entry.publicKeyBase64().isEmpty()) {
                violations.add(new FieldViolation(prefix + ".public_key", ConfigErrorCode.MISSING_FIELD, "Missing public_key"));
            } else {
                try {
                    pub = Ed25519Keys.decodePublicKeyBase64(entry.publicKeyBase64());
                    String fp = Ed25519Keys.fingerprint(pub);
                    if (!seenFps.add(fp)) {
                        violations.add(new FieldViolation(prefix + ".public_key", ConfigErrorCode.DUPLICATE_PUBLIC_KEY, "Duplicate public_key"));
                        pub = null;
                    }
                } catch (IllegalArgumentException e) {
                    violations.add(new FieldViolation(prefix + ".public_key", ConfigErrorCode.INVALID_PUBLIC_KEY, e.getMessage()));
                }
            }
            if (keyId != null && pub != null) {
                keys.add(TrustedKey.of(keyId, pub));
            }
        }
        return List.copyOf(keys);
    }

    private static VerifyConfig validateOverrideVerify(
            SourceOverrideConfig so,
            List<TrustedKey> overrideKeys,
            boolean allowLoopbackHttp,
            SignedHttpOrigin boundOrigin,
            List<FieldViolation> violations
    ) {
        boolean hasUrl = !so.verifyUrl().isEmpty();
        boolean hasKey = !so.verifyPublicKey().isEmpty();
        boolean required = Boolean.TRUE.equals(so.verifyRequired());

        if (!hasUrl && !hasKey && !required) {
            return VerifyConfig.DISABLED;
        }

        URI verifyUri = null;
        if (hasUrl) {
            verifyUri = validateUrl("source_override.verify_url", so.verifyUrl(), allowLoopbackHttp, boundOrigin, violations);
        } else {
            violations.add(new FieldViolation("source_override.verify_url", ConfigErrorCode.INCOMPLETE_VERIFY_CONFIG,
                    "'source_override.verify_url' is required when handshake verification is configured"));
        }

        PublicKey verifyKey = null;
        if (hasKey) {
            try {
                verifyKey = Ed25519Keys.decodePublicKeyBase64(so.verifyPublicKey());
            } catch (IllegalArgumentException e) {
                violations.add(new FieldViolation("source_override.verify_public_key", ConfigErrorCode.INVALID_PUBLIC_KEY, e.getMessage()));
            }
        } else {
            violations.add(new FieldViolation("source_override.verify_public_key", ConfigErrorCode.INCOMPLETE_VERIFY_CONFIG,
                    "'source_override.verify_public_key' is required when handshake verification is configured"));
        }

        // FR-3.13 / A28: verify_public_key MUST NEVER equal any key in trusted_keys even under source_override!
        if (verifyKey != null) {
            for (TrustedKey tk : overrideKeys) {
                if (Ed25519Keys.samePublicKey(tk.publicKey(), verifyKey)) {
                    violations.add(new FieldViolation(
                            "source_override.verify_public_key",
                            ConfigErrorCode.DUPLICATE_RELEASE_AND_VERIFY_KEY,
                            "source_override.verify_public_key must not equal any key in source_override.trusted_keys (collides with '"
                                    + tk.keyId() + "')"
                    ));
                    break;
                }
            }
        }

        if (verifyUri != null && verifyKey != null) {
            return VerifyConfig.of(verifyUri, verifyKey, required);
        }
        return VerifyConfig.DISABLED;
    }

    private static URI validateReleaseUrl(
            String field,
            String rawUrl,
            boolean allowLoopbackHttp,
            boolean allowSignedHttp,
            List<FieldViolation> violations
    ) {
        if (rawUrl == null || rawUrl.isBlank()) {
            violations.add(new FieldViolation(field, ConfigErrorCode.MISSING_FIELD, "Missing required URL field '" + field + "'"));
            return null;
        }
        try {
            if (allowSignedHttp && rawUrl.regionMatches(true, 0, "http://", 0, 7)) {
                return HostPolicy.validateUrlStructure(rawUrl);
            }
            return validateUrl(field, rawUrl, allowLoopbackHttp, null, violations);
        } catch (SecurityPolicyException e) {
            violations.add(new FieldViolation(field, ConfigErrorCode.INVALID_URL, e.getMessage()));
            return null;
        }
    }

    private static URI validateUrl(
            String field,
            String rawUrl,
            boolean allowLoopbackHttp,
            SignedHttpOrigin boundOrigin,
            List<FieldViolation> violations
    ) {
        if (rawUrl == null || rawUrl.isBlank()) {
            violations.add(new FieldViolation(field, ConfigErrorCode.MISSING_FIELD, "Missing required URL field '" + field + "'"));
            return null;
        }
        try {
            if (allowLoopbackHttp && rawUrl.regionMatches(true, 0, "http://", 0, 7)) {
                URI equiv = HostPolicy.validateHttpsUrl("https://" + rawUrl.substring(7));
                String host = equiv.getHost().toLowerCase(Locale.ROOT);
                if (!"127.0.0.1".equals(host) && !"localhost".equals(host)) {
                    throw new SecurityPolicyException(
                            SecurityErrorCode.INSECURE_SCHEME,
                            rawUrl,
                            "Only HTTPS URLs are permitted for non-loopback hosts"
                    );
                }
                return URI.create(rawUrl);
            }
            return HostPolicy.validateHttpOrHttpsUrl(rawUrl, boundOrigin);
        } catch (SecurityPolicyException e) {
            violations.add(new FieldViolation(field, ConfigErrorCode.INVALID_URL, e.getMessage()));
            return null;
        }
    }
}
