package dev.chiffonupdater.core.config;

import java.util.List;
import java.util.Objects;

/**
 * High-risk custom receive-source override block inside {@code config/chiffon-updater-user.json}.
 * Disabled by default ({@code enabled = false}); even when enabled, raw-byte Ed25519 signature
 * verification and per-file SHA-256 verification remain mandatory and can NEVER be disabled.
 */
public record SourceOverrideConfig(
        boolean enabled,
        String releaseUrl,
        List<TrustedKeyEntry> trustedKeys,
        List<String> allowedHosts,
        String verifyUrl,
        String verifyPublicKey,
        Boolean verifyRequired,
        String confirmedSourceId,
        String packId,
        boolean allowSignedHttp,
        boolean allowOfflineFallback
) {
    public record TrustedKeyEntry(String keyId, String publicKeyBase64) {
        public TrustedKeyEntry {
            keyId = keyId == null ? "" : keyId.trim();
            publicKeyBase64 = publicKeyBase64 == null ? "" : publicKeyBase64.trim();
        }
    }

    public static final SourceOverrideConfig DISABLED = new SourceOverrideConfig(
            false,
            "",
            List.of(),
            List.of(),
            "",
            "",
            null,
            "",
            "",
            false,
            false
    );

    public SourceOverrideConfig(
            boolean enabled,
            String releaseUrl,
            List<TrustedKeyEntry> trustedKeys,
            List<String> allowedHosts,
            String verifyUrl,
            String verifyPublicKey,
            Boolean verifyRequired,
            String confirmedSourceId,
            String packId
    ) {
        this(enabled, releaseUrl, trustedKeys, allowedHosts, verifyUrl, verifyPublicKey, verifyRequired, confirmedSourceId, packId, false, false);
    }

    public SourceOverrideConfig(
            boolean enabled,
            String releaseUrl,
            List<TrustedKeyEntry> trustedKeys,
            List<String> allowedHosts,
            String verifyUrl,
            String verifyPublicKey,
            Boolean verifyRequired,
            String confirmedSourceId
    ) {
        this(enabled, releaseUrl, trustedKeys, allowedHosts, verifyUrl, verifyPublicKey, verifyRequired, confirmedSourceId, "", false, false);
    }

    public SourceOverrideConfig {
        releaseUrl = releaseUrl == null ? "" : releaseUrl.trim();
        trustedKeys = List.copyOf(Objects.requireNonNull(trustedKeys, "trustedKeys"));
        allowedHosts = List.copyOf(Objects.requireNonNull(allowedHosts, "allowedHosts"));
        verifyUrl = verifyUrl == null ? "" : verifyUrl.trim();
        verifyPublicKey = verifyPublicKey == null ? "" : verifyPublicKey.trim();
        confirmedSourceId = confirmedSourceId == null ? "" : confirmedSourceId.trim();
        packId = packId == null ? "" : packId.trim();
    }

    public SourceOverrideConfig withEnabled(boolean nextEnabled) {
        return new SourceOverrideConfig(
                nextEnabled,
                releaseUrl,
                trustedKeys,
                allowedHosts,
                verifyUrl,
                verifyPublicKey,
                verifyRequired,
                nextEnabled ? confirmedSourceId : "",
                packId,
                allowSignedHttp,
                allowOfflineFallback
        );
    }
}
