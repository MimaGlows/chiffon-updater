package dev.chiffonupdater.core.config;

import dev.chiffonupdater.core.crypto.TrustedKey;
import dev.chiffonupdater.core.crypto.TrustedKeyRing;
import dev.chiffonupdater.core.security.HostPolicy;

import java.net.URI;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Objects;
import java.util.Optional;
import java.util.Set;

/**
 * Immutable validated representation of {@code config/chiffon-updater.json} (§12.1).
 */
public record UpdaterConfig(
        int configVersion,
        String packName,
        URI releaseUrl,
        List<TrustedKey> trustedKeys,
        List<String> allowedHosts,
        List<URI> mirrors,
        int concurrency,
        boolean optionalGroups,
        ThemeConfig theme,
        boolean restartAfterUpdate,
        String channel,
        VerifyConfig verify,
        List<MirrorSpec> mirrorSpecs,
        BackgroundConfig background,
        BrandingConfig branding,
        Optional<String> packId
) {
    public static final int CURRENT_CONFIG_VERSION = 1;
    public static final int DEFAULT_CONCURRENCY = 4;
    public static final int MIN_CONCURRENCY = 1;
    public static final int MAX_CONCURRENCY = 8;
    public static final String DEFAULT_CHANNEL = "stable";

    /**
     * Backward-compatible 15-arg constructor defaulting {@code packId} to empty.
     */
    public UpdaterConfig(
            int configVersion,
            String packName,
            URI releaseUrl,
            List<TrustedKey> trustedKeys,
            List<String> allowedHosts,
            List<URI> mirrors,
            int concurrency,
            boolean optionalGroups,
            ThemeConfig theme,
            boolean restartAfterUpdate,
            String channel,
            VerifyConfig verify,
            List<MirrorSpec> mirrorSpecs,
            BackgroundConfig background,
            BrandingConfig branding
    ) {
        this(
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
                verify,
                mirrorSpecs,
                background,
                branding,
                Optional.empty()
        );
    }

    /**
     * Backward-compatible 13-arg constructor defaulting {@code background} and {@code branding} to empty.
     */
    public UpdaterConfig(
            int configVersion,
            String packName,
            URI releaseUrl,
            List<TrustedKey> trustedKeys,
            List<String> allowedHosts,
            List<URI> mirrors,
            int concurrency,
            boolean optionalGroups,
            ThemeConfig theme,
            boolean restartAfterUpdate,
            String channel,
            VerifyConfig verify,
            List<MirrorSpec> mirrorSpecs
    ) {
        this(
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
                verify,
                mirrorSpecs,
                BackgroundConfig.EMPTY,
                BrandingConfig.EMPTY
        );
    }

    /**
     * Backward-compatible 12-arg constructor synthesizing {@link MirrorSpec} items from plain mirror URIs.
     */
    public UpdaterConfig(
            int configVersion,
            String packName,
            URI releaseUrl,
            List<TrustedKey> trustedKeys,
            List<String> allowedHosts,
            List<URI> mirrors,
            int concurrency,
            boolean optionalGroups,
            ThemeConfig theme,
            boolean restartAfterUpdate,
            String channel,
            VerifyConfig verify
    ) {
        this(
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
                verify,
                synthesizeMirrorSpecs(mirrors),
                BackgroundConfig.EMPTY,
                BrandingConfig.EMPTY
        );
    }

    public UpdaterConfig {
        Objects.requireNonNull(packName, "packName");
        Objects.requireNonNull(releaseUrl, "releaseUrl");
        trustedKeys = List.copyOf(Objects.requireNonNull(trustedKeys, "trustedKeys"));
        allowedHosts = List.copyOf(Objects.requireNonNull(allowedHosts, "allowedHosts"));
        mirrorSpecs = List.copyOf(Objects.requireNonNull(mirrorSpecs, "mirrorSpecs"));
        if (mirrors == null || mirrors.isEmpty()) {
            mirrors = mirrorSpecs.stream().map(MirrorSpec::baseUrl).toList();
        } else {
            mirrors = List.copyOf(mirrors);
        }
        Objects.requireNonNull(theme, "theme");
        Objects.requireNonNull(channel, "channel");
        Objects.requireNonNull(verify, "verify");
        background = Objects.requireNonNullElse(background, BackgroundConfig.EMPTY);
        branding = Objects.requireNonNullElse(branding, BrandingConfig.EMPTY);
        packId = Objects.requireNonNullElse(packId, Optional.empty());
    }

    public TrustedKeyRing trustedKeyRing() {
        return new TrustedKeyRing(trustedKeys);
    }

    /**
     * Effective host allowlist combining {@code allowed_hosts} and hosts explicitly declared in bundled {@code mirrors}.
     */
    public HostPolicy hostPolicy() {
        Set<String> effectiveHosts = new LinkedHashSet<>(allowedHosts);
        for (MirrorSpec m : mirrorSpecs) {
            if (m.baseUrl().getHost() != null && !m.baseUrl().getHost().isBlank()) {
                effectiveHosts.add(HostPolicy.normalizeAndValidateHost(m.baseUrl().getHost()));
            }
        }
        return new HostPolicy(effectiveHosts);
    }

    public Optional<MirrorSpec> findMirrorById(String mirrorId) {
        if (mirrorId == null || mirrorId.isBlank()) {
            return Optional.empty();
        }
        String trimmed = mirrorId.trim();
        for (MirrorSpec spec : mirrorSpecs) {
            if (spec.id().equals(trimmed)) {
                return Optional.of(spec);
            }
        }
        return Optional.empty();
    }

    private static List<MirrorSpec> synthesizeMirrorSpecs(List<URI> uris) {
        if (uris == null || uris.isEmpty()) {
            return List.of();
        }
        java.util.ArrayList<MirrorSpec> out = new java.util.ArrayList<>(uris.size());
        for (int i = 0; i < uris.size(); i++) {
            URI uri = uris.get(i);
            String host = uri.getHost() != null && !uri.getHost().isBlank() ? uri.getHost() : ("mirror-" + (i + 1));
            out.add(new MirrorSpec("mirror-" + (i + 1), host, uri));
        }
        return List.copyOf(out);
    }
}
