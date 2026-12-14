package dev.chiffonupdater.core.launcher;

import dev.chiffonupdater.core.env.EnvironmentSpec;

import java.net.URI;
import java.util.List;
import java.util.Objects;
import java.util.Optional;

/**
 * Validated L0 Server Descriptor ({@code chiffon-launcher.json}, Schema v1) signed on exact raw
 * UTF-8 bytes by Key A ({@code chiffon-launcher.json.sig}).
 *
 * <p>Provides static Riot/Hypergryph-style launcher showcase metadata, multi-profile channels
 * ({@code profiles[]}), and an optional pointer to the advisory L2 {@code /api/v1/status} endpoint.
 */
public record LauncherManifest(
        int schemaVersion,
        String keyId,
        String serverId,
        String displayName,
        String tagline,
        String description,
        Optional<URI> iconUrl,
        Optional<URI> bannerUrl,
        String accentColor,
        List<ExternalLink> links,
        List<BannerCard> banners,
        List<ProfileEntry> profiles,
        Optional<URI> statusUrl
) {
    public static final int CURRENT_SCHEMA_VERSION = 1;
    public static final String DEFAULT_ACCENT_COLOR = "#4A90E2";

    public record ExternalLink(
            String id,
            String label,
            URI url
    ) {
        public ExternalLink {
            Objects.requireNonNull(id, "id");
            id = id.trim();
            if (id.isEmpty()) {
                throw new IllegalArgumentException("ExternalLink id must not be blank");
            }
            Objects.requireNonNull(label, "label");
            label = label.trim();
            if (label.isEmpty()) {
                throw new IllegalArgumentException("ExternalLink label must not be blank");
            }
            Objects.requireNonNull(url, "url");
        }
    }

    public record BannerCard(
            String id,
            String title,
            String subtitle,
            URI imageUrl,
            Optional<URI> linkUrl
    ) {
        public BannerCard {
            Objects.requireNonNull(id, "id");
            id = id.trim();
            if (id.isEmpty()) {
                throw new IllegalArgumentException("BannerCard id must not be blank");
            }
            Objects.requireNonNull(title, "title");
            title = title.trim();
            if (title.isEmpty()) {
                throw new IllegalArgumentException("BannerCard title must not be blank");
            }
            subtitle = subtitle != null ? subtitle.trim() : "";
            Objects.requireNonNull(imageUrl, "imageUrl");
            linkUrl = Objects.requireNonNullElse(linkUrl, Optional.empty());
        }
    }

    public record ProfileEntry(
            String id,
            String name,
            String channel,
            URI releaseUrl,
            Optional<URI> verifyUrl,
            Optional<GameEndpoint> gameEndpoint,
            Optional<EnvironmentSpec> environment,
            boolean defaultProfile
    ) {
        public ProfileEntry {
            Objects.requireNonNull(id, "id");
            id = id.trim();
            if (id.isEmpty()) {
                throw new IllegalArgumentException("ProfileEntry id must not be blank");
            }
            Objects.requireNonNull(name, "name");
            name = name.trim();
            if (name.isEmpty()) {
                throw new IllegalArgumentException("ProfileEntry name must not be blank");
            }
            channel = (channel == null || channel.isBlank()) ? "stable" : channel.trim();
            Objects.requireNonNull(releaseUrl, "releaseUrl");
            verifyUrl = Objects.requireNonNullElse(verifyUrl, Optional.empty());
            gameEndpoint = Objects.requireNonNullElse(gameEndpoint, Optional.empty());
            environment = Objects.requireNonNullElse(environment, Optional.empty());
        }
    }

    public LauncherManifest {
        if (schemaVersion != CURRENT_SCHEMA_VERSION) {
            throw new IllegalArgumentException("Unsupported launcher manifest schema_version: " + schemaVersion);
        }
        Objects.requireNonNull(keyId, "keyId");
        keyId = keyId.trim();
        if (keyId.isEmpty()) {
            throw new IllegalArgumentException("keyId must not be blank");
        }
        Objects.requireNonNull(serverId, "serverId");
        serverId = serverId.trim();
        if (serverId.isEmpty()) {
            throw new IllegalArgumentException("serverId must not be blank");
        }
        Objects.requireNonNull(displayName, "displayName");
        displayName = displayName.trim();
        if (displayName.isEmpty()) {
            throw new IllegalArgumentException("displayName must not be blank");
        }
        tagline = tagline != null ? tagline.trim() : "";
        description = description != null ? description.trim() : "";
        iconUrl = Objects.requireNonNullElse(iconUrl, Optional.empty());
        bannerUrl = Objects.requireNonNullElse(bannerUrl, Optional.empty());
        accentColor = (accentColor == null || accentColor.isBlank()) ? DEFAULT_ACCENT_COLOR : accentColor.trim();
        links = List.copyOf(Objects.requireNonNullElse(links, List.of()));
        banners = List.copyOf(Objects.requireNonNullElse(banners, List.of()));
        profiles = List.copyOf(Objects.requireNonNullElse(profiles, List.of()));
        statusUrl = Objects.requireNonNullElse(statusUrl, Optional.empty());
    }

    public Optional<ProfileEntry> defaultProfile() {
        for (ProfileEntry p : profiles) {
            if (p.defaultProfile()) {
                return Optional.of(p);
            }
        }
        return profiles.isEmpty() ? Optional.empty() : Optional.of(profiles.get(0));
    }
}
