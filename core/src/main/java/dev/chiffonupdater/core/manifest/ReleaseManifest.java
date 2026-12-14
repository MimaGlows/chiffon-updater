package dev.chiffonupdater.core.manifest;

import dev.chiffonupdater.core.bundle.BundleSpec;
import dev.chiffonupdater.core.env.EnvironmentSpec;

import java.time.OffsetDateTime;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;
import java.util.OptionalLong;

/**
 * Validated {@code release.json} manifest model (§12.2 &amp; §12.4).
 */
public record ReleaseManifest(
        int schemaVersion,
        String version,
        String channel,
        OffsetDateTime published,
        String publishedRaw,
        String keyId,
        PackReference pack,
        Optional<AnnouncementContent> announcement,
        Map<String, FfmpegArtifact> ffmpeg,
        OptionalLong maxFileBytes,
        List<OptionalGroupSpec> optionalGroups,
        Optional<ServerIndexReference> serverIndex,
        Optional<AgreementManifest> agreement,
        Optional<EnvironmentSpec> environment,
        Optional<String> packId,
        Map<String, McefRuntimeArtifact> mcefRuntime,
        List<OptionalCategorySpec> optionalCategories,
        List<OptionalItemSpec> optionalItems,
        List<BundleSpec> bundles,
        List<BundleSpec> serverBundles
) {
    public static final int CURRENT_SCHEMA_VERSION = 1;

    public ReleaseManifest(
            int schemaVersion,
            String version,
            String channel,
            OffsetDateTime published,
            String publishedRaw,
            String keyId,
            PackReference pack,
            Optional<AnnouncementContent> announcement,
            Map<String, FfmpegArtifact> ffmpeg,
            OptionalLong maxFileBytes,
            List<OptionalGroupSpec> optionalGroups,
            Optional<ServerIndexReference> serverIndex,
            Optional<AgreementManifest> agreement,
            Optional<EnvironmentSpec> environment,
            Optional<String> packId,
            Map<String, McefRuntimeArtifact> mcefRuntime,
            List<OptionalCategorySpec> optionalCategories,
            List<OptionalItemSpec> optionalItems
    ) {
        this(
                schemaVersion,
                version,
                channel,
                published,
                publishedRaw,
                keyId,
                pack,
                announcement,
                ffmpeg,
                maxFileBytes,
                optionalGroups,
                serverIndex,
                agreement,
                environment,
                packId,
                mcefRuntime,
                optionalCategories,
                optionalItems,
                List.of(),
                List.of()
        );
    }

    public ReleaseManifest(
            int schemaVersion,
            String version,
            String channel,
            OffsetDateTime published,
            String publishedRaw,
            String keyId,
            PackReference pack,
            Optional<AnnouncementContent> announcement,
            Map<String, FfmpegArtifact> ffmpeg,
            OptionalLong maxFileBytes,
            List<OptionalGroupSpec> optionalGroups,
            Optional<ServerIndexReference> serverIndex,
            Optional<AgreementManifest> agreement,
            Optional<EnvironmentSpec> environment,
            Optional<String> packId,
            Map<String, McefRuntimeArtifact> mcefRuntime
    ) {
        this(
                schemaVersion,
                version,
                channel,
                published,
                publishedRaw,
                keyId,
                pack,
                announcement,
                ffmpeg,
                maxFileBytes,
                optionalGroups,
                serverIndex,
                agreement,
                environment,
                packId,
                mcefRuntime,
                List.of(),
                List.of()
        );
    }

    public ReleaseManifest(
            int schemaVersion,
            String version,
            String channel,
            OffsetDateTime published,
            String publishedRaw,
            String keyId,
            PackReference pack,
            Optional<AnnouncementContent> announcement,
            Map<String, FfmpegArtifact> ffmpeg,
            OptionalLong maxFileBytes,
            List<OptionalGroupSpec> optionalGroups,
            Optional<ServerIndexReference> serverIndex,
            Optional<AgreementManifest> agreement,
            Optional<EnvironmentSpec> environment,
            Optional<String> packId
    ) {
        this(
                schemaVersion,
                version,
                channel,
                published,
                publishedRaw,
                keyId,
                pack,
                announcement,
                ffmpeg,
                maxFileBytes,
                optionalGroups,
                serverIndex,
                agreement,
                environment,
                packId,
                Map.of()
        );
    }

    public ReleaseManifest(
            int schemaVersion,
            String version,
            String channel,
            OffsetDateTime published,
            String publishedRaw,
            String keyId,
            PackReference pack,
            Optional<AnnouncementContent> announcement,
            Map<String, FfmpegArtifact> ffmpeg,
            OptionalLong maxFileBytes,
            List<OptionalGroupSpec> optionalGroups,
            Optional<ServerIndexReference> serverIndex,
            Optional<AgreementManifest> agreement,
            Optional<EnvironmentSpec> environment
    ) {
        this(
                schemaVersion,
                version,
                channel,
                published,
                publishedRaw,
                keyId,
                pack,
                announcement,
                ffmpeg,
                maxFileBytes,
                optionalGroups,
                serverIndex,
                agreement,
                environment,
                Optional.empty()
        );
    }

    public ReleaseManifest(
            int schemaVersion,
            String version,
            String channel,
            OffsetDateTime published,
            String publishedRaw,
            String keyId,
            PackReference pack,
            Optional<AnnouncementContent> announcement,
            Map<String, FfmpegArtifact> ffmpeg,
            OptionalLong maxFileBytes,
            List<OptionalGroupSpec> optionalGroups,
            Optional<ServerIndexReference> serverIndex,
            Optional<AgreementManifest> agreement
    ) {
        this(
                schemaVersion,
                version,
                channel,
                published,
                publishedRaw,
                keyId,
                pack,
                announcement,
                ffmpeg,
                maxFileBytes,
                optionalGroups,
                serverIndex,
                agreement,
                Optional.empty()
        );
    }

    public ReleaseManifest(
            int schemaVersion,
            String version,
            String channel,
            OffsetDateTime published,
            String publishedRaw,
            String keyId,
            PackReference pack,
            Optional<AnnouncementContent> announcement,
            Map<String, FfmpegArtifact> ffmpeg,
            OptionalLong maxFileBytes,
            List<OptionalGroupSpec> optionalGroups,
            Optional<ServerIndexReference> serverIndex
    ) {
        this(
                schemaVersion,
                version,
                channel,
                published,
                publishedRaw,
                keyId,
                pack,
                announcement,
                ffmpeg,
                maxFileBytes,
                optionalGroups,
                serverIndex,
                Optional.empty(),
                Optional.empty()
        );
    }

    public ReleaseManifest(
            int schemaVersion,
            String version,
            String channel,
            OffsetDateTime published,
            String publishedRaw,
            String keyId,
            PackReference pack,
            Optional<AnnouncementContent> announcement,
            Map<String, FfmpegArtifact> ffmpeg,
            OptionalLong maxFileBytes,
            List<OptionalGroupSpec> optionalGroups
    ) {
        this(
                schemaVersion,
                version,
                channel,
                published,
                publishedRaw,
                keyId,
                pack,
                announcement,
                ffmpeg,
                maxFileBytes,
                optionalGroups,
                Optional.empty(),
                Optional.empty(),
                Optional.empty()
        );
    }

    public ReleaseManifest {
        Objects.requireNonNull(version, "version");
        Objects.requireNonNull(channel, "channel");
        Objects.requireNonNull(published, "published");
        Objects.requireNonNull(publishedRaw, "publishedRaw");
        Objects.requireNonNull(keyId, "keyId");
        Objects.requireNonNull(pack, "pack");
        Objects.requireNonNull(announcement, "announcement");
        ffmpeg = Collections.unmodifiableMap(new LinkedHashMap<>(Objects.requireNonNull(ffmpeg, "ffmpeg")));
        Objects.requireNonNull(maxFileBytes, "maxFileBytes");
        optionalGroups = List.copyOf(Objects.requireNonNull(optionalGroups, "optionalGroups"));
        Objects.requireNonNull(serverIndex, "serverIndex");
        agreement = Objects.requireNonNullElse(agreement, Optional.empty());
        environment = Objects.requireNonNullElse(environment, Optional.empty());
        packId = Objects.requireNonNullElse(packId, Optional.empty());
        mcefRuntime = Collections.unmodifiableMap(new LinkedHashMap<>(Objects.requireNonNullElse(mcefRuntime, Map.of())));
        optionalCategories = List.copyOf(Objects.requireNonNullElse(optionalCategories, List.of()));
        optionalItems = List.copyOf(Objects.requireNonNullElse(optionalItems, List.of()));
        bundles = List.copyOf(Objects.requireNonNullElse(bundles, List.of()));
        serverBundles = List.copyOf(Objects.requireNonNullElse(serverBundles, List.of()));
    }

    public boolean hasOptionalContent() {
        return !optionalItems.isEmpty() || !optionalGroups.isEmpty();
    }
}
