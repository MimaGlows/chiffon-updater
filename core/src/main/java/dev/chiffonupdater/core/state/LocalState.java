package dev.chiffonupdater.core.state;

import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;

/**
 * Immutable local instance state model persisted in {@code <instance>/.chiffon-state.json} (§12.4).
 */
public record LocalState(
        int schemaVersion,
        String installedVersion,
        String platform,
        String indexHash,
        String lastKeyId,
        Map<String, ManagedFileRecord> managedFiles,
        Optional<InstalledFfmpegRecord> ffmpeg,
        Optional<RestartAttemptRecord> restartAttempts,
        Optional<SameVersionLoopRecord> sameVersionLoop,
        String sourceId,
        String acceptedAgreementSha256,
        Optional<InstalledMcefRuntimeRecord> mcefRuntime
) {
    public static final int CURRENT_SCHEMA_VERSION = 1;

    public LocalState(
            int schemaVersion,
            String installedVersion,
            String platform,
            String indexHash,
            String lastKeyId,
            Map<String, ManagedFileRecord> managedFiles,
            Optional<InstalledFfmpegRecord> ffmpeg,
            Optional<RestartAttemptRecord> restartAttempts,
            Optional<SameVersionLoopRecord> sameVersionLoop,
            String sourceId,
            String acceptedAgreementSha256
    ) {
        this(
                schemaVersion,
                installedVersion,
                platform,
                indexHash,
                lastKeyId,
                managedFiles,
                ffmpeg,
                restartAttempts,
                sameVersionLoop,
                sourceId,
                acceptedAgreementSha256,
                Optional.empty()
        );
    }

    public LocalState(
            int schemaVersion,
            String installedVersion,
            String platform,
            String indexHash,
            String lastKeyId,
            Map<String, ManagedFileRecord> managedFiles,
            Optional<InstalledFfmpegRecord> ffmpeg,
            Optional<RestartAttemptRecord> restartAttempts,
            Optional<SameVersionLoopRecord> sameVersionLoop,
            String sourceId
    ) {
        this(
                schemaVersion,
                installedVersion,
                platform,
                indexHash,
                lastKeyId,
                managedFiles,
                ffmpeg,
                restartAttempts,
                sameVersionLoop,
                sourceId,
                null
        );
    }

    public LocalState(
            int schemaVersion,
            String installedVersion,
            String platform,
            String indexHash,
            String lastKeyId,
            Map<String, ManagedFileRecord> managedFiles,
            Optional<InstalledFfmpegRecord> ffmpeg,
            Optional<RestartAttemptRecord> restartAttempts,
            Optional<SameVersionLoopRecord> sameVersionLoop
    ) {
        this(
                schemaVersion,
                installedVersion,
                platform,
                indexHash,
                lastKeyId,
                managedFiles,
                ffmpeg,
                restartAttempts,
                sameVersionLoop,
                null,
                null
        );
    }

    public LocalState(
            int schemaVersion,
            String installedVersion,
            String platform,
            String indexHash,
            String lastKeyId,
            Map<String, ManagedFileRecord> managedFiles,
            Optional<InstalledFfmpegRecord> ffmpeg,
            Optional<RestartAttemptRecord> restartAttempts
    ) {
        this(
                schemaVersion,
                installedVersion,
                platform,
                indexHash,
                lastKeyId,
                managedFiles,
                ffmpeg,
                restartAttempts,
                Optional.empty(),
                null,
                null
        );
    }

    public LocalState {
        if (schemaVersion <= 0) {
            throw new IllegalArgumentException("schemaVersion must be positive");
        }
        managedFiles = Collections.unmodifiableMap(new LinkedHashMap<>(Objects.requireNonNull(managedFiles, "managedFiles")));
        Objects.requireNonNull(ffmpeg, "ffmpeg");
        Objects.requireNonNull(restartAttempts, "restartAttempts");
        Objects.requireNonNull(sameVersionLoop, "sameVersionLoop");
        if (sourceId != null && sourceId.isBlank()) {
            sourceId = null;
        }
        if (acceptedAgreementSha256 != null && acceptedAgreementSha256.isBlank()) {
            acceptedAgreementSha256 = null;
        }
        mcefRuntime = Objects.requireNonNullElse(mcefRuntime, Optional.empty());
    }

    public static LocalState empty() {
        return new LocalState(
                CURRENT_SCHEMA_VERSION,
                null,
                null,
                null,
                null,
                Map.of(),
                Optional.empty(),
                Optional.empty(),
                Optional.empty(),
                null,
                null,
                Optional.empty()
        );
    }

    public LocalState withRestartAttempts(Optional<RestartAttemptRecord> newRestartAttempts) {
        return new LocalState(
                schemaVersion,
                installedVersion,
                platform,
                indexHash,
                lastKeyId,
                managedFiles,
                ffmpeg,
                Objects.requireNonNull(newRestartAttempts, "newRestartAttempts"),
                sameVersionLoop,
                sourceId,
                acceptedAgreementSha256,
                mcefRuntime
        );
    }

    public LocalState withSameVersionLoop(Optional<SameVersionLoopRecord> newSameVersionLoop) {
        return new LocalState(
                schemaVersion,
                installedVersion,
                platform,
                indexHash,
                lastKeyId,
                managedFiles,
                ffmpeg,
                restartAttempts,
                Objects.requireNonNull(newSameVersionLoop, "newSameVersionLoop"),
                sourceId,
                acceptedAgreementSha256,
                mcefRuntime
        );
    }

    public LocalState withFfmpeg(Optional<InstalledFfmpegRecord> newFfmpeg) {
        return new LocalState(
                schemaVersion,
                installedVersion,
                platform,
                indexHash,
                lastKeyId,
                managedFiles,
                Objects.requireNonNull(newFfmpeg, "newFfmpeg"),
                restartAttempts,
                sameVersionLoop,
                sourceId,
                acceptedAgreementSha256,
                mcefRuntime
        );
    }

    public LocalState withMcefRuntime(Optional<InstalledMcefRuntimeRecord> newMcefRuntime) {
        return new LocalState(
                schemaVersion,
                installedVersion,
                platform,
                indexHash,
                lastKeyId,
                managedFiles,
                ffmpeg,
                restartAttempts,
                sameVersionLoop,
                sourceId,
                acceptedAgreementSha256,
                Objects.requireNonNull(newMcefRuntime, "newMcefRuntime")
        );
    }

    public LocalState withSourceId(String nextSourceId) {
        String preservedAgreement = Objects.equals(nextSourceId, sourceId) ? acceptedAgreementSha256 : null;
        return new LocalState(
                schemaVersion,
                installedVersion,
                platform,
                indexHash,
                lastKeyId,
                managedFiles,
                ffmpeg,
                restartAttempts,
                sameVersionLoop,
                nextSourceId,
                preservedAgreement,
                mcefRuntime
        );
    }

    public LocalState withAcceptedAgreement(String nextSourceId, String agreementSha256) {
        return new LocalState(
                schemaVersion,
                installedVersion,
                platform,
                indexHash,
                lastKeyId,
                managedFiles,
                ffmpeg,
                restartAttempts,
                sameVersionLoop,
                nextSourceId,
                agreementSha256,
                mcefRuntime
        );
    }

    /**
     * Returns the installed pack version as an {@link Optional}, empty if no version has been installed yet
     * or if the recorded value is blank. Intended for read-only version queries (e.g. V2 server/LAN comparison).
     */
    public Optional<String> installedVersionOptional() {
        if (installedVersion == null || installedVersion.isBlank()) {
            return Optional.empty();
        }
        return Optional.of(installedVersion);
    }
}
