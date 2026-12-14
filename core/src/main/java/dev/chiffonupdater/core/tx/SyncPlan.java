package dev.chiffonupdater.core.tx;

import dev.chiffonupdater.core.bundle.BundleSpec;
import dev.chiffonupdater.core.ffmpeg.RuntimePlatform;
import dev.chiffonupdater.core.progress.ChangeSummary;
import dev.chiffonupdater.core.state.ManagedFileRecord;

import java.net.URI;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;

/**
 * In-memory output of the {@code plan} phase (FR-5.1, FR-9.5, FR-9.13).
 */
public record SyncPlan(
        String targetVersion,
        RuntimePlatform platform,
        String indexHash,
        String keyId,
        ChangeSummary summary,
        List<PlannedOperation> operations,
        Map<String, ManagedFileRecord> retainedManagedFiles,
        boolean stateWasValid,
        List<BackupMove> backupMoves,
        List<BundleSpec> availableBundles,
        List<URI> mirrorBaseUris
) {
    public SyncPlan(
            String targetVersion,
            RuntimePlatform platform,
            String indexHash,
            String keyId,
            ChangeSummary summary,
            List<PlannedOperation> operations,
            Map<String, ManagedFileRecord> retainedManagedFiles,
            boolean stateWasValid,
            List<BackupMove> backupMoves
    ) {
        this(
                targetVersion,
                platform,
                indexHash,
                keyId,
                summary,
                operations,
                retainedManagedFiles,
                stateWasValid,
                backupMoves,
                List.of(),
                List.of()
        );
    }

    public SyncPlan(
            String targetVersion,
            RuntimePlatform platform,
            String indexHash,
            String keyId,
            ChangeSummary summary,
            List<PlannedOperation> operations,
            Map<String, ManagedFileRecord> retainedManagedFiles,
            boolean stateWasValid
    ) {
        this(
                targetVersion,
                platform,
                indexHash,
                keyId,
                summary,
                operations,
                retainedManagedFiles,
                stateWasValid,
                List.of(),
                List.of(),
                List.of()
        );
    }

    public SyncPlan {
        Objects.requireNonNull(targetVersion, "targetVersion");
        Objects.requireNonNull(platform, "platform");
        Objects.requireNonNull(indexHash, "indexHash");
        Objects.requireNonNull(keyId, "keyId");
        Objects.requireNonNull(summary, "summary");
        operations = List.copyOf(Objects.requireNonNull(operations, "operations"));
        retainedManagedFiles = Collections.unmodifiableMap(
                new LinkedHashMap<>(Objects.requireNonNull(retainedManagedFiles, "retainedManagedFiles"))
        );
        backupMoves = List.copyOf(Objects.requireNonNullElse(backupMoves, List.of()));
        availableBundles = List.copyOf(Objects.requireNonNullElse(availableBundles, List.of()));
        mirrorBaseUris = List.copyOf(Objects.requireNonNullElse(mirrorBaseUris, List.of()));
    }

    public boolean isNoOp() {
        return operations.isEmpty() && backupMoves.isEmpty();
    }

    public SyncPlan withBackupMoves(List<BackupMove> nextBackupMoves) {
        return new SyncPlan(
                targetVersion,
                platform,
                indexHash,
                keyId,
                summary,
                operations,
                retainedManagedFiles,
                stateWasValid,
                nextBackupMoves,
                availableBundles,
                mirrorBaseUris
        );
    }

    public SyncPlan withBundles(List<BundleSpec> nextBundles, List<URI> nextMirrorBaseUris) {
        return new SyncPlan(
                targetVersion,
                platform,
                indexHash,
                keyId,
                summary,
                operations,
                retainedManagedFiles,
                stateWasValid,
                backupMoves,
                nextBundles,
                nextMirrorBaseUris
        );
    }
}
