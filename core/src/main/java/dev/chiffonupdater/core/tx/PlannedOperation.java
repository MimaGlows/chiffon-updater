package dev.chiffonupdater.core.tx;

import dev.chiffonupdater.core.crypto.HashAlgorithm;
import dev.chiffonupdater.core.manifest.FfmpegArtifact;
import dev.chiffonupdater.core.manifest.McefRuntimeArtifact;
import dev.chiffonupdater.core.packwiz.PackFileSpec;
import dev.chiffonupdater.core.state.InstalledMcefRuntimeRecord;

import java.util.Objects;

/**
 * Single planned operation in a {@link SyncPlan}.
 */
public record PlannedOperation(
        OperationType type,
        String targetRelativePath,
        HashAlgorithm hashAlgorithm,
        String expectedHash,
        PackFileSpec packFileSpec,
        FfmpegArtifact ffmpegArtifact,
        String reason,
        McefRuntimeArtifact mcefRuntimeArtifact,
        InstalledMcefRuntimeRecord mcefRuntimeToRemove
) {
    public PlannedOperation(
            OperationType type,
            String targetRelativePath,
            HashAlgorithm hashAlgorithm,
            String expectedHash,
            PackFileSpec packFileSpec,
            FfmpegArtifact ffmpegArtifact,
            String reason
    ) {
        this(type, targetRelativePath, hashAlgorithm, expectedHash, packFileSpec, ffmpegArtifact, reason, null, null);
    }

    public PlannedOperation {
        Objects.requireNonNull(type, "type");
        Objects.requireNonNull(targetRelativePath, "targetRelativePath");
        Objects.requireNonNull(hashAlgorithm, "hashAlgorithm");
        Objects.requireNonNull(expectedHash, "expectedHash");
    }

    public static PlannedOperation add(PackFileSpec spec, String reason) {
        return new PlannedOperation(
                spec.extractZip() ? OperationType.EXTRACT_ZIP : OperationType.ADD,
                spec.relativePath(),
                spec.hashFormat(),
                spec.expectedHash(),
                spec,
                null,
                reason
        );
    }

    public static PlannedOperation update(PackFileSpec spec, String reason) {
        return new PlannedOperation(
                spec.extractZip() ? OperationType.EXTRACT_ZIP : OperationType.UPDATE,
                spec.relativePath(),
                spec.hashFormat(),
                spec.expectedHash(),
                spec,
                null,
                reason
        );
    }

    public static PlannedOperation delete(String relativePath, HashAlgorithm hashAlgorithm, String expectedLocalHash) {
        return new PlannedOperation(
                OperationType.DELETE,
                relativePath,
                hashAlgorithm,
                expectedLocalHash,
                null,
                null,
                "Removed from manifest with unchanged local hash"
        );
    }

    public static PlannedOperation installFfmpeg(String targetRelativePath, FfmpegArtifact artifact, String reason) {
        return new PlannedOperation(
                OperationType.INSTALL_FFMPEG,
                targetRelativePath,
                HashAlgorithm.SHA256,
                artifact.binarySha256(),
                null,
                artifact,
                reason
        );
    }

    public static PlannedOperation installMcefRuntime(McefRuntimeArtifact artifact, String reason) {
        return new PlannedOperation(
                OperationType.INSTALL_MCEF_RUNTIME,
                artifact.targetDir(),
                HashAlgorithm.SHA256,
                artifact.archiveSha256(),
                null,
                null,
                reason,
                artifact,
                null
        );
    }

    public static PlannedOperation removeMcefRuntime(InstalledMcefRuntimeRecord existing, String reason) {
        return new PlannedOperation(
                OperationType.REMOVE_MCEF_RUNTIME,
                existing.targetDir(),
                HashAlgorithm.SHA256,
                existing.archiveSha256(),
                null,
                null,
                reason,
                null,
                existing
        );
    }
}
