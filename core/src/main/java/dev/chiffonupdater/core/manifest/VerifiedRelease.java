package dev.chiffonupdater.core.manifest;

import dev.chiffonupdater.core.crypto.SignatureVerificationResult;
import dev.chiffonupdater.core.crypto.TrustedKey;

import java.util.Objects;

/**
 * Cryptographically verified {@code release.json} artifact along with its raw wire bytes and audit record.
 */
public record VerifiedRelease(
        ReleaseManifest manifest,
        byte[] rawBytes,
        String releaseSha256,
        TrustedKey signingKey,
        SignatureVerificationResult verificationResult
) {
    public VerifiedRelease {
        Objects.requireNonNull(manifest, "manifest");
        rawBytes = Objects.requireNonNull(rawBytes, "rawBytes").clone();
        Objects.requireNonNull(releaseSha256, "releaseSha256");
        Objects.requireNonNull(signingKey, "signingKey");
        Objects.requireNonNull(verificationResult, "verificationResult");
    }

    @Override
    public byte[] rawBytes() {
        return rawBytes.clone();
    }
}
