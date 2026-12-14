package dev.chiffonupdater.core.launcher;

import dev.chiffonupdater.core.crypto.SignatureVerificationResult;
import dev.chiffonupdater.core.crypto.TrustedKey;

import java.util.Arrays;
import java.util.Objects;

/**
 * Cryptographically verified L0 {@link LauncherManifest} bound to the exact untouched raw wire bytes
 * whose Ed25519 signature passed Key A verification.
 */
public record VerifiedLauncherManifest(
        LauncherManifest manifest,
        byte[] rawBytes,
        String payloadSha256,
        TrustedKey signingKey,
        SignatureVerificationResult signatureAudit
) {
    public VerifiedLauncherManifest {
        Objects.requireNonNull(manifest, "manifest");
        Objects.requireNonNull(rawBytes, "rawBytes");
        rawBytes = Arrays.copyOf(rawBytes, rawBytes.length);
        Objects.requireNonNull(payloadSha256, "payloadSha256");
        Objects.requireNonNull(signingKey, "signingKey");
        Objects.requireNonNull(signatureAudit, "signatureAudit");
    }

    @Override
    public byte[] rawBytes() {
        return Arrays.copyOf(rawBytes, rawBytes.length);
    }
}
