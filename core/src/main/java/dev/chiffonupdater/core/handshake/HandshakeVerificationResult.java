package dev.chiffonupdater.core.handshake;

import java.util.Objects;
import java.util.Optional;

/**
 * Outcome of second-anchor handshake verification (FR-3.12 ~ FR-3.19b).
 */
public record HandshakeVerificationResult(
        Status status,
        Optional<HandshakePayload> payload,
        Optional<String> keyBFingerprint,
        Optional<String> warningMessage
) {
    public enum Status {
        SKIPPED_NOT_CONFIGURED,
        VERIFIED,
        WARN_UNREACHABLE_OR_TIMEOUT,
        WARN_INVALID_SIGNATURE,
        WARN_FINGERPRINT_MISMATCH
    }

    public HandshakeVerificationResult {
        Objects.requireNonNull(status, "status");
        Objects.requireNonNull(payload, "payload");
        Objects.requireNonNull(keyBFingerprint, "keyBFingerprint");
        Objects.requireNonNull(warningMessage, "warningMessage");
    }

    public static HandshakeVerificationResult skipped() {
        return new HandshakeVerificationResult(
                Status.SKIPPED_NOT_CONFIGURED,
                Optional.empty(),
                Optional.empty(),
                Optional.empty()
        );
    }

    public static HandshakeVerificationResult verified(HandshakePayload payload, String keyBShortFingerprint) {
        return new HandshakeVerificationResult(
                Status.VERIFIED,
                Optional.of(Objects.requireNonNull(payload, "payload")),
                Optional.ofNullable(keyBShortFingerprint),
                Optional.empty()
        );
    }

    public static HandshakeVerificationResult warning(Status status, String keyBShortFingerprint, String warning) {
        if (status == Status.VERIFIED || status == Status.SKIPPED_NOT_CONFIGURED) {
            throw new IllegalArgumentException("Expected warning status, got " + status);
        }
        return new HandshakeVerificationResult(
                status,
                Optional.empty(),
                Optional.ofNullable(keyBShortFingerprint),
                Optional.of(Objects.requireNonNull(warning, "warning"))
        );
    }

    public boolean isVerified() {
        return status == Status.VERIFIED;
    }

    public Optional<LiveNotice> liveNotice() {
        return isVerified() ? payload.flatMap(HandshakePayload::liveNotice) : Optional.empty();
    }

    public Optional<DownloadAuthDescriptor> downloadAuth() {
        return isVerified() ? payload.flatMap(HandshakePayload::downloadAuth) : Optional.empty();
    }

    public Optional<MaintenanceStatus> maintenance() {
        return isVerified() ? payload.flatMap(HandshakePayload::maintenance) : Optional.empty();
    }

    public boolean isMaintenanceEnabled() {
        return maintenance().map(MaintenanceStatus::enabled).orElse(false);
    }
}
