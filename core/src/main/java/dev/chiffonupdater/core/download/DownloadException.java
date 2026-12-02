package dev.chiffonupdater.core.download;

import java.io.IOException;
import java.net.URI;
import java.util.List;
import java.util.Objects;

/**
 * Structured exception carrying full download diagnostics for error pages and logs (FR-4.5, FR-8.6, FR-9.8, FR-9.9).
 */
public final class DownloadException extends IOException {
    private final DownloadFailureReason reason;
    private final List<URI> attemptedUrls;
    private final int lastHttpStatus;
    private final String expectedHash;
    private final String actualHash;
    private final long elapsedMillis;
    private final String userHint;

    public DownloadException(
            DownloadFailureReason reason,
            String message,
            List<URI> attemptedUrls,
            int lastHttpStatus,
            String expectedHash,
            String actualHash,
            long elapsedMillis,
            String userHint,
            Throwable cause
    ) {
        super(message, cause);
        this.reason = Objects.requireNonNull(reason, "reason");
        this.attemptedUrls = List.copyOf(Objects.requireNonNull(attemptedUrls, "attemptedUrls"));
        this.lastHttpStatus = lastHttpStatus;
        this.expectedHash = expectedHash;
        this.actualHash = actualHash;
        this.elapsedMillis = elapsedMillis;
        this.userHint = userHint;
    }

    public DownloadFailureReason reason() {
        return reason;
    }

    public List<URI> attemptedUrls() {
        return attemptedUrls;
    }

    public int lastHttpStatus() {
        return lastHttpStatus;
    }

    public String expectedHash() {
        return expectedHash;
    }

    public String actualHash() {
        return actualHash;
    }

    public long elapsedMillis() {
        return elapsedMillis;
    }

    public String userHint() {
        return userHint;
    }
}
