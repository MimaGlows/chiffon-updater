package dev.chiffonupdater.core.download;

import dev.chiffonupdater.core.config.UpdaterConfig;

import java.time.Duration;
import java.util.Objects;
import java.util.OptionalLong;

/**
 * Tuning and safety limits for {@link DownloadEngine} (FR-9.2, FR-9.4, FR-9.9).
 */
public record DownloadConfig(
        int concurrency,
        long defaultMaxFileBytes,
        int maxRetries,
        Duration connectTimeout,
        Duration requestTimeout,
        Duration initialBackoff,
        int maxRedirects,
        long resumeThresholdBytes,
        Duration readTimeout
) {
    /** Default per-file streaming hard limit: 512 MiB (FR-9.9). */
    public static final long DEFAULT_MAX_FILE_BYTES = 512L * 1024 * 1024;
    /** Default minimum file size eligible for HTTP Range resume (4 MiB, FR-9.4). */
    public static final long DEFAULT_RESUME_THRESHOLD_BYTES = 4L * 1024 * 1024;
    /** Default per-read socket stall timeout to prevent hanging on stalled CDN origins. */
    public static final Duration DEFAULT_READ_TIMEOUT = Duration.ofSeconds(30);
    public static final int DEFAULT_MAX_RETRIES = 3;
    public static final int DEFAULT_MAX_REDIRECTS = 5;

    public DownloadConfig(
            int concurrency,
            long defaultMaxFileBytes,
            int maxRetries,
            Duration connectTimeout,
            Duration requestTimeout,
            Duration initialBackoff,
            int maxRedirects
    ) {
        this(
                concurrency,
                defaultMaxFileBytes,
                maxRetries,
                connectTimeout,
                requestTimeout,
                initialBackoff,
                maxRedirects,
                DEFAULT_RESUME_THRESHOLD_BYTES,
                DEFAULT_READ_TIMEOUT
        );
    }

    public DownloadConfig(
            int concurrency,
            long defaultMaxFileBytes,
            int maxRetries,
            Duration connectTimeout,
            Duration requestTimeout,
            Duration initialBackoff,
            int maxRedirects,
            long resumeThresholdBytes
    ) {
        this(
                concurrency,
                defaultMaxFileBytes,
                maxRetries,
                connectTimeout,
                requestTimeout,
                initialBackoff,
                maxRedirects,
                resumeThresholdBytes,
                DEFAULT_READ_TIMEOUT
        );
    }

    public DownloadConfig {
        if (concurrency < UpdaterConfig.MIN_CONCURRENCY || concurrency > UpdaterConfig.MAX_CONCURRENCY) {
            throw new IllegalArgumentException("concurrency must be in [" + UpdaterConfig.MIN_CONCURRENCY
                    + ", " + UpdaterConfig.MAX_CONCURRENCY + "], got " + concurrency);
        }
        if (defaultMaxFileBytes <= 0) {
            throw new IllegalArgumentException("defaultMaxFileBytes must be positive");
        }
        if (maxRetries < 0 || maxRetries > 10) {
            throw new IllegalArgumentException("maxRetries must be in [0, 10], got " + maxRetries);
        }
        Objects.requireNonNull(connectTimeout, "connectTimeout");
        Objects.requireNonNull(requestTimeout, "requestTimeout");
        Objects.requireNonNull(initialBackoff, "initialBackoff");
        Objects.requireNonNull(readTimeout, "readTimeout");
        if (readTimeout.isZero() || readTimeout.isNegative()) {
            throw new IllegalArgumentException("readTimeout must be positive, got " + readTimeout);
        }
        if (maxRedirects < 0 || maxRedirects > 10) {
            throw new IllegalArgumentException("maxRedirects must be in [0, 10]");
        }
        if (resumeThresholdBytes < 0) {
            throw new IllegalArgumentException("resumeThresholdBytes must be >= 0");
        }
    }

    public static DownloadConfig defaults() {
        return defaults(UpdaterConfig.DEFAULT_CONCURRENCY);
    }

    public static DownloadConfig defaults(int concurrency) {
        return new DownloadConfig(
                concurrency,
                DEFAULT_MAX_FILE_BYTES,
                DEFAULT_MAX_RETRIES,
                Duration.ofSeconds(15),
                Duration.ofMinutes(5),
                Duration.ofMillis(400),
                DEFAULT_MAX_REDIRECTS
        );
    }

    /**
     * Resolves the effective per-file byte limit: honors {@code release.json}'s {@code max_file_bytes}
     * (tightening or relaxing as declared in the signed manifest), otherwise falls back to {@link #defaultMaxFileBytes}.
     */
    public long resolveEffectiveMaxFileBytes(OptionalLong manifestMaxFileBytes) {
        if (manifestMaxFileBytes != null && manifestMaxFileBytes.isPresent()) {
            long declared = manifestMaxFileBytes.getAsLong();
            if (declared <= 0) {
                throw new IllegalArgumentException("Declared max_file_bytes must be positive: " + declared);
            }
            return declared;
        }
        return defaultMaxFileBytes;
    }
}
