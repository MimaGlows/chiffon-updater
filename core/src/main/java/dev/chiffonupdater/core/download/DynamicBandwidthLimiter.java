package dev.chiffonupdater.core.download;

import java.util.concurrent.atomic.AtomicLong;

/**
 * Shared thread-safe token-bucket bandwidth limiter backed by an {@link AtomicLong} byte/second cap.
 * A limit of {@code 0} means unlimited. Updating the limit takes effect within milliseconds (< 1s).
 */
public final class DynamicBandwidthLimiter {
    private static final long MIN_BURST_BYTES = 16L * 1024L;
    private static final long MAX_WAIT_SLICE_MS = 50L;

    private final AtomicLong maxBytesPerSecond;
    private final Object bucketLock = new Object();
    private double availableTokens;
    private long lastRefillNanos;

    public DynamicBandwidthLimiter() {
        this(0L);
    }

    public DynamicBandwidthLimiter(long initialBytesPerSecond) {
        long clamped = Math.max(0L, initialBytesPerSecond);
        this.maxBytesPerSecond = new AtomicLong(clamped);
        this.lastRefillNanos = System.nanoTime();
        this.availableTokens = clamped > 0L ? Math.max(MIN_BURST_BYTES, clamped / 4.0) : 0.0;
    }

    public long limitBytesPerSecond() {
        return maxBytesPerSecond.get();
    }

    public long limitKbps() {
        long bps = maxBytesPerSecond.get();
        return bps <= 0L ? 0L : bps / 1024L;
    }

    public void setLimitKbps(long kbps) {
        long safeKbps = Math.max(0L, kbps);
        long bps = safeKbps == 0L ? 0L : (safeKbps > (Long.MAX_VALUE / 1024L) ? Long.MAX_VALUE : safeKbps * 1024L);
        setLimitBytesPerSecond(bps);
    }

    public void setLimitBytesPerSecond(long bytesPerSecond) {
        long clamped = Math.max(0L, bytesPerSecond);
        synchronized (bucketLock) {
            long prev = maxBytesPerSecond.getAndSet(clamped);
            long now = System.nanoTime();
            lastRefillNanos = now;
            if (clamped > 0L) {
                double maxBurst = maxBurstBytes(clamped);
                if (prev == 0L) {
                    // Transitioning from unlimited -> limited: start with a small initial burst so throttling engages immediately
                    availableTokens = Math.min(MIN_BURST_BYTES, maxBurst);
                } else {
                    availableTokens = Math.min(availableTokens, maxBurst);
                }
            }
            bucketLock.notifyAll();
        }
    }

    /**
     * Blocks as needed to consume {@code bytes} from the shared token bucket, waking immediately on
     * limit relaxation or thread interruption.
     */
    public void acquire(int bytes) throws InterruptedException {
        if (bytes <= 0 || maxBytesPerSecond.get() <= 0L) {
            return;
        }
        synchronized (bucketLock) {
            while (true) {
                long limit = maxBytesPerSecond.get();
                if (limit <= 0L) {
                    return;
                }
                long now = System.nanoTime();
                long elapsedNanos = Math.max(0L, now - lastRefillNanos);
                lastRefillNanos = now;

                double maxBurst = maxBurstBytes(limit);
                availableTokens = Math.min(maxBurst, availableTokens + (elapsedNanos * (double) limit) / 1_000_000_000.0);

                if (availableTokens >= bytes) {
                    availableTokens -= bytes;
                    return;
                }

                // Allow single read chunk larger than maxBurst once bucket is full
                if (bytes > maxBurst && availableTokens >= maxBurst - 1.0) {
                    availableTokens -= bytes;
                    return;
                }

                double deficit = bytes - availableTokens;
                long waitMs = (long) Math.ceil((deficit / (double) limit) * 1000.0);
                long sliceMs = Math.max(1L, Math.min(MAX_WAIT_SLICE_MS, waitMs));
                bucketLock.wait(sliceMs);
            }
        }
    }

    private static double maxBurstBytes(long limitBytesPerSecond) {
        // Keep burst tight (~250ms, min 16 KiB) so rate changes settle well under 1 second
        return Math.max((double) MIN_BURST_BYTES, limitBytesPerSecond * 0.25);
    }
}
