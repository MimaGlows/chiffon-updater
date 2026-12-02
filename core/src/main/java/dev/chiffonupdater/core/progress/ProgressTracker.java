package dev.chiffonupdater.core.progress;

import java.time.Instant;
import java.util.Objects;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicLong;
import java.util.concurrent.atomic.AtomicReference;
import java.util.concurrent.atomic.LongAdder;
import java.util.function.LongSupplier;

/**
 * Thread-safe progress publisher holding the latest immutable {@link ProgressSnapshot}.
 *
 * <p>UI threads may poll {@link #snapshot()} lock-free every frame or register via {@link #subscribe(ProgressListener)}.
 * Byte throughput is smoothed via an exponential moving average (EMA) to avoid jittery ETA display.
 */
public final class ProgressTracker {
    private static final double EMA_ALPHA = 0.25;
    private static final long MIN_SAMPLE_NANOS = 100_000_000L; // 100ms

    private final LongSupplier nanoTimeSource;
    private final AtomicReference<ProgressSnapshot> latest = new AtomicReference<>(ProgressSnapshot.idle());
    private final CopyOnWriteArrayList<ProgressListener> listeners = new CopyOnWriteArrayList<>();

    private final LongAdder downloadedBytes = new LongAdder();
    private final AtomicLong totalBytes = new AtomicLong(-1L);
    private final AtomicInteger totalItems = new AtomicInteger(0);
    private final AtomicInteger completedItems = new AtomicInteger(0);

    private final Object stateLock = new Object();
    private SyncPhase phase = SyncPhase.IDLE;
    private String currentVersion;
    private String targetVersion;
    private ChangeSummary changeSummary;
    private String currentItemPath;
    private String statusMessage = "";

    private long lastSampleNanos;
    private long lastSampleBytes = 0L;
    private double emaBytesPerSecond = 0.0;

    public ProgressTracker() {
        this(System::nanoTime);
    }

    public ProgressTracker(LongSupplier nanoTimeSource) {
        this.nanoTimeSource = Objects.requireNonNull(nanoTimeSource, "nanoTimeSource");
        this.lastSampleNanos = nanoTimeSource.getAsLong();
    }

    public ProgressSnapshot snapshot() {
        return latest.get();
    }

    /**
     * Subscribes a listener and immediately delivers the current snapshot.
     * Returns an {@link AutoCloseable} handle to unsubscribe cleanly.
     */
    public AutoCloseable subscribe(ProgressListener listener) {
        Objects.requireNonNull(listener, "listener");
        listeners.add(listener);
        deliverSafely(listener, latest.get());
        return () -> listeners.remove(listener);
    }

    public void setVersions(String currentVersion, String targetVersion) {
        synchronized (stateLock) {
            this.currentVersion = currentVersion;
            this.targetVersion = targetVersion;
            publishLocked();
        }
    }

    public void setChangeSummary(ChangeSummary summary) {
        synchronized (stateLock) {
            this.changeSummary = summary;
            if (summary != null && summary.totalBytes() > 0) {
                totalBytes.set(summary.totalBytes());
            }
            publishLocked();
        }
    }

    public void setPhase(SyncPhase newPhase, String message) {
        Objects.requireNonNull(newPhase, "newPhase");
        synchronized (stateLock) {
            this.phase = newPhase;
            this.statusMessage = message == null ? "" : message;
            publishLocked();
        }
    }

    public void resetTransferCounters(int itemsTotal, long knownTotalBytes) {
        synchronized (stateLock) {
            this.downloadedBytes.reset();
            this.totalItems.set(Math.max(0, itemsTotal));
            this.completedItems.set(0);
            this.totalBytes.set(knownTotalBytes);
            this.lastSampleNanos = nanoTimeSource.getAsLong();
            this.lastSampleBytes = 0L;
            this.emaBytesPerSecond = 0.0;
            this.currentItemPath = null;
            publishLocked();
        }
    }

    public void addKnownTotalBytes(long deltaBytes) {
        if (deltaBytes <= 0) {
            return;
        }
        totalBytes.updateAndGet(prev -> prev < 0 ? deltaBytes : prev + deltaBytes);
        synchronized (stateLock) {
            if (this.changeSummary != null && this.changeSummary.unknownSizeCount() > 0) {
                this.changeSummary = this.changeSummary.withAdditionalKnownBytes(deltaBytes);
                publishLocked();
            }
        }
    }

    public void onBytesTransferred(long deltaBytes, String itemPath) {
        if (deltaBytes <= 0) {
            return;
        }
        downloadedBytes.add(deltaBytes);
        long now = nanoTimeSource.getAsLong();
        boolean shouldPublish = false;
        synchronized (stateLock) {
            if (itemPath != null) {
                this.currentItemPath = itemPath;
            }
            long elapsedNanos = now - lastSampleNanos;
            if (elapsedNanos >= MIN_SAMPLE_NANOS) {
                long currentDownloaded = downloadedBytes.sum();
                long deltaSinceSample = Math.max(0L, currentDownloaded - lastSampleBytes);
                double instantBps = (deltaSinceSample * 1_000_000_000.0) / elapsedNanos;
                emaBytesPerSecond = emaBytesPerSecond <= 0.0
                        ? instantBps
                        : (EMA_ALPHA * instantBps) + ((1.0 - EMA_ALPHA) * emaBytesPerSecond);
                lastSampleNanos = now;
                lastSampleBytes = currentDownloaded;
                shouldPublish = true;
            }
        }
        if (shouldPublish) {
            synchronized (stateLock) {
                publishLocked();
            }
        }
    }

    public void onItemStarted(String itemPath, String message) {
        synchronized (stateLock) {
            this.currentItemPath = itemPath;
            if (message != null) {
                this.statusMessage = message;
            }
            publishLocked();
        }
    }

    public void onItemCompleted(String itemPath) {
        completedItems.incrementAndGet();
        synchronized (stateLock) {
            this.currentItemPath = itemPath;
            publishLocked();
        }
    }

    private void publishLocked() {
        long downloaded = downloadedBytes.sum();
        long totalB = totalBytes.get();
        long etaSeconds = -1L;
        if (totalB > downloaded && emaBytesPerSecond > 1.0) {
            etaSeconds = Math.max(0L, Math.round((totalB - downloaded) / emaBytesPerSecond));
        } else if (totalB > 0 && downloaded >= totalB) {
            etaSeconds = 0L;
        }
        ProgressSnapshot snapshot = new ProgressSnapshot(
                phase,
                currentVersion,
                targetVersion,
                changeSummary,
                totalItems.get(),
                completedItems.get(),
                totalB,
                downloaded,
                emaBytesPerSecond,
                etaSeconds,
                currentItemPath,
                statusMessage,
                Instant.now()
        );
        latest.set(snapshot);
        for (ProgressListener listener : listeners) {
            deliverSafely(listener, snapshot);
        }
    }

    private static void deliverSafely(ProgressListener listener, ProgressSnapshot snapshot) {
        try {
            listener.onProgress(snapshot);
        } catch (RuntimeException ignored) {
            // Isolate listener errors from background sync workers
        }
    }
}
