package dev.chiffonupdater.core.download;

import dev.chiffonupdater.core.config.UpdaterConfig;

import java.io.IOException;
import java.io.InputStream;
import java.net.URI;
import java.util.ArrayList;
import java.util.List;
import java.util.Objects;
import java.util.Set;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicLong;
import java.util.concurrent.atomic.AtomicReference;

/**
 * Live runtime control plane for {@link DownloadEngine} supporting:
 * <ul>
 *   <li>Dynamic global bandwidth throttling ({@link DynamicBandwidthLimiter}, takes effect &lt; 1s)</li>
 *   <li>Dynamic concurrency gating ({@code 1..8}, applies immediately to subsequently dispatched tasks)</li>
 *   <li>Live mirror hot-switching (cancels slow in-flight requests and immediately retries/resumes from new mirror)</li>
 * </ul>
 */
public final class DownloadRuntimeControl {
    public static final class ActiveTransferHandle {
        private final long startGeneration;
        private final AtomicBoolean abortedForMirrorSwitch = new AtomicBoolean(false);
        private volatile CompletableFuture<?> inFlightFuture;
        private volatile InputStream activeStream;

        ActiveTransferHandle(long startGeneration) {
            this.startGeneration = startGeneration;
        }

        public long startGeneration() {
            return startGeneration;
        }

        public boolean wasAbortedForMirrorSwitch() {
            return abortedForMirrorSwitch.get();
        }

        void bindFuture(CompletableFuture<?> future) {
            this.inFlightFuture = future;
            if (abortedForMirrorSwitch.get() && future != null) {
                future.cancel(true);
            }
        }

        void bindStream(InputStream stream) {
            this.activeStream = stream;
            if (abortedForMirrorSwitch.get() && stream != null) {
                closeQuietly(stream);
            }
        }

        void abortForMirrorSwitch() {
            if (abortedForMirrorSwitch.compareAndSet(false, true)) {
                CompletableFuture<?> f = this.inFlightFuture;
                if (f != null) {
                    f.cancel(true);
                }
                InputStream s = this.activeStream;
                if (s != null) {
                    closeQuietly(s);
                }
            }
        }

        private static void closeQuietly(InputStream s) {
            try {
                s.close();
            } catch (IOException ignored) {
            }
        }
    }

    private final DynamicBandwidthLimiter bandwidthLimiter;
    private final AtomicInteger targetConcurrency;
    private final Object concurrencyLock = new Object();
    private int activeWorkers = 0;

    private final AtomicReference<URI> preferredMirrorBaseUri = new AtomicReference<>(null);
    private final AtomicLong mirrorGeneration = new AtomicLong(0L);
    private final Set<ActiveTransferHandle> activeTransfers = ConcurrentHashMap.newKeySet();

    public DownloadRuntimeControl() {
        this(UpdaterConfig.DEFAULT_CONCURRENCY, 0L, null);
    }

    public DownloadRuntimeControl(int initialConcurrency, long initialBandwidthLimitKbps, URI initialPreferredMirrorBaseUri) {
        int clamped = clampConcurrency(initialConcurrency);
        this.targetConcurrency = new AtomicInteger(clamped);
        this.bandwidthLimiter = new DynamicBandwidthLimiter();
        this.bandwidthLimiter.setLimitKbps(initialBandwidthLimitKbps);
        this.preferredMirrorBaseUri.set(normalizeBaseUri(initialPreferredMirrorBaseUri));
    }

    public DynamicBandwidthLimiter bandwidthLimiter() {
        return bandwidthLimiter;
    }

    public void setBandwidthLimitKbps(long kbps) {
        bandwidthLimiter.setLimitKbps(kbps);
    }

    public void setBandwidthLimitBytesPerSecond(long bytesPerSecond) {
        bandwidthLimiter.setLimitBytesPerSecond(bytesPerSecond);
    }

    public int targetConcurrency() {
        return targetConcurrency.get();
    }

    public void setConcurrency(int concurrency) {
        int clamped = clampConcurrency(concurrency);
        synchronized (concurrencyLock) {
            targetConcurrency.set(clamped);
            concurrencyLock.notifyAll();
        }
    }

    void acquireWorkerSlot() throws InterruptedException {
        synchronized (concurrencyLock) {
            while (activeWorkers >= targetConcurrency.get()) {
                concurrencyLock.wait(50L);
            }
            activeWorkers++;
        }
    }

    void releaseWorkerSlot() {
        synchronized (concurrencyLock) {
            activeWorkers = Math.max(0, activeWorkers - 1);
            concurrencyLock.notifyAll();
        }
    }

    public URI preferredMirrorBaseUri() {
        return preferredMirrorBaseUri.get();
    }

    public long mirrorGeneration() {
        return mirrorGeneration.get();
    }

    /**
     * Switches the preferred mirror base URI ({@code null} = default primary origin) and immediately
     * cancels all currently in-flight downloads so workers retry/resume against the new mirror.
     */
    public boolean switchPreferredMirror(URI nextMirrorBaseUri) {
        URI normalized = normalizeBaseUri(nextMirrorBaseUri);
        URI prev = preferredMirrorBaseUri.getAndSet(normalized);
        if (Objects.equals(prev, normalized)) {
            return false;
        }
        mirrorGeneration.incrementAndGet();
        for (ActiveTransferHandle handle : activeTransfers) {
            handle.abortForMirrorSwitch();
        }
        return true;
    }

    ActiveTransferHandle registerTransfer() {
        ActiveTransferHandle handle = new ActiveTransferHandle(mirrorGeneration.get());
        activeTransfers.add(handle);
        return handle;
    }

    void unregisterTransfer(ActiveTransferHandle handle) {
        if (handle != null) {
            activeTransfers.remove(handle);
        }
    }

    /**
     * Orders candidate URIs placing the active preferred mirror first (if present in {@code mirrorUrls}),
     * followed by the primary URL and remaining mirrors as automatic fallbacks.
     */
    public List<URI> orderCandidates(URI primaryUrl, List<URI> mirrorUrls) {
        List<URI> all = new ArrayList<>(1 + mirrorUrls.size());
        all.add(primaryUrl);
        all.addAll(mirrorUrls);

        URI preferred = preferredMirrorBaseUri.get();
        if (preferred == null || mirrorUrls.isEmpty()) {
            return all;
        }

        String prefPrefix = preferred.toASCIIString();
        int matchIdx = -1;
        for (int i = 0; i < all.size(); i++) {
            String candidateStr = all.get(i).toASCIIString();
            if (candidateStr.startsWith(prefPrefix)) {
                matchIdx = i;
                break;
            }
        }
        if (matchIdx <= 0) {
            return all;
        }
        List<URI> reordered = new ArrayList<>(all.size());
        reordered.add(all.get(matchIdx));
        for (int i = 0; i < all.size(); i++) {
            if (i != matchIdx) {
                reordered.add(all.get(i));
            }
        }
        return reordered;
    }

    private static int clampConcurrency(int c) {
        return Math.max(UpdaterConfig.MIN_CONCURRENCY, Math.min(UpdaterConfig.MAX_CONCURRENCY, c));
    }

    private static URI normalizeBaseUri(URI uri) {
        if (uri == null) {
            return null;
        }
        String raw = uri.toASCIIString().trim();
        if (raw.isEmpty()) {
            return null;
        }
        if (!raw.endsWith("/")) {
            raw = raw + "/";
        }
        return URI.create(raw);
    }
}
