package dev.chiffonupdater.core.progress;

import org.junit.jupiter.api.Test;

import java.util.List;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.TimeUnit;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

class ProgressTrackerTest {
    @Test
    void deliversImmutableSnapshotsThreadSafelyAndIsolatesListenerExceptions() throws Exception {
        ProgressTracker tracker = new ProgressTracker();
        List<ProgressSnapshot> received = new CopyOnWriteArrayList<>();

        AutoCloseable faultySub = tracker.subscribe(snap -> {
            throw new IllegalStateException("Simulated UI error");
        });
        AutoCloseable goodSub = tracker.subscribe(received::add);

        tracker.setVersions("5.3.0", "5.4.0");
        ChangeSummary summary = new ChangeSummary(2, 1, 1, 0, 5, 0, false, 4096L);
        assertTrue(summary.formatZhCn().contains("+2 新增 / ~1 更新 / -1 移除"));
        tracker.setChangeSummary(summary);
        tracker.resetTransferCounters(4, 4000L);
        tracker.setPhase(SyncPhase.STAGING_DOWNLOADS, "Downloading");

        int threads = 4;
        ExecutorService pool = Executors.newFixedThreadPool(threads);
        CountDownLatch done = new CountDownLatch(threads);
        for (int t = 0; t < threads; t++) {
            final int id = t;
            pool.submit(() -> {
                try {
                    for (int i = 0; i < 100; i++) {
                        tracker.onBytesTransferred(10L, "mods/mod-" + id + ".jar");
                    }
                    tracker.onItemCompleted("mods/mod-" + id + ".jar");
                } finally {
                    done.countDown();
                }
            });
        }
        assertTrue(done.await(5, TimeUnit.SECONDS));
        pool.shutdownNow();

        ProgressSnapshot snap = tracker.snapshot();
        assertEquals(4, snap.completedItems());
        assertEquals(4000L, snap.downloadedBytes());
        assertEquals(100, snap.percentInt());
        assertEquals("5.4.0", snap.targetVersion());
        assertTrue(received.size() >= 4);

        goodSub.close();
        faultySub.close();
        int countBefore = received.size();
        tracker.setPhase(SyncPhase.COMPLETED, "Done");
        assertEquals(countBefore, received.size());
        assertEquals(1.0, tracker.snapshot().fraction());
    }
}
