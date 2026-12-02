package dev.chiffonupdater.core.download;

import com.sun.net.httpserver.HttpServer;
import dev.chiffonupdater.core.auth.NoOpDownloadAuthorizer;
import dev.chiffonupdater.core.auth.PasscodePromptCallback;
import dev.chiffonupdater.core.crypto.HashAlgorithm;
import dev.chiffonupdater.core.crypto.HashUtil;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.io.IOException;
import java.io.OutputStream;
import java.net.InetSocketAddress;
import java.net.URI;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Duration;
import java.util.List;
import java.util.Random;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.Executors;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * Part C core tests verifying dynamic token-bucket bandwidth throttling, live mirror hot-switching
 * with SHA-256 enforcement, and dynamic concurrency adjustments.
 */
class DynamicThrottleAndMirrorHotSwitchTest {
    private HttpServer server;

    @AfterEach
    void tearDown() {
        if (server != null) {
            server.stop(0);
            server = null;
        }
    }

    @Test
    void dynamicBandwidthLimiterThrottlesAndRelaxesWithinOneSecond() throws Exception {
        DynamicBandwidthLimiter limiter = new DynamicBandwidthLimiter();
        // Throttle to 64 KB/s and consume 96 KB -> must take at least ~750ms
        limiter.setLimitKbps(64);
        long t0 = System.nanoTime();
        for (int i = 0; i < 6; i++) {
            limiter.acquire(16 * 1024);
        }
        long throttledMs = TimeUnit.NANOSECONDS.toMillis(System.nanoTime() - t0);
        assertTrue(throttledMs >= 650L, "Expected throttling >= 650ms for 96KB at 64KB/s, got " + throttledMs + "ms");

        // Now dynamically uncap to unlimited (0) from another thread while throttled at 16 KB/s -> must finish < 1000ms
        limiter.setLimitKbps(16);
        Thread uncapper = new Thread(() -> {
            try {
                Thread.sleep(150L);
            } catch (InterruptedException ignored) {
            }
            limiter.setLimitKbps(0);
        });
        uncapper.start();

        long t1 = System.nanoTime();
        for (int i = 0; i < 16; i++) {
            limiter.acquire(16 * 1024); // 256 KB would take 16s at 16 KB/s, but should finish rapidly once uncapped
        }
        long elapsedAfterUncapMs = TimeUnit.NANOSECONDS.toMillis(System.nanoTime() - t1);
        assertTrue(elapsedAfterUncapMs < 1000L, "Removing bandwidth cap must take effect < 1s, took " + elapsedAfterUncapMs + "ms");
    }

    @Test
    void liveMirrorHotSwitchCancelsSlowOriginCompletesOnFastMirrorAndStillVerifiesSha256(@TempDir Path tempDir) throws Exception {
        byte[] payload = new byte[128 * 1024];
        new Random(42L).nextBytes(payload);
        String expectedSha256 = HashUtil.sha256Hex(payload);

        CountDownLatch slowOriginStarted = new CountDownLatch(1);
        AtomicInteger fastMirrorHits = new AtomicInteger(0);
        AtomicInteger corruptMirrorHits = new AtomicInteger(0);

        server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        server.setExecutor(Executors.newCachedThreadPool());

        // Slow origin: writes 16 KB then stalls 15 seconds (simulating stuck CDN node)
        server.createContext("/slow/", exchange -> {
            exchange.sendResponseHeaders(200, payload.length);
            try (OutputStream os = exchange.getResponseBody()) {
                os.write(payload, 0, 16 * 1024);
                os.flush();
                slowOriginStarted.countDown();
                try {
                    Thread.sleep(15_000L);
                } catch (InterruptedException ignored) {
                }
            } catch (IOException ignored) {
                // Expected when client aborts slow stream on mirror hot-switch
            } finally {
                exchange.close();
            }
        });

        // Fast mirror: serves exact valid bytes immediately (supports Range resume or full 200)
        server.createContext("/fast/", exchange -> {
            fastMirrorHits.incrementAndGet();
            exchange.sendResponseHeaders(200, payload.length);
            try (OutputStream os = exchange.getResponseBody()) {
                os.write(payload);
            } finally {
                exchange.close();
            }
        });

        // Tampered mirror: returns corrupted bytes -> must still be rejected by SHA-256 verification!
        server.createContext("/corrupt/", exchange -> {
            corruptMirrorHits.incrementAndGet();
            byte[] bad = payload.clone();
            bad[0] ^= 0x5A;
            exchange.sendResponseHeaders(200, bad.length);
            try (OutputStream os = exchange.getResponseBody()) {
                os.write(bad);
            } finally {
                exchange.close();
            }
        });
        server.start();

        int port = server.getAddress().getPort();
        URI slowUrl = URI.create("http://127.0.0.1:" + port + "/slow/mod.jar");
        URI fastMirrorBase = URI.create("http://127.0.0.1:" + port + "/fast/");
        URI fastMirrorFile = URI.create("http://127.0.0.1:" + port + "/fast/mod.jar");
        URI corruptMirrorBase = URI.create("http://127.0.0.1:" + port + "/corrupt/");
        URI corruptMirrorFile = URI.create("http://127.0.0.1:" + port + "/corrupt/mod.jar");

        UrlValidator loopbackValidator = raw -> URI.create(raw);
        DownloadConfig dlConfig = new DownloadConfig(
                2,
                DownloadConfig.DEFAULT_MAX_FILE_BYTES,
                1,
                Duration.ofSeconds(5),
                Duration.ofSeconds(10),
                Duration.ofMillis(50),
                3
        );
        DownloadRuntimeControl control = new DownloadRuntimeControl(2, 0L, null);

        try (DownloadEngine engine = new DownloadEngine(
                dlConfig,
                loopbackValidator,
                NoOpDownloadAuthorizer.INSTANCE,
                PasscodePromptCallback.NO_PROMPT,
                control
        )) {
            // Switch to fast mirror right after slow origin stalls
            Thread switcher = new Thread(() -> {
                try {
                    if (slowOriginStarted.await(5, TimeUnit.SECONDS)) {
                        Thread.sleep(100L);
                        control.switchPreferredMirror(fastMirrorBase);
                    }
                } catch (InterruptedException ignored) {
                }
            });
            switcher.start();

            Path dest = tempDir.resolve("mods/mod.jar");
            long start = System.nanoTime();
            DownloadResult res = engine.download(
                    new DownloadRequest(
                            "mods/mod.jar",
                            slowUrl,
                            List.of(fastMirrorFile),
                            dest,
                            HashAlgorithm.SHA256,
                            expectedSha256,
                            DownloadConfig.DEFAULT_MAX_FILE_BYTES
                    ),
                    null
            );
            long elapsedMs = TimeUnit.NANOSECONDS.toMillis(System.nanoTime() - start);
            assertTrue(elapsedMs < 5000L, "Mirror hot-switch must abort stalled 15s origin rapidly, took " + elapsedMs + "ms");
            assertTrue(fastMirrorHits.get() >= 1);
            assertEquals(expectedSha256, res.verifiedHash());
            assertArrayEquals(payload, Files.readAllBytes(dest));

            // Verify switched mirror STILL enforces SHA-256 verification (corrupt mirror rejected when sole source)
            control.switchPreferredMirror(corruptMirrorBase);
            Path badDest = tempDir.resolve("mods/bad.jar");
            DownloadException hashEx = assertThrows(DownloadException.class, () ->
                    engine.download(
                            new DownloadRequest(
                                    "mods/bad.jar",
                                    corruptMirrorFile,
                                    List.of(),
                                    badDest,
                                    HashAlgorithm.SHA256,
                                    expectedSha256,
                                    DownloadConfig.DEFAULT_MAX_FILE_BYTES
                            ),
                            null
                    )
            );
            assertEquals(DownloadFailureReason.HASH_MISMATCH_POSSIBLE_STALE_CDN, hashEx.reason());
            assertTrue(corruptMirrorHits.get() >= 1);
        }
    }
}
