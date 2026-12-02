package dev.chiffonupdater.core.download;

import com.sun.net.httpserver.HttpServer;
import dev.chiffonupdater.core.auth.AuthorizationGrant;
import dev.chiffonupdater.core.auth.DownloadAuthorizer;
import dev.chiffonupdater.core.auth.PasscodePromptCallback;
import dev.chiffonupdater.core.auth.PathAuthMaterial;
import dev.chiffonupdater.core.crypto.HashAlgorithm;
import dev.chiffonupdater.core.crypto.HashUtil;
import dev.chiffonupdater.core.progress.ProgressTracker;
import dev.chiffonupdater.core.security.HostPolicy;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.io.IOException;
import java.io.OutputStream;
import java.net.InetSocketAddress;
import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.Executors;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicLong;
import java.util.stream.Stream;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * Local {@link HttpServer} integration tests for {@link DownloadEngine}:
 * covers A12 (stale CDN -> ?v= cache-buster -> mirror fallback -> error), A37 (streaming byte cap
 * aborting both declared oversize Content-Length and chunked infinite streams), concurrency, and HostPolicy.
 */
class DownloadEngineIntegrationTest {
    private HttpServer primaryServer;
    private HttpServer mirrorServer;
    private DownloadEngine engine;

    @BeforeEach
    void setUp() throws Exception {
        primaryServer = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        primaryServer.setExecutor(Executors.newCachedThreadPool());
        primaryServer.start();

        mirrorServer = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        mirrorServer.setExecutor(Executors.newCachedThreadPool());
        mirrorServer.start();

        DownloadConfig fastRetryConfig = new DownloadConfig(
                4,
                DownloadConfig.DEFAULT_MAX_FILE_BYTES,
                3,
                Duration.ofSeconds(5),
                Duration.ofSeconds(10),
                Duration.ofMillis(10),
                5
        );
        engine = new DownloadEngine(fastRetryConfig, URI::create);
    }

    @AfterEach
    void tearDown() {
        if (engine != null) {
            engine.close();
        }
        if (primaryServer != null) {
            primaryServer.stop(0);
        }
        if (mirrorServer != null) {
            mirrorServer.stop(0);
        }
    }

    @Test
    void a12_staleCdnRetriesWithCacheBusterThenSucceeds(@TempDir Path tempDir) throws Exception {
        byte[] staleBytes = "STALE-CDN-CONTENT".getBytes(StandardCharsets.UTF_8);
        byte[] freshBytes = "FRESH-VALID-MOD-JAR-BYTES".getBytes(StandardCharsets.UTF_8);
        String expectedSha512 = HashUtil.sha512Hex(freshBytes);
        String expectedV = "v=" + expectedSha512.substring(0, 8);

        AtomicInteger requestCount = new AtomicInteger();
        primaryServer.createContext("/mods/mod-a.jar", ex -> {
            requestCount.incrementAndGet();
            String query = ex.getRequestURI().getQuery();
            byte[] payload = (query != null && query.contains(expectedV)) ? freshBytes : staleBytes;
            ex.sendResponseHeaders(200, payload.length);
            try (OutputStream os = ex.getResponseBody()) {
                os.write(payload);
            }
        });

        Path dest = tempDir.resolve("mod-a.jar");
        DownloadRequest req = new DownloadRequest(
                "mods/mod-a.jar",
                primaryUri("/mods/mod-a.jar"),
                List.of(mirrorUri("/mods/mod-a.jar")),
                dest,
                HashAlgorithm.SHA512,
                expectedSha512,
                1024 * 1024
        );

        DownloadResult res = engine.download(req, new ProgressTracker());
        assertTrue(res.usedCacheBuster());
        assertFalse(res.usedMirror());
        assertEquals(2, requestCount.get());
        assertArrayEquals(freshBytes, Files.readAllBytes(dest));
    }

    @Test
    void a12_primaryAlwaysStaleFallsBackToMirror(@TempDir Path tempDir) throws Exception {
        byte[] staleBytes = "ALWAYS-STALE".getBytes(StandardCharsets.UTF_8);
        byte[] freshBytes = "MIRROR-FRESH-BYTES".getBytes(StandardCharsets.UTF_8);
        String expectedSha256 = HashUtil.sha256Hex(freshBytes);

        AtomicInteger primaryHits = new AtomicInteger();
        primaryServer.createContext("/mods/mod-b.jar", ex -> {
            primaryHits.incrementAndGet();
            ex.sendResponseHeaders(200, staleBytes.length);
            try (OutputStream os = ex.getResponseBody()) {
                os.write(staleBytes);
            }
        });

        mirrorServer.createContext("/mods/mod-b.jar", ex -> {
            ex.sendResponseHeaders(200, freshBytes.length);
            try (OutputStream os = ex.getResponseBody()) {
                os.write(freshBytes);
            }
        });

        Path dest = tempDir.resolve("mod-b.jar");
        DownloadRequest req = new DownloadRequest(
                "mods/mod-b.jar",
                primaryUri("/mods/mod-b.jar"),
                List.of(mirrorUri("/mods/mod-b.jar")),
                dest,
                HashAlgorithm.SHA256,
                expectedSha256,
                1024 * 1024
        );

        DownloadResult res = engine.download(req, null);
        assertTrue(res.usedMirror());
        assertEquals(4, primaryHits.get()); // initial + 3 retries with ?v=
        assertArrayEquals(freshBytes, Files.readAllBytes(dest));
    }

    @Test
    void a12_allSourcesStaleFailsWithoutLeavingFileAndHintsStaleCdn(@TempDir Path tempDir) throws Exception {
        byte[] staleBytes = "BAD-CACHE".getBytes(StandardCharsets.UTF_8);
        String expectedSha256 = HashUtil.sha256Hex("GOOD-CONTENT".getBytes(StandardCharsets.UTF_8));

        primaryServer.createContext("/mods/stale.jar", ex -> {
            ex.sendResponseHeaders(200, staleBytes.length);
            try (OutputStream os = ex.getResponseBody()) {
                os.write(staleBytes);
            }
        });
        mirrorServer.createContext("/mods/stale.jar", ex -> {
            ex.sendResponseHeaders(200, staleBytes.length);
            try (OutputStream os = ex.getResponseBody()) {
                os.write(staleBytes);
            }
        });

        Path dest = tempDir.resolve("stale.jar");
        DownloadRequest req = new DownloadRequest(
                "mods/stale.jar",
                primaryUri("/mods/stale.jar"),
                List.of(mirrorUri("/mods/stale.jar")),
                dest,
                HashAlgorithm.SHA256,
                expectedSha256,
                1024 * 1024
        );

        DownloadException ex = assertThrows(DownloadException.class, () -> engine.download(req, null));
        assertEquals(DownloadFailureReason.HASH_MISMATCH_POSSIBLE_STALE_CDN, ex.reason());
        assertTrue(ex.userHint().contains("CDN"));
        assertFalse(Files.exists(dest));
        assertEquals(0L, countFilesIn(tempDir));
    }

    @Test
    void a37_rejectsDeclaredOversizeContentLengthImmediately(@TempDir Path tempDir) throws Exception {
        AtomicBoolean bodyWritten = new AtomicBoolean(false);
        long twentyGb = 20L * 1024 * 1024 * 1024;
        primaryServer.createContext("/huge-declared.bin", ex -> {
            ex.sendResponseHeaders(200, twentyGb);
            try (OutputStream os = ex.getResponseBody()) {
                os.write(new byte[1024]);
                bodyWritten.set(true);
            } catch (IOException ignored) {
                // Expected when client closes immediately
            }
        });

        Path dest = tempDir.resolve("huge.bin");
        DownloadRequest req = new DownloadRequest(
                "mods/huge.bin",
                primaryUri("/huge-declared.bin"),
                List.of(),
                dest,
                HashAlgorithm.SHA256,
                HashUtil.sha256Hex(new byte[0]),
                128 * 1024L
        );

        DownloadException ex = assertThrows(DownloadException.class, () -> engine.download(req, null));
        assertEquals(DownloadFailureReason.SIZE_LIMIT_EXCEEDED, ex.reason());
        assertFalse(Files.exists(dest));
        assertEquals(0L, countFilesIn(tempDir));
    }

    @Test
    void a37_abortsInfiniteChunkedStreamImmediatelyAndDeletesTempFile(@TempDir Path tempDir) throws Exception {
        long limitBytes = 128 * 1024L; // 128 KB tightened limit
        AtomicLong serverBytesSent = new AtomicLong();
        AtomicBoolean serverDisconnected = new AtomicBoolean(false);

        primaryServer.createContext("/infinite-stream.bin", ex -> {
            // responseLength = 0 uses HTTP/1.1 chunked transfer encoding (no Content-Length header)
            ex.sendResponseHeaders(200, 0);
            byte[] chunk = new byte[16 * 1024];
            try (OutputStream os = ex.getResponseBody()) {
                // Simulate a 20 GB malicious infinite stream
                for (int i = 0; i < 1_000_000; i++) {
                    os.write(chunk);
                    os.flush();
                    serverBytesSent.addAndGet(chunk.length);
                }
            } catch (IOException disconnected) {
                serverDisconnected.set(true);
            }
        });

        Path dest = tempDir.resolve("infinite.bin");
        DownloadRequest req = new DownloadRequest(
                "mods/infinite.bin",
                primaryUri("/infinite-stream.bin"),
                List.of(),
                dest,
                HashAlgorithm.SHA256,
                HashUtil.sha256Hex(new byte[0]),
                limitBytes
        );

        long start = System.nanoTime();
        DownloadException ex = assertThrows(DownloadException.class, () -> engine.download(req, null));
        long elapsedMs = Duration.ofNanos(System.nanoTime() - start).toMillis();

        assertEquals(DownloadFailureReason.SIZE_LIMIT_EXCEEDED, ex.reason());
        assertFalse(Files.exists(dest));
        assertEquals(0L, countFilesIn(tempDir)); // .part temp file deleted immediately
        assertTrue(elapsedMs < 5000, "Infinite stream abort took too long: " + elapsedMs + "ms");
        // Verify we stopped well before streaming gigabytes (allowing modest TCP socket send buffer headroom)
        assertTrue(serverBytesSent.get() < 32L * 1024 * 1024,
                "Server sent way too many bytes before disconnect: " + serverBytesSent.get());
    }

    @Test
    void downloadsMultipleFilesConcurrentlyAndEnforcesHostPolicy(@TempDir Path tempDir) throws Exception {
        List<DownloadRequest> batch = new ArrayList<>();
        for (int i = 0; i < 8; i++) {
            byte[] payload = ("mod-content-" + i).repeat(200).getBytes(StandardCharsets.UTF_8);
            String path = "/batch/mod-" + i + ".jar";
            primaryServer.createContext(path, ex -> {
                ex.sendResponseHeaders(200, payload.length);
                try (OutputStream os = ex.getResponseBody()) {
                    os.write(payload);
                }
            });
            batch.add(new DownloadRequest(
                    "mods/mod-" + i + ".jar",
                    primaryUri(path),
                    List.of(),
                    tempDir.resolve("mod-" + i + ".jar"),
                    HashAlgorithm.SHA256,
                    HashUtil.sha256Hex(payload),
                    1024 * 1024
            ));
        }

        List<DownloadResult> results = engine.downloadAll(batch, new ProgressTracker());
        assertEquals(8, results.size());
        for (int i = 0; i < 8; i++) {
            assertTrue(Files.exists(tempDir.resolve("mod-" + i + ".jar")));
        }

        // Strict production HostPolicy rejects plain HTTP and disallowed hosts
        try (DownloadEngine strictEngine = new DownloadEngine(new HostPolicy(List.of("cdn.example.com")))) {
            DownloadRequest badHost = new DownloadRequest(
                    "mods/evil.jar",
                    URI.create("https://evil.example.net/evil.jar"),
                    List.of(),
                    tempDir.resolve("evil.jar"),
                    HashAlgorithm.SHA256,
                    HashUtil.sha256Hex(new byte[0]),
                    1024
            );
            DownloadException ex = assertThrows(DownloadException.class, () -> strictEngine.download(badHost, null));
            assertEquals(DownloadFailureReason.HOST_NOT_ALLOWED, ex.reason());
        }
    }

    @Test
    void s3SigV4HashMismatchRetrySkipsQueryCacheBusterAndSendsNoCacheHeader(@TempDir Path tempDir) throws Exception {
        byte[] staleBytes = "STALE-S3-EDGE-BYTES".getBytes(StandardCharsets.UTF_8);
        byte[] freshBytes = "FRESH-S3-VERIFIED-BYTES".getBytes(StandardCharsets.UTF_8);
        String expectedSha256 = HashUtil.sha256Hex(freshBytes);
        String filesPath = "/files/0123456789abcdef/sigv4-mod.jar";

        List<String> observedQueries = new CopyOnWriteArrayList<>();
        List<String> observedCacheControl = new CopyOnWriteArrayList<>();
        AtomicInteger hits = new AtomicInteger(0);

        primaryServer.createContext(filesPath, ex -> {
            int attempt = hits.incrementAndGet();
            String rawQuery = ex.getRequestURI().getRawQuery();
            String cc = ex.getRequestHeaders().getFirst("Cache-Control");
            observedQueries.add(rawQuery != null ? rawQuery : "");
            observedCacheControl.add(cc != null ? cc : "");

            // Simulate strict S3 SigV4 rejecting any un-signed '?v=' query parameter with HTTP 403
            if (rawQuery != null && (rawQuery.contains("v=") || rawQuery.contains("&v="))) {
                ex.sendResponseHeaders(403, -1);
                ex.close();
                return;
            }
            byte[] payload = (attempt == 1) ? staleBytes : freshBytes;
            ex.sendResponseHeaders(200, payload.length);
            try (OutputStream os = ex.getResponseBody()) {
                os.write(payload);
            }
        });

        Map<String, String> sigV4Params = new LinkedHashMap<>();
        sigV4Params.put("X-Amz-Algorithm", "AWS4-HMAC-SHA256");
        sigV4Params.put("X-Amz-Credential", "AKIAEXAMPLE/20261201/us-east-1/s3/aws4_request");
        sigV4Params.put("X-Amz-Date", "20261201T120000Z");
        sigV4Params.put("X-Amz-Expires", "300");
        sigV4Params.put("X-Amz-SignedHeaders", "host");
        sigV4Params.put("X-Amz-Signature", "deadbeef0123456789abcdef");

        DownloadAuthorizer sigV4Authorizer = (paths, passcode) -> new AuthorizationGrant(
                Map.of(filesPath, new PathAuthMaterial(sigV4Params, Map.of())),
                Set.of("x-amz-signature", "x-amz-credential"),
                Instant.now().plusSeconds(300)
        );

        DownloadConfig cfg = new DownloadConfig(
                2,
                DownloadConfig.DEFAULT_MAX_FILE_BYTES,
                2,
                Duration.ofSeconds(5),
                Duration.ofSeconds(10),
                Duration.ofMillis(10),
                3
        );
        try (DownloadEngine sigV4Engine = new DownloadEngine(cfg, URI::create, sigV4Authorizer, PasscodePromptCallback.NO_PROMPT)) {
            Path dest = tempDir.resolve("sigv4-mod.jar");
            DownloadRequest req = new DownloadRequest(
                    "mods/sigv4-mod.jar",
                    primaryUri(filesPath),
                    List.of(),
                    dest,
                    HashAlgorithm.SHA256,
                    expectedSha256,
                    1024 * 1024,
                    filesPath
            );
            DownloadResult result = sigV4Engine.download(req, null);
            assertEquals(expectedSha256, result.verifiedHash());
            assertArrayEquals(freshBytes, Files.readAllBytes(dest));
            assertEquals(2, hits.get());

            // Neither attempt may append '?v='; retry attempt MUST send 'Cache-Control: no-cache'
            assertFalse(observedQueries.get(0).contains("v="));
            assertFalse(observedQueries.get(1).contains("v="), "Retry on S3 SigV4 URL must NOT append ?v= query param");
            assertTrue(observedQueries.get(1).contains("X-Amz-Signature=deadbeef0123456789abcdef"));
            assertEquals("", observedCacheControl.get(0));
            assertEquals("no-cache", observedCacheControl.get(1), "Retry on S3 SigV4 URL must send Cache-Control: no-cache");
        }
    }

    private URI primaryUri(String path) {
        return URI.create("http://127.0.0.1:" + primaryServer.getAddress().getPort() + path);
    }

    private URI mirrorUri(String path) {
        return URI.create("http://127.0.0.1:" + mirrorServer.getAddress().getPort() + path);
    }

    private static long countFilesIn(Path dir) throws IOException {
        try (Stream<Path> s = Files.list(dir)) {
            return s.count();
        }
    }
}
