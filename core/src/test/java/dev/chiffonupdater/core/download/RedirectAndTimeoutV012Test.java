package dev.chiffonupdater.core.download;

import com.sun.net.httpserver.HttpServer;
import dev.chiffonupdater.core.bootstrap.SsrfGuard;
import dev.chiffonupdater.core.crypto.HashAlgorithm;
import dev.chiffonupdater.core.crypto.HashUtil;
import dev.chiffonupdater.core.ffmpeg.PlatformDetector;
import dev.chiffonupdater.core.ffmpeg.RuntimePlatform;
import dev.chiffonupdater.core.mcef.McefPlatformSpec;
import dev.chiffonupdater.core.packwiz.PackUrlEncoder;
import dev.chiffonupdater.core.security.HostPolicy;
import dev.chiffonupdater.core.security.SecurityPolicyException;
import dev.chiffonupdater.core.state.LocalState;
import dev.chiffonupdater.core.state.SameVersionLoopRecord;
import dev.chiffonupdater.core.state.StateLoadResult;
import dev.chiffonupdater.core.state.StateStore;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.io.ByteArrayInputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.SocketTimeoutException;
import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.atomic.AtomicBoolean;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * Unit tests for v0.1.2 core fixes:
 * <ul>
 *   <li>[E4] Safe percent-encoding normalization of 302 {@code Location} headers with spaces, {@code [}/{@code ]}, and non-ASCII</li>
 *   <li>[K5] Zero-allocation per-read watchdog {@link ReadTimeoutInputStream}</li>
 *   <li>[K6] {@code win32-arm64} platform detection and MCEF directory/marker mapping</li>
 *   <li>[K7] {@link SameVersionLoopRecord} 15-path cap &amp; {@code totalOffendingCount} persistence</li>
 * </ul>
 */
class RedirectAndTimeoutV012Test {

    @Test
    void normalizesRedirectLocationWithSpacesBracketsAndUnicodeWithoutDoubleEncoding() {
        URI base = URI.create("https://cdn.example.com/mods/index.json");

        URI abs = PackUrlEncoder.resolveRedirectLocation(
                base,
                "https://mirror.example.com/files/Mod [1.21.1] Alpha%20Build+测试.jar?name=a b&tag=[v1]&kept=%2B"
        );
        assertEquals("https", abs.getScheme());
        assertEquals("mirror.example.com", abs.getHost());
        assertTrue(abs.toASCIIString().contains("/files/Mod%20%5B1.21.1%5D%20Alpha%20Build+"));
        assertFalse(abs.toASCIIString().contains("%2520"), "Must not double-encode existing %20");
        assertTrue(abs.toASCIIString().contains("kept=%2B"), "Must preserve existing %2B");
        assertTrue(abs.toASCIIString().contains("name=a%20b&tag=%5Bv1%5D"));

        URI rel = PackUrlEncoder.resolveRedirectLocation(base, "/dl/Xaero [1.21.1] Plus.jar");
        assertEquals("https://cdn.example.com/dl/Xaero%20%5B1.21.1%5D%20Plus.jar", rel.toASCIIString());

        URI ipv6 = PackUrlEncoder.resolveRedirectLocation(base, "https://[2001:db8::1]:8443/a [b].jar");
        assertEquals("https://[2001:db8::1]:8443/a%20%5Bb%5D.jar", ipv6.toASCIIString());

        assertThrows(IllegalArgumentException.class,
                () -> PackUrlEncoder.resolveRedirectLocation(base, "https://evil.example.com\\@cdn.example.com/a.jar"));
        assertThrows(IllegalArgumentException.class,
                () -> PackUrlEncoder.resolveRedirectLocation(base, "https://cdn.example.com/bad\r\nheader"));
    }

    @Test
    void downloadEngineFollows302WithSpacesAndBracketsAndEnforcesHostAndSsrfGuards(@TempDir Path tempDir) throws Exception {
        byte[] payload = "MOD-JAR-PAYLOAD-WITH-SPACES-AND-BRACKETS".getBytes(StandardCharsets.UTF_8);
        String sha256 = HashUtil.sha256Hex(payload);

        HttpServer server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        try {
            server.createContext("/start", ex -> {
                ex.getResponseHeaders().set("Location", "/files/Mod [1.21.1] Beta%201.jar?dl=1&tag=[ok]");
                ex.sendResponseHeaders(302, -1);
                ex.close();
            });
            server.createContext("/files/", ex -> {
                String rawPath = ex.getRequestURI().getRawPath();
                if ("/files/Mod%20%5B1.21.1%5D%20Beta%201.jar".equals(rawPath)) {
                    ex.sendResponseHeaders(200, payload.length);
                    try (OutputStream os = ex.getResponseBody()) {
                        os.write(payload);
                    }
                } else {
                    ex.sendResponseHeaders(404, -1);
                }
                ex.close();
            });
            server.createContext("/to-disallowed", ex -> {
                ex.getResponseHeaders().set("Location", "https://evil.example.com/Mod [1.21.1].jar");
                ex.sendResponseHeaders(302, -1);
                ex.close();
            });
            server.createContext("/to-http", ex -> {
                ex.getResponseHeaders().set("Location", "http://cdn.example.com/Mod [1.21.1].jar");
                ex.sendResponseHeaders(302, -1);
                ex.close();
            });
            server.createContext("/to-ssrf", ex -> {
                ex.getResponseHeaders().set("Location", "https://ssrf.example.com/Mod [1.21.1].jar");
                ex.sendResponseHeaders(302, -1);
                ex.close();
            });
            server.start();

            int port = server.getAddress().getPort();
            SsrfGuard.DnsResolver fakeDns = host -> {
                if ("ssrf.example.com".equalsIgnoreCase(host)) {
                    return new InetAddress[]{InetAddress.getByAddress(new byte[]{10, 0, 0, 5})};
                }
                return new InetAddress[]{InetAddress.getByAddress(new byte[]{93, (byte) 184, (byte) 216, 34})};
            };
            UrlValidator strictExternal = UrlValidator.fromHostPolicy(
                    new HostPolicy(List.of("cdn.example.com", "ssrf.example.com")),
                    false,
                    fakeDns
            );
            UrlValidator testValidator = rawUrl -> {
                URI parsed = URI.create(rawUrl);
                if ("127.0.0.1".equals(parsed.getHost()) && parsed.getPort() == port) {
                    return parsed;
                }
                return strictExternal.validate(rawUrl);
            };

            DownloadConfig cfg = new DownloadConfig(
                    2,
                    DownloadConfig.DEFAULT_MAX_FILE_BYTES,
                    0,
                    Duration.ofSeconds(5),
                    Duration.ofSeconds(15),
                    Duration.ofMillis(10),
                    5,
                    DownloadConfig.DEFAULT_RESUME_THRESHOLD_BYTES,
                    Duration.ofSeconds(5)
            );

            try (DownloadEngine engine = new DownloadEngine(cfg, testValidator)) {
                Path dest = tempDir.resolve("mod.jar");
                DownloadResult ok = engine.download(new DownloadRequest(
                        "mods/mod.jar",
                        URI.create("http://127.0.0.1:" + port + "/start"),
                        List.of(),
                        dest,
                        HashAlgorithm.SHA256,
                        sha256,
                        1024 * 1024
                ), null);
                assertArrayEquals(payload, Files.readAllBytes(ok.destination()));

                // 302 to disallowed host -> still blocked by allowed_hosts
                DownloadException disallowedEx = assertThrows(DownloadException.class, () -> engine.download(
                        new DownloadRequest(
                                "mods/disallowed.jar",
                                URI.create("http://127.0.0.1:" + port + "/to-disallowed"),
                                List.of(),
                                tempDir.resolve("disallowed.jar"),
                                HashAlgorithm.SHA256,
                                sha256,
                                1024 * 1024
                        ), null));
                assertEquals(DownloadFailureReason.HOST_NOT_ALLOWED, disallowedEx.reason());

                // 302 to plain http:// -> still blocked by HTTPS policy
                DownloadException httpEx = assertThrows(DownloadException.class, () -> engine.download(
                        new DownloadRequest(
                                "mods/http.jar",
                                URI.create("http://127.0.0.1:" + port + "/to-http"),
                                List.of(),
                                tempDir.resolve("http.jar"),
                                HashAlgorithm.SHA256,
                                sha256,
                                1024 * 1024
                        ), null));
                assertEquals(DownloadFailureReason.HOST_NOT_ALLOWED, httpEx.reason());

                // 302 to allowed host resolving to private 10.0.0.5 -> still blocked by SsrfGuard
                DownloadException ssrfEx = assertThrows(DownloadException.class, () -> engine.download(
                        new DownloadRequest(
                                "mods/ssrf.jar",
                                URI.create("http://127.0.0.1:" + port + "/to-ssrf"),
                                List.of(),
                                tempDir.resolve("ssrf.jar"),
                                HashAlgorithm.SHA256,
                                sha256,
                                1024 * 1024
                        ), null));
                assertEquals(DownloadFailureReason.HOST_NOT_ALLOWED, ssrfEx.reason());
                assertTrue(ssrfEx.getCause() instanceof SecurityPolicyException);
            }
        } finally {
            server.stop(0);
        }
    }

    @Test
    void readTimeoutInputStreamReadsNormallyAndThrowsSocketTimeoutOnStall() throws Exception {
        byte[] data = "hello-watchdog".getBytes(StandardCharsets.UTF_8);
        try (ReadTimeoutInputStream in = new ReadTimeoutInputStream(new ByteArrayInputStream(data), Duration.ofSeconds(2))) {
            assertArrayEquals(data, in.readAllBytes());
        }
        assertEquals(0, ReadTimeoutInputStream.activeStreamCount());

        AtomicBoolean closed = new AtomicBoolean(false);
        CountDownLatch closedLatch = new CountDownLatch(1);
        InputStream stalled = new InputStream() {
            @Override
            public int read() throws IOException {
                try {
                    closedLatch.await();
                } catch (InterruptedException e) {
                    Thread.currentThread().interrupt();
                }
                throw new IOException("stream closed by watchdog");
            }

            @Override
            public void close() {
                closed.set(true);
                closedLatch.countDown();
            }
        };

        try (ReadTimeoutInputStream in = new ReadTimeoutInputStream(stalled, Duration.ofMillis(120))) {
            assertThrows(SocketTimeoutException.class, () -> in.read(new byte[64]));
        }
        assertTrue(closed.get(), "Watchdog must close the underlying stalled stream");
        assertEquals(0, ReadTimeoutInputStream.activeStreamCount(), "Stream must unregister on close()");
    }

    @Test
    void supportsWin32Arm64DetectionAndMcefMapping() {
        assertEquals(RuntimePlatform.WIN32_ARM64, PlatformDetector.detect("Windows 11", "aarch64"));
        assertEquals(RuntimePlatform.WIN32_ARM64, PlatformDetector.detect("Windows 11", "arm64"));
        assertEquals(RuntimePlatform.WIN32_ARM64, RuntimePlatform.fromManifestKey("win32-arm64"));
        assertTrue(RuntimePlatform.WIN32_ARM64.isWindows());
        assertEquals("mods/mcef-libraries/windows_arm64", McefPlatformSpec.defaultTargetDir(RuntimePlatform.WIN32_ARM64));
        assertEquals("mods/mcef-libraries/windows_arm64.tar.gz.sha256", McefPlatformSpec.defaultChecksumFile(RuntimePlatform.WIN32_ARM64));
        assertTrue(McefPlatformSpec.requiredCoreFiles(RuntimePlatform.WIN32_ARM64).contains("d3dcompiler_47.dll"));
        assertTrue(McefPlatformSpec.requiredCoreFiles(RuntimePlatform.WIN32_ARM64).contains("libcef.dll"));
    }

    @Test
    void persistsSameVersionLoop15PathsAndTotalOffendingCount(@TempDir Path tempDir) throws Exception {
        List<String> fifteen = new ArrayList<>();
        for (int i = 1; i <= SameVersionLoopRecord.MAX_RECORDED_PATHS; i++) {
            fifteen.add("config/mod-" + i + ".toml");
        }
        assertEquals(15, SameVersionLoopRecord.MAX_RECORDED_PATHS);
        Instant now = Instant.parse("2026-06-01T12:00:00Z");
        SameVersionLoopRecord loop = new SameVersionLoopRecord("1.0.0", 2, now.minusSeconds(60), now, fifteen, 19);
        LocalState state = new LocalState(
                LocalState.CURRENT_SCHEMA_VERSION,
                "1.0.0",
                "win32-x64",
                "a".repeat(64),
                "key-1",
                Map.of(),
                Optional.empty(),
                Optional.empty(),
                Optional.of(loop),
                "source-1",
                null,
                Optional.empty()
        );
        StateStore.save(tempDir, state);
        StateLoadResult reloaded = StateStore.load(tempDir);
        SameVersionLoopRecord loadedLoop = reloaded.state().sameVersionLoop().orElseThrow();
        assertEquals(15, loadedLoop.offendingPaths().size());
        assertEquals(19, loadedLoop.totalOffendingCount());
        assertEquals("config/mod-15.toml", loadedLoop.offendingPaths().get(14));
    }
}
