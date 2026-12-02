package dev.chiffonupdater.core;

import com.sun.net.httpserver.HttpServer;
import dev.chiffonupdater.core.auth.AuthorizationGrant;
import dev.chiffonupdater.core.auth.DownloadAuthorizer;
import dev.chiffonupdater.core.auth.PathAuthMaterial;
import dev.chiffonupdater.core.bootstrap.SsrfGuard;
import dev.chiffonupdater.core.crypto.HashAlgorithm;
import dev.chiffonupdater.core.crypto.HashUtil;
import dev.chiffonupdater.core.download.DownloadConfig;
import dev.chiffonupdater.core.download.DownloadEngine;
import dev.chiffonupdater.core.download.DownloadRequest;
import dev.chiffonupdater.core.download.DownloadResult;
import dev.chiffonupdater.core.packwiz.IndexToml;
import dev.chiffonupdater.core.packwiz.IndexTomlParser;
import dev.chiffonupdater.core.packwiz.PackwizParseException;
import dev.chiffonupdater.core.packwiz.PackwizResolver;
import dev.chiffonupdater.core.security.PathSafetyPolicy;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.nio.file.Path;
import java.time.Duration;
import java.time.Instant;
import java.util.Arrays;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.Executors;
import java.util.concurrent.atomic.AtomicInteger;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

class AuditBatch3EdgeHardeningTest {

    @Test
    void s18_ssrfGuardBlocksNat646to4TeredoAndSpecialIpv4Ranges() {
        List<String> blocked = List.of(
                "64:ff9b::169.254.169.254",
                "64:ff9b:1::1",
                "2002:7f00:0001::1",
                "2001:0000:4136:e378::1",
                "192.0.0.1"
        );
        for (String ip : blocked) {
            InetAddress addr = SsrfGuard.parseIpLiteralOrNull(ip);
            assertTrue(addr != null && SsrfGuard.isBlockedAddress(addr), "Expected SSRF block for " + ip);
        }

        // Public IPs and Fake-IP TUN range (198.18.x.x) remain allowed for desktop proxy compatibility
        assertFalse(SsrfGuard.isBlockedAddress(SsrfGuard.parseIpLiteralOrNull("1.1.1.1")));
        assertFalse(SsrfGuard.isBlockedAddress(SsrfGuard.parseIpLiteralOrNull("198.18.0.42")));
        assertFalse(SsrfGuard.isBlockedAddress(SsrfGuard.parseIpLiteralOrNull("2606:4700:4700::1111")));
    }

    @Test
    void c14_packwizResolverRejectsRuntimeCaseCollidingTargetPaths(@TempDir Path tempDir) {
        String hash = "a".repeat(64);
        String toml = """
                hash-format = "sha256"

                [[files]]
                file = "mods/Foo.jar"
                hash = "%s"

                [[files]]
                file = "mods/foo.jar"
                hash = "%s"
                """.formatted(hash, hash);

        PathSafetyPolicy policy = new PathSafetyPolicy();
        IndexToml index = IndexTomlParser.parse(toml, policy);
        PackwizResolver resolver = new PackwizResolver(policy);

        PackwizParseException ex = assertThrows(
                PackwizParseException.class,
                () -> resolver.resolve(
                        tempDir,
                        URI.create("https://cdn.example.com/pack/pack.toml"),
                        List.of(),
                        index,
                        (primary, mirrors, algo, expected) -> new byte[0]
                )
        );
        assertTrue(ex.getMessage().toLowerCase().contains("case-colliding") || ex.getMessage().contains("Duplicate"));
    }

    @Test
    void c8_downloadEngineAllowsMultiple403ReauthsWhenRangeMakesProgress(@TempDir Path tempDir) throws Exception {
        byte[] payload = new byte[300 * 1024];
        for (int i = 0; i < payload.length; i++) {
            payload[i] = (byte) ((i * 31) & 0xFF);
        }
        String expectedHash = HashUtil.sha256Hex(payload);

        AtomicInteger tokenVersion = new AtomicInteger(0);
        AtomicInteger validTokenVersion = new AtomicInteger(1);
        AtomicInteger requestCount = new AtomicInteger(0);

        HttpServer server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        server.setExecutor(Executors.newCachedThreadPool());
        server.createContext("/files/big.bin", ex -> {
            int reqNo = requestCount.incrementAndGet();
            String query = ex.getRequestURI().getRawQuery();
            String expectedTok = "tok=v" + validTokenVersion.get();
            if (query == null || !query.contains(expectedTok)) {
                ex.sendResponseHeaders(403, -1);
                ex.close();
                return;
            }
            String range = ex.getRequestHeaders().getFirst("Range");
            int offset = 0;
            if (range != null && range.startsWith("bytes=") && range.endsWith("-")) {
                offset = Integer.parseInt(range.substring("bytes=".length(), range.length() - 1));
            }
            if (offset == 0) {
                // Chunk 1: send first 100 KB, then drop connection AND expire token (bump validTokenVersion to 2)
                ex.getResponseHeaders().set("Content-Length", Integer.toString(payload.length));
                ex.sendResponseHeaders(200, payload.length);
                ex.getResponseBody().write(payload, 0, 100 * 1024);
                ex.getResponseBody().flush();
                validTokenVersion.set(2);
                ex.close();
                return;
            }
            if (offset == 100 * 1024) {
                // Chunk 2: send next 100 KB via 206, then drop AND expire token again (bump validTokenVersion to 3)
                int remaining = payload.length - offset;
                ex.getResponseHeaders().set("Content-Range", "bytes " + offset + "-" + (payload.length - 1) + "/" + payload.length);
                ex.sendResponseHeaders(206, remaining);
                ex.getResponseBody().write(payload, offset, 100 * 1024);
                ex.getResponseBody().flush();
                validTokenVersion.set(3);
                ex.close();
                return;
            }
            // Final chunk: send remainder via 206 cleanly
            byte[] tail = Arrays.copyOfRange(payload, offset, payload.length);
            ex.getResponseHeaders().set("Content-Range", "bytes " + offset + "-" + (payload.length - 1) + "/" + payload.length);
            ex.sendResponseHeaders(206, tail.length);
            ex.getResponseBody().write(tail);
            ex.close();
        });
        server.start();

        try {
            URI baseUri = URI.create("http://127.0.0.1:" + server.getAddress().getPort());
            DownloadAuthorizer rotatingAuthorizer = new DownloadAuthorizer() {
                @Override
                public boolean requiresPasscode() {
                    return false;
                }

                @Override
                public AuthorizationGrant authorize(List<String> normalizedRelativePaths, String optionalPasscode) {
                    int v = tokenVersion.incrementAndGet();
                    PathAuthMaterial mat = new PathAuthMaterial(Map.of("tok", "v" + v), Map.of());
                    return new AuthorizationGrant(
                            Map.of("/files/big.bin", mat),
                            Set.of("tok"),
                            Instant.now().plusSeconds(60)
                    );
                }
            };

            DownloadConfig cfg = new DownloadConfig(
                    1, 1024L * 1024, 5, Duration.ofSeconds(5), Duration.ofSeconds(10), Duration.ofMillis(10), 5, 64L * 1024
            );
            try (DownloadEngine engine = new DownloadEngine(cfg, URI::create, rotatingAuthorizer, null)) {
                Path dest = tempDir.resolve("big.bin");
                DownloadResult res = engine.download(new DownloadRequest(
                        "big.bin",
                        baseUri.resolve("/files/big.bin"),
                        List.of(),
                        dest,
                        HashAlgorithm.SHA256,
                        expectedHash,
                        1024 * 1024,
                        "/files/big.bin",
                        payload.length
                ), null);
                assertEquals(expectedHash, res.verifiedHash());
                assertEquals(3, tokenVersion.get(), "Expected initial auth + 2 silent 403 re-authorizations as bytes progressed");
            }
        } finally {
            server.stop(0);
        }
    }
}
