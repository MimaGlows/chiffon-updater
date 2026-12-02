package dev.chiffonupdater.core.auth;

import com.sun.net.httpserver.HttpServer;
import dev.chiffonupdater.core.crypto.HashAlgorithm;
import dev.chiffonupdater.core.crypto.HashUtil;
import dev.chiffonupdater.core.download.DownloadConfig;
import dev.chiffonupdater.core.download.DownloadEngine;
import dev.chiffonupdater.core.download.DownloadException;
import dev.chiffonupdater.core.download.DownloadRequest;
import dev.chiffonupdater.core.download.DownloadResult;
import dev.chiffonupdater.core.download.UrlValidator;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.io.IOException;
import java.net.InetSocketAddress;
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
import java.util.Set;
import java.util.concurrent.atomic.AtomicInteger;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

class DownloadAuthorizerAndRedactorTest {
    private HttpServer server;
    private URI baseUri;

    @TempDir
    Path tempDir;

    @BeforeEach
    void setUp() throws IOException {
        server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        server.start();
        baseUri = URI.create("http://127.0.0.1:" + server.getAddress().getPort());
    }

    @AfterEach
    void tearDown() {
        if (server != null) {
            server.stop(0);
        }
    }

    @Test
    void redactorStripsDefaultAndCustomSensitiveQueryParamsAndHeaders() {
        URI raw = URI.create("https://cdn.example.com/files/abc/mod.jar?v=12345678&sign=SECRET_SIG&t=1700000000&custom_ticket=TOP_SECRET&token=XYZ");
        URI redacted = SensitiveDataRedactor.redactUrl(raw, Set.of("custom_ticket"));
        assertEquals("https://cdn.example.com/files/abc/mod.jar?v=12345678", redacted.toASCIIString());

        Map<String, String> headers = Map.of(
                "User-Agent", "ChiffonUpdater/1.0",
                "Authorization", "Bearer super-secret",
                "X-Custom-Edge-Auth", "hidden-value",
                "Accept", "*/*"
        );
        Map<String, String> cleanHeaders = SensitiveDataRedactor.redactHeaders(headers, Set.of("X-Custom-Edge-Auth"));
        assertEquals(Map.of("User-Agent", "ChiffonUpdater/1.0", "Accept", "*/*"), cleanHeaders);

        String logLine = "Download failed from https://cdn.example.com/a.jar?auth=secret123&expires=99999&v=abcd1234 with status 403";
        String scrubbed = SensitiveDataRedactor.redactText(logLine, Set.of());
        assertFalse(scrubbed.contains("secret123"));
        assertFalse(scrubbed.contains("expires=99999"));
        assertTrue(scrubbed.contains("https://cdn.example.com/a.jar?v=abcd1234"));
    }

    @Test
    void batchAuthorizerAttachesOpaqueQueryAndHeaderWithoutChangingHostOrPathAndSilentlyReauthorizesOn403() throws Exception {
        byte[] payload = "verified-mod-bytes".getBytes(StandardCharsets.UTF_8);
        String sha256 = HashUtil.sha256Hex(payload);

        AtomicInteger httpHits = new AtomicInteger(0);
        server.createContext("/files/mod-a.jar", exchange -> {
            int hit = httpHits.incrementAndGet();
            String query = exchange.getRequestURI().getRawQuery();
            String hdr = exchange.getRequestHeaders().getFirst("X-Edge-Grant");
            if (hit == 1) {
                // Simulate expired short-lived grant returning HTTP 403 on first attempt
                assertTrue(query != null && query.contains("sign=stale_sig"));
                assertEquals("grant-v1", hdr);
                exchange.sendResponseHeaders(403, -1);
                exchange.close();
                return;
            }
            if (query != null && query.contains("sign=fresh_sig") && "grant-v2".equals(hdr)) {
                exchange.sendResponseHeaders(200, payload.length);
                exchange.getResponseBody().write(payload);
            } else {
                exchange.sendResponseHeaders(403, -1);
            }
            exchange.close();
        });

        AtomicInteger authCalls = new AtomicInteger(0);
        List<List<String>> seenBatches = new ArrayList<>();
        DownloadAuthorizer authorizer = (paths, passcode) -> {
            seenBatches.add(paths);
            int call = authCalls.incrementAndGet();
            String sig = call == 1 ? "stale_sig" : "fresh_sig";
            String hdr = call == 1 ? "grant-v1" : "grant-v2";
            PathAuthMaterial mat = new PathAuthMaterial(
                    Map.of("sign", sig, "t", "1760000000"),
                    Map.of("X-Edge-Grant", hdr)
            );
            return new AuthorizationGrant(
                    Map.of("mods/mod-a.jar", mat),
                    Set.of("X-Edge-Grant"),
                    Instant.now().plusSeconds(60)
            );
        };

        DownloadConfig cfg = new DownloadConfig(2, 1024 * 1024, 1, Duration.ofSeconds(5), Duration.ofSeconds(5), Duration.ofMillis(10), 2);
        UrlValidator loopbackValidator = URI::create;

        try (DownloadEngine engine = new DownloadEngine(cfg, loopbackValidator, authorizer, PasscodePromptCallback.NO_PROMPT)) {
            Path dest = tempDir.resolve("mod-a.jar");
            DownloadRequest req = new DownloadRequest(
                    "mods/mod-a.jar",
                    baseUri.resolve("/files/mod-a.jar"),
                    List.of(),
                    dest,
                    HashAlgorithm.SHA256,
                    sha256,
                    1024 * 1024
            );
            List<DownloadResult> results = engine.downloadAll(List.of(req), null);
            assertEquals(1, results.size());
            assertEquals(sha256, results.get(0).verifiedHash());
            assertEquals(2, authCalls.get(), "Should batch authorize once + silently re-authorize once on 403");
            assertEquals(List.of("mods/mod-a.jar"), seenBatches.get(0));
            // Result URI must be scrubbed of sensitive params
            assertFalse(results.get(0).resolvedUrl().toASCIIString().contains("fresh_sig"));
            assertTrue(Files.exists(dest));
        }
    }

    @Test
    void passcodePromptRetriesInvalidAnd429AndNeverFiresOnEmptyBatch() throws Exception {
        byte[] payload = "passcode-protected-content".getBytes(StandardCharsets.UTF_8);
        String sha256 = HashUtil.sha256Hex(payload);

        server.createContext("/files/protected.jar", exchange -> {
            String query = exchange.getRequestURI().getRawQuery();
            if (query != null && query.contains("ticket=ok_token")) {
                exchange.sendResponseHeaders(200, payload.length);
                exchange.getResponseBody().write(payload);
            } else {
                exchange.sendResponseHeaders(403, -1);
            }
            exchange.close();
        });

        AtomicInteger promptCount = new AtomicInteger(0);
        List<DownloadAuthException.ErrorCode> observedErrors = new ArrayList<>();

        DownloadAuthorizer passcodeAuthorizer = new DownloadAuthorizer() {
            @Override
            public boolean requiresPasscode() {
                return true;
            }

            @Override
            public Map<String, String> passcodeHint() {
                return Map.of("zh_cn", "测试提示", "en_us", "Test hint");
            }

            @Override
            public AuthorizationGrant authorize(List<String> paths, String optionalPasscode) throws DownloadAuthException {
                if ("wrong".equals(optionalPasscode)) {
                    throw DownloadAuthException.invalidPasscode("Invalid passcode", 2, passcodeHint());
                }
                if ("burst".equals(optionalPasscode)) {
                    throw DownloadAuthException.rateLimited("Too many attempts", 30, passcodeHint());
                }
                if ("good-pass".equals(optionalPasscode)) {
                    return new AuthorizationGrant(
                            Map.of("mods/protected.jar", new PathAuthMaterial(Map.of("ticket", "ok_token"), Map.of())),
                            Set.of("ticket"),
                            Instant.now().plusSeconds(120)
                    );
                }
                throw DownloadAuthException.passcodeRequired("Passcode required", passcodeHint());
            }
        };

        PasscodePromptCallback prompt = ctx -> {
            int n = promptCount.incrementAndGet();
            observedErrors.add(ctx.errorCode());
            return switch (n) {
                case 1 -> Optional.of("wrong");
                case 2 -> Optional.of("burst");
                default -> Optional.of("good-pass");
            };
        };

        DownloadConfig cfg = new DownloadConfig(2, 1024 * 1024, 0, Duration.ofSeconds(5), Duration.ofSeconds(5), Duration.ofMillis(10), 2);
        try (DownloadEngine engine = new DownloadEngine(cfg, URI::create, passcodeAuthorizer, prompt)) {
            // 1. Empty batch MUST NEVER invoke passcode prompt
            assertEquals(List.of(), engine.downloadAll(List.of(), null));
            assertEquals(0, promptCount.get(), "Empty download batch must never trigger passcode prompt");

            // 2. Non-empty batch prompts, handles invalid + 429, and succeeds on valid passcode
            Path dest = tempDir.resolve("protected.jar");
            DownloadRequest req = new DownloadRequest(
                    "mods/protected.jar",
                    baseUri.resolve("/files/protected.jar"),
                    List.of(),
                    dest,
                    HashAlgorithm.SHA256,
                    sha256,
                    1024 * 1024
            );
            List<DownloadResult> results = engine.downloadAll(List.of(req), null);
            assertEquals(1, results.size());
            assertEquals(3, promptCount.get());
            assertEquals(java.util.Arrays.asList(
                    null,
                    DownloadAuthException.ErrorCode.INVALID_PASSCODE,
                    DownloadAuthException.ErrorCode.RATE_LIMITED_429
            ), observedErrors);
            // Custom redact key 'ticket' must be stripped from result URI
            assertFalse(results.get(0).resolvedUrl().toASCIIString().contains("ok_token"));
        }
    }

    @Test
    void failedDownloadRedactsSensitiveParamsFromException() {
        server.createContext("/files/broken.jar", exchange -> {
            exchange.sendResponseHeaders(404, -1);
            exchange.close();
        });

        DownloadAuthorizer authorizer = (paths, pass) -> new AuthorizationGrant(
                Map.of("mods/broken.jar", new PathAuthMaterial(Map.of("sign", "SUPER_SECRET_404"), Map.of())),
                Set.of("sign"),
                null
        );

        DownloadConfig cfg = new DownloadConfig(1, 1024 * 1024, 0, Duration.ofSeconds(5), Duration.ofSeconds(5), Duration.ofMillis(10), 2);
        try (DownloadEngine engine = new DownloadEngine(cfg, URI::create, authorizer, PasscodePromptCallback.NO_PROMPT)) {
            DownloadRequest req = new DownloadRequest(
                    "mods/broken.jar",
                    baseUri.resolve("/files/broken.jar?token=LEAK_ME_NOT"),
                    List.of(),
                    tempDir.resolve("broken.jar"),
                    HashAlgorithm.SHA256,
                    "a".repeat(64),
                    1024 * 1024
            );
            DownloadException ex = assertThrows(DownloadException.class, () -> engine.download(req, null));
            assertFalse(ex.getMessage().contains("SUPER_SECRET_404"));
            assertFalse(ex.getMessage().contains("LEAK_ME_NOT"));
            for (URI u : ex.attemptedUrls()) {
                assertFalse(u.toASCIIString().contains("SUPER_SECRET_404"));
                assertFalse(u.toASCIIString().contains("LEAK_ME_NOT"));
            }
        }
    }
}
