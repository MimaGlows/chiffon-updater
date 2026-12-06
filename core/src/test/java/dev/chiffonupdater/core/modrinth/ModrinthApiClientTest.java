package dev.chiffonupdater.core.modrinth;

import com.sun.net.httpserver.HttpServer;
import dev.chiffonupdater.core.bootstrap.SsrfGuard;
import org.junit.jupiter.api.Test;

import java.io.OutputStream;
import java.net.InetSocketAddress;
import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.List;
import java.util.concurrent.atomic.AtomicInteger;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * Pure offline unit tests for {@link ModrinthApiClient} using an in-memory JDK {@link HttpServer}.
 */
class ModrinthApiClientTest {
    private static final String SHA512_SODIUM = "a".repeat(128);
    private static final String SHA512_SERVER_MOD = "b".repeat(128);
    private static final String SHA512_UNMATCHED = "c".repeat(128);

    @Test
    void searchVersionsBatchHashLookupAndMirrorRewriteWorkEndToEnd() throws Exception {
        HttpServer mock = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        try {
            mock.createContext("/v2/search", ex -> {
                String q = ex.getRequestURI().getRawQuery();
                assertNotNull(q);
                assertTrue(q.contains("query=sodium"));
                assertTrue(ex.getRequestHeaders().getFirst("User-Agent").startsWith("ChiffonUpdater/"));
                String json = """
                        {
                          "hits": [
                            {
                              "project_id": "AANobbMI",
                              "slug": "sodium",
                              "title": "Sodium",
                              "description": "Modern rendering engine",
                              "project_type": "mod",
                              "author": "jellysquid3",
                              "downloads": 999999,
                              "client_side": "required",
                              "server_side": "unsupported",
                              "versions": ["1.21.1"],
                              "categories": ["neoforge"]
                            }
                          ],
                          "offset": 0,
                          "limit": 20,
                          "total_hits": 1
                        }
                        """;
                sendJson(ex, 200, json);
            });

            mock.createContext("/v2/project/AANobbMI/version", ex -> {
                String json = """
                        [
                          {
                            "id": "ver-sodium-1",
                            "project_id": "AANobbMI",
                            "name": "Sodium 0.6.13",
                            "version_number": "0.6.13",
                            "version_type": "release",
                            "date_published": "2026-01-01T00:00:00Z",
                            "game_versions": ["1.21.1"],
                            "loaders": ["neoforge"],
                            "dependencies": [],
                            "files": [
                              {
                                "filename": "sodium [1.21.1].jar",
                                "url": "https://cdn.modrinth.com/data/AANobbMI/versions/ver-sodium-1/sodium [1.21.1].jar",
                                "size": 123456,
                                "primary": true,
                                "hashes": { "sha512": "%s", "sha1": "1234" }
                              }
                            ]
                          }
                        ]
                        """.formatted(SHA512_SODIUM);
                sendJson(ex, 200, json);
            });

            mock.createContext("/v2/version_files", ex -> {
                String body = new String(ex.getRequestBody().readAllBytes(), StandardCharsets.UTF_8);
                assertTrue(body.contains("\"algorithm\":\"sha512\""));
                String json = """
                        {
                          "%s": {
                            "id": "ver-sodium-1",
                            "project_id": "AANobbMI",
                            "name": "Sodium 0.6.13",
                            "version_number": "0.6.13",
                            "version_type": "release",
                            "files": [
                              {
                                "filename": "sodium [1.21.1].jar",
                                "url": "https://cdn.modrinth.com/data/AANobbMI/versions/ver-sodium-1/sodium [1.21.1].jar",
                                "size": 123456,
                                "primary": true,
                                "hashes": { "sha512": "%s" }
                              }
                            ]
                          },
                          "%s": {
                            "id": "ver-srv-1",
                            "project_id": "SRVONLY1",
                            "name": "ServerTool 1.0",
                            "version_number": "1.0.0",
                            "version_type": "release",
                            "files": [
                              {
                                "filename": "servertool.jar",
                                "url": "https://cdn.modrinth.com/data/SRVONLY1/versions/ver-srv-1/servertool.jar",
                                "size": 4096,
                                "primary": true,
                                "hashes": { "sha512": "%s" }
                              }
                            ]
                          }
                        }
                        """.formatted(SHA512_SODIUM, SHA512_SODIUM, SHA512_SERVER_MOD, SHA512_SERVER_MOD);
                sendJson(ex, 200, json);
            });

            mock.createContext("/v2/projects", ex -> {
                String json = """
                        [
                          {
                            "id": "AANobbMI",
                            "slug": "sodium",
                            "title": "Sodium",
                            "project_type": "mod",
                            "client_side": "required",
                            "server_side": "unsupported"
                          },
                          {
                            "id": "SRVONLY1",
                            "slug": "servertool",
                            "title": "ServerTool",
                            "project_type": "mod",
                            "client_side": "unsupported",
                            "server_side": "required"
                          }
                        ]
                        """;
                sendJson(ex, 200, json);
            });

            mock.start();
            URI localBase = URI.create("http://127.0.0.1:" + mock.getAddress().getPort());
            ModrinthClientConfig cfg = new ModrinthClientConfig(
                    localBase,
                    ModrinthClientConfig.DEFAULT_CDN_HOST,
                    "mod.mcimirror.top",
                    ModrinthClientConfig.DEFAULT_MIRROR_API_PREFIX,
                    true,
                    ModrinthClientConfig.DEFAULT_USER_AGENT,
                    Duration.ofSeconds(5),
                    Duration.ofSeconds(5),
                    2,
                    10L,
                    true,
                    SsrfGuard.SYSTEM_DNS
            );
            ModrinthApiClient client = new ModrinthApiClient(cfg);

            // Allowed hosts MUST include both official CDN and configured mirror
            assertEquals(List.of("cdn.modrinth.com", "mod.mcimirror.top"), client.requiredAllowedHosts());

            // Verify API mirror routing vs same-path CDN download rewrite (Refinement 4)
            ModrinthClientConfig prodMirrorCfg = ModrinthClientConfig.withMirror("mod.mcimirror.top", true);
            assertEquals("https://mod.mcimirror.top/modrinth/v2/search?query=test",
                    prodMirrorCfg.resolveApiEndpoint("/v2/search?query=test").toASCIIString());
            assertEquals("https://mod.mcimirror.top/data/AANobbMI/versions/ver-sodium-1/sodium%20%5B1.21.1%5D.jar",
                    prodMirrorCfg.rewriteDownloadUrl("https://cdn.modrinth.com/data/AANobbMI/versions/ver-sodium-1/sodium [1.21.1].jar"));

            // 1. Search
            ModrinthModels.SearchResult sr = client.search(new ModrinthModels.SearchRequest("sodium", "mod", "1.21.1", "neoforge", 20, 0));
            assertEquals(1, sr.totalHits());
            assertEquals("AANobbMI", sr.hits().get(0).projectId());

            // 2. Project versions with mirror & RFC-3986 encoding
            List<ModrinthModels.VersionInfo> versions = client.getProjectVersions("AANobbMI", "1.21.1", "neoforge");
            assertEquals(1, versions.size());
            assertEquals("https://mod.mcimirror.top/data/AANobbMI/versions/ver-sodium-1/sodium%20%5B1.21.1%5D.jar",
                    versions.get(0).primaryFile().url());

            // 3. Batch SHA-512 lookup (2 hits + 1 miss)
            ModrinthModels.BatchHashLookupResult batch = client.lookupFilesBySha512(
                    List.of(SHA512_SODIUM, SHA512_SERVER_MOD, SHA512_UNMATCHED)
            );
            assertEquals(2, batch.matches().size());
            assertEquals(List.of(SHA512_UNMATCHED), batch.unmatchedHashes());
            assertFalse(batch.matches().get(SHA512_SODIUM).isServerOnly());
            assertTrue(batch.matches().get(SHA512_SERVER_MOD).isServerOnly());
            assertEquals("https://mod.mcimirror.top/data/SRVONLY1/versions/ver-srv-1/servertool.jar",
                    batch.matches().get(SHA512_SERVER_MOD).matchedFile().url());
        } finally {
            mock.stop(0);
        }
    }

    @Test
    void retries429And503WithBackoffAndSucceeds() throws Exception {
        AtomicInteger attempts = new AtomicInteger(0);
        HttpServer mock = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        try {
            mock.createContext("/v2/search", ex -> {
                int n = attempts.incrementAndGet();
                if (n == 1) {
                    ex.getResponseHeaders().set("Retry-After", "0");
                    sendJson(ex, 429, "{\"error\":\"rate_limited\"}");
                    return;
                }
                if (n == 2) {
                    sendJson(ex, 503, "{\"error\":\"upstream_busy\"}");
                    return;
                }
                sendJson(ex, 200, "{\"hits\":[],\"offset\":0,\"limit\":10,\"total_hits\":0}");
            });
            mock.start();

            URI localBase = URI.create("http://127.0.0.1:" + mock.getAddress().getPort());
            ModrinthClientConfig cfg = new ModrinthClientConfig(
                    localBase,
                    ModrinthClientConfig.DEFAULT_CDN_HOST,
                    null,
                    ModrinthClientConfig.DEFAULT_MIRROR_API_PREFIX,
                    false,
                    ModrinthClientConfig.DEFAULT_USER_AGENT,
                    Duration.ofSeconds(5),
                    Duration.ofSeconds(5),
                    3,
                    5L,
                    true,
                    SsrfGuard.SYSTEM_DNS
            );
            ModrinthApiClient client = new ModrinthApiClient(cfg);
            ModrinthModels.SearchResult res = client.search(new ModrinthModels.SearchRequest("test", "mod", "1.21.1", "neoforge", 10, 0));
            assertEquals(0, res.totalHits());
            assertEquals(3, attempts.get());
        } finally {
            mock.stop(0);
        }
    }

    @Test
    void productionConfigBlocksNonHttpsAndSsrfLoopback() {
        ModrinthClientConfig insecureHttpCfg = new ModrinthClientConfig(
                URI.create("http://api.modrinth.com"),
                ModrinthClientConfig.DEFAULT_CDN_HOST,
                null,
                ModrinthClientConfig.DEFAULT_MIRROR_API_PREFIX,
                false,
                ModrinthClientConfig.DEFAULT_USER_AGENT,
                Duration.ofSeconds(5),
                Duration.ofSeconds(5),
                0,
                0L,
                false,
                SsrfGuard.SYSTEM_DNS
        );
        ModrinthApiClient httpClient = new ModrinthApiClient(insecureHttpCfg);
        ModrinthApiException httpEx = assertThrows(
                ModrinthApiException.class,
                () -> httpClient.search(new ModrinthModels.SearchRequest("sodium", "mod", "1.21.1", "neoforge", 5, 0))
        );
        assertEquals(ModrinthApiException.ErrorCode.INSECURE_SCHEME, httpEx.errorCode());

        ModrinthClientConfig ssrfCfg = new ModrinthClientConfig(
                URI.create("https://127.0.0.1:8443"),
                ModrinthClientConfig.DEFAULT_CDN_HOST,
                null,
                ModrinthClientConfig.DEFAULT_MIRROR_API_PREFIX,
                false,
                ModrinthClientConfig.DEFAULT_USER_AGENT,
                Duration.ofSeconds(5),
                Duration.ofSeconds(5),
                0,
                0L,
                false,
                SsrfGuard.SYSTEM_DNS
        );
        ModrinthApiClient ssrfClient = new ModrinthApiClient(ssrfCfg);
        ModrinthApiException ssrfEx = assertThrows(
                ModrinthApiException.class,
                () -> ssrfClient.search(new ModrinthModels.SearchRequest("sodium", "mod", "1.21.1", "neoforge", 5, 0))
        );
        assertEquals(ModrinthApiException.ErrorCode.SSRF_BLOCKED, ssrfEx.errorCode());
    }

    private static void sendJson(com.sun.net.httpserver.HttpExchange ex, int status, String json) throws java.io.IOException {
        byte[] bytes = json.getBytes(StandardCharsets.UTF_8);
        ex.getResponseHeaders().set("Content-Type", "application/json; charset=utf-8");
        ex.sendResponseHeaders(status, bytes.length);
        try (OutputStream out = ex.getResponseBody()) {
            out.write(bytes);
        }
    }
}
