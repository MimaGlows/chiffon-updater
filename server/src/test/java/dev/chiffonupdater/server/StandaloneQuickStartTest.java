package dev.chiffonupdater.server;

import dev.chiffonupdater.core.json.JsonValue;
import dev.chiffonupdater.core.json.StrictJsonParser;
import dev.chiffonupdater.server.admin.AdminHttpHandler;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.io.ByteArrayOutputStream;
import java.io.PrintStream;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Duration;
import java.util.List;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * M3 acceptance tests for {@code chiffon-server.jar standalone} zero-barrier initialization,
 * isolated {@code data/} &amp; {@code pack/} layout, null-{@code keyARing} NPE safety before wizard Step 3,
 * and console startup banner guidance.
 */
class StandaloneQuickStartTest {
    private final HttpClient http = HttpClient.newBuilder()
            .connectTimeout(Duration.ofSeconds(5))
            .followRedirects(HttpClient.Redirect.NEVER)
            .build();

    @Test
    void standaloneQuickStartCreatesIsolatedDirsBootsCleanlyAndHandlesNullKeyARingSafely(@TempDir Path tempDir) throws Exception {
        Path root = tempDir.resolve("my-standalone");

        // 1. First-run initialization creates non-overlapping data/ and pack/ and valid standalone config
        ServerMain.StandalonePrepared first = ServerMain.prepareStandaloneEnvironment(root, 0, 0);
        assertTrue(first.createdNewConfig());
        assertTrue(Files.isRegularFile(first.configFile()));
        assertTrue(Files.isDirectory(first.dataDir()));
        assertTrue(Files.isDirectory(first.packDir()));
        assertNotEquals(first.dataDir(), first.packDir());
        assertFalse(first.packDir().startsWith(first.dataDir()));
        assertFalse(first.dataDir().startsWith(first.packDir()));
        assertEquals(ServerMode.STANDALONE, first.config().mode());
        assertTrue(first.config().adminUiEnabled());
        assertEquals("127.0.0.1", first.config().adminBindHost());
        assertTrue(first.config().trustedKeys().isEmpty());

        // 2. Second invocation preserves existing config file bytes untouched
        byte[] originalConfigBytes = Files.readAllBytes(first.configFile());
        ServerMain.StandalonePrepared second = ServerMain.prepareStandaloneEnvironment(root, 0, 0);
        assertFalse(second.createdNewConfig());
        assertArrayEquals(originalConfigBytes, Files.readAllBytes(second.configFile()));

        // 3. Boot HandshakeServer with empty initial trusted_keys (before Wizard Step 3 creates Key A)
        ByteArrayOutputStream logBuf = new ByteArrayOutputStream();
        PrintStream out = new PrintStream(logBuf, true, StandardCharsets.UTF_8);
        try (HandshakeServer server = new HandshakeServer(first.config(),
                dev.chiffonupdater.server.cdn.CdnSignerFactory.create(first.config().cdnSignerConfig()),
                java.time.Clock.systemUTC(), out)) {
            server.start();
            ServerMain.printStandaloneBanner(out, first, server);

            URI biz = URI.create("http://127.0.0.1:" + server.port());
            URI admin = URI.create("http://127.0.0.1:" + server.adminPort());

            // Console banner contains loopback workbench URL, download port notice, and exact --reset-admin-token command
            String banner = logBuf.toString(StandardCharsets.UTF_8);
            assertTrue(banner.contains("http://127.0.0.1:" + server.adminPort() + "/"), banner);
            assertTrue(banner.contains("--reset-admin-token"), banner);
            assertTrue(banner.contains(first.configFile().toAbsolutePath().normalize().toString()), banner);
            assertTrue(banner.contains("TCP " + server.port()), banner);

            // Business /healthz -> 200 OK
            HttpResponse<String> healthz = http.send(
                    HttpRequest.newBuilder(biz.resolve("/healthz")).GET().build(),
                    HttpResponse.BodyHandlers.ofString()
            );
            assertEquals(200, healthz.statusCode());

            // Business /pack/handshake before release -> controlled 503 JSON (ZERO NPE)
            HttpResponse<String> hs = http.send(
                    HttpRequest.newBuilder(biz.resolve("/pack/handshake")).GET().build(),
                    HttpResponse.BodyHandlers.ofString()
            );
            assertEquals(503, hs.statusCode());
            assertTrue(hs.body().contains("not_published"), hs.body());

            // Business port rejects workbench homepage & API with 403
            assertEquals(403, http.send(
                    HttpRequest.newBuilder(biz.resolve("/")).GET().build(),
                    HttpResponse.BodyHandlers.ofString()).statusCode());
            assertEquals(403, http.send(
                    HttpRequest.newBuilder(biz.resolve("/api/workbench/setup")).GET().build(),
                    HttpResponse.BodyHandlers.ofString()).statusCode());

            // Admin homepage -> 200 OK
            HttpResponse<String> home = http.send(
                    HttpRequest.newBuilder(admin.resolve("/")).GET().build(),
                    HttpResponse.BodyHandlers.ofString()
            );
            assertEquals(200, home.statusCode());

            // Login and query /api/admin/status + /api/workbench/setup while keyARing is null -> ZERO NPE
            String token = server.oneTimeAdminToken().orElseThrow();
            HttpResponse<String> login = http.send(
                    HttpRequest.newBuilder(admin.resolve("/api/admin/login"))
                            .header("Content-Type", "application/json")
                            .header(AdminHttpHandler.CSRF_HEADER_NAME, AdminHttpHandler.CSRF_HEADER_VALUE)
                            .POST(HttpRequest.BodyPublishers.ofString("{\"token\":\"" + token + "\"}"))
                            .build(),
                    HttpResponse.BodyHandlers.ofString()
            );
            assertEquals(200, login.statusCode());
            String cookie = login.headers().firstValue("Set-Cookie").orElseThrow().split(";")[0];
            String csrf = ((JsonValue.JsonString) StrictJsonParser.parseObject(login.body()).get("csrf_token")).value();

            HttpResponse<String> statusBefore = http.send(
                    HttpRequest.newBuilder(admin.resolve("/api/admin/status"))
                            .header("Cookie", cookie)
                            .GET()
                            .build(),
                    HttpResponse.BodyHandlers.ofString()
            );
            assertEquals(200, statusBefore.statusCode());
            JsonValue.JsonObject statusObj = StrictJsonParser.parseObject(statusBefore.body());
            assertEquals(0, ((JsonValue.JsonArray) statusObj.get("key_a_keys")).size());

            // Triggering publish before Key A setup completes cleanly as FAILED job (no NPE / no 500)
            HttpResponse<String> pubBefore = http.send(
                    HttpRequest.newBuilder(admin.resolve("/api/workbench/publish"))
                            .header("Cookie", cookie)
                            .header(AdminHttpHandler.CSRF_HEADER_NAME, AdminHttpHandler.CSRF_HEADER_VALUE)
                            .header(AdminHttpHandler.CSRF_TOKEN_HEADER_NAME, csrf)
                            .header("Content-Type", "application/json")
                            .POST(HttpRequest.BodyPublishers.ofString("{\"version\":\"1.0.0\"}"))
                            .build(),
                    HttpResponse.BodyHandlers.ofString()
            );
            assertEquals(202, pubBefore.statusCode());
            String jobId = ((JsonValue.JsonString) StrictJsonParser.parseObject(pubBefore.body()).get("job_id")).value();
            JsonValue.JsonObject finalJob = null;
            for (int i = 0; i < 40; i++) {
                HttpResponse<String> poll = http.send(
                        HttpRequest.newBuilder(admin.resolve("/api/workbench/publish/" + jobId))
                                .header("Cookie", cookie)
                                .GET()
                                .build(),
                        HttpResponse.BodyHandlers.ofString()
                );
                finalJob = StrictJsonParser.parseObject(poll.body());
                if (!"RUNNING".equals(((JsonValue.JsonString) finalJob.get("state")).value())) {
                    break;
                }
                Thread.sleep(50);
            }
            assertEquals("FAILED", ((JsonValue.JsonString) finalJob.get("state")).value());
            assertEquals("key_a_locked", ((JsonValue.JsonString) finalJob.get("error_code")).value());

            // Complete Wizard Step 3 via POST /api/workbench/setup -> Key A initialized & merged into active keyARing
            HttpResponse<String> setupRes = http.send(
                    HttpRequest.newBuilder(admin.resolve("/api/workbench/setup"))
                            .header("Cookie", cookie)
                            .header(AdminHttpHandler.CSRF_HEADER_NAME, AdminHttpHandler.CSRF_HEADER_VALUE)
                            .header(AdminHttpHandler.CSRF_TOKEN_HEADER_NAME, csrf)
                            .header("Content-Type", "application/json")
                            .POST(HttpRequest.BodyPublishers.ofString(
                                    "{\"publishing_password\":\"MyStrongPass2026\",\"public_base_url\":\"http://127.0.0.1:" + server.port() + "\"}"
                            ))
                            .build(),
                    HttpResponse.BodyHandlers.ofString()
            );
            assertEquals(200, setupRes.statusCode(), setupRes.body());
            JsonValue.JsonObject setupJson = StrictJsonParser.parseObject(setupRes.body());
            assertTrue(((JsonValue.JsonBoolean) setupJson.get("key_a_unlocked")).value());
            assertTrue(((JsonValue.JsonString) setupJson.get("bootstrap_uri")).value().startsWith("chiffon-http://"));

            HttpResponse<String> statusAfter = http.send(
                    HttpRequest.newBuilder(admin.resolve("/api/admin/status"))
                            .header("Cookie", cookie)
                            .GET()
                            .build(),
                    HttpResponse.BodyHandlers.ofString()
            );
            assertEquals(200, statusAfter.statusCode());
            assertEquals(1, ((JsonValue.JsonArray) StrictJsonParser.parseObject(statusAfter.body()).get("key_a_keys")).size());
        }
    }

    @Test
    void productionModeStillStrictlyForbidsEmptyTrustedKeys(@TempDir Path tempDir) {
        assertThrows(
                IllegalArgumentException.class,
                () -> ServerConfig.builder(tempDir.resolve("prod-data"), List.of())
                        .mode(ServerMode.PRODUCTION)
                        .build()
        );
    }
}
