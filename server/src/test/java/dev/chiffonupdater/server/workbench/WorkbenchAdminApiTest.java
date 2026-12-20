package dev.chiffonupdater.server.workbench;

import com.sun.net.httpserver.HttpServer;
import dev.chiffonupdater.core.bootstrap.SsrfGuard;
import dev.chiffonupdater.core.crypto.Ed25519Keys;
import dev.chiffonupdater.core.crypto.TrustedKey;
import dev.chiffonupdater.core.json.JsonValue;
import dev.chiffonupdater.core.json.StrictJsonParser;
import dev.chiffonupdater.core.modrinth.ModrinthApiClient;
import dev.chiffonupdater.core.modrinth.ModrinthClientConfig;
import dev.chiffonupdater.core.mrpack.ModrinthOfficialUpdaterResolver;
import dev.chiffonupdater.core.mrpack.MrpackModels;
import dev.chiffonupdater.server.HandshakeServer;
import dev.chiffonupdater.server.ServerConfig;
import dev.chiffonupdater.server.ServerMode;
import dev.chiffonupdater.server.admin.AdminHttpHandler;
import dev.chiffonupdater.server.cdn.CdnSignerConfig;
import dev.chiffonupdater.server.cdn.CdnSignerFactory;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.OutputStream;
import java.io.PrintStream;
import java.net.InetSocketAddress;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.KeyPair;
import java.time.Clock;
import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import java.util.Set;
import java.util.zip.ZipEntry;
import java.util.zip.ZipInputStream;
import java.util.zip.ZipOutputStream;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * Integration tests for {@code /api/workbench/*} REST API on {@link AdminHttpHandler}:
 * auth (Cookie+CSRF and Bearer), business-port isolation, path traversal blocking,
 * streaming uploads, Modrinth search/versions/auto-install, ignores/sensitive hard-block,
 * async publish job polling, {@code .mrpack} export, and deploy-kit preview.
 */
class WorkbenchAdminApiTest {
    private final HttpClient http = HttpClient.newBuilder()
            .connectTimeout(Duration.ofSeconds(5))
            .followRedirects(HttpClient.Redirect.NEVER)
            .build();

    @TempDir
    Path tempDir;

    @Test
    void fullWorkbenchApiLifecycleSecurityAndAuth() throws Exception {
        HttpServer mockMr = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        String fakeSha512 = "e".repeat(128);
        mockMr.createContext("/v2/search", ex -> sendJson(ex, 200, """
                {"hits":[{"project_id":"PROJ1","slug":"sodium","title":"Sodium","description":"Fast","project_type":"mod","author":"a","downloads":10,"client_side":"required","server_side":"unsupported"}],"offset":0,"limit":20,"total_hits":1}
                """));
        mockMr.createContext("/v2/project/PROJ1/version", ex -> sendJson(ex, 200, """
                [
                  {"id":"v-beta","project_id":"PROJ1","name":"Sodium Beta","version_number":"0.7.0-beta.1","version_type":"beta","game_versions":["1.21.1"],"loaders":["neoforge"],"files":[{"filename":"sodium-beta.jar","url":"https://cdn.modrinth.com/data/PROJ1/v-beta/sodium-beta.jar","size":2048,"primary":true,"hashes":{"sha512":"%s"}}]},
                  {"id":"v-rel","project_id":"PROJ1","name":"Sodium Release","version_number":"0.6.13","version_type":"release","game_versions":["1.21.1"],"loaders":["neoforge"],"files":[{"filename":"sodium-0.6.13.jar","url":"https://cdn.modrinth.com/data/PROJ1/v-rel/sodium-0.6.13.jar","size":4096,"primary":true,"hashes":{"sha512":"%s"}}]}
                ]
                """.formatted(fakeSha512, fakeSha512)));
        mockMr.createContext("/v2/projects", ex -> sendJson(ex, 200, """
                [{"id":"PROJ1","slug":"sodium","title":"Sodium","project_type":"mod","client_side":"required","server_side":"unsupported"}]
                """));
        String fakeSha1 = "1".repeat(40);
        mockMr.createContext("/v2/project/ChifSrv01/version", ex -> sendJson(ex, 200, """
                [{
                  "id": "verSrv01",
                  "project_id": "ChifSrv01",
                  "name": "Chiffon 0.3.5",
                  "version_number": "0.3.5",
                  "version_type": "release",
                  "date_published": "2026-05-20T12:00:00Z",
                  "game_versions": ["1.21.1"],
                  "loaders": ["neoforge"],
                  "dependencies": [],
                  "files": [{
                    "filename": "chiffon-updater-1.21.1-neoforge-0.3.5.jar",
                    "url": "https://cdn.modrinth.com/data/ChifSrv01/versions/verSrv01/chiffon-updater-1.21.1-neoforge-0.3.5.jar",
                    "size": 2237800,
                    "primary": true,
                    "hashes": {"sha512": "%s", "sha1": "%s"}
                  }]
                }]
                """.formatted(fakeSha512, fakeSha1)));
        mockMr.start();

        Path dataDir = tempDir.resolve("wb-data");
        Path staticDir = tempDir.resolve("wb-static");
        KeyPair initialKeyA = Ed25519Keys.generateKeyPair();

        ServerConfig cfg = ServerConfig.builder(dataDir, List.of(TrustedKey.of("init-a", initialKeyA.getPublic())))
                .mode(ServerMode.STANDALONE)
                .bindHost("127.0.0.1")
                .port(0)
                .staticPackDir(staticDir)
                .adminUiEnabled(true)
                .adminBindHost("127.0.0.1")
                .adminBindPort(0)
                .build();

        try (HandshakeServer server = new HandshakeServer(cfg, CdnSignerFactory.create(CdnSignerConfig.none()),
                Clock.systemUTC(), new PrintStream(new ByteArrayOutputStream(), true, StandardCharsets.UTF_8))) {
            server.setCustomModrinthClient(new ModrinthApiClient(new ModrinthClientConfig(
                    URI.create("http://127.0.0.1:" + mockMr.getAddress().getPort()),
                    ModrinthClientConfig.DEFAULT_CDN_HOST, null, ModrinthClientConfig.DEFAULT_MIRROR_API_PREFIX,
                    false, ModrinthClientConfig.DEFAULT_USER_AGENT,
                    Duration.ofSeconds(5), Duration.ofSeconds(5), 1, 5L, true, SsrfGuard.SYSTEM_DNS
            )));
            server.start();

            URI biz = URI.create("http://127.0.0.1:" + server.port());
            URI admin = URI.create("http://127.0.0.1:" + server.adminPort());
            String adminToken = server.oneTimeAdminToken().orElseThrow();

            // 1. Business port MUST reject /api/workbench/* with 403
            HttpResponse<String> bizResp = http.send(
                    HttpRequest.newBuilder(biz.resolve("/api/workbench/setup")).GET().build(),
                    HttpResponse.BodyHandlers.ofString()
            );
            assertEquals(403, bizResp.statusCode());

            // 2. Unauthenticated admin access -> 401
            HttpResponse<String> unauth = http.send(
                    HttpRequest.newBuilder(admin.resolve("/api/workbench/setup")).GET().build(),
                    HttpResponse.BodyHandlers.ofString()
            );
            assertEquals(401, unauth.statusCode());

            // 3. Login via /api/admin/login -> obtain session Cookie + CSRF token
            HttpResponse<String> login = http.send(
                    HttpRequest.newBuilder(admin.resolve("/api/admin/login"))
                            .header("Content-Type", "application/json")
                            .header(AdminHttpHandler.CSRF_HEADER_NAME, AdminHttpHandler.CSRF_HEADER_VALUE)
                            .POST(HttpRequest.BodyPublishers.ofString("{\"token\":\"" + adminToken + "\"}"))
                            .build(),
                    HttpResponse.BodyHandlers.ofString()
            );
            assertEquals(200, login.statusCode());
            String setCookie = login.headers().firstValue("Set-Cookie").orElseThrow();
            String cookiePair = setCookie.split(";")[0];
            String csrfToken = ((JsonValue.JsonString) StrictJsonParser.parseObject(login.body()).get("csrf_token")).value();

            // 4. Write without CSRF header -> 403
            HttpResponse<String> noCsrf = http.send(
                    HttpRequest.newBuilder(admin.resolve("/api/workbench/setup"))
                            .header("Cookie", cookiePair)
                            .POST(HttpRequest.BodyPublishers.ofString("{\"public_base_url\":\"http://127.0.0.1:8765\"}"))
                            .build(),
                    HttpResponse.BodyHandlers.ofString()
            );
            assertEquals(403, noCsrf.statusCode());

            // 5. Setup: password < 8 chars rejected (400), >= 8 chars initializes & unlocks Key A + sets public_base_url
            HttpResponse<String> weakPw = postAuthedJson(admin.resolve("/api/workbench/setup"), cookiePair, csrfToken,
                    "{\"publishing_password\":\"short\"}");
            assertEquals(400, weakPw.statusCode());

            HttpResponse<String> setupOk = postAuthedJson(admin.resolve("/api/workbench/setup"), cookiePair, csrfToken,
                    "{\"publishing_password\":\"StrongPass2026!\",\"public_base_url\":\"http://127.0.0.1:" + server.port() + "\"}");
            assertEquals(200, setupOk.statusCode(), setupOk.body());
            JsonValue.JsonObject setupJson = StrictJsonParser.parseObject(setupOk.body());
            assertTrue(((JsonValue.JsonBoolean) setupJson.get("key_a_unlocked")).value());
            assertTrue(((JsonValue.JsonString) setupJson.get("bootstrap_uri")).value().startsWith("chiffon-http://"));

            // 6. Bearer token auth also works on GET & POST (with X-Chiffon-Admin: 1)
            HttpResponse<String> bearerGet = http.send(
                    HttpRequest.newBuilder(admin.resolve("/api/workbench/setup"))
                            .header("Authorization", "Bearer " + adminToken)
                            .GET().build(),
                    HttpResponse.BodyHandlers.ofString()
            );
            assertEquals(200, bearerGet.statusCode());

            // 7. Streaming upload updater-mod JAR (Refinement 3)
            byte[] updaterJarBytes = createZipBytes("META-INF/neoforge.mods.toml", "modLoader=\"javafml\"\nloaderVersion=\"[4,)\"\n[[mods]]\nmodId=\"chiffon_updater\"\nversion=\"0.2.0\"\n");
            HttpResponse<String> upModResp = http.send(
                    HttpRequest.newBuilder(admin.resolve("/api/workbench/setup/updater-mod?filename=chiffon-updater.jar"))
                            .header("Cookie", cookiePair)
                            .header(AdminHttpHandler.CSRF_HEADER_NAME, AdminHttpHandler.CSRF_HEADER_VALUE)
                            .header(AdminHttpHandler.CSRF_TOKEN_HEADER_NAME, csrfToken)
                            .POST(HttpRequest.BodyPublishers.ofByteArray(updaterJarBytes))
                            .build(),
                    HttpResponse.BodyHandlers.ofString()
            );
            assertEquals(200, upModResp.statusCode(), upModResp.body());

            // 8. Modrinth search, project versions, and auto-selecting latest release when version_id omitted (Refinement 4)
            HttpResponse<String> searchResp = getAuthed(admin.resolve("/api/workbench/modrinth/search?q=sodium"), cookiePair);
            assertEquals(200, searchResp.statusCode());
            assertTrue(searchResp.body().contains("PROJ1"));

            HttpResponse<String> versResp = getAuthed(admin.resolve("/api/workbench/modrinth/projects/PROJ1/versions"), cookiePair);
            assertEquals(200, versResp.statusCode());
            assertTrue(versResp.body().contains("v-rel"));

            HttpResponse<String> installResp = postAuthedJson(admin.resolve("/api/workbench/modrinth/install"), cookiePair, csrfToken,
                    "{\"project_id\":\"PROJ1\",\"category\":\"MOD\"}");
            assertEquals(200, installResp.statusCode(), installResp.body());
            JsonValue.JsonObject installedMod = (JsonValue.JsonObject) StrictJsonParser.parseObject(installResp.body()).get("mod");
            String modEntryId = ((JsonValue.JsonString) installedMod.get("id")).value();
            assertEquals("0.6.13", ((JsonValue.JsonString) installedMod.get("version")).value(),
                    "Should auto-select latest 'release' version when version_id is omitted");

            // 9. Per-mod /config/* bind & strategy update + path traversal rejection
            HttpResponse<String> traversal = putAuthedJson(admin.resolve("/api/workbench/mods/" + modEntryId + "/configs"),
                    cookiePair, csrfToken, "{\"bind_paths\":[\"../evil.toml\"]}");
            assertEquals(400, traversal.statusCode());

            HttpResponse<String> modCfgOk = putAuthedJson(admin.resolve("/api/workbench/mods/" + modEntryId + "/configs"),
                    cookiePair, csrfToken, "{\"bind_paths\":[\"config/sodium-options.json\"],\"strategies\":{\"config/sodium-options.json\":\"PRESERVE\"}}");
            assertEquals(200, modCfgOk.statusCode(), modCfgOk.body());

            // 10. Optional group create + streaming shader upload
            HttpResponse<String> grpResp = postAuthedJson(admin.resolve("/api/workbench/optional-groups"), cookiePair, csrfToken,
                    "{\"id\":\"shaders\",\"name\":{\"zh_cn\":\"光影\"},\"default_enabled\":false,\"apply_mode\":\"reload_resources\"}");
            assertEquals(200, grpResp.statusCode(), grpResp.body());

            byte[] shaderZip = createZipBytes("shaders/main.fsh", "void main(){}");
            HttpResponse<String> shaderUpload = http.send(
                    HttpRequest.newBuilder(admin.resolve("/api/workbench/optional-groups/shaders/items?category=SHADERPACK&filename=complementary.zip"))
                            .header("Cookie", cookiePair)
                            .header(AdminHttpHandler.CSRF_HEADER_NAME, AdminHttpHandler.CSRF_HEADER_VALUE)
                            .header(AdminHttpHandler.CSRF_TOKEN_HEADER_NAME, csrfToken)
                            .POST(HttpRequest.BodyPublishers.ofByteArray(shaderZip))
                            .build(),
                    HttpResponse.BodyHandlers.ofString()
            );
            assertEquals(200, shaderUpload.statusCode(), shaderUpload.body());

            // 11. Ignores: hard-block sensitive file un-ignore (403), allow config/fml.toml (200)
            HttpResponse<String> privUnignore = postAuthedJson(admin.resolve("/api/workbench/ignores/unignore"), cookiePair, csrfToken,
                    "{\"path\":\"keyA.priv\"}");
            assertEquals(403, privUnignore.statusCode());

            HttpResponse<String> fmlUnignore = postAuthedJson(admin.resolve("/api/workbench/ignores/unignore"), cookiePair, csrfToken,
                    "{\"path\":\"config/fml.toml\"}");
            assertEquals(200, fmlUnignore.statusCode());

            // 12. Branding update
            HttpResponse<String> brandResp = putAuthedJson(admin.resolve("/api/workbench/branding"), cookiePair, csrfToken,
                    "{\"pack\":{\"name\":\"MyPack\",\"version\":\"1.0.0\"},\"branding\":{\"background_mode\":\"SLIDESHOW\"}}");
            assertEquals(200, brandResp.statusCode(), brandResp.body());

            // 13. Async publish & poll until SUCCEEDED
            HttpResponse<String> pubStart = postAuthedJson(admin.resolve("/api/workbench/publish"), cookiePair, csrfToken,
                    "{\"version\":\"1.0.0\"}");
            assertEquals(202, pubStart.statusCode(), pubStart.body());
            String jobId = ((JsonValue.JsonString) StrictJsonParser.parseObject(pubStart.body()).get("job_id")).value();

            String finalState = "RUNNING";
            String lastBody = "";
            for (int i = 0; i < 60; i++) {
                HttpResponse<String> poll = getAuthed(admin.resolve("/api/workbench/publish/" + jobId), cookiePair);
                assertEquals(200, poll.statusCode());
                lastBody = poll.body();
                finalState = ((JsonValue.JsonString) StrictJsonParser.parseObject(lastBody).get("state")).value();
                if (!"RUNNING".equals(finalState)) {
                    break;
                }
                Thread.sleep(50);
            }
            assertEquals("SUCCEEDED", finalState, "Publish job failed: " + lastBody);

            // 14. .mrpack preview & export via REST API:
            // 14a. Default preview on pre-release placeholder build reports project_id_not_configured (no silent fallback)
            HttpResponse<String> previewPlaceholder = getAuthed(admin.resolve("/api/workbench/export/mrpack/preview"), cookiePair);
            assertEquals(200, previewPlaceholder.statusCode(), previewPlaceholder.body());
            JsonValue.JsonObject prevObj = StrictJsonParser.parseObject(previewPlaceholder.body());
            assertEquals("modrinth_official", ((JsonValue.JsonString) prevObj.get("mode")).value());
            assertFalse(((JsonValue.JsonBoolean) prevObj.get("official_project_id_configured")).value());
            assertEquals("project_id_not_configured", ((JsonValue.JsonString) prevObj.get("error_code")).value());

            HttpResponse<String> defaultBlocked = getAuthed(admin.resolve("/api/workbench/export/mrpack"), cookiePair);
            assertEquals(409, defaultBlocked.statusCode(), defaultBlocked.body());
            assertTrue(defaultBlocked.body().contains("project_id_not_configured"), defaultBlocked.body());

            // 14b. Explicit local_override (using JAR uploaded in step 7) returns 200 + pure ASCII security warning header
            HttpResponse<byte[]> localMrpackResp = http.send(
                    HttpRequest.newBuilder(admin.resolve("/api/workbench/export/mrpack?mode=local_override"))
                            .header("Cookie", cookiePair)
                            .GET().build(),
                    HttpResponse.BodyHandlers.ofByteArray()
            );
            assertEquals(200, localMrpackResp.statusCode());
            assertEquals("local_override", localMrpackResp.headers().firstValue("X-Chiffon-Export-Mode").orElse(""));
            assertEquals(MrpackModels.LOCAL_OVERRIDE_HEADER_WARNING_CODE,
                    localMrpackResp.headers().firstValue("X-Chiffon-Security-Warning").orElse(""));
            assertTrue(localMrpackResp.body().length > 100);
            assertEquals(0x50, localMrpackResp.body()[0]); // ZIP 'P'
            assertEquals(0x4B, localMrpackResp.body()[1]); // ZIP 'K'

            // 14c. With configured official resolver, default MODRINTH_OFFICIAL exports canonical Modrinth entry & ZERO overrides/mods/
            ModrinthApiClient testMrClient = new ModrinthApiClient(new ModrinthClientConfig(
                    URI.create("http://127.0.0.1:" + mockMr.getAddress().getPort()),
                    ModrinthClientConfig.DEFAULT_CDN_HOST, null, ModrinthClientConfig.DEFAULT_MIRROR_API_PREFIX,
                    false, ModrinthClientConfig.DEFAULT_USER_AGENT,
                    Duration.ofSeconds(5), Duration.ofSeconds(5), 0, 0L, true, SsrfGuard.SYSTEM_DNS
            ));
            server.mrpackExporter().setOfficialResolverForTesting(ModrinthOfficialUpdaterResolver.createForTesting(
                    "ChifSrv01", testMrClient, null, Set.of("mod.mcimirror.top"),
                    Clock.systemUTC(), Duration.ofMinutes(5), null
            ));

            HttpResponse<String> previewOfficial = getAuthed(admin.resolve("/api/workbench/export/mrpack/preview"), cookiePair);
            assertEquals(200, previewOfficial.statusCode(), previewOfficial.body());
            JsonValue.JsonObject prevOffObj = StrictJsonParser.parseObject(previewOfficial.body());
            assertTrue(((JsonValue.JsonBoolean) prevOffObj.get("export_ready")).value());
            JsonValue.JsonObject resolvedOff = (JsonValue.JsonObject) prevOffObj.get("resolved_official");
            assertEquals("0.3.5", ((JsonValue.JsonString) resolvedOff.get("version_number")).value());
            assertEquals(fakeSha512, ((JsonValue.JsonString) resolvedOff.get("sha512")).value());

            HttpResponse<byte[]> officialMrpackResp = http.send(
                    HttpRequest.newBuilder(admin.resolve("/api/workbench/export/mrpack"))
                            .header("Cookie", cookiePair)
                            .GET().build(),
                    HttpResponse.BodyHandlers.ofByteArray()
            );
            assertEquals(200, officialMrpackResp.statusCode());
            assertEquals("modrinth_official", officialMrpackResp.headers().firstValue("X-Chiffon-Export-Mode").orElse(""));
            assertTrue(officialMrpackResp.headers().firstValue("X-Chiffon-Security-Warning").isEmpty());
            List<String> officialZipNames = new ArrayList<>();
            try (ZipInputStream zis = new ZipInputStream(new ByteArrayInputStream(officialMrpackResp.body()))) {
                ZipEntry ze;
                while ((ze = zis.getNextEntry()) != null) {
                    officialZipNames.add(ze.getName());
                }
            }
            assertTrue(officialZipNames.contains("modrinth.index.json"));
            assertTrue(officialZipNames.contains("overrides/config/chiffon-updater.json"));
            assertTrue(officialZipNames.stream().noneMatch(n -> n.toLowerCase().startsWith("overrides/mods/")),
                    "Default modrinth_official export MUST NOT bundle local JAR under overrides/mods/: " + officialZipNames);

            // 15. Production deploy-kit preview
            HttpResponse<String> kitResp = postAuthedJson(admin.resolve("/api/workbench/deploy-kit/preview"), cookiePair, csrfToken,
                    "{\"static_domain\":\"dl.example.com\",\"handshake_domain\":\"hs.example.com\",\"use_cdn\":true}");
            assertEquals(200, kitResp.statusCode(), kitResp.body());
            assertTrue(kitResp.body().contains("handle_path /pack/*"));
        } finally {
            mockMr.stop(0);
        }
    }

    private HttpResponse<String> getAuthed(URI uri, String cookie) throws Exception {
        return http.send(
                HttpRequest.newBuilder(uri).header("Cookie", cookie).GET().build(),
                HttpResponse.BodyHandlers.ofString()
        );
    }

    private HttpResponse<String> postAuthedJson(URI uri, String cookie, String csrf, String json) throws Exception {
        return http.send(
                HttpRequest.newBuilder(uri)
                        .header("Cookie", cookie)
                        .header("Content-Type", "application/json")
                        .header(AdminHttpHandler.CSRF_HEADER_NAME, AdminHttpHandler.CSRF_HEADER_VALUE)
                        .header(AdminHttpHandler.CSRF_TOKEN_HEADER_NAME, csrf)
                        .POST(HttpRequest.BodyPublishers.ofString(json))
                        .build(),
                HttpResponse.BodyHandlers.ofString()
        );
    }

    private HttpResponse<String> putAuthedJson(URI uri, String cookie, String csrf, String json) throws Exception {
        return http.send(
                HttpRequest.newBuilder(uri)
                        .header("Cookie", cookie)
                        .header("Content-Type", "application/json")
                        .header(AdminHttpHandler.CSRF_HEADER_NAME, AdminHttpHandler.CSRF_HEADER_VALUE)
                        .header(AdminHttpHandler.CSRF_TOKEN_HEADER_NAME, csrf)
                        .PUT(HttpRequest.BodyPublishers.ofString(json))
                        .build(),
                HttpResponse.BodyHandlers.ofString()
        );
    }

    private static byte[] createZipBytes(String entryName, String content) throws IOException {
        ByteArrayOutputStream baos = new ByteArrayOutputStream();
        try (ZipOutputStream zos = new ZipOutputStream(baos)) {
            zos.putNextEntry(new ZipEntry(entryName));
            zos.write(content.getBytes(StandardCharsets.UTF_8));
            zos.closeEntry();
        }
        return baos.toByteArray();
    }

    private static void sendJson(com.sun.net.httpserver.HttpExchange ex, int status, String json) throws IOException {
        byte[] bytes = json.getBytes(StandardCharsets.UTF_8);
        ex.getResponseHeaders().set("Content-Type", "application/json; charset=utf-8");
        ex.sendResponseHeaders(status, bytes.length);
        try (OutputStream out = ex.getResponseBody()) {
            out.write(bytes);
        }
    }
}
