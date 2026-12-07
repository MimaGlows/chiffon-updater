package dev.chiffonupdater.server.workbench;

import dev.chiffonupdater.core.crypto.EncryptedKeyStore;
import dev.chiffonupdater.core.json.JsonValue;
import dev.chiffonupdater.core.json.StrictJsonParser;
import dev.chiffonupdater.core.manifest.PackTomlIndexInfo;
import dev.chiffonupdater.core.manifest.PackTomlParser;
import dev.chiffonupdater.core.packwiz.IndexFileEntry;
import dev.chiffonupdater.core.packwiz.IndexToml;
import dev.chiffonupdater.core.packwiz.IndexTomlParser;
import dev.chiffonupdater.core.security.PathSafetyPolicy;
import dev.chiffonupdater.server.HandshakeServer;
import dev.chiffonupdater.server.ServerConfig;
import dev.chiffonupdater.server.ServerMode;
import dev.chiffonupdater.server.admin.AdminHttpHandler;
import dev.chiffonupdater.server.cdn.CdnSignerConfig;
import dev.chiffonupdater.server.cdn.CdnSignerFactory;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.PrintStream;
import java.net.URI;
import java.net.URLEncoder;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Clock;
import java.time.Duration;
import java.util.List;
import java.util.Map;
import java.util.zip.ZipEntry;
import java.util.zip.ZipOutputStream;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * Integration tests for v0.2.1 folder-level Workbench Optional Content APIs:
 * <ul>
 *   <li>{@code GET /api/workbench/optional-content} (4 fixed categories, {@code published_state}, zero {@code installedState})</li>
 *   <li>{@code POST / PUT / DELETE /api/workbench/optional-content/items*} &amp; {@code PUT /categories/{cat}}</li>
 *   <li>{@code both}-side mod {@code 409 both_side_confirmation_required} guard + {@code force_both_side=true} override</li>
 *   <li>Hard server-index isolation for forced-optional {@code both}-side mods on publish</li>
 *   <li>Backward compatibility of {@code /api/workbench/optional-groups*}</li>
 * </ul>
 */
class WorkbenchOptionalContentApiTest {
    private final HttpClient http = HttpClient.newBuilder()
            .connectTimeout(Duration.ofSeconds(5))
            .followRedirects(HttpClient.Redirect.NEVER)
            .build();

    @TempDir
    Path tempDir;

    @Test
    void folderLevelOptionalContentCrudBothSideGuardServerIsolationAndLegacyGroupsCompat() throws Exception {
        Path dataDir = tempDir.resolve("opt-data");
        Path staticDir = tempDir.resolve("opt-static");
        Path keyAStore = dataDir.resolve("key-a.enc.json");
        Path updaterModJar = tempDir.resolve("chiffon-updater-0.2.1.jar");
        Files.write(updaterModJar, zipBytes(Map.of(
                "META-INF/neoforge.mods.toml", "[[mods]]\nmodId=\"chiffon_updater\"\nversion=\"0.2.1\"\n"
        )));

        char[] password = "OptContentPass123!".toCharArray();
        EncryptedKeyStore.KeyStoreMetadata keyAMeta = EncryptedKeyStore.generateAndSave(
                keyAStore, "opt-k1", password, EncryptedKeyStore.MIN_PBKDF2_ITERATIONS
        );

        ServerConfig cfg = ServerConfig.builder(dataDir, List.of(keyAMeta.toTrustedKey()))
                .mode(ServerMode.STANDALONE)
                .bindHost("127.0.0.1")
                .port(0)
                .staticPackDir(staticDir)
                .publicBaseUrl(URI.create("http://127.0.0.1:28081"))
                .keyAStorePath(keyAStore)
                .updaterModJarPath(updaterModJar)
                .adminUiEnabled(true)
                .adminBindHost("127.0.0.1")
                .adminBindPort(0)
                .build();

        try (HandshakeServer server = new HandshakeServer(cfg, CdnSignerFactory.create(CdnSignerConfig.none()),
                Clock.systemUTC(), new PrintStream(new ByteArrayOutputStream(), true, StandardCharsets.UTF_8))) {
            server.start();
            server.unlockStandaloneKeyA(password);

            URI admin = URI.create("http://127.0.0.1:" + server.adminPort());
            AuthSession auth = login(admin, server.oneTimeAdminToken().orElseThrow());

            // 1. GET /api/workbench/optional-content returns all 4 fixed categories even when empty
            HttpResponse<String> initialGet = http.send(
                    HttpRequest.newBuilder(admin.resolve("/api/workbench/optional-content"))
                            .header("Cookie", auth.cookie())
                            .GET().build(),
                    HttpResponse.BodyHandlers.ofString()
            );
            assertEquals(200, initialGet.statusCode(), initialGet.body());
            assertFalse(initialGet.body().contains("installedState"));
            assertFalse(initialGet.body().contains("installed_state"));
            JsonValue.JsonObject initialObj = StrictJsonParser.parseObject(initialGet.body());
            JsonValue.JsonArray cats = (JsonValue.JsonArray) initialObj.get("categories");
            assertEquals(4, cats.size());
            assertEquals("SHADERPACK", ((JsonValue.JsonString) ((JsonValue.JsonObject) cats.get(0)).get("id")).value());
            assertEquals("RESOURCEPACK", ((JsonValue.JsonString) ((JsonValue.JsonObject) cats.get(1)).get("id")).value());
            assertEquals("MOD", ((JsonValue.JsonString) ((JsonValue.JsonObject) cats.get(2)).get("id")).value());
            assertEquals("SAVES", ((JsonValue.JsonString) ((JsonValue.JsonObject) cats.get(3)).get("id")).value());

            // 2. Upload shader pack directly into SHADERPACK folder
            byte[] shaderZip = zipBytes(Map.of("shaders/final.fsh", "// glsl"));
            HttpResponse<String> addShader = http.send(
                    HttpRequest.newBuilder(admin.resolve("/api/workbench/optional-content/items?category=SHADERPACK&filename=BSL.zip"))
                            .header("Cookie", auth.cookie())
                            .header(AdminHttpHandler.CSRF_HEADER_NAME, AdminHttpHandler.CSRF_HEADER_VALUE)
                            .header(AdminHttpHandler.CSRF_TOKEN_HEADER_NAME, auth.csrf())
                            .header("Content-Type", "application/octet-stream")
                            .POST(HttpRequest.BodyPublishers.ofByteArray(shaderZip))
                            .build(),
                    HttpResponse.BodyHandlers.ofString()
            );
            assertEquals(200, addShader.statusCode(), addShader.body());
            JsonValue.JsonObject shaderItem = (JsonValue.JsonObject) StrictJsonParser.parseObject(addShader.body()).get("item");
            String shaderId = ((JsonValue.JsonString) shaderItem.get("id")).value();
            assertEquals("unpublished", ((JsonValue.JsonString) shaderItem.get("published_state")).value());

            // 3. Upload a required both-side mod + a client-only mod
            byte[] bothModJar = zipBytes(Map.of(
                    "META-INF/neoforge.mods.toml", "[[mods]]\nmodId=\"gameplay_ext\"\ndisplayName=\"Gameplay Ext\"\nversion=\"1.0.0\"\n"
            ));
            HttpResponse<String> uploadBoth = http.send(
                    HttpRequest.newBuilder(admin.resolve("/api/workbench/mods?filename=gameplay-ext.jar"))
                            .header("Cookie", auth.cookie())
                            .header(AdminHttpHandler.CSRF_HEADER_NAME, AdminHttpHandler.CSRF_HEADER_VALUE)
                            .header(AdminHttpHandler.CSRF_TOKEN_HEADER_NAME, auth.csrf())
                            .header("Content-Type", "application/octet-stream")
                            .POST(HttpRequest.BodyPublishers.ofByteArray(bothModJar))
                            .build(),
                    HttpResponse.BodyHandlers.ofString()
            );
            assertEquals(200, uploadBoth.statusCode(), uploadBoth.body());
            String bothModId = ((JsonValue.JsonString) ((JsonValue.JsonObject) StrictJsonParser.parseObject(uploadBoth.body()).get("mod")).get("id")).value();

            // 4. Attempting to move both-side mod to optional WITHOUT force_both_side -> 409 both_side_confirmation_required
            HttpResponse<String> blockedMove = http.send(
                    HttpRequest.newBuilder(admin.resolve("/api/workbench/optional-content/items"))
                            .header("Cookie", auth.cookie())
                            .header(AdminHttpHandler.CSRF_HEADER_NAME, AdminHttpHandler.CSRF_HEADER_VALUE)
                            .header(AdminHttpHandler.CSRF_TOKEN_HEADER_NAME, auth.csrf())
                            .header("Content-Type", "application/json")
                            .POST(HttpRequest.BodyPublishers.ofString("{\"existing_mod_id\":\"" + bothModId + "\"}"))
                            .build(),
                    HttpResponse.BodyHandlers.ofString()
            );
            assertEquals(409, blockedMove.statusCode(), blockedMove.body());
            assertTrue(blockedMove.body().contains("both_side_confirmation_required"), blockedMove.body());

            // 5. Re-submit with force_both_side=true -> 200 OK
            HttpResponse<String> forcedMove = http.send(
                    HttpRequest.newBuilder(admin.resolve("/api/workbench/optional-content/items"))
                            .header("Cookie", auth.cookie())
                            .header(AdminHttpHandler.CSRF_HEADER_NAME, AdminHttpHandler.CSRF_HEADER_VALUE)
                            .header(AdminHttpHandler.CSRF_TOKEN_HEADER_NAME, auth.csrf())
                            .header("Content-Type", "application/json")
                            .POST(HttpRequest.BodyPublishers.ofString("{\"existing_mod_id\":\"" + bothModId + "\",\"force_both_side\":true,\"default_enabled\":false}"))
                            .build(),
                    HttpResponse.BodyHandlers.ofString()
            );
            assertEquals(200, forcedMove.statusCode(), forcedMove.body());

            // 6. Edit single item via PUT /api/workbench/optional-content/items/{itemId} & category toggle
            HttpResponse<String> editShader = http.send(
                    HttpRequest.newBuilder(admin.resolve("/api/workbench/optional-content/items/" + shaderId))
                            .header("Cookie", auth.cookie())
                            .header(AdminHttpHandler.CSRF_HEADER_NAME, AdminHttpHandler.CSRF_HEADER_VALUE)
                            .header(AdminHttpHandler.CSRF_TOKEN_HEADER_NAME, auth.csrf())
                            .header("Content-Type", "application/json")
                            .PUT(HttpRequest.BodyPublishers.ofString("{\"name\":\"BSL Shaders Curated\",\"default_enabled\":true,\"apply_mode\":\"reload_resources\"}"))
                            .build(),
                    HttpResponse.BodyHandlers.ofString()
            );
            assertEquals(200, editShader.statusCode(), editShader.body());
            assertTrue(editShader.body().contains("BSL Shaders Curated"));

            HttpResponse<String> catToggle = http.send(
                    HttpRequest.newBuilder(admin.resolve("/api/workbench/optional-content/categories/SHADERPACK"))
                            .header("Cookie", auth.cookie())
                            .header(AdminHttpHandler.CSRF_HEADER_NAME, AdminHttpHandler.CSRF_HEADER_VALUE)
                            .header(AdminHttpHandler.CSRF_TOKEN_HEADER_NAME, auth.csrf())
                            .header("Content-Type", "application/json")
                            .PUT(HttpRequest.BodyPublishers.ofString("{\"default_enabled\":false}"))
                            .build(),
                    HttpResponse.BodyHandlers.ofString()
            );
            assertEquals(200, catToggle.statusCode(), catToggle.body());

            // 7. Publish and verify:
            //    - forced-optional both-side mod MUST NOT appear in index-server-*.toml
            //    - published_state transitions to "published" in GET /api/workbench/optional-content
            HttpResponse<String> pub = http.send(
                    HttpRequest.newBuilder(admin.resolve("/api/workbench/publish"))
                            .header("Cookie", auth.cookie())
                            .header(AdminHttpHandler.CSRF_HEADER_NAME, AdminHttpHandler.CSRF_HEADER_VALUE)
                            .header(AdminHttpHandler.CSRF_TOKEN_HEADER_NAME, auth.csrf())
                            .header("Content-Type", "application/json")
                            .POST(HttpRequest.BodyPublishers.ofString("{\"version\":\"0.2.1\"}"))
                            .build(),
                    HttpResponse.BodyHandlers.ofString()
            );
            assertEquals(202, pub.statusCode(), pub.body());
            String jobId = ((JsonValue.JsonString) StrictJsonParser.parseObject(pub.body()).get("job_id")).value();
            waitForPublishJob(admin, auth, jobId);

            dev.chiffonupdater.core.manifest.ReleaseManifest manifest =
                    dev.chiffonupdater.core.manifest.ReleaseManifestParser.parse(
                            StrictJsonParser.parseObject(Files.readAllBytes(staticDir.resolve("release.json"))),
                            URI::create
                    );
            if (manifest.serverIndex().isPresent()) {
                String srvPath = manifest.serverIndex().get().url().getPath();
                String srvFile = srvPath.substring(srvPath.lastIndexOf('/') + 1);
                IndexToml serverIdx = IndexTomlParser.parse(
                        Files.readAllBytes(staticDir.resolve(srvFile)),
                        new PathSafetyPolicy()
                );
                for (IndexFileEntry e : serverIdx.files()) {
                    assertFalse("mods/gameplay-ext.jar".equals(e.effectiveLocalRelativePath()),
                            "Optional both-side mod MUST NEVER leak into server index!");
                }
            }

            HttpResponse<String> afterPubGet = http.send(
                    HttpRequest.newBuilder(admin.resolve("/api/workbench/optional-content"))
                            .header("Cookie", auth.cookie())
                            .GET().build(),
                    HttpResponse.BodyHandlers.ofString()
            );
            assertEquals(200, afterPubGet.statusCode());
            assertTrue(afterPubGet.body().contains("\"published_state\": \"published\"")
                    || afterPubGet.body().contains("\"published_state\":\"published\""), afterPubGet.body());

            // 8. Delete optional mod with move_to_required=true -> mod returns to required mods list, shader untouched
            HttpResponse<String> moveBack = http.send(
                    HttpRequest.newBuilder(admin.resolve("/api/workbench/optional-content/items/" + bothModId + "?move_to_required=true"))
                            .header("Cookie", auth.cookie())
                            .header(AdminHttpHandler.CSRF_HEADER_NAME, AdminHttpHandler.CSRF_HEADER_VALUE)
                            .header(AdminHttpHandler.CSRF_TOKEN_HEADER_NAME, auth.csrf())
                            .DELETE().build(),
                    HttpResponse.BodyHandlers.ofString()
            );
            assertEquals(200, moveBack.statusCode(), moveBack.body());
            assertTrue(moveBack.body().contains("moved_to_required"));

            // 9. Legacy /api/workbench/optional-groups endpoint remains working for backward compatibility
            HttpResponse<String> legacyList = http.send(
                    HttpRequest.newBuilder(admin.resolve("/api/workbench/optional-groups"))
                            .header("Cookie", auth.cookie())
                            .GET().build(),
                    HttpResponse.BodyHandlers.ofString()
            );
            assertEquals(200, legacyList.statusCode(), legacyList.body());
        }
    }

    private void waitForPublishJob(URI admin, AuthSession auth, String jobId) throws Exception {
        long deadline = System.currentTimeMillis() + 15_000L;
        while (System.currentTimeMillis() < deadline) {
            HttpResponse<String> r = http.send(
                    HttpRequest.newBuilder(admin.resolve("/api/workbench/publish/" + jobId))
                            .header("Cookie", auth.cookie())
                            .GET().build(),
                    HttpResponse.BodyHandlers.ofString()
            );
            assertEquals(200, r.statusCode(), r.body());
            String st = ((JsonValue.JsonString) StrictJsonParser.parseObject(r.body()).get("state")).value();
            if ("SUCCEEDED".equals(st)) {
                return;
            }
            if ("FAILED".equals(st)) {
                throw new AssertionError("Publish job failed: " + r.body());
            }
            Thread.sleep(50);
        }
        throw new AssertionError("Publish job timed out: " + jobId);
    }

    private AuthSession login(URI admin, String token) throws Exception {
        HttpResponse<String> resp = http.send(
                HttpRequest.newBuilder(admin.resolve("/api/admin/login"))
                        .header("Content-Type", "application/json")
                        .header(AdminHttpHandler.CSRF_HEADER_NAME, AdminHttpHandler.CSRF_HEADER_VALUE)
                        .POST(HttpRequest.BodyPublishers.ofString("{\"token\":\"" + token + "\"}"))
                        .build(),
                HttpResponse.BodyHandlers.ofString()
        );
        assertEquals(200, resp.statusCode(), resp.body());
        String cookie = resp.headers().firstValue("Set-Cookie").orElseThrow().split(";")[0];
        String csrf = ((JsonValue.JsonString) StrictJsonParser.parseObject(resp.body()).get("csrf_token")).value();
        return new AuthSession(cookie, csrf);
    }

    private static byte[] zipBytes(Map<String, String> entries) throws IOException {
        ByteArrayOutputStream baos = new ByteArrayOutputStream();
        try (ZipOutputStream zos = new ZipOutputStream(baos, StandardCharsets.UTF_8)) {
            for (Map.Entry<String, String> e : entries.entrySet()) {
                zos.putNextEntry(new ZipEntry(e.getKey()));
                zos.write(e.getValue().getBytes(StandardCharsets.UTF_8));
                zos.closeEntry();
            }
        }
        return baos.toByteArray();
    }

    private record AuthSession(String cookie, String csrf) {
    }
}
