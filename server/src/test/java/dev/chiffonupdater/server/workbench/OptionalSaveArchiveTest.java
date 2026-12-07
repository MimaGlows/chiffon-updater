package dev.chiffonupdater.server.workbench;

import dev.chiffonupdater.core.crypto.EncryptedKeyStore;
import dev.chiffonupdater.core.json.JsonValue;
import dev.chiffonupdater.core.json.StrictJsonParser;
import dev.chiffonupdater.core.manifest.OptionalArchiveFormat;
import dev.chiffonupdater.core.manifest.OptionalCategory;
import dev.chiffonupdater.core.manifest.OptionalItemSpec;
import dev.chiffonupdater.core.manifest.PackTomlIndexInfo;
import dev.chiffonupdater.core.manifest.PackTomlParser;
import dev.chiffonupdater.core.manifest.ReleaseManifest;
import dev.chiffonupdater.core.manifest.ReleaseManifestParser;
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
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * Server-side tests for the dedicated {@code SAVES} optional content channel:
 * streaming ZIP validation (root {@code level.dat}, nested {@code <world>/level.dat}, missing {@code level.dat},
 * Zip Slip blocking), and standalone publishing proving {@code SAVES} packages are emitted ONLY in
 * {@code release.json -> optional_items[]} and NEVER in {@code index-client-*.toml} or {@code index-server-*.toml}.
 */
class OptionalSaveArchiveTest {
    private final HttpClient http = HttpClient.newBuilder()
            .connectTimeout(Duration.ofSeconds(5))
            .followRedirects(HttpClient.Redirect.NEVER)
            .build();

    @TempDir
    Path tempDir;

    @Test
    void uploadValidAndInvalidSaveZipsAndPublishIsolatedFromPackwizIndices() throws Exception {
        Path dataDir = tempDir.resolve("saves-data");
        Path staticDir = tempDir.resolve("saves-static");
        Path keyAStore = dataDir.resolve("key-a.enc.json");
        Path updaterModJar = tempDir.resolve("chiffon-updater-0.2.1.jar");
        Files.write(updaterModJar, zipBytes(Map.of(
                "META-INF/neoforge.mods.toml", "[[mods]]\nmodId=\"chiffon_updater\"\nversion=\"0.2.1\"\n"
        )));

        char[] password = "SavePublishPassword123!".toCharArray();
        EncryptedKeyStore.KeyStoreMetadata keyAMeta = EncryptedKeyStore.generateAndSave(
                keyAStore, "saves-k1", password, EncryptedKeyStore.MIN_PBKDF2_ITERATIONS
        );

        ServerConfig cfg = ServerConfig.builder(dataDir, List.of(keyAMeta.toTrustedKey()))
                .mode(ServerMode.STANDALONE)
                .bindHost("127.0.0.1")
                .port(0)
                .staticPackDir(staticDir)
                .publicBaseUrl(URI.create("http://127.0.0.1:28080"))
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

            // 1. Missing level.dat MUST be rejected on upload
            byte[] noLevelDat = zipBytes(Map.of("region/r.0.0.mca", "chunk"));
            HttpResponse<String> badNoLevel = uploadOptional(admin, auth, "SAVES", "no-level.zip", noLevelDat);
            assertTrue(badNoLevel.statusCode() == 400 || badNoLevel.statusCode() == 403,
                    "Missing level.dat must be rejected, got " + badNoLevel.statusCode() + ": " + badNoLevel.body());

            // 2. Zip Slip traversal entry MUST be rejected on upload
            byte[] zipSlip = zipBytes(Map.of(
                    "level.dat", "nbt",
                    "../../mods/evil.jar", "pwn"
            ));
            HttpResponse<String> badSlip = uploadOptional(admin, auth, "SAVES", "slip.zip", zipSlip);
            assertTrue(badSlip.statusCode() == 400 || badSlip.statusCode() == 403,
                    "Zip Slip must be rejected, got " + badSlip.statusCode() + ": " + badSlip.body());

            // 3. Valid root-level level.dat archive succeeds
            byte[] rootSaveZip = zipBytes(Map.of(
                    "level.dat", "ROOT-WORLD-NBT",
                    "region/r.0.0.mca", "CHUNK-A"
            ));
            HttpResponse<String> okRoot = uploadOptional(admin, auth, "SAVES", "Skyblock_Map.zip", rootSaveZip);
            assertEquals(200, okRoot.statusCode(), okRoot.body());
            JsonValue.JsonObject rootItem = (JsonValue.JsonObject) StrictJsonParser.parseObject(okRoot.body()).get("item");
            assertEquals("SAVES", ((JsonValue.JsonString) rootItem.get("category")).value());
            assertEquals("zip_dir", ((JsonValue.JsonString) rootItem.get("archive_format")).value());
            assertEquals("Skyblock_Map", ((JsonValue.JsonString) rootItem.get("world_folder_name")).value());
            assertEquals("unpublished", ((JsonValue.JsonString) rootItem.get("published_state")).value());

            // 4. Valid single-wrapper <world>/level.dat archive succeeds and derives world folder name
            byte[] wrappedSaveZip = zipBytes(Map.of(
                    "TutorialWorld/level.dat", "WRAPPED-WORLD-NBT",
                    "TutorialWorld/data/raids.dat", "RAIDS"
            ));
            HttpResponse<String> okWrapped = uploadOptional(admin, auth, "SAVES", "bundle-download.zip", wrappedSaveZip);
            assertEquals(200, okWrapped.statusCode(), okWrapped.body());
            JsonValue.JsonObject wrappedItem = (JsonValue.JsonObject) StrictJsonParser.parseObject(okWrapped.body()).get("item");
            assertEquals("TutorialWorld", ((JsonValue.JsonString) wrappedItem.get("world_folder_name")).value());

            // 5. Publish standalone release and verify release.json + index isolation
            HttpResponse<String> pub = http.send(
                    HttpRequest.newBuilder(admin.resolve("/api/workbench/publish"))
                            .header("Cookie", auth.cookie())
                            .header(AdminHttpHandler.CSRF_HEADER_NAME, AdminHttpHandler.CSRF_HEADER_VALUE)
                        .header(AdminHttpHandler.CSRF_TOKEN_HEADER_NAME, auth.csrf())
                            .header("Content-Type", "application/json")
                            .POST(HttpRequest.BodyPublishers.ofString("{\"version\":\"0.2.1\",\"announcement_title\":\"Saves Test\",\"announcement_body\":\"Testing saves\"}"))
                            .build(),
                    HttpResponse.BodyHandlers.ofString()
            );
            assertEquals(202, pub.statusCode(), pub.body());
            String jobId = ((JsonValue.JsonString) StrictJsonParser.parseObject(pub.body()).get("job_id")).value();
            waitForPublishJob(admin, auth, jobId);

            // Inspect published release.json
            byte[] releaseBytes = Files.readAllBytes(staticDir.resolve("release.json"));
            String releaseJson = new String(releaseBytes, StandardCharsets.UTF_8);
            assertFalse(releaseJson.contains("installedState"));
            assertFalse(releaseJson.contains("installed_state"));

            ReleaseManifest manifest = ReleaseManifestParser.parse(StrictJsonParser.parseObject(releaseBytes), URI::create);
            List<OptionalItemSpec> saveItems = manifest.optionalItems().stream()
                    .filter(i -> i.category() == OptionalCategory.SAVES)
                    .toList();
            assertEquals(2, saveItems.size(), "Expected both SAVES items in release.json");
            for (OptionalItemSpec item : saveItems) {
                assertEquals(OptionalArchiveFormat.ZIP_DIR, item.archiveFormat());
                assertTrue(item.targetRelPath().startsWith("saves/"));
                assertNotNull(item.downloadUrl(), "SAVES item must carry standalone download_url");
                assertNotNull(item.sha256(), "SAVES item must carry sha256");
            }

            // Verify NEITHER index-client nor index-server contains any saves/ entry!
            PackTomlIndexInfo packInfo = PackTomlParser.parse(Files.readAllBytes(staticDir.resolve("pack.toml")));
            IndexToml clientIdx = IndexTomlParser.parse(
                    Files.readAllBytes(staticDir.resolve(packInfo.file())),
                    new PathSafetyPolicy()
            );
            for (IndexFileEntry e : clientIdx.files()) {
                assertFalse(e.effectiveLocalRelativePath().startsWith("saves/"),
                        "saves/ must NEVER appear in index-client.toml: " + e.effectiveLocalRelativePath());
            }
            if (manifest.serverIndex().isPresent()) {
                String srvPath = manifest.serverIndex().get().url().getPath();
                String srvFile = srvPath.substring(srvPath.lastIndexOf('/') + 1);
                IndexToml serverIdx = IndexTomlParser.parse(
                        Files.readAllBytes(staticDir.resolve(srvFile)),
                        new PathSafetyPolicy()
                );
                for (IndexFileEntry e : serverIdx.files()) {
                    assertFalse(e.effectiveLocalRelativePath().startsWith("saves/"),
                            "saves/ must NEVER appear in index-server.toml: " + e.effectiveLocalRelativePath());
                }
            }
        }
    }

    private HttpResponse<String> uploadOptional(URI admin, AuthSession auth, String category, String filename, byte[] body) throws Exception {
        String encodedName = URLEncoder.encode(filename, StandardCharsets.UTF_8);
        return http.send(
                HttpRequest.newBuilder(admin.resolve("/api/workbench/optional-content/items?category=" + category + "&filename=" + encodedName))
                        .header("Cookie", auth.cookie())
                        .header(AdminHttpHandler.CSRF_HEADER_NAME, AdminHttpHandler.CSRF_HEADER_VALUE)
                        .header(AdminHttpHandler.CSRF_TOKEN_HEADER_NAME, auth.csrf())
                        .header("Content-Type", "application/octet-stream")
                        .POST(HttpRequest.BodyPublishers.ofByteArray(body))
                        .build(),
                HttpResponse.BodyHandlers.ofString()
        );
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
            JsonValue.JsonObject obj = StrictJsonParser.parseObject(r.body());
            String st = ((JsonValue.JsonString) obj.get("state")).value();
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
