package dev.chiffonupdater.server.workbench;

import dev.chiffonupdater.core.crypto.Ed25519Keys;
import dev.chiffonupdater.core.crypto.TrustedKey;
import dev.chiffonupdater.core.json.JsonValue;
import dev.chiffonupdater.core.json.StrictJsonParser;
import dev.chiffonupdater.core.mrpack.MrpackModels;
import dev.chiffonupdater.core.packwiz.ModSide;
import dev.chiffonupdater.server.HandshakeServer;
import dev.chiffonupdater.server.ServerConfig;
import dev.chiffonupdater.server.ServerMode;
import dev.chiffonupdater.server.admin.AdminHttpHandler;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.io.OutputStream;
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
import java.util.List;
import java.util.Map;
import java.util.zip.ZipEntry;
import java.util.zip.ZipOutputStream;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * Regression tests for v0.2.0 pre-release real-device server findings:
 * P0-01 ({@code ..} inside filename), P0-03 (dense ZIP uncompressed max_file_bytes),
 * P1-01 (mirror URL revert on setup change), P1-02 (compose packDir volume mount),
 * P2-02 (skip Iris {@code .zip.txt} sidecars), P2-04 (clean Chinese {@code .mrpack} filename),
 * and P2-09 (partial {@code branding.agreement} merge).
 */
class V020PreReleaseServerRegressionTest {
    private final HttpClient http = HttpClient.newBuilder()
            .connectTimeout(Duration.ofSeconds(5))
            .followRedirects(HttpClient.Redirect.NEVER)
            .build();

    @Test
    void p0_01_staticPackAllowsDoubleDotsInsideFilenameWhileBlockingTraversalSegments(@TempDir Path tempDir) throws Exception {
        Path dataDir = tempDir.resolve("data");
        Path packDir = tempDir.resolve("pack");
        Path targetFile = packDir.resolve("files/12174fd2e7b7105a/litematica_Spleef..json");
        Files.createDirectories(targetFile.getParent());
        Files.writeString(targetFile, "{\"ok\":true}", StandardCharsets.UTF_8);
        Files.writeString(tempDir.resolve("secret.txt"), "SECRET", StandardCharsets.UTF_8);

        KeyPair keyA = Ed25519Keys.generateKeyPair();
        ServerConfig cfg = ServerConfig.builder(dataDir, List.of(TrustedKey.of("k-a", keyA.getPublic())))
                .mode(ServerMode.STANDALONE)
                .bindHost("127.0.0.1")
                .port(0)
                .staticPackDir(packDir)
                .build();

        try (HandshakeServer server = new HandshakeServer(cfg)) {
            server.start();
            String base = "http://127.0.0.1:" + server.port();

            HttpResponse<String> ok = http.send(
                    HttpRequest.newBuilder(URI.create(base + "/pack/files/12174fd2e7b7105a/litematica_Spleef..json")).GET().build(),
                    HttpResponse.BodyHandlers.ofString()
            );
            assertEquals(200, ok.statusCode(), ok.body());
            assertEquals("{\"ok\":true}", ok.body());

            for (String traversal : List.of(
                    "/pack/%2e%2e/secret.txt",
                    "/pack/files/%2e%2e/%2e%2e/secret.txt",
                    "/pack/files/..",
                    "/pack/files/."
            )) {
                HttpResponse<String> bad = http.send(
                        HttpRequest.newBuilder(URI.create(base + traversal)).GET().build(),
                        HttpResponse.BodyHandlers.ofString()
                );
                assertEquals(400, bad.statusCode(), "Traversal path must remain 400: " + traversal);
                assertFalse(bad.body().contains("SECRET"));
            }
        }
    }

    @Test
    void p0_03_denseArchiveUncompressedSizeRaisesReleaseMaxFileBytes(@TempDir Path tempDir) throws Exception {
        Path dataDir = tempDir.resolve("data");
        Path packDir = tempDir.resolve("pack");
        ServerConfig cfg = ServerConfig.builder(dataDir, List.of())
                .mode(ServerMode.STANDALONE)
                .bindHost("127.0.0.1")
                .port(0)
                .staticPackDir(packDir)
                .adminUiEnabled(true)
                .adminBindHost("127.0.0.1")
                .adminBindPort(0)
                .build();

        try (HandshakeServer server = new HandshakeServer(cfg)) {
            server.start();
            server.initializeOrUnlockStandaloneKeyA("standalone-1", "StrongPass2026!".toCharArray());

            WorkspaceStore store = server.workspaceStore();
            Path denseAssetDir = store.resolveAssetPath("dense/tacz");
            Files.createDirectories(denseAssetDir);
            Files.writeString(denseAssetDir.resolve("sample.json"), "{\"gun\":\"glock\"}", StandardCharsets.UTF_8);

            // Simulate a dense directory whose uncompressed total (150 MiB) exceeds default 100 MiB cap
            long simulatedUncompressed = 150L * 1024 * 1024;
            store.update(ws -> new WorkspaceModels.WorkspaceState(
                    ws.schemaVersion(), ws.updatedAt(),
                    new WorkspaceModels.WorkspaceSetup("http://127.0.0.1:" + server.port(), true, null, false, null),
                    ws.pack(), ws.mods(), ws.configs(), ws.optionalGroups(), ws.extraItems(),
                    List.of(new WorkspaceModels.DenseDirectoryEntry(
                            "tacz", 6401, simulatedUncompressed, true, "config/tacz.zip", "tacz", "dense/tacz"
                    )),
                    ws.ignores(), ws.branding()
            ));

            WorkspacePublisher.PublishJobSnapshot job = server.workspacePublisher()
                    .publishSync(new WorkspacePublisher.PublishRequest("1.0.0", Map.of(), Map.of()));
            assertEquals(WorkspacePublisher.JobState.SUCCEEDED, job.state(), job.errorMessage());

            JsonValue.JsonObject releaseJson = StrictJsonParser.parseObject(Files.readAllBytes(packDir.resolve("release.json")));
            long maxFileBytes = ((JsonValue.JsonNumber) releaseJson.get("max_file_bytes")).asLongExact();
            assertTrue(maxFileBytes >= simulatedUncompressed,
                    "release.max_file_bytes (" + maxFileBytes + ") must cover dense uncompressed size (" + simulatedUncompressed + ")");
        }
    }

    @Test
    void p1_02_productionDeployKitMountsPackDirAndChownsBothDirs() {
        ProductionDeployKitGenerator.GeneratedDeployKit kit = ProductionDeployKitGenerator.generate(
                new ProductionDeployKitGenerator.DeployKitRequest(
                        "dl.example.com", "hs.example.com", true, "cdn.example.com",
                        "/srv/chiffon/server", "/srv/chiffon/pack", 1000, 1000, 8765, 8766
                )
        );
        assertTrue(kit.dockerComposeYml().contains("- /srv/chiffon/server:/srv/chiffon/server"));
        assertTrue(kit.dockerComposeYml().contains("- /srv/chiffon/pack:/srv/chiffon/pack"));
        assertTrue(kit.readmeMd().contains("chown -R 1000:1000 /srv/chiffon/server /srv/chiffon/pack"));
    }

    @Test
    void p2_02_scannerIgnoresShaderpackZipTxtSidecars(@TempDir Path tempDir) throws Exception {
        Path clientDir = tempDir.resolve("client");
        Files.createDirectories(clientDir.resolve("shaderpacks"));
        Files.createDirectories(clientDir.resolve("resourcepacks"));
        createEmptyZip(clientDir.resolve("shaderpacks/Complementary.zip"));
        Files.writeString(clientDir.resolve("shaderpacks/Complementary.zip.txt"), "SHADOW_QUALITY=2\n", StandardCharsets.UTF_8);
        createEmptyZip(clientDir.resolve("resourcepacks/MyPack.zip"));
        Files.writeString(clientDir.resolve("resourcepacks/readme.txt"), "notes\n", StandardCharsets.UTF_8);

        LocalInstanceScanner scanner = new LocalInstanceScanner(null);
        LocalInstanceScanner.ScanPreviewReport report = scanner.preview(clientDir, List.of(), false, null);

        assertEquals(1, report.shaderPacks().size());
        assertEquals("Complementary.zip", report.shaderPacks().get(0).filename());
        assertEquals(1, report.resourcePacks().size());
        assertEquals("MyPack.zip", report.resourcePacks().get(0).filename());
    }

    @Test
    void p2_04_mrpackExporterProducesCleanFilenamesForChinesePackNames(@TempDir Path tempDir) throws Exception {
        WorkspaceStore store = new WorkspaceStore(tempDir.resolve("data"), Clock.systemUTC());
        MrpackBootstrapExporter exporter = new MrpackBootstrapExporter(store);
        KeyPair keyA = Ed25519Keys.generateKeyPair();
        KeyPair keyB = Ed25519Keys.generateKeyPair();

        Path dummyUpdaterJar = tempDir.resolve("chiffon-updater-1.21.1-neoforge.jar");
        try (ZipOutputStream zos = new ZipOutputStream(Files.newOutputStream(dummyUpdaterJar))) {
            zos.putNextEntry(new ZipEntry("META-INF/neoforge.mods.toml"));
            zos.write("modLoader=\"javafml\"\nloaderVersion=\"[4,)\"\n[[mods]]\nmodId=\"chiffon_updater\"\n".getBytes(StandardCharsets.UTF_8));
            zos.closeEntry();
        }

        WorkspaceModels.WorkspaceState mixed = store.update(ws -> new WorkspaceModels.WorkspaceState(
                ws.schemaVersion(), ws.updatedAt(), ws.setup(),
                new WorkspaceModels.PackMetadata("码服整合包Ver5.3", null, "5.3.0", "stable", "1.21.1", "21.1.264", "", Map.of(), Map.of()),
                ws.mods(), ws.configs(), ws.optionalGroups(), ws.extraItems(), ws.denseDirectories(), ws.ignores(), ws.branding()
        ));
        MrpackBootstrapExporter.ExportedMrpack outMixed = exporter.export(new MrpackBootstrapExporter.ExportContext(
                mixed, URI.create("http://192.168.3.25:8765"), TrustedKey.of("k-a", keyA.getPublic()), keyB.getPublic(),
                dummyUpdaterJar, null, MrpackModels.ExportMode.LOCAL_OVERRIDE, null
        ));
        assertEquals("Ver5.3-5.3.0.mrpack", outMixed.filename());

        WorkspaceModels.WorkspaceState pureZh = store.update(ws -> new WorkspaceModels.WorkspaceState(
                ws.schemaVersion(), ws.updatedAt(), ws.setup(),
                new WorkspaceModels.PackMetadata("纯中文整合包", null, "1.0.0", "stable", "1.21.1", "21.1.264", "", Map.of(), Map.of()),
                ws.mods(), ws.configs(), ws.optionalGroups(), ws.extraItems(), ws.denseDirectories(), ws.ignores(), ws.branding()
        ));
        MrpackBootstrapExporter.ExportedMrpack outPureZh = exporter.export(new MrpackBootstrapExporter.ExportContext(
                pureZh, URI.create("http://192.168.3.25:8765"), TrustedKey.of("k-a", keyA.getPublic()), keyB.getPublic(),
                dummyUpdaterJar, null, MrpackModels.ExportMode.LOCAL_OVERRIDE, null
        ));
        assertEquals("chiffon-modpack-1.0.0.mrpack", outPureZh.filename());
    }

    @Test
    void p1_01_and_p2_09_setupMirrorClearRevertsStoredUrlsAndPartialAgreementPreservesEnabled(@TempDir Path tempDir) throws Exception {
        ServerConfig cfg = ServerConfig.builder(tempDir.resolve("data"), List.of())
                .mode(ServerMode.STANDALONE)
                .bindHost("127.0.0.1")
                .port(0)
                .staticPackDir(tempDir.resolve("pack"))
                .adminUiEnabled(true)
                .adminBindHost("127.0.0.1")
                .adminBindPort(0)
                .build();

        try (HandshakeServer server = new HandshakeServer(cfg)) {
            server.start();
            URI admin = URI.create("http://127.0.0.1:" + server.adminPort());
            String token = server.oneTimeAdminToken().orElseThrow();

            // Seed workspace with mirror enabled and a legacy mirror-rewritten ModrinthRef URL
            server.workspaceStore().update(ws -> new WorkspaceModels.WorkspaceState(
                    ws.schemaVersion(), ws.updatedAt(),
                    new WorkspaceModels.WorkspaceSetup("http://127.0.0.1:" + server.port(), true, "mod.mcimirror.top", true, null),
                    ws.pack(),
                    List.of(new WorkspaceModels.WorkspaceMod(
                            "mod-1", "appleskin", "AppleSkin", "3.0.5", "appleskin.jar", ModSide.BOTH,
                            WorkspaceModels.ContentSourceType.MODRINTH, null, null, "a".repeat(128), 1024L, null, false,
                            new WorkspaceModels.ModrinthRef("EsAfCjCV", "oy4bhPTN", "appleskin",
                                    "https://mod.mcimirror.top/data/EsAfCjCV/versions/oy4bhPTN/appleskin.jar")
                    )),
                    ws.configs(), ws.optionalGroups(), ws.extraItems(), ws.denseDirectories(), ws.ignores(), ws.branding()
            ));

            // Login
            HttpResponse<String> login = http.send(
                    HttpRequest.newBuilder(admin.resolve("/api/admin/login"))
                            .header("Content-Type", "application/json")
                            .header(AdminHttpHandler.CSRF_HEADER_NAME, AdminHttpHandler.CSRF_HEADER_VALUE)
                            .POST(HttpRequest.BodyPublishers.ofString("{\"token\":\"" + token + "\"}"))
                            .build(),
                    HttpResponse.BodyHandlers.ofString()
            );
            String cookie = login.headers().firstValue("Set-Cookie").orElseThrow().split(";")[0];
            String csrf = ((JsonValue.JsonString) StrictJsonParser.parseObject(login.body()).get("csrf_token")).value();

            // P1-01: Turn off modrinth_rewrite_downloads -> stored mirror URL reverts to cdn.modrinth.com
            HttpResponse<String> setupOff = http.send(
                    HttpRequest.newBuilder(admin.resolve("/api/workbench/setup"))
                            .header("Cookie", cookie)
                            .header(AdminHttpHandler.CSRF_HEADER_NAME, AdminHttpHandler.CSRF_HEADER_VALUE)
                            .header(AdminHttpHandler.CSRF_TOKEN_HEADER_NAME, csrf)
                            .header("Content-Type", "application/json")
                            .POST(HttpRequest.BodyPublishers.ofString("{\"modrinth_rewrite_downloads\":false}"))
                            .build(),
                    HttpResponse.BodyHandlers.ofString()
            );
            assertEquals(200, setupOff.statusCode());
            assertEquals(
                    "https://cdn.modrinth.com/data/EsAfCjCV/versions/oy4bhPTN/appleskin.jar",
                    server.workspaceStore().load().mods().get(0).modrinth().downloadUrl()
            );

            // P2-09: Enable agreement, then PUT only terms_zh -> enabled MUST stay true
            HttpResponse<String> agEnable = http.send(
                    HttpRequest.newBuilder(admin.resolve("/api/workbench/branding"))
                            .header("Cookie", cookie)
                            .header(AdminHttpHandler.CSRF_HEADER_NAME, AdminHttpHandler.CSRF_HEADER_VALUE)
                            .header(AdminHttpHandler.CSRF_TOKEN_HEADER_NAME, csrf)
                            .header("Content-Type", "application/json")
                            .PUT(HttpRequest.BodyPublishers.ofString("{\"branding\":{\"agreement\":{\"enabled\":true,\"terms_zh\":\"v1\"}}}"))
                            .build(),
                    HttpResponse.BodyHandlers.ofString()
            );
            assertEquals(200, agEnable.statusCode());

            HttpResponse<String> agPartial = http.send(
                    HttpRequest.newBuilder(admin.resolve("/api/workbench/branding"))
                            .header("Cookie", cookie)
                            .header(AdminHttpHandler.CSRF_HEADER_NAME, AdminHttpHandler.CSRF_HEADER_VALUE)
                            .header(AdminHttpHandler.CSRF_TOKEN_HEADER_NAME, csrf)
                            .header("Content-Type", "application/json")
                            .PUT(HttpRequest.BodyPublishers.ofString("{\"branding\":{\"agreement\":{\"terms_zh\":\"v2\"}}}"))
                            .build(),
                    HttpResponse.BodyHandlers.ofString()
            );
            assertEquals(200, agPartial.statusCode());
            WorkspaceModels.WorkspaceAgreement savedAg = server.workspaceStore().load().branding().agreement();
            assertTrue(savedAg.enabled(), "Partial agreement PUT must preserve existing enabled=true");
            assertEquals("v2", savedAg.termsZh());
        }
    }

    private static void createEmptyZip(Path zipPath) throws Exception {
        try (OutputStream fos = Files.newOutputStream(zipPath); ZipOutputStream zos = new ZipOutputStream(fos)) {
            zos.putNextEntry(new ZipEntry("dummy.txt"));
            zos.write("ok".getBytes(StandardCharsets.UTF_8));
            zos.closeEntry();
        }
    }
}
