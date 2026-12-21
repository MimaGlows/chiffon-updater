package dev.chiffonupdater.server.workbench;

import com.sun.net.httpserver.HttpServer;
import dev.chiffonupdater.core.crypto.Ed25519Keys;
import dev.chiffonupdater.core.crypto.HashUtil;
import dev.chiffonupdater.core.crypto.TrustedKey;
import dev.chiffonupdater.core.json.JsonValue;
import dev.chiffonupdater.core.json.StrictJsonParser;
import dev.chiffonupdater.core.mod.ModLoaderType;
import dev.chiffonupdater.core.modrinth.ModrinthApiClient;
import dev.chiffonupdater.core.modrinth.ModrinthClientConfig;
import dev.chiffonupdater.server.HandshakeServer;
import dev.chiffonupdater.server.ServerConfig;
import dev.chiffonupdater.server.ServerMode;
import dev.chiffonupdater.server.admin.AdminHttpHandler;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.OutputStream;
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
import java.time.Instant;
import java.time.ZoneId;
import java.time.ZoneOffset;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.atomic.AtomicReference;
import java.util.zip.ZipEntry;
import java.util.zip.ZipOutputStream;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

class ModpackImportServiceAndApiTest {

    private static final class MutableClock extends Clock {
        private final AtomicReference<Instant> now;

        MutableClock(Instant initial) {
            this.now = new AtomicReference<>(initial);
        }

        void advanceSeconds(long seconds) {
            now.updateAndGet(cur -> cur.plusSeconds(seconds));
        }

        @Override
        public ZoneId getZone() {
            return ZoneOffset.UTC;
        }

        @Override
        public Clock withZone(ZoneId zone) {
            return this;
        }

        @Override
        public Instant instant() {
            return now.get();
        }
    }

    private static byte[] buildZipBytes(Map<String, byte[]> entries) throws IOException {
        ByteArrayOutputStream baos = new ByteArrayOutputStream();
        try (ZipOutputStream zos = new ZipOutputStream(baos)) {
            for (Map.Entry<String, byte[]> e : entries.entrySet()) {
                ZipEntry ze = new ZipEntry(e.getKey());
                zos.putNextEntry(ze);
                if (e.getValue() != null) {
                    zos.write(e.getValue());
                }
                zos.closeEntry();
            }
        }
        return baos.toByteArray();
    }

    private static byte[] buildMinimalFabricModJar(String modId, String name, String version) throws IOException {
        String json = """
                {
                  "schemaVersion": 1,
                  "id": "%s",
                  "version": "%s",
                  "name": "%s",
                  "environment": "*"
                }
                """.formatted(modId, version, name);
        return buildZipBytes(Map.of("fabric.mod.json", json.getBytes(StandardCharsets.UTF_8)));
    }

    @Test
    void analyzesAndCommitsMrpackWithOptionalModsClientOverridesAndIgnoreRules(@TempDir Path tempDir) throws Exception {
        WorkspaceStore store = new WorkspaceStore(tempDir.resolve("data"), Clock.systemUTC());
        ModpackImportService svc = new ModpackImportService();

        String sha512Req = "a".repeat(128);
        String sha512Opt = "b".repeat(128);
        String sha512Srv = "c".repeat(128);
        String indexJson = """
                {
                  "formatVersion": 1,
                  "game": "minecraft",
                  "versionId": "1.0.0",
                  "name": "Chiffon Demo Pack",
                  "dependencies": {
                    "minecraft": "1.21.1",
                    "neoforge": "21.1.264"
                  },
                  "files": [
                    {
                      "path": "mods/sodium.jar",
                      "hashes": { "sha512": "%s" },
                      "env": { "client": "required", "server": "unsupported" },
                      "downloads": ["https://cdn.modrinth.com/data/AANobbMI/versions/ver1/sodium.jar"],
                      "fileSize": 1048576
                    },
                    {
                      "path": "mods/iris.jar",
                      "hashes": { "sha512": "%s" },
                      "env": { "client": "optional", "server": "unsupported" },
                      "downloads": ["https://cdn.modrinth.com/data/YL57xq9U/versions/ver2/iris.jar"],
                      "fileSize": 2097152
                    },
                    {
                      "path": "mods/server-only.jar",
                      "hashes": { "sha512": "%s" },
                      "env": { "client": "unsupported", "server": "required" },
                      "downloads": ["https://cdn.modrinth.com/data/SRV12345/versions/ver3/server-only.jar"],
                      "fileSize": 524288
                    }
                  ]
                }
                """.formatted(sha512Req, sha512Opt, sha512Srv);

        Map<String, byte[]> files = new LinkedHashMap<>();
        files.put("modrinth.index.json", indexJson.getBytes(StandardCharsets.UTF_8));
        files.put("overrides/config/demo.toml", "value = 1\n".getBytes(StandardCharsets.UTF_8));
        files.put("client-overrides/config/demo.toml", "value = 2\n".getBytes(StandardCharsets.UTF_8));
        files.put("overrides/options.txt", "fov:1.0\n".getBytes(StandardCharsets.UTF_8));
        files.put("overrides/config/secret.priv", "PRIVATE KEY".getBytes(StandardCharsets.UTF_8));

        Path mrpack = tempDir.resolve("demo.mrpack");
        Files.write(mrpack, buildZipBytes(files));

        ModpackImportService.AnalyzeReport report = svc.analyzeArchive(mrpack, "demo.mrpack", store, null);
        assertEquals(ModpackImportService.ModpackFormat.MRPACK, report.format());
        assertEquals("Chiffon Demo Pack", report.packName());
        assertEquals("1.21.1", report.mcVersion());
        assertEquals(ModLoaderType.NEOFORGE, report.loaderType());
        assertEquals("21.1.264", report.loaderVersion());
        assertEquals(2, report.modrinthOffloadCount());
        assertEquals(1048576L + 2097152L, report.modrinthOffloadBytes());
        assertEquals(1, report.selfHostedCount());
        assertEquals(1, report.optionalModsCount());
        assertEquals(0, report.unbundledCurseforgeModCount());
        assertTrue(report.ignoredFilesCount() >= 3); // server-only mod + options.txt + secret.priv

        ModpackImportService.CommitResult committed = svc.commitPreview(
                report.previewId(),
                store,
                new ModpackImportService.CommitOverrides("merge", "1.21.1", "neoforge", "21.1.265", 21, null)
        );
        WorkspaceModels.WorkspaceState ws = committed.state();
        assertEquals("Chiffon Demo Pack", ws.pack().name());
        assertEquals("21.1.265", ws.pack().loaderVersion());
        assertEquals(21, ws.pack().javaMajor());
        assertEquals(2, ws.mods().size());
        assertTrue(ws.mods().stream().anyMatch(m -> m.filename().equals("sodium.jar") && !m.optional()));
        assertTrue(ws.mods().stream().anyMatch(m -> m.filename().equals("iris.jar") && m.optional()));
        assertEquals(1, ws.configs().size());
        assertEquals("config/demo.toml", ws.configs().get(0).relativePath());
        String committedCfg = Files.readString(store.resolveAssetPath(ws.configs().get(0).assetRelPath()), StandardCharsets.UTF_8);
        assertEquals("value = 2\n", committedCfg, "client-overrides should override overrides/");
        assertEquals(0, svc.activePreviewCount());
    }

    @Test
    void parsesPrismMmcPackWithGracefulModrinthDegradationAndRespectsIgnoreRules(@TempDir Path tempDir) throws Exception {
        WorkspaceStore store = new WorkspaceStore(tempDir.resolve("data"), Clock.systemUTC());
        ModpackImportService svc = new ModpackImportService();

        String mmcPack = """
                {
                  "formatVersion": 1,
                  "components": [
                    { "uid": "net.minecraft", "version": "1.20.1" },
                    { "uid": "net.fabricmc.fabric-loader", "version": "0.16.10" }
                  ]
                }
                """;
        byte[] modJar = buildMinimalFabricModJar("coolmod", "Cool Mod", "1.2.3");

        Map<String, byte[]> entries = new LinkedHashMap<>();
        entries.put("mmc-pack.json", mmcPack.getBytes(StandardCharsets.UTF_8));
        entries.put("instance.cfg", "name=Prism Test Pack\n".getBytes(StandardCharsets.UTF_8));
        entries.put(".minecraft/mods/coolmod-1.2.3.jar", modJar);
        entries.put(".minecraft/config/coolmod.json", "{\"enabled\":true}".getBytes(StandardCharsets.UTF_8));
        entries.put(".minecraft/options.txt", "gamma:1.0\n".getBytes(StandardCharsets.UTF_8));

        Path prismZip = tempDir.resolve("prism.zip");
        Files.write(prismZip, buildZipBytes(entries));

        // 1. Test successful SHA-512 Modrinth match AND 2. failing Modrinth graceful degradation
        String modSha512 = HashUtil.sha512Hex(modJar);
        HttpServer mockMr = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        mockMr.createContext("/ok/v2/version_files", ex -> {
            String resp = """
                    {
                      "%s": {
                        "id": "ver-cool-1",
                        "project_id": "proj-cool-1",
                        "version_number": "1.2.3",
                        "files": [
                          {
                            "url": "https://cdn.modrinth.com/data/proj-cool-1/versions/ver-cool-1/coolmod-1.2.3.jar",
                            "filename": "coolmod-1.2.3.jar",
                            "primary": true,
                            "size": %d,
                            "hashes": { "sha512": "%s" }
                          }
                        ]
                      }
                    }
                    """.formatted(modSha512, modJar.length, modSha512);
            byte[] b = resp.getBytes(StandardCharsets.UTF_8);
            ex.getResponseHeaders().set("Content-Type", "application/json");
            ex.sendResponseHeaders(200, b.length);
            try (OutputStream out = ex.getResponseBody()) {
                out.write(b);
            }
        });
        mockMr.createContext("/ok/v2/projects", ex -> {
            String resp = """
                    [
                      {
                        "id": "proj-cool-1",
                        "slug": "coolmod",
                        "title": "Cool Mod",
                        "client_side": "required",
                        "server_side": "required"
                      }
                    ]
                    """;
            byte[] b = resp.getBytes(StandardCharsets.UTF_8);
            ex.getResponseHeaders().set("Content-Type", "application/json");
            ex.sendResponseHeaders(200, b.length);
            try (OutputStream out = ex.getResponseBody()) {
                out.write(b);
            }
        });
        mockMr.createContext("/fail/v2/version_files", ex -> {
            ex.sendResponseHeaders(500, -1);
            ex.close();
        });
        mockMr.start();
        try {
            int mockPort = mockMr.getAddress().getPort();
            ModrinthApiClient okClient = new ModrinthApiClient(new ModrinthClientConfig(
                    URI.create("http://127.0.0.1:" + mockPort + "/ok"),
                    ModrinthClientConfig.DEFAULT_CDN_HOST,
                    null,
                    ModrinthClientConfig.DEFAULT_MIRROR_API_PREFIX,
                    false,
                    "Chiffon-Test/1.0",
                    Duration.ofSeconds(2),
                    Duration.ofSeconds(2),
                    0,
                    10L,
                    true,
                    null
            ));
            ModpackImportService.AnalyzeReport okReport = svc.analyzeArchive(prismZip, "prism.zip", store, okClient);
            assertEquals(ModpackImportService.ModpackFormat.PRISM, okReport.format());
            assertFalse(okReport.modrinthLookupDegraded());
            assertEquals(1, okReport.modrinthOffloadCount());
            assertEquals(1, okReport.selfHostedCount());
            svc.cancelPreview(okReport.previewId());

            ModrinthApiClient failingClient = new ModrinthApiClient(new ModrinthClientConfig(
                    URI.create("http://127.0.0.1:" + mockPort + "/fail"),
                    ModrinthClientConfig.DEFAULT_CDN_HOST,
                    null,
                    ModrinthClientConfig.DEFAULT_MIRROR_API_PREFIX,
                    false,
                    "Chiffon-Test/1.0",
                    Duration.ofSeconds(2),
                    Duration.ofSeconds(2),
                    0,
                    10L,
                    true,
                    null
            ));

            ModpackImportService.AnalyzeReport report = svc.analyzeArchive(prismZip, "prism.zip", store, failingClient);
            assertEquals(ModpackImportService.ModpackFormat.PRISM, report.format());
            assertEquals("Prism Test Pack", report.packName());
            assertEquals("1.20.1", report.mcVersion());
            assertEquals(ModLoaderType.FABRIC, report.loaderType());
            assertEquals("0.16.10", report.loaderVersion());
            assertTrue(report.modrinthLookupDegraded(), "Expected graceful degradation on Modrinth error");
            assertEquals(0, report.modrinthOffloadCount());
            assertEquals(2, report.selfHostedCount()); // modJar + config/coolmod.json (options.txt ignored)

            ModpackImportService.CommitResult committed = svc.commitPreview(
                    report.previewId(), store, new ModpackImportService.CommitOverrides("replace", null, null, null, null, null)
            );
            assertEquals(1, committed.state().mods().size());
            assertEquals(WorkspaceModels.ContentSourceType.LOCAL, committed.state().mods().get(0).sourceType());
            assertEquals(1, committed.state().configs().size());
            assertEquals("config/coolmod.json", committed.state().configs().get(0).relativePath());
        } finally {
            mockMr.stop(0);
        }
    }

    @Test
    void parsesCurseForgeManifestAndCountsUnbundledMods(@TempDir Path tempDir) throws Exception {
        WorkspaceStore store = new WorkspaceStore(tempDir.resolve("data"), Clock.systemUTC());
        ModpackImportService svc = new ModpackImportService();

        String manifestJson = """
                {
                  "minecraft": {
                    "version": "1.20.1",
                    "modLoaders": [
                      { "id": "forge-47.3.0", "primary": true }
                    ]
                  },
                  "manifestType": "minecraftModpack",
                  "manifestVersion": 1,
                  "name": "CF Adventure",
                  "version": "2.0.0",
                  "overrides": "overrides",
                  "files": [
                    { "projectID": 238222, "fileID": 4638263, "required": true },
                    { "projectID": 306612, "fileID": 4700001, "required": true },
                    { "projectID": 32274, "fileID": 4800002, "required": true }
                  ]
                }
                """;
        byte[] bundledJar = buildMinimalFabricModJar("customhelper", "Custom Helper", "1.0.0");

        Map<String, byte[]> entries = new LinkedHashMap<>();
        entries.put("manifest.json", manifestJson.getBytes(StandardCharsets.UTF_8));
        entries.put("overrides/config/cf-pack.toml", "difficulty = 'hard'\n".getBytes(StandardCharsets.UTF_8));
        entries.put("overrides/mods/customhelper.jar", bundledJar);

        Path cfZip = tempDir.resolve("cf.zip");
        Files.write(cfZip, buildZipBytes(entries));

        ModpackImportService.AnalyzeReport report = svc.analyzeArchive(cfZip, "cf.zip", store, null);
        assertEquals(ModpackImportService.ModpackFormat.CURSEFORGE, report.format());
        assertEquals("CF Adventure", report.packName());
        assertEquals("1.20.1", report.mcVersion());
        assertEquals(ModLoaderType.FORGE, report.loaderType());
        assertEquals("47.3.0", report.loaderVersion());
        assertEquals(3, report.unbundledCurseforgeModCount());
        assertEquals(1, report.modsCount());
        assertEquals(1, report.configsCount());
        assertTrue(svc.cancelPreview(report.previewId()));
        assertEquals(0, svc.activePreviewCount());
    }

    @Test
    void blocksZipSlipZipBombAndRejectsUnrecognizedZipsWithFriendlyErrors(@TempDir Path tempDir) throws Exception {
        WorkspaceStore store = new WorkspaceStore(tempDir.resolve("data"), Clock.systemUTC());
        ModpackImportService svc = new ModpackImportService();

        // 1. Zip Slip attack
        Path slipZip = tempDir.resolve("slip.zip");
        Files.write(slipZip, buildZipBytes(Map.of(
                "mmc-pack.json", "{\"components\":[]}".getBytes(StandardCharsets.UTF_8),
                ".minecraft/config/../../evil.txt", "pwned".getBytes(StandardCharsets.UTF_8)
        )));
        ModpackImportService.ModpackImportException slipEx = assertThrows(
                ModpackImportService.ModpackImportException.class,
                () -> svc.analyzeArchive(slipZip, "slip.zip", store, null)
        );
        assertEquals("zip_slip_blocked", slipEx.errorCode());
        assertFalse(Files.exists(tempDir.resolve("evil.txt")));

        // 2. Unrecognized arbitrary .zip
        Path randomZip = tempDir.resolve("random.zip");
        Files.write(randomZip, buildZipBytes(Map.of("readme.txt", "hello".getBytes(StandardCharsets.UTF_8))));
        ModpackImportService.ModpackImportException fmtEx = assertThrows(
                ModpackImportService.ModpackImportException.class,
                () -> svc.analyzeArchive(randomZip, "random.zip", store, null)
        );
        assertEquals("unsupported_modpack_format", fmtEx.errorCode());
        assertTrue(fmtEx.getMessage().contains(".mrpack"));

        // 3. Zip Bomb (real decompressed stream byte budget)
        ModpackImportService tightSvc = new ModpackImportService(
                Clock.systemUTC(), 100, 4096L, 4096L, Duration.ofMinutes(10), 2
        );
        byte[] compressiblePayload = "A".repeat(16 * 1024).getBytes(StandardCharsets.UTF_8);
        Path bombZip = tempDir.resolve("bomb.zip");
        Files.write(bombZip, buildZipBytes(Map.of(
                "mmc-pack.json", "{\"components\":[{\"uid\":\"net.minecraft\",\"version\":\"1.21.1\"}]}".getBytes(StandardCharsets.UTF_8),
                ".minecraft/config/huge.txt", compressiblePayload
        )));
        ModpackImportService.ModpackImportException bombEx = assertThrows(
                ModpackImportService.ModpackImportException.class,
                () -> tightSvc.analyzeArchive(bombZip, "bomb.zip", store, null)
        );
        assertEquals("zip_bomb_detected", bombEx.errorCode());
    }

    @Test
    void previewSessionExpiresAndHttpEndpointsWorkEndToEnd(@TempDir Path tempDir) throws Exception {
        // Test TTL expiry directly
        MutableClock clock = new MutableClock(Instant.parse("2026-12-21T07:00:00Z"));
        WorkspaceStore ttlStore = new WorkspaceStore(tempDir.resolve("ttl-data"), clock);
        ModpackImportService ttlSvc = new ModpackImportService(
                clock, 1000, 1024 * 1024, 10 * 1024 * 1024, Duration.ofSeconds(30), 2
        );
        Path mrpack = tempDir.resolve("mini.mrpack");
        String idx = """
                {
                  "formatVersion": 1,
                  "game": "minecraft",
                  "name": "TTL Pack",
                  "dependencies": { "minecraft": "1.21.1", "fabric-loader": "0.16.10" },
                  "files": []
                }
                """;
        Files.write(mrpack, buildZipBytes(Map.of(
                "modrinth.index.json", idx.getBytes(StandardCharsets.UTF_8),
                "overrides/config/a.toml", "x = 1\n".getBytes(StandardCharsets.UTF_8)
        )));
        ModpackImportService.AnalyzeReport rep = ttlSvc.analyzeArchive(mrpack, "mini.mrpack", ttlStore, null);
        assertEquals(1, ttlSvc.activePreviewCount());
        clock.advanceSeconds(31);
        assertEquals(0, ttlSvc.activePreviewCount());
        ModpackImportService.ModpackImportException expEx = assertThrows(
                ModpackImportService.ModpackImportException.class,
                () -> ttlSvc.commitPreview(rep.previewId(), ttlStore, null)
        );
        assertEquals("preview_expired", expEx.errorCode());

        // Test live HTTP endpoints on HandshakeServer
        KeyPair keyA = Ed25519Keys.generateKeyPair();
        ServerConfig cfg = ServerConfig.builder(tempDir.resolve("srv-data"), List.of(TrustedKey.of("k-a", keyA.getPublic())))
                .mode(ServerMode.STANDALONE)
                .bindHost("127.0.0.1")
                .port(0)
                .staticPackDir(tempDir.resolve("srv-pack"))
                .adminUiEnabled(true)
                .adminBindHost("127.0.0.1")
                .adminBindPort(0)
                .build();

        HttpClient http = HttpClient.newBuilder().connectTimeout(Duration.ofSeconds(5)).build();
        try (HandshakeServer server = new HandshakeServer(cfg)) {
            server.start();
            URI admin = URI.create("http://127.0.0.1:" + server.adminPort());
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

            byte[] mrBytes = Files.readAllBytes(mrpack);
            HttpResponse<String> analyzeResp = http.send(
                    HttpRequest.newBuilder(admin.resolve("/api/workbench/import-pack/analyze"))
                            .header("Cookie", cookie)
                            .header("Content-Type", "application/octet-stream")
                            .header("X-Chiffon-Filename", "mini.mrpack")
                            .header(AdminHttpHandler.CSRF_HEADER_NAME, AdminHttpHandler.CSRF_HEADER_VALUE)
                            .header(AdminHttpHandler.CSRF_TOKEN_HEADER_NAME, csrf)
                            .POST(HttpRequest.BodyPublishers.ofByteArray(mrBytes))
                            .build(),
                    HttpResponse.BodyHandlers.ofString(StandardCharsets.UTF_8)
            );
            assertEquals(200, analyzeResp.statusCode(), analyzeResp.body());
            JsonValue.JsonObject analyzeJson = StrictJsonParser.parseObject(analyzeResp.body());
            String pid = ((JsonValue.JsonString) analyzeJson.get("preview_id")).value();
            assertEquals("mrpack", ((JsonValue.JsonString) analyzeJson.get("format")).value());

            HttpResponse<String> commitResp = http.send(
                    HttpRequest.newBuilder(admin.resolve("/api/workbench/import-pack/commit"))
                            .header("Cookie", cookie)
                            .header("Content-Type", "application/json")
                            .header(AdminHttpHandler.CSRF_HEADER_NAME, AdminHttpHandler.CSRF_HEADER_VALUE)
                            .header(AdminHttpHandler.CSRF_TOKEN_HEADER_NAME, csrf)
                            .POST(HttpRequest.BodyPublishers.ofString("{\"preview_id\":\"" + pid + "\",\"conflict_mode\":\"merge\"}"))
                            .build(),
                    HttpResponse.BodyHandlers.ofString(StandardCharsets.UTF_8)
            );
            assertEquals(200, commitResp.statusCode(), commitResp.body());
            JsonValue.JsonObject commitJson = StrictJsonParser.parseObject(commitResp.body());
            assertEquals("committed", ((JsonValue.JsonString) commitJson.get("status")).value());
            assertEquals(1, ((JsonValue.JsonNumber) commitJson.get("configs_count")).asIntExact());
        }
    }
}
