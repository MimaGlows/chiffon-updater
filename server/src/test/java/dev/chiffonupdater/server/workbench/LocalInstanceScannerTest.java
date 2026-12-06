package dev.chiffonupdater.server.workbench;

import com.sun.net.httpserver.HttpServer;
import dev.chiffonupdater.core.bootstrap.SsrfGuard;
import dev.chiffonupdater.core.crypto.HashUtil;
import dev.chiffonupdater.core.modrinth.ModrinthApiClient;
import dev.chiffonupdater.core.modrinth.ModrinthClientConfig;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.io.IOException;
import java.io.OutputStream;
import java.net.InetSocketAddress;
import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Clock;
import java.time.Duration;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.zip.ZipEntry;
import java.util.zip.ZipOutputStream;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * Pure offline unit tests for {@link LocalInstanceScanner}:
 * read-only source guarantee, dedicated server directory warning, server-only mod detection,
 * mod-config auto-association defaulting to PRESERVE, and dense directory (>200 files) recommendation.
 */
class LocalInstanceScannerTest {
    @TempDir
    Path tempDir;

    @Test
    void detectsDedicatedServerDirectoryFoolproofWarning() throws Exception {
        Path serverDir = tempDir.resolve("dedicated-server");
        Files.createDirectories(serverDir.resolve("world"));
        Files.createDirectories(serverDir.resolve("mods"));
        Files.writeString(serverDir.resolve("server.properties"), "server-port=25565\n", StandardCharsets.UTF_8);
        Files.writeString(serverDir.resolve("eula.txt"), "eula=true\n", StandardCharsets.UTF_8);
        Files.writeString(serverDir.resolve("run.sh"), "#!/bin/sh\n", StandardCharsets.UTF_8);

        LocalInstanceScanner scanner = new LocalInstanceScanner(null);
        LocalInstanceScanner.ScanPreviewReport report = scanner.preview(serverDir, List.of(), false, null);

        assertTrue(report.dedicatedServerWarning());
        assertTrue(report.serverIndicators().contains("server.properties"));
        assertTrue(report.serverIndicators().contains("world/"));
        assertNotNull(report.serverWarningZh());
        assertNotNull(report.serverWarningEn());
    }

    @Test
    void scansClientInstanceReadOnlyIdentifiesServerOnlyModsConfigsAndDenseDir() throws Exception {
        Path clientDir = tempDir.resolve("client-instance");
        Files.createDirectories(clientDir.resolve("mods"));
        Files.createDirectories(clientDir.resolve("config/sodium"));
        Files.createDirectories(clientDir.resolve("resourcepacks"));
        Files.createDirectories(clientDir.resolve("shaderpacks"));
        Files.createDirectories(clientDir.resolve("tacz/gunpack"));
        Files.writeString(clientDir.resolve("options.txt"), "renderDistance:12\n", StandardCharsets.UTF_8);

        // 1. Client/Both mod (Sodium)
        Path sodiumJar = clientDir.resolve("mods/sodium-0.6.13.jar");
        createModJar(sodiumJar, """
                modLoader="javafml"
                [[mods]]
                modId="sodium"
                version="0.6.13"
                displayName="Sodium"
                clientSideOnly=true
                """);

        // 2. Server-only mod via neoforge.mods.toml side=SERVER
        Path tomlServerJar = clientDir.resolve("mods/my-admin-helper.jar");
        createModJar(tomlServerJar, """
                modLoader="javafml"
                side="SERVER"
                [[mods]]
                modId="myadminhelper"
                version="1.0.0"
                displayName="My Admin Helper"
                """);

        // 3. Server-only mod via Modrinth client_side=unsupported
        Path mrServerJar = clientDir.resolve("mods/world-backup.jar");
        createModJar(mrServerJar, """
                modLoader="javafml"
                [[mods]]
                modId="worldbackup"
                version="2.0.0"
                displayName="World Backup"
                """);
        String mrServerSha512 = HashUtil.sha512Hex(mrServerJar);
        String sodiumSha512 = HashUtil.sha512Hex(sodiumJar);

        // 4. Config files: associated to sodium, shared config, and auto-ignored config/fml.toml
        Files.writeString(clientDir.resolve("config/sodium-options.json"), "{\"quality\":1}\n", StandardCharsets.UTF_8);
        Files.writeString(clientDir.resolve("config/sodium/extra.json"), "{}\n", StandardCharsets.UTF_8);
        Files.writeString(clientDir.resolve("config/common-tweaks.toml"), "enabled = true\n", StandardCharsets.UTF_8);
        Files.writeString(clientDir.resolve("config/fml.toml"), "versionCheck = true\n", StandardCharsets.UTF_8);

        // 5. Dense small-file directory tacz/ with 205 files (> 200 threshold)
        for (int i = 0; i < 205; i++) {
            Files.writeString(clientDir.resolve("tacz/gunpack/item_" + i + ".json"), "{\"id\":" + i + "}", StandardCharsets.UTF_8);
        }

        // Snapshot source directory before scan to verify strictly ZERO modifications
        Map<String, String> beforeSnapshot = snapshotDirectoryHashes(clientDir);

        HttpServer mockMr = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        try {
            mockMr.createContext("/v2/version_files", ex -> {
                String json = """
                        {
                          "%s": {
                            "id": "v-sodium",
                            "project_id": "AANobbMI",
                            "version_number": "0.6.13",
                            "files": [{
                              "filename": "sodium-0.6.13.jar",
                              "url": "https://cdn.modrinth.com/data/AANobbMI/versions/v-sodium/sodium-0.6.13.jar",
                              "size": 1000,
                              "primary": true,
                              "hashes": { "sha512": "%s" }
                            }]
                          },
                          "%s": {
                            "id": "v-wb",
                            "project_id": "WBPROJ1",
                            "version_number": "2.0.0",
                            "files": [{
                              "filename": "world-backup.jar",
                              "url": "https://cdn.modrinth.com/data/WBPROJ1/versions/v-wb/world-backup.jar",
                              "size": 1000,
                              "primary": true,
                              "hashes": { "sha512": "%s" }
                            }]
                          }
                        }
                        """.formatted(sodiumSha512, sodiumSha512, mrServerSha512, mrServerSha512);
                sendJson(ex, 200, json);
            });
            mockMr.createContext("/v2/projects", ex -> {
                String json = """
                        [
                          { "id": "AANobbMI", "slug": "sodium", "title": "Sodium", "project_type": "mod", "client_side": "required", "server_side": "unsupported" },
                          { "id": "WBPROJ1", "slug": "worldbackup", "title": "World Backup", "project_type": "mod", "client_side": "unsupported", "server_side": "required" }
                        ]
                        """;
                sendJson(ex, 200, json);
            });
            mockMr.start();

            ModrinthApiClient mrClient = new ModrinthApiClient(new ModrinthClientConfig(
                    URI.create("http://127.0.0.1:" + mockMr.getAddress().getPort()),
                    ModrinthClientConfig.DEFAULT_CDN_HOST,
                    null,
                    ModrinthClientConfig.DEFAULT_MIRROR_API_PREFIX,
                    false,
                    ModrinthClientConfig.DEFAULT_USER_AGENT,
                    Duration.ofSeconds(5),
                    Duration.ofSeconds(5),
                    1,
                    5L,
                    true,
                    SsrfGuard.SYSTEM_DNS
            ));

            LocalInstanceScanner scanner = new LocalInstanceScanner(mrClient);
            LocalInstanceScanner.ScanPreviewReport report = scanner.preview(clientDir, List.of(), true, null);

            assertFalse(report.dedicatedServerWarning());
            assertEquals(3, report.mods().size());

            LocalInstanceScanner.ScannedMod sodium = report.mods().stream().filter(m -> m.modId().equals("sodium")).findFirst().orElseThrow();
            assertFalse(sodium.serverOnly());
            assertTrue(sodium.defaultSelected());
            assertNotNull(sodium.modrinth());
            assertEquals("AANobbMI", sodium.modrinth().projectId());
            assertTrue(sodium.associatedConfigPaths().contains("config/sodium-options.json"));
            assertTrue(sodium.associatedConfigPaths().contains("config/sodium/extra.json"));

            LocalInstanceScanner.ScannedMod srvToml = report.mods().stream().filter(m -> m.modId().equals("myadminhelper")).findFirst().orElseThrow();
            assertTrue(srvToml.serverOnly());
            assertFalse(srvToml.defaultSelected());

            LocalInstanceScanner.ScannedMod srvMr = report.mods().stream().filter(m -> m.modId().equals("worldbackup")).findFirst().orElseThrow();
            assertTrue(srvMr.serverOnly());
            assertFalse(srvMr.defaultSelected());

            // Configs: sodium-options defaults to PRESERVE with rewrite risk warning; common-tweaks has null ownerModId & PRESERVE; fml.toml is ignored
            LocalInstanceScanner.ScannedConfig sodiumCfg = report.configs().stream()
                    .filter(c -> c.relativePath().equals("config/sodium-options.json")).findFirst().orElseThrow();
            assertEquals("sodium", sodiumCfg.ownerModId());
            assertEquals(WorkspaceModels.ConfigSyncStrategy.PRESERVE, sodiumCfg.defaultStrategy());
            assertNotNull(sodiumCfg.rewriteRisk());

            LocalInstanceScanner.ScannedConfig commonCfg = report.configs().stream()
                    .filter(c -> c.relativePath().equals("config/common-tweaks.toml")).findFirst().orElseThrow();
            assertNull(commonCfg.ownerModId());
            assertEquals(WorkspaceModels.ConfigSyncStrategy.PRESERVE, commonCfg.defaultStrategy());

            LocalInstanceScanner.ScannedConfig fmlCfg = report.configs().stream()
                    .filter(c -> c.relativePath().equals("config/fml.toml")).findFirst().orElseThrow();
            assertTrue(fmlCfg.ignored());
            assertFalse(fmlCfg.hardSecurityBlock());

            // Dense directory > 200 files
            LocalInstanceScanner.ScannedDirectorySummary tacz = report.extraDirectories().stream()
                    .filter(d -> d.dirName().equals("tacz")).findFirst().orElseThrow();
            assertEquals(205, tacz.fileCount());
            assertTrue(tacz.denseDirectorySuggested());
            assertEquals("config/tacz.zip", tacz.suggestedArchivePath());
            assertEquals("tacz", tacz.suggestedExtractDir());

            // Commit into WorkspaceStore & verify source dir remains 100% untouched
            WorkspaceStore store = new WorkspaceStore(tempDir.resolve("server-data"), Clock.systemUTC());
            WorkspaceModels.WorkspaceState committed = scanner.commitScan(
                    store,
                    new LocalInstanceScanner.CommitSelection(clientDir, null, null, null, null, Map.of("tacz", true), List.of(), true)
            );
            // Only sodium is default-selected; server-only mods excluded by default
            assertEquals(1, committed.mods().size());
            assertEquals("sodium", committed.mods().get(0).modId());
            assertEquals(1, committed.denseDirectories().size());
            assertTrue(committed.denseDirectories().get(0).packAsArchive());

            Map<String, String> afterSnapshot = snapshotDirectoryHashes(clientDir);
            assertEquals(beforeSnapshot, afterSnapshot, "Source Minecraft directory must remain 100% read-only and unmodified");
        } finally {
            mockMr.stop(0);
        }
    }

    private static void createModJar(Path path, String modsToml) throws IOException {
        try (ZipOutputStream zos = new ZipOutputStream(Files.newOutputStream(path))) {
            zos.putNextEntry(new ZipEntry("META-INF/neoforge.mods.toml"));
            zos.write(modsToml.getBytes(StandardCharsets.UTF_8));
            zos.closeEntry();
        }
    }

    private static Map<String, String> snapshotDirectoryHashes(Path root) throws IOException {
        Map<String, String> snap = new LinkedHashMap<>();
        try (var walk = Files.walk(root)) {
            walk.filter(Files::isRegularFile).sorted().forEach(p -> {
                try {
                    snap.put(root.relativize(p).toString().replace('\\', '/'), HashUtil.sha256Hex(p));
                } catch (IOException e) {
                    throw new RuntimeException(e);
                }
            });
        }
        return snap;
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
