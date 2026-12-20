package dev.chiffonupdater.server.status;

import dev.chiffonupdater.core.crypto.Ed25519Keys;
import dev.chiffonupdater.core.crypto.TrustedKey;
import dev.chiffonupdater.core.handshake.MaintenanceStatus;
import dev.chiffonupdater.core.json.JsonValue;
import dev.chiffonupdater.core.mrpack.MrpackModels;
import dev.chiffonupdater.core.status.MinecraftSlpClient;
import dev.chiffonupdater.core.status.SlpProbeConfig;
import dev.chiffonupdater.server.workbench.MrpackBootstrapExporter;
import dev.chiffonupdater.server.workbench.WorkspaceModels;
import dev.chiffonupdater.server.workbench.WorkspaceStore;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.io.IOException;
import java.io.InputStream;
import java.net.InetAddress;
import java.net.ServerSocket;
import java.net.Socket;
import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Clock;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.List;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.TimeUnit;
import java.util.zip.ZipEntry;
import java.util.zip.ZipOutputStream;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * v0.3.5 release-freeze regression tests for /api/v1/status concurrency quota & config generation,
 * WorkspaceStore immutable updater JAR publish, MrpackBootstrapExporter unified error codes,
 * and page-publish.js CSP + state consistency invariants.
 */
class StatusAndPublishHardeningTest {

    @Test
    void statusProxyEnforcesSyncWaitQuotaAndConfigGenerationIsolation() throws Exception {
        CountDownLatch accepted = new CountDownLatch(1);
        CountDownLatch releaseSocket = new CountDownLatch(1);

        try (ServerSocket stallServer = new ServerSocket(0, 8, InetAddress.getByName("127.0.0.1"))) {
            int port = stallServer.getLocalPort();
            Thread acceptor = new Thread(() -> {
                try (Socket s = stallServer.accept()) {
                    accepted.countDown();
                    releaseSocket.await(5, TimeUnit.SECONDS);
                } catch (Exception ignored) {
                }
            }, "slp-stall-test");
            acceptor.setDaemon(true);
            acceptor.start();

            StatusTargetConfig target = new StatusTargetConfig("srv1", "Main", "127.0.0.1", port, "slp", true, true);
            SlpProbeConfig fastCfg = new SlpProbeConfig(500, 1_500, 767, false, false, 0, 65536, 1024);

            // Configure sync-wait quota = 1 so the second concurrent caller hits saturation immediately -> 503.
            try (ServerStatusProxyService service = new ServerStatusProxyService(
                    new MinecraftSlpClient(Clock.systemUTC()),
                    fastCfg,
                    Clock.systemUTC(),
                    () -> new ServerStatusProxyService.EffectiveStatusSettings(true, 20, List.of(target)),
                    () -> MaintenanceStatus.DISABLED,
                    1
            )) {
                ExecutorService callers = Executors.newFixedThreadPool(2);
                try {
                    long genBefore = service.currentConfigGeneration();
                    Future<ServerStatusProxyService.StatusQueryResponse> first = callers.submit(
                            () -> service.queryPublicStatus(null));
                    assertTrue(accepted.await(2, TimeUnit.SECONDS), "First SLP probe should connect");

                    // Second concurrent query must NOT block; it must fail fast with 503 status_probe_busy
                    ServerStatusProxyService.StatusQueryResponse secondRes = service.queryPublicStatus(null);
                    assertEquals(503, secondRes.httpStatus());
                    assertEquals("status_probe_busy",
                            ((JsonValue.JsonString) secondRes.body().get("error")).value());
                    assertTrue(((JsonValue.JsonBoolean) secondRes.body().get("advisory_only")).value());

                    // Invalidate cache mid-flight: config generation increments so stale probe won't poison cache
                    service.invalidateCache();
                    assertTrue(service.currentConfigGeneration() > genBefore);

                    releaseSocket.countDown();
                    first.get(5, TimeUnit.SECONDS);
                } finally {
                    callers.shutdownNow();
                }
            }
        }
    }

    @Test
    void workspaceStorePublishesImmutableUpdaterJarAndCleansUpPrevious(@TempDir Path dataDir) throws Exception {
        Clock clock = Clock.fixed(Instant.parse("2026-12-20T00:00:00Z"), ZoneOffset.UTC);
        WorkspaceStore store = new WorkspaceStore(dataDir, clock);

        Path jar1 = dataDir.resolve("upload1.jar");
        createValidFabricUpdaterJar(jar1, "0.3.5-rc.1");
        String rel1 = store.storeUpdaterModJarFromFile(jar1, "chiffon-updater.jar");
        assertTrue(rel1.startsWith("updater-mod/") && !rel1.equals("updater-mod/chiffon-updater.jar"),
                "Stored updater JAR must use immutable digest/unique filename, got: " + rel1);
        Path asset1 = store.assetsDir().resolve(rel1);
        assertTrue(Files.isRegularFile(asset1));

        Path jar2 = dataDir.resolve("upload2.jar");
        createValidFabricUpdaterJar(jar2, "0.3.5-rc.2");
        String rel2 = store.storeUpdaterModJarFromFile(jar2, "chiffon-updater.jar");
        assertNotEquals(rel1, rel2, "Subsequent upload must publish a distinct immutable asset path");
        assertTrue(Files.isRegularFile(store.assetsDir().resolve(rel2)));
        assertFalse(Files.exists(asset1), "Unreferenced historical updater JAR should be cleaned up");
    }

    @Test
    void mrpackExporterUsesUnifiedErrorCodesAcrossPreviewAndExport(@TempDir Path dataDir) throws Exception {
        Clock clock = Clock.fixed(Instant.parse("2026-12-20T00:00:00Z"), ZoneOffset.UTC);
        WorkspaceStore store = new WorkspaceStore(dataDir, clock);
        WorkspaceModels.WorkspaceState ws = store.load();
        MrpackBootstrapExporter exporter = new MrpackBootstrapExporter(store);
        TrustedKey keyA = TrustedKey.of("k1", Ed25519Keys.generateKeyPair().getPublic());

        MrpackBootstrapExporter.ExportContext missingJarCtx = new MrpackBootstrapExporter.ExportContext(
                ws, URI.create("https://pack.example.com"), keyA, null, null, "1.0.0",
                MrpackModels.ExportMode.LOCAL_OVERRIDE, null
        );
        MrpackBootstrapExporter.ExportPreview preview = exporter.preview(missingJarCtx);
        assertFalse(preview.exportReady());
        assertEquals(MrpackBootstrapExporter.ERR_LOCAL_JAR_MISSING, preview.errorCode());

        MrpackBootstrapExporter.MrpackExportException exportEx = assertThrows(
                MrpackBootstrapExporter.MrpackExportException.class,
                () -> exporter.export(missingJarCtx)
        );
        assertEquals(409, exportEx.httpStatus());
        assertEquals(preview.errorCode(), exportEx.errorCode(),
                "preview() and export() MUST emit identical machine error codes");

        MrpackBootstrapExporter.ExportContext uninitCtx = new MrpackBootstrapExporter.ExportContext(
                ws, null, null, null, null, "1.0.0",
                MrpackModels.ExportMode.LOCAL_OVERRIDE, null
        );
        MrpackBootstrapExporter.MrpackExportException uninitEx = assertThrows(
                MrpackBootstrapExporter.MrpackExportException.class,
                () -> exporter.export(uninitCtx)
        );
        assertEquals(MrpackBootstrapExporter.ERR_BOOTSTRAP_NOT_INITIALIZED, uninitEx.errorCode());
    }

    @Test
    void pagePublishJsAlignsErrorCodesPreviewGenerationAndCspRedLines() throws Exception {
        String resourcePath = "/dev/chiffonupdater/server/workbench/page-publish.js";
        String js;
        try (InputStream in = StatusAndPublishHardeningTest.class.getResourceAsStream(resourcePath)) {
            assertNotNull(in, "Missing " + resourcePath);
            js = new String(in.readAllBytes(), StandardCharsets.UTF_8);
        }
        // CSP & static security red lines
        assertFalse(js.contains("innerHTML"), "page-publish.js must never use innerHTML");
        assertFalse(js.contains("unsafe-inline"), "page-publish.js must never reference unsafe-inline");
        assertFalse(js.contains("http://"), "page-publish.js must never hardcode http:// literals");
        assertFalse(js.contains("https://"), "page-publish.js must never hardcode https:// literals");

        // Error code alignment, preview generation counter, single derived state formula, and try/finally objectURL cleanup
        assertTrue(js.contains("case 'local_jar_missing':"), "Must map unified local_jar_missing error code");
        assertTrue(js.contains("mrpackPreviewSeq"), "Must guard against out-of-order preview responses");
        assertTrue(js.contains("syncMrpackExportButton"), "Must derive export button disabled state from a single formula");
        assertTrue(js.contains("window.URL.revokeObjectURL(objectUrl)"), "Must revoke objectUrl in finally");
    }

    private static void createValidFabricUpdaterJar(Path target, String version) throws IOException {
        try (ZipOutputStream zos = new ZipOutputStream(Files.newOutputStream(target))) {
            zos.putNextEntry(new ZipEntry("fabric.mod.json"));
            zos.write(("{\"schemaVersion\":1,\"id\":\"chiffon_updater\",\"version\":\"" + version
                    + "\",\"depends\":{\"minecraft\":\"1.21.1\"}}").getBytes(StandardCharsets.UTF_8));
            zos.closeEntry();
        }
    }
}
