package dev.chiffonupdater.server.workbench;

import dev.chiffonupdater.core.crypto.Ed25519Keys;
import dev.chiffonupdater.core.crypto.TrustedKey;
import dev.chiffonupdater.core.json.JsonValue;
import dev.chiffonupdater.core.json.StrictJsonParser;
import dev.chiffonupdater.core.mod.ModLoaderType;
import dev.chiffonupdater.core.mrpack.MrpackModels;
import dev.chiffonupdater.core.packwiz.ModSide;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.io.ByteArrayInputStream;
import java.io.IOException;
import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.KeyPair;
import java.time.Clock;
import java.util.List;
import java.util.Map;
import java.util.zip.ZipEntry;
import java.util.zip.ZipInputStream;
import java.util.zip.ZipOutputStream;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * Pure JUnit 5 server-side compatibility tests for loader/version-agnostic {@link WorkspaceModels.PackMetadata},
 * {@link MrpackBootstrapExporter}, and {@link LocalInstanceScanner} across Forge 1.7.10, Fabric, and legacy NeoForge workspaces.
 */
class EnvironmentSpecWorkbenchCompatibilityTest {

    @TempDir
    Path tempDir;

    @Test
    void legacyWorkspaceJsonMapsNeoForgeLosslesslyAndRoundTripsForgeFabricVanilla() throws Exception {
        // 1. Legacy 0.2.x workspace.json with only mc_version + neoforge_version (no loader block)
        JsonValue legacyVal = StrictJsonParser.parse("""
                {
                  "name": "Legacy Neo Pack",
                  "pack_id": "legacy-neo",
                  "version": "0.2.2",
                  "channel": "stable",
                  "mc_version": "1.21.1",
                  "neoforge_version": "21.1.219",
                  "maintainer": "Admin"
                }
                """);
        WorkspaceModels.PackMetadata legacy = WorkspaceModels.PackMetadata.fromJson(legacyVal);
        assertEquals("1.21.1", legacy.mcVersion());
        assertEquals(ModLoaderType.NEOFORGE, legacy.loaderType());
        assertEquals("21.1.219", legacy.loaderVersion());
        assertEquals("21.1.219", legacy.neoforgeVersion());
        assertEquals(21, legacy.effectiveJavaMajor());

        // 2. 1.7.10 Forge workspace round-trip
        WorkspaceModels.PackMetadata forge1710 = new WorkspaceModels.PackMetadata(
                "GTNH-Style 1.7.10",
                "forge-1710",
                "1.0.0",
                "stable",
                "1.7.10",
                ModLoaderType.FORGE,
                "10.13.4.1614",
                8,
                "Admin",
                Map.of(),
                Map.of()
        );
        JsonValue.JsonObject forgeJson = forge1710.toJson();
        assertNull(forgeJson.get("neoforge_version"));
        WorkspaceModels.PackMetadata restoredForge = WorkspaceModels.PackMetadata.fromJson(forgeJson);
        assertEquals("1.7.10", restoredForge.mcVersion());
        assertEquals(ModLoaderType.FORGE, restoredForge.loaderType());
        assertEquals("10.13.4.1614", restoredForge.loaderVersion());
        assertEquals(Integer.valueOf(8), restoredForge.javaMajor());
        assertEquals(8, restoredForge.effectiveJavaMajor());

        // 3. Fabric workspace + .mrpack dependency export uses "fabric-loader"
        WorkspaceStore store = new WorkspaceStore(tempDir.resolve("ws-fabric"), Clock.systemUTC());
        WorkspaceModels.WorkspaceState fabricWs = store.update(ws -> new WorkspaceModels.WorkspaceState(
                ws.schemaVersion(),
                ws.updatedAt(),
                ws.setup(),
                new WorkspaceModels.PackMetadata(
                        "Fabric Pack", "fabric-pack", "1.2.0", "stable",
                        "1.21.4", ModLoaderType.FABRIC, "0.16.10", 21,
                        "Admin", Map.of(), Map.of()
                ),
                ws.mods(),
                ws.configs(),
                ws.optionalGroups(),
                ws.extraItems(),
                ws.denseDirectories(),
                ws.ignores(),
                ws.branding()
        ));

        Path updaterJar = tempDir.resolve("chiffon-updater.jar");
        writeJar(updaterJar, Map.of("fabric.mod.json",
                "{\"schemaVersion\":1,\"id\":\"chiffon_updater\",\"version\":\"0.3.0\"}".getBytes(StandardCharsets.UTF_8)));

        KeyPair kpA = Ed25519Keys.generateKeyPair();
        TrustedKey keyA = TrustedKey.fromBase64("k1", Ed25519Keys.encodePublicKeyBase64(kpA.getPublic()));
        MrpackBootstrapExporter exporter = new MrpackBootstrapExporter(store);
        MrpackBootstrapExporter.ExportedMrpack exported = exporter.export(new MrpackBootstrapExporter.ExportContext(
                fabricWs,
                URI.create("https://pack.example.com"),
                keyA,
                null,
                updaterJar,
                null,
                MrpackModels.ExportMode.LOCAL_OVERRIDE,
                null
        ));

        JsonValue.JsonObject mrpackIndex = extractMrpackIndex(exported.zipBytes());
        JsonValue.JsonObject deps = (JsonValue.JsonObject) mrpackIndex.get("dependencies");
        assertEquals("1.21.4", ((JsonValue.JsonString) deps.get("minecraft")).value());
        assertEquals("0.16.10", ((JsonValue.JsonString) deps.get("fabric-loader")).value());
        assertNull(deps.get("neoforge"));
        assertNull(deps.get("forge"));

        // 4. Forge .mrpack export uses "forge"
        WorkspaceModels.WorkspaceState forgeWs = store.update(ws -> new WorkspaceModels.WorkspaceState(
                ws.schemaVersion(), ws.updatedAt(), ws.setup(), forge1710,
                ws.mods(), ws.configs(), ws.optionalGroups(), ws.extraItems(),
                ws.denseDirectories(), ws.ignores(), ws.branding()
        ));
        // Default MODRINTH_OFFICIAL rejects unsupported 1.7.10 Forge cleanly
        MrpackModels.OfficialUpdaterResolutionException forgeOffEx = org.junit.jupiter.api.Assertions.assertThrows(
                MrpackModels.OfficialUpdaterResolutionException.class,
                () -> exporter.export(new MrpackBootstrapExporter.ExportContext(
                        forgeWs, URI.create("https://pack.example.com"), keyA, null, updaterJar
                ))
        );
        assertEquals(MrpackModels.OfficialUpdaterResolutionException.ErrorCode.UNSUPPORTED_ENVIRONMENT, forgeOffEx.errorCode());

        MrpackBootstrapExporter.ExportedMrpack exportedForge = exporter.export(new MrpackBootstrapExporter.ExportContext(
                forgeWs, URI.create("https://pack.example.com"), keyA, null, updaterJar,
                null, MrpackModels.ExportMode.LOCAL_OVERRIDE, null
        ));
        JsonValue.JsonObject forgeDeps = (JsonValue.JsonObject) extractMrpackIndex(exportedForge.zipBytes()).get("dependencies");
        assertEquals("1.7.10", ((JsonValue.JsonString) forgeDeps.get("minecraft")).value());
        assertEquals("10.13.4.1614", ((JsonValue.JsonString) forgeDeps.get("forge")).value());
        assertNull(forgeDeps.get("neoforge"));

        // 5. Vanilla .mrpack export emits only "minecraft"
        WorkspaceModels.WorkspaceState vanillaWs = store.update(ws -> new WorkspaceModels.WorkspaceState(
                ws.schemaVersion(), ws.updatedAt(), ws.setup(),
                new WorkspaceModels.PackMetadata(
                        "Vanilla 26", "vanilla-26", "1.0.0", "stable",
                        "26.1.2", ModLoaderType.VANILLA, "", null,
                        "Admin", Map.of(), Map.of()
                ),
                ws.mods(), ws.configs(), ws.optionalGroups(), ws.extraItems(),
                ws.denseDirectories(), ws.ignores(), ws.branding()
        ));
        MrpackModels.OfficialUpdaterResolutionException vanillaOffEx = org.junit.jupiter.api.Assertions.assertThrows(
                MrpackModels.OfficialUpdaterResolutionException.class,
                () -> exporter.export(new MrpackBootstrapExporter.ExportContext(
                        vanillaWs, URI.create("https://pack.example.com"), keyA, null, updaterJar
                ))
        );
        assertEquals(MrpackModels.OfficialUpdaterResolutionException.ErrorCode.UNSUPPORTED_ENVIRONMENT, vanillaOffEx.errorCode());

        MrpackBootstrapExporter.ExportedMrpack exportedVanilla = exporter.export(new MrpackBootstrapExporter.ExportContext(
                vanillaWs, URI.create("https://pack.example.com"), keyA, null, updaterJar,
                null, MrpackModels.ExportMode.LOCAL_OVERRIDE, null
        ));
        JsonValue.JsonObject vanillaDeps = (JsonValue.JsonObject) extractMrpackIndex(exportedVanilla.zipBytes()).get("dependencies");
        assertEquals("26.1.2", ((JsonValue.JsonString) vanillaDeps.get("minecraft")).value());
        assertEquals(1, vanillaDeps.members().size());
    }

    @Test
    void localInstanceScannerDetectsMultiEraModsAndFabricServerOnlyEnvironment() throws Exception {
        Path mcDir = tempDir.resolve("multi-era-instance");
        Files.createDirectories(mcDir.resolve("mods"));

        // 1. Fabric server-only mod -> must be flagged serverOnly = true, defaultSelected = false
        writeJar(mcDir.resolve("mods/fabric-backup.jar"), Map.of(
                "fabric.mod.json", """
                        {
                          "schemaVersion": 1,
                          "id": "custom_srv_backup",
                          "name": "Custom Server Backup",
                          "version": "1.4.0",
                          "environment": "server"
                        }
                        """.getBytes(StandardCharsets.UTF_8)
        ));

        // 2. 1.7.10 Forge mcmod.info with trailing comma & unescaped newline
        writeJar(mcDir.resolve("mods/legacy-tech-1.7.10.jar"), Map.of(
                "mcmod.info", """
                        [
                          {
                            "modid": "legacytech",
                            "name": "Legacy Tech",
                            "version": "1.7.10-3.0",
                            "description": "Old school
                            automation",
                          },
                        ]
                        """.getBytes(StandardCharsets.UTF_8)
        ));

        LocalInstanceScanner scanner = new LocalInstanceScanner(null);
        LocalInstanceScanner.ScanPreviewReport preview = scanner.preview(
                mcDir, List.of(), false, WorkspaceModels.WorkspaceIgnores.EMPTY
        );
        assertEquals(2, preview.mods().size());

        LocalInstanceScanner.ScannedMod fabricSrv = preview.mods().stream()
                .filter(m -> "custom_srv_backup".equals(m.modId()))
                .findFirst()
                .orElseThrow();
        assertEquals(ModLoaderType.FABRIC, fabricSrv.loaderType());
        assertEquals(ModSide.SERVER, fabricSrv.inferredSide());
        assertTrue(fabricSrv.serverOnly());
        assertFalse(fabricSrv.defaultSelected());
        assertTrue(fabricSrv.serverOnlyReasons().stream().anyMatch(r -> r.contains("fabric.mod.json")));

        LocalInstanceScanner.ScannedMod legacyForge = preview.mods().stream()
                .filter(m -> "legacytech".equals(m.modId()))
                .findFirst()
                .orElseThrow();
        assertEquals(ModLoaderType.FORGE, legacyForge.loaderType());
        assertFalse(legacyForge.serverOnly());
        assertTrue(legacyForge.defaultSelected());
        assertEquals("1.7.10-3.0", legacyForge.version());
    }

    private static JsonValue.JsonObject extractMrpackIndex(byte[] zipBytes) throws IOException {
        try (ZipInputStream zis = new ZipInputStream(new ByteArrayInputStream(zipBytes))) {
            ZipEntry entry;
            while ((entry = zis.getNextEntry()) != null) {
                if ("modrinth.index.json".equals(entry.getName())) {
                    String json = new String(zis.readAllBytes(), StandardCharsets.UTF_8);
                    return (JsonValue.JsonObject) StrictJsonParser.parse(json);
                }
            }
        }
        throw new AssertionError("modrinth.index.json not found in exported .mrpack");
    }

    private static void writeJar(Path target, Map<String, byte[]> entries) throws IOException {
        try (ZipOutputStream zos = new ZipOutputStream(Files.newOutputStream(target))) {
            for (Map.Entry<String, byte[]> e : entries.entrySet()) {
                ZipEntry ze = new ZipEntry(e.getKey());
                ze.setTime(0L);
                zos.putNextEntry(ze);
                zos.write(e.getValue());
                zos.closeEntry();
            }
        }
    }
}
