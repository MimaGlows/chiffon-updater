package dev.chiffonupdater.core.mod;

import dev.chiffonupdater.core.packwiz.ModSide;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.Optional;
import java.util.zip.ZipEntry;
import java.util.zip.ZipOutputStream;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * Pure JUnit 5 coverage for {@link UniversalModMetadataParser} spanning all four Minecraft eras:
 * NeoForge ({@code neoforge.mods.toml}), modern Forge ({@code mods.toml}), Fabric ({@code fabric.mod.json}),
 * and legacy 1.7.10–1.12.2 Forge ({@code mcmod.info} with non-strict JSON quirks), plus safe degradation.
 */
class UniversalModMetadataParserTest {

    @TempDir
    Path tempDir;

    @Test
    void parsesNeoForgeModsTomlWithManifestVersionAndServerSide() throws Exception {
        Path jar = tempDir.resolve("neoforge-server-helper-1.2.3.jar");
        String manifest = "Manifest-Version: 1.0\r\nImplementation-Version: 1.2.3\r\n\r\n";
        String toml = """
                modLoader="javafml"
                loaderVersion="[4,)"
                [[mods]]
                modId="nf_server_helper"
                version="${file.jarVersion}"
                displayName="NeoForge Server Helper"
                description='''Manages server ticks'''
                [[dependencies.nf_server_helper]]
                modId="neoforge"
                type="required"
                versionRange="[21.1,)"
                side="SERVER"
                """;
        writeJar(jar, Map.of(
                "META-INF/MANIFEST.MF", manifest.getBytes(StandardCharsets.UTF_8),
                "META-INF/neoforge.mods.toml", toml.getBytes(StandardCharsets.UTF_8)
        ));

        UniversalModMetadata meta = UniversalModMetadataParser.parseJar(jar, "neoforge-server-helper-1.2.3.jar");
        assertFalse(meta.degradedFallback());
        assertEquals(ModLoaderType.NEOFORGE, meta.loaderType());
        assertEquals("nf_server_helper", meta.modId());
        assertEquals("NeoForge Server Helper", meta.displayName());
        assertEquals("1.2.3", meta.version());
        assertEquals(UniversalModMetadata.Side.SERVER, meta.inferredSide());
        assertEquals(ModSide.SERVER, meta.toPackwizSide());
        assertTrue(meta.serverOnlyHint());
        assertEquals("META-INF/neoforge.mods.toml", meta.sourceDescriptorPath());
        assertEquals(1, meta.dependencies().size());
        assertEquals("neoforge", meta.dependencies().get(0).targetModId());
        assertEquals("required", meta.dependencies().get(0).type());
        assertEquals("SERVER", meta.dependencies().get(0).side());
    }

    @Test
    void parsesForge1201ModsTomlWithMandatoryDependenciesAndClientSideOnly() throws Exception {
        Path jar = tempDir.resolve("forge-1.20.1-client-hud.jar");
        String toml = """
                modLoader="javafml"
                loaderVersion="[47,)"
                clientSideOnly=true
                [[mods]]
                modId="classic_hud"
                version="4.5.0"
                displayName="Classic HUD"
                description="Forge 1.20.1 client overlay"
                [[dependencies.classic_hud]]
                modId="forge"
                mandatory=true
                versionRange="[47.2,)"
                side="CLIENT"
                """;
        writeJar(jar, Map.of(
                "META-INF/mods.toml", toml.getBytes(StandardCharsets.UTF_8)
        ));

        UniversalModMetadata meta = UniversalModMetadataParser.parseJar(jar, jar.getFileName().toString());
        assertFalse(meta.degradedFallback());
        assertEquals(ModLoaderType.FORGE, meta.loaderType());
        assertEquals("classic_hud", meta.modId());
        assertEquals("Classic HUD", meta.displayName());
        assertEquals("4.5.0", meta.version());
        assertEquals(UniversalModMetadata.Side.CLIENT, meta.inferredSide());
        assertEquals(ModSide.CLIENT, meta.toPackwizSide());
        assertFalse(meta.serverOnlyHint());
        assertEquals("META-INF/mods.toml", meta.sourceDescriptorPath());
        assertEquals(1, meta.dependencies().size());
        assertEquals("forge", meta.dependencies().get(0).targetModId());
        assertEquals("required", meta.dependencies().get(0).type());

        // Legacy NeoForgeModMetadataParser public method remains backward compatible
        Optional<NeoForgeModMetadata> legacyView = NeoForgeModMetadataParser.parseJar(jar, jar.getFileName().toString());
        assertTrue(legacyView.isPresent());
        assertEquals("classic_hud", legacyView.get().primaryMod().modId());
    }

    @Test
    void parsesFabricModJsonEnvironmentsClientServerAndWildcardWithNestedJar() throws Exception {
        // 1. environment = "server"
        Path serverJar = tempDir.resolve("fabric-anti-cheat.jar");
        String serverJson = """
                {
                  "schemaVersion": 1,
                  "id": "fabric_guard",
                  "version": "2.1.0",
                  "name": "Fabric Guard",
                  "description": "Server-side protection",
                  "environment": "server",
                  "depends": {
                    "fabricloader": ">=0.16.0",
                    "minecraft": ["1.21.1", "1.21.4"]
                  },
                  "breaks": {
                    "conflict_mod": "*"
                  }
                }
                """;
        writeJar(serverJar, Map.of("fabric.mod.json", serverJson.getBytes(StandardCharsets.UTF_8)));

        UniversalModMetadata serverMeta = UniversalModMetadataParser.parseJar(serverJar, "fabric-anti-cheat.jar");
        assertFalse(serverMeta.degradedFallback());
        assertEquals(ModLoaderType.FABRIC, serverMeta.loaderType());
        assertEquals("fabric_guard", serverMeta.modId());
        assertEquals("Fabric Guard", serverMeta.displayName());
        assertEquals("2.1.0", serverMeta.version());
        assertEquals(UniversalModMetadata.Side.SERVER, serverMeta.inferredSide());
        assertEquals(ModSide.SERVER, serverMeta.toPackwizSide());
        assertTrue(serverMeta.serverOnlyHint());
        assertEquals("fabric.mod.json", serverMeta.sourceDescriptorPath());
        assertTrue(serverMeta.dependencies().stream().anyMatch(d ->
                d.targetModId().equals("fabricloader") && d.type().equals("required") && d.side().equals("SERVER")));
        assertTrue(serverMeta.dependencies().stream().anyMatch(d ->
                d.targetModId().equals("minecraft") && d.versionRange().equals("1.21.1 || 1.21.4")));
        assertTrue(serverMeta.dependencies().stream().anyMatch(d ->
                d.targetModId().equals("conflict_mod") && d.type().equals("incompatible")));

        // 2. environment = "client"
        Path clientJar = tempDir.resolve("fabric-iris.jar");
        writeJar(clientJar, Map.of("fabric.mod.json", """
                { "schemaVersion": 1, "id": "iris", "version": "1.8.0", "name": "Iris", "environment": "client" }
                """.getBytes(StandardCharsets.UTF_8)));
        UniversalModMetadata clientMeta = UniversalModMetadataParser.parseJar(clientJar, "fabric-iris.jar");
        assertEquals(ModLoaderType.FABRIC, clientMeta.loaderType());
        assertEquals(UniversalModMetadata.Side.CLIENT, clientMeta.inferredSide());
        assertFalse(clientMeta.serverOnlyHint());

        // 3. environment = "*" with nested JiJ library
        byte[] nestedLib = buildZipBytes(Map.of(
                "fabric.mod.json", "{\"schemaVersion\":1,\"id\":\"embedded_lib\",\"name\":\"Embedded Lib\",\"version\":\"0.9.1\"}".getBytes(StandardCharsets.UTF_8)
        ));
        Path bothJar = tempDir.resolve("fabric-both.jar");
        writeJar(bothJar, Map.of(
                "fabric.mod.json", """
                        {
                          "schemaVersion": 1,
                          "id": "both_mod",
                          "version": "1.0.0",
                          "name": "Both Mod",
                          "environment": "*",
                          "jars": [{ "file": "META-INF/jars/embedded-lib.jar" }]
                        }
                        """.getBytes(StandardCharsets.UTF_8),
                "META-INF/jars/embedded-lib.jar", nestedLib
        ));
        UniversalModMetadata bothMeta = UniversalModMetadataParser.parseJar(bothJar, "fabric-both.jar", true);
        assertEquals(ModLoaderType.FABRIC, bothMeta.loaderType());
        assertEquals(UniversalModMetadata.Side.BOTH, bothMeta.inferredSide());
        assertEquals(1, bothMeta.embeddedMods().size());
        assertEquals("embedded_lib", bothMeta.embeddedMods().get(0).modId());
    }

    @Test
    void parsesLegacy1710McmodInfoNonStrictJsonArrayAndModListFormats() throws Exception {
        // 1. Top-level array with UTF-8 BOM, raw unescaped newline in description, comment, trailing commas, and ${version} placeholder
        String rawArrayMcmod = "\uFEFF" +
                "// Legacy 1.7.10 Industrial-style descriptor\n" +
                "[\n" +
                "  {\n" +
                "    \"modid\": \"TechCraft1710\",\n" +
                "    \"name\": \"Tech Craft\",\n" +
                "    \"description\": \"Line one of legacy description\n" +
                "Line two with unescaped newline and \\'quote\\'\",\n" +
                "    \"version\": \"${version}\",\n" +
                "    \"requiredMods\": [\"Forge@[10.13.4,)\", \"required-after:CodeChickenCore@1.0.7\",],\n" +
                "    /* trailing comma before closing brace */\n" +
                "  },\n" +
                "]\n";
        byte[] bomBytes = concat(new byte[]{(byte) 0xEF, (byte) 0xBB, (byte) 0xBF},
                rawArrayMcmod.substring(1).getBytes(StandardCharsets.UTF_8));
        String manifest = "Manifest-Version: 1.0\r\nImplementation-Version: 1.7.10-2.4.8\r\n\r\n";

        Path arrayJar = tempDir.resolve("TechCraft-1.7.10.jar");
        writeJar(arrayJar, Map.of(
                "META-INF/MANIFEST.MF", manifest.getBytes(StandardCharsets.UTF_8),
                "mcmod.info", bomBytes
        ));

        UniversalModMetadata arrayMeta = UniversalModMetadataParser.parseJar(arrayJar, "TechCraft-1.7.10.jar");
        assertFalse(arrayMeta.degradedFallback());
        assertEquals(ModLoaderType.FORGE, arrayMeta.loaderType());
        assertEquals("techcraft1710", arrayMeta.modId());
        assertEquals("Tech Craft", arrayMeta.displayName());
        assertEquals("1.7.10-2.4.8", arrayMeta.version());
        assertTrue(arrayMeta.description().contains("Line one of legacy description\nLine two"));
        assertEquals("mcmod.info", arrayMeta.sourceDescriptorPath());
        assertEquals(UniversalModMetadata.Side.UNKNOWN, arrayMeta.inferredSide());
        assertEquals(ModSide.BOTH, arrayMeta.toPackwizSide());
        assertEquals(2, arrayMeta.dependencies().size());
        assertTrue(arrayMeta.dependencies().stream().anyMatch(d -> d.targetModId().equals("forge") && d.type().equals("required")));
        assertTrue(arrayMeta.dependencies().stream().anyMatch(d -> d.targetModId().equals("codechickencore") && d.versionRange().equals("1.0.7")));

        // 2. Top-level object { "modListVersion": 2, "modList": [ ... ] } with serverSideOnly=true and trailing comma
        String modListMcmod = """
                {
                  "modListVersion": 2,
                  "modList": [
                    {
                      "modid": "legacy_srv_tools",
                      "name": "Legacy Server Tools",
                      "version": "1.0.4",
                      "description": "Admin commands
                      for 1.7.10 server",
                      "serverSideOnly": true,
                    },
                  ],
                }
                """;
        Path objJar = tempDir.resolve("LegacyServerTools-1.7.10.jar");
        writeJar(objJar, Map.of("mcmod.info", modListMcmod.getBytes(StandardCharsets.UTF_8)));

        UniversalModMetadata objMeta = UniversalModMetadataParser.parseJar(objJar, "LegacyServerTools-1.7.10.jar");
        assertFalse(objMeta.degradedFallback());
        assertEquals(ModLoaderType.FORGE, objMeta.loaderType());
        assertEquals("legacy_srv_tools", objMeta.modId());
        assertEquals("Legacy Server Tools", objMeta.displayName());
        assertEquals("1.0.4", objMeta.version());
        assertEquals(UniversalModMetadata.Side.SERVER, objMeta.inferredSide());
        assertTrue(objMeta.serverOnlyHint());
        assertEquals("mcmod.info", objMeta.sourceDescriptorPath());
    }

    @Test
    void degradesSafelyToFilenameMetadataOnBrokenDescriptorOrCorruptJar() throws Exception {
        // 1. Severely broken mcmod.info inside a valid ZIP -> degrades cleanly without throwing
        Path brokenMcmodJar = tempDir.resolve("BrokenLegacyMod-1.7.10.jar");
        writeJar(brokenMcmodJar, Map.of(
                "mcmod.info", "{{{ totally not json at all !!!".getBytes(StandardCharsets.UTF_8)
        ));
        UniversalModMetadata degraded1 = UniversalModMetadataParser.parseJar(brokenMcmodJar, "BrokenLegacyMod-1.7.10.jar");
        assertTrue(degraded1.degradedFallback());
        assertEquals("brokenlegacymod-1.7.10", degraded1.modId());
        assertEquals("BrokenLegacyMod-1.7.10.jar", degraded1.displayName());
        assertEquals(ModLoaderType.FORGE, degraded1.loaderType());
        assertEquals("mcmod.info", degraded1.sourceDescriptorPath());
        assertTrue(UniversalModMetadataParser.tryParseDescriptor(brokenMcmodJar, "BrokenLegacyMod-1.7.10.jar", false).isEmpty());

        // 2. Non-ZIP / truncated corrupt .jar file -> degrades cleanly without throwing
        Path corruptJar = tempDir.resolve("Corrupt-File.jar");
        Files.write(corruptJar, "NOT A ZIP ARCHIVE".getBytes(StandardCharsets.UTF_8));
        UniversalModMetadata degraded2 = UniversalModMetadataParser.parseJar(corruptJar, "Corrupt-File.jar");
        assertTrue(degraded2.degradedFallback());
        assertEquals(ModLoaderType.UNKNOWN, degraded2.loaderType());
        assertEquals("corrupt-file", degraded2.modId());
        assertEquals("Corrupt-File.jar", degraded2.displayName());
        assertEquals(UniversalModMetadata.Side.UNKNOWN, degraded2.inferredSide());
    }

    private static void writeJar(Path target, Map<String, byte[]> entries) throws IOException {
        Files.write(target, buildZipBytes(entries));
    }

    private static byte[] buildZipBytes(Map<String, byte[]> entries) throws IOException {
        ByteArrayOutputStream baos = new ByteArrayOutputStream();
        try (ZipOutputStream zos = new ZipOutputStream(baos)) {
            for (Map.Entry<String, byte[]> e : new LinkedHashMap<>(entries).entrySet()) {
                ZipEntry ze = new ZipEntry(e.getKey());
                ze.setTime(0L);
                zos.putNextEntry(ze);
                zos.write(e.getValue());
                zos.closeEntry();
            }
        }
        return baos.toByteArray();
    }

    private static byte[] concat(byte[] a, byte[] b) {
        byte[] out = new byte[a.length + b.length];
        System.arraycopy(a, 0, out, 0, a.length);
        System.arraycopy(b, 0, out, a.length, b.length);
        return out;
    }
}
