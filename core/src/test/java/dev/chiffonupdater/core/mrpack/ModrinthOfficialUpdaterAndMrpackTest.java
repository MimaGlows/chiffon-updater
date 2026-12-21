package dev.chiffonupdater.core.mrpack;

import com.sun.net.httpserver.HttpServer;
import dev.chiffonupdater.core.env.EnvironmentSpec;
import dev.chiffonupdater.core.env.LoaderSpec;
import dev.chiffonupdater.core.json.JsonValue;
import dev.chiffonupdater.core.json.StrictJsonParser;
import dev.chiffonupdater.core.mod.ModLoaderType;
import dev.chiffonupdater.core.modrinth.ModrinthApiClient;
import dev.chiffonupdater.core.modrinth.ModrinthClientConfig;
import dev.chiffonupdater.core.mrpack.MrpackModels.ExportMode;
import dev.chiffonupdater.core.mrpack.MrpackModels.MrpackExportRequest;
import dev.chiffonupdater.core.mrpack.MrpackModels.MrpackExportResult;
import dev.chiffonupdater.core.mrpack.MrpackModels.OfficialUpdaterResolutionException;
import dev.chiffonupdater.core.mrpack.MrpackModels.OfficialUpdaterResolutionException.ErrorCode;
import dev.chiffonupdater.core.mrpack.MrpackModels.OverrideEntry;
import dev.chiffonupdater.core.mrpack.MrpackModels.ResolvedOfficialUpdater;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.io.ByteArrayInputStream;
import java.io.IOException;
import java.io.OutputStream;
import java.net.InetSocketAddress;
import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.OptionalInt;
import java.util.Set;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.zip.ZipEntry;
import java.util.zip.ZipInputStream;
import java.util.zip.ZipOutputStream;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * 100% offline deterministic tests for {@link ChiffonOfficialReleaseSpec},
 * {@link ModrinthOfficialUpdaterResolver} (including mirror fallback and anti-poisoning hard checks),
 * and {@link MrpackBootstrapAssembler}.
 */
class ModrinthOfficialUpdaterAndMrpackTest {
    private static final String TEST_PROJECT_ID = "ChifTest1";
    private static final String VALID_SHA512 = "a".repeat(128);
    private static final String VALID_SHA1 = "b".repeat(40);
    private static final String VALID_SHA512_OLD = "c".repeat(128);
    private static final String VALID_SHA1_OLD = "d".repeat(40);

    @Test
    void officialSpecSupportsExactSixTargetMatrixAndIsNonConfigurable() {
        assertFalse(ChiffonOfficialReleaseSpec.isOfficialProjectIdConfigured(),
                "Pre-release placeholder ID must report unconfigured");
        assertEquals(6, ChiffonOfficialReleaseSpec.supportedTargets().size());

        for (String mc : List.of("1.21.1", "26.1.2", "26.3")) {
            assertTrue(ChiffonOfficialReleaseSpec.isInGameModSupported(mc, ModLoaderType.NEOFORGE));
            assertTrue(ChiffonOfficialReleaseSpec.isInGameModSupported(mc, ModLoaderType.FABRIC));
            assertFalse(ChiffonOfficialReleaseSpec.isInGameModSupported(mc, ModLoaderType.FORGE));
            assertFalse(ChiffonOfficialReleaseSpec.isInGameModSupported(mc, ModLoaderType.VANILLA));
        }
        assertFalse(ChiffonOfficialReleaseSpec.isInGameModSupported("1.20.1", ModLoaderType.FORGE));
        assertFalse(ChiffonOfficialReleaseSpec.isInGameModSupported("1.7.10", ModLoaderType.FORGE));

        // Verify JVM system properties cannot override hardcoded anchor
        String propKey = "chiffon.modrinth.projectId";
        System.setProperty(propKey, "EvilProj99");
        try {
            assertEquals(ChiffonOfficialReleaseSpec.PLACEHOLDER_MODRINTH_PROJECT_ID,
                    ChiffonOfficialReleaseSpec.MODRINTH_PROJECT_ID);
            assertFalse(ChiffonOfficialReleaseSpec.isOfficialProjectIdConfigured());
        } finally {
            System.clearProperty(propKey);
        }
    }

    @Test
    void placeholderProjectIdBlocksImmediatelyWithoutNetworkCallAndUnsupportedEnvBlocksCleanly() throws Exception {
        AtomicInteger hits = new AtomicInteger(0);
        HttpServer mockOfficial = startJsonServer(200, "[]", hits);
        try {
            ModrinthApiClient client = localClient(mockOfficial);
            ModrinthOfficialUpdaterResolver placeholderResolver = new ModrinthOfficialUpdaterResolver(
                    ChiffonOfficialReleaseSpec.PLACEHOLDER_MODRINTH_PROJECT_ID,
                    client, null, Set.of("mod.mcimirror.top"), Clock.systemUTC(), Duration.ofMinutes(5), null
            );

            OfficialUpdaterResolutionException ex = assertThrows(
                    OfficialUpdaterResolutionException.class,
                    () -> placeholderResolver.resolve("1.21.1", ModLoaderType.NEOFORGE, null, null)
            );
            assertEquals(ErrorCode.PROJECT_ID_NOT_CONFIGURED, ex.errorCode());
            assertEquals(0, hits.get(), "Placeholder ID MUST NOT issue any Modrinth HTTP request");

            ModrinthOfficialUpdaterResolver configuredResolver = new ModrinthOfficialUpdaterResolver(
                    TEST_PROJECT_ID, client, null, Set.of("mod.mcimirror.top"), Clock.systemUTC(), Duration.ofMinutes(5), null
            );
            OfficialUpdaterResolutionException envEx = assertThrows(
                    OfficialUpdaterResolutionException.class,
                    () -> configuredResolver.resolve("1.20.1", ModLoaderType.FORGE, null, null)
            );
            assertEquals(ErrorCode.UNSUPPORTED_ENVIRONMENT, envEx.errorCode());
            assertEquals(0, hits.get(), "Unsupported environment MUST NOT issue any Modrinth HTTP request");
        } finally {
            mockOfficial.stop(0);
        }
    }

    @Test
    void selectsLatestReleaseByDatePublishedCachesResultAndSupportsMirrorFallback(@TempDir Path tempDir) throws Exception {
        String versionsJson = """
                [
                  {
                    "id": "verOld01",
                    "project_id": "%s",
                    "name": "Chiffon 0.3.4",
                    "version_number": "0.3.4",
                    "version_type": "release",
                    "date_published": "2026-01-10T10:00:00Z",
                    "game_versions": ["1.21.1"],
                    "loaders": ["fabric"],
                    "dependencies": [],
                    "files": [{
                      "filename": "chiffon-updater-1.21.1-fabric-0.3.4.jar",
                      "url": "https://cdn.modrinth.com/data/%s/versions/verOld01/chiffon-updater-1.21.1-fabric-0.3.4.jar",
                      "size": 2100000,
                      "primary": true,
                      "hashes": {"sha512": "%s", "sha1": "%s"}
                    }]
                  },
                  {
                    "id": "verBeta1",
                    "project_id": "%s",
                    "name": "Chiffon 0.3.6-beta.1",
                    "version_number": "0.3.6-beta.1",
                    "version_type": "beta",
                    "date_published": "2026-06-01T10:00:00Z",
                    "game_versions": ["1.21.1"],
                    "loaders": ["fabric"],
                    "dependencies": [],
                    "files": [{
                      "filename": "chiffon-updater-1.21.1-fabric-0.3.6-beta.1.jar",
                      "url": "https://cdn.modrinth.com/data/%s/versions/verBeta1/chiffon-updater-1.21.1-fabric-0.3.6-beta.1.jar",
                      "size": 2300000,
                      "primary": true,
                      "hashes": {"sha512": "%s", "sha1": "%s"}
                    }]
                  },
                  {
                    "id": "verNew02",
                    "project_id": "%s",
                    "name": "Chiffon 0.3.5",
                    "version_number": "0.3.5",
                    "version_type": "release",
                    "date_published": "2026-05-20T12:00:00Z",
                    "game_versions": ["1.21.1"],
                    "loaders": ["fabric"],
                    "dependencies": [],
                    "files": [{
                      "filename": "chiffon-updater-1.21.1-fabric-0.3.5.jar",
                      "url": "https://mod.mcimirror.top/data/%s/versions/verNew02/chiffon-updater-1.21.1-fabric-0.3.5.jar",
                      "size": 2250000,
                      "primary": true,
                      "hashes": {"sha512": "%s", "sha1": "%s"}
                    }]
                  }
                ]
                """.formatted(
                TEST_PROJECT_ID, TEST_PROJECT_ID, VALID_SHA512_OLD, VALID_SHA1_OLD,
                TEST_PROJECT_ID, TEST_PROJECT_ID, VALID_SHA512, VALID_SHA1,
                TEST_PROJECT_ID, TEST_PROJECT_ID, VALID_SHA512, VALID_SHA1
        );

        AtomicInteger officialHits = new AtomicInteger(0);
        AtomicInteger mirrorHits = new AtomicInteger(0);
        HttpServer failingOfficial = startJsonServer(503, "{\"error\":\"unavailable\"}", officialHits);
        HttpServer healthyMirror = startJsonServer(200, versionsJson, mirrorHits);
        try {
            Path diskCache = tempDir.resolve("official-cache.json");
            Clock fixedClock = Clock.fixed(Instant.parse("2026-06-15T00:00:00Z"), ZoneOffset.UTC);
            ModrinthOfficialUpdaterResolver resolver = new ModrinthOfficialUpdaterResolver(
                    TEST_PROJECT_ID,
                    localClient(failingOfficial),
                    localClient(healthyMirror),
                    Set.of("mod.mcimirror.top"),
                    fixedClock,
                    Duration.ofMinutes(10),
                    diskCache
            );

            ResolvedOfficialUpdater resolved = resolver.resolve("1.21.1", ModLoaderType.FABRIC, null, "mod.mcimirror.top");
            assertEquals("0.3.5", resolved.versionNumber(), "Must pick latest 'release' by date_published (skipping newer beta)");
            assertEquals("verNew02", resolved.versionId());
            assertEquals(VALID_SHA512, resolved.sha512());
            assertEquals(VALID_SHA1, resolved.sha1());
            assertEquals("mirror_api:mod.mcimirror.top", resolved.metadataSource());
            // Mirror response URL MUST be canonicalized so downloads[0] is strictly cdn.modrinth.com
            assertEquals(
                    List.of(
                            "https://cdn.modrinth.com/data/" + TEST_PROJECT_ID + "/versions/verNew02/chiffon-updater-1.21.1-fabric-0.3.5.jar",
                            "https://mod.mcimirror.top/data/" + TEST_PROJECT_ID + "/versions/verNew02/chiffon-updater-1.21.1-fabric-0.3.5.jar"
                    ),
                    resolved.downloads()
            );
            assertEquals(1, officialHits.get());
            assertEquals(1, mirrorHits.get());

            // Second call hits in-memory TTL cache (zero extra HTTP requests)
            ResolvedOfficialUpdater cached = resolver.resolve("1.21.1", ModLoaderType.FABRIC, null, "mod.mcimirror.top");
            assertEquals(resolved.sha512(), cached.sha512());
            assertEquals(1, officialHits.get());
            assertEquals(1, mirrorHits.get());

            // Fresh resolver instance reads validated disk cache without network
            ModrinthOfficialUpdaterResolver diskCachedResolver = new ModrinthOfficialUpdaterResolver(
                    TEST_PROJECT_ID,
                    localClient(failingOfficial),
                    localClient(healthyMirror),
                    Set.of("mod.mcimirror.top"),
                    fixedClock,
                    Duration.ofMinutes(10),
                    diskCache
            );
            ResolvedOfficialUpdater fromDisk = diskCachedResolver.resolve("1.21.1", ModLoaderType.FABRIC, null, "mod.mcimirror.top");
            assertEquals("0.3.5", fromDisk.versionNumber());
            assertEquals("cache", fromDisk.metadataSource());
            assertEquals(1, officialHits.get());
            assertEquals(1, mirrorHits.get());
        } finally {
            failingOfficial.stop(0);
            healthyMirror.stop(0);
        }
    }

    @Test
    void rejectsAllMirrorPoisoningAndMetadataTamperingAttacks() throws Exception {
        List<String> poisonedPayloads = List.of(
                // 1. Third-party malicious host
                singleVersionJson(TEST_PROJECT_ID, "verBad01",
                        "https://evil.example.com/data/" + TEST_PROJECT_ID + "/versions/verBad01/chiffon-updater.jar",
                        VALID_SHA512, VALID_SHA1),
                // 2. Wrong project_id in URL path
                singleVersionJson(TEST_PROJECT_ID, "verBad02",
                        "https://cdn.modrinth.com/data/OtherProj/versions/verBad02/chiffon-updater.jar",
                        VALID_SHA512, VALID_SHA1),
                // 3. Wrong version_id in URL path
                singleVersionJson(TEST_PROJECT_ID, "verBad03",
                        "https://cdn.modrinth.com/data/" + TEST_PROJECT_ID + "/versions/otherVer/chiffon-updater.jar",
                        VALID_SHA512, VALID_SHA1),
                // 4. Case-insensitive encoded path traversal (%2E / %2F)
                singleVersionJson(TEST_PROJECT_ID, "verBad04",
                        "https://cdn.modrinth.com/data/" + TEST_PROJECT_ID + "/versions/verBad04/%2E%2E%2Fevil.jar",
                        VALID_SHA512, VALID_SHA1),
                // 5. Non-HTTPS plaintext URL
                singleVersionJson(TEST_PROJECT_ID, "verBad05",
                        "http://cdn.modrinth.com/data/" + TEST_PROJECT_ID + "/versions/verBad05/chiffon-updater.jar",
                        VALID_SHA512, VALID_SHA1),
                // 6. Missing / malformed SHA-512
                singleVersionJson(TEST_PROJECT_ID, "verBad06",
                        "https://cdn.modrinth.com/data/" + TEST_PROJECT_ID + "/versions/verBad06/chiffon-updater.jar",
                        "not-a-valid-sha512", VALID_SHA1),
                // 7. Missing / malformed SHA-1
                singleVersionJson(TEST_PROJECT_ID, "verBad07",
                        "https://cdn.modrinth.com/data/" + TEST_PROJECT_ID + "/versions/verBad07/chiffon-updater.jar",
                        VALID_SHA512, "1234"),
                // 8. Forged project_id field in version object
                singleVersionJson("ForgedId", "verBad08",
                        "https://cdn.modrinth.com/data/" + TEST_PROJECT_ID + "/versions/verBad08/chiffon-updater.jar",
                        VALID_SHA512, VALID_SHA1)
        );

        for (int i = 0; i < poisonedPayloads.size(); i++) {
            HttpServer server = startJsonServer(200, poisonedPayloads.get(i), new AtomicInteger());
            try {
                ModrinthOfficialUpdaterResolver resolver = new ModrinthOfficialUpdaterResolver(
                        TEST_PROJECT_ID, localClient(server), null, Set.of("mod.mcimirror.top"),
                        Clock.systemUTC(), Duration.ZERO, null
                );
                int idx = i + 1;
                OfficialUpdaterResolutionException ex = assertThrows(
                        OfficialUpdaterResolutionException.class,
                        () -> resolver.resolve("26.3", ModLoaderType.NEOFORGE, null, null),
                        "Poisoning test case #" + idx + " must be rejected"
                );
                assertEquals(ErrorCode.UNTRUSTED_METADATA, ex.errorCode(), "Case #" + idx + " got " + ex.errorCode());
            } finally {
                server.stop(0);
            }
        }
    }

    @Test
    void assemblerBuildsOfficialReferenceWithEmptyOverridesModsAndEnforcesPathDefenses(@TempDir Path tempDir) throws Exception {
        EnvironmentSpec env = EnvironmentSpec.standardized(
                "26.1.2", LoaderSpec.fabric("0.20.1"), OptionalInt.of(25), Optional.empty()
        );
        byte[] dummyConfig = "{\"config_version\":1}".getBytes(StandardCharsets.UTF_8);

        ResolvedOfficialUpdater official = new ResolvedOfficialUpdater(
                TEST_PROJECT_ID, "ver26101", "0.3.5", "release", "2026-05-20T12:00:00Z",
                "26.1.2", ModLoaderType.FABRIC,
                "chiffon-updater-26.1.2-fabric-0.3.5.jar", 2260000L,
                VALID_SHA1, VALID_SHA512,
                List.of("https://cdn.modrinth.com/data/" + TEST_PROJECT_ID + "/versions/ver26101/chiffon-updater-26.1.2-fabric-0.3.5.jar"),
                "official_api"
        );

        // 1. Official mode: files[] populated, overrides/mods/ completely empty, zero security warnings
        MrpackExportResult officialResult = MrpackBootstrapAssembler.assemble(new MrpackExportRequest(
                "Chiffon Demo", "1.2.0", null, env, dummyConfig,
                List.of(OverrideEntry.ofBytes("options.txt", "fov:0.5\n".getBytes(StandardCharsets.UTF_8))),
                ExportMode.MODRINTH_OFFICIAL, official, null
        ));
        assertEquals(ExportMode.MODRINTH_OFFICIAL, officialResult.effectiveMode());
        assertTrue(officialResult.securityWarnings().isEmpty());

        Map<String, byte[]> entries = readZipEntries(officialResult.zipBytes());
        assertTrue(entries.containsKey("modrinth.index.json"));
        assertTrue(entries.containsKey("overrides/config/chiffon-updater.json"));
        assertTrue(entries.containsKey("overrides/options.txt"));
        assertTrue(entries.keySet().stream().noneMatch(k -> k.toLowerCase().startsWith("overrides/mods/")),
                "MODRINTH_OFFICIAL must contain ZERO files under overrides/mods/");

        JsonValue.JsonObject idx = StrictJsonParser.parseObject(entries.get("modrinth.index.json"));
        JsonValue.JsonArray files = (JsonValue.JsonArray) idx.get("files");
        assertEquals(1, files.size());
        JsonValue.JsonObject file0 = (JsonValue.JsonObject) files.get(0);
        assertEquals("mods/chiffon-updater-26.1.2-fabric-0.3.5.jar", ((JsonValue.JsonString) file0.get("path")).value());
        JsonValue.JsonObject hashes = (JsonValue.JsonObject) file0.get("hashes");
        assertEquals(VALID_SHA1, ((JsonValue.JsonString) hashes.get("sha1")).value());
        assertEquals(VALID_SHA512, ((JsonValue.JsonString) hashes.get("sha512")).value());
        JsonValue.JsonObject envObj = (JsonValue.JsonObject) file0.get("env");
        assertEquals("required", ((JsonValue.JsonString) envObj.get("client")).value());
        assertEquals("unsupported", ((JsonValue.JsonString) envObj.get("server")).value());

        // 2. Official mode rejects chiffon-updater* and chiffon_updater* (case-insensitive) via extraOverrides
        for (String badPath : List.of(
                "mods/Chiffon-Updater-26.1.2.jar",
                "mods/chiffon_updater_custom.jar",
                "../modrinth.index.json",
                "modrinth.index.json",
                "config\\evil.txt",
                "/etc/passwd"
        )) {
            assertThrows(IllegalArgumentException.class, () -> MrpackBootstrapAssembler.assemble(new MrpackExportRequest(
                    "Chiffon Demo", "1.2.0", null, env, dummyConfig,
                    List.of(OverrideEntry.ofBytes(badPath, new byte[]{1, 2, 3})),
                    ExportMode.MODRINTH_OFFICIAL, official, null
            )), "Must reject override path: " + badPath);
        }

        // 3. Explicit LOCAL_OVERRIDE mode writes local JAR to overrides/mods/ and returns mandatory security warning
        Path localJar = tempDir.resolve("chiffon-updater-26.1.2-fabric-0.3.5-rc.2.jar");
        createSimpleZip(localJar);
        MrpackExportResult localResult = MrpackBootstrapAssembler.assemble(new MrpackExportRequest(
                "Chiffon Demo", "1.2.0", null, env, dummyConfig,
                List.of(), ExportMode.LOCAL_OVERRIDE, null, localJar
        ));
        assertEquals(ExportMode.LOCAL_OVERRIDE, localResult.effectiveMode());
        assertFalse(localResult.securityWarnings().isEmpty());
        Map<String, byte[]> localEntries = readZipEntries(localResult.zipBytes());
        assertTrue(localEntries.containsKey("overrides/mods/chiffon-updater-26.1.2-fabric-0.3.5-rc.2.jar"));
        JsonValue.JsonObject localIdx = StrictJsonParser.parseObject(localEntries.get("modrinth.index.json"));
        assertTrue(((JsonValue.JsonArray) localIdx.get("files")).isEmpty());
    }

    @Test
    void updaterJarValidationRejectsFakeZipWrongMetadataAndLoaderMismatch(@TempDir Path tempDir) throws Exception {
        Path fakePk = tempDir.resolve("fake-pk.jar");
        Files.write(fakePk, new byte[]{'P', 'K', 3, 4, 0, 0, 0, 0});
        assertThrows(IOException.class,
                () -> MrpackBootstrapAssembler.validateChiffonUpdaterJar(fakePk),
                "A 4-byte PK header with no valid ZIP structure must be rejected");

        Path noMetadata = createJar(tempDir.resolve("no-metadata.jar"), Map.of(
                "META-INF/MANIFEST.MF", "Manifest-Version: 1.0\n".getBytes(StandardCharsets.UTF_8)
        ));
        assertThrows(IllegalArgumentException.class,
                () -> MrpackBootstrapAssembler.validateChiffonUpdaterJar(noMetadata),
                "A JAR without fabric.mod.json or neoforge.mods.toml must be rejected");

        Path wrongFabric = createJar(tempDir.resolve("wrong-fabric.jar"), Map.of(
                "fabric.mod.json", "{\"schemaVersion\":1,\"id\":\"other_mod\"}".getBytes(StandardCharsets.UTF_8)
        ));
        assertThrows(IllegalArgumentException.class,
                () -> MrpackBootstrapAssembler.validateChiffonUpdaterJar(wrongFabric));

        Path wrongNeoForge = createJar(tempDir.resolve("wrong-neoforge.jar"), Map.of(
                "META-INF/neoforge.mods.toml", "[[mods]]\nmodId = \"other_mod\"\n".getBytes(StandardCharsets.UTF_8)
        ));
        assertThrows(IllegalArgumentException.class,
                () -> MrpackBootstrapAssembler.validateChiffonUpdaterJar(wrongNeoForge));

        Path fabricJar = createFabricJar(tempDir.resolve("chiffon-updater-1.21.1-fabric-0.3.5-rc.2.jar"));
        Path neoForgeJar = createNeoForgeJar(tempDir.resolve("chiffon-updater-1.21.1-neoforge-0.3.5-rc.2.jar"));
        assertEquals(ModLoaderType.FABRIC, MrpackBootstrapAssembler.validateChiffonUpdaterJar(fabricJar));
        assertEquals(ModLoaderType.NEOFORGE, MrpackBootstrapAssembler.validateChiffonUpdaterJar(neoForgeJar));

        EnvironmentSpec fabricEnv = EnvironmentSpec.standardized(
                "1.21.1", LoaderSpec.fabric("0.16.0"), OptionalInt.of(21), Optional.empty()
        );
        EnvironmentSpec neoForgeEnv = EnvironmentSpec.standardized(
                "1.21.1", LoaderSpec.neoforge("21.1.264"), OptionalInt.of(21), Optional.empty()
        );
        assertEquals(ModLoaderType.FABRIC,
                MrpackBootstrapAssembler.validateChiffonUpdaterJar(fabricJar, fabricEnv));
        assertEquals(ModLoaderType.NEOFORGE,
                MrpackBootstrapAssembler.validateChiffonUpdaterJar(neoForgeJar, neoForgeEnv));
        assertThrows(IllegalArgumentException.class,
                () -> MrpackBootstrapAssembler.validateChiffonUpdaterJar(fabricJar, neoForgeEnv),
                "Fabric JAR must not match a NeoForge target environment");
        assertThrows(IllegalArgumentException.class,
                () -> MrpackBootstrapAssembler.validateChiffonUpdaterJar(neoForgeJar, fabricEnv),
                "NeoForge JAR must not match a Fabric target environment");
    }

    @Test
    void assemblerRejectsUpdaterFilenameVariantsAndCrossPlatformOverridePaths(@TempDir Path tempDir) throws Exception {
        EnvironmentSpec env = EnvironmentSpec.standardized(
                "1.21.1", LoaderSpec.fabric("0.16.0"), OptionalInt.of(21), Optional.empty()
        );
        byte[] dummyConfig = "{\"config_version\":1}".getBytes(StandardCharsets.UTF_8);
        ResolvedOfficialUpdater official = new ResolvedOfficialUpdater(
                TEST_PROJECT_ID, "ver12101", "0.3.5", "release", "2026-05-20T12:00:00Z",
                "1.21.1", ModLoaderType.FABRIC,
                "chiffon-updater-1.21.1-fabric-0.3.5.jar", 2200000L,
                VALID_SHA1, VALID_SHA512,
                List.of("https://cdn.modrinth.com/data/" + TEST_PROJECT_ID + "/versions/ver12101/chiffon-updater-1.21.1-fabric-0.3.5.jar"),
                "official_api"
        );

        for (String badPath : List.of(
                "mods/chiffon.updater.jar",
                "mods/ChiffonUpdater-0.3.5.jar",
                "mods/sub/chiffon_updater.jar",
                "mods/CON",
                "mods/CON.txt",
                "mods/a:b.txt",
                "mods/foo.",
                "mods/foo "
        )) {
            assertThrows(IllegalArgumentException.class, () -> MrpackBootstrapAssembler.assemble(new MrpackExportRequest(
                    "Chiffon Demo", "1.2.0", null, env, dummyConfig,
                    List.of(OverrideEntry.ofBytes(badPath, new byte[]{1, 2, 3})),
                    ExportMode.MODRINTH_OFFICIAL, official, null
            )), "Must reject dangerous or updater-variant override path: " + badPath);
        }

        Path fabricJar = createFabricJar(tempDir.resolve("chiffon-updater-1.21.1-fabric-0.3.5-rc.2.jar"));
        EnvironmentSpec neoForgeEnv = EnvironmentSpec.standardized(
                "1.21.1", LoaderSpec.neoforge("21.1.264"), OptionalInt.of(21), Optional.empty()
        );
        assertThrows(IllegalArgumentException.class, () -> MrpackBootstrapAssembler.assemble(new MrpackExportRequest(
                "Chiffon Demo", "1.2.0", null, neoForgeEnv, dummyConfig,
                List.of(), ExportMode.LOCAL_OVERRIDE, null, fabricJar
        )), "LOCAL_OVERRIDE must reject a Fabric JAR for a NeoForge target environment");

        Path neoForgeJar = createNeoForgeJar(tempDir.resolve("chiffon-updater-1.21.1-neoforge-0.3.5-rc.2.jar"));
        MrpackExportResult ok = MrpackBootstrapAssembler.assemble(new MrpackExportRequest(
                "Chiffon Demo", "1.2.0", null, neoForgeEnv, dummyConfig,
                List.of(), ExportMode.LOCAL_OVERRIDE, null, neoForgeJar
        ));
        assertEquals(ExportMode.LOCAL_OVERRIDE, ok.effectiveMode());
    }

    @Test
    void builtInMirrorFallbackReportsActualHostInMetadataSource() throws Exception {
        AtomicInteger officialHits = new AtomicInteger(0);
        AtomicInteger mirrorHits = new AtomicInteger(0);
        HttpServer failingOfficial = startJsonServer(503, "{\"error\":\"unavailable\"}", officialHits);
        HttpServer healthyMirror = startJsonServer(200, singleVersionJson(
                TEST_PROJECT_ID, "verMir01",
                "https://cdn.modrinth.com/data/" + TEST_PROJECT_ID
                        + "/versions/verMir01/chiffon-updater-26.3-neoforge-0.3.5.jar",
                VALID_SHA512, VALID_SHA1
        ), mirrorHits);
        try {
            ModrinthOfficialUpdaterResolver resolver = new ModrinthOfficialUpdaterResolver(
                    TEST_PROJECT_ID,
                    localClient(failingOfficial),
                    localClient(healthyMirror),
                    Set.of("mod.mcimirror.top"),
                    Clock.systemUTC(),
                    Duration.ofMinutes(1),
                    null
            );

            ResolvedOfficialUpdater resolved = resolver.resolve("26.3", ModLoaderType.NEOFORGE, null, null);
            assertEquals("mirror_api:mod.mcimirror.top", resolved.metadataSource(),
                    "Built-in mirror fallback must report the actual host, never mirror_api:custom");
            assertEquals(1, officialHits.get());
            assertEquals(1, mirrorHits.get());
        } finally {
            failingOfficial.stop(0);
            healthyMirror.stop(0);
        }
    }

    private static String singleVersionJson(String projectId, String versionId, String url, String sha512, String sha1) {
        return """
                [
                  {
                    "id": "%s",
                    "project_id": "%s",
                    "name": "Chiffon 0.3.5",
                    "version_number": "0.3.5",
                    "version_type": "release",
                    "date_published": "2026-05-20T12:00:00Z",
                    "game_versions": ["26.3"],
                    "loaders": ["neoforge"],
                    "dependencies": [],
                    "files": [{
                      "filename": "chiffon-updater-26.3-neoforge-0.3.5.jar",
                      "url": "%s",
                      "size": 2238000,
                      "primary": true,
                      "hashes": {"sha512": "%s", "sha1": "%s"}
                    }]
                  }
                ]
                """.formatted(versionId, projectId, url, sha512, sha1);
    }

    private static HttpServer startJsonServer(int statusCode, String body, AtomicInteger counter) throws IOException {
        HttpServer server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        server.createContext("/", exchange -> {
            counter.incrementAndGet();
            byte[] bytes = body.getBytes(StandardCharsets.UTF_8);
            exchange.getResponseHeaders().set("Content-Type", "application/json");
            exchange.sendResponseHeaders(statusCode, bytes.length);
            try (OutputStream os = exchange.getResponseBody()) {
                os.write(bytes);
            }
        });
        server.start();
        return server;
    }

    private static ModrinthApiClient localClient(HttpServer server) {
        ModrinthClientConfig cfg = new ModrinthClientConfig(
                URI.create("http://127.0.0.1:" + server.getAddress().getPort()),
                ModrinthClientConfig.DEFAULT_CDN_HOST,
                null,
                ModrinthClientConfig.DEFAULT_MIRROR_API_PREFIX,
                false,
                ModrinthClientConfig.DEFAULT_USER_AGENT,
                Duration.ofSeconds(3),
                Duration.ofSeconds(3),
                0,
                0L,
                true,
                null
        );
        return new ModrinthApiClient(cfg);
    }

    private static void createSimpleZip(Path jarPath) throws IOException {
        try (ZipOutputStream zos = new ZipOutputStream(Files.newOutputStream(jarPath))) {
            zos.putNextEntry(new ZipEntry("fabric.mod.json"));
            zos.write("{\"schemaVersion\":1,\"id\":\"chiffon_updater\",\"version\":\"0.3.5-rc.2\"}".getBytes(StandardCharsets.UTF_8));
            zos.closeEntry();
        }
    }

    private static Path createJar(Path jarPath, Map<String, byte[]> entries) throws IOException {
        try (ZipOutputStream zos = new ZipOutputStream(Files.newOutputStream(jarPath))) {
            for (Map.Entry<String, byte[]> entry : entries.entrySet()) {
                zos.putNextEntry(new ZipEntry(entry.getKey()));
                zos.write(entry.getValue());
                zos.closeEntry();
            }
        }
        return jarPath;
    }

    private static Path createFabricJar(Path jarPath) throws IOException {
        return createJar(jarPath, Map.of(
                "fabric.mod.json",
                "{\"schemaVersion\":1,\"id\":\"chiffon_updater\",\"version\":\"0.3.5-rc.2\"}".getBytes(StandardCharsets.UTF_8)
        ));
    }

    private static Path createNeoForgeJar(Path jarPath) throws IOException {
        return createJar(jarPath, Map.of(
                "META-INF/neoforge.mods.toml",
                "modLoader = \"javafml\"\nloaderVersion = \"[4,)\"\n[[mods]]\nmodId = \"chiffon_updater\"\n".getBytes(StandardCharsets.UTF_8)
        ));
    }

    private static Map<String, byte[]> readZipEntries(byte[] zipBytes) throws IOException {
        Map<String, byte[]> out = new LinkedHashMap<>();
        try (ZipInputStream zis = new ZipInputStream(new ByteArrayInputStream(zipBytes))) {
            ZipEntry ze;
            while ((ze = zis.getNextEntry()) != null) {
                out.put(ze.getName(), zis.readAllBytes());
            }
        }
        return out;
    }
}
