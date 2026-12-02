package dev.chiffonupdater.core;

import com.sun.net.httpserver.HttpServer;
import dev.chiffonupdater.core.config.ThemeConfig;
import dev.chiffonupdater.core.config.UpdaterConfig;
import dev.chiffonupdater.core.config.UserPreferences;
import dev.chiffonupdater.core.config.UserPreferencesStore;
import dev.chiffonupdater.core.config.VerifyConfig;
import dev.chiffonupdater.core.crypto.Ed25519Keys;
import dev.chiffonupdater.core.crypto.Ed25519Signer;
import dev.chiffonupdater.core.crypto.HashAlgorithm;
import dev.chiffonupdater.core.crypto.HashUtil;
import dev.chiffonupdater.core.crypto.TrustedKey;
import dev.chiffonupdater.core.download.DownloadConfig;
import dev.chiffonupdater.core.download.DownloadEngine;
import dev.chiffonupdater.core.ffmpeg.RuntimePlatform;
import dev.chiffonupdater.core.manifest.ApplyMode;
import dev.chiffonupdater.core.manifest.OptionalGroupSpec;
import dev.chiffonupdater.core.manifest.SignatureChainVerifier;
import dev.chiffonupdater.core.manifest.VerifiedIndexToml;
import dev.chiffonupdater.core.manifest.VerifiedPackToml;
import dev.chiffonupdater.core.manifest.VerifiedRelease;
import dev.chiffonupdater.core.manifest.VerifiedSignatureChain;
import dev.chiffonupdater.core.migration.LegacyModDetector;
import dev.chiffonupdater.core.options.OptionalGroupResolver;
import dev.chiffonupdater.core.packwiz.PackFileSpec;
import dev.chiffonupdater.core.security.PathSafetyPolicy;
import dev.chiffonupdater.core.state.LocalIntegrityChecker;
import dev.chiffonupdater.core.state.LocalState;
import dev.chiffonupdater.core.state.StateLoadResult;
import dev.chiffonupdater.core.state.StateStore;
import dev.chiffonupdater.core.tx.SyncEngine;
import dev.chiffonupdater.core.tx.SyncResult;
import dev.chiffonupdater.core.tx.TransactionCommitter;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.io.IOException;
import java.net.InetSocketAddress;
import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.KeyPair;
import java.time.Duration;
import java.time.Instant;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.concurrent.Executors;
import java.util.concurrent.atomic.AtomicInteger;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * Stage 11 core tests covering:
 * <ol>
 *   <li>Optional group filtering via {@code config/chiffon-updater-user.json} ({@code optional_group_selections}):
 *       unchecked skips download, checked -> unchecked safely removes managed files without touching player files,
 *       newly added group triggers undecided selection prompt flag.</li>
 *   <li>First-takeover same-hash local file zero re-download when {@code .chiffon-state.json} is absent.</li>
 *   <li>First-takeover {@link LegacyModDetector} identification &amp; strict exemptions (self JAR,
 *       {@code mods/mcef-libraries/}, non-.jar files, manifest mods) and non-retrigger when state exists.</li>
 * </ol>
 */
class Stage11OptionalGroupsAndMigrationTest {
    private HttpServer server;
    private URI baseUri;

    @TempDir
    Path tempDir;

    @BeforeEach
    void setUp() throws IOException {
        server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        server.setExecutor(Executors.newFixedThreadPool(4));
        server.start();
        baseUri = URI.create("http://127.0.0.1:" + server.getAddress().getPort());
    }

    @AfterEach
    void tearDown() {
        if (server != null) {
            server.stop(0);
        }
    }

    @Test
    void optionalGroupsSkipUncheckedCleanPreviouslyEnabledAndDetectNewGroups() throws Exception {
        Path instanceRoot = tempDir.resolve("opt-instance");
        Files.createDirectories(instanceRoot.resolve("shaderpacks"));

        // Player manually placed a custom shader that is NOT managed by the modpack
        Path playerManualShader = instanceRoot.resolve("shaderpacks/MyPersonalShader.zip");
        byte[] manualBytes = "PLAYER-OWN-SHADER".getBytes(StandardCharsets.UTF_8);
        Files.write(playerManualShader, manualBytes);

        byte[] coreBytes = "CORE-REQUIRED-MOD".getBytes(StandardCharsets.UTF_8);
        byte[] shaderBytes = "MANAGED-BSL-SHADER".getBytes(StandardCharsets.UTF_8);
        byte[] hdBytes = "MANAGED-HD-RESOURCEPACK".getBytes(StandardCharsets.UTF_8);
        String coreSha = HashUtil.sha256Hex(coreBytes);
        String shaderSha = HashUtil.sha256Hex(shaderBytes);
        String hdSha = HashUtil.sha256Hex(hdBytes);

        AtomicInteger shaderDownloads = new AtomicInteger();
        AtomicInteger hdDownloads = new AtomicInteger();
        serveFile("/pack/files/" + coreSha.substring(0, 16) + "/core.jar", coreBytes, new AtomicInteger());
        serveFile("/pack/files/" + shaderSha.substring(0, 16) + "/BSL.zip", shaderBytes, shaderDownloads);
        serveFile("/pack/files/" + hdSha.substring(0, 16) + "/HD-Pack.zip", hdBytes, hdDownloads);

        String indexToml = """
                hash-format = "sha256"

                [[files]]
                file = "files/%s/core.jar"
                alias = "mods/core.jar"
                hash = "%s"
                size = %d

                [[files]]
                file = "files/%s/BSL.zip"
                alias = "shaderpacks/BSL.zip"
                hash = "%s"
                size = %d
                group = "shaders"

                [[files]]
                file = "files/%s/HD-Pack.zip"
                alias = "resourcepacks/HD-Pack.zip"
                hash = "%s"
                size = %d
                group = "hd_resourcepacks"
                """.formatted(
                coreSha.substring(0, 16), coreSha, coreBytes.length,
                shaderSha.substring(0, 16), shaderSha, shaderBytes.length,
                hdSha.substring(0, 16), hdSha, hdBytes.length
        );

        String optionalGroupsJson = """
                [
                  {
                    "id": "shaders",
                    "name": { "zh_cn": "光影包", "en_us": "Shaders" },
                    "description": { "zh_cn": "精选光影", "en_us": "Curated shaders" },
                    "default_enabled": false,
                    "file_count": 1,
                    "total_bytes": %d,
                    "apply_mode": "reload_resources"
                  },
                  {
                    "id": "hd_resourcepacks",
                    "name": { "zh_cn": "高清资源包", "en_us": "HD Resources" },
                    "default_enabled": true,
                    "file_count": 1,
                    "total_bytes": %d,
                    "apply_mode": "reload_resources"
                  }
                ]
                """.formatted(shaderBytes.length, hdBytes.length);

        KeyPair keyA = Ed25519Keys.generateKeyPair();
        VerifiedSignatureChain chain = buildSignedChain(keyA, "1.0.0", indexToml, optionalGroupsJson);
        UpdaterConfig config = buildConfig(keyA);

        List<OptionalGroupSpec> specs = chain.release().manifest().optionalGroups();
        assertEquals(2, specs.size());
        // Before user decides, BOTH groups are undecided
        assertTrue(OptionalGroupResolver.hasUndecidedGroups(specs, Map.of()));
        assertEquals(2, OptionalGroupResolver.findUndecidedGroups(specs, Map.of()).size());

        // Step 1: Player selects shaders=true, hd_resourcepacks=false -> save to config/chiffon-updater-user.json
        UserPreferences prefs1 = UserPreferences.defaults().withOptionalGroupSelections(Map.of(
                "shaders", true,
                "hd_resourcepacks", false
        ));
        UserPreferencesStore.save(instanceRoot, prefs1);
        UserPreferences reloaded1 = UserPreferencesStore.load(instanceRoot).preferences();
        assertEquals(Map.of("shaders", true, "hd_resourcepacks", false), reloaded1.optionalGroupSelections());
        assertFalse(OptionalGroupResolver.hasUndecidedGroups(specs, reloaded1.optionalGroupSelections()));

        DownloadConfig dlCfg = new DownloadConfig(2, 1024 * 1024, 1, Duration.ofSeconds(5), Duration.ofSeconds(5), Duration.ofMillis(10), 2);
        try (DownloadEngine dl = new DownloadEngine(dlCfg, URI::create)) {
            SyncEngine syncEngine = new SyncEngine(dl, new PathSafetyPolicy(), new LocalIntegrityChecker(),
                    new TransactionCommitter(), RuntimePlatform.LINUX_X64);

            SyncResult r1 = syncEngine.sync(instanceRoot, config, chain, new SyncEngine.SyncOptions(false, false, true), null);
            assertEquals(SyncResult.Status.COMMITTED_IN_PROCESS, r1.status());
            assertEquals(1, shaderDownloads.get(), "Checked group 'shaders' must be downloaded");
            assertEquals(0, hdDownloads.get(), "Unchecked group 'hd_resourcepacks' MUST be skipped (0 downloads)");
            assertTrue(Files.exists(instanceRoot.resolve("mods/core.jar")));
            assertTrue(Files.exists(instanceRoot.resolve("shaderpacks/BSL.zip")));
            assertFalse(Files.exists(instanceRoot.resolve("resourcepacks/HD-Pack.zip")));
            assertTrue(Files.exists(playerManualShader), "Player manual shader must remain untouched");

            // Step 2: Player later unchecks shaders (shaders=false) -> old managed shader auto-cleaned, manual shader preserved!
            UserPreferencesStore.save(instanceRoot, reloaded1.withOptionalGroupSelections(Map.of(
                    "shaders", false,
                    "hd_resourcepacks", false
            )));
            SyncResult r2 = syncEngine.sync(instanceRoot, config, chain, new SyncEngine.SyncOptions(false, false, true), null);
            assertEquals(SyncResult.Status.COMMITTED_IN_PROCESS, r2.status());
            assertEquals(ApplyMode.RELOAD_RESOURCES, r2.applyMode());
            assertFalse(Files.exists(instanceRoot.resolve("shaderpacks/BSL.zip")), "Unchecked previously managed shader must be removed");
            assertTrue(Files.exists(playerManualShader), "Player manually-added shader MUST NOT be deleted");
            assertArrayEquals(manualBytes, Files.readAllBytes(playerManualShader));
            assertFalse(StateStore.load(instanceRoot).state().managedFiles().containsKey("shaderpacks/BSL.zip"));
        }

        // Step 3: Maintainer adds a brand-new optional group ("music_pack") -> triggers undecided prompt flag!
        List<OptionalGroupSpec> updatedSpecs = List.of(
                specs.get(0),
                specs.get(1),
                new OptionalGroupSpec("music_pack", Map.of("zh_cn", "音乐包", "en_us", "Music Pack"), Map.of(), false, 1, 1024L, ApplyMode.RELOAD_RESOURCES)
        );
        Map<String, Boolean> existingDecisions = UserPreferencesStore.load(instanceRoot).preferences().optionalGroupSelections();
        assertTrue(OptionalGroupResolver.hasUndecidedGroups(updatedSpecs, existingDecisions));
        List<OptionalGroupSpec> undecided = OptionalGroupResolver.findUndecidedGroups(updatedSpecs, existingDecisions);
        assertEquals(1, undecided.size());
        assertEquals("music_pack", undecided.get(0).id());
    }

    @Test
    void firstTakeoverWithoutStateReusesSameHashFilesWithZeroRedownloads() throws Exception {
        Path instanceRoot = tempDir.resolve("legacy-same-hash");
        Files.createDirectories(instanceRoot.resolve("mods"));
        Files.createDirectories(instanceRoot.resolve("config"));

        // Pre-populate legacy player's folder with identical files and NO .chiffon-state.json
        byte[] modBytes = "IDENTICAL-MOD-BYTES-V5".getBytes(StandardCharsets.UTF_8);
        byte[] cfgBytes = "enable = true\n".getBytes(StandardCharsets.UTF_8);
        Files.write(instanceRoot.resolve("mods/create.jar"), modBytes);
        Files.write(instanceRoot.resolve("config/create-common.toml"), cfgBytes);
        assertFalse(Files.exists(StateStore.stateFilePath(instanceRoot)));

        String modSha = HashUtil.sha256Hex(modBytes);
        String cfgSha = HashUtil.sha256Hex(cfgBytes);
        AtomicInteger httpHits = new AtomicInteger();
        serveFile("/pack/files/" + modSha.substring(0, 16) + "/create.jar", modBytes, httpHits);
        serveFile("/pack/files/" + cfgSha.substring(0, 16) + "/create-common.toml", cfgBytes, httpHits);

        String indexToml = """
                hash-format = "sha256"

                [[files]]
                file = "files/%s/create.jar"
                alias = "mods/create.jar"
                hash = "%s"
                size = %d

                [[files]]
                file = "files/%s/create-common.toml"
                alias = "config/create-common.toml"
                hash = "%s"
                size = %d
                """.formatted(
                modSha.substring(0, 16), modSha, modBytes.length,
                cfgSha.substring(0, 16), cfgSha, cfgBytes.length
        );

        KeyPair keyA = Ed25519Keys.generateKeyPair();
        VerifiedSignatureChain chain = buildSignedChain(keyA, "5.4.0", indexToml, null);
        UpdaterConfig config = buildConfig(keyA);

        DownloadConfig dlCfg = new DownloadConfig(2, 1024 * 1024, 1, Duration.ofSeconds(5), Duration.ofSeconds(5), Duration.ofMillis(10), 2);
        try (DownloadEngine dl = new DownloadEngine(dlCfg, URI::create)) {
            SyncEngine syncEngine = new SyncEngine(dl, new PathSafetyPolicy(), new LocalIntegrityChecker(),
                    new TransactionCommitter(), RuntimePlatform.LINUX_X64);
            SyncResult res = syncEngine.sync(instanceRoot, config, chain, new SyncEngine.SyncOptions(false, false, true), null);

            assertEquals(SyncResult.Status.UP_TO_DATE, res.status());
            assertEquals(0, httpHits.get(), "Same-hash local files MUST NOT be re-downloaded on first takeover");
            assertEquals(2, res.changeSummary().upToDateCount());
            assertEquals(0, res.changeSummary().addedCount());
            assertEquals(0, res.changeSummary().updatedCount());

            // .chiffon-state.json MUST now track both files as managed
            StateLoadResult afterLoad = StateStore.load(instanceRoot);
            assertEquals(StateLoadResult.Status.LOADED, afterLoad.status());
            assertEquals("5.4.0", afterLoad.state().installedVersion());
            assertTrue(afterLoad.state().managedFiles().containsKey("mods/create.jar"));
            assertTrue(afterLoad.state().managedFiles().containsKey("config/create-common.toml"));
        }
    }

    @Test
    void legacyModDetectorIdentifiesUnmanagedJarsExemptsSelfAndDirsAndSkipsWhenStateExists() throws Exception {
        Path instanceRoot = tempDir.resolve("legacy-detector");
        Path modsDir = instanceRoot.resolve("mods");
        Files.createDirectories(modsDir);
        Files.createDirectories(modsDir.resolve("mcef-libraries"));
        Files.createDirectories(modsDir.resolve("mcef-cache"));
        Files.createDirectories(instanceRoot.resolve("saves/MyWorld"));
        Files.createDirectories(instanceRoot.resolve("screenshots"));

        // Protected & excluded items
        Path manifestMod = modsDir.resolve("create-6.0.jar");
        Path selfUpdaterJar = modsDir.resolve("chiffon-updater-custom-renamed.jar");
        Path nonJarFile = modsDir.resolve("readme.txt");
        Path disabledMod = modsDir.resolve("old-mod.jar.disabled");
        Path mcefInnerJar = modsDir.resolve("mcef-libraries/inner.jar");
        Files.writeString(manifestMod, "MANIFEST-MOD");
        Files.writeString(selfUpdaterJar, "SELF-UPDATER-JAR");
        Files.writeString(nonJarFile, "notes");
        Files.writeString(disabledMod, "disabled");
        Files.writeString(mcefInnerJar, "mcef-internal");
        Files.writeString(instanceRoot.resolve("options.txt"), "fov:70");
        Files.writeString(instanceRoot.resolve("saves/MyWorld/level.dat"), "world-data");

        // Unmanaged legacy JARs that MUST be detected
        Path oldModA = modsDir.resolve("old-conflict-a-1.0.jar");
        Path oldModB = modsDir.resolve("old-conflict-b-2.0.jar");
        Files.writeString(oldModA, "OLD-A");
        Files.writeString(oldModB, "OLD-B");

        List<PackFileSpec> targetManifest = List.of(
                new PackFileSpec(
                        "mods/create-6.0.jar",
                        URI.create("https://cdn.example.com/files/aaa/create-6.0.jar"),
                        List.of(),
                        HashAlgorithm.SHA256,
                        "a".repeat(64),
                        false,
                        false,
                        null,
                        12L
                )
        );

        // 1. Missing .chiffon-state.json -> triggers first-takeover detection
        StateLoadResult missingState = StateStore.load(instanceRoot);
        assertEquals(StateLoadResult.Status.MISSING, missingState.status());

        Instant fixedTs = Instant.parse("2026-12-01T08:30:00Z");
        LegacyModDetector.DetectionResult result = LegacyModDetector.detect(
                instanceRoot,
                missingState,
                targetManifest,
                selfUpdaterJar,
                fixedTs
        );
        assertFalse(result.isEmpty());
        assertEquals(List.of("mods/old-conflict-a-1.0.jar", "mods/old-conflict-b-2.0.jar"), result.legacyUnmanagedMods());
        assertEquals(2, result.backupMoves().size());
        assertTrue(result.backupMoves().get(0).targetRelativePath().startsWith("mods-backup-pre-chiffon/"));
        assertTrue(result.backupMoves().get(0).targetRelativePath().endsWith("/old-conflict-a-1.0.jar"));

        // 2. Once .chiffon-state.json exists -> MUST NOT re-trigger first-takeover migration!
        StateStore.save(instanceRoot, new LocalState(
                LocalState.CURRENT_SCHEMA_VERSION,
                "5.4.0",
                "linux-x64",
                "b".repeat(64),
                "key-1",
                Map.of(),
                Optional.empty(),
                Optional.empty()
        ));
        StateLoadResult existingState = StateStore.load(instanceRoot);
        assertEquals(StateLoadResult.Status.LOADED, existingState.status());

        LegacyModDetector.DetectionResult secondRun = LegacyModDetector.detect(
                instanceRoot,
                existingState,
                targetManifest,
                selfUpdaterJar,
                fixedTs
        );
        assertTrue(secondRun.isEmpty(), "Must NOT trigger first-takeover detection when .chiffon-state.json already exists");
    }

    private void serveFile(String path, byte[] bytes, AtomicInteger counter) {
        server.createContext(path, ex -> {
            counter.incrementAndGet();
            ex.sendResponseHeaders(200, bytes.length);
            ex.getResponseBody().write(bytes);
            ex.close();
        });
    }

    private UpdaterConfig buildConfig(KeyPair keyA) {
        return new UpdaterConfig(
                1, "Stage11Pack", baseUri.resolve("/pack/release.json"),
                List.of(TrustedKey.of("maintainer-1", keyA.getPublic())),
                List.of("127.0.0.1"), List.of(), 2, false,
                ThemeConfig.DEFAULT, false, "stable", VerifyConfig.DISABLED
        );
    }

    private VerifiedSignatureChain buildSignedChain(
            KeyPair keyA,
            String version,
            String indexTomlText,
            String optionalGroupsJsonOrNull
    ) {
        byte[] indexBytes = indexTomlText.getBytes(StandardCharsets.UTF_8);
        String indexSha = HashUtil.sha256Hex(indexBytes);
        String packTomlText = """
                name = "Stage11Pack"
                version = "%s"

                [index]
                file = "index.toml"
                hash-format = "sha256"
                hash = "%s"
                """.formatted(version, indexSha);
        byte[] packBytes = packTomlText.getBytes(StandardCharsets.UTF_8);
        String packSha = HashUtil.sha256Hex(packBytes);

        String optField = optionalGroupsJsonOrNull != null
                ? ",\n  \"optional_groups\": " + optionalGroupsJsonOrNull
                : "";
        String releaseJson = """
                {
                  "schema_version": 1,
                  "version": "%s",
                  "channel": "stable",
                  "published": "2026-12-01T12:00:00+08:00",
                  "key_id": "maintainer-1",
                  "pack": { "url": "%s/pack/pack.toml", "sha256": "%s" }%s
                }
                """.formatted(version, baseUri, packSha, optField);
        byte[] releaseBytes = releaseJson.getBytes(StandardCharsets.UTF_8);
        String releaseSig = Ed25519Signer.signBase64(releaseBytes, keyA.getPrivate());

        UpdaterConfig config = buildConfig(keyA);
        SignatureChainVerifier verifier = new SignatureChainVerifier();
        VerifiedRelease vr = verifier.verifyRelease(releaseBytes, releaseSig, config.trustedKeyRing(), URI::create, "stable");
        VerifiedPackToml vp = verifier.verifyPackToml(vr, packBytes);
        VerifiedIndexToml vi = verifier.verifyIndexToml(vp, indexBytes);
        return new VerifiedSignatureChain(vr, vp, vi);
    }
}
