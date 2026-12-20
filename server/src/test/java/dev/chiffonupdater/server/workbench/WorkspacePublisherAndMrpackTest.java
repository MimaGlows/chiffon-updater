package dev.chiffonupdater.server.workbench;

import dev.chiffonupdater.core.config.UpdaterConfig;
import dev.chiffonupdater.core.config.UpdaterConfigLoader;
import dev.chiffonupdater.core.crypto.Ed25519Keys;
import dev.chiffonupdater.core.crypto.Ed25519Verifier;
import dev.chiffonupdater.core.crypto.EncryptedKeyStore;
import dev.chiffonupdater.core.crypto.HashUtil;
import dev.chiffonupdater.core.crypto.TrustedKey;
import dev.chiffonupdater.core.handshake.HandshakePayload;
import dev.chiffonupdater.core.handshake.HandshakeVerifier;
import dev.chiffonupdater.core.json.JsonValue;
import dev.chiffonupdater.core.json.StrictJsonParser;
import dev.chiffonupdater.core.manifest.ApplyMode;
import dev.chiffonupdater.core.mrpack.MrpackModels;
import dev.chiffonupdater.core.manifest.PackTomlIndexInfo;
import dev.chiffonupdater.core.manifest.PackTomlParser;
import dev.chiffonupdater.core.packwiz.IndexFileEntry;
import dev.chiffonupdater.core.packwiz.IndexToml;
import dev.chiffonupdater.core.packwiz.IndexTomlParser;
import dev.chiffonupdater.core.packwiz.ModSide;
import dev.chiffonupdater.core.security.PathSafetyPolicy;
import dev.chiffonupdater.server.HandshakeServer;
import dev.chiffonupdater.server.ServerConfig;
import dev.chiffonupdater.server.ServerMain;
import dev.chiffonupdater.server.ServerMode;
import dev.chiffonupdater.server.cdn.CdnSignerConfig;
import dev.chiffonupdater.server.cdn.CdnSignerFactory;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.PrintStream;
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
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.zip.ZipEntry;
import java.util.zip.ZipInputStream;
import java.util.zip.ZipOutputStream;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * End-to-end offline tests for {@link WorkspacePublisher}, {@link MrpackBootstrapExporter},
 * {@link ProductionDeployKitGenerator}, {@code ServerMain init}, and standalone cold-start recovery.
 */
class WorkspacePublisherAndMrpackTest {
    private final HttpClient http = HttpClient.newBuilder()
            .connectTimeout(Duration.ofSeconds(5))
            .followRedirects(HttpClient.Redirect.NEVER)
            .build();

    @TempDir
    Path tempDir;

    @Test
    void standaloneEndToEndPublishVerifyHandshakeMrpackExportAndColdStartRecovery() throws Exception {
        Path dataDir = tempDir.resolve("standalone-data");
        Path staticDir = tempDir.resolve("standalone-static");
        Path keyAStore = dataDir.resolve("key-a.enc.json");
        Path updaterModJar = tempDir.resolve("chiffon-updater-0.2.0.jar");
        createSimpleZip(updaterModJar, "META-INF/neoforge.mods.toml", "modLoader=\"javafml\"\nloaderVersion=\"[4,)\"\n[[mods]]\nmodId=\"chiffon_updater\"\nversion=\"0.2.0\"\n");

        char[] password = "StrongPublishPass123!".toCharArray();
        EncryptedKeyStore.KeyStoreMetadata keyAMeta = EncryptedKeyStore.generateAndSave(
                keyAStore, "standalone-1", password, EncryptedKeyStore.MIN_PBKDF2_ITERATIONS
        );

        // Start standalone server with HTTP publicBaseUrl (testing SignedHttpOrigin Step 5 self-check!)
        ServerConfig cfg = ServerConfig.builder(dataDir, List.of(keyAMeta.toTrustedKey()))
                .mode(ServerMode.STANDALONE)
                .bindHost("127.0.0.1")
                .port(0)
                .staticPackDir(staticDir)
                .publicBaseUrl(URI.create("http://frp-test.example:23456"))
                .keyAStorePath(keyAStore)
                .updaterModJarPath(updaterModJar)
                .emitPreviousRelease(true)
                .build();

        try (HandshakeServer server = new HandshakeServer(cfg, CdnSignerFactory.create(CdnSignerConfig.none()),
                Clock.systemUTC(), new PrintStream(new ByteArrayOutputStream(), true, StandardCharsets.UTF_8))) {
            server.start();

            // Unlock Key A
            server.unlockStandaloneKeyA(password);
            WorkspaceStore store = server.workspaceStore();

            // Prepare a local client instance with mod, configs, options.txt, shaderpack, and dense tacz/ (205 files)
            Path mcDir = tempDir.resolve("mc-client");
            Files.createDirectories(mcDir.resolve("mods"));
            Files.createDirectories(mcDir.resolve("config"));
            Files.createDirectories(mcDir.resolve("shaderpacks"));
            Files.createDirectories(mcDir.resolve("tacz/pack1"));
            createSimpleZip(mcDir.resolve("mods/demo-mod.jar"), "META-INF/neoforge.mods.toml",
                    "[[mods]]\nmodId=\"demomod\"\nversion=\"1.0.0\"\ndisplayName=\"Demo Mod\"\n");
            Files.writeString(mcDir.resolve("config/demomod-common.toml"), "enabled = true\n", StandardCharsets.UTF_8);
            Files.writeString(mcDir.resolve("config/forced-server.toml"), "strict = true\n", StandardCharsets.UTF_8);
            Files.writeString(mcDir.resolve("options.txt"), "fov:0.5\n", StandardCharsets.UTF_8);
            createSimpleZip(mcDir.resolve("shaderpacks/nice-shader.zip"), "shaders/gbuffers.fsh", "// shader");
            for (int i = 0; i < 205; i++) {
                Files.writeString(mcDir.resolve("tacz/pack1/f_" + i + ".json"), "{\"i\":" + i + "}", StandardCharsets.UTF_8);
            }

            // Commit scan into workspace
            LocalInstanceScanner scanner = new LocalInstanceScanner(null);
            scanner.commitScan(store, new LocalInstanceScanner.CommitSelection(
                    mcDir, null, null, null, null, Map.of("tacz", true), List.of(), false
            ));

            // Add Modrinth mod, optional group, un-ignore options.txt (with asset), and agreement
            store.createOptionalGroup(new WorkspaceModels.WorkspaceOptionalGroup(
                    "opt-shaders", Map.of("zh_cn", "可选光影", "en_us", "Optional Shaders"),
                    Map.of("zh_cn", "高画质光影"), false, ApplyMode.RELOAD_RESOURCES, List.of(), List.of()
            ));
            store.addLocalExtraItemFromFile(mcDir.resolve("shaderpacks/nice-shader.zip"), "nice-shader.zip",
                    WorkspaceModels.ExtraItemCategory.SHADERPACK, "opt-shaders");
            store.addModrinthMod("sodium", "Sodium", "0.6.13", "sodium-0.6.13.jar", ModSide.CLIENT,
                    "a".repeat(128), 102400L, null,
                    new WorkspaceModels.ModrinthRef("AANobbMI", "v1", "sodium", "https://cdn.modrinth.com/data/AANobbMI/v1/sodium-0.6.13.jar"));

            // Un-ignore options.txt & copy its asset so .mrpack overrides receives it while index-client excludes it (P0-5)
            store.unignorePath("options.txt");
            Path optAsset = store.resolveAssetPath("configs/options.txt");
            Files.createDirectories(optAsset.getParent());
            Files.copy(mcDir.resolve("options.txt"), optAsset);
            store.update(ws -> {
                List<WorkspaceModels.WorkspaceConfigEntry> nextCfgs = ws.configs().stream().map(c -> {
                    if (c.relativePath().equals("options.txt")) {
                        return new WorkspaceModels.WorkspaceConfigEntry(
                                "options.txt", WorkspaceModels.ConfigSyncStrategy.PRESERVE, null,
                                false, true, "mrpack_override", "configs/options.txt", "0".repeat(64), 8L
                        );
                    }
                    if (c.relativePath().equals("config/forced-server.toml")) {
                        return c.withStrategy(WorkspaceModels.ConfigSyncStrategy.OVERWRITE);
                    }
                    return c;
                }).toList();
                WorkspaceModels.WorkspaceBranding nextBranding = new WorkspaceModels.WorkspaceBranding(
                        "#5B9BD5", null, null, WorkspaceModels.BackgroundMode.SLIDESHOW,
                        List.of(), 8, 600, new JsonValue.JsonObject(Map.of()),
                        "local_html", null, null, true, 30, new JsonValue.JsonObject(Map.of()),
                        new WorkspaceModels.WorkspaceAgreement(true, "1.0", Map.of("zh_cn", "服务条款"), "欢迎游玩", "Welcome", "不收集隐私", "No telemetry")
                );
                return new WorkspaceModels.WorkspaceState(
                        ws.schemaVersion(), ws.updatedAt(),
                        new WorkspaceModels.WorkspaceSetup("http://frp-test.example:23456", true, null, false, null),
                        new WorkspaceModels.PackMetadata("TestPack", "test-pack", "1.0.0", "stable", "1.21.1", "21.1.264", "Admin",
                                Map.of("zh_cn", "首个版本"), Map.of("zh_cn", "- 初版发布")),
                        ws.mods(), nextCfgs, ws.optionalGroups(), ws.extraItems(),
                        ws.denseDirectories(), ws.ignores(), nextBranding
                );
            });

            // 1. Publish v1.0.0 synchronously
            WorkspacePublisher.PublishJobSnapshot job1 = server.workspacePublisher()
                    .publishSync(new WorkspacePublisher.PublishRequest("1.0.0", null, null));
            assertEquals(WorkspacePublisher.JobState.SUCCEEDED, job1.state(),
                    "Expected SUCCEEDED, got error: " + job1.errorCode() + " / " + job1.errorMessage());
            assertEquals("1.0.0", job1.version());
            assertNotNull(job1.releaseSha256());
            assertTrue(job1.bootstrapUri().startsWith("chiffon-http://frp-test.example:23456?k="));

            // 2. Verify HandshakeServer immediately serves /pack/handshake and Key B + Key A signatures verify!
            URI biz = URI.create("http://127.0.0.1:" + server.port());
            HttpResponse<byte[]> hsResp = http.send(HttpRequest.newBuilder(biz.resolve("/pack/handshake")).GET().build(),
                    HttpResponse.BodyHandlers.ofByteArray());
            assertEquals(200, hsResp.statusCode());
            HandshakePayload hsPayload = HandshakeVerifier.verifyEnvelope(hsResp.body(), server.keyBPublicKey());
            assertEquals("1.0.0", hsPayload.version());

            byte[] releaseBytes = http.send(HttpRequest.newBuilder(biz.resolve("/pack/release.json")).GET().build(),
                    HttpResponse.BodyHandlers.ofByteArray()).body();
            String releaseSig = http.send(HttpRequest.newBuilder(biz.resolve("/pack/release.json.sig")).GET().build(),
                    HttpResponse.BodyHandlers.ofString()).body().trim();
            assertEquals(HashUtil.sha256Hex(releaseBytes), hsPayload.releaseSha256());
            assertTrue(Ed25519Verifier.verifyBase64(releaseBytes, releaseSig, keyAMeta.publicKey()));

            // Verify pack.toml & index-client contain config/tacz.zip with extract=true & extract-dir="tacz",
            // demomod-common.toml has preserve=true, options.txt is NOT in index-client (P0-5)
            byte[] packBytes = Files.readAllBytes(staticDir.resolve("pack.toml"));
            PackTomlIndexInfo packInfo = PackTomlParser.parse(packBytes);
            IndexToml clientIdx = IndexTomlParser.parse(Files.readAllBytes(staticDir.resolve(packInfo.file())), new PathSafetyPolicy());
            IndexFileEntry taczZip = clientIdx.files().stream()
                    .filter(f -> "config/tacz.zip".equals(f.alias())).findFirst().orElseThrow();
            assertTrue(taczZip.extract());
            assertEquals("tacz", taczZip.extractDir());
            assertTrue(Files.isRegularFile(staticDir.resolve(taczZip.file())));

            IndexFileEntry demoCfg = clientIdx.files().stream()
                    .filter(f -> "config/demomod-common.toml".equals(f.alias())).findFirst().orElseThrow();
            assertTrue(demoCfg.preserve());
            assertFalse(clientIdx.files().stream().anyMatch(f -> "options.txt".equalsIgnoreCase(f.alias())));

            // Verify /.well-known/chiffon.json(.sig) served & Key A verified
            byte[] wkBytes = http.send(HttpRequest.newBuilder(biz.resolve("/.well-known/chiffon.json")).GET().build(),
                    HttpResponse.BodyHandlers.ofByteArray()).body();
            String wkSig = http.send(HttpRequest.newBuilder(biz.resolve("/.well-known/chiffon.json.sig")).GET().build(),
                    HttpResponse.BodyHandlers.ofString()).body().trim();
            assertTrue(Ed25519Verifier.verifyBase64(wkBytes, wkSig, keyAMeta.publicKey()));

            // 3. Default MODRINTH_OFFICIAL blocks placeholder build (no silent local fallback); explicit LOCAL_OVERRIDE exports with security warning
            MrpackBootstrapExporter exporter = new MrpackBootstrapExporter(store);
            MrpackModels.OfficialUpdaterResolutionException placeholderEx = org.junit.jupiter.api.Assertions.assertThrows(
                    MrpackModels.OfficialUpdaterResolutionException.class,
                    () -> exporter.export(new MrpackBootstrapExporter.ExportContext(
                            store.load(),
                            URI.create("http://frp-test.example:23456"),
                            keyAMeta.toTrustedKey(),
                            server.keyBPublicKey(),
                            updaterModJar
                    ))
            );
            assertEquals(MrpackModels.OfficialUpdaterResolutionException.ErrorCode.PROJECT_ID_NOT_CONFIGURED, placeholderEx.errorCode());

            MrpackBootstrapExporter.ExportedMrpack mrpack = exporter.export(new MrpackBootstrapExporter.ExportContext(
                    store.load(),
                    URI.create("http://frp-test.example:23456"),
                    keyAMeta.toTrustedKey(),
                    server.keyBPublicKey(),
                    updaterModJar,
                    null,
                    MrpackModels.ExportMode.LOCAL_OVERRIDE,
                    null
            ));
            assertEquals(MrpackModels.ExportMode.LOCAL_OVERRIDE, mrpack.effectiveMode());
            assertFalse(mrpack.securityWarnings().isEmpty());
            Map<String, byte[]> zipEntries = readAllZipEntries(mrpack.zipBytes());
            assertTrue(zipEntries.containsKey("modrinth.index.json"));
            assertTrue(zipEntries.containsKey("overrides/config/chiffon-updater.json"));
            assertTrue(zipEntries.containsKey("overrides/mods/chiffon-updater-0.2.0.jar"));
            assertTrue(zipEntries.containsKey("overrides/options.txt"));

            JsonValue.JsonObject mrIndex = StrictJsonParser.parseObject(zipEntries.get("modrinth.index.json"));
            assertEquals("1.0.0", ((JsonValue.JsonString) mrIndex.get("versionId")).value());
            UpdaterConfig parsedUpdaterCfg = UpdaterConfigLoader.parse(zipEntries.get("overrides/config/chiffon-updater.json"));
            assertTrue(parsedUpdaterCfg.allowSignedHttp());
            assertTrue(parsedUpdaterCfg.allowOfflineFallback());
            assertTrue(parsedUpdaterCfg.allowedHosts().contains("cdn.modrinth.com"));
            assertTrue(parsedUpdaterCfg.allowedHosts().contains("frp-test.example"));

            // 4. Attempting to republish same version 1.0.0 MUST fail cleanly & preserve existing v1.0.0 untouched
            WorkspacePublisher.PublishJobSnapshot dupJob = server.workspacePublisher()
                    .publishSync(new WorkspacePublisher.PublishRequest("1.0.0", null, null));
            assertEquals(WorkspacePublisher.JobState.FAILED, dupJob.state());
            assertEquals("version_not_incremented", dupJob.errorCode());
            assertEquals("1.0.0", HandshakeVerifier.verifyEnvelope(
                    http.send(HttpRequest.newBuilder(biz.resolve("/pack/handshake")).GET().build(),
                            HttpResponse.BodyHandlers.ofByteArray()).body(),
                    server.keyBPublicKey()
            ).version());

            // 5. Publish v1.0.1 -> succeeds & preserves previous_release (v1.0.0) in handshake envelope
            WorkspacePublisher.PublishJobSnapshot job2 = server.workspacePublisher()
                    .publishSync(new WorkspacePublisher.PublishRequest("1.0.1", null, null));
            assertEquals(WorkspacePublisher.JobState.SUCCEEDED, job2.state());
            HandshakePayload hsV2 = HandshakeVerifier.verifyEnvelope(
                    http.send(HttpRequest.newBuilder(biz.resolve("/pack/handshake")).GET().build(),
                            HttpResponse.BodyHandlers.ofByteArray()).body(),
                    server.keyBPublicKey()
            );
            assertEquals("1.0.1", hsV2.version());
            assertTrue(hsV2.previousRelease().isPresent());
            assertEquals("1.0.0", hsV2.previousRelease().get().version());
        }

        // 6. Cold-start recovery test (Refinement 2):
        // Restart standalone server WITHOUT publicBaseUrl or keyAStorePath in ServerConfig (using placeholder trusted key),
        // verify it restores public_base_url from workspace.json AND loads Key A public key read-only from dataDir/key-a.enc.json
        // while keeping private key LOCKED!
        KeyPair placeholderKey = Ed25519Keys.generateKeyPair();
        ServerConfig coldCfg = ServerConfig.builder(dataDir, List.of(TrustedKey.of("placeholder", placeholderKey.getPublic())))
                .mode(ServerMode.STANDALONE)
                .bindHost("127.0.0.1")
                .port(0)
                .staticPackDir(staticDir)
                .build();
        try (HandshakeServer restarted = new HandshakeServer(coldCfg, CdnSignerFactory.create(CdnSignerConfig.none()),
                Clock.systemUTC(), new PrintStream(new ByteArrayOutputStream(), true, StandardCharsets.UTF_8))) {
            restarted.start();
            assertFalse(restarted.isStandaloneKeyAUnlocked(), "Key A private key must remain locked after cold start");
            assertEquals(URI.create("http://frp-test.example:23456"), restarted.effectivePublicBaseUrl());
            assertTrue(restarted.activeKeyARing().keys().stream().anyMatch(k -> k.keyId().equals("standalone-1")),
                    "Key A public key from dataDir/key-a.enc.json must be auto-loaded read-only into TrustedKeyRing");
        }
    }

    @Test
    void productionModeNeverTouchesKeyAAndGeneratesDeployKit() throws Exception {
        Path dataDir = tempDir.resolve("prod-data");
        KeyPair offlineKeyA = Ed25519Keys.generateKeyPair();

        ServerConfig prodCfg = ServerConfig.builder(dataDir, List.of(TrustedKey.of("offline-a", offlineKeyA.getPublic())))
                .mode(ServerMode.PRODUCTION)
                .bindHost("127.0.0.1")
                .port(0)
                .publicBaseUrl(URI.create("https://dl.example.com"))
                .build();

        try (HandshakeServer prodServer = new HandshakeServer(prodCfg, CdnSignerFactory.create(CdnSignerConfig.none()),
                Clock.systemUTC(), new PrintStream(new ByteArrayOutputStream(), true, StandardCharsets.UTF_8))) {
            prodServer.start();
            WorkspaceStore store = prodServer.workspaceStore();
            store.addModrinthMod("sodium", "Sodium", "0.6.13", "sodium.jar", ModSide.CLIENT,
                    "d".repeat(128), 20480L, null,
                    new WorkspaceModels.ModrinthRef("AANobbMI", "v1", "sodium", "https://cdn.modrinth.com/data/AANobbMI/v1/sodium.jar"));

            // Production publish MUST succeed without any Key A keystore, outputting unsigned bundle + RELEASE-CHECKSUMS.json
            WorkspacePublisher.PublishJobSnapshot job = prodServer.workspacePublisher()
                    .publishSync(new WorkspacePublisher.PublishRequest("2.0.0", null, null));
            assertEquals(WorkspacePublisher.JobState.READY_FOR_OFFLINE_SIGNING, job.state(),
                    "Production publish should produce READY_FOR_OFFLINE_SIGNING, got: " + job.errorMessage());
            assertNotNull(job.stagingBundlePath());
            Path bundleDir = Path.of(job.stagingBundlePath());
            assertTrue(Files.isRegularFile(bundleDir.resolve("release.json")));
            assertTrue(Files.isRegularFile(bundleDir.resolve("RELEASE-CHECKSUMS.json")));
            assertFalse(Files.exists(bundleDir.resolve("release.json.sig")),
                    "Production mode must NEVER sign release.json with Key A");
        }

        // Verify ServerMain init CLI generates Caddyfile & docker-compose.yml
        Path deployOut = tempDir.resolve("deploy-kit");
        ByteArrayOutputStream outBuf = new ByteArrayOutputStream();
        ByteArrayOutputStream errBuf = new ByteArrayOutputStream();
        int exitCode = ServerMain.run(
                new String[]{
                        "init",
                        "--static-domain", "dl.example.com",
                        "--handshake-domain", "hs.example.com",
                        "--use-cdn",
                        "--cdn-domain", "cdn.example.com",
                        "--data-dir", "/srv/chiffon/server",
                        "--pack-dir", "/srv/chiffon/pack",
                        "--uid", "1001",
                        "--gid", "1001",
                        "--out-dir", deployOut.toString()
                },
                new PrintStream(outBuf, true, StandardCharsets.UTF_8),
                new PrintStream(errBuf, true, StandardCharsets.UTF_8)
        );
        assertEquals(0, exitCode, errBuf.toString(StandardCharsets.UTF_8));
        String caddy = Files.readString(deployOut.resolve("Caddyfile"), StandardCharsets.UTF_8);
        assertTrue(caddy.contains("handle_path /pack/*"));
        assertTrue(caddy.contains("no-cache, no-store, must-revalidate"));
        assertTrue(caddy.contains("public, max-age=2592000, immutable"));
        assertTrue(caddy.contains("hs.example.com {"));
        assertTrue(caddy.contains("reverse_proxy 127.0.0.1:8765"));

        String compose = Files.readString(deployOut.resolve("docker-compose.yml"), StandardCharsets.UTF_8);
        assertTrue(compose.contains("user: \"1001:1001\""));
        assertTrue(compose.contains("/srv/chiffon/server:/srv/chiffon/server"));
        assertTrue(Files.isRegularFile(deployOut.resolve("DEPLOY-README.md")));
    }

    private static void createSimpleZip(Path path, String entryName, String content) throws IOException {
        Files.createDirectories(path.getParent());
        try (ZipOutputStream zos = new ZipOutputStream(Files.newOutputStream(path))) {
            zos.putNextEntry(new ZipEntry(entryName));
            zos.write(content.getBytes(StandardCharsets.UTF_8));
            zos.closeEntry();
        }
    }

    private static Map<String, byte[]> readAllZipEntries(byte[] zipBytes) throws IOException {
        Map<String, byte[]> map = new LinkedHashMap<>();
        try (ZipInputStream zis = new ZipInputStream(new ByteArrayInputStream(zipBytes))) {
            ZipEntry ze;
            while ((ze = zis.getNextEntry()) != null) {
                if (!ze.isDirectory()) {
                    map.put(ze.getName(), zis.readAllBytes());
                }
            }
        }
        return map;
    }
}
