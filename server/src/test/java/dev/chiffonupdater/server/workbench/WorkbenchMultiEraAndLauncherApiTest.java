package dev.chiffonupdater.server.workbench;

import dev.chiffonupdater.core.bootstrap.BootstrapManifest;
import dev.chiffonupdater.core.bootstrap.BootstrapManifestParser;
import dev.chiffonupdater.core.crypto.Ed25519Verifier;
import dev.chiffonupdater.core.crypto.EncryptedKeyStore;
import dev.chiffonupdater.core.download.UrlValidator;
import dev.chiffonupdater.core.json.JsonValue;
import dev.chiffonupdater.core.json.StrictJsonParser;
import dev.chiffonupdater.core.launcher.VerifiedLauncherManifest;
import dev.chiffonupdater.core.manifest.SignatureChainVerifier;
import dev.chiffonupdater.core.security.HostPolicy;
import dev.chiffonupdater.core.security.SignedHttpOrigin;
import dev.chiffonupdater.core.status.MinecraftSlpClient;
import dev.chiffonupdater.server.HandshakeServer;
import dev.chiffonupdater.server.ServerConfig;
import dev.chiffonupdater.server.ServerMode;
import dev.chiffonupdater.server.admin.AdminHttpHandler;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.InetAddress;
import java.net.ServerSocket;
import java.net.Socket;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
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
 * M3 end-to-end workbench API tests covering:
 * <ul>
 *   <li>Multi-era environment declarations (1.7.10 Forge, 1.20.1 Forge, Fabric) via {@code /api/workbench/branding}</li>
 *   <li>Four-era local instance scanning ({@code mcmod.info}, {@code mods.toml}, {@code fabric.mod.json}) surfacing {@code loader_type} &amp; {@code source_descriptor_path}</li>
 *   <li>Generic sharded bundle config persistence via {@code /api/workbench/configs}</li>
 *   <li>L0 {@code launcher} &amp; L2 {@code status} CRUD via {@code /api/workbench/launcher} + live SLP probe via {@code /api/workbench/status/test}</li>
 *   <li>Standalone 6-step publish generating sharded bundles + Key A signed {@code chiffon.json(.sig)} with {@code launcher} pointer &amp; {@code chiffon-launcher.json(.sig)}</li>
 * </ul>
 */
class WorkbenchMultiEraAndLauncherApiTest {
    private final HttpClient http = HttpClient.newBuilder()
            .connectTimeout(Duration.ofSeconds(5))
            .followRedirects(HttpClient.Redirect.NEVER)
            .build();

    @TempDir
    Path tempDir;

    @Test
    void multiEraEnvironmentBundleConfigLauncherCrudSlpProbeAndStandalonePublishWorkEndToEnd() throws Exception {
        String slpJson = """
                {
                  "version": { "name": "Forge 1.20.1", "protocol": 763 },
                  "players": { "max": 80, "online": 14 },
                  "description": "§6Retro §bChiffon §aCraft"
                }
                """;

        try (LocalMockSlpServer slpMock = new LocalMockSlpServer(slpJson)) {
            Path dataDir = tempDir.resolve("m3-data");
            Path staticDir = tempDir.resolve("m3-static");
            Path keyAStore = dataDir.resolve("key-a.enc.json");
            Path updaterJar = tempDir.resolve("chiffon-updater-0.3.0.jar");
            Files.write(updaterJar, zipBytes(Map.of(
                    "META-INF/neoforge.mods.toml", "[[mods]]\nmodId=\"chiffon_updater\"\nversion=\"0.3.0\"\n"
            )));

            String passwordStr = "WorkbenchM3Pass123!";
            EncryptedKeyStore.KeyStoreMetadata keyAMeta = EncryptedKeyStore.generateAndSave(
                    keyAStore, "m3-key-a", passwordStr.toCharArray(), EncryptedKeyStore.MIN_PBKDF2_ITERATIONS
            );

            ServerConfig cfg = ServerConfig.builder(dataDir, List.of(keyAMeta.toTrustedKey()))
                    .mode(ServerMode.STANDALONE)
                    .bindHost("127.0.0.1")
                    .port(0)
                    .staticPackDir(staticDir)
                    .publicBaseUrl(URI.create("http://127.0.0.1:28766"))
                    .keyAStorePath(keyAStore)
                    .updaterModJarPath(updaterJar)
                    .adminUiEnabled(true)
                    .adminBindHost("127.0.0.1")
                    .adminBindPort(0)
                    .build();

            try (HandshakeServer server = new HandshakeServer(cfg)) {
                server.start();
                URI admin = URI.create("http://127.0.0.1:" + server.adminPort());
                URI biz = URI.create("http://127.0.0.1:" + server.port());
                String publicOrigin = "http://127.0.0.1:" + server.port();

                // Login
                String token = server.oneTimeAdminToken().orElseThrow();
                HttpResponse<String> login = http.send(
                        HttpRequest.newBuilder(admin.resolve("/api/admin/login"))
                                .header("Content-Type", "application/json")
                                .header(AdminHttpHandler.CSRF_HEADER_NAME, AdminHttpHandler.CSRF_HEADER_VALUE)
                                .POST(HttpRequest.BodyPublishers.ofString("{\"token\":\"" + token + "\"}"))
                                .build(),
                        HttpResponse.BodyHandlers.ofString(StandardCharsets.UTF_8)
                );
                assertEquals(200, login.statusCode(), login.body());
                String cookie = login.headers().firstValue("Set-Cookie").orElseThrow().split(";")[0];
                String csrf = ((JsonValue.JsonString) StrictJsonParser.parseObject(login.body()).get("csrf_token")).value();

                // Unlock standalone Key A + point public_base_url to live embedded business port
                HttpResponse<String> setupRes = authedPost(admin, "/api/workbench/setup", cookie, csrf, """
                        {
                          "public_base_url": "%s",
                          "publishing_password": "%s"
                        }
                        """.formatted(publicOrigin, passwordStr));
                assertEquals(200, setupRes.statusCode(), setupRes.body());
                assertTrue(((JsonValue.JsonBoolean) StrictJsonParser.parseObject(setupRes.body()).get("key_a_unlocked")).value());

                // 1. Multi-era environment switching: 1.7.10 Forge (Java 8) -> Fabric -> 1.20.1 Forge (Java 17)
                HttpResponse<String> env1710 = authedPut(admin, "/api/workbench/branding", cookie, csrf, """
                        {
                          "pack": {
                            "name": "Retro 1.7.10 Pack",
                            "version": "1.0.0",
                            "minecraft_version": "1.7.10",
                            "loader": { "type": "forge", "version": "10.13.4.1614" },
                            "java_major": 8
                          }
                        }
                        """);
                assertEquals(200, env1710.statusCode(), env1710.body());
                JsonValue.JsonObject p1710 = (JsonValue.JsonObject) StrictJsonParser.parseObject(env1710.body()).get("pack");
                assertEquals("1.7.10", ((JsonValue.JsonString) p1710.get("minecraft_version")).value());
                assertEquals("forge", ((JsonValue.JsonString) ((JsonValue.JsonObject) p1710.get("loader")).get("type")).value());
                assertEquals(8, ((JsonValue.JsonNumber) p1710.get("java_major")).asIntExact());

                HttpResponse<String> envFabric = authedPut(admin, "/api/workbench/branding", cookie, csrf, """
                        {
                          "pack": {
                            "name": "Modern Fabric Pack",
                            "version": "1.0.0",
                            "minecraft_version": "1.21.4",
                            "loader": { "type": "fabric", "version": "0.16.10" },
                            "java_major": 21
                          }
                        }
                        """);
                assertEquals(200, envFabric.statusCode(), envFabric.body());
                JsonValue.JsonObject pFab = (JsonValue.JsonObject) StrictJsonParser.parseObject(envFabric.body()).get("pack");
                assertEquals("fabric", ((JsonValue.JsonString) ((JsonValue.JsonObject) pFab.get("loader")).get("type")).value());

                HttpResponse<String> env1201 = authedPut(admin, "/api/workbench/branding", cookie, csrf, """
                        {
                          "pack": {
                            "name": "Chiffon 1.20.1 Forge Pack",
                            "version": "1.0.0",
                            "minecraft_version": "1.20.1",
                            "loader": { "type": "forge", "version": "47.3.0" },
                            "java_major": 17
                          }
                        }
                        """);
                assertEquals(200, env1201.statusCode(), env1201.body());

                // 2. Scan multi-era local instance directory & verify loader_type + source_descriptor_path
                Path mockInstance = tempDir.resolve("mock-instance");
                Files.createDirectories(mockInstance.resolve("mods"));
                Files.createDirectories(mockInstance.resolve("config"));
                Files.write(mockInstance.resolve("mods/legacy-1710.jar"), zipBytes(Map.of(
                        "mcmod.info", "[{\"modid\":\"legacy1710\",\"name\":\"Legacy 1710\",\"version\":\"1.0\"}]"
                )));
                Files.write(mockInstance.resolve("mods/forge-1201.jar"), zipBytes(Map.of(
                        "META-INF/mods.toml", "modLoader=\"javafml\"\n[[mods]]\nmodId=\"forge1201\"\ndisplayName=\"Forge 1201\"\nversion=\"2.0\"\n"
                )));
                Files.write(mockInstance.resolve("mods/fabric-mod.jar"), zipBytes(Map.of(
                        "fabric.mod.json", "{\"schemaVersion\":1,\"id\":\"fabmod\",\"name\":\"Fab Mod\",\"version\":\"3.0\",\"environment\":\"*\"}"
                )));
                Files.writeString(mockInstance.resolve("config/a.toml"), "k1 = 1\n", StandardCharsets.UTF_8);
                Files.writeString(mockInstance.resolve("config/b.toml"), "k2 = 2\n", StandardCharsets.UTF_8);

                String escapedDir = mockInstance.toAbsolutePath().toString().replace("\\", "\\\\");
                HttpResponse<String> scanPrev = authedPost(admin, "/api/workbench/scan/preview", cookie, csrf, """
                        {
                          "instance_dir": "%s",
                          "use_modrinth_lookup": false
                        }
                        """.formatted(escapedDir));
                assertEquals(200, scanPrev.statusCode(), scanPrev.body());
                JsonValue.JsonArray scannedMods = (JsonValue.JsonArray) StrictJsonParser.parseObject(scanPrev.body()).get("mods");
                assertEquals(3, scannedMods.size());
                boolean sawMcmodInfo = false;
                boolean sawModsToml = false;
                boolean sawFabricJson = false;
                for (int i = 0; i < scannedMods.size(); i++) {
                    JsonValue.JsonObject m = (JsonValue.JsonObject) scannedMods.get(i);
                    String desc = m.get("source_descriptor_path") instanceof JsonValue.JsonString s ? s.value() : "";
                    String loader = ((JsonValue.JsonString) m.get("loader_type")).value();
                    if ("mcmod.info".equals(desc) && "forge".equals(loader)) sawMcmodInfo = true;
                    if ("META-INF/mods.toml".equals(desc) && "forge".equals(loader)) sawModsToml = true;
                    if ("fabric.mod.json".equals(desc) && "fabric".equals(loader)) sawFabricJson = true;
                }
                assertTrue(sawMcmodInfo, "Expected mcmod.info descriptor in scan preview");
                assertTrue(sawModsToml, "Expected META-INF/mods.toml descriptor in scan preview");
                assertTrue(sawFabricJson, "Expected fabric.mod.json descriptor in scan preview");

                // Commit scanned mods + configs into workspace so bundles are produced during publish
                HttpResponse<String> scanCommit = authedPost(admin, "/api/workbench/scan/commit", cookie, csrf, """
                        {
                          "instance_dir": "%s",
                          "use_modrinth_lookup": false
                        }
                        """.formatted(escapedDir));
                assertEquals(200, scanCommit.statusCode(), scanCommit.body());

                // 3. Save generic sharded bundle config via PUT /api/workbench/configs & verify persistence
                HttpResponse<String> putCfg = authedPut(admin, "/api/workbench/configs", cookie, csrf, """
                        {
                          "bundles": {
                            "enabled": true,
                            "target_shard_mb": 8
                          }
                        }
                        """);
                assertEquals(200, putCfg.statusCode(), putCfg.body());
                JsonValue.JsonObject savedBundles = (JsonValue.JsonObject) StrictJsonParser.parseObject(putCfg.body()).get("bundles");
                assertTrue(((JsonValue.JsonBoolean) savedBundles.get("enabled")).value());
                assertEquals(8, ((JsonValue.JsonNumber) savedBundles.get("target_shard_mb")).asIntExact());

                HttpResponse<String> getCfg = authedGet(admin, "/api/workbench/configs", cookie);
                assertEquals(200, getCfg.statusCode(), getCfg.body());
                JsonValue.JsonObject loadedBundles = (JsonValue.JsonObject) StrictJsonParser.parseObject(getCfg.body()).get("bundles");
                assertEquals(8, ((JsonValue.JsonNumber) loadedBundles.get("target_shard_mb")).asIntExact());

                // 4. Save L0 launcher + L2 status targets via PUT /api/workbench/launcher
                HttpResponse<String> putLauncher = authedPut(admin, "/api/workbench/launcher", cookie, csrf, """
                        {
                          "launcher": {
                            "enabled": true,
                            "server_id": "retro-chiffon-smp",
                            "display_name": "Retro Chiffon Craft",
                            "tagline": "Multi-era 1.20.1 Forge & beyond",
                            "description": "Welcome to Retro Chiffon Craft",
                            "accent_color": "#0ea5e9",
                            "game_endpoint": { "host": "play.chiffon.example", "port": 25565 },
                            "links": [
                              { "id": "wiki", "label": "Wiki", "url": "https://wiki.chiffon.example" }
                            ],
                            "banners": [],
                            "profiles": [],
                            "expose_status_url": true
                          },
                          "status": {
                            "enabled": true,
                            "cache_ttl_seconds": 15,
                            "targets": [
                              {
                                "id": "main",
                                "name": "Forge 1.20.1 Hub",
                                "host": "127.0.0.1",
                                "port": %d,
                                "mode": "slp",
                                "enabled": true,
                                "primary": true
                              }
                            ]
                          }
                        }
                        """.formatted(slpMock.port()));
                assertEquals(200, putLauncher.statusCode(), putLauncher.body());

                HttpResponse<String> getLauncher = authedGet(admin, "/api/workbench/launcher", cookie);
                assertEquals(200, getLauncher.statusCode(), getLauncher.body());
                JsonValue.JsonObject lRoot = StrictJsonParser.parseObject(getLauncher.body());
                assertEquals("retro-chiffon-smp",
                        ((JsonValue.JsonString) ((JsonValue.JsonObject) lRoot.get("launcher")).get("server_id")).value());
                assertEquals(15,
                        ((JsonValue.JsonNumber) ((JsonValue.JsonObject) lRoot.get("status")).get("cache_ttl_seconds")).asIntExact());

                // 5. Live SLP diagnostic via POST /api/workbench/status/test against local Mock SLP server
                HttpResponse<String> probeRes = authedPost(admin, "/api/workbench/status/test", cookie, csrf, """
                        { "target_id": "main" }
                        """);
                assertEquals(200, probeRes.statusCode(), probeRes.body());
                JsonValue.JsonObject pr = StrictJsonParser.parseObject(probeRes.body());
                assertTrue(((JsonValue.JsonBoolean) pr.get("reachable")).value(), probeRes.body());
                assertEquals(14, ((JsonValue.JsonNumber) pr.get("online_players")).asIntExact());
                assertEquals(80, ((JsonValue.JsonNumber) pr.get("max_players")).asIntExact());
                assertEquals("Retro Chiffon Craft", ((JsonValue.JsonString) pr.get("motd")).value());
                assertEquals(763, ((JsonValue.JsonNumber) pr.get("protocol_version")).asIntExact());

                // 6. Trigger standalone 6-step publish via POST /api/workbench/publish and poll to SUCCEEDED
                HttpResponse<String> startPub = authedPost(admin, "/api/workbench/publish", cookie, csrf, """
                        { "version": "1.0.1" }
                        """);
                assertEquals(202, startPub.statusCode(), startPub.body());
                String jobId = ((JsonValue.JsonString) StrictJsonParser.parseObject(startPub.body()).get("job_id")).value();

                JsonValue.JsonObject finalJob = null;
                long deadline = System.currentTimeMillis() + 15_000L;
                while (System.currentTimeMillis() < deadline) {
                    HttpResponse<String> poll = authedGet(admin, "/api/workbench/publish/" + jobId, cookie);
                    assertEquals(200, poll.statusCode());
                    JsonValue.JsonObject snap = StrictJsonParser.parseObject(poll.body());
                    String st = ((JsonValue.JsonString) snap.get("state")).value();
                    if (!"RUNNING".equals(st)) {
                        finalJob = snap;
                        break;
                    }
                    Thread.sleep(50L);
                }
                assertNotNull(finalJob, "Publish job did not finish in time");
                assertEquals("SUCCEEDED", ((JsonValue.JsonString) finalJob.get("state")).value(), finalJob.toString());
                assertTrue(((JsonValue.JsonNumber) finalJob.get("bundle_count")).asIntExact() >= 1,
                        "Expected at least 1 sharded bundle for 5 small local files: " + finalJob);
                assertTrue(((JsonValue.JsonNumber) finalJob.get("bundle_total_bytes")).asLongExact() > 0L);

                // Verify published /.well-known/chiffon.json(.sig) has launcher pointer & chiffon-launcher.json(.sig) verifies with Key A
                HttpResponse<byte[]> bootResp = http.send(
                        HttpRequest.newBuilder(biz.resolve("/.well-known/chiffon.json")).GET().build(),
                        HttpResponse.BodyHandlers.ofByteArray()
                );
                HttpResponse<String> bootSigResp = http.send(
                        HttpRequest.newBuilder(biz.resolve("/.well-known/chiffon.json.sig")).GET().build(),
                        HttpResponse.BodyHandlers.ofString(StandardCharsets.UTF_8)
                );
                assertEquals(200, bootResp.statusCode());
                assertEquals(200, bootSigResp.statusCode());
                assertTrue(Ed25519Verifier.verifyBase64(bootResp.body(), bootSigResp.body().trim(), keyAMeta.publicKey()));

                SignedHttpOrigin origin = SignedHttpOrigin.fromHttpUri(biz);
                BootstrapManifest parsedBoot = BootstrapManifestParser.parseAndValidate(
                        bootResp.body(), keyAMeta.publicKey(), false, origin
                );
                assertTrue(parsedBoot.launcher().isPresent(), "Expected launcher pointer in chiffon.json");
                assertEquals(publicOrigin + "/pack/chiffon-launcher.json",
                        parsedBoot.launcher().get().descriptorUrl().toASCIIString());

                HttpResponse<byte[]> launcherJsonResp = http.send(
                        HttpRequest.newBuilder(biz.resolve("/pack/chiffon-launcher.json")).GET().build(),
                        HttpResponse.BodyHandlers.ofByteArray()
                );
                HttpResponse<String> launcherSigResp = http.send(
                        HttpRequest.newBuilder(biz.resolve("/pack/chiffon-launcher.json.sig")).GET().build(),
                        HttpResponse.BodyHandlers.ofString(StandardCharsets.UTF_8)
                );
                assertEquals(200, launcherJsonResp.statusCode());
                assertEquals(200, launcherSigResp.statusCode());

                UrlValidator validator = UrlValidator.fromHostPolicyWithSignedHttp(
                        new HostPolicy(List.of("127.0.0.1", "wiki.chiffon.example")),
                        origin,
                        true,
                        null
                );
                VerifiedLauncherManifest verifiedLauncher = new SignatureChainVerifier().verifyLauncherManifest(
                        launcherJsonResp.body(),
                        launcherSigResp.body().trim(),
                        keyAMeta.publicKey(),
                        validator
                );
                assertEquals("retro-chiffon-smp", verifiedLauncher.manifest().serverId());
                assertEquals("Retro Chiffon Craft", verifiedLauncher.manifest().displayName());
                assertFalse(verifiedLauncher.manifest().profiles().isEmpty());
                assertEquals("1.20.1", verifiedLauncher.manifest().profiles().get(0).environment()
                        .orElseThrow().minecraft().orElse(""));
            }
        }
    }

    private HttpResponse<String> authedGet(URI admin, String path, String cookie) throws Exception {
        return http.send(
                HttpRequest.newBuilder(admin.resolve(path))
                        .header("Cookie", cookie)
                        .GET()
                        .build(),
                HttpResponse.BodyHandlers.ofString(StandardCharsets.UTF_8)
        );
    }

    private HttpResponse<String> authedPost(URI admin, String path, String cookie, String csrf, String json) throws Exception {
        return http.send(
                HttpRequest.newBuilder(admin.resolve(path))
                        .header("Cookie", cookie)
                        .header("Content-Type", "application/json")
                        .header(AdminHttpHandler.CSRF_HEADER_NAME, AdminHttpHandler.CSRF_HEADER_VALUE)
                        .header(AdminHttpHandler.CSRF_TOKEN_HEADER_NAME, csrf)
                        .POST(HttpRequest.BodyPublishers.ofString(json, StandardCharsets.UTF_8))
                        .build(),
                HttpResponse.BodyHandlers.ofString(StandardCharsets.UTF_8)
        );
    }

    private HttpResponse<String> authedPut(URI admin, String path, String cookie, String csrf, String json) throws Exception {
        return http.send(
                HttpRequest.newBuilder(admin.resolve(path))
                        .header("Cookie", cookie)
                        .header("Content-Type", "application/json")
                        .header(AdminHttpHandler.CSRF_HEADER_NAME, AdminHttpHandler.CSRF_HEADER_VALUE)
                        .header(AdminHttpHandler.CSRF_TOKEN_HEADER_NAME, csrf)
                        .PUT(HttpRequest.BodyPublishers.ofString(json, StandardCharsets.UTF_8))
                        .build(),
                HttpResponse.BodyHandlers.ofString(StandardCharsets.UTF_8)
        );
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

    private static final class LocalMockSlpServer implements AutoCloseable {
        private final ServerSocket serverSocket;
        private final Thread acceptThread;
        private volatile boolean running = true;

        LocalMockSlpServer(String statusJson) throws IOException {
            this.serverSocket = new ServerSocket(0, 16, InetAddress.getByName("127.0.0.1"));
            this.acceptThread = new Thread(() -> {
                while (running) {
                    try (Socket socket = serverSocket.accept()) {
                        socket.setSoTimeout(3000);
                        InputStream in = socket.getInputStream();
                        OutputStream out = socket.getOutputStream();
                        // Read Handshake packet + Status Request packet
                        skipPacket(in);
                        skipPacket(in);
                        // Send Status Response (0x00)
                        ByteArrayOutputStream resp = new ByteArrayOutputStream();
                        MinecraftSlpClient.writeVarInt(resp, 0x00);
                        byte[] jsonBytes = statusJson.getBytes(StandardCharsets.UTF_8);
                        MinecraftSlpClient.writeVarInt(resp, jsonBytes.length);
                        resp.write(jsonBytes);
                        byte[] respPayload = resp.toByteArray();
                        MinecraftSlpClient.writeVarInt(out, respPayload.length);
                        out.write(respPayload);
                        out.flush();
                        // Optional Ping -> Pong echo
                        int pingLen = MinecraftSlpClient.readVarInt(in);
                        byte[] pingBody = in.readNBytes(pingLen);
                        if (pingBody.length == 9 && pingBody[0] == 0x01) {
                            MinecraftSlpClient.writeVarInt(out, pingBody.length);
                            out.write(pingBody);
                            out.flush();
                        }
                    } catch (IOException ignored) {
                    }
                }
            }, "mock-slp-m3");
            this.acceptThread.setDaemon(true);
            this.acceptThread.start();
        }

        int port() {
            return serverSocket.getLocalPort();
        }

        private static void skipPacket(InputStream in) throws IOException {
            int len = MinecraftSlpClient.readVarInt(in);
            in.readNBytes(len);
        }

        @Override
        public void close() throws IOException {
            running = false;
            serverSocket.close();
        }
    }
}
