package dev.chiffonupdater.server.status;

import dev.chiffonupdater.core.bootstrap.BootstrapManifest;
import dev.chiffonupdater.core.bootstrap.BootstrapManifestParser;
import dev.chiffonupdater.core.crypto.Ed25519Verifier;
import dev.chiffonupdater.core.crypto.EncryptedKeyStore;
import dev.chiffonupdater.core.download.UrlValidator;
import dev.chiffonupdater.core.handshake.MaintenanceStatus;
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
import dev.chiffonupdater.server.StaticPackHttpHandler;
import dev.chiffonupdater.server.admin.AdminHttpHandler;
import dev.chiffonupdater.server.cdn.CdnSignerConfig;
import dev.chiffonupdater.server.cdn.CdnSignerFactory;
import dev.chiffonupdater.server.workbench.WorkspacePublisher;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.io.PrintStream;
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
import java.time.Clock;
import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.concurrent.Callable;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.zip.ZipEntry;
import java.util.zip.ZipOutputStream;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * Pure JUnit 5 server integration tests for L2 {@code GET /api/v1/status}, Velocity {@code primary}
 * non-double-counting aggregation, TTL cache + Single-Flight concurrent coalescing, L1 maintenance
 * override, anti-SSRF parameter blocking, zero internal topology leakage, admin-port
 * {@code /api/workbench/launcher} + {@code /api/workbench/status/test} (with business-port 403 isolation),
 * and standalone L0 {@code chiffon-launcher.json(.sig)} publishing.
 */
class StatusProxyEndpointTest {
    private final HttpClient http = HttpClient.newBuilder()
            .connectTimeout(Duration.ofSeconds(5))
            .followRedirects(HttpClient.Redirect.NEVER)
            .build();

    @TempDir
    Path tempDir;

    @Test
    void statusProxyEnforcesSingleFlightVelocityAggregationMaintenanceOverrideAntiSsrfAndAdminIsolation() throws Exception {
        String proxyJson = """
                {
                  "version": { "name": "Velocity 3.4.0", "protocol": 767 },
                  "players": { "max": 200, "online": 30 },
                  "description": "§bVelocity Hub"
                }
                """;
        String subJson = """
                {
                  "version": { "name": "NeoForge 1.21.1", "protocol": 767 },
                  "players": { "max": 100, "online": 18 },
                  "description": "§aSurvival Realm"
                }
                """;

        try (MockSlpServer velocityMock = new MockSlpServer(proxyJson, 120L);
             MockSlpServer survivalMock = new MockSlpServer(subJson, 120L)) {

            Path dataDir = tempDir.resolve("status-data");
            Path staticDir = tempDir.resolve("status-static");
            Path keyAStore = dataDir.resolve("key-a.enc.json");
            Path updaterJar = tempDir.resolve("chiffon-updater.jar");
            Files.write(updaterJar, zipBytes(Map.of(
                    "META-INF/neoforge.mods.toml", "[[mods]]\nmodId=\"chiffon_updater\"\nversion=\"0.3.0-alpha.2\"\n"
            )));

            char[] password = "StatusProxyPass123!".toCharArray();
            EncryptedKeyStore.KeyStoreMetadata keyAMeta = EncryptedKeyStore.generateAndSave(
                    keyAStore, "status-k1", password, EncryptedKeyStore.MIN_PBKDF2_ITERATIONS
            );

            ServerConfig cfg = ServerConfig.builder(dataDir, List.of(keyAMeta.toTrustedKey()))
                    .mode(ServerMode.STANDALONE)
                    .bindHost("127.0.0.1")
                    .port(0)
                    .staticPackDir(staticDir)
                    .publicBaseUrl(URI.create("http://127.0.0.1:28765"))
                    .keyAStorePath(keyAStore)
                    .updaterModJarPath(updaterJar)
                    .adminUiEnabled(true)
                    .adminBindHost("127.0.0.1")
                    .adminBindPort(0)
                    .statusTargets(List.of(
                            new StatusTargetConfig("proxy", "Main Proxy", "127.0.0.1", velocityMock.port(), "slp", true, true),
                            new StatusTargetConfig("survival", "Survival Node", "127.0.0.1", survivalMock.port(), "slp", true, false)
                    ))
                    .statusCacheTtlSeconds(30)
                    .build();

            try (HandshakeServer server = new HandshakeServer(cfg, CdnSignerFactory.create(CdnSignerConfig.none()),
                    Clock.systemUTC(), new PrintStream(new ByteArrayOutputStream(), true, StandardCharsets.UTF_8))) {
                server.start();
                server.unlockStandaloneKeyA(password);

                URI biz = URI.create("http://127.0.0.1:" + server.port());
                URI admin = URI.create("http://127.0.0.1:" + server.adminPort());

                // 1. Concurrent 12-request burst -> Single-Flight coalesces to EXACTLY 1 socket probe per target!
                ExecutorService burstPool = Executors.newFixedThreadPool(12);
                try {
                    List<Callable<HttpResponse<String>>> tasks = new ArrayList<>();
                    for (int i = 0; i < 12; i++) {
                        tasks.add(() -> http.send(
                                HttpRequest.newBuilder(biz.resolve("/api/v1/status")).GET().build(),
                                HttpResponse.BodyHandlers.ofString()
                        ));
                    }
                    List<Future<HttpResponse<String>>> results = burstPool.invokeAll(tasks);
                    for (Future<HttpResponse<String>> f : results) {
                        HttpResponse<String> r = f.get();
                        assertEquals(200, r.statusCode(), r.body());
                        assertEquals(StaticPackHttpHandler.CACHE_CONTROL_NO_STORE,
                                r.headers().firstValue("Cache-Control").orElse(""));
                    }
                } finally {
                    burstPool.shutdownNow();
                }

                assertEquals(1, velocityMock.probeCount(), "Single-Flight must coalesce concurrent probes on proxy");
                assertEquals(1, survivalMock.probeCount(), "Single-Flight must coalesce concurrent probes on survival");

                // 2. Verify TTL cache hit + Velocity primary-only aggregation (30 online, NOT 30+18=48) + zero host/port leakage
                HttpResponse<String> cachedResp = http.send(
                        HttpRequest.newBuilder(biz.resolve("/api/v1/status")).GET().build(),
                        HttpResponse.BodyHandlers.ofString()
                );
                assertEquals(200, cachedResp.statusCode());
                assertEquals(1, velocityMock.probeCount(), "Cached response must not trigger a second probe");
                assertEquals(1, survivalMock.probeCount(), "Cached response must not trigger a second probe");

                String body = cachedResp.body();
                assertFalse(body.contains("127.0.0.1"), "Public /api/v1/status MUST NEVER leak internal host");
                assertFalse(body.contains(Integer.toString(velocityMock.port())), "Public /api/v1/status MUST NEVER leak internal proxy port");
                assertFalse(body.contains(Integer.toString(survivalMock.port())), "Public /api/v1/status MUST NEVER leak internal backend port");

                JsonValue.JsonObject obj = StrictJsonParser.parseObject(body);
                assertTrue(((JsonValue.JsonBoolean) obj.get("advisory_only")).value());
                assertEquals("ONLINE", ((JsonValue.JsonString) obj.get("status")).value());
                assertEquals(30, ((JsonValue.JsonNumber) obj.get("online_players")).asIntExact());
                assertEquals(200, ((JsonValue.JsonNumber) obj.get("max_players")).asIntExact());
                assertEquals("primary_only", ((JsonValue.JsonString) obj.get("aggregation_mode")).value());
                assertEquals(2, ((JsonValue.JsonArray) obj.get("targets")).size());

                // 3. Anti-SSRF parameter guards: arbitrary host/port -> 400; unknown target -> 404; whitelisted target -> 200
                HttpResponse<String> ssrfAttempt = http.send(
                        HttpRequest.newBuilder(biz.resolve("/api/v1/status?host=127.0.0.1&port=" + velocityMock.port())).GET().build(),
                        HttpResponse.BodyHandlers.ofString()
                );
                assertEquals(400, ssrfAttempt.statusCode());

                HttpResponse<String> unknownTarget = http.send(
                        HttpRequest.newBuilder(biz.resolve("/api/v1/status?target=nonexistent")).GET().build(),
                        HttpResponse.BodyHandlers.ofString()
                );
                assertEquals(404, unknownTarget.statusCode());

                HttpResponse<String> singleTarget = http.send(
                        HttpRequest.newBuilder(biz.resolve("/api/v1/status?target=survival")).GET().build(),
                        HttpResponse.BodyHandlers.ofString()
                );
                assertEquals(200, singleTarget.statusCode());
                JsonValue.JsonObject singleObj = StrictJsonParser.parseObject(singleTarget.body());
                assertEquals(18, ((JsonValue.JsonNumber) singleObj.get("online_players")).asIntExact());

                // 4. L1 Maintenance Mode overrides /api/v1/status and performs ZERO live SLP probes
                server.statusProxyService().invalidateCache();
                server.updateMaintenance(MaintenanceStatus.of(true, Map.of("zh_cn", "正在例行维护", "en_us", "Scheduled Maintenance"), "2026-12-14T20:00:00+08:00"));

                HttpResponse<String> maintResp = http.send(
                        HttpRequest.newBuilder(biz.resolve("/api/v1/status")).GET().build(),
                        HttpResponse.BodyHandlers.ofString()
                );
                assertEquals(200, maintResp.statusCode());
                JsonValue.JsonObject maintObj = StrictJsonParser.parseObject(maintResp.body());
                assertEquals("MAINTENANCE", ((JsonValue.JsonString) maintObj.get("status")).value());
                assertTrue(((JsonValue.JsonBoolean) maintObj.get("advisory_only")).value());
                assertEquals(1, velocityMock.probeCount(), "Maintenance override must NOT probe backend sockets");
                server.updateMaintenance(MaintenanceStatus.DISABLED);

                // 5. Business port strictly isolates /api/workbench/launcher & /api/workbench/status/test with 403
                HttpResponse<String> bizLauncher = http.send(
                        HttpRequest.newBuilder(biz.resolve("/api/workbench/launcher")).GET().build(),
                        HttpResponse.BodyHandlers.ofString()
                );
                assertEquals(403, bizLauncher.statusCode());

                HttpResponse<String> bizStatusTest = http.send(
                        HttpRequest.newBuilder(biz.resolve("/api/workbench/status/test"))
                                .POST(HttpRequest.BodyPublishers.ofString("{}"))
                                .build(),
                        HttpResponse.BodyHandlers.ofString()
                );
                assertEquals(403, bizStatusTest.statusCode());

                // 6. Admin port authenticated GET/PUT /api/workbench/launcher + POST /api/workbench/status/test
                AuthSession auth = login(admin, server.oneTimeAdminToken().orElseThrow());
                String putPayload = """
                        {
                          "launcher": {
                            "enabled": true,
                            "server_id": "chiffon-test-realm",
                            "display_name": "Chiffon Test Realm",
                            "tagline": "Multi-Era Server",
                            "accent_color": "#4A90E2",
                            "game_endpoint": { "host": "play.example.com", "port": 25565 },
                            "expose_status_url": true,
                            "links": [{ "id": "docs", "label": "Wiki", "url": "https://wiki.example.com" }]
                          },
                          "status": {
                            "enabled": true,
                            "cache_ttl_seconds": 15,
                            "targets": [
                              { "id": "ws-node", "name": "Workspace Node", "host": "127.0.0.1", "port": %d, "mode": "slp", "enabled": true, "primary": true }
                            ]
                          }
                        }
                        """.formatted(velocityMock.port());

                HttpResponse<String> putResp = http.send(
                        HttpRequest.newBuilder(admin.resolve("/api/workbench/launcher"))
                                .header("Cookie", auth.cookie())
                                .header(AdminHttpHandler.CSRF_HEADER_NAME, AdminHttpHandler.CSRF_HEADER_VALUE)
                                .header(AdminHttpHandler.CSRF_TOKEN_HEADER_NAME, auth.csrf())
                                .header("Content-Type", "application/json")
                                .PUT(HttpRequest.BodyPublishers.ofString(putPayload))
                                .build(),
                        HttpResponse.BodyHandlers.ofString()
                );
                assertEquals(200, putResp.statusCode(), putResp.body());

                HttpResponse<String> diagResp = http.send(
                        HttpRequest.newBuilder(admin.resolve("/api/workbench/status/test"))
                                .header("Cookie", auth.cookie())
                                .header(AdminHttpHandler.CSRF_HEADER_NAME, AdminHttpHandler.CSRF_HEADER_VALUE)
                                .header(AdminHttpHandler.CSRF_TOKEN_HEADER_NAME, auth.csrf())
                                .header("Content-Type", "application/json")
                                .POST(HttpRequest.BodyPublishers.ofString("{\"target_id\":\"ws-node\"}"))
                                .build(),
                        HttpResponse.BodyHandlers.ofString()
                );
                assertEquals(200, diagResp.statusCode(), diagResp.body());
                JsonValue.JsonObject diagObj = StrictJsonParser.parseObject(diagResp.body());
                assertTrue(((JsonValue.JsonBoolean) diagObj.get("reachable")).value());
                assertEquals(30, ((JsonValue.JsonNumber) diagObj.get("online_players")).asIntExact());
                assertEquals("Velocity Hub", ((JsonValue.JsonString) diagObj.get("motd")).value());

                // 7. Standalone publish emits Key A signed chiffon-launcher.json(.sig) & chiffon.json launcher pointer
                WorkspacePublisher.PublishJobSnapshot pubJob = server.workspacePublisher()
                        .publishSync(new WorkspacePublisher.PublishRequest("1.0.0", null, null));
                assertEquals(WorkspacePublisher.JobState.SUCCEEDED, pubJob.state(),
                        "Publish failed: " + pubJob.errorCode() + " / " + pubJob.errorMessage());

                HttpResponse<byte[]> launcherJsonResp = http.send(
                        HttpRequest.newBuilder(biz.resolve("/pack/chiffon-launcher.json")).GET().build(),
                        HttpResponse.BodyHandlers.ofByteArray()
                );
                assertEquals(200, launcherJsonResp.statusCode());
                assertEquals(StaticPackHttpHandler.CACHE_CONTROL_NO_STORE,
                        launcherJsonResp.headers().firstValue("Cache-Control").orElse(""));

                String launcherSig = http.send(
                        HttpRequest.newBuilder(biz.resolve("/pack/chiffon-launcher.json.sig")).GET().build(),
                        HttpResponse.BodyHandlers.ofString()
                ).body().trim();

                SignedHttpOrigin origin = SignedHttpOrigin.fromHttpUri(URI.create("http://127.0.0.1:28765"));
                UrlValidator validator = UrlValidator.fromHostPolicyWithSignedHttp(
                        new HostPolicy(List.of("127.0.0.1")), origin, true, null
                );
                VerifiedLauncherManifest verifiedLauncher = new SignatureChainVerifier().verifyLauncherManifest(
                        launcherJsonResp.body(), launcherSig, keyAMeta.publicKey(), validator
                );
                assertEquals("chiffon-test-realm", verifiedLauncher.manifest().serverId());
                assertEquals(Optional.of(URI.create("http://127.0.0.1:28765/api/v1/status")),
                        verifiedLauncher.manifest().statusUrl());

                byte[] bootBytes = http.send(
                        HttpRequest.newBuilder(biz.resolve("/.well-known/chiffon.json")).GET().build(),
                        HttpResponse.BodyHandlers.ofByteArray()
                ).body();
                String bootSig = http.send(
                        HttpRequest.newBuilder(biz.resolve("/.well-known/chiffon.json.sig")).GET().build(),
                        HttpResponse.BodyHandlers.ofString()
                ).body().trim();
                assertTrue(Ed25519Verifier.verifyBase64(bootBytes, bootSig, keyAMeta.publicKey()));
                BootstrapManifest boot = BootstrapManifestParser.parseAndValidate(bootBytes, keyAMeta.publicKey(), false, origin);
                assertEquals(1, boot.schemaVersion());
                assertTrue(boot.launcher().isPresent());
                assertEquals(URI.create("http://127.0.0.1:28765/pack/chiffon-launcher.json"),
                        boot.launcher().get().descriptorUrl());
            }
        }
    }

    private AuthSession login(URI admin, String token) throws Exception {
        HttpResponse<String> resp = http.send(
                HttpRequest.newBuilder(admin.resolve("/api/admin/login"))
                        .header("Content-Type", "application/json")
                        .header(AdminHttpHandler.CSRF_HEADER_NAME, AdminHttpHandler.CSRF_HEADER_VALUE)
                        .POST(HttpRequest.BodyPublishers.ofString("{\"token\":\"" + token + "\"}"))
                        .build(),
                HttpResponse.BodyHandlers.ofString()
        );
        assertEquals(200, resp.statusCode(), resp.body());
        String cookie = resp.headers().firstValue("Set-Cookie").orElseThrow().split(";")[0];
        String csrf = ((JsonValue.JsonString) StrictJsonParser.parseObject(resp.body()).get("csrf_token")).value();
        return new AuthSession(cookie, csrf);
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

    private record AuthSession(String cookie, String csrf) {
    }

    private static final class MockSlpServer implements AutoCloseable {
        private final ServerSocket serverSocket;
        private final ExecutorService pool = Executors.newCachedThreadPool();
        private final AtomicInteger probeCount = new AtomicInteger();

        MockSlpServer(String responseJson, long responseDelayMs) throws IOException {
            this.serverSocket = new ServerSocket(0, 32, InetAddress.getByName("127.0.0.1"));
            pool.execute(() -> {
                while (!serverSocket.isClosed()) {
                    try {
                        Socket s = serverSocket.accept();
                        pool.execute(() -> handle(s, responseJson, responseDelayMs));
                    } catch (IOException ignored) {
                        break;
                    }
                }
            });
        }

        int port() {
            return serverSocket.getLocalPort();
        }

        int probeCount() {
            return probeCount.get();
        }

        private void handle(Socket socket, String responseJson, long delayMs) {
            try (socket) {
                socket.setSoTimeout(3000);
                InputStream in = socket.getInputStream();
                OutputStream out = socket.getOutputStream();

                int hsLen = MinecraftSlpClient.readVarInt(in);
                in.readNBytes(hsLen);
                int reqLen = MinecraftSlpClient.readVarInt(in);
                in.readNBytes(reqLen);
                probeCount.incrementAndGet();

                if (delayMs > 0L) {
                    Thread.sleep(delayMs);
                }

                byte[] jsonBytes = responseJson.getBytes(StandardCharsets.UTF_8);
                ByteArrayOutputStream body = new ByteArrayOutputStream();
                MinecraftSlpClient.writeVarInt(body, 0x00);
                MinecraftSlpClient.writeVarInt(body, jsonBytes.length);
                body.write(jsonBytes);
                byte[] bodyBytes = body.toByteArray();

                MinecraftSlpClient.writeVarInt(out, bodyBytes.length);
                out.write(bodyBytes);
                out.flush();

                int pingLen = MinecraftSlpClient.readVarInt(in);
                byte[] pingBody = in.readNBytes(pingLen);
                MinecraftSlpClient.writeVarInt(out, pingBody.length);
                out.write(pingBody);
                out.flush();
            } catch (Exception ignored) {
            }
        }

        @Override
        public void close() throws IOException {
            serverSocket.close();
            pool.shutdownNow();
        }
    }
}
