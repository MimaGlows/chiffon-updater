package dev.chiffonupdater.cli;

import com.sun.net.httpserver.HttpServer;
import dev.chiffonupdater.core.crypto.HashUtil;
import dev.chiffonupdater.core.json.JsonValue;
import dev.chiffonupdater.core.json.StrictJsonParser;
import dev.chiffonupdater.core.manifest.PackTomlIndexInfo;
import dev.chiffonupdater.core.manifest.PackTomlParser;
import dev.chiffonupdater.core.packwiz.IndexFileEntry;
import dev.chiffonupdater.core.packwiz.IndexToml;
import dev.chiffonupdater.core.packwiz.IndexTomlParser;
import dev.chiffonupdater.core.security.PathSafetyPolicy;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.OutputStream;
import java.io.PrintStream;
import java.net.InetSocketAddress;
import java.net.URLDecoder;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.Executors;
import java.util.stream.Collectors;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * Part A acceptance tests for single-repo dual-target build (Plan B), {@code --dry-run},
 * {@code verify} cross-isolation assertions, and {@code sync-server}.
 */
class CliDualTargetBuildAndSyncTest {
    private HttpServer server;

    @AfterEach
    void tearDown() {
        if (server != null) {
            server.stop(0);
            server = null;
        }
    }

    @Test
    void dualTargetBuildSeparatesClientServerExcludesAndSyncsServer(@TempDir Path tempDir) throws Exception {
        // 1. Keygen
        Path keyDir = tempDir.resolve("keys");
        InvocationResult keygen = runCli("keygen", "--key-id", "dual-2026", "--out-dir", keyDir.toString());
        assertEquals(0, keygen.exitCode(), keygen.stderr());
        Path privKey = keyDir.resolve("dual-2026.priv");
        Path pubKey = keyDir.resolve("dual-2026.pub");

        // 2. Start local HTTP server
        Path outDir = tempDir.resolve("out");
        Map<String, byte[]> external = new ConcurrentHashMap<>();
        byte[] bothModBytes = "both-mod-jar".getBytes(StandardCharsets.UTF_8);
        byte[] clientModBytes = "client-mod-jar".getBytes(StandardCharsets.UTF_8);
        byte[] serverModBytes = "server-mod-jar".getBytes(StandardCharsets.UTF_8);
        external.put("both-mod.jar", bothModBytes);
        external.put("client-only-mod.jar", clientModBytes);
        external.put("server-only-mod.jar", serverModBytes);

        server = startFileServer(outDir, external);
        int port = server.getAddress().getPort();
        String baseUrl = "http://127.0.0.1:" + port + "/pack";

        // 3. Construct pack directory with FancyMenu, DefaultOptions, user prefs, server-mods, client/server tomls, .pw.toml
        Path packDir = tempDir.resolve("pack");
        Files.createDirectories(packDir.resolve("config/fancymenu/local_cache"));
        Files.createDirectories(packDir.resolve("config/defaultoptions"));
        Files.createDirectories(packDir.resolve("mods"));
        Files.createDirectories(packDir.resolve("server-mods"));
        Files.createDirectories(packDir.resolve("resourcepacks"));

        byte[] sharedCfg = "shared = true\n".getBytes(StandardCharsets.UTF_8);
        byte[] fancyLayout = "fancymenu_layout = 1\n".getBytes(StandardCharsets.UTF_8);
        byte[] fancyCache = "temp-cache\n".getBytes(StandardCharsets.UTF_8);
        byte[] defaultOpts = "keybind = R\n".getBytes(StandardCharsets.UTF_8);
        byte[] userPrefs = "{\"preferred_mirror_id\":\"cn\"}\n".getBytes(StandardCharsets.UTF_8);
        byte[] clientToml = "render_distance = 12\n".getBytes(StandardCharsets.UTF_8);
        byte[] serverToml = "max_tick_time = 60000\n".getBytes(StandardCharsets.UTF_8);
        byte[] resPack = "zip-bytes".getBytes(StandardCharsets.UTF_8);
        byte[] localServerJar = "spark-server-local-jar-bytes".getBytes(StandardCharsets.UTF_8);

        Files.write(packDir.resolve("config/common.toml"), sharedCfg);
        Files.write(packDir.resolve("config/fancymenu/custom_title.txt"), fancyLayout);
        Files.write(packDir.resolve("config/fancymenu/local_cache/cached.dat"), fancyCache);
        Files.write(packDir.resolve("config/defaultoptions/options.txt"), defaultOpts);
        Files.write(packDir.resolve("config/chiffon-updater-user.json"), userPrefs);
        Files.write(packDir.resolve("config/sodium-client.toml"), clientToml);
        Files.write(packDir.resolve("config/chunky-server.toml"), serverToml);
        Files.write(packDir.resolve("resourcepacks/ui.zip"), resPack);
        Files.write(packDir.resolve("server-mods/perf-server.jar"), localServerJar);

        byte[] bothPw = pwToml("BothMod", "both-mod.jar", "both", port, "both-mod.jar", HashUtil.sha256Hex(bothModBytes));
        byte[] clientPw = pwToml("ClientMod", "client-only-mod.jar", "client", port, "client-only-mod.jar", HashUtil.sha256Hex(clientModBytes));
        byte[] serverPw = pwToml("ServerMod", "server-only-mod.jar", "server", port, "server-only-mod.jar", HashUtil.sha256Hex(serverModBytes));
        Files.write(packDir.resolve("mods/both-mod.pw.toml"), bothPw);
        Files.write(packDir.resolve("mods/client-only-mod.pw.toml"), clientPw);
        Files.write(packDir.resolve("mods/server-only-mod.pw.toml"), serverPw);

        // Include config/chiffon-updater-user.json and local_cache in index.toml to prove Tier 2 exclude_paths strips them!
        String srcIndex = """
                hash-format = "sha256"

                [[files]]
                file = "config/common.toml"
                hash = "%s"

                [[files]]
                file = "config/fancymenu/custom_title.txt"
                hash = "%s"

                [[files]]
                file = "config/fancymenu/local_cache/cached.dat"
                hash = "%s"

                [[files]]
                file = "config/defaultoptions/options.txt"
                hash = "%s"

                [[files]]
                file = "config/chiffon-updater-user.json"
                hash = "%s"

                [[files]]
                file = "config/sodium-client.toml"
                hash = "%s"

                [[files]]
                file = "config/chunky-server.toml"
                hash = "%s"

                [[files]]
                file = "resourcepacks/ui.zip"
                hash = "%s"

                [[files]]
                file = "mods/both-mod.pw.toml"
                hash = "%s"
                metafile = true

                [[files]]
                file = "mods/client-only-mod.pw.toml"
                hash = "%s"
                metafile = true

                [[files]]
                file = "mods/server-only-mod.pw.toml"
                hash = "%s"
                metafile = true
                """.formatted(
                HashUtil.sha256Hex(sharedCfg),
                HashUtil.sha256Hex(fancyLayout),
                HashUtil.sha256Hex(fancyCache),
                HashUtil.sha256Hex(defaultOpts),
                HashUtil.sha256Hex(userPrefs),
                HashUtil.sha256Hex(clientToml),
                HashUtil.sha256Hex(serverToml),
                HashUtil.sha256Hex(resPack),
                HashUtil.sha256Hex(bothPw),
                HashUtil.sha256Hex(clientPw),
                HashUtil.sha256Hex(serverPw)
        );
        writePackAndIndex(packDir, "5.5.0", srcIndex);

        // Optional .chiffon-build.json present locally (must be excluded and never packaged)
        Files.writeString(packDir.resolve(".chiffon-build.json"), """
                {
                  "server_mods_dir": "server-mods"
                }
                """, StandardCharsets.UTF_8);

        // 4. --dry-run must NOT create outDir or write any files
        Path dryOut = tempDir.resolve("dry-out");
        InvocationResult dryRes = runCli(
                "build",
                "--pack-dir", packDir.toString(),
                "--out-dir", dryOut.toString(),
                "--base-url", baseUrl,
                "--key-id", "dual-2026",
                "--dry-run"
        );
        assertEquals(0, dryRes.exitCode(), dryRes.stderr());
        assertFalse(Files.exists(dryOut), "--dry-run must not write anything to disk");
        assertTrue(dryRes.stdout().contains("both=2 | client-only=5 | server-only=3 | excluded="), dryRes.stdout());
        assertTrue(dryRes.stdout().contains("[client-only] config/fancymenu/custom_title.txt"), dryRes.stdout());
        assertTrue(dryRes.stdout().contains("[server-only] server-mods/perf-server.jar -> mods/perf-server.jar"), dryRes.stdout());

        // 5. Real dual-target build
        InvocationResult buildRes = runCli(
                "build",
                "--pack-dir", packDir.toString(),
                "--out-dir", outDir.toString(),
                "--base-url", baseUrl,
                "--key-id", "dual-2026"
        );
        assertEquals(0, buildRes.exitCode(), buildRes.stderr());
        assertTrue(buildRes.stdout().contains("both=2 | client-only=5 | server-only=3 | excluded="), buildRes.stdout());

        // Inspect emitted client and server indexes
        PackTomlIndexInfo packInfo = PackTomlParser.parse(Files.readAllBytes(outDir.resolve("pack.toml")));
        assertTrue(packInfo.file().startsWith("index-client-") && packInfo.file().endsWith(".toml"), packInfo.file());
        IndexToml clientIndex = IndexTomlParser.parse(Files.readAllBytes(outDir.resolve(packInfo.file())), new PathSafetyPolicy());

        JsonValue.JsonObject releaseObj = StrictJsonParser.parseObject(Files.readAllBytes(outDir.resolve("release.json")));
        JsonValue.JsonObject serverIdxObj = (JsonValue.JsonObject) releaseObj.get("server_index");
        String serverIdxUrl = ((JsonValue.JsonString) serverIdxObj.get("url")).value();
        String serverIdxFile = serverIdxUrl.substring(serverIdxUrl.lastIndexOf('/') + 1);
        assertTrue(serverIdxFile.startsWith("index-server-") && serverIdxFile.endsWith(".toml"), serverIdxFile);
        IndexToml serverIndex = IndexTomlParser.parse(Files.readAllBytes(outDir.resolve(serverIdxFile)), new PathSafetyPolicy());

        Set<String> clientTargets = clientIndex.files().stream().map(IndexFileEntry::effectiveLocalRelativePath).collect(Collectors.toSet());
        Set<String> serverTargets = serverIndex.files().stream().map(IndexFileEntry::effectiveLocalRelativePath).collect(Collectors.toSet());

        // Client assertions
        assertTrue(clientTargets.contains("config/common.toml"));
        assertTrue(clientTargets.contains("config/fancymenu/custom_title.txt"));
        assertTrue(clientTargets.contains("config/defaultoptions/options.txt"));
        assertTrue(clientTargets.contains("config/sodium-client.toml"));
        assertTrue(clientTargets.contains("resourcepacks/ui.zip"));
        assertFalse(clientTargets.contains("config/chiffon-updater-user.json"));
        assertFalse(clientTargets.contains("config/fancymenu/local_cache/cached.dat"));
        assertFalse(clientTargets.contains("config/chunky-server.toml"));
        assertFalse(clientTargets.contains("mods/perf-server.jar"));
        assertFalse(clientIndex.files().stream().anyMatch(e -> e.file().contains("server-only-mod")));

        // Server assertions
        assertTrue(serverTargets.contains("config/common.toml"));
        assertTrue(serverTargets.contains("config/chunky-server.toml"));
        assertTrue(serverTargets.contains("mods/perf-server.jar"), "server-mods/perf-server.jar must map to mods/perf-server.jar");
        assertTrue(serverIndex.files().stream().anyMatch(e -> e.file().contains("server-only-mod")));
        assertTrue(serverIndex.files().stream().anyMatch(e -> e.file().contains("both-mod")));
        assertFalse(serverTargets.contains("config/fancymenu/custom_title.txt"));
        assertFalse(serverTargets.contains("config/defaultoptions/options.txt"));
        assertFalse(serverTargets.contains("config/sodium-client.toml"));
        assertFalse(serverTargets.contains("resourcepacks/ui.zip"));
        assertFalse(serverTargets.contains("config/chiffon-updater-user.json"));
        assertFalse(serverIndex.files().stream().anyMatch(e -> e.file().contains("client-only-mod")));

        // Shared /files/ object pool: common.toml stored exactly once under files/<sha16>/common.toml
        String sharedPoolPath = "files/" + HashUtil.sha256Hex(sharedCfg).substring(0, 16) + "/common.toml";
        assertTrue(Files.isRegularFile(outDir.resolve(sharedPoolPath)));

        // 6. Sign & verify (both client and server indexes + cross-isolation assertions)
        InvocationResult signRes = runCli("sign", "--release", outDir.resolve("release.json").toString(), "--private-key", privKey.toString());
        assertEquals(0, signRes.exitCode(), signRes.stderr());

        InvocationResult verifyRes = runCli(
                "verify",
                "--release-url", baseUrl + "/release.json",
                "--key-id", "dual-2026",
                "--public-key", pubKey.toString()
        );
        assertEquals(0, verifyRes.exitCode(), verifyRes.stderr());
        assertTrue(verifyRes.stdout().contains("isolation=OK"), verifyRes.stdout());

        // 7. sync-server synchronizes dedicated server directory cleanly using server_index
        Path serverDir = tempDir.resolve("mc-server");
        InvocationResult syncRes = runCli(
                "sync-server",
                "--dir", serverDir.toString(),
                "--release-url", baseUrl + "/release.json",
                "--key-id", "dual-2026",
                "--public-key", pubKey.toString()
        );
        assertEquals(0, syncRes.exitCode(), syncRes.stderr());
        assertTrue(Files.isRegularFile(serverDir.resolve("config/common.toml")));
        assertTrue(Files.isRegularFile(serverDir.resolve("config/chunky-server.toml")));
        assertTrue(Files.isRegularFile(serverDir.resolve("mods/perf-server.jar")));
        assertTrue(Files.isRegularFile(serverDir.resolve("mods/both-mod.jar")));
        assertTrue(Files.isRegularFile(serverDir.resolve("mods/server-only-mod.jar")));
        assertFalse(Files.exists(serverDir.resolve("config/fancymenu/custom_title.txt")));
        assertFalse(Files.exists(serverDir.resolve("config/defaultoptions/options.txt")));
        assertFalse(Files.exists(serverDir.resolve("resourcepacks/ui.zip")));
        assertFalse(Files.exists(serverDir.resolve("mods/client-only-mod.jar")));
        assertTrue(Files.isRegularFile(serverDir.resolve(".chiffon-state.json")));

        // 8. Tamper server_index by injecting a client_only_paths entry + re-signing release -> verify MUST catch cross-isolation violation!
        Path serverIdxPath = outDir.resolve(serverIdxFile);
        String originalServerIdx = Files.readString(serverIdxPath, StandardCharsets.UTF_8);
        String poisonedServerIdx = originalServerIdx + """

                [[files]]
                file = "%s"
                alias = "config/fancymenu/leaked.txt"
                hash = "%s"
                """.formatted(sharedPoolPath, HashUtil.sha256Hex(sharedCfg));
        byte[] poisonedBytes = poisonedServerIdx.getBytes(StandardCharsets.UTF_8);
        Files.write(serverIdxPath, poisonedBytes);

        // Update release.json server_index sha256 + file_count and re-sign to prove verify's isolation check (not just hash check) fires
        String releaseText = Files.readString(outDir.resolve("release.json"), StandardCharsets.UTF_8)
                .replace(((JsonValue.JsonString) serverIdxObj.get("sha256")).value(), HashUtil.sha256Hex(poisonedBytes))
                .replace("\"file_count\": " + serverIndex.files().size(), "\"file_count\": " + (serverIndex.files().size() + 1));
        Files.writeString(outDir.resolve("release.json"), releaseText, StandardCharsets.UTF_8);
        assertEquals(0, runCli("sign", "--release", outDir.resolve("release.json").toString(), "--private-key", privKey.toString()).exitCode());

        InvocationResult verifyPoisoned = runCli(
                "verify",
                "--release-url", baseUrl + "/release.json",
                "--key-id", "dual-2026",
                "--public-key", pubKey.toString()
        );
        assertNotEquals(0, verifyPoisoned.exitCode(), "verify must reject client_only_paths leaked into server_index");
        assertTrue(verifyPoisoned.stderr().contains("Cross-isolation assertion FAILED"), verifyPoisoned.stderr());
    }

    @Test
    void buildAbortsOnClientAndServerRuleConflict(@TempDir Path tempDir) throws Exception {
        Path packDir = tempDir.resolve("pack-conflict");
        Files.createDirectories(packDir.resolve("config"));
        byte[] data = "x = 1\n".getBytes(StandardCharsets.UTF_8);
        Files.write(packDir.resolve("config/conflict.toml"), data);
        writePackAndIndex(packDir, "1.0.0", """
                hash-format = "sha256"

                [[files]]
                file = "config/conflict.toml"
                hash = "%s"
                """.formatted(HashUtil.sha256Hex(data)));
        Files.writeString(packDir.resolve(".chiffon-build.json"), """
                {
                  "client_only_paths": ["config/conflict.toml"],
                  "server_only_paths": ["config/conflict.toml"]
                }
                """, StandardCharsets.UTF_8);

        InvocationResult res = runCli(
                "build",
                "--pack-dir", packDir.toString(),
                "--out-dir", tempDir.resolve("out").toString(),
                "--base-url", "https://cdn.example.com/pack",
                "--key-id", "k1"
        );
        assertNotEquals(0, res.exitCode());
        assertTrue(res.stderr().contains("Build rule conflict"), res.stderr());
    }

    @Test
    void sensitiveServerConfigCannotBeBypassedEvenWhenListedInServerOnlyPaths(@TempDir Path tempDir) throws Exception {
        Path packDir = tempDir.resolve("pack-sensitive-rule");
        Files.createDirectories(packDir.resolve("config"));
        byte[] okData = "ok = 1\n".getBytes(StandardCharsets.UTF_8);
        Files.write(packDir.resolve("config/ok.toml"), okData);
        Files.writeString(packDir.resolve("config/chiffon-updater-server.json"), "{\"port\":8765}\n", StandardCharsets.UTF_8);
        writePackAndIndex(packDir, "1.0.0", """
                hash-format = "sha256"

                [[files]]
                file = "config/ok.toml"
                hash = "%s"
                """.formatted(HashUtil.sha256Hex(okData)));
        Files.writeString(packDir.resolve(".chiffon-build.json"), """
                {
                  "server_only_paths": ["config/chiffon-updater-server.json"]
                }
                """, StandardCharsets.UTF_8);

        InvocationResult res = runCli(
                "build",
                "--pack-dir", packDir.toString(),
                "--out-dir", tempDir.resolve("out").toString(),
                "--base-url", "https://cdn.example.com/pack",
                "--key-id", "k1"
        );
        assertNotEquals(0, res.exitCode());
        assertTrue(res.stderr().contains("SECURITY ABORT") && res.stderr().contains("chiffon-updater-server.json"), res.stderr());
    }

    private static byte[] pwToml(String name, String fileName, String side, int port, String extName, String sha256) {
        return """
                name = "%s"
                filename = "%s"
                side = "%s"

                [download]
                url = "http://127.0.0.1:%d/external/%s"
                hash-format = "sha256"
                hash = "%s"
                """.formatted(name, fileName, side, port, extName, sha256).getBytes(StandardCharsets.UTF_8);
    }

    private static void writePackAndIndex(Path packDir, String version, String indexToml) throws IOException {
        byte[] idxBytes = indexToml.getBytes(StandardCharsets.UTF_8);
        Files.write(packDir.resolve("index.toml"), idxBytes);
        Files.writeString(packDir.resolve("pack.toml"), """
                name = "Dual Pack"
                version = "%s"
                pack-format = "packwiz:1.1.0"

                [index]
                file = "index.toml"
                hash-format = "sha256"
                hash = "%s"

                [versions]
                minecraft = "1.21.1"
                neoforge = "21.1.264"
                """.formatted(version, HashUtil.sha256Hex(idxBytes)), StandardCharsets.UTF_8);
    }

    private static HttpServer startFileServer(Path releaseRoot, Map<String, byte[]> externalFiles) throws IOException {
        HttpServer srv = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        srv.setExecutor(Executors.newCachedThreadPool());
        srv.createContext("/pack/", exchange -> {
            String rawPath = exchange.getRequestURI().getRawPath().substring("/pack/".length());
            String decoded = URLDecoder.decode(rawPath, StandardCharsets.UTF_8);
            Path target = releaseRoot.resolve(decoded).normalize();
            if (!target.startsWith(releaseRoot.toAbsolutePath().normalize()) || !Files.isRegularFile(target)) {
                exchange.sendResponseHeaders(404, -1);
                exchange.close();
                return;
            }
            byte[] bytes = Files.readAllBytes(target);
            exchange.sendResponseHeaders(200, bytes.length);
            try (OutputStream os = exchange.getResponseBody()) {
                os.write(bytes);
            }
            exchange.close();
        });
        srv.createContext("/external/", exchange -> {
            String key = exchange.getRequestURI().getRawPath().substring("/external/".length());
            byte[] bytes = externalFiles.get(key);
            if (bytes == null) {
                exchange.sendResponseHeaders(404, -1);
                exchange.close();
                return;
            }
            exchange.sendResponseHeaders(200, bytes.length);
            try (OutputStream os = exchange.getResponseBody()) {
                os.write(bytes);
            }
            exchange.close();
        });
        srv.start();
        return srv;
    }

    private record InvocationResult(int exitCode, String stdout, String stderr) {
    }

    private static InvocationResult runCli(String... args) {
        ByteArrayOutputStream outBuf = new ByteArrayOutputStream();
        ByteArrayOutputStream errBuf = new ByteArrayOutputStream();
        int code = CliApp.run(args, new PrintStream(outBuf, true, StandardCharsets.UTF_8), new PrintStream(errBuf, true, StandardCharsets.UTF_8));
        return new InvocationResult(code, outBuf.toString(StandardCharsets.UTF_8), errBuf.toString(StandardCharsets.UTF_8));
    }
}
