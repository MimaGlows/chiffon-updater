package dev.chiffonupdater.cli;

import com.sun.net.httpserver.HttpServer;
import dev.chiffonupdater.core.bundle.BundlePackConfig;
import dev.chiffonupdater.core.bundle.BundlePacker;
import dev.chiffonupdater.core.bundle.BundleSpec;
import dev.chiffonupdater.core.crypto.Ed25519Keys;
import dev.chiffonupdater.core.crypto.Ed25519Signer;
import dev.chiffonupdater.core.crypto.HashUtil;
import dev.chiffonupdater.core.json.JsonValue;
import dev.chiffonupdater.core.json.JsonWriter;
import dev.chiffonupdater.core.launcher.LauncherManifest;
import dev.chiffonupdater.core.launcher.LauncherManifestWriter;
import dev.chiffonupdater.core.security.PathSafetyPolicy;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.io.ByteArrayOutputStream;
import java.io.OutputStream;
import java.io.PrintStream;
import java.net.InetSocketAddress;
import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.KeyPair;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.Executors;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * CLI regression tests for v0.3.0 audit findings:
 * <ul>
 *   <li>P1-02: {@code sync-server} consumes {@code server_bundles} and falls back to per-file downloads when a bundle is corrupted.</li>
 *   <li>P1-03: {@code verify-launcher} accepts both canonical {@code --file} and compatibility alias {@code --launcher}.</li>
 * </ul>
 */
class Audit030CliRegressionTest {

    @Test
    void syncServerConsumesServerBundlesAndFallsBackOnCorruptedBundle(@TempDir Path tempDir) throws Exception {
        KeyPair keyA = Ed25519Keys.generateKeyPair();
        String pubB64 = Ed25519Keys.encodePublicKeyBase64(keyA.getPublic());
        PathSafetyPolicy policy = new PathSafetyPolicy();

        Map<String, byte[]> httpFiles = new ConcurrentHashMap<>();
        List<String> requestedPaths = new CopyOnWriteArrayList<>();

        HttpServer httpServer = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        httpServer.setExecutor(Executors.newCachedThreadPool());
        httpServer.createContext("/pack/", exchange -> {
            String rel = exchange.getRequestURI().getPath().substring("/pack/".length());
            requestedPaths.add(rel);
            byte[] payload = httpFiles.get(rel);
            if (payload == null) {
                exchange.sendResponseHeaders(404, -1);
                exchange.close();
                return;
            }
            exchange.sendResponseHeaders(200, payload.length);
            try (OutputStream os = exchange.getResponseBody()) {
                os.write(payload);
            }
        });
        httpServer.start();

        try {
            URI packBase = URI.create("http://127.0.0.1:" + httpServer.getAddress().getPort() + "/pack/");

            // Create 3 small server config files to be packed into a server bundle
            Path srcStage = tempDir.resolve("src-stage");
            Files.createDirectories(srcStage.resolve("config"));
            List<BundlePacker.PackInput> inputs = new ArrayList<>();
            StringBuilder idxToml = new StringBuilder("hash-format = \"sha256\"\n\n");
            for (int i = 1; i <= 3; i++) {
                String rel = "config/srv_" + i + ".toml";
                byte[] bytes = ("server_setting_" + i + " = true\n").getBytes(StandardCharsets.UTF_8);
                Path disk = srcStage.resolve(rel);
                Files.write(disk, bytes);
                String sha = HashUtil.sha256Hex(bytes);
                String caPath = "files/" + sha.substring(0, 16) + "/srv_" + i + ".toml";
                httpFiles.put(caPath, bytes);
                inputs.add(new BundlePacker.PackInput(rel, disk, sha, bytes.length, null, null));
                idxToml.append("[[files]]\n");
                idxToml.append("file = \"").append(caPath).append("\"\n");
                idxToml.append("alias = \"").append(rel).append("\"\n");
                idxToml.append("hash = \"").append(sha).append("\"\n");
                idxToml.append("size = ").append(bytes.length).append("\n\n");
            }

            List<BundleSpec> serverBundles = BundlePacker.pack(
                    inputs, srcStage, packBase, BundlePackConfig.defaults(), policy
            );
            assertEquals(1, serverBundles.size());
            BundleSpec sb = serverBundles.get(0);
            byte[] validBundleBytes = Files.readAllBytes(srcStage.resolve(sb.path()));
            httpFiles.put(sb.path(), validBundleBytes);

            byte[] serverIdxBytes = idxToml.toString().getBytes(StandardCharsets.UTF_8);
            String serverIdxSha = HashUtil.sha256Hex(serverIdxBytes);
            httpFiles.put("index-server.toml", serverIdxBytes);
            byte[] packTomlBytes = "name = \"Server Bundle Pack\"\npack-format = \"packwiz:1.1.0\"\n[index]\nfile = \"index-server.toml\"\nhash-format = \"sha256\"\nhash = \"%s\"\n"
                    .formatted(serverIdxSha).getBytes(StandardCharsets.UTF_8);
            httpFiles.put("pack.toml", packTomlBytes);

            // Build signed release.json declaring server_index + server_bundles
            Map<String, JsonValue> relObj = new LinkedHashMap<>();
            relObj.put("schema_version", JsonValue.JsonNumber.of(1));
            relObj.put("version", new JsonValue.JsonString("1.0.0"));
            relObj.put("channel", new JsonValue.JsonString("stable"));
            relObj.put("published", new JsonValue.JsonString("2026-12-15T12:00:00+08:00"));
            relObj.put("key_id", new JsonValue.JsonString("srv-key"));
            relObj.put("pack", new JsonValue.JsonObject(Map.of(
                    "url", new JsonValue.JsonString(packBase.resolve("pack.toml").toASCIIString()),
                    "sha256", new JsonValue.JsonString(HashUtil.sha256Hex(packTomlBytes))
            )));
            relObj.put("server_index", new JsonValue.JsonObject(Map.of(
                    "url", new JsonValue.JsonString(packBase.resolve("index-server.toml").toASCIIString()),
                    "sha256", new JsonValue.JsonString(serverIdxSha),
                    "file_count", JsonValue.JsonNumber.of(3)
            )));
            relObj.put("server_bundles", new JsonValue.JsonArray(List.of(sb.toJsonObject())));

            byte[] releaseBytes = JsonWriter.writePretty(new JsonValue.JsonObject(relObj)).getBytes(StandardCharsets.UTF_8);
            String releaseSig = Ed25519Signer.signBase64(releaseBytes, keyA.getPrivate());
            httpFiles.put("release.json", releaseBytes);
            httpFiles.put("release.json.sig", releaseSig.getBytes(StandardCharsets.UTF_8));

            // 1. Happy path: sync-server fetches server_bundle instead of 3 individual files
            Path serverDir1 = tempDir.resolve("server-happy");
            Files.createDirectories(serverDir1);
            requestedPaths.clear();
            ByteArrayOutputStream out1 = new ByteArrayOutputStream();
            ByteArrayOutputStream err1 = new ByteArrayOutputStream();
            int code1 = CliApp.run(new String[]{
                    "sync-server",
                    "--dir", serverDir1.toString(),
                    "--release-url", packBase.resolve("release.json").toASCIIString(),
                    "--key-id", "srv-key",
                    "--public-key", pubB64,
                    "--allowed-host", "127.0.0.1"
            }, new PrintStream(out1, true, StandardCharsets.UTF_8), new PrintStream(err1, true, StandardCharsets.UTF_8));
            assertEquals(0, code1, "sync-server happy path failed: " + err1);
            assertTrue(requestedPaths.contains(sb.path()), "Expected server_bundle fetch, got: " + requestedPaths);
            assertTrue(requestedPaths.stream().noneMatch(p -> p.startsWith("files/")),
                    "Should not fetch individual files when server_bundle succeeds: " + requestedPaths);
            for (int i = 1; i <= 3; i++) {
                assertEquals("server_setting_" + i + " = true\n",
                        Files.readString(serverDir1.resolve("config/srv_" + i + ".toml"), StandardCharsets.UTF_8));
            }

            // 2. Corrupt server bundle -> sync-server must cleanly fall back to single-file downloads
            httpFiles.put(sb.path(), "CORRUPTED-ZIP-BYTES".getBytes(StandardCharsets.UTF_8));
            Path serverDir2 = tempDir.resolve("server-fallback");
            Files.createDirectories(serverDir2);
            requestedPaths.clear();
            ByteArrayOutputStream out2 = new ByteArrayOutputStream();
            ByteArrayOutputStream err2 = new ByteArrayOutputStream();
            int code2 = CliApp.run(new String[]{
                    "sync-server",
                    "--dir", serverDir2.toString(),
                    "--release-url", packBase.resolve("release.json").toASCIIString(),
                    "--key-id", "srv-key",
                    "--public-key", pubB64,
                    "--allowed-host", "127.0.0.1"
            }, new PrintStream(out2, true, StandardCharsets.UTF_8), new PrintStream(err2, true, StandardCharsets.UTF_8));
            assertEquals(0, code2, "sync-server fallback path failed: " + err2);
            assertTrue(requestedPaths.contains(sb.path()), "Expected initial bundle attempt");
            long singleFileHits = requestedPaths.stream().filter(p -> p.startsWith("files/")).count();
            assertEquals(3L, singleFileHits, "Expected 3 single-file fallback fetches, got: " + requestedPaths);
            for (int i = 1; i <= 3; i++) {
                assertEquals("server_setting_" + i + " = true\n",
                        Files.readString(serverDir2.resolve("config/srv_" + i + ".toml"), StandardCharsets.UTF_8));
            }
        } finally {
            httpServer.stop(0);
        }
    }

    @Test
    void verifyLauncherAcceptsCanonicalFileAndLauncherAlias(@TempDir Path tempDir) throws Exception {
        KeyPair keyA = Ed25519Keys.generateKeyPair();
        String pubB64 = Ed25519Keys.encodePublicKeyBase64(keyA.getPublic());

        LauncherManifest lm = new LauncherManifest(
                1,
                "k-l0",
                "demo-srv",
                "Demo Server",
                "Tagline",
                "Description",
                Optional.empty(),
                Optional.empty(),
                "#2563eb",
                List.of(),
                List.of(),
                List.of(),
                Optional.empty()
        );
        byte[] raw = JsonWriter.writePretty(LauncherManifestWriter.toJsonObject(lm)).getBytes(StandardCharsets.UTF_8);
        String sig = Ed25519Signer.signBase64(raw, keyA.getPrivate());

        Path file = tempDir.resolve("chiffon-launcher.json");
        Path sigFile = tempDir.resolve("chiffon-launcher.json.sig");
        Files.write(file, raw);
        Files.writeString(sigFile, sig, StandardCharsets.UTF_8);

        for (String opt : List.of("--file", "--launcher")) {
            ByteArrayOutputStream out = new ByteArrayOutputStream();
            ByteArrayOutputStream err = new ByteArrayOutputStream();
            int code = CliApp.run(new String[]{
                    "verify-launcher",
                    opt, file.toString(),
                    "--key-id", "k-l0",
                    "--public-key", pubB64
            }, new PrintStream(out, true, StandardCharsets.UTF_8), new PrintStream(err, true, StandardCharsets.UTF_8));
            assertEquals(0, code, "verify-launcher failed with " + opt + ": " + err);
            assertTrue(out.toString(StandardCharsets.UTF_8).contains("Launcher Manifest Verification PASSED"));
        }
    }
}
