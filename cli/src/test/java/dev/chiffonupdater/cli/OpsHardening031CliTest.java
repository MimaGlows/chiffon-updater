package dev.chiffonupdater.cli;

import com.sun.net.httpserver.HttpServer;
import dev.chiffonupdater.core.crypto.Ed25519Keys;
import dev.chiffonupdater.core.crypto.Ed25519Signer;
import dev.chiffonupdater.core.crypto.HashUtil;
import dev.chiffonupdater.core.crypto.TrustedKey;
import dev.chiffonupdater.core.json.JsonValue;
import dev.chiffonupdater.core.json.JsonWriter;
import dev.chiffonupdater.server.HandshakeServer;
import dev.chiffonupdater.server.ServerConfig;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.io.ByteArrayOutputStream;
import java.io.OutputStream;
import java.io.PrintStream;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.KeyPair;
import java.time.Instant;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.Executors;
import java.util.concurrent.atomic.AtomicBoolean;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * End-to-end CLI tests for v0.3.1 operational hardening:
 * <ul>
 *   <li>{@code verify --origin-url --head-only --warn-on-transient --emit-prefetch-urls}</li>
 *   <li>{@code prune --pack-dir} dry-run, {@code --apply}, {@code --keep-release}, {@code --keep-handshake-state}, {@code --emit-delete-list}</li>
 *   <li>{@code push --allow-downgrade --reason}</li>
 * </ul>
 */
class OpsHardening031CliTest {

    @Test
    void verifyHeadOnlyPublishGateDistinguishes404From514SupportsOriginRewriteAndEmitsPrefetchUrls(@TempDir Path tempDir) throws Exception {
        KeyPair keyA = Ed25519Keys.generateKeyPair();
        String pubB64 = Ed25519Keys.encodePublicKeyBase64(keyA.getPublic());

        Map<String, byte[]> originFiles = new ConcurrentHashMap<>();
        Set<String> force514 = ConcurrentHashMap.newKeySet();
        Set<String> force405OnHead = ConcurrentHashMap.newKeySet();
        AtomicBoolean simulateMissing = new AtomicBoolean(false);

        HttpServer originServer = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        originServer.setExecutor(Executors.newCachedThreadPool());
        originServer.createContext("/pack/", exchange -> {
            String rel = exchange.getRequestURI().getPath().substring("/pack/".length());
            if (force514.contains(rel)) {
                exchange.sendResponseHeaders(514, -1);
                exchange.close();
                return;
            }
            byte[] payload = originFiles.get(rel);
            if (payload == null || (simulateMissing.get() && rel.endsWith("big-pack.zip"))) {
                exchange.sendResponseHeaders(404, -1);
                exchange.close();
                return;
            }
            if ("HEAD".equalsIgnoreCase(exchange.getRequestMethod())) {
                if (force405OnHead.contains(rel)) {
                    exchange.sendResponseHeaders(405, -1);
                    exchange.close();
                    return;
                }
                exchange.getResponseHeaders().set("Content-Length", Integer.toString(payload.length));
                exchange.sendResponseHeaders(200, -1);
                exchange.close();
                return;
            }
            String range = exchange.getRequestHeaders().getFirst("Range");
            if (range != null && range.equals("bytes=0-0") && payload.length > 0) {
                exchange.getResponseHeaders().set("Content-Range", "bytes 0-0/" + payload.length);
                exchange.sendResponseHeaders(206, 1);
                try (OutputStream os = exchange.getResponseBody()) {
                    os.write(payload[0]);
                }
                return;
            }
            exchange.sendResponseHeaders(200, payload.length);
            try (OutputStream os = exchange.getResponseBody()) {
                os.write(payload);
            }
        });
        originServer.start();

        try {
            String publicBase = "https://cdn.example.invalid/pack";
            String originBase = "http://127.0.0.1:" + originServer.getAddress().getPort() + "/pack";

            byte[] smallBytes = "small-config = true\n".getBytes(StandardCharsets.UTF_8);
            byte[] bigBytes = new byte[2 * 1024 * 1024]; // 2 MiB
            bigBytes[0] = 42;
            byte[] runtimeBytes = new byte[3 * 1024 * 1024]; // 3 MiB
            runtimeBytes[0] = 7;

            String smallSha = HashUtil.sha256Hex(smallBytes);
            String bigSha = HashUtil.sha256Hex(bigBytes);
            String runtimeSha = HashUtil.sha256Hex(runtimeBytes);

            String smallRel = "files/" + smallSha.substring(0, 16) + "/small.toml";
            String bigRel = "files/" + bigSha.substring(0, 16) + "/big-pack.zip";
            String runtimeRel = "runtimes/win32-x64.tar.gz";

            originFiles.put(smallRel, smallBytes);
            originFiles.put(bigRel, bigBytes);
            originFiles.put(runtimeRel, runtimeBytes);
            force405OnHead.add(smallRel); // verify automatic 405 -> Range GET fallback

            String indexText = """
                    hash-format = "sha256"

                    [[files]]
                    file = "%s"
                    alias = "config/small.toml"
                    hash = "%s"

                    [[files]]
                    file = "%s"
                    alias = "resourcepacks/big-pack.zip"
                    hash = "%s"
                    """.formatted(smallRel, smallSha, bigRel, bigSha);
            byte[] indexBytes = indexText.getBytes(StandardCharsets.UTF_8);
            String indexSha = HashUtil.sha256Hex(indexBytes);
            String indexFile = "index-client-" + indexSha.substring(0, 8) + ".toml";
            originFiles.put(indexFile, indexBytes);

            String packText = """
                    name = "Ops031"
                    version = "1.0.0"
                    pack-format = "packwiz:1.1.0"

                    [index]
                    file = "%s"
                    hash-format = "sha256"
                    hash = "%s"
                    """.formatted(indexFile, indexSha);
            byte[] packBytes = packText.getBytes(StandardCharsets.UTF_8);
            String packSha = HashUtil.sha256Hex(packBytes);
            originFiles.put("pack.toml", packBytes);

            String releaseJson = """
                    {
                      "schema_version": 1,
                      "version": "1.0.0",
                      "channel": "stable",
                      "published": "2026-12-15T10:00:00Z",
                      "key_id": "maint-1",
                      "pack": {
                        "url": "%s/pack.toml",
                        "sha256": "%s"
                      },
                      "mcef_runtime": {
                        "win32-x64": {
                          "version": "122.1.9",
                          "url": "%s/%s",
                          "archive_sha256": "%s",
                          "archive_bytes": %d,
                          "target_dir": "mods/mcef-libraries/win64",
                          "required_files": {
                            "libcef.dll": "0000000000000000000000000000000000000000000000000000000000000000"
                          }
                        }
                      }
                    }
                    """.formatted(publicBase, packSha, publicBase, runtimeRel, runtimeSha, runtimeBytes.length);
            byte[] releaseBytes = releaseJson.getBytes(StandardCharsets.UTF_8);
            String sig = Ed25519Signer.signBase64(releaseBytes, keyA.getPrivate());
            originFiles.put("release.json", releaseBytes);
            originFiles.put("release.json.sig", sig.getBytes(StandardCharsets.UTF_8));

            Path prefetchOut = tempDir.resolve("prefetch.txt");

            // 1. Happy path: --origin-url rewrites cdn.example.invalid -> local origin, --head-only passes (incl. 405 fallback)
            CliRunResult okRun = runCli(
                    "verify",
                    "--release-url", publicBase + "/release.json",
                    "--origin-url", originBase,
                    "--key-id", "maint-1",
                    "--public-key", pubB64,
                    "--head-only",
                    "--concurrency", "4",
                    "--retries", "1",
                    "--retry-backoff-ms", "10",
                    "--emit-prefetch-urls", prefetchOut.toString()
            );
            assertEquals(0, okRun.exitCode(), okRun.err() + "\n" + okRun.out());
            assertTrue(okRun.out().contains("head_gate"), okRun.out());
            assertTrue(okRun.out().contains("missing_404=0"), okRun.out());

            // Check emitted prefetch list uses public CDN URLs, excludes release.json, prioritizes manifests -> runtime -> big.bin
            List<String> prefetchLines = Files.readAllLines(prefetchOut, StandardCharsets.UTF_8);
            assertFalse(prefetchLines.stream().anyMatch(l -> l.endsWith("/release.json") || l.endsWith(".sig")));
            assertTrue(prefetchLines.contains(publicBase + "/pack.toml"));
            assertTrue(prefetchLines.contains(publicBase + "/" + indexFile));
            assertTrue(prefetchLines.contains(publicBase + "/" + runtimeRel));
            assertTrue(prefetchLines.contains(publicBase + "/" + bigRel));
            assertFalse(prefetchLines.contains(publicBase + "/" + smallRel), "small file < 1 MiB must be excluded by default");
            assertTrue(prefetchLines.indexOf(publicBase + "/" + runtimeRel) < prefetchLines.indexOf(publicBase + "/" + bigRel));

            // 2. Real 404 fails even with --warn-on-transient
            simulateMissing.set(true);
            CliRunResult missingRun = runCli(
                    "verify",
                    "--release-url", publicBase + "/release.json",
                    "--origin-url", originBase,
                    "--key-id", "maint-1",
                    "--public-key", pubB64,
                    "--head-only",
                    "--warn-on-transient",
                    "--retries", "0"
            );
            assertEquals(1, missingRun.exitCode());
            assertTrue(missingRun.err().contains("MISSING(404)"), missingRun.err());
            simulateMissing.set(false);

            // 3. Transient 514 fails by default, passes with --warn-on-transient
            force514.add(bigRel);
            CliRunResult transientFail = runCli(
                    "verify",
                    "--release-url", publicBase + "/release.json",
                    "--origin-url", originBase,
                    "--key-id", "maint-1",
                    "--public-key", pubB64,
                    "--head-only",
                    "--retries", "1",
                    "--retry-backoff-ms", "10"
            );
            assertEquals(1, transientFail.exitCode());
            assertTrue(transientFail.err().contains("TRANSIENT(HTTP 514)"), transientFail.err());

            CliRunResult transientWarn = runCli(
                    "verify",
                    "--release-url", publicBase + "/release.json",
                    "--origin-url", originBase,
                    "--key-id", "maint-1",
                    "--public-key", pubB64,
                    "--head-only",
                    "--warn-on-transient",
                    "--retries", "1",
                    "--retry-backoff-ms", "10"
            );
            assertEquals(0, transientWarn.exitCode(), transientWarn.err());
            assertTrue(transientWarn.out().contains("transient_5xx=1"), transientWarn.out());
        } finally {
            originServer.stop(0);
        }
    }

    @Test
    void pruneDryRunGraceGuardAndApplyDeletesStaleFilesAndEmptyDirs(@TempDir Path tempDir) throws Exception {
        Path packDir = tempDir.resolve("pack");
        Files.createDirectories(packDir.resolve("files/live111111111111"));
        Files.createDirectories(packDir.resolve("files/old2222222222222"));
        Files.createDirectories(packDir.resolve("files/empty-dir-only"));

        byte[] liveFile = "live=true\n".getBytes(StandardCharsets.UTF_8);
        String liveSha = HashUtil.sha256Hex(liveFile);
        Path liveFilePath = packDir.resolve("files/live111111111111/a.toml");
        Files.write(liveFilePath, liveFile);

        byte[] staleFile = "stale=true\n".getBytes(StandardCharsets.UTF_8);
        Path staleFilePath = packDir.resolve("files/old2222222222222/stale.toml");
        Files.write(staleFilePath, staleFile);

        String idxText = """
                hash-format = "sha256"

                [[files]]
                file = "files/live111111111111/a.toml"
                alias = "config/a.toml"
                hash = "%s"
                """.formatted(liveSha);
        byte[] idxBytes = idxText.getBytes(StandardCharsets.UTF_8);
        String idxSha = HashUtil.sha256Hex(idxBytes);
        String idxFile = "index-client-" + idxSha.substring(0, 8) + ".toml";
        Files.write(packDir.resolve(idxFile), idxBytes);
        Files.writeString(packDir.resolve("index-client-deadbeef.toml"), "old index\n", StandardCharsets.UTF_8);

        String packText = """
                name = "PruneTest"
                version = "2.0.0"
                pack-format = "packwiz:1.1.0"

                [index]
                file = "%s"
                hash-format = "sha256"
                hash = "%s"
                """.formatted(idxFile, idxSha);
        byte[] packBytes = packText.getBytes(StandardCharsets.UTF_8);
        Files.write(packDir.resolve("pack.toml"), packBytes);

        String relJson = """
                {
                  "schema_version": 1,
                  "version": "2.0.0",
                  "channel": "stable",
                  "published": "2026-12-15T10:00:00Z",
                  "key_id": "maint-1",
                  "pack": {
                    "url": "https://cdn.example.com/pack/pack.toml",
                    "sha256": "%s"
                  }
                }
                """.formatted(HashUtil.sha256Hex(packBytes));
        byte[] relBytes = relJson.getBytes(StandardCharsets.UTF_8);
        Files.write(packDir.resolve("release.json"), relBytes);
        Files.writeString(packDir.resolve("release.json.sig"), "dummy-sig\n", StandardCharsets.UTF_8);

        // 1. Out-of-sync handshake-state.json must abort prune
        Path hsPath = tempDir.resolve("handshake-state.json");
        Files.writeString(hsPath, "{\"version\":\"2.0.0\",\"release_sha256\":\"" + "a".repeat(64) + "\"}\n", StandardCharsets.UTF_8);
        CliRunResult mismatch = runCli("prune", "--pack-dir", packDir.toString(), "--keep-handshake-state", hsPath.toString());
        assertEquals(1, mismatch.exitCode());
        assertTrue(mismatch.err().contains("Safety abort"), mismatch.err());

        // 2. Active grace window blocks --apply unless --keep-release matches previous_release
        long futureEpoch = Instant.now().getEpochSecond() + 600;
        String liveRelSha = HashUtil.sha256Hex(relBytes);
        Files.writeString(hsPath, """
                {
                  "version": "2.0.0",
                  "release_sha256": "%s",
                  "previous_release": {
                    "version": "1.0.0",
                    "release_sha256": "%s",
                    "valid_until_epoch": %d
                  }
                }
                """.formatted(liveRelSha, "b".repeat(64), futureEpoch), StandardCharsets.UTF_8);
        CliRunResult graceBlocked = runCli("prune", "--pack-dir", packDir.toString(), "--keep-handshake-state", hsPath.toString(), "--apply");
        assertEquals(1, graceBlocked.exitCode());
        assertTrue(graceBlocked.err().contains("grace window"), graceBlocked.err());

        // 3. Dry-run emits delete list and leaves files untouched
        Path deleteList = tempDir.resolve("delete-list.txt");
        CliRunResult dryRun = runCli("prune", "--pack-dir", packDir.toString(), "--emit-delete-list", deleteList.toString());
        assertEquals(0, dryRun.exitCode(), dryRun.err());
        assertTrue(Files.exists(staleFilePath));
        List<String> delLines = Files.readAllLines(deleteList, StandardCharsets.UTF_8);
        assertEquals(List.of("files/old2222222222222/stale.toml", "index-client-deadbeef.toml"), delLines);

        // 4. --apply deletes stale files and prunes empty directories while keeping live files
        CliRunResult applyRun = runCli("prune", "--pack-dir", packDir.toString(), "--apply");
        assertEquals(0, applyRun.exitCode(), applyRun.err());
        assertTrue(Files.exists(liveFilePath));
        assertTrue(Files.exists(packDir.resolve(idxFile)));
        assertFalse(Files.exists(staleFilePath));
        assertFalse(Files.exists(packDir.resolve("index-client-deadbeef.toml")));
        assertFalse(Files.exists(packDir.resolve("files/old2222222222222")));
        assertFalse(Files.exists(packDir.resolve("files/empty-dir-only")));
    }

    @Test
    void pushAllowDowngradeEndToEndAgainstHandshakeServer(@TempDir Path tempDir) throws Exception {
        KeyPair keyA = Ed25519Keys.generateKeyPair();
        Path dataDir = tempDir.resolve("srv");
        Files.createDirectories(dataDir);
        ServerConfig cfg = ServerConfig.builder(dataDir, List.of(TrustedKey.of("key-a-1", keyA.getPublic())))
                .bindHost("127.0.0.1")
                .port(0)
                .expectedChannel("stable")
                .build();

        try (HandshakeServer server = new HandshakeServer(cfg)) {
            server.start();
            String adminToken = server.oneTimeAdminToken().orElseThrow();
            String url = "http://127.0.0.1:" + server.port();

            Path r1 = writeSignedRelease(tempDir, "rel-1.0.0.json", "1.0.0", keyA);
            Path r2 = writeSignedRelease(tempDir, "rel-1.1.0.json", "1.1.0", keyA);

            assertEquals(0, runCli("push", "--url", url, "--release", r1.toString(), "--admin-token", adminToken).exitCode());
            assertEquals(0, runCli("push", "--url", url, "--release", r2.toString(), "--admin-token", adminToken).exitCode());

            // Missing --reason is a usage error (exit 2)
            CliRunResult missingReason = runCli("push", "--url", url, "--release", r1.toString(), "--admin-token", adminToken, "--allow-downgrade");
            assertEquals(CliException.EXIT_USAGE, missingReason.exitCode());

            // Valid audited rollback succeeds and prints anti-downgrade warning
            CliRunResult rb = runCli("push", "--url", url, "--release", r1.toString(), "--admin-token", adminToken,
                    "--allow-downgrade", "--reason", "紧急回退测试");
            assertEquals(0, rb.exitCode(), rb.err());
            assertTrue(rb.out().contains("Rolled back release pointer"), rb.out());
            assertTrue(rb.out().contains("anti-downgrade"), rb.out());
        }
    }

    private static Path writeSignedRelease(Path dir, String filename, String version, KeyPair keyA) throws Exception {
        Map<String, JsonValue> pack = new LinkedHashMap<>();
        pack.put("url", new JsonValue.JsonString("https://cdn.example.com/pack/pack.toml"));
        pack.put("sha256", new JsonValue.JsonString("0".repeat(64)));
        Map<String, JsonValue> root = new LinkedHashMap<>();
        root.put("schema_version", JsonValue.JsonNumber.of(1));
        root.put("version", new JsonValue.JsonString(version));
        root.put("channel", new JsonValue.JsonString("stable"));
        root.put("published", new JsonValue.JsonString("2026-12-15T10:00:00Z"));
        root.put("key_id", new JsonValue.JsonString("key-a-1"));
        root.put("pack", new JsonValue.JsonObject(pack));
        byte[] bytes = JsonWriter.writePretty(new JsonValue.JsonObject(root)).getBytes(StandardCharsets.UTF_8);
        Path relPath = dir.resolve(filename);
        Files.write(relPath, bytes);
        Files.writeString(Path.of(relPath + ".sig"), Ed25519Signer.signBase64(bytes, keyA.getPrivate()) + "\n", StandardCharsets.UTF_8);
        return relPath;
    }

    private record CliRunResult(int exitCode, String out, String err) {
    }

    private static CliRunResult runCli(String... args) {
        ByteArrayOutputStream outBuf = new ByteArrayOutputStream();
        ByteArrayOutputStream errBuf = new ByteArrayOutputStream();
        int code = CliApp.run(
                args,
                new PrintStream(outBuf, true, StandardCharsets.UTF_8),
                new PrintStream(errBuf, true, StandardCharsets.UTF_8)
        );
        return new CliRunResult(code, outBuf.toString(StandardCharsets.UTF_8), errBuf.toString(StandardCharsets.UTF_8));
    }
}
