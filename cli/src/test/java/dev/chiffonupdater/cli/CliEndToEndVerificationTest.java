package dev.chiffonupdater.cli;

import com.sun.net.httpserver.HttpServer;
import dev.chiffonupdater.core.crypto.HashUtil;
import dev.chiffonupdater.core.json.JsonValue;
import dev.chiffonupdater.core.json.JsonWriter;
import dev.chiffonupdater.core.json.StrictJsonParser;
import dev.chiffonupdater.core.manifest.PackTomlIndexInfo;
import dev.chiffonupdater.core.manifest.PackTomlParser;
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
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.Executors;
import java.util.concurrent.TimeUnit;
import java.util.zip.GZIPOutputStream;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * Full end-to-end CLI tests running {@code keygen -> build -> sign -> local HTTP verify},
 * A33 raw-byte signature invalidation on JSON reformatting, tamper detection, and standalone fat-JAR execution.
 */
class CliEndToEndVerificationTest {
    private HttpServer server;

    @AfterEach
    void tearDown() {
        if (server != null) {
            server.stop(0);
            server = null;
        }
    }

    @Test
    void endToEndPipeline_keygenBuildSignLocalHttpVerify_andA33ReformatRejection(@TempDir Path tempDir) throws Exception {
        // 1. keygen (outside Git repo)
        Path keyDir = tempDir.resolve("keys");
        InvocationResult keygenRes = runCli("keygen", "--key-id", "maintainer-2026-11", "--out-dir", keyDir.toString());
        assertEquals(0, keygenRes.exitCode(), "keygen stderr: " + keygenRes.stderr());

        Path privKey = keyDir.resolve("maintainer-2026-11.priv");
        Path pubKey = keyDir.resolve("maintainer-2026-11.pub");
        String pubBase64 = Files.readString(pubKey, StandardCharsets.UTF_8).trim();

        // 2. Start local HTTP server serving both /pack/ (release output) and /external/ (mod jar + ffmpeg .tgz)
        Path releaseOutDir = tempDir.resolve("release-out");
        Map<String, byte[]> externalFiles = new ConcurrentHashMap<>();
        byte[] clientModJar = "fake-client-mod-jar-contents-v5.4".getBytes(StandardCharsets.UTF_8);
        String clientModSha512 = HashUtil.sha512Hex(clientModJar);
        externalFiles.put("client-mod-5.4.jar", clientModJar);

        byte[] ffmpegBin = "fake-ffmpeg-binary-payload-v4.1".getBytes(StandardCharsets.UTF_8);
        String ffmpegBinSha256 = HashUtil.sha256Hex(ffmpegBin);
        byte[] ffmpegTgz = buildMinimalTgz("package/ffmpeg.exe", ffmpegBin);
        String ffmpegTgzSha256 = HashUtil.sha256Hex(ffmpegTgz);
        externalFiles.put("ffmpeg-win32-x64.tgz", ffmpegTgz);

        server = startFileServer(releaseOutDir, externalFiles);
        int port = server.getAddress().getPort();
        String baseUrl = "http://127.0.0.1:" + port + "/pack";

        // 3. Prepare packwiz directory with direct files (including Unicode/spaces/parens, preserve, extract)
        //    and metafiles (client + server-only)
        Path packDir = tempDir.resolve("pack-src");
        Files.createDirectories(packDir.resolve("config/chiffon-updater"));
        Files.createDirectories(packDir.resolve("resourcepacks"));
        Files.createDirectories(packDir.resolve("tacz"));
        Files.createDirectories(packDir.resolve("mods"));

        byte[] cfgBytes = "quality = \"high\"\n".getBytes(StandardCharsets.UTF_8);
        Files.write(packDir.resolve("config/client.toml"), cfgBytes);

        byte[] unicodePackBytes = "unicode-zip-bytes-中文".getBytes(StandardCharsets.UTF_8);
        Files.write(packDir.resolve("resourcepacks/测试 (光影) 资源包.zip"), unicodePackBytes);

        byte[] gunpackBytes = "gunpack-zip-bytes".getBytes(StandardCharsets.UTF_8);
        Files.write(packDir.resolve("tacz/gunpack.zip"), gunpackBytes);

        byte[] clientPwBytes = """
                name = "Client Mod"
                filename = "client-mod-5.4.jar"
                side = "both"

                [download]
                url = "http://127.0.0.1:%d/external/client-mod-5.4.jar"
                hash-format = "sha512"
                hash = "%s"
                """.formatted(port, clientModSha512).getBytes(StandardCharsets.UTF_8);
        Files.write(packDir.resolve("mods/client-mod.pw.toml"), clientPwBytes);

        byte[] serverModJar = "fake-server-mod-jar-contents-v5.4".getBytes(StandardCharsets.UTF_8);
        String serverModSha256 = HashUtil.sha256Hex(serverModJar);
        externalFiles.put("server-only-mod-5.4.jar", serverModJar);

        byte[] serverPwBytes = """
                name = "Server Only"
                filename = "server-only.jar"
                side = "server"

                [download]
                url = "http://127.0.0.1:%d/external/server-only-mod-5.4.jar"
                hash-format = "sha256"
                hash = "%s"
                """.formatted(port, serverModSha256).getBytes(StandardCharsets.UTF_8);
        Files.write(packDir.resolve("mods/server-only.pw.toml"), serverPwBytes);

        String srcIndex = """
                hash-format = "sha256"

                [[files]]
                file = "config/client.toml"
                hash = "%s"
                preserve = true

                [[files]]
                file = "resourcepacks/测试 (光影) 资源包.zip"
                hash = "%s"

                [[files]]
                file = "tacz/gunpack.zip"
                hash = "%s"
                extract = true

                [[files]]
                file = "mods/client-mod.pw.toml"
                hash = "%s"
                metafile = true

                [[files]]
                file = "mods/server-only.pw.toml"
                hash = "%s"
                metafile = true
                """.formatted(
                HashUtil.sha256Hex(cfgBytes),
                HashUtil.sha256Hex(unicodePackBytes),
                HashUtil.sha256Hex(gunpackBytes),
                HashUtil.sha256Hex(clientPwBytes),
                HashUtil.sha256Hex(serverPwBytes)
        );
        byte[] srcIndexBytes = srcIndex.getBytes(StandardCharsets.UTF_8);
        Files.write(packDir.resolve("index.toml"), srcIndexBytes);
        Files.writeString(packDir.resolve("pack.toml"), """
                name = "Chiffon E2E Pack"
                version = "5.4.0"
                pack-format = "packwiz:1.1.0"

                [index]
                file = "index.toml"
                hash-format = "sha256"
                hash = "%s"

                [versions]
                minecraft = "1.21.1"
                neoforge = "21.1.264"
                """.formatted(HashUtil.sha256Hex(srcIndexBytes)), StandardCharsets.UTF_8);

        Path ffmpegJson = tempDir.resolve("ffmpeg.json");
        Files.writeString(ffmpegJson, """
                {
                  "win32-x64": {
                    "version": "4.1.0",
                    "url": "http://127.0.0.1:%d/external/ffmpeg-win32-x64.tgz",
                    "archive_sha256": "%s",
                    "binary_path_in_archive": "package/ffmpeg.exe",
                    "binary_sha256": "%s"
                  }
                }
                """.formatted(port, ffmpegTgzSha256, ffmpegBinSha256), StandardCharsets.UTF_8);

        // 4. build
        InvocationResult buildRes = runCli(
                "build",
                "--pack-dir", packDir.toString(),
                "--out-dir", releaseOutDir.toString(),
                "--base-url", baseUrl,
                "--key-id", "maintainer-2026-11",
                "--version", "5.4.0",
                "--title-zh", "5.4.0 正式发布",
                "--title-en", "Release 5.4.0",
                "--body-zh", "## 变更\n- 新增内容寻址",
                "--body-en", "## Changes\n- Added content-addressed layout",
                "--ffmpeg", ffmpegJson.toString()
        );
        assertEquals(0, buildRes.exitCode(), "build stderr: " + buildRes.stderr());

        // 5. sign (raw bytes)
        Path releaseJsonPath = releaseOutDir.resolve("release.json");
        byte[] originalReleaseBytes = Files.readAllBytes(releaseJsonPath);
        InvocationResult signRes = runCli(
                "sign",
                "--release", releaseJsonPath.toString(),
                "--private-key", privKey.toString()
        );
        assertEquals(0, signRes.exitCode(), "sign stderr: " + signRes.stderr());
        assertTrue(Files.isRegularFile(releaseOutDir.resolve("release.json.sig")));

        // 6. verify via --key-id + --public-key against local HTTP server
        String releaseUrl = baseUrl + "/release.json";
        InvocationResult verifyRes = runCli(
                "verify",
                "--release-url", releaseUrl,
                "--key-id", "maintainer-2026-11",
                "--public-key", pubKey.toString()
        );
        assertEquals(0, verifyRes.exitCode(), "verify stderr: " + verifyRes.stderr());
        assertTrue(verifyRes.stdout().contains("Verification PASSED"), "stdout: " + verifyRes.stdout());
        assertTrue(verifyRes.stdout().contains("metafiles_ok     : 2"), "stdout: " + verifyRes.stdout());
        assertTrue(verifyRes.stdout().contains("files_ok         : 4"), "stdout: " + verifyRes.stdout());
        assertTrue(verifyRes.stdout().contains("ffmpeg_ok        : 1"), "stdout: " + verifyRes.stdout());

        // 7. verify via --config (production config shape + local --release-url override)
        Path configPath = tempDir.resolve("chiffon-updater.json");
        Files.writeString(configPath, """
                {
                  "config_version": 1,
                  "pack_name": "Chiffon E2E Pack",
                  "release_url": "https://cdn.example.com/pack/release.json",
                  "trusted_keys": [
                    { "key_id": "maintainer-2026-11", "public_key": "%s" }
                  ],
                  "allowed_hosts": ["cdn.example.com"],
                  "channel": "stable"
                }
                """.formatted(pubBase64), StandardCharsets.UTF_8);
        InvocationResult verifyWithCfg = runCli(
                "verify",
                "--config", configPath.toString(),
                "--release-url", releaseUrl
        );
        assertEquals(0, verifyWithCfg.exitCode(), "verify --config stderr: " + verifyWithCfg.stderr());

        // 8. A33: Reformatting release.json (compact whitespace) MUST break raw-byte signature verification
        JsonValue.JsonObject parsed = StrictJsonParser.parseObject(originalReleaseBytes);
        byte[] compactBytes = JsonWriter.writeCompact(parsed).getBytes(StandardCharsets.UTF_8);
        Files.write(releaseJsonPath, compactBytes);
        InvocationResult a33Compact = runCli(
                "verify",
                "--release-url", releaseUrl,
                "--key-id", "maintainer-2026-11",
                "--public-key", pubBase64
        );
        assertNotEquals(0, a33Compact.exitCode(), "A33: compact reformatting must fail verification");
        assertTrue(a33Compact.stderr().contains("SIGNATURE_VERIFICATION_FAILED"), "stderr: " + a33Compact.stderr());

        // 9. A33: Converting LF -> CRLF MUST also break raw-byte signature verification
        String crlfText = new String(originalReleaseBytes, StandardCharsets.UTF_8).replace("\n", "\r\n");
        Files.write(releaseJsonPath, crlfText.getBytes(StandardCharsets.UTF_8));
        InvocationResult a33Crlf = runCli(
                "verify",
                "--release-url", releaseUrl,
                "--key-id", "maintainer-2026-11",
                "--public-key", pubBase64
        );
        assertNotEquals(0, a33Crlf.exitCode(), "A33: LF->CRLF reformatting must fail verification");
        assertTrue(a33Crlf.stderr().contains("SIGNATURE_VERIFICATION_FAILED"), "stderr: " + a33Crlf.stderr());

        // Restore original release.json and test tamper detection downstream in the chain
        Files.write(releaseJsonPath, originalReleaseBytes);

        // 10. Tamper 1 byte in a content-addressed file -> verify MUST fail on file hash readback
        Path caCfg = releaseOutDir.resolve("files/" + HashUtil.sha256Hex(cfgBytes).substring(0, 16) + "/client.toml");
        byte[] tamperedCfg = cfgBytes.clone();
        tamperedCfg[0] ^= 0x01;
        Files.write(caCfg, tamperedCfg);
        InvocationResult tamperedFileRes = runCli(
                "verify",
                "--release-url", releaseUrl,
                "--key-id", "maintainer-2026-11",
                "--public-key", pubBase64
        );
        assertNotEquals(0, tamperedFileRes.exitCode());
        assertTrue(tamperedFileRes.stderr().contains("File hash readback verification failed")
                || tamperedFileRes.stderr().contains("Hash mismatch"), "stderr: " + tamperedFileRes.stderr());
        Files.write(caCfg, cfgBytes);

        // 11. Tamper 1 byte in index-<hash8>.toml -> verify MUST fail at INDEX_TOML stage
        PackTomlIndexInfo outPackInfo = PackTomlParser.parse(Files.readAllBytes(releaseOutDir.resolve("pack.toml")));
        Path outIndexPath = releaseOutDir.resolve(outPackInfo.file());
        byte[] origIndex = Files.readAllBytes(outIndexPath);
        byte[] tamperedIndex = origIndex.clone();
        tamperedIndex[tamperedIndex.length - 1] ^= 0x01;
        Files.write(outIndexPath, tamperedIndex);
        InvocationResult tamperedIndexRes = runCli(
                "verify",
                "--release-url", releaseUrl,
                "--key-id", "maintainer-2026-11",
                "--public-key", pubBase64
        );
        assertNotEquals(0, tamperedIndexRes.exitCode());
        assertTrue(tamperedIndexRes.stderr().contains("INDEX_HASH_MISMATCH"), "stderr: " + tamperedIndexRes.stderr());
    }

    @Test
    void standaloneFatJarExecutesInSubprocess(@TempDir Path tempDir) throws Exception {
        String cliJarPath = System.getProperty("chiffon.cli.jar");
        assertTrue(cliJarPath != null && !cliJarPath.isBlank(), "System property chiffon.cli.jar must be set by Gradle");
        assertTrue(Files.isRegularFile(Path.of(cliJarPath)), "Fat JAR must exist: " + cliJarPath);

        String javaBin = Path.of(System.getProperty("java.home"), "bin",
                System.getProperty("os.name").toLowerCase().contains("win") ? "java.exe" : "java").toString();

        Path keyOut = tempDir.resolve("jar-keys");
        Process process = new ProcessBuilder(
                javaBin, "-jar", cliJarPath,
                "keygen", "--key-id", "jar-smoke-key", "--out-dir", keyOut.toString()
        ).redirectErrorStream(true).start();

        String output = new String(process.getInputStream().readAllBytes(), StandardCharsets.UTF_8);
        assertTrue(process.waitFor(30, TimeUnit.SECONDS), "CLI subprocess timed out");
        assertEquals(0, process.exitValue(), "Fat JAR execution failed:\n" + output);
        assertTrue(output.contains("jar-smoke-key"));
        assertTrue(Files.isRegularFile(keyOut.resolve("jar-smoke-key.priv")));
        assertTrue(Files.isRegularFile(keyOut.resolve("jar-smoke-key.pub")));
    }

    private static HttpServer startFileServer(Path packRoot, Map<String, byte[]> externalFiles) throws IOException {
        HttpServer srv = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        srv.setExecutor(Executors.newCachedThreadPool());
        srv.createContext("/pack/", ex -> {
            String rawPath = ex.getRequestURI().getRawPath();
            String encodedRel = rawPath.substring("/pack/".length());
            String rel = URLDecoder.decode(encodedRel, StandardCharsets.UTF_8);
            Path target = packRoot.resolve(rel).normalize();
            if (!target.startsWith(packRoot.toAbsolutePath().normalize()) || !Files.isRegularFile(target)) {
                ex.sendResponseHeaders(404, -1);
                ex.close();
                return;
            }
            byte[] data = Files.readAllBytes(target);
            ex.sendResponseHeaders(200, data.length);
            try (OutputStream os = ex.getResponseBody()) {
                os.write(data);
            }
        });
        srv.createContext("/external/", ex -> {
            String rawPath = ex.getRequestURI().getRawPath();
            String name = rawPath.substring("/external/".length());
            byte[] data = externalFiles.get(name);
            if (data == null) {
                ex.sendResponseHeaders(404, -1);
                ex.close();
                return;
            }
            ex.sendResponseHeaders(200, data.length);
            try (OutputStream os = ex.getResponseBody()) {
                os.write(data);
            }
        });
        srv.start();
        return srv;
    }

    private static byte[] buildMinimalTgz(String entryPath, byte[] content) throws IOException {
        ByteArrayOutputStream tarBytes = new ByteArrayOutputStream();
        byte[] header = new byte[512];
        byte[] nameBytes = entryPath.getBytes(StandardCharsets.UTF_8);
        System.arraycopy(nameBytes, 0, header, 0, nameBytes.length);
        writeOctal(header, 100, 8, 0755);
        writeOctal(header, 108, 8, 0);
        writeOctal(header, 116, 8, 0);
        writeOctal(header, 124, 12, content.length);
        writeOctal(header, 136, 12, 1700000000L);
        for (int i = 148; i < 156; i++) {
            header[i] = ' ';
        }
        header[156] = '0';
        System.arraycopy("ustar\0".getBytes(StandardCharsets.US_ASCII), 0, header, 257, 6);
        System.arraycopy("00".getBytes(StandardCharsets.US_ASCII), 0, header, 263, 2);

        long checksum = 0;
        for (byte b : header) {
            checksum += (b & 0xFF);
        }
        writeOctal(header, 148, 7, checksum);
        header[155] = ' ';

        tarBytes.write(header);
        tarBytes.write(content);
        int pad = (512 - (content.length % 512)) % 512;
        if (pad > 0) {
            tarBytes.write(new byte[pad]);
        }
        tarBytes.write(new byte[1024]); // two zero EOF blocks

        ByteArrayOutputStream gzOut = new ByteArrayOutputStream();
        try (GZIPOutputStream gzos = new GZIPOutputStream(gzOut)) {
            gzos.write(tarBytes.toByteArray());
        }
        return gzOut.toByteArray();
    }

    private static void writeOctal(byte[] header, int offset, int length, long value) {
        String oct = Long.toOctalString(value);
        int digitsLen = length - 1;
        for (int i = 0; i < digitsLen; i++) {
            header[offset + i] = '0';
        }
        int start = offset + digitsLen - oct.length();
        for (int i = 0; i < oct.length(); i++) {
            header[start + i] = (byte) oct.charAt(i);
        }
        header[offset + digitsLen] = 0;
    }

    private static InvocationResult runCli(String... args) {
        ByteArrayOutputStream outBuf = new ByteArrayOutputStream();
        ByteArrayOutputStream errBuf = new ByteArrayOutputStream();
        int code = CliApp.run(
                args,
                new PrintStream(outBuf, true, StandardCharsets.UTF_8),
                new PrintStream(errBuf, true, StandardCharsets.UTF_8)
        );
        return new InvocationResult(code, outBuf.toString(StandardCharsets.UTF_8), errBuf.toString(StandardCharsets.UTF_8));
    }

    private record InvocationResult(int exitCode, String stdout, String stderr) {
    }
}
