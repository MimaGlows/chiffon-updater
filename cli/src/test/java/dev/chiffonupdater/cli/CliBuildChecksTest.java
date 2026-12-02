package dev.chiffonupdater.cli;

import dev.chiffonupdater.core.crypto.HashUtil;
import dev.chiffonupdater.core.json.JsonValue;
import dev.chiffonupdater.core.json.StrictJsonParser;
import dev.chiffonupdater.core.manifest.PackTomlIndexInfo;
import dev.chiffonupdater.core.manifest.PackTomlParser;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.PrintStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

class CliBuildChecksTest {

    @Test
    void buildAbortsOnChiffonUpdaterServerJson(@TempDir Path tempDir) throws Exception {
        Path packDir = createMinimalValidPack(tempDir.resolve("pack"));
        Files.writeString(packDir.resolve("chiffon-updater-server.json"), "{\"admin_token_hash\":\"secret\"}\n", StandardCharsets.UTF_8);
        Path outDir = tempDir.resolve("out");

        InvocationResult res = runBuild(packDir, outDir);
        assertNotEquals(0, res.exitCode());
        assertTrue(res.stderr().contains("chiffon-updater-server.json"), "stderr: " + res.stderr());
        assertFalse(Files.exists(outDir.resolve("release.json")));
    }

    @Test
    void buildAbortsOnChiffonServerDirectory(@TempDir Path tempDir) throws Exception {
        Path packDir = createMinimalValidPack(tempDir.resolve("pack"));
        Files.createDirectories(packDir.resolve("config/chiffon-server"));
        Path outDir = tempDir.resolve("out");

        InvocationResult res = runBuild(packDir, outDir);
        assertNotEquals(0, res.exitCode());
        assertTrue(res.stderr().contains("chiffon-server"), "stderr: " + res.stderr());
        assertFalse(Files.exists(outDir.resolve("release.json")));
    }

    @Test
    void buildAbortsOnAnyPrivPrivateKeyFile(@TempDir Path tempDir) throws Exception {
        Path packDir = createMinimalValidPack(tempDir.resolve("pack"));
        Files.createDirectories(packDir.resolve("mods"));
        Files.writeString(packDir.resolve("mods/maintainer-2026.PRIV"), "SECRET", StandardCharsets.UTF_8);
        Path outDir = tempDir.resolve("out");

        InvocationResult res = runBuild(packDir, outDir);
        assertNotEquals(0, res.exitCode());
        assertTrue(res.stderr().contains(".priv"), "stderr: " + res.stderr());
        assertFalse(Files.exists(outDir.resolve("release.json")));
    }

    @Test
    void a15_buildRejectsCaseInsensitiveDuplicatePaths(@TempDir Path tempDir) throws Exception {
        Path packDir = tempDir.resolve("pack");
        Files.createDirectories(packDir.resolve("config"));
        byte[] content = "a = 1\n".getBytes(StandardCharsets.UTF_8);
        Files.write(packDir.resolve("config/Example.toml"), content);
        String h = HashUtil.sha256Hex(content);

        // Two entries differing only in letter case (triggers FR-7.2 on all OSes including Windows)
        String indexToml = """
                hash-format = "sha256"

                [[files]]
                file = "config/Example.toml"
                hash = "%s"

                [[files]]
                file = "config/example.toml"
                hash = "%s"
                """.formatted(h, h);
        writePackAndIndex(packDir, indexToml);

        InvocationResult res = runBuild(packDir, tempDir.resolve("out"));
        assertNotEquals(0, res.exitCode());
        assertTrue(res.stderr().contains("Case-insensitive"), "stderr: " + res.stderr());
    }

    @Test
    void a15_buildRejectsPwTomlCaseInsensitiveCollisionWithDirectFile(@TempDir Path tempDir) throws Exception {
        Path packDir = tempDir.resolve("pack");
        Files.createDirectories(packDir.resolve("mods"));

        byte[] jarBytes = "jar-data".getBytes(StandardCharsets.UTF_8);
        Files.write(packDir.resolve("mods/CoolMod.jar"), jarBytes);
        String jarSha = HashUtil.sha256Hex(jarBytes);

        byte[] pwBytes = """
                name = "CoolMod"
                filename = "coolmod.jar"
                side = "both"

                [download]
                url = "https://cdn.example.com/mods/coolmod.jar"
                hash-format = "sha256"
                hash = "%s"
                """.formatted(jarSha).getBytes(StandardCharsets.UTF_8);
        Files.write(packDir.resolve("mods/coolmod.pw.toml"), pwBytes);

        String indexToml = """
                hash-format = "sha256"

                [[files]]
                file = "mods/CoolMod.jar"
                hash = "%s"

                [[files]]
                file = "mods/coolmod.pw.toml"
                hash = "%s"
                metafile = true
                """.formatted(jarSha, HashUtil.sha256Hex(pwBytes));
        writePackAndIndex(packDir, indexToml);

        InvocationResult res = runBuild(packDir, tempDir.resolve("out"));
        assertNotEquals(0, res.exitCode());
        assertTrue(res.stderr().contains("Case-insensitive"), "stderr: " + res.stderr());
    }

    @Test
    void a15_buildRejectsRelativePathOver140AndTotalPathOver248(@TempDir Path tempDir) throws Exception {
        // Case 1: P1-8 strict build-time relative path > 140 chars (via index.toml entry)
        Path packRel = tempDir.resolve("pack-rel");
        Files.createDirectories(packRel.resolve("config"));
        String longRel = "config/" + "a".repeat(135) + ".toml"; // 147 chars > 140
        String dummySha = "b".repeat(64);
        String indexTooLongRel = """
                hash-format = "sha256"

                [[files]]
                file = "%s"
                hash = "%s"
                """.formatted(longRel, dummySha);
        writePackAndIndex(packRel, indexTooLongRel);

        InvocationResult relRes = runBuild(packRel, tempDir.resolve("out-rel"));
        assertNotEquals(0, relRes.exitCode());
        assertTrue(relRes.stderr().contains("140") || relRes.stderr().contains("exceeds limit"), "stderr: " + relRes.stderr());

        // Case 2: Relative path <= 140 chars (129 chars) but total path with assumed instance root > 248 chars
        Path packTotal = tempDir.resolve("pack-total");
        String subDir = "config/" + "d".repeat(45) + "/" + "e".repeat(45);
        Files.createDirectories(packTotal.resolve(subDir));
        String fileRel = subDir + "/" + "f".repeat(25) + ".toml"; // 7+45+1+45+1+25+5 = 129 chars <= 140
        byte[] data = "ok".getBytes(StandardCharsets.UTF_8);
        Files.write(packTotal.resolve(fileRel), data);
        String indexTotal = """
                hash-format = "sha256"

                [[files]]
                file = "%s"
                hash = "%s"
                """.formatted(fileRel, HashUtil.sha256Hex(data));
        writePackAndIndex(packTotal, indexTotal);

        // Construct an assumed instance root pushing total length > 248 chars
        Path longAssumedRoot = tempDir.resolve("x".repeat(60)).resolve("y".repeat(60));
        InvocationResult totalRes = runCli(
                "build",
                "--pack-dir", packTotal.toString(),
                "--out-dir", tempDir.resolve("out-total").toString(),
                "--base-url", "https://cdn.example.com/pack",
                "--key-id", "maintainer-2026-01",
                "--assumed-instance-root", longAssumedRoot.toString()
        );
        assertNotEquals(0, totalRes.exitCode());
        assertTrue(totalRes.stderr().contains("248") || totalRes.stderr().contains("PATH_TOO_LONG"), "stderr: " + totalRes.stderr());
    }

    @Test
    void a15_buildRejectsWindowsReservedNamesAndIllegalCharacters(@TempDir Path tempDir) throws Exception {
        String[] forbiddenPaths = {
                "config/CON.toml",
                "config/nul.json",
                "config/COM1.cfg",
                "config/bad:name.toml",
                "config/bad?.toml",
                "config/trailing."
        };
        String dummySha = "c".repeat(64);

        for (int i = 0; i < forbiddenPaths.length; i++) {
            Path packDir = tempDir.resolve("pack-bad-" + i);
            Files.createDirectories(packDir);
            String indexToml = """
                    hash-format = "sha256"

                    [[files]]
                    file = "%s"
                    hash = "%s"
                    """.formatted(forbiddenPaths[i], dummySha);
            writePackAndIndex(packDir, indexToml);

            InvocationResult res = runBuild(packDir, tempDir.resolve("out-bad-" + i));
            assertNotEquals(0, res.exitCode(), "Expected rejection for: " + forbiddenPaths[i]);
        }
    }

    @Test
    void fr99_buildDetectsOversizedFileWarnsAndWritesMaxFileBytes(@TempDir Path tempDir) throws Exception {
        Path packDir = tempDir.resolve("pack-large");
        Files.createDirectories(packDir.resolve("resourcepacks"));
        byte[] bigData = new byte[3000];
        for (int i = 0; i < bigData.length; i++) {
            bigData[i] = (byte) (i & 0xFF);
        }
        Files.write(packDir.resolve("resourcepacks/hd-pack.zip"), bigData);
        String indexToml = """
                hash-format = "sha256"

                [[files]]
                file = "resourcepacks/hd-pack.zip"
                hash = "%s"
                """.formatted(HashUtil.sha256Hex(bigData));
        writePackAndIndex(packDir, indexToml);

        Path outDir = tempDir.resolve("out-large");
        // Lower default threshold to 2048 bytes in test to verify >512MB warning & max_file_bytes emission
        InvocationResult res = runCli(
                "build",
                "--pack-dir", packDir.toString(),
                "--out-dir", outDir.toString(),
                "--base-url", "https://cdn.example.com/pack",
                "--key-id", "maintainer-2026-01",
                "--default-max-file-bytes", "2048"
        );
        assertEquals(0, res.exitCode(), "stderr: " + res.stderr());
        assertTrue(res.stdout().contains("[WARN]"), "Expected oversize warning in stdout: " + res.stdout());
        assertTrue(res.stdout().contains("max_file_bytes"), "stdout: " + res.stdout());

        JsonValue.JsonObject releaseObj = StrictJsonParser.parseObject(Files.readAllBytes(outDir.resolve("release.json")));
        JsonValue.JsonNumber maxBytesNum = (JsonValue.JsonNumber) releaseObj.get("max_file_bytes");
        assertTrue(maxBytesNum.asLongExact() >= 3000L, "max_file_bytes must accommodate largest file");

        // Explicit --max-file-bytes smaller than largest file must fail
        InvocationResult tooSmall = runCli(
                "build",
                "--pack-dir", packDir.toString(),
                "--out-dir", tempDir.resolve("out-too-small").toString(),
                "--base-url", "https://cdn.example.com/pack",
                "--key-id", "maintainer-2026-01",
                "--max-file-bytes", "1024"
        );
        assertNotEquals(0, tooSmall.exitCode());
        assertTrue(tooSmall.stderr().contains("smaller than largest file"), "stderr: " + tooSmall.stderr());
    }

    @Test
    void buildOutputsContentAddressedLayoutAndReleaseJson(@TempDir Path tempDir) throws Exception {
        Path packDir = tempDir.resolve("pack-ca");
        Files.createDirectories(packDir.resolve("config/chiffon-updater"));
        Files.createDirectories(packDir.resolve("mods"));

        byte[] bgBytes = "png-placeholder-bytes".getBytes(StandardCharsets.UTF_8);
        Files.write(packDir.resolve("config/chiffon-updater/background.png"), bgBytes);
        String bgSha = HashUtil.sha256Hex(bgBytes);

        byte[] pwBytes = """
                name = "Sodium"
                filename = "sodium-0.6.jar"
                side = "client"

                [download]
                url = "https://cdn.modrinth.com/data/sodium/sodium-0.6.jar"
                hash-format = "sha256"
                hash = "%s"
                """.formatted(HashUtil.sha256Hex("sodium-jar".getBytes(StandardCharsets.UTF_8)))
                .getBytes(StandardCharsets.UTF_8);
        Files.write(packDir.resolve("mods/sodium.pw.toml"), pwBytes);
        String pwSha = HashUtil.sha256Hex(pwBytes);

        String indexToml = """
                hash-format = "sha256"

                [[files]]
                file = "config/chiffon-updater/background.png"
                hash = "%s"

                [[files]]
                file = "mods/sodium.pw.toml"
                hash = "%s"
                metafile = true
                """.formatted(bgSha, pwSha);
        writePackAndIndex(packDir, indexToml);

        Path ffmpegJson = tempDir.resolve("ffmpeg.json");
        Files.writeString(ffmpegJson, """
                {
                  "win32-x64": {
                    "version": "4.1.0",
                    "url": "https://registry.npmmirror.com/@ffmpeg-installer/win32-x64/-/win32-x64-4.1.0.tgz",
                    "archive_sha256": "%s",
                    "binary_path_in_archive": "package/ffmpeg.exe",
                    "binary_sha256": "%s"
                  }
                }
                """.formatted("1".repeat(64), "2".repeat(64)), StandardCharsets.UTF_8);

        Path outDir = tempDir.resolve("out-ca");
        InvocationResult res = runCli(
                "build",
                "--pack-dir", packDir.toString(),
                "--out-dir", outDir.toString(),
                "--base-url", "https://cdn.example.com/pack",
                "--key-id", "maintainer-2026-01",
                "--version", "5.4.0",
                "--title-zh", "5.4.0 更新公告",
                "--title-en", "Update 5.4.0",
                "--body-zh", "## 更新内容\n- 修复冲突",
                "--body-en", "## Changelog\n- Fixed conflicts",
                "--ffmpeg", ffmpegJson.toString()
        );
        assertEquals(0, res.exitCode(), "stderr: " + res.stderr());

        // Verify content-addressed direct file: files/<sha256前16>/<原名>
        Path caFile = outDir.resolve("files/" + bgSha.substring(0, 16) + "/background.png");
        assertTrue(Files.isRegularFile(caFile));
        assertEquals(bgSha, HashUtil.sha256Hex(caFile));

        // Verify versioned .pw.toml: mods/sodium-<hash8>.pw.toml
        Path versionedPw = outDir.resolve("mods/sodium-" + pwSha.substring(0, 8) + ".pw.toml");
        assertTrue(Files.isRegularFile(versionedPw));

        // Verify pack.toml references index-<hash8>.toml
        byte[] outPackBytes = Files.readAllBytes(outDir.resolve("pack.toml"));
        PackTomlIndexInfo outPackInfo = PackTomlParser.parse(outPackBytes);
        assertTrue(outPackInfo.file().startsWith("index-") && outPackInfo.file().endsWith(".toml"));
        assertEquals(outPackInfo.hash(), HashUtil.sha256Hex(outDir.resolve(outPackInfo.file())));

        // Verify release.json fields (§12.2)
        JsonValue.JsonObject releaseObj = StrictJsonParser.parseObject(Files.readAllBytes(outDir.resolve("release.json")));
        assertEquals("5.4.0", ((JsonValue.JsonString) releaseObj.get("version")).value());
        JsonValue.JsonObject packObj = (JsonValue.JsonObject) releaseObj.get("pack");
        assertEquals("https://cdn.example.com/pack/pack.toml", ((JsonValue.JsonString) packObj.get("url")).value());
        assertEquals(HashUtil.sha256Hex(outPackBytes), ((JsonValue.JsonString) packObj.get("sha256")).value());
        JsonValue.JsonObject annObj = (JsonValue.JsonObject) releaseObj.get("announcement");
        assertEquals("5.4.0 更新公告", ((JsonValue.JsonString) ((JsonValue.JsonObject) annObj.get("title")).get("zh_cn")).value());
        assertEquals("Update 5.4.0", ((JsonValue.JsonString) ((JsonValue.JsonObject) annObj.get("title")).get("en_us")).value());
        assertTrue(((JsonValue.JsonObject) releaseObj.get("ffmpeg")).members().containsKey("win32-x64"));
    }

    private static Path createMinimalValidPack(Path packDir) throws IOException {
        Files.createDirectories(packDir.resolve("config"));
        byte[] cfg = "enabled = true\n".getBytes(StandardCharsets.UTF_8);
        Files.write(packDir.resolve("config/sample.toml"), cfg);
        String indexToml = """
                hash-format = "sha256"

                [[files]]
                file = "config/sample.toml"
                hash = "%s"
                """.formatted(HashUtil.sha256Hex(cfg));
        writePackAndIndex(packDir, indexToml);
        return packDir;
    }

    private static void writePackAndIndex(Path packDir, String indexToml) throws IOException {
        byte[] indexBytes = indexToml.getBytes(StandardCharsets.UTF_8);
        Files.write(packDir.resolve("index.toml"), indexBytes);
        String packToml = """
                name = "Test Modpack"
                version = "1.0.0"
                pack-format = "packwiz:1.1.0"

                [index]
                file = "index.toml"
                hash-format = "sha256"
                hash = "%s"

                [versions]
                minecraft = "1.21.1"
                neoforge = "21.1.264"
                """.formatted(HashUtil.sha256Hex(indexBytes));
        Files.writeString(packDir.resolve("pack.toml"), packToml, StandardCharsets.UTF_8);
    }

    private static InvocationResult runBuild(Path packDir, Path outDir) {
        return runCli(
                "build",
                "--pack-dir", packDir.toString(),
                "--out-dir", outDir.toString(),
                "--base-url", "https://cdn.example.com/pack",
                "--key-id", "maintainer-2026-01"
        );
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
