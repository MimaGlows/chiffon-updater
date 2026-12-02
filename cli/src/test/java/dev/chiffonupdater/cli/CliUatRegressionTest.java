package dev.chiffonupdater.cli;

import dev.chiffonupdater.core.config.ConfigValidationException;
import dev.chiffonupdater.core.config.UpdaterConfig;
import dev.chiffonupdater.core.config.UpdaterConfigLoader;
import dev.chiffonupdater.core.crypto.Ed25519Keys;
import dev.chiffonupdater.core.crypto.HashUtil;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.io.ByteArrayOutputStream;
import java.io.PrintStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.KeyPair;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

class CliUatRegressionTest {

    @Test
    void loopbackHttpConfigAcceptedForCliVerifyOnlyAndRejectedByClientLoader(@TempDir Path tempDir) throws Exception {
        KeyPair pair = Ed25519Keys.generateKeyPair();
        String pub = Ed25519Keys.encodePublicKeyBase64(pair.getPublic());

        Path loopbackCfg = tempDir.resolve("loopback.json");
        Files.writeString(loopbackCfg, """
                {
                  "config_version": 1,
                  "pack_name": "Local Test",
                  "release_url": "http://127.0.0.1:8100/pack/release.json",
                  "trusted_keys": [{"key_id": "k1", "public_key": "%s"}],
                  "allowed_hosts": ["127.0.0.1"]
                }
                """.formatted(pub), StandardCharsets.UTF_8);

        // Client Mod loader must still strictly reject HTTP
        assertThrows(ConfigValidationException.class, () -> UpdaterConfigLoader.load(loopbackCfg));

        // CLI pre-publish verify loader allows loopback HTTP
        UpdaterConfig loaded = UpdaterConfigLoader.loadAllowingLoopbackHttp(loopbackCfg);
        assertEquals("http://127.0.0.1:8100/pack/release.json", loaded.releaseUrl().toASCIIString());

        // Non-loopback HTTP must still be rejected even by CLI loader
        Path remoteHttpCfg = tempDir.resolve("remote-http.json");
        Files.writeString(remoteHttpCfg, """
                {
                  "config_version": 1,
                  "pack_name": "Remote HTTP",
                  "release_url": "http://example.com/pack/release.json",
                  "trusted_keys": [{"key_id": "k1", "public_key": "%s"}],
                  "allowed_hosts": ["example.com"]
                }
                """.formatted(pub), StandardCharsets.UTF_8);
        assertThrows(ConfigValidationException.class, () -> UpdaterConfigLoader.loadAllowingLoopbackHttp(remoteHttpCfg));
    }

    @Test
    void rebuildRemovesStaleSigAndCleanRemovesStaleFiles(@TempDir Path tempDir) throws Exception {
        Path packDir = createMinimalPack(tempDir.resolve("pack"));
        Path outDir = tempDir.resolve("out");
        Files.createDirectories(outDir);
        Files.writeString(outDir.resolve("STALE-JUNK.txt"), "junk", StandardCharsets.UTF_8);
        Files.writeString(outDir.resolve("release.json.sig"), "stale-sig", StandardCharsets.UTF_8);

        RunOutput first = runCli("build",
                "--pack-dir", packDir.toString(),
                "--out-dir", outDir.toString(),
                "--base-url", "https://cdn.example.com/pack/",
                "--key-id", "k1");
        assertEquals(0, first.code(), first.err());
        assertFalse(Files.exists(outDir.resolve("release.json.sig")), "Stale release.json.sig must be removed on rebuild");
        assertTrue(first.out().contains("Removed stale release.json.sig"));
        assertTrue(Files.exists(outDir.resolve("STALE-JUNK.txt")), "Without --clean, unrelated files are warned but preserved");
        assertTrue(first.err().contains("--clean"));

        RunOutput cleaned = runCli("build",
                "--pack-dir", packDir.toString(),
                "--out-dir", outDir.toString(),
                "--base-url", "https://cdn.example.com/pack/",
                "--key-id", "k1",
                "--clean");
        assertEquals(0, cleaned.code(), cleaned.err());
        assertFalse(Files.exists(outDir.resolve("STALE-JUNK.txt")), "--clean must remove stale files");
        assertTrue(Files.exists(outDir.resolve("release.json")));
    }

    @Test
    void missingPublicKeyFileReportsFileNotFoundInsteadOfBase64Error() {
        RunOutput res = runCli("verify",
                "--release-url", "https://cdn.example.com/pack/release.json",
                "--key-id", "k1",
                "--public-key", "keys/does-not-exist.pub");
        assertEquals(CliException.EXIT_FAILURE, res.code());
        assertTrue(res.err().contains("does not exist"), "Expected file-not-found error, got: " + res.err());
        assertFalse(res.err().contains("Base64"), "Should not report Base64 error for missing .pub file: " + res.err());
    }

    @Test
    void subcommandHelpUsesToolsBinaryName() {
        for (String cmd : new String[]{"keygen", "build", "sign", "verify"}) {
            RunOutput res = runCli(cmd, "--help");
            assertEquals(0, res.code());
            assertTrue(res.out().contains("chiffon-updater-tools " + cmd), "Expected chiffon-updater-tools in " + cmd + " help");
            assertFalse(res.out().contains("chiffon-updater-cli"), "Stale binary name in " + cmd + " help");
        }
    }

    @Test
    void utf8BomConfigAcceptedByBothClientAndCliLoaders(@TempDir Path tempDir) throws Exception {
        KeyPair pair = Ed25519Keys.generateKeyPair();
        String pub = Ed25519Keys.encodePublicKeyBase64(pair.getPublic());
        String jsonBody = """
                {
                  "config_version": 1,
                  "pack_name": "BOM Test Pack",
                  "release_url": "https://cdn.example.com/pack/release.json",
                  "trusted_keys": [{"key_id": "k1", "public_key": "%s"}],
                  "allowed_hosts": ["cdn.example.com"]
                }
                """.formatted(pub);
        byte[] bodyBytes = jsonBody.getBytes(StandardCharsets.UTF_8);
        byte[] withBom = new byte[bodyBytes.length + 3];
        withBom[0] = (byte) 0xEF;
        withBom[1] = (byte) 0xBB;
        withBom[2] = (byte) 0xBF;
        System.arraycopy(bodyBytes, 0, withBom, 3, bodyBytes.length);

        Path bomCfg = tempDir.resolve("bom-config.json");
        Files.write(bomCfg, withBom);

        UpdaterConfig clientLoaded = UpdaterConfigLoader.load(bomCfg);
        assertEquals("BOM Test Pack", clientLoaded.packName());

        UpdaterConfig cliLoaded = UpdaterConfigLoader.loadAllowingLoopbackHttp(bomCfg);
        assertEquals("BOM Test Pack", cliLoaded.packName());
    }

    @Test
    void preflightErrorCodeIsNotDuplicated(@TempDir Path tempDir) throws Exception {
        Path packDir = tempDir.resolve("pack-long");
        Files.createDirectories(packDir.resolve("config"));
        String longName = "a".repeat(165) + ".toml";
        Path cfg = packDir.resolve("config").resolve(longName);
        Files.writeString(cfg, "x = 1\n", StandardCharsets.UTF_8);
        String sha = HashUtil.sha256Hex(cfg);
        String indexToml = "hash-format = \"sha256\"\n\n[[files]]\nfile = \"config/" + longName + "\"\nhash = \"" + sha + "\"\n";
        Files.writeString(packDir.resolve("index.toml"), indexToml, StandardCharsets.UTF_8);
        String idxSha = HashUtil.sha256Hex(packDir.resolve("index.toml"));
        Files.writeString(packDir.resolve("pack.toml"),
                "name = \"Demo\"\nversion = \"1.0.0\"\npack-format = \"packwiz:1.1.0\"\n\n[index]\nfile = \"index.toml\"\nhash-format = \"sha256\"\nhash = \"" + idxSha + "\"\n",
                StandardCharsets.UTF_8);

        RunOutput res = runCli("build",
                "--pack-dir", packDir.toString(),
                "--out-dir", tempDir.resolve("out").toString(),
                "--base-url", "https://cdn.example.com/pack/",
                "--key-id", "k1");
        assertEquals(CliException.EXIT_FAILURE, res.code());
        assertTrue(res.err().contains("[PATH_TOO_LONG]"));
        assertFalse(res.err().contains("[PATH_TOO_LONG] [PATH_TOO_LONG]"), "Error code prefix duplicated: " + res.err());
    }

    @Test
    void preflightDisallowedRootFileViolationIsReportedOnce(@TempDir Path tempDir) throws Exception {
        Path packDir = tempDir.resolve("pack-root-file");
        Files.createDirectories(packDir);
        Path rootFile = packDir.resolve("common.txt");
        Files.writeString(rootFile, "disallowed\n", StandardCharsets.UTF_8);
        String sha = HashUtil.sha256Hex(rootFile);
        String indexToml = "hash-format = \"sha256\"\n\n[[files]]\nfile = \"common.txt\"\nhash = \"" + sha + "\"\n";
        Files.writeString(packDir.resolve("index.toml"), indexToml, StandardCharsets.UTF_8);
        String idxSha = HashUtil.sha256Hex(packDir.resolve("index.toml"));
        Files.writeString(packDir.resolve("pack.toml"),
                "name = \"Demo\"\nversion = \"1.0.0\"\npack-format = \"packwiz:1.1.0\"\n\n[index]\nfile = \"index.toml\"\nhash-format = \"sha256\"\nhash = \"" + idxSha + "\"\n",
                StandardCharsets.UTF_8);

        RunOutput res = runCli("build",
                "--pack-dir", packDir.toString(),
                "--base-url", "https://cdn.example.com/pack/",
                "--key-id", "k1",
                "--dry-run");
        assertEquals(CliException.EXIT_FAILURE, res.code());
        long count = res.err().lines().filter(l -> l.contains("[DISALLOWED_DIRECTORY]")).count();
        assertEquals(1, count, "Expected [DISALLOWED_DIRECTORY] once, got:\n" + res.err());
    }

    @Test
    void defaultBuildRulesExcludeMcefLibrariesAndCacheAndAgreementBuildVerifyWorks(@TempDir Path tempDir) throws Exception {
        // 1. Default build rules exclude mods/mcef-libraries/** and mods/mcef-cache/**
        var rules = dev.chiffonupdater.cli.build.BuildRulesConfig.defaults();
        assertEquals(dev.chiffonupdater.cli.build.BuildRulesConfig.TargetClassification.EXCLUDED,
                rules.classify("mods/mcef-libraries/win64/libcef.dll", "mods/mcef-libraries/win64/libcef.dll", null).classification());
        assertEquals(dev.chiffonupdater.cli.build.BuildRulesConfig.TargetClassification.EXCLUDED,
                rules.classify("mods/mcef-cache/Cache/data_0", "mods/mcef-cache/Cache/data_0", null).classification());

        // 2. End-to-end build --agreement -> sign -> verify (and tamper detection)
        Path packDir = createMinimalPack(tempDir.resolve("pack-ag"));
        Path agDir = tempDir.resolve("ag-src");
        Files.createDirectories(agDir);
        Files.writeString(agDir.resolve("terms.md"), "# Terms\n\nPlease follow server rules.\n", StandardCharsets.UTF_8);
        Path agCfg = agDir.resolve("agreement.json");
        Files.writeString(agCfg, """
                {
                  "version": "1.0.0",
                  "title": { "zh_cn": "使用政策与隐私条款", "en_us": "Terms & Privacy" },
                  "content_file": "terms.md",
                  "external_links": [
                    { "label": { "zh_cn": "Minecraft EULA", "en_us": "Minecraft EULA" }, "url": "https://www.minecraft.net/en-us/eula" }
                  ]
                }
                """, StandardCharsets.UTF_8);

        Path keysDir = tempDir.resolve("keys");
        RunOutput kg = runCli("keygen", "--key-id", "ag-k1", "--out-dir", keysDir.toString());
        assertEquals(0, kg.code(), kg.err());

        Path outDir = tempDir.resolve("out-ag");
        com.sun.net.httpserver.HttpServer http = com.sun.net.httpserver.HttpServer.create(new java.net.InetSocketAddress("127.0.0.1", 0), 0);
        int port = http.getAddress().getPort();
        http.createContext("/", ex -> {
            String rel = ex.getRequestURI().getPath().replaceFirst("^/", "");
            Path f = outDir.resolve(rel).normalize();
            if (!f.startsWith(outDir) || !Files.isRegularFile(f)) {
                ex.sendResponseHeaders(404, -1);
                ex.close();
                return;
            }
            byte[] b = Files.readAllBytes(f);
            ex.sendResponseHeaders(200, b.length);
            try (var os = ex.getResponseBody()) {
                os.write(b);
            }
            ex.close();
        });
        http.start();
        try {
            RunOutput bld = runCli("build",
                    "--pack-dir", packDir.toString(),
                    "--out-dir", outDir.toString(),
                    "--base-url", "http://127.0.0.1:" + port + "/",
                    "--key-id", "ag-k1",
                    "--agreement", agCfg.toString());
            assertEquals(0, bld.code(), bld.err());

            RunOutput sgn = runCli("sign",
                    "--release", outDir.resolve("release.json").toString(),
                    "--private-key", keysDir.resolve("ag-k1.priv").toString());
            assertEquals(0, sgn.code(), sgn.err());

            RunOutput ver = runCli("verify",
                    "--release-url", "http://127.0.0.1:" + port + "/release.json",
                    "--key-id", "ag-k1",
                    "--public-key", keysDir.resolve("ag-k1.pub").toString());
            assertEquals(0, ver.code(), ver.err());
            assertTrue(ver.out().contains("agreement        : v1.0.0"), ver.out());

            // Tampering agreement markdown MUST fail verify
            Path agFile = Files.list(outDir.resolve("agreements")).findFirst().orElseThrow();
            Files.writeString(agFile, "# Tampered\n", StandardCharsets.UTF_8);
            RunOutput tampered = runCli("verify",
                    "--release-url", "http://127.0.0.1:" + port + "/release.json",
                    "--key-id", "ag-k1",
                    "--public-key", keysDir.resolve("ag-k1.pub").toString());
            assertEquals(CliException.EXIT_FAILURE, tampered.code());
            assertTrue(tampered.err().contains("agreement.content_file SHA-256 mismatch"), tampered.err());
        } finally {
            http.stop(0);
        }
    }

    private static Path createMinimalPack(Path packDir) throws Exception {
        Files.createDirectories(packDir.resolve("config"));
        Path cfg = packDir.resolve("config/demo.toml");
        Files.writeString(cfg, "enabled = true\n", StandardCharsets.UTF_8);
        String sha = HashUtil.sha256Hex(cfg);
        String indexToml = "hash-format = \"sha256\"\n\n[[files]]\nfile = \"config/demo.toml\"\nhash = \"" + sha + "\"\n";
        Files.writeString(packDir.resolve("index.toml"), indexToml, StandardCharsets.UTF_8);
        String idxSha = HashUtil.sha256Hex(packDir.resolve("index.toml"));
        Files.writeString(packDir.resolve("pack.toml"),
                "name = \"Demo\"\nversion = \"1.0.0\"\npack-format = \"packwiz:1.1.0\"\n\n[index]\nfile = \"index.toml\"\nhash-format = \"sha256\"\nhash = \"" + idxSha + "\"\n",
                StandardCharsets.UTF_8);
        return packDir;
    }

    private static RunOutput runCli(String... args) {
        ByteArrayOutputStream outBuf = new ByteArrayOutputStream();
        ByteArrayOutputStream errBuf = new ByteArrayOutputStream();
        int code = CliApp.run(args, new PrintStream(outBuf, true, StandardCharsets.UTF_8), new PrintStream(errBuf, true, StandardCharsets.UTF_8));
        return new RunOutput(code, outBuf.toString(StandardCharsets.UTF_8), errBuf.toString(StandardCharsets.UTF_8));
    }

    private record RunOutput(int code, String out, String err) {
    }
}
