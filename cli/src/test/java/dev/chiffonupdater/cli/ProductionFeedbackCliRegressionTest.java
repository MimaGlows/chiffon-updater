package dev.chiffonupdater.cli;

import com.sun.net.httpserver.HttpServer;
import dev.chiffonupdater.cli.build.ModDependencyChecker;
import dev.chiffonupdater.cli.build.PackPreFlightChecker;
import dev.chiffonupdater.core.crypto.HashUtil;
import dev.chiffonupdater.core.packwiz.IndexFileEntry;
import dev.chiffonupdater.core.packwiz.IndexToml;
import dev.chiffonupdater.core.packwiz.IndexTomlParser;
import dev.chiffonupdater.core.security.PathSafetyPolicy;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.PrintStream;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.zip.ZipEntry;
import java.util.zip.ZipOutputStream;

import static org.junit.jupiter.api.Assertions.*;

/**
 * Regression tests for CLI production feedback items P2 #6 (User-Agent), P2 #7 (extract-dir),
 * P3 #8 (volatile config defaults), and P3 #9 (NeoForge mod dependency closure check).
 */
class ProductionFeedbackCliRegressionTest {

    @Test
    void p2_6_verifyCommandSendsConsistentChiffonUpdaterUserAgent(@TempDir Path tempDir) throws Exception {
        Path keyDir = tempDir.resolve("keys");
        Path packDir = tempDir.resolve("pack");
        Path outDir = tempDir.resolve("out");
        Files.createDirectories(packDir.resolve("mods"));

        byte[] modBytes = "simple-mod-bytes".getBytes(StandardCharsets.UTF_8);
        Files.write(packDir.resolve("mods/hello.jar"), modBytes);
        writePackAndIndex(packDir, "1.0.0", """
                hash-format = "sha256"
                [[files]]
                file = "mods/hello.jar"
                hash = "%s"
                """.formatted(HashUtil.sha256Hex(modBytes)));

        assertEquals(0, runCli("keygen", "--out-dir", keyDir.toString(), "--key-id", "k1").exitCode());

        HttpServer server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        try {
            int port = server.getAddress().getPort();
            String baseUrl = "http://127.0.0.1:" + port + "/pack/";

            assertEquals(0, runCli(
                    "build",
                    "--pack-dir", packDir.toString(),
                    "--out-dir", outDir.toString(),
                    "--base-url", baseUrl,
                    "--key-id", "k1"
            ).exitCode());
            assertEquals(0, runCli(
                    "sign",
                    "--release", outDir.resolve("release.json").toString(),
                    "--private-key", keyDir.resolve("k1.priv").toString()
            ).exitCode());

            // Simulate CDN UA whitelist requiring "ChiffonUpdater/" (returns HTTP 403 otherwise)
            server.createContext("/pack/", exchange -> {
                String ua = exchange.getRequestHeaders().getFirst("User-Agent");
                if (ua == null || !ua.startsWith("ChiffonUpdater/")) {
                    exchange.sendResponseHeaders(403, -1);
                    exchange.close();
                    return;
                }
                String rel = exchange.getRequestURI().getPath().substring("/pack/".length());
                Path file = outDir.resolve(rel).normalize();
                if (!Files.isRegularFile(file)) {
                    exchange.sendResponseHeaders(404, -1);
                    exchange.close();
                    return;
                }
                byte[] bytes = Files.readAllBytes(file);
                exchange.sendResponseHeaders(200, bytes.length);
                exchange.getResponseBody().write(bytes);
                exchange.close();
            });
            server.start();

            CliResult verifyRes = runCli(
                    "verify",
                    "--release-url", baseUrl + "release.json",
                    "--key-id", "k1",
                    "--public-key", keyDir.resolve("k1.pub").toString()
            );
            assertEquals(0, verifyRes.exitCode(), "verify must pass UA whitelist: " + verifyRes.stderr());
        } finally {
            server.stop(0);
        }
    }

    @Test
    void p2_7_buildAllowsRootExtractArchiveWithValidExtractDirAndRejectsDisallowedExtractDir(@TempDir Path tempDir)
            throws Exception {
        Path packOk = tempDir.resolve("pack-ok");
        Path outOk = tempDir.resolve("out-ok");
        Files.createDirectories(packOk);

        byte[] zipBytes = buildZip(Map.of("gunpack/ak47.json", "{}".getBytes(StandardCharsets.UTF_8)));
        Files.write(packOk.resolve("tacz.zip"), zipBytes);
        writePackAndIndex(packOk, "5.3.5", """
                hash-format = "sha256"
                [[files]]
                file = "tacz.zip"
                hash = "%s"
                extract = true
                extract-dir = "tacz"
                """.formatted(HashUtil.sha256Hex(zipBytes)));

        CliResult okRes = runCli(
                "build",
                "--pack-dir", packOk.toString(),
                "--out-dir", outOk.toString(),
                "--base-url", "https://cdn.example.com/pack/",
                "--key-id", "k1"
        );
        assertEquals(0, okRes.exitCode(), "Root archive with valid extract-dir='tacz' must build: " + okRes.stderr());

        // Now test disallowed extract-dir -> must fail at build time!
        Path packBad = tempDir.resolve("pack-bad");
        Path outBad = tempDir.resolve("out-bad");
        Files.createDirectories(packBad);
        Files.write(packBad.resolve("bad.zip"), zipBytes);
        writePackAndIndex(packBad, "5.3.5", """
                hash-format = "sha256"
                [[files]]
                file = "bad.zip"
                hash = "%s"
                extract = true
                extract-dir = "evil_top_dir"
                """.formatted(HashUtil.sha256Hex(zipBytes)));

        CliResult badRes = runCli(
                "build",
                "--pack-dir", packBad.toString(),
                "--out-dir", outBad.toString(),
                "--base-url", "https://cdn.example.com/pack/",
                "--key-id", "k1"
        );
        assertNotEquals(0, badRes.exitCode(), "Disallowed extract-dir must fail pre-flight check");
        assertTrue(badRes.stderr().contains("evil_top_dir"), badRes.stderr());
    }

    @Test
    void p3_8_buildExcludesRuntimeTimestampFilesAndAutoPreservesVolatileConfigs(@TempDir Path tempDir)
            throws Exception {
        Path packDir = tempDir.resolve("pack");
        Path outDir = tempDir.resolve("out");
        Files.createDirectories(packDir.resolve("config/drippyloadingscreen"));
        Files.createDirectories(packDir.resolve("config/mcef"));
        Files.createDirectories(packDir.resolve("config/fancymenu"));

        byte[] earlyRef = "timestamp=123\n".getBytes(StandardCharsets.UTF_8);
        byte[] mcefProps = "cache=1\n".getBytes(StandardCharsets.UTF_8);
        byte[] fmlToml = "defaultConfigPath = \"defaultconfigs\"\n".getBytes(StandardCharsets.UTF_8);
        byte[] fancyCfg = "theme = \"dark\"\n".getBytes(StandardCharsets.UTF_8);
        byte[] normalCfg = "normal = true\n".getBytes(StandardCharsets.UTF_8);

        Files.write(packDir.resolve("config/drippyloadingscreen/early_window_reference.properties"), earlyRef);
        Files.write(packDir.resolve("config/mcef/mcef.properties"), mcefProps);
        Files.write(packDir.resolve("config/fml.toml"), fmlToml);
        Files.write(packDir.resolve("config/fancymenu/options.txt"), fancyCfg);
        Files.write(packDir.resolve("config/normal-mod.toml"), normalCfg);

        writePackAndIndex(packDir, "5.3.5", """
                hash-format = "sha256"
                [[files]]
                file = "config/drippyloadingscreen/early_window_reference.properties"
                hash = "%s"
                [[files]]
                file = "config/mcef/mcef.properties"
                hash = "%s"
                [[files]]
                file = "config/fml.toml"
                hash = "%s"
                [[files]]
                file = "config/fancymenu/options.txt"
                hash = "%s"
                [[files]]
                file = "config/normal-mod.toml"
                hash = "%s"
                """.formatted(
                HashUtil.sha256Hex(earlyRef),
                HashUtil.sha256Hex(mcefProps),
                HashUtil.sha256Hex(fmlToml),
                HashUtil.sha256Hex(fancyCfg),
                HashUtil.sha256Hex(normalCfg)
        ));

        CliResult res = runCli(
                "build",
                "--pack-dir", packDir.toString(),
                "--out-dir", outDir.toString(),
                "--base-url", "https://cdn.example.com/pack/",
                "--key-id", "k1"
        );
        assertEquals(0, res.exitCode(), res.stderr());

        Path clientIndexPath = Files.list(outDir)
                .filter(p -> p.getFileName().toString().startsWith("index-client-"))
                .findFirst().orElseThrow();
        IndexToml idx = IndexTomlParser.parse(Files.readAllBytes(clientIndexPath), new PathSafetyPolicy());

        Map<String, IndexFileEntry> byTarget = new java.util.LinkedHashMap<>();
        for (IndexFileEntry e : idx.files()) {
            byTarget.put(e.effectiveLocalRelativePath(), e);
        }

        assertFalse(byTarget.containsKey("config/drippyloadingscreen/early_window_reference.properties"));
        assertFalse(byTarget.containsKey("config/mcef/mcef.properties"));
        assertTrue(byTarget.get("config/fml.toml").preserve(), "config/fml.toml should default to preserve=true");
        assertTrue(byTarget.get("config/fancymenu/options.txt").preserve(), "config/fancymenu/** should default to preserve=true");
        assertFalse(byTarget.get("config/normal-mod.toml").preserve(), "Normal config should not be auto-preserved");
    }

    @Test
    void p3_9_modDependencyCheckerCatchesVersionMismatchAndIncompatibilityAndAllowsSkipFlag(@TempDir Path tempDir)
            throws Exception {
        Path packDir = tempDir.resolve("pack");
        Path outDir = tempDir.resolve("out");
        Files.createDirectories(packDir.resolve("mods"));

        // Reproduces exact production conflicts:
        // 1) t_and_t requires cristellib [3.1.7,) but actual is 3.0.3
        // 2) supplementaries is incompatible with sodium (,0.8.12-beta.1) and actual sodium is 0.6.13
        byte[] cristelJar = buildModJar("cristellib", "3.0.3", "");
        byte[] tandtJar = buildModJar("t_and_t", "1.13.0", """
                [[dependencies.t_and_t]]
                modId = "cristellib"
                type = "required"
                versionRange = "[3.1.7,)"
                side = "BOTH"
                """);
        byte[] sodiumJar = buildModJar("sodium", "0.6.13", "");
        byte[] suppJar = buildModJar("supplementaries", "3.2.0", """
                [[dependencies.supplementaries]]
                modId = "sodium"
                type = "incompatible"
                versionRange = "(,0.8.12-beta.1)"
                side = "CLIENT"
                """);

        Files.write(packDir.resolve("mods/cristellib.jar"), cristelJar);
        Files.write(packDir.resolve("mods/t_and_t.jar"), tandtJar);
        Files.write(packDir.resolve("mods/sodium.jar"), sodiumJar);
        Files.write(packDir.resolve("mods/supplementaries.jar"), suppJar);

        writePackAndIndex(packDir, "5.3.5", """
                hash-format = "sha256"
                [[files]]
                file = "mods/cristellib.jar"
                hash = "%s"
                [[files]]
                file = "mods/t_and_t.jar"
                hash = "%s"
                [[files]]
                file = "mods/sodium.jar"
                hash = "%s"
                [[files]]
                file = "mods/supplementaries.jar"
                hash = "%s"
                """.formatted(
                HashUtil.sha256Hex(cristelJar),
                HashUtil.sha256Hex(tandtJar),
                HashUtil.sha256Hex(sodiumJar),
                HashUtil.sha256Hex(suppJar)
        ));

        // 1. Default build MUST fail and report both cristellib & sodium conflicts
        CliResult failRes = runCli(
                "build",
                "--pack-dir", packDir.toString(),
                "--out-dir", outDir.toString(),
                "--base-url", "https://cdn.example.com/pack/",
                "--key-id", "k1"
        );
        assertNotEquals(0, failRes.exitCode(), "Build should fail on mod dependency conflict");
        assertTrue(failRes.stderr().contains("cristellib"), failRes.stderr());
        assertTrue(failRes.stderr().contains("sodium"), failRes.stderr());

        // 2. --skip-dep-check allows explicit bypass
        CliResult skipRes = runCli(
                "build",
                "--pack-dir", packDir.toString(),
                "--out-dir", outDir.toString(),
                "--base-url", "https://cdn.example.com/pack/",
                "--key-id", "k1",
                "--skip-dep-check"
        );
        assertEquals(0, skipRes.exitCode(), "--skip-dep-check should bypass dep check: " + skipRes.stderr());

        // 3. Unit-check Maven version range logic directly
        assertTrue(ModDependencyChecker.matchesVersionRange("3.1.7", "[3.1.7,)"));
        assertFalse(ModDependencyChecker.matchesVersionRange("3.0.3", "[3.1.7,)"));
        assertTrue(ModDependencyChecker.matchesVersionRange("1.47.0", "[1.47.0,1.47.0]"));
        assertFalse(ModDependencyChecker.matchesVersionRange("1.40.16", "[1.47.0,1.47.0]"));
        assertTrue(ModDependencyChecker.matchesVersionRange("0.6.13", "(,0.8.12-beta.1)"));
        assertFalse(ModDependencyChecker.matchesVersionRange("0.8.12", "(,0.8.12-beta.1)"));
    }

    private record CliResult(int exitCode, String stdout, String stderr) {
    }

    private static CliResult runCli(String... args) {
        ByteArrayOutputStream outBuf = new ByteArrayOutputStream();
        ByteArrayOutputStream errBuf = new ByteArrayOutputStream();
        int code = CliApp.run(
                args,
                new PrintStream(outBuf, true, StandardCharsets.UTF_8),
                new PrintStream(errBuf, true, StandardCharsets.UTF_8)
        );
        return new CliResult(
                code,
                outBuf.toString(StandardCharsets.UTF_8),
                errBuf.toString(StandardCharsets.UTF_8)
        );
    }

    private static void writePackAndIndex(Path packDir, String version, String indexToml) throws IOException {
        byte[] idxBytes = indexToml.getBytes(StandardCharsets.UTF_8);
        Files.write(packDir.resolve("index.toml"), idxBytes);
        String packToml = """
                name = "Test Pack"
                version = "%s"
                pack-format = "packwiz:1.1.0"
                [index]
                file = "index.toml"
                hash-format = "sha256"
                hash = "%s"
                [versions]
                minecraft = "1.21.1"
                neoforge = "21.1.264"
                """.formatted(version, HashUtil.sha256Hex(idxBytes));
        Files.writeString(packDir.resolve("pack.toml"), packToml, StandardCharsets.UTF_8);
    }

    private static byte[] buildModJar(String modId, String version, String extraDepsToml) throws IOException {
        String modsToml = """
                modLoader = "javafml"
                loaderVersion = "[4,)"
                license = "MIT"
                [[mods]]
                modId = "%s"
                version = "%s"
                %s
                """.formatted(modId, version, extraDepsToml);
        return buildZip(Map.of("META-INF/neoforge.mods.toml", modsToml.getBytes(StandardCharsets.UTF_8)));
    }

    private static byte[] buildZip(Map<String, byte[]> entries) throws IOException {
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        try (ZipOutputStream zos = new ZipOutputStream(out)) {
            for (Map.Entry<String, byte[]> e : entries.entrySet()) {
                zos.putNextEntry(new ZipEntry(e.getKey()));
                zos.write(e.getValue());
                zos.closeEntry();
            }
        }
        return out.toByteArray();
    }
}
