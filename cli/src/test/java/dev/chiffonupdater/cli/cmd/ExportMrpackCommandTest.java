package dev.chiffonupdater.cli.cmd;

import com.sun.net.httpserver.HttpServer;
import dev.chiffonupdater.cli.CliApp;
import dev.chiffonupdater.cli.CliException;
import dev.chiffonupdater.core.crypto.Ed25519Keys;
import dev.chiffonupdater.core.json.JsonValue;
import dev.chiffonupdater.core.json.StrictJsonParser;
import dev.chiffonupdater.core.modrinth.ModrinthApiClient;
import dev.chiffonupdater.core.modrinth.ModrinthClientConfig;
import dev.chiffonupdater.core.mrpack.ModrinthOfficialUpdaterResolver;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.OutputStream;
import java.io.PrintStream;
import java.net.InetSocketAddress;
import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.KeyPair;
import java.time.Clock;
import java.time.Duration;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.Set;
import java.util.zip.ZipEntry;
import java.util.zip.ZipInputStream;
import java.util.zip.ZipOutputStream;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * End-to-end offline tests for {@code chiffon-updater-tools export-mrpack}.
 */
class ExportMrpackCommandTest {
    private static final String TEST_PROJECT_ID = "ChifCli01";
    private static final String VALID_SHA512 = "e".repeat(128);
    private static final String VALID_SHA1 = "f".repeat(40);

    @Test
    void defaultModeBlocksPlaceholderProjectIdClearlyAndLocalOverrideExportsWithProminentWarning(@TempDir Path tempDir) throws Exception {
        KeyPair keyA = Ed25519Keys.generateKeyPair();
        String pubB64 = Ed25519Keys.encodePublicKeyBase64(keyA.getPublic());
        Path configFile = tempDir.resolve("chiffon-updater.json");
        Files.writeString(configFile, """
                {
                  "config_version": 1,
                  "pack_name": "CLI Pack",
                  "release_url": "https://pack.example.com/pack/release.json",
                  "trusted_keys": [
                    { "key_id": "key-a", "public_key": "%s" }
                  ],
                  "allowed_hosts": ["pack.example.com", "cdn.modrinth.com"]
                }
                """.formatted(pubB64), StandardCharsets.UTF_8);

        Path outDir = tempDir.resolve("out");

        // 1. Default CliApp invocation hits placeholder ID and fails cleanly with helpful hint
        ByteArrayOutputStream out1 = new ByteArrayOutputStream();
        ByteArrayOutputStream err1 = new ByteArrayOutputStream();
        int rc1 = CliApp.run(new String[]{
                "export-mrpack",
                "--config", configFile.toString(),
                "--mc-version", "1.21.1",
                "--loader", "neoforge",
                "--loader-version", "21.1.264",
                "--out-dir", outDir.toString()
        }, new PrintStream(out1, true, StandardCharsets.UTF_8), new PrintStream(err1, true, StandardCharsets.UTF_8));
        assertNotEquals(0, rc1);
        String errText1 = err1.toString(StandardCharsets.UTF_8);
        assertTrue(errText1.contains("PROJECT_ID_NOT_CONFIGURED"), errText1);
        assertTrue(errText1.contains("--allow-local-updater-jar"), errText1);

        // 2. Explicit --allow-local-updater-jar succeeds, writes overrides/mods/<jar>, and emits prominent stderr warning
        Path localJar = tempDir.resolve("chiffon-updater-1.21.1-neoforge-0.3.5-rc.2.jar");
        try (ZipOutputStream zos = new ZipOutputStream(Files.newOutputStream(localJar))) {
            zos.putNextEntry(new ZipEntry("META-INF/neoforge.mods.toml"));
            zos.write("modLoader=\"javafml\"\nloaderVersion=\"[4,)\"\n[[mods]]\nmodId=\"chiffon_updater\"\n".getBytes(StandardCharsets.UTF_8));
            zos.closeEntry();
        }
        Path extraOptions = tempDir.resolve("options.txt");
        Files.writeString(extraOptions, "fov:0.5\n", StandardCharsets.UTF_8);

        Path outMrpack = tempDir.resolve("local-pack.mrpack");
        ByteArrayOutputStream out2 = new ByteArrayOutputStream();
        ByteArrayOutputStream err2 = new ByteArrayOutputStream();
        int rc2 = CliApp.run(new String[]{
                "export-mrpack",
                "--config", configFile.toString(),
                "--mc-version", "1.21.1",
                "--loader", "neoforge",
                "--loader-version", "21.1.264",
                "--pack-version", "2.0.0",
                "--override", "options.txt=" + extraOptions,
                "--allow-local-updater-jar", localJar.toString(),
                "--out", outMrpack.toString()
        }, new PrintStream(out2, true, StandardCharsets.UTF_8), new PrintStream(err2, true, StandardCharsets.UTF_8));
        assertEquals(0, rc2, err2.toString(StandardCharsets.UTF_8));
        assertTrue(Files.isRegularFile(outMrpack));
        assertTrue(err2.toString(StandardCharsets.UTF_8).contains("SECURITY WARNING"), err2.toString(StandardCharsets.UTF_8));
        assertTrue(out2.toString(StandardCharsets.UTF_8).contains("local_override"));

        Map<String, byte[]> entries = readZipEntries(Files.readAllBytes(outMrpack));
        assertTrue(entries.containsKey("modrinth.index.json"));
        assertTrue(entries.containsKey("overrides/config/chiffon-updater.json"));
        assertTrue(entries.containsKey("overrides/mods/chiffon-updater-1.21.1-neoforge-0.3.5-rc.2.jar"));
        assertTrue(entries.containsKey("overrides/options.txt"));
        JsonValue.JsonObject idx = StrictJsonParser.parseObject(entries.get("modrinth.index.json"));
        assertEquals("2.0.0", ((JsonValue.JsonString) idx.get("versionId")).value());
        assertTrue(((JsonValue.JsonArray) idx.get("files")).isEmpty());
    }

    @Test
    void officialModeWithReleaseJsonWritesCanonicalModrinthEntryAndZeroOverridesMods(@TempDir Path tempDir) throws Exception {
        KeyPair keyA = Ed25519Keys.generateKeyPair();
        String pubB64 = Ed25519Keys.encodePublicKeyBase64(keyA.getPublic());
        Path releaseFile = tempDir.resolve("release.json");
        Files.writeString(releaseFile, """
                {
                  "schema_version": 1,
                  "version": "3.1.0",
                  "environment": {
                    "minecraft_version": "26.3",
                    "loader": { "type": "fabric", "version": "0.20.1" },
                    "java_major": 25
                  }
                }
                """, StandardCharsets.UTF_8);

        String mockVersions = """
                [{
                  "id": "ver26301",
                  "project_id": "%s",
                  "name": "Chiffon 0.3.5",
                  "version_number": "0.3.5",
                  "version_type": "release",
                  "date_published": "2026-05-20T12:00:00Z",
                  "game_versions": ["26.3"],
                  "loaders": ["fabric"],
                  "dependencies": [],
                  "files": [{
                    "filename": "chiffon-updater-26.3-fabric-0.3.5.jar",
                    "url": "https://cdn.modrinth.com/data/%s/versions/ver26301/chiffon-updater-26.3-fabric-0.3.5.jar",
                    "size": 2260600,
                    "primary": true,
                    "hashes": {"sha512": "%s", "sha1": "%s"}
                  }]
                }]
                """.formatted(TEST_PROJECT_ID, TEST_PROJECT_ID, VALID_SHA512, VALID_SHA1);

        HttpServer mockServer = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        mockServer.createContext("/", exchange -> {
            byte[] bytes = mockVersions.getBytes(StandardCharsets.UTF_8);
            exchange.getResponseHeaders().set("Content-Type", "application/json");
            exchange.sendResponseHeaders(200, bytes.length);
            try (OutputStream os = exchange.getResponseBody()) {
                os.write(bytes);
            }
        });
        mockServer.start();
        try {
            ModrinthClientConfig cfg = new ModrinthClientConfig(
                    URI.create("http://127.0.0.1:" + mockServer.getAddress().getPort()),
                    ModrinthClientConfig.DEFAULT_CDN_HOST,
                    null,
                    ModrinthClientConfig.DEFAULT_MIRROR_API_PREFIX,
                    false,
                    ModrinthClientConfig.DEFAULT_USER_AGENT,
                    Duration.ofSeconds(3),
                    Duration.ofSeconds(3),
                    0,
                    0L,
                    true,
                    null
            );
            ModrinthOfficialUpdaterResolver resolver = ModrinthOfficialUpdaterResolver.createForTesting(
                    TEST_PROJECT_ID, new ModrinthApiClient(cfg), null, Set.of("mod.mcimirror.top"),
                    Clock.systemUTC(), Duration.ofMinutes(5), null
            );

            Path outMrpack = tempDir.resolve("official-26.3.mrpack");
            ByteArrayOutputStream out = new ByteArrayOutputStream();
            ByteArrayOutputStream err = new ByteArrayOutputStream();
            ExportMrpackCommand.execute(new String[]{
                    "--pack-name", "Chiffon 26.3",
                    "--release-url", "https://pack.example.com/pack/release.json",
                    "--public-key", pubB64,
                    "--release", releaseFile.toString(),
                    "--out", outMrpack.toString()
            }, new PrintStream(out, true, StandardCharsets.UTF_8), new PrintStream(err, true, StandardCharsets.UTF_8), resolver);

            assertEquals("", err.toString(StandardCharsets.UTF_8), "Official mode must emit zero security warnings");
            assertTrue(out.toString(StandardCharsets.UTF_8).contains("modrinth_official"));

            Map<String, byte[]> entries = readZipEntries(Files.readAllBytes(outMrpack));
            assertTrue(entries.keySet().stream().noneMatch(k -> k.toLowerCase().startsWith("overrides/mods/")),
                    "Official mode must keep overrides/mods/ empty");
            JsonValue.JsonObject idx = StrictJsonParser.parseObject(entries.get("modrinth.index.json"));
            assertEquals("3.1.0", ((JsonValue.JsonString) idx.get("versionId")).value());
            JsonValue.JsonArray files = (JsonValue.JsonArray) idx.get("files");
            assertEquals(1, files.size());
            JsonValue.JsonObject f0 = (JsonValue.JsonObject) files.get(0);
            assertEquals("mods/chiffon-updater-26.3-fabric-0.3.5.jar", ((JsonValue.JsonString) f0.get("path")).value());

            // Attempting to smuggle chiffon-updater via --override in official mode MUST fail
            Path sneakFile = tempDir.resolve("sneak.jar");
            Files.writeString(sneakFile, "fake", StandardCharsets.UTF_8);
            assertThrows(CliException.class, () -> ExportMrpackCommand.execute(new String[]{
                    "--pack-name", "Chiffon 26.3",
                    "--release-url", "https://pack.example.com/pack/release.json",
                    "--public-key", pubB64,
                    "--release", releaseFile.toString(),
                    "--override", "mods/chiffon_updater-fake.jar=" + sneakFile,
                    "--out", tempDir.resolve("bad.mrpack").toString()
            }, new PrintStream(new ByteArrayOutputStream()), new PrintStream(new ByteArrayOutputStream()), resolver));
        } finally {
            mockServer.stop(0);
        }
    }

    @Test
    void localOverrideRejectsUnsupportedEnvironmentWithoutWritingArtifact(@TempDir Path tempDir) throws Exception {
        KeyPair keyA = Ed25519Keys.generateKeyPair();
        String pubB64 = Ed25519Keys.encodePublicKeyBase64(keyA.getPublic());
        Path configFile = tempDir.resolve("chiffon-updater.json");
        Files.writeString(configFile, """
                {
                  "config_version": 1,
                  "pack_name": "CLI Pack",
                  "release_url": "https://pack.example.com/pack/release.json",
                  "trusted_keys": [
                    { "key_id": "key-a", "public_key": "%s" }
                  ],
                  "allowed_hosts": ["pack.example.com", "cdn.modrinth.com"]
                }
                """.formatted(pubB64), StandardCharsets.UTF_8);

        Path localJar = tempDir.resolve("chiffon-updater-1.21.1-neoforge-0.3.5-rc.2.jar");
        try (ZipOutputStream zos = new ZipOutputStream(Files.newOutputStream(localJar))) {
            zos.putNextEntry(new ZipEntry("META-INF/neoforge.mods.toml"));
            zos.write("[[mods]]\nmodId=\"chiffon_updater\"\n".getBytes(StandardCharsets.UTF_8));
            zos.closeEntry();
        }

        Path outMrpack = tempDir.resolve("must-not-exist.mrpack");
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        ByteArrayOutputStream err = new ByteArrayOutputStream();
        int rc = CliApp.run(new String[]{
                "export-mrpack",
                "--config", configFile.toString(),
                "--mc-version", "1.20.1",
                "--loader", "forge",
                "--loader-version", "47.3.0",
                "--allow-local-updater-jar", localJar.toString(),
                "--out", outMrpack.toString()
        }, new PrintStream(out, true, StandardCharsets.UTF_8), new PrintStream(err, true, StandardCharsets.UTF_8));

        assertNotEquals(0, rc);
        assertFalse(Files.exists(outMrpack), "Unsupported environment must not produce an .mrpack");
        String errText = err.toString(StandardCharsets.UTF_8);
        assertTrue(errText.contains("UNSUPPORTED_ENVIRONMENT"), errText);
    }

    private static Map<String, byte[]> readZipEntries(byte[] zipBytes) throws IOException {
        Map<String, byte[]> out = new LinkedHashMap<>();
        try (ZipInputStream zis = new ZipInputStream(new ByteArrayInputStream(zipBytes))) {
            ZipEntry ze;
            while ((ze = zis.getNextEntry()) != null) {
                out.put(ze.getName(), zis.readAllBytes());
            }
        }
        return out;
    }
}
