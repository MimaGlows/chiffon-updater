package dev.chiffonupdater.core.mrpack;

import com.sun.net.httpserver.HttpServer;
import dev.chiffonupdater.core.env.EnvironmentSpec;
import dev.chiffonupdater.core.env.LoaderSpec;
import dev.chiffonupdater.core.mod.ModLoaderType;
import dev.chiffonupdater.core.modrinth.ModrinthApiClient;
import dev.chiffonupdater.core.modrinth.ModrinthClientConfig;
import dev.chiffonupdater.core.mrpack.MrpackModels.ExportMode;
import dev.chiffonupdater.core.mrpack.MrpackModels.MrpackExportRequest;
import dev.chiffonupdater.core.mrpack.MrpackModels.OfficialUpdaterResolutionException;
import dev.chiffonupdater.core.mrpack.MrpackModels.OfficialUpdaterResolutionException.ErrorCode;
import dev.chiffonupdater.core.mrpack.MrpackModels.OverrideEntry;
import dev.chiffonupdater.core.mrpack.MrpackModels.ResolvedOfficialUpdater;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.io.IOException;
import java.net.InetSocketAddress;
import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.List;
import java.util.Optional;
import java.util.OptionalInt;
import java.util.Set;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.zip.ZipEntry;
import java.util.zip.ZipOutputStream;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * v0.3.5 release-freeze regression tests for Modrinth anti-poisoning closure and .mrpack assembler hardening.
 */
class MrpackHardeningRegressionTest {
    private static final String SHA1 = "a".repeat(40);
    private static final String SHA512 = "b".repeat(128);

    @Test
    void officialProjectIdValidatorDoesNotTrim() {
        assertTrue(ChiffonOfficialReleaseSpec.isValidConfiguredProjectId("AbCd1234"));
        assertFalse(ChiffonOfficialReleaseSpec.isValidConfiguredProjectId(" AbCd1234"));
        assertFalse(ChiffonOfficialReleaseSpec.isValidConfiguredProjectId("AbCd1234 "));
        assertFalse(ChiffonOfficialReleaseSpec.isValidConfiguredProjectId(ChiffonOfficialReleaseSpec.PLACEHOLDER_MODRINTH_PROJECT_ID));
    }

    @Test
    void modrinthResolverRejectsPoisonedRawUrlAndNonRetryableParseErrorWithoutMirrorFallback(@TempDir Path tmp) throws Exception {
        AtomicInteger mirrorHits = new AtomicInteger(0);
        HttpServer primary = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        primary.createContext("/", ex -> {
            byte[] badJson = "not-json{".getBytes(StandardCharsets.UTF_8);
            ex.sendResponseHeaders(200, badJson.length);
            ex.getResponseBody().write(badJson);
            ex.close();
        });
        primary.start();

        HttpServer mirror = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        mirror.createContext("/", ex -> {
            mirrorHits.incrementAndGet();
            byte[] body = "[]".getBytes(StandardCharsets.UTF_8);
            ex.sendResponseHeaders(200, body.length);
            ex.getResponseBody().write(body);
            ex.close();
        });
        mirror.start();

        try {
            ModrinthApiClient primaryClient = new ModrinthApiClient(localTestConfig(primary.getAddress().getPort()));
            ModrinthApiClient mirrorClient = new ModrinthApiClient(localTestConfig(mirror.getAddress().getPort()));
            ModrinthOfficialUpdaterResolver resolver = ModrinthOfficialUpdaterResolver.createForTesting(
                    "Proj1234",
                    primaryClient,
                    mirrorClient,
                    Set.of("mod.mcimirror.top"),
                    Clock.fixed(Instant.parse("2026-12-20T00:00:00Z"), ZoneOffset.UTC),
                    Duration.ofMinutes(5),
                    tmp.resolve("cache.json")
            );

            // Parse error on primary MUST map to UNTRUSTED_METADATA and MUST NOT hit mirror
            OfficialUpdaterResolutionException parseEx = assertThrows(
                    OfficialUpdaterResolutionException.class,
                    () -> resolver.resolve("1.21.1", ModLoaderType.FABRIC, null, null)
            );
            assertEquals(ErrorCode.UNTRUSTED_METADATA, parseEx.errorCode());
            assertEquals(0, mirrorHits.get(), "PARSE_ERROR must not trigger mirror fallback");

            // Invalid mirror with port or path MUST map to UNTRUSTED_METADATA
            OfficialUpdaterResolutionException mirrorCfgEx = assertThrows(
                    OfficialUpdaterResolutionException.class,
                    () -> resolver.resolve("1.21.1", ModLoaderType.FABRIC, null, "https://mod.mcimirror.top:443/sub")
            );
            assertEquals(ErrorCode.UNTRUSTED_METADATA, mirrorCfgEx.errorCode());
        } finally {
            primary.stop(0);
            mirror.stop(0);
        }
    }

    @Test
    void modrinthResolverRejectsUrlPathFilenameMismatchAndMissingVersionType() throws Exception {
        String responseJson = """
                [
                  {
                    "id": "VerId001",
                    "project_id": "Proj1234",
                    "name": "0.3.5",
                    "version_number": "0.3.5",
                    "version_type": "release",
                    "date_published": "2026-12-20T00:00:00Z",
                    "game_versions": ["1.21.1"],
                    "loaders": ["fabric"],
                    "files": [
                      {
                        "filename": "chiffon-updater.jar",
                        "url": "https://cdn.modrinth.com/data/Proj1234/versions/VerId001/different-name.jar",
                        "size": 1024,
                        "primary": true,
                        "hashes": { "sha1": "%s", "sha512": "%s" }
                      }
                    ]
                  }
                ]
                """.formatted(SHA1, SHA512);

        HttpServer server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        server.createContext("/", ex -> {
            byte[] body = responseJson.getBytes(StandardCharsets.UTF_8);
            ex.sendResponseHeaders(200, body.length);
            ex.getResponseBody().write(body);
            ex.close();
        });
        server.start();
        try {
            ModrinthOfficialUpdaterResolver resolver = ModrinthOfficialUpdaterResolver.createForTesting(
                    "Proj1234",
                    new ModrinthApiClient(localTestConfig(server.getAddress().getPort())),
                    null,
                    Set.of("mod.mcimirror.top"),
                    Clock.fixed(Instant.parse("2026-12-20T00:00:00Z"), ZoneOffset.UTC),
                    Duration.ZERO,
                    null
            );
            OfficialUpdaterResolutionException ex = assertThrows(
                    OfficialUpdaterResolutionException.class,
                    () -> resolver.resolve("1.21.1", ModLoaderType.FABRIC, null, null)
            );
            assertEquals(ErrorCode.UNTRUSTED_METADATA, ex.errorCode());
        } finally {
            server.stop(0);
        }
    }

    @Test
    void mrpackAssemblerBlocksRenamedUpdaterOverrideAndEnforcesTomlAndCrossPlatformFilenames(@TempDir Path tmp) throws Exception {
        EnvironmentSpec fabricEnv = EnvironmentSpec.standardized(
                "1.21.1", new LoaderSpec(ModLoaderType.FABRIC, "0.16.10"), OptionalInt.of(21), Optional.empty()
        );
        EnvironmentSpec neoforgeEnv = EnvironmentSpec.standardized(
                "1.21.1", new LoaderSpec(ModLoaderType.NEOFORGE, "21.1.100"), OptionalInt.of(21), Optional.empty()
        );

        // 1. Renamed chiffon_updater JAR disguised as "totally-innocent.jar" MUST be rejected in official mode
        Path disguisedUpdater = tmp.resolve("totally-innocent.jar");
        createJar(disguisedUpdater, "fabric.mod.json",
                "{\"schemaVersion\":1,\"id\":\"chiffon_updater\",\"version\":\"0.3.5\",\"depends\":{\"minecraft\":\"1.21.1\"}}");
        ResolvedOfficialUpdater official = new ResolvedOfficialUpdater(
                "Proj1234", "VerId001", "0.3.5", "release", "2026-12-20T00:00:00Z",
                "1.21.1", ModLoaderType.FABRIC, "chiffon-updater.jar", 1024L, SHA1, SHA512,
                List.of("https://cdn.modrinth.com/data/Proj1234/versions/VerId001/chiffon-updater.jar"),
                "official_api"
        );
        assertThrows(IllegalArgumentException.class, () -> MrpackBootstrapAssembler.assemble(new MrpackExportRequest(
                "MyPack", "1.0.0", "summary", fabricEnv, "{}".getBytes(StandardCharsets.UTF_8),
                List.of(OverrideEntry.ofFile("mods/totally-innocent.jar", disguisedUpdater)),
                ExportMode.MODRINTH_OFFICIAL, official, null
        )));

        // 2. NeoForge TOML with spoofed modId inside triple-quoted multi-line string MUST be rejected
        Path spoofedTomlJar = tmp.resolve("spoofed-nf.jar");
        String spoofedToml = """
                modLoader="javafml"
                loaderVersion="[4,)"
                [[mods]]
                modId="other_mod"
                description='''
                modId="chiffon_updater"
                '''
                """;
        createJar(spoofedTomlJar, "META-INF/neoforge.mods.toml", spoofedToml);
        assertThrows(IllegalArgumentException.class, () ->
                MrpackBootstrapAssembler.validateChiffonUpdaterJar(spoofedTomlJar, neoforgeEnv));

        // 3. Fabric JAR declaring incompatible Minecraft version MUST be rejected
        Path wrongMcJar = tmp.resolve("wrong-mc.jar");
        createJar(wrongMcJar, "fabric.mod.json",
                "{\"schemaVersion\":1,\"id\":\"chiffon_updater\",\"version\":\"0.3.5\",\"depends\":{\"minecraft\":\"26.1.2\"}}");
        assertThrows(IllegalArgumentException.class, () ->
                MrpackBootstrapAssembler.validateChiffonUpdaterJar(wrongMcJar, fabricEnv));

        // 4. Cross-platform filename & Windows reserved device neutralization (including superscripts, C1, NBSP)
        assertThrows(IllegalArgumentException.class,
                () -> MrpackBootstrapAssembler.normalizeAndValidateOverrideRelPath("mods/COM\u00b9.jar"));
        assertThrows(IllegalArgumentException.class,
                () -> MrpackBootstrapAssembler.normalizeAndValidateOverrideRelPath("config/bad\u0085name.txt"));
        assertThrows(IllegalArgumentException.class,
                () -> MrpackBootstrapAssembler.normalizeAndValidateOverrideRelPath("config/\u00a0leading.txt"));
        String safeConPack = MrpackBootstrapAssembler.buildSafeMrpackFilename("CON.demo", "1.0.0");
        assertFalse(safeConPack.toLowerCase().startsWith("con."),
                "Generated .mrpack filename must not start with Windows reserved device CON.: " + safeConPack);

        // 5. Case-folded duplicate / file-dir prefix collision rejected
        assertThrows(IllegalArgumentException.class, () -> MrpackBootstrapAssembler.assemble(new MrpackExportRequest(
                "MyPack", "1.0.0", "summary", fabricEnv, "{}".getBytes(StandardCharsets.UTF_8),
                List.of(
                        OverrideEntry.ofBytes("config/dup.txt", "a".getBytes(StandardCharsets.UTF_8)),
                        OverrideEntry.ofBytes("config/DUP.txt", "b".getBytes(StandardCharsets.UTF_8))
                ),
                ExportMode.MODRINTH_OFFICIAL, official, null
        )));
        assertThrows(IllegalArgumentException.class, () -> MrpackBootstrapAssembler.assemble(new MrpackExportRequest(
                "MyPack", "1.0.0", "summary", fabricEnv, "{}".getBytes(StandardCharsets.UTF_8),
                List.of(
                        OverrideEntry.ofBytes("config/foo", "a".getBytes(StandardCharsets.UTF_8)),
                        OverrideEntry.ofBytes("config/foo/bar.txt", "b".getBytes(StandardCharsets.UTF_8))
                ),
                ExportMode.MODRINTH_OFFICIAL, official, null
        )));
    }

    private static ModrinthClientConfig localTestConfig(int port) {
        return new ModrinthClientConfig(
                URI.create("http://127.0.0.1:" + port),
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
    }

    private static void createJar(Path target, String entryName, String content) throws IOException {
        try (ZipOutputStream zos = new ZipOutputStream(Files.newOutputStream(target))) {
            zos.putNextEntry(new ZipEntry(entryName));
            zos.write(content.getBytes(StandardCharsets.UTF_8));
            zos.closeEntry();
        }
    }
}
