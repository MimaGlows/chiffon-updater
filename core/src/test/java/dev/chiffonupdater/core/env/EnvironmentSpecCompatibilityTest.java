package dev.chiffonupdater.core.env;

import com.sun.net.httpserver.HttpServer;
import dev.chiffonupdater.core.crypto.HashUtil;
import dev.chiffonupdater.core.json.JsonValue;
import dev.chiffonupdater.core.json.JsonWriter;
import dev.chiffonupdater.core.json.StrictJsonParser;
import dev.chiffonupdater.core.manifest.ReleaseManifest;
import dev.chiffonupdater.core.manifest.ReleaseManifestParser;
import dev.chiffonupdater.core.manifest.ReleaseManifestWriter;
import dev.chiffonupdater.core.mod.ModLoaderType;
import dev.chiffonupdater.core.modrinth.ModrinthApiClient;
import dev.chiffonupdater.core.modrinth.ModrinthClientConfig;
import dev.chiffonupdater.core.modrinth.ModrinthModels;
import org.junit.jupiter.api.Test;

import java.io.OutputStream;
import java.net.InetSocketAddress;
import java.net.URI;
import java.net.URLDecoder;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.OptionalInt;
import java.util.OptionalLong;
import java.util.concurrent.CopyOnWriteArrayList;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * Pure JUnit 5 coverage for loader/version-agnostic {@link EnvironmentSpec}, {@link LoaderSpec},
 * {@link ReleaseManifestParser}/{@link ReleaseManifestWriter} round-trips, legacy {@code neoforge_version}
 * compatibility, {@link EnvironmentChecker}, and {@link ModrinthApiClient} dynamic loader routing.
 */
class EnvironmentSpecCompatibilityTest {

    @Test
    void roundTripsForgeNeoForgeFabricAndVanillaManifestsAndInfersDefaultJavaMajor() {
        String packSha = HashUtil.sha256Hex("pack-toml".getBytes(StandardCharsets.UTF_8));

        // 1. 1.7.10 Forge (no explicit java_major -> infers Java 8)
        EnvironmentSpec forge1710 = EnvironmentSpec.standardized(
                "1.7.10",
                LoaderSpec.forge("10.13.4.1614"),
                OptionalInt.empty(),
                Optional.empty()
        );
        assertEquals(8, forge1710.effectiveJavaMajor());
        ReleaseManifest parsedForge1710 = roundTripManifest(forge1710, packSha);
        EnvironmentSpec env1710 = parsedForge1710.environment().orElseThrow();
        assertEquals(Optional.of("1.7.10"), env1710.minecraftVersion());
        assertEquals(Optional.of(LoaderSpec.forge("10.13.4.1614")), env1710.loader());
        assertEquals(8, env1710.effectiveJavaMajor());
        assertTrue(env1710.neoforgeMin().isEmpty());

        // 2. 1.20.1 Forge with explicit java_major = 17
        EnvironmentSpec forge1201 = EnvironmentSpec.standardized(
                "1.20.1",
                LoaderSpec.forge("47.3.0"),
                OptionalInt.of(17),
                Optional.empty()
        );
        ReleaseManifest parsedForge1201 = roundTripManifest(forge1201, packSha);
        EnvironmentSpec env1201 = parsedForge1201.environment().orElseThrow();
        assertEquals(Optional.of("1.20.1"), env1201.minecraftVersion());
        assertEquals(ModLoaderType.FORGE, env1201.loader().orElseThrow().type());
        assertEquals("47.3.0", env1201.loader().orElseThrow().version());
        assertEquals(OptionalInt.of(17), env1201.javaMajor());
        assertEquals(17, env1201.effectiveJavaMajor());

        // 3. 1.21.1 NeoForge -> emits BOTH standardized loader block AND legacy neoforge_min
        EnvironmentSpec neo1211 = EnvironmentSpec.standardized(
                "1.21.1",
                LoaderSpec.neoforge("21.1.264"),
                OptionalInt.of(21),
                Optional.of(URI.create("https://docs.example.com/upgrade"))
        );
        JsonValue.JsonObject neoJson = neo1211.toJsonObject();
        assertEquals("1.21.1", ((JsonValue.JsonString) neoJson.get("minecraft")).value());
        assertEquals("1.21.1", ((JsonValue.JsonString) neoJson.get("minecraft_version")).value());
        assertEquals("21.1.264", ((JsonValue.JsonString) neoJson.get("neoforge_min")).value());
        assertEquals(21, ((JsonValue.JsonNumber) neoJson.get("java_major")).asIntExact());
        assertEquals(21, ((JsonValue.JsonNumber) neoJson.get("java_min")).asIntExact());

        ReleaseManifest parsedNeo = roundTripManifest(neo1211, packSha);
        EnvironmentSpec envNeo = parsedNeo.environment().orElseThrow();
        assertEquals(ModLoaderType.NEOFORGE, envNeo.loader().orElseThrow().type());
        assertEquals("21.1.264", envNeo.loader().orElseThrow().version());
        assertEquals(Optional.of("21.1.264"), envNeo.neoforgeMin());
        assertEquals(OptionalInt.of(21), envNeo.javaMajor());

        // 4. 1.21.4 Fabric
        EnvironmentSpec fabric = EnvironmentSpec.standardized(
                "1.21.4",
                LoaderSpec.fabric("0.16.10"),
                OptionalInt.empty(),
                Optional.empty()
        );
        assertEquals(21, fabric.effectiveJavaMajor());
        ReleaseManifest parsedFabric = roundTripManifest(fabric, packSha);
        EnvironmentSpec envFabric = parsedFabric.environment().orElseThrow();
        assertEquals(ModLoaderType.FABRIC, envFabric.loader().orElseThrow().type());
        assertEquals("0.16.10", envFabric.loader().orElseThrow().version());
        assertTrue(envFabric.neoforgeMin().isEmpty());

        // 5. 26.1.2 Vanilla -> infers Java 25
        EnvironmentSpec vanilla = EnvironmentSpec.standardized(
                "26.1.2",
                LoaderSpec.vanilla(),
                OptionalInt.empty(),
                Optional.empty()
        );
        assertEquals(25, vanilla.effectiveJavaMajor());
        ReleaseManifest parsedVanilla = roundTripManifest(vanilla, packSha);
        EnvironmentSpec envVanilla = parsedVanilla.environment().orElseThrow();
        assertEquals(Optional.of("26.1.2"), envVanilla.minecraftVersion());
        assertEquals(ModLoaderType.VANILLA, envVanilla.loader().orElseThrow().type());
        assertEquals("", envVanilla.loader().orElseThrow().version());
        assertEquals(25, envVanilla.effectiveJavaMajor());
    }

    @Test
    void legacyManifestWithOnlyNeoForgeVersionMapsLosslesslyToNeoForgeLoaderSpec() {
        String packSha = HashUtil.sha256Hex("legacy-pack".getBytes(StandardCharsets.UTF_8));
        String legacyReleaseJson = """
                {
                  "schema_version": 1,
                  "version": "0.2.2",
                  "channel": "stable",
                  "published": "2026-10-01T12:00:00+08:00",
                  "key_id": "key-1",
                  "pack": {
                    "url": "https://pack.example.com/pack.toml",
                    "sha256": "%s"
                  },
                  "environment": {
                    "minecraft": "1.21.1",
                    "neoforge_version": "21.1.219",
                    "java_min": 21
                  }
                }
                """.formatted(packSha);

        ReleaseManifest manifest = ReleaseManifestParser.parse(StrictJsonParser.parseObject(legacyReleaseJson), URI::create);
        EnvironmentSpec env = manifest.environment().orElseThrow();
        assertEquals(Optional.of("1.21.1"), env.minecraft());
        assertEquals(Optional.of("1.21.1"), env.minecraftVersion());
        assertTrue(env.loader().isPresent());
        assertEquals(ModLoaderType.NEOFORGE, env.loader().get().type());
        assertEquals("21.1.219", env.loader().get().version());
        assertEquals(Optional.of("21.1.219"), env.neoforgeMin());
        assertEquals(OptionalInt.of(21), env.javaMin());
        assertEquals(21, env.effectiveJavaMajor());
    }

    @Test
    void environmentCheckerEnforcesLoaderTypeVersionAndJavaMajor() {
        EnvironmentSpec fabricSpec = EnvironmentSpec.standardized(
                "1.21.4",
                LoaderSpec.fabric("0.16.10"),
                OptionalInt.of(21),
                Optional.empty()
        );

        // Wrong loader (NeoForge runtime against Fabric pack)
        RuntimeEnvironment neoRuntime = new RuntimeEnvironment("1.21.4", ModLoaderType.NEOFORGE, "21.4.100", 21);
        EnvironmentChecker.CheckResult wrongLoader = EnvironmentChecker.check(fabricSpec, neoRuntime);
        assertFalse(wrongLoader.compatible());
        assertEquals(
                EnvironmentChecker.MismatchCode.LOADER_TYPE_MISMATCH,
                wrongLoader.itemFor(EnvironmentChecker.ComponentType.NEOFORGE).orElseThrow().code()
        );

        // Matching Fabric runtime
        RuntimeEnvironment fabricRuntime = new RuntimeEnvironment("1.21.4", ModLoaderType.FABRIC, "0.16.12", 21);
        assertTrue(EnvironmentChecker.check(fabricSpec, fabricRuntime).compatible());

        // Matching Forge 1.7.10 with non-numeric Forge string + Java 8
        EnvironmentSpec forge1710 = EnvironmentSpec.standardized(
                "1.7.10",
                LoaderSpec.forge("1.7.10-10.13.4.1614-1.7.10"),
                OptionalInt.of(8),
                Optional.empty()
        );
        RuntimeEnvironment runtime1710 = new RuntimeEnvironment("1.7.10", ModLoaderType.FORGE, "1.7.10-10.13.4.1614-1.7.10", 8);
        assertTrue(EnvironmentChecker.check(forge1710, runtime1710).compatible());
    }

    @Test
    void modrinthApiClientRoutesDynamicLoaderParameterForForgeFabricNeoForgeAndVanilla() throws Exception {
        List<String> capturedQueries = new CopyOnWriteArrayList<>();
        HttpServer server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        server.createContext("/v2/", ex -> {
            String pathAndQuery = ex.getRequestURI().getRawPath()
                    + (ex.getRequestURI().getRawQuery() != null ? "?" + ex.getRequestURI().getRawQuery() : "");
            capturedQueries.add(URLDecoder.decode(pathAndQuery, StandardCharsets.UTF_8));
            byte[] resp = ex.getRequestURI().getRawPath().contains("/search")
                    ? "{\"hits\":[],\"offset\":0,\"limit\":10,\"total_hits\":0}".getBytes(StandardCharsets.UTF_8)
                    : "[]".getBytes(StandardCharsets.UTF_8);
            ex.getResponseHeaders().add("Content-Type", "application/json");
            ex.sendResponseHeaders(200, resp.length);
            try (OutputStream os = ex.getResponseBody()) {
                os.write(resp);
            }
        });
        server.start();
        try {
            ModrinthClientConfig cfg = new ModrinthClientConfig(
                    URI.create("http://127.0.0.1:" + server.getAddress().getPort()),
                    ModrinthClientConfig.DEFAULT_CDN_HOST,
                    null,
                    ModrinthClientConfig.DEFAULT_MIRROR_API_PREFIX,
                    false,
                    ModrinthClientConfig.DEFAULT_USER_AGENT,
                    Duration.ofSeconds(3),
                    Duration.ofSeconds(5),
                    0,
                    0L,
                    true,
                    null
            );
            ModrinthApiClient client = new ModrinthApiClient(cfg);

            client.search("jei", "mod", "1.20.1", ModLoaderType.FORGE, 10, 0);
            client.search("sodium", "mod", "1.21.4", ModLoaderType.FABRIC, 10, 0);
            client.search("pack", "mod", "1.21.1", ModLoaderType.VANILLA, 10, 0);
            client.getProjectVersions("AANobbMI", "1.20.1", ModLoaderType.FORGE);
            client.getProjectVersions("AANobbMI", "1.21.4", ModLoaderType.VANILLA);

            assertEquals(5, capturedQueries.size());
            assertTrue(capturedQueries.get(0).contains("\"categories:forge\""), capturedQueries.get(0));
            assertTrue(capturedQueries.get(0).contains("\"versions:1.20.1\""), capturedQueries.get(0));
            assertTrue(capturedQueries.get(1).contains("\"categories:fabric\""), capturedQueries.get(1));
            assertFalse(capturedQueries.get(2).contains("categories:"), capturedQueries.get(2));
            assertTrue(capturedQueries.get(3).contains("loaders=[\"forge\"]"), capturedQueries.get(3));
            assertFalse(capturedQueries.get(4).contains("loaders="), capturedQueries.get(4));
        } finally {
            server.stop(0);
        }
    }

    private static ReleaseManifest roundTripManifest(EnvironmentSpec spec, String packSha) {
        JsonValue.JsonObject releaseObj = ReleaseManifestWriter.buildReleaseJsonObject(
                "1.0.0",
                "stable",
                "2026-12-14T12:00:00+08:00",
                "test-key",
                "https://pack.example.com/pack.toml",
                packSha,
                null,
                null,
                0,
                Map.of(),
                Map.of(),
                null,
                OptionalLong.empty(),
                null,
                null,
                spec.toJsonObject(),
                null,
                "test-pack"
        );
        return ReleaseManifestParser.parse(StrictJsonParser.parseObject(JsonWriter.writePretty(releaseObj)), URI::create);
    }
}
