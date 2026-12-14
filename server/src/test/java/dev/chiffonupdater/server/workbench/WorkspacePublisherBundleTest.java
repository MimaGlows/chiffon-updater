package dev.chiffonupdater.server.workbench;

import dev.chiffonupdater.core.bundle.BundleSpec;
import dev.chiffonupdater.core.crypto.EncryptedKeyStore;
import dev.chiffonupdater.core.crypto.HashUtil;
import dev.chiffonupdater.core.json.StrictJsonParser;
import dev.chiffonupdater.core.manifest.ApplyMode;
import dev.chiffonupdater.core.manifest.PackTomlIndexInfo;
import dev.chiffonupdater.core.manifest.PackTomlParser;
import dev.chiffonupdater.core.manifest.ReleaseManifest;
import dev.chiffonupdater.core.manifest.ReleaseManifestParser;
import dev.chiffonupdater.core.packwiz.IndexToml;
import dev.chiffonupdater.core.packwiz.IndexTomlParser;
import dev.chiffonupdater.core.security.PathSafetyPolicy;
import dev.chiffonupdater.server.HandshakeServer;
import dev.chiffonupdater.server.ServerConfig;
import dev.chiffonupdater.server.ServerMode;
import dev.chiffonupdater.server.StaticPackHttpHandler;
import dev.chiffonupdater.server.cdn.CdnSignerConfig;
import dev.chiffonupdater.server.cdn.CdnSignerFactory;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.PrintStream;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Clock;
import java.time.Duration;
import java.util.List;
import java.util.Map;
import java.util.zip.ZipEntry;
import java.util.zip.ZipOutputStream;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * Pure JUnit 5 server-side integration tests verifying {@link WorkspacePublisher} sharded bundle
 * generation, strict client/server &amp; optional-scope isolation, Step 5 {@code verifyStagedBundles}
 * tamper rejection, and immutable HTTP caching on {@code /pack/bundles/}.
 */
class WorkspacePublisherBundleTest {

    @TempDir
    Path tempDir;

    @Test
    void publishesIsolatedClientAndServerBundlesServesImmutableCacheAndStep5RejectsTamperedBundle() throws Exception {
        Path dataDir = tempDir.resolve("data");
        Path staticDir = tempDir.resolve("static");
        Path keyAStore = dataDir.resolve("key-a.enc.json");
        Path updaterJar = tempDir.resolve("chiffon-updater.jar");
        createZip(updaterJar, "META-INF/neoforge.mods.toml", "[[mods]]\nmodId=\"chiffon_updater\"\nversion=\"0.3.0-alpha.1\"\n");

        char[] pass = "BundlePublishPass123!".toCharArray();
        EncryptedKeyStore.KeyStoreMetadata keyAMeta = EncryptedKeyStore.generateAndSave(
                keyAStore, "bundle-k1", pass, EncryptedKeyStore.MIN_PBKDF2_ITERATIONS
        );

        ServerConfig cfg = ServerConfig.builder(dataDir, List.of(keyAMeta.toTrustedKey()))
                .mode(ServerMode.STANDALONE)
                .bindHost("127.0.0.1")
                .port(0)
                .staticPackDir(staticDir)
                .publicBaseUrl(URI.create("http://bundle-test.example:23456"))
                .keyAStorePath(keyAStore)
                .updaterModJarPath(updaterJar)
                .build();

        HttpClient http = HttpClient.newBuilder().connectTimeout(Duration.ofSeconds(5)).build();
        try (HandshakeServer server = new HandshakeServer(cfg, CdnSignerFactory.create(CdnSignerConfig.none()),
                Clock.systemUTC(), new PrintStream(new ByteArrayOutputStream(), true, StandardCharsets.UTF_8))) {
            server.start();
            server.unlockStandaloneKeyA(pass);
            WorkspaceStore store = server.workspaceStore();

            // Create a sample MC instance with multiple small self-hosted configs & local mods (client + server)
            Path mcDir = tempDir.resolve("mc");
            Path extraShadersDir = tempDir.resolve("extra-shaders");
            Files.createDirectories(mcDir.resolve("mods"));
            Files.createDirectories(mcDir.resolve("config"));
            Files.createDirectories(extraShadersDir);

            createZip(mcDir.resolve("mods/both-mod-1.jar"), "META-INF/neoforge.mods.toml",
                    "[[mods]]\nmodId=\"bothmod1\"\nversion=\"1.0.0\"\n");
            createZip(mcDir.resolve("mods/both-mod-2.jar"), "META-INF/neoforge.mods.toml",
                    "[[mods]]\nmodId=\"bothmod2\"\nversion=\"1.0.0\"\n");
            Files.writeString(mcDir.resolve("config/alpha.toml"), "alpha = 1\n", StandardCharsets.UTF_8);
            Files.writeString(mcDir.resolve("config/beta.toml"), "beta = 2\n", StandardCharsets.UTF_8);
            Files.writeString(mcDir.resolve("config/gamma.toml"), "gamma = 3\n", StandardCharsets.UTF_8);
            createZip(extraShadersDir.resolve("s1.zip"), "shaders/a.fsh", "// s1");
            createZip(extraShadersDir.resolve("s2.zip"), "shaders/b.fsh", "// s2");

            LocalInstanceScanner scanner = new LocalInstanceScanner(null);
            scanner.commitScan(store, new LocalInstanceScanner.CommitSelection(
                    mcDir, null, null, null, null, Map.of(), List.of(), false
            ));

            // Add an optional group with 2 small shaders (distinct optional_item_id -> must stay strictly isolated)
            store.createOptionalGroup(new WorkspaceModels.WorkspaceOptionalGroup(
                    "opt-shaders", Map.of("en_us", "Optional Shaders"),
                    Map.of(), false, ApplyMode.RELOAD_RESOURCES, List.of(), List.of()
            ));
            store.addLocalExtraItemFromFile(extraShadersDir.resolve("s1.zip"), "s1.zip",
                    WorkspaceModels.ExtraItemCategory.SHADERPACK, "opt-shaders");
            store.addLocalExtraItemFromFile(extraShadersDir.resolve("s2.zip"), "s2.zip",
                    WorkspaceModels.ExtraItemCategory.SHADERPACK, "opt-shaders");

            WorkspacePublisher.PublishJobSnapshot job = server.workspacePublisher()
                    .publishSync(new WorkspacePublisher.PublishRequest("1.0.0", null, null));
            assertEquals(WorkspacePublisher.JobState.SUCCEEDED, job.state(),
                    "Publish failed: " + job.errorCode() + " / " + job.errorMessage());

            // 1. Parse published release.json and inspect bundles & server_bundles
            String releaseJson = Files.readString(staticDir.resolve("release.json"), StandardCharsets.UTF_8);
            ReleaseManifest manifest = ReleaseManifestParser.parse(StrictJsonParser.parseObject(releaseJson), URI::create);
            assertFalse(manifest.bundles().isEmpty(), "Expected client bundles to be emitted");
            assertFalse(manifest.serverBundles().isEmpty(), "Expected server_bundles to be emitted");

            // Client bundles: required small files are packed, and distinct optional_item_id entries
            // (s1.zip vs s2.zip) MUST NEVER be mixed into the required bundle or into each other
            BundleSpec reqClientBundle = manifest.bundles().stream()
                    .filter(b -> !b.isOptionalScoped())
                    .findFirst().orElseThrow();
            assertTrue(reqClientBundle.entries().size() >= 2);
            assertTrue(Files.isRegularFile(staticDir.resolve(reqClientBundle.path())));
            for (BundleSpec.Entry e : reqClientBundle.entries()) {
                assertFalse(e.path().startsWith("shaderpacks/"),
                        "Optional shaderpack must never enter required client bundle: " + e.path());
            }
            for (BundleSpec b : manifest.bundles()) {
                boolean hasS1 = b.entries().stream().anyMatch(e -> "shaderpacks/s1.zip".equals(e.path()));
                boolean hasS2 = b.entries().stream().anyMatch(e -> "shaderpacks/s2.zip".equals(e.path()));
                assertFalse(hasS1 && hasS2,
                        "Distinct optional_item_id items must never be mixed in one bundle: " + b.id());
            }

            // Server bundles: MUST NEVER contain optional scopes or shaderpacks
            for (BundleSpec sb : manifest.serverBundles()) {
                assertFalse(sb.isOptionalScoped());
                assertTrue(Files.isRegularFile(staticDir.resolve(sb.path())));
                for (BundleSpec.Entry e : sb.entries()) {
                    assertFalse(e.path().startsWith("shaderpacks/"));
                }
            }

            // 2. Verify StaticPackHttpHandler serves /pack/bundles/bundle-*.zip with immutable Cache-Control
            URI bundleEndpoint = URI.create("http://127.0.0.1:" + server.port() + "/pack/" + reqClientBundle.path());
            HttpResponse<byte[]> resp = http.send(HttpRequest.newBuilder(bundleEndpoint).GET().build(),
                    HttpResponse.BodyHandlers.ofByteArray());
            assertEquals(200, resp.statusCode());
            assertEquals(StaticPackHttpHandler.CACHE_CONTROL_IMMUTABLE,
                    resp.headers().firstValue("Cache-Control").orElse(""));
            assertEquals(reqClientBundle.sha256(), HashUtil.sha256Hex(resp.body()));

            // 3. Step 5 verifyStagedBundles passes on intact staging and hard-fails if a bundle is tampered
            PathSafetyPolicy policy = new PathSafetyPolicy();
            PackTomlIndexInfo packInfo = PackTomlParser.parse(Files.readAllBytes(staticDir.resolve("pack.toml")));
            IndexToml clientIdx = IndexTomlParser.parse(Files.readAllBytes(staticDir.resolve(packInfo.file())), policy);
            WorkspacePublisher.verifyStagedBundles(staticDir, manifest.bundles(), clientIdx, false, policy);

            // Tamper the staged bundle file -> Step 5 MUST throw!
            Path tamperedCopy = tempDir.resolve("tampered-staging");
            Files.createDirectories(tamperedCopy.resolve("bundles"));
            Files.writeString(tamperedCopy.resolve(reqClientBundle.path()), "TAMPERED", StandardCharsets.UTF_8);
            assertThrows(RuntimeException.class, () ->
                    WorkspacePublisher.verifyStagedBundles(tamperedCopy, List.of(reqClientBundle), clientIdx, false, policy)
            );
        }
    }

    private static void createZip(Path target, String entryName, String content) throws IOException {
        try (ZipOutputStream zos = new ZipOutputStream(Files.newOutputStream(target))) {
            ZipEntry ze = new ZipEntry(entryName);
            ze.setTime(0L);
            zos.putNextEntry(ze);
            zos.write(content.getBytes(StandardCharsets.UTF_8));
            zos.closeEntry();
        }
    }
}
