package dev.chiffonupdater.server.workbench;

import dev.chiffonupdater.core.crypto.EncryptedKeyStore;
import dev.chiffonupdater.core.json.JsonValue;
import dev.chiffonupdater.core.json.StrictJsonParser;
import dev.chiffonupdater.core.manifest.OptionalGroupSpec;
import dev.chiffonupdater.core.manifest.ReleaseManifest;
import dev.chiffonupdater.core.manifest.ReleaseManifestParser;
import dev.chiffonupdater.core.options.OptionalGroupResolver;
import dev.chiffonupdater.server.HandshakeServer;
import dev.chiffonupdater.server.ServerConfig;
import dev.chiffonupdater.server.ServerMode;
import dev.chiffonupdater.server.admin.AdminHttpHandler;
import dev.chiffonupdater.server.cdn.CdnSignerConfig;
import dev.chiffonupdater.server.cdn.CdnSignerFactory;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.io.ByteArrayInputStream;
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
import java.util.Optional;
import java.util.Set;
import java.util.zip.ZipEntry;
import java.util.zip.ZipInputStream;
import java.util.zip.ZipOutputStream;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * Regression tests for v0.2.2 review findings on {@code :server}:
 * <ul>
 *   <li>P1-01: {@code .mrpack} filename and {@code modrinth.index.json.versionId} match published version override</li>
 *   <li>P1-02: Synthesized {@code opt-cat-*} legacy compat group projects {@code default_enabled=true} for v0.2.0 clients</li>
 *   <li>P2-03: {@link WorkspaceStore#sanitizeFilename(String)} allows legitimate internal {@code ..} while blocking traversal</li>
 *   <li>P2-04: Case-insensitive duplicate {@code target_rel_path} rejected on optional upload</li>
 * </ul>
 */
class V022ReviewRegressionTest {
    private final HttpClient http = HttpClient.newBuilder()
            .connectTimeout(Duration.ofSeconds(5))
            .followRedirects(HttpClient.Redirect.NEVER)
            .build();

    @TempDir
    Path tempDir;

    @Test
    void p2_03_sanitizeFilenameAllowsInternalDoubleDotsAndBlocksTraversalAndReservedNames() {
        assertEquals("foo..zip", WorkspaceStore.sanitizeFilename("foo..zip"));
        assertEquals("litematica_Spleef..json", WorkspaceStore.sanitizeFilename("litematica_Spleef..json"));
        assertEquals("shader..v2..zip", WorkspaceStore.sanitizeFilename("shader..v2..zip"));

        assertThrows(IllegalArgumentException.class, () -> WorkspaceStore.sanitizeFilename("."));
        assertThrows(IllegalArgumentException.class, () -> WorkspaceStore.sanitizeFilename(".."));
        assertThrows(IllegalArgumentException.class, () -> WorkspaceStore.sanitizeFilename("../evil.zip"));
        assertThrows(IllegalArgumentException.class, () -> WorkspaceStore.sanitizeFilename("a/b.zip"));
        assertThrows(IllegalArgumentException.class, () -> WorkspaceStore.sanitizeFilename("a\\b.zip"));
        assertThrows(IllegalArgumentException.class, () -> WorkspaceStore.sanitizeFilename("trailing."));
        assertThrows(IllegalArgumentException.class, () -> WorkspaceStore.sanitizeFilename("CON.zip"));
    }

    @Test
    void p1_01_p1_02_p2_04_mrpackUsesPublishedVersionCompatGroupProjectsDefaultTrueAndRejectsDuplicateTargets() throws Exception {
        Path dataDir = tempDir.resolve("v022-data");
        Path staticDir = tempDir.resolve("v022-static");
        Path keyAStore = dataDir.resolve("key-a.enc.json");
        Path updaterModJar = tempDir.resolve("chiffon-updater-1.21.1-0.2.2.jar");
        Files.write(updaterModJar, zipBytes(Map.of(
                "META-INF/neoforge.mods.toml", "modLoader=\"javafml\"\nloaderVersion=\"[4,)\"\n[[mods]]\nmodId=\"chiffon_updater\"\nversion=\"0.2.2\"\n"
        )));

        char[] password = "V022PublishPass123!".toCharArray();
        EncryptedKeyStore.KeyStoreMetadata keyAMeta = EncryptedKeyStore.generateAndSave(
                keyAStore, "v022-k1", password, EncryptedKeyStore.MIN_PBKDF2_ITERATIONS
        );

        ServerConfig cfg = ServerConfig.builder(dataDir, List.of(keyAMeta.toTrustedKey()))
                .mode(ServerMode.STANDALONE)
                .bindHost("127.0.0.1")
                .port(0)
                .staticPackDir(staticDir)
                .publicBaseUrl(URI.create("http://127.0.0.1:28090"))
                .keyAStorePath(keyAStore)
                .updaterModJarPath(updaterModJar)
                .adminUiEnabled(true)
                .adminBindHost("127.0.0.1")
                .adminBindPort(0)
                .build();

        try (HandshakeServer server = new HandshakeServer(cfg, CdnSignerFactory.create(CdnSignerConfig.none()),
                Clock.systemUTC(), new PrintStream(new ByteArrayOutputStream(), true, StandardCharsets.UTF_8))) {
            server.start();
            server.unlockStandaloneKeyA(password);

            URI admin = URI.create("http://127.0.0.1:" + server.adminPort());
            AuthSession auth = login(admin, server.oneTimeAdminToken().orElseThrow());

            // Upload 1: SHADERPACK with default_enabled=true (no legacy group -> synthesizes opt-cat-shaderpack)
            byte[] shaderZip = zipBytes(Map.of("shaders/final.fsh", "// shader"));
            HttpResponse<String> addShader = http.send(
                    HttpRequest.newBuilder(admin.resolve("/api/workbench/optional-content/items?category=SHADERPACK&filename=Curated..Shader.zip&default_enabled=true"))
                            .header("Cookie", auth.cookie())
                            .header(AdminHttpHandler.CSRF_HEADER_NAME, AdminHttpHandler.CSRF_HEADER_VALUE)
                            .header(AdminHttpHandler.CSRF_TOKEN_HEADER_NAME, auth.csrf())
                            .header("Content-Type", "application/octet-stream")
                            .POST(HttpRequest.BodyPublishers.ofByteArray(shaderZip))
                            .build(),
                    HttpResponse.BodyHandlers.ofString()
            );
            assertEquals(200, addShader.statusCode(), addShader.body());

            // P2-04: Case-insensitive duplicate target_rel_path MUST be rejected
            HttpResponse<String> dupShader = http.send(
                    HttpRequest.newBuilder(admin.resolve("/api/workbench/optional-content/items?category=SHADERPACK&filename=curated..shader.zip"))
                            .header("Cookie", auth.cookie())
                            .header(AdminHttpHandler.CSRF_HEADER_NAME, AdminHttpHandler.CSRF_HEADER_VALUE)
                            .header(AdminHttpHandler.CSRF_TOKEN_HEADER_NAME, auth.csrf())
                            .header("Content-Type", "application/octet-stream")
                            .POST(HttpRequest.BodyPublishers.ofByteArray(shaderZip))
                            .build(),
                    HttpResponse.BodyHandlers.ofString()
            );
            assertEquals(400, dupShader.statusCode(), "Duplicate case-conflicting target must be rejected: " + dupShader.body());

            // Upload 2: RESOURCEPACK with default_enabled=false -> opt-cat-resourcepack stays default_enabled=false
            byte[] rpZip = zipBytes(Map.of("pack.mcmeta", "{\"pack\":{\"pack_format\":34,\"description\":\"rp\"}}"));
            HttpResponse<String> addRp = http.send(
                    HttpRequest.newBuilder(admin.resolve("/api/workbench/optional-content/items?category=RESOURCEPACK&filename=OptionalRP.zip&default_enabled=false"))
                            .header("Cookie", auth.cookie())
                            .header(AdminHttpHandler.CSRF_HEADER_NAME, AdminHttpHandler.CSRF_HEADER_VALUE)
                            .header(AdminHttpHandler.CSRF_TOKEN_HEADER_NAME, auth.csrf())
                            .header("Content-Type", "application/octet-stream")
                            .POST(HttpRequest.BodyPublishers.ofByteArray(rpZip))
                            .build(),
                    HttpResponse.BodyHandlers.ofString()
            );
            assertEquals(200, addRp.statusCode(), addRp.body());

            // Publish with explicit version override != default workspace pack.version ("1.0.0")
            HttpResponse<String> pub = http.send(
                    HttpRequest.newBuilder(admin.resolve("/api/workbench/publish"))
                            .header("Cookie", auth.cookie())
                            .header(AdminHttpHandler.CSRF_HEADER_NAME, AdminHttpHandler.CSRF_HEADER_VALUE)
                            .header(AdminHttpHandler.CSRF_TOKEN_HEADER_NAME, auth.csrf())
                            .header("Content-Type", "application/json")
                            .POST(HttpRequest.BodyPublishers.ofString("{\"version\":\"0.2.2-rc1\"}"))
                            .build(),
                    HttpResponse.BodyHandlers.ofString()
            );
            assertEquals(202, pub.statusCode(), pub.body());
            String jobId = ((JsonValue.JsonString) StrictJsonParser.parseObject(pub.body()).get("job_id")).value();
            waitForPublishJob(admin, auth, jobId);

            // P1-02: Verify release.json synthetic opt-cat-shaderpack has default_enabled=true & v0.2.0 OptionalGroupResolver enables it!
            ReleaseManifest manifest = ReleaseManifestParser.parse(
                    StrictJsonParser.parseObject(Files.readAllBytes(staticDir.resolve("release.json"))),
                    URI::create
            );
            OptionalGroupSpec synthShaderGroup = manifest.optionalGroups().stream()
                    .filter(g -> "opt-cat-shaderpack".equals(g.id()))
                    .findFirst()
                    .orElseThrow();
            OptionalGroupSpec synthRpGroup = manifest.optionalGroups().stream()
                    .filter(g -> "opt-cat-resourcepack".equals(g.id()))
                    .findFirst()
                    .orElseThrow();
            assertTrue(synthShaderGroup.defaultEnabled(), "Synthesized compat group must project default_enabled=true when an item defaults true");
            assertFalse(synthRpGroup.defaultEnabled(), "Synthesized compat group with only false items stays false");

            Set<String> v020EnabledGroups = OptionalGroupResolver.resolveEnabledGroupIds(
                    manifest.optionalGroups(), Map.of(), Optional.empty()
            );
            assertTrue(v020EnabledGroups.contains("opt-cat-shaderpack"), "v0.2.0 client must enable default-on compat group");
            assertFalse(v020EnabledGroups.contains("opt-cat-resourcepack"), "v0.2.0 client must keep default-off compat group disabled");

            // P1-01: Export .mrpack (explicit local_override on placeholder build) -> filename AND modrinth.index.json.versionId MUST equal "0.2.2-rc1" (NOT "1.0.0")!
            HttpResponse<byte[]> mrpackResp = http.send(
                    HttpRequest.newBuilder(admin.resolve("/api/workbench/export/mrpack?mode=local_override"))
                            .header("Cookie", auth.cookie())
                            .GET().build(),
                    HttpResponse.BodyHandlers.ofByteArray()
            );
            assertEquals(200, mrpackResp.statusCode());
            String disposition = mrpackResp.headers().firstValue("Content-Disposition").orElse("");
            assertTrue(disposition.contains("0.2.2-rc1.mrpack"), "Expected published version in filename, got: " + disposition);

            String mrIndexJson = extractZipEntryAsString(mrpackResp.body(), "modrinth.index.json");
            JsonValue.JsonObject mrIndexObj = StrictJsonParser.parseObject(mrIndexJson);
            assertEquals("0.2.2-rc1", ((JsonValue.JsonString) mrIndexObj.get("versionId")).value());
        }
    }

    private void waitForPublishJob(URI admin, AuthSession auth, String jobId) throws Exception {
        long deadline = System.currentTimeMillis() + 15_000L;
        while (System.currentTimeMillis() < deadline) {
            HttpResponse<String> r = http.send(
                    HttpRequest.newBuilder(admin.resolve("/api/workbench/publish/" + jobId))
                            .header("Cookie", auth.cookie())
                            .GET().build(),
                    HttpResponse.BodyHandlers.ofString()
            );
            assertEquals(200, r.statusCode(), r.body());
            String st = ((JsonValue.JsonString) StrictJsonParser.parseObject(r.body()).get("state")).value();
            if ("SUCCEEDED".equals(st)) {
                return;
            }
            if ("FAILED".equals(st)) {
                throw new AssertionError("Publish job failed: " + r.body());
            }
            Thread.sleep(50);
        }
        throw new AssertionError("Publish job timed out: " + jobId);
    }

    private AuthSession login(URI admin, String token) throws Exception {
        HttpResponse<String> resp = http.send(
                HttpRequest.newBuilder(admin.resolve("/api/admin/login"))
                        .header("Content-Type", "application/json")
                        .header(AdminHttpHandler.CSRF_HEADER_NAME, AdminHttpHandler.CSRF_HEADER_VALUE)
                        .POST(HttpRequest.BodyPublishers.ofString("{\"token\":\"" + token + "\"}"))
                        .build(),
                HttpResponse.BodyHandlers.ofString()
        );
        assertEquals(200, resp.statusCode(), resp.body());
        String cookie = resp.headers().firstValue("Set-Cookie").orElseThrow().split(";")[0];
        String csrf = ((JsonValue.JsonString) StrictJsonParser.parseObject(resp.body()).get("csrf_token")).value();
        return new AuthSession(cookie, csrf);
    }

    private static byte[] zipBytes(Map<String, String> entries) throws IOException {
        ByteArrayOutputStream baos = new ByteArrayOutputStream();
        try (ZipOutputStream zos = new ZipOutputStream(baos, StandardCharsets.UTF_8)) {
            for (Map.Entry<String, String> e : entries.entrySet()) {
                zos.putNextEntry(new ZipEntry(e.getKey()));
                zos.write(e.getValue().getBytes(StandardCharsets.UTF_8));
                zos.closeEntry();
            }
        }
        return baos.toByteArray();
    }

    private static String extractZipEntryAsString(byte[] zipData, String entryName) throws IOException {
        try (ZipInputStream zis = new ZipInputStream(new ByteArrayInputStream(zipData), StandardCharsets.UTF_8)) {
            ZipEntry ze;
            while ((ze = zis.getNextEntry()) != null) {
                if (entryName.equals(ze.getName())) {
                    return new String(zis.readAllBytes(), StandardCharsets.UTF_8);
                }
            }
        }
        throw new AssertionError("Entry not found in ZIP: " + entryName);
    }

    private record AuthSession(String cookie, String csrf) {
    }
}
