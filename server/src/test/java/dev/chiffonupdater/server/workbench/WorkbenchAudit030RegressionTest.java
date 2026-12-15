package dev.chiffonupdater.server.workbench;

import dev.chiffonupdater.core.crypto.EncryptedKeyStore;
import dev.chiffonupdater.core.download.UrlValidator;
import dev.chiffonupdater.core.json.JsonValue;
import dev.chiffonupdater.core.json.StrictJsonParser;
import dev.chiffonupdater.core.manifest.PackTomlParser;
import dev.chiffonupdater.core.manifest.ReleaseManifest;
import dev.chiffonupdater.core.manifest.ReleaseManifestParser;
import dev.chiffonupdater.core.mod.ModLoaderType;
import dev.chiffonupdater.core.packwiz.IndexToml;
import dev.chiffonupdater.core.packwiz.IndexTomlParser;
import dev.chiffonupdater.core.packwiz.ModSide;
import dev.chiffonupdater.core.packwiz.PackFileSpec;
import dev.chiffonupdater.core.packwiz.PackwizResolver;
import dev.chiffonupdater.core.security.HostPolicy;
import dev.chiffonupdater.core.security.PathSafetyPolicy;
import dev.chiffonupdater.core.security.SignedHttpOrigin;
import dev.chiffonupdater.server.HandshakeServer;
import dev.chiffonupdater.server.ServerConfig;
import dev.chiffonupdater.server.ServerMode;
import dev.chiffonupdater.server.admin.AdminHttpHandler;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Duration;
import java.util.List;
import java.util.Map;
import java.util.zip.ZipEntry;
import java.util.zip.ZipOutputStream;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * Regression tests for the v0.3.0 pre-release audit findings:
 * <ul>
 *   <li>P0-01: Repeated import of the same local instance must deduplicate mods/assets and Step 5 must block duplicates.</li>
 *   <li>P0-02: Instance with &lt;200 {@code .js} files under {@code kubejs/} in default per-file mode must publish and resolve cleanly.</li>
 *   <li>P2-03: Suspected credential configs ({@code config/azure-client-secret.json}) are auto-ignored by default.</li>
 *   <li>P2-07: {@code loader_type} and {@code source_descriptor_path} are persisted on {@code WorkspaceMod}.</li>
 * </ul>
 */
class WorkbenchAudit030RegressionTest {
    private final HttpClient http = HttpClient.newBuilder()
            .connectTimeout(Duration.ofSeconds(5))
            .build();

    @Test
    void repeatedScanCommitKubeJsPerFilePublishCredentialIgnoreAndLoaderPersistence(@TempDir Path tempDir) throws Exception {
        // Build realistic local instance with a NeoForge mod, a resourcepack, <200 KubeJS scripts, and a suspected secret config
        Path instanceDir = tempDir.resolve("mc-instance");
        Files.createDirectories(instanceDir.resolve("mods"));
        Files.createDirectories(instanceDir.resolve("resourcepacks"));
        Files.createDirectories(instanceDir.resolve("config"));
        Files.createDirectories(instanceDir.resolve("kubejs/client_scripts"));

        Files.write(instanceDir.resolve("mods/demo-neoforge.jar"), zipBytes(Map.of(
                "META-INF/neoforge.mods.toml", """
                        modLoader="javafml"
                        loaderVersion="[1,)"
                        [[mods]]
                        modId="demo_nf"
                        version="1.0.0"
                        displayName="Demo NeoForge Mod"
                        """
        )));
        Files.write(instanceDir.resolve("resourcepacks/demo-pack.zip"), zipBytes(Map.of(
                "pack.mcmeta", "{\"pack\":{\"pack_format\":34,\"description\":\"Demo\"}}"
        )));
        Files.writeString(instanceDir.resolve("config/demo_nf.toml"), "enabled = true\n", StandardCharsets.UTF_8);
        Files.writeString(instanceDir.resolve("config/azure-client-secret.json"),
                "{\"client_secret\":\"top-secret-token-value\"}", StandardCharsets.UTF_8);
        for (int i = 0; i < 6; i++) {
            Files.writeString(
                    instanceDir.resolve("kubejs/client_scripts/script_0" + i + ".js"),
                    "console.info('script " + i + "');\n",
                    StandardCharsets.UTF_8
            );
        }

        Path dataDir = tempDir.resolve("data");
        Path staticDir = tempDir.resolve("static");
        Path keyAStore = dataDir.resolve("key-a.enc.json");
        Path updaterJar = tempDir.resolve("chiffon-updater-0.3.0.jar");
        Files.write(updaterJar, zipBytes(Map.of(
                "META-INF/neoforge.mods.toml", "[[mods]]\nmodId=\"chiffon_updater\"\nversion=\"0.3.0\"\n"
        )));

        String passwordStr = "AuditPass123!";
        EncryptedKeyStore.KeyStoreMetadata keyAMeta = EncryptedKeyStore.generateAndSave(
                keyAStore, "audit-key-a", passwordStr.toCharArray(), EncryptedKeyStore.MIN_PBKDF2_ITERATIONS
        );

        ServerConfig cfg = ServerConfig.builder(dataDir, List.of(keyAMeta.toTrustedKey()))
                .mode(ServerMode.STANDALONE)
                .bindHost("127.0.0.1")
                .port(0)
                .staticPackDir(staticDir)
                .publicBaseUrl(URI.create("http://127.0.0.1:28766"))
                .keyAStorePath(keyAStore)
                .updaterModJarPath(updaterJar)
                .adminUiEnabled(true)
                .adminBindHost("127.0.0.1")
                .adminBindPort(0)
                .build();

        try (HandshakeServer server = new HandshakeServer(cfg)) {
            server.start();
            URI admin = URI.create("http://127.0.0.1:" + server.adminPort());
            String publicOrigin = "http://127.0.0.1:" + server.port();

            String token = server.oneTimeAdminToken().orElseThrow();
            HttpResponse<String> login = http.send(
                    HttpRequest.newBuilder(admin.resolve("/api/admin/login"))
                            .header("Content-Type", "application/json")
                            .header(AdminHttpHandler.CSRF_HEADER_NAME, AdminHttpHandler.CSRF_HEADER_VALUE)
                            .POST(HttpRequest.BodyPublishers.ofString("{\"token\":\"" + token + "\"}"))
                            .build(),
                    HttpResponse.BodyHandlers.ofString(StandardCharsets.UTF_8)
            );
            assertEquals(200, login.statusCode(), login.body());
            String cookie = login.headers().firstValue("Set-Cookie").orElseThrow().split(";")[0];
            String csrf = ((JsonValue.JsonString) StrictJsonParser.parseObject(login.body()).get("csrf_token")).value();

            HttpResponse<String> setupRes = authedPost(admin, "/api/workbench/setup", cookie, csrf, """
                    { "public_base_url": "%s", "publishing_password": "%s" }
                    """.formatted(publicOrigin, passwordStr));
            assertEquals(200, setupRes.statusCode(), setupRes.body());

            // 1. Preview scan checks P2-03 (azure-client-secret.json ignored by default) & P2-07 (loader_type detected)
            String escapedDir = instanceDir.toAbsolutePath().toString().replace("\\", "\\\\");
            HttpResponse<String> previewRes = authedPost(admin, "/api/workbench/scan/preview", cookie, csrf, """
                    { "instance_dir": "%s", "use_modrinth_lookup": false }
                    """.formatted(escapedDir));
            assertEquals(200, previewRes.statusCode(), previewRes.body());
            JsonValue.JsonObject previewObj = StrictJsonParser.parseObject(previewRes.body());
            JsonValue.JsonArray previewConfigs = (JsonValue.JsonArray) previewObj.get("configs");
            boolean sawSecretIgnored = false;
            for (int i = 0; i < previewConfigs.size(); i++) {
                JsonValue.JsonObject c = (JsonValue.JsonObject) previewConfigs.get(i);
                if ("config/azure-client-secret.json".equals(((JsonValue.JsonString) c.get("relative_path")).value())) {
                    assertTrue(((JsonValue.JsonBoolean) c.get("ignored")).value(),
                            "Suspected credential config must be ignored by default");
                    sawSecretIgnored = true;
                }
            }
            assertTrue(sawSecretIgnored, "Expected azure-client-secret.json in preview configs");

            // 2. Commit scan TWICE with kubejs in default per-file mode (dense_dir_modes: {kubejs: false})
            String commitPayload = """
                    {
                      "instance_dir": "%s",
                      "use_modrinth_lookup": false,
                      "dense_dir_modes": { "kubejs": false }
                    }
                    """.formatted(escapedDir);
            HttpResponse<String> commit1 = authedPost(admin, "/api/workbench/scan/commit", cookie, csrf, commitPayload);
            assertEquals(200, commit1.statusCode(), commit1.body());
            HttpResponse<String> commit2 = authedPost(admin, "/api/workbench/scan/commit", cookie, csrf, commitPayload);
            assertEquals(200, commit2.statusCode(), commit2.body());

            // Verify P0-01 (no duplicate mods) & P2-07 (loader_type + source_descriptor_path persisted)
            HttpResponse<String> modsRes = authedGet(admin, "/api/workbench/mods", cookie);
            assertEquals(200, modsRes.statusCode(), modsRes.body());
            JsonValue.JsonArray modsArr = (JsonValue.JsonArray) StrictJsonParser.parseObject(modsRes.body()).get("mods");
            assertEquals(1, modsArr.size(), "Repeated import must NOT create duplicate mods: " + modsRes.body());
            JsonValue.JsonObject savedMod = (JsonValue.JsonObject) modsArr.get(0);
            assertEquals("neoforge", ((JsonValue.JsonString) savedMod.get("loader_type")).value());
            assertEquals("META-INF/neoforge.mods.toml",
                    ((JsonValue.JsonString) savedMod.get("source_descriptor_path")).value());

            // 3. Publish in standalone mode -> MUST SUCCEED (P0-01 no duplicates, P0-02 kubejs per-file .js passes VERIFY_INTEGRITY)
            HttpResponse<String> pubStart = authedPost(admin, "/api/workbench/publish", cookie, csrf,
                    "{\"version\":\"1.0.0\"}");
            assertEquals(202, pubStart.statusCode(), pubStart.body());
            String jobId = ((JsonValue.JsonString) StrictJsonParser.parseObject(pubStart.body()).get("job_id")).value();
            JsonValue.JsonObject finalJob = pollJob(admin, cookie, jobId);
            assertEquals("SUCCEEDED", ((JsonValue.JsonString) finalJob.get("state")).value(),
                    "Publish must succeed with repeated import & kubejs per-file mode: " + finalJob);

            // 4. Verify published index-client resolves cleanly via PackwizResolver (zero duplicate paths, kubejs .js intact, no secret file)
            PathSafetyPolicy policy = new PathSafetyPolicy();
            UrlValidator localValidator = UrlValidator.fromHostPolicyWithSignedHttp(
                    new HostPolicy(List.of("127.0.0.1")),
                    SignedHttpOrigin.fromHttpUri(URI.create(publicOrigin)),
                    true,
                    null
            );
            ReleaseManifest manifest = ReleaseManifestParser.parse(
                    StrictJsonParser.parseObject(Files.readAllBytes(staticDir.resolve("release.json"))),
                    localValidator
            );
            byte[] packTomlBytes = Files.readAllBytes(staticDir.resolve("pack.toml"));
            String indexFile = PackTomlParser.parse(packTomlBytes).file();
            IndexToml clientIdx = IndexTomlParser.parse(Files.readAllBytes(staticDir.resolve(indexFile)), policy);

            PackwizResolver resolver = new PackwizResolver(policy);
            List<PackFileSpec> resolved = resolver.resolve(
                    tempDir.resolve("client-check"),
                    manifest.pack().url(),
                    List.of(),
                    clientIdx,
                    (primary, mirrors, algo, expected) -> {
                        throw new AssertionError("No metafiles expected in local-only pack");
                    },
                    ModSide.CLIENT
            );
            assertTrue(resolved.stream().anyMatch(f -> f.relativePath().equals("mods/demo-neoforge.jar")));
            assertTrue(resolved.stream().anyMatch(f -> f.relativePath().equals("kubejs/client_scripts/script_00.js")));
            assertTrue(resolved.stream().anyMatch(f -> f.relativePath().equals("config/demo_nf.toml")));
            assertFalse(resolved.stream().anyMatch(f -> f.relativePath().contains("azure-client-secret.json")),
                    "Suspected credential file must not appear in published client index");
            assertTrue(clientIdx.files().stream()
                    .filter(e -> "kubejs/client_scripts/script_00.js".equals(e.effectiveLocalRelativePath()))
                    .allMatch(e -> e.file().startsWith("kubejs/_files/")),
                    "Published kubejs .js source file must use v0.2.x-compatible kubejs/_files/<sha16>/ path");

            // 5. P0-01 defense-in-depth: directly inject a duplicate WorkspaceMod into workspace.json -> Step 5 MUST fail
            WorkspaceStore rawStore = new WorkspaceStore(dataDir, java.time.Clock.systemUTC());
            rawStore.update(ws -> {
                WorkspaceModels.WorkspaceMod orig = ws.mods().get(0);
                WorkspaceModels.WorkspaceMod dup = new WorkspaceModels.WorkspaceMod(
                        "mod-dup-injected", orig.modId(), orig.displayName(), orig.version(),
                        orig.filename().toUpperCase(), orig.side(), orig.sourceType(), orig.assetRelPath(),
                        orig.sha256(), orig.sha512(), orig.sizeBytes(), null, false, null,
                        false, false, orig.optionalApplyMode(), List.of(), List.of(),
                        ModLoaderType.NEOFORGE, orig.sourceDescriptorPath()
                );
                return new WorkspaceModels.WorkspaceState(
                        ws.schemaVersion(), ws.updatedAt(), ws.setup(), ws.pack(),
                        List.of(orig, dup), ws.configs(), ws.optionalGroups(), ws.extraItems(),
                        ws.denseDirectories(), ws.ignores(), ws.branding(), ws.launcher(), ws.status(), ws.bundles()
                );
            });

            HttpResponse<String> dupPubStart = authedPost(admin, "/api/workbench/publish", cookie, csrf,
                    "{\"version\":\"1.0.1\"}");
            assertEquals(202, dupPubStart.statusCode(), dupPubStart.body());
            String dupJobId = ((JsonValue.JsonString) StrictJsonParser.parseObject(dupPubStart.body()).get("job_id")).value();
            JsonValue.JsonObject dupFinal = pollJob(admin, cookie, dupJobId);
            assertEquals("FAILED", ((JsonValue.JsonString) dupFinal.get("state")).value(),
                    "Step 5 VERIFY_INTEGRITY MUST reject duplicate/case-colliding target paths: " + dupFinal);
            String errMsg = ((JsonValue.JsonString) dupFinal.get("error_message")).value();
            assertNotNull(errMsg);
            assertTrue(errMsg.toLowerCase().contains("duplicate"), "Expected duplicate error message, got: " + errMsg);
        }
    }

    private JsonValue.JsonObject pollJob(URI admin, String cookie, String jobId) throws Exception {
        for (int i = 0; i < 80; i++) {
            HttpResponse<String> r = authedGet(admin, "/api/workbench/publish/" + jobId, cookie);
            assertEquals(200, r.statusCode(), r.body());
            JsonValue.JsonObject job = StrictJsonParser.parseObject(r.body());
            String st = ((JsonValue.JsonString) job.get("state")).value();
            if ("SUCCEEDED".equals(st) || "FAILED".equals(st)) {
                return job;
            }
            Thread.sleep(50);
        }
        throw new AssertionError("Publish job timed out: " + jobId);
    }

    private HttpResponse<String> authedGet(URI admin, String path, String cookie) throws Exception {
        return http.send(
                HttpRequest.newBuilder(admin.resolve(path)).header("Cookie", cookie).GET().build(),
                HttpResponse.BodyHandlers.ofString(StandardCharsets.UTF_8)
        );
    }

    private HttpResponse<String> authedPost(URI admin, String path, String cookie, String csrf, String json) throws Exception {
        return http.send(
                HttpRequest.newBuilder(admin.resolve(path))
                        .header("Cookie", cookie)
                        .header("Content-Type", "application/json")
                        .header(AdminHttpHandler.CSRF_HEADER_NAME, AdminHttpHandler.CSRF_HEADER_VALUE)
                        .header(AdminHttpHandler.CSRF_TOKEN_HEADER_NAME, csrf)
                        .POST(HttpRequest.BodyPublishers.ofString(json, StandardCharsets.UTF_8))
                        .build(),
                HttpResponse.BodyHandlers.ofString(StandardCharsets.UTF_8)
        );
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
}
