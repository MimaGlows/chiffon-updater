package dev.chiffonupdater.server;

import dev.chiffonupdater.core.crypto.Ed25519Keys;
import dev.chiffonupdater.core.crypto.Ed25519Signer;
import dev.chiffonupdater.core.crypto.TrustedKey;
import dev.chiffonupdater.core.handshake.HandshakeEnvelope;
import dev.chiffonupdater.core.json.JsonValue;
import dev.chiffonupdater.core.json.StrictJsonParser;
import dev.chiffonupdater.server.workbench.ProductionDeployKitGenerator;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.net.URI;
import java.net.URLEncoder;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.KeyPair;
import java.time.Instant;
import java.util.Base64;
import java.util.List;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * Server-side tests for v0.3.1 operational hardening:
 * <ul>
 *   <li>Complete {@code init} production deploy kit templates (v0.3.0 routes, log rotation, Docker healthcheck, ops checklist)</li>
 *   <li>Audited controlled rollback on {@code POST /pack/publish} with Key A enforcement and audit logging</li>
 * </ul>
 */
class OpsHardening031Test {

    @Test
    void deployKitCoversV030RoutesDockerLoggingHealthcheckAndOpsGuide() {
        ProductionDeployKitGenerator.DeployKitRequest req = new ProductionDeployKitGenerator.DeployKitRequest(
                "dl.example.com",
                "hs.example.com",
                true,
                "cdn.example.com",
                "/srv/chiffon/server",
                "/srv/chiffon/pack",
                1000,
                1000,
                8765,
                8766
        );
        ProductionDeployKitGenerator.GeneratedDeployKit kit = ProductionDeployKitGenerator.generate(req);

        assertTrue(kit.caddyfile().contains("/chiffon-launcher.json"), "Caddyfile must set no-cache on L0 launcher manifest");
        assertTrue(kit.caddyfile().contains("/chiffon-launcher.json.sig"), "Caddyfile must set no-cache on L0 launcher sig");
        assertTrue(kit.caddyfile().contains("/bundles/*"), "Caddyfile must set immutable long cache on /bundles/*");
        assertTrue(kit.caddyfile().contains("/kubejs/_files/*"), "Caddyfile must set immutable long cache on /kubejs/_files/*");
        assertTrue(kit.caddyfile().contains("/.well-known/chiffon-launcher.json*"), "Caddyfile must serve well-known launcher manifest");
        assertTrue(kit.caddyfile().contains("roll_size 20mb"), "Caddyfile should include rolling access log guidance");

        assertTrue(kit.dockerComposeYml().contains("driver: json-file"), "compose must configure json-file logging");
        assertTrue(kit.dockerComposeYml().contains("max-size: \"20m\""), "compose must cap log size");
        assertTrue(kit.dockerComposeYml().contains("healthcheck:"), "compose must define healthcheck");
        assertTrue(kit.dockerComposeYml().contains("http://127.0.0.1:8765/healthz"), "compose healthcheck must probe /healthz");

        assertTrue(kit.readmeMd().contains("## 3. Operations"), "README must include ops checklist");
        assertTrue(kit.readmeMd().contains("--head-only"), "README must document release publish gate");
        assertTrue(kit.readmeMd().contains("prune --pack-dir"), "README must document artifact pruning");
    }

    @Test
    void handshakeServerSupportsAuditedControlledRollbackAndEnforcesSafetyGuards(@TempDir Path tempDir) throws Exception {
        KeyPair keyA = Ed25519Keys.generateKeyPair();
        KeyPair rogueKey = Ed25519Keys.generateKeyPair();
        Path dataDir = tempDir.resolve("data");
        Files.createDirectories(dataDir);

        ServerConfig cfg = ServerConfig.builder(dataDir, List.of(TrustedKey.of("key-a-1", keyA.getPublic())))
                .bindHost("127.0.0.1")
                .port(0)
                .expectedChannel("stable")
                .emitPreviousRelease(true)
                .build();

        try (HandshakeServer server = new HandshakeServer(cfg)) {
            server.start();
            String adminToken = server.oneTimeAdminToken().orElseThrow();
            URI publishUri = URI.create("http://127.0.0.1:" + server.port() + HandshakeServer.ROUTE_PUBLISH);
            URI handshakeUri = URI.create("http://127.0.0.1:" + server.port() + HandshakeServer.ROUTE_HANDSHAKE);
            HttpClient http = HttpClient.newHttpClient();

            byte[] rel100 = buildMinimalRelease("1.0.0", "key-a-1");
            String sig100 = Ed25519Signer.signBase64(rel100, keyA.getPrivate());
            byte[] rel110 = buildMinimalRelease("1.1.0", "key-a-1");
            String sig110 = Ed25519Signer.signBase64(rel110, keyA.getPrivate());

            // 1. Publish 1.0.0 then 1.1.0 normally
            assertEquals(200, postPublish(http, publishUri, adminToken, rel100, sig100, false, null).statusCode());
            assertEquals(200, postPublish(http, publishUri, adminToken, rel110, sig110, false, null).statusCode());

            // 2. Plain downgrade without --allow-downgrade is still rejected with 409
            HttpResponse<String> blocked = postPublish(http, publishUri, adminToken, rel100, sig100, false, null);
            assertEquals(409, blocked.statusCode());
            assertTrue(blocked.body().contains("version_not_incremented"));

            // 3. allow_downgrade without reason is rejected with 400
            HttpResponse<String> missingReason = postPublish(http, publishUri, adminToken, rel100, sig100, true, null);
            assertEquals(400, missingReason.statusCode());
            assertTrue(missingReason.body().contains("missing_rollback_reason"));

            // 4. allow_downgrade with forged Key A signature is still rejected with 403
            String forgedSig = Ed25519Signer.signBase64(rel100, rogueKey.getPrivate());
            HttpResponse<String> badSig = postPublish(http, publishUri, adminToken, rel100, forgedSig, true, "forged test");
            assertEquals(403, badSig.statusCode());
            assertTrue(badSig.body().contains("invalid_signature"));

            // 5. Audited controlled rollback with valid Key A sig + UTF-8 Chinese reason succeeds
            String zhReason = "5.3.12 模组崩溃紧急回退";
            HttpResponse<String> okRollback = postPublish(http, publishUri, adminToken, rel100, sig100, true, zhReason);
            assertEquals(200, okRollback.statusCode(), okRollback.body());
            JsonValue.JsonObject respObj = StrictJsonParser.parseObject(okRollback.body().getBytes(StandardCharsets.UTF_8));
            assertEquals("rolled_back", ((JsonValue.JsonString) respObj.get("status")).value());
            assertTrue(((JsonValue.JsonBoolean) respObj.get("rolled_back")).value());
            assertEquals("1.1.0", ((JsonValue.JsonString) respObj.get("previous_version")).value());
            assertTrue(respObj.get("client_anti_downgrade_warning") instanceof JsonValue.JsonString);

            // 6. Live handshake now serves 1.0.0 with previous_release cleared
            HttpResponse<String> hsRes = http.send(HttpRequest.newBuilder(handshakeUri).GET().build(),
                    HttpResponse.BodyHandlers.ofString(StandardCharsets.UTF_8));
            assertEquals(200, hsRes.statusCode());
            HandshakeEnvelope env = HandshakeEnvelope.parse(hsRes.body().getBytes(StandardCharsets.UTF_8));
            JsonValue.JsonObject payloadObj = StrictJsonParser.parseObject(Base64.getDecoder().decode(env.payloadB64()));
            assertEquals("1.0.0", ((JsonValue.JsonString) payloadObj.get("version")).value());
            assertTrue(payloadObj.get("previous_release") == null || payloadObj.get("previous_release") instanceof JsonValue.JsonNull,
                    "previous_release must be cleared on rollback");

            // 7. Audit log recorded the rollback with reason
            String auditText = Files.readString(server.adminAuditLogPath(), StandardCharsets.UTF_8);
            assertTrue(auditText.contains("action=publish_rollback"), auditText);
            assertTrue(auditText.contains("from=1.1.0 to=1.0.0"), auditText);
            assertTrue(auditText.contains(zhReason), auditText);
        }
    }

    private static HttpResponse<String> postPublish(
            HttpClient http,
            URI uri,
            String adminToken,
            byte[] body,
            String sig,
            boolean allowDowngrade,
            String reason
    ) throws Exception {
        HttpRequest.Builder b = HttpRequest.newBuilder(uri)
                .POST(HttpRequest.BodyPublishers.ofByteArray(body))
                .header("Authorization", "Bearer " + adminToken)
                .header(HandshakeServer.HEADER_SIGNATURE, sig);
        if (allowDowngrade) {
            b.header(HandshakeServer.HEADER_ALLOW_DOWNGRADE, "true");
            if (reason != null) {
                b.header(HandshakeServer.HEADER_ROLLBACK_REASON, URLEncoder.encode(reason, StandardCharsets.UTF_8));
                b.header(HandshakeServer.HEADER_ROLLBACK_REASON_ENCODING, "url");
            }
        }
        return http.send(b.build(), HttpResponse.BodyHandlers.ofString(StandardCharsets.UTF_8));
    }

    private static byte[] buildMinimalRelease(String version, String keyId) {
        String json = """
                {
                  "schema_version": 1,
                  "version": "%s",
                  "channel": "stable",
                  "published": "%s",
                  "key_id": "%s",
                  "pack": {
                    "url": "https://cdn.example.com/pack/pack.toml",
                    "sha256": "0000000000000000000000000000000000000000000000000000000000000000"
                  }
                }
                """.formatted(version, Instant.now().toString(), keyId);
        return json.getBytes(StandardCharsets.UTF_8);
    }
}
