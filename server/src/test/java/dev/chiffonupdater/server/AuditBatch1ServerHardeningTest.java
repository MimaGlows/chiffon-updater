package dev.chiffonupdater.server;

import dev.chiffonupdater.core.crypto.Ed25519Keys;
import dev.chiffonupdater.core.crypto.Ed25519Signer;
import dev.chiffonupdater.core.crypto.TrustedKey;
import dev.chiffonupdater.core.json.JsonValue;
import dev.chiffonupdater.core.json.StrictJsonParser;
import dev.chiffonupdater.server.cdn.CdnSignerConfig;
import dev.chiffonupdater.server.security.ClientIpResolver;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.nio.file.Path;
import java.security.KeyPair;
import java.time.Duration;
import java.util.List;
import java.util.Map;
import java.util.Set;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

class AuditBatch1ServerHardeningTest {

    @Test
    void f04_unauthenticatedAuthPathQuotaBlocksExcessivePresigningWithReasonRateLimited(@TempDir Path tempDir) throws Exception {
        KeyPair keyA = Ed25519Keys.generateKeyPair();
        CdnSignerConfig signerCfg = new CdnSignerConfig(
                "generic-hmac",
                null,
                "super-secret-cdn-hmac-key",
                "",
                "sig",
                "exp",
                "HmacSHA256",
                300L,
                "unix",
                null,
                "hex",
                true,
                "0",
                16,
                null,
                null,
                null,
                null
        );
        ServerConfig cfg = ServerConfig.builder(
                        tempDir.resolve("data"),
                        List.of(TrustedKey.of("key-a-1", keyA.getPublic()))
                )
                .port(0)
                .globalRateLimitPerMinute(500) // high global request limit so path quota trips first
                .authSignPathsPerMinute(1_000)
                .cdnSignerConfig(signerCfg)
                .build();

        try (HandshakeServer server = new HandshakeServer(cfg)) {
            server.start();
            publishDummyRelease(server, keyA, "1.0.0");
            HttpClient client = HttpClient.newHttpClient();
            URI authUri = URI.create("http://127.0.0.1:" + server.port() + "/pack/auth");

            // 4 requests * 250 distinct paths = 1000 <= 1000 -> all 200 OK
            for (int batch = 0; batch < 4; batch++) {
                StringBuilder sb = new StringBuilder("{\"paths\":[");
                for (int i = 0; i < 250; i++) {
                    if (i > 0) sb.append(',');
                    sb.append("\"/files/mods/b").append(batch).append("_m").append(i).append(".jar\"");
                }
                sb.append("]}");
                HttpResponse<String> resp = client.send(
                        HttpRequest.newBuilder(authUri)
                                .header("Content-Type", "application/json")
                                .POST(HttpRequest.BodyPublishers.ofString(sb.toString()))
                                .build(),
                        HttpResponse.BodyHandlers.ofString()
                );
                assertEquals(200, resp.statusCode(), "Batch " + batch + " should be within 1000 unique path/min quota");
            }

            // Re-requesting already-counted paths (retry!) does NOT consume new unique quota -> still 200 OK
            HttpResponse<String> retrySame = client.send(
                    HttpRequest.newBuilder(authUri)
                            .header("Content-Type", "application/json")
                            .POST(HttpRequest.BodyPublishers.ofString("{\"paths\":[\"/files/mods/b0_m0.jar\"]}"))
                            .build(),
                    HttpResponse.BodyHandlers.ofString()
            );
            assertEquals(200, retrySame.statusCode(), "Retry of already-counted path must not be double-counted");

            // 5th batch with 250 NEW unique paths pushes total to 1250 > 1000 -> 429 with reason="rate_limited"
            StringBuilder sb5 = new StringBuilder("{\"paths\":[");
            for (int i = 0; i < 250; i++) {
                if (i > 0) sb5.append(',');
                sb5.append("\"/files/mods/b4_m").append(i).append(".jar\"");
            }
            sb5.append("]}");
            HttpResponse<String> blocked = client.send(
                    HttpRequest.newBuilder(authUri)
                            .header("Content-Type", "application/json")
                            .POST(HttpRequest.BodyPublishers.ofString(sb5.toString()))
                            .build(),
                    HttpResponse.BodyHandlers.ofString()
            );
            assertEquals(429, blocked.statusCode());
            JsonValue.JsonObject errObj = StrictJsonParser.parseObject(blocked.body().getBytes(StandardCharsets.UTF_8));
            assertEquals("rate_limited", ((JsonValue.JsonString) errObj.get("error")).value());
            assertEquals("rate_limited", ((JsonValue.JsonString) errObj.get("reason")).value());
            assertTrue(blocked.headers().firstValue("Retry-After").isPresent());
        }
    }

    @Test
    void s173_distinguishesPasscodeLockedFromGlobalRateLimitedReason(@TempDir Path tempDir) throws Exception {
        KeyPair keyA = Ed25519Keys.generateKeyPair();
        ServerConfig cfg = new ServerConfig(
                "127.0.0.1",
                0,
                tempDir.resolve("data"),
                List.of(TrustedKey.of("key-a-1", keyA.getPublic())),
                "stable",
                Set.of("127.0.0.1"),
                100,
                2, // lock after 2 wrong passcodes
                Duration.ofSeconds(60),
                CdnSignerConfig.none()
        );

        try (HandshakeServer server = new HandshakeServer(cfg)) {
            server.start();
            publishDummyRelease(server, keyA, "1.0.0");
            server.updateDownloadAuth(new DownloadAuthUpdate(true, "correct-pass", Map.of("en_us", "hint")));

            HttpClient client = HttpClient.newHttpClient();
            URI authUri = URI.create("http://127.0.0.1:" + server.port() + "/pack/auth");
            String wrongBody = "{\"passcode\":\"wrong\",\"paths\":[\"/files/mods/a.jar\"]}";

            HttpResponse<String> r1 = client.send(
                    HttpRequest.newBuilder(authUri).POST(HttpRequest.BodyPublishers.ofString(wrongBody)).build(),
                    HttpResponse.BodyHandlers.ofString()
            );
            assertEquals(401, r1.statusCode());

            HttpResponse<String> r2 = client.send(
                    HttpRequest.newBuilder(authUri).POST(HttpRequest.BodyPublishers.ofString(wrongBody)).build(),
                    HttpResponse.BodyHandlers.ofString()
            );
            assertEquals(429, r2.statusCode());
            JsonValue.JsonObject lockedObj = StrictJsonParser.parseObject(r2.body().getBytes(StandardCharsets.UTF_8));
            assertEquals("rate_limited", ((JsonValue.JsonString) lockedObj.get("error")).value());
            assertEquals("passcode_locked", ((JsonValue.JsonString) lockedObj.get("reason")).value());
        }
    }

    private static void publishDummyRelease(HandshakeServer server, KeyPair keyA, String version) throws Exception {
        String json = """
                {
                  "schema_version": 1,
                  "version": "%s",
                  "channel": "stable",
                  "published": "2026-11-30T12:00:00+08:00",
                  "key_id": "key-a-1",
                  "pack": {
                    "url": "https://cdn.example.com/pack/pack.toml",
                    "sha256": "%s"
                  }
                }
                """.formatted(version, "a".repeat(64));
        byte[] raw = json.getBytes(StandardCharsets.UTF_8);
        String sig = Ed25519Signer.signBase64(raw, keyA.getPrivate());
        server.publishRelease(raw, sig);
    }
}
