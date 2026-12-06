package dev.chiffonupdater.server;

import dev.chiffonupdater.core.crypto.Ed25519Keys;
import dev.chiffonupdater.core.crypto.Ed25519Signer;
import dev.chiffonupdater.core.crypto.TrustedKey;
import dev.chiffonupdater.core.json.JsonValue;
import dev.chiffonupdater.core.json.StrictJsonParser;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.KeyPair;
import java.util.List;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * Unit tests for [K3]: tiered request body limits in {@link HandshakeServer} and {@link ServerConfig}.
 */
class PublishPayloadLimitV012Test {

    @Test
    void publishAcceptsLargeSignedReleaseOver64KbWhilePublicAuthStillRejectsOver64Kb(@TempDir Path tempDir) throws Exception {
        KeyPair keyA = Ed25519Keys.generateKeyPair();
        TrustedKey trusted = TrustedKey.of("k-pub", keyA.getPublic());
        ServerConfig config = ServerConfig.builder(tempDir.resolve("data"), List.of(trusted))
                .port(0)
                .expectedChannel("stable")
                .build();
        assertEquals(ServerConfig.DEFAULT_MAX_PUBLISH_BODY_BYTES, config.maxPublishBodyBytes());

        try (HandshakeServer server = new HandshakeServer(config)) {
            server.start();
            String adminToken = server.oneTimeAdminToken().orElseThrow();
            int port = server.port();
            HttpClient client = HttpClient.newHttpClient();

            // 1. ~180 KB signed release.json (simulating full multi-platform mcef_runtime required_files) -> 200 OK
            byte[] largeRelease = buildLargeReleaseJson("1.0.0", "k-pub", 180 * 1024);
            assertTrue(largeRelease.length > HandshakeServer.MAX_REQUEST_BODY_BYTES);
            String sig1 = Ed25519Signer.signBase64(largeRelease, keyA.getPrivate());

            HttpResponse<String> pubResp = client.send(
                    HttpRequest.newBuilder(URI.create("http://127.0.0.1:" + port + HandshakeServer.ROUTE_PUBLISH))
                            .POST(HttpRequest.BodyPublishers.ofByteArray(largeRelease))
                            .header("Authorization", "Bearer " + adminToken)
                            .header(HandshakeServer.HEADER_SIGNATURE, sig1)
                            .build(),
                    HttpResponse.BodyHandlers.ofString(StandardCharsets.UTF_8)
            );
            assertEquals(200, pubResp.statusCode(), "Expected /api/publish to accept ~180 KB release: " + pubResp.body());

            // 1b. /api/release alias also accepts >64 KB
            byte[] largeRelease2 = buildLargeReleaseJson("1.0.1", "k-pub", 120 * 1024);
            String sig2 = Ed25519Signer.signBase64(largeRelease2, keyA.getPrivate());
            HttpResponse<String> aliasResp = client.send(
                    HttpRequest.newBuilder(URI.create("http://127.0.0.1:" + port + HandshakeServer.ROUTE_RELEASE))
                            .POST(HttpRequest.BodyPublishers.ofByteArray(largeRelease2))
                            .header("Authorization", "Bearer " + adminToken)
                            .header(HandshakeServer.HEADER_SIGNATURE, sig2)
                            .build(),
                    HttpResponse.BodyHandlers.ofString(StandardCharsets.UTF_8)
            );
            assertEquals(200, aliasResp.statusCode(), "Expected /api/release alias to accept >64 KB release: " + aliasResp.body());

            // 2. Public endpoint /pack/auth MUST still reject >64 KB payloads with 413 anti-DoS limit
            byte[] oversizedAuthBody = ("{\"paths\":[\"/files/" + "a".repeat(70 * 1024) + "\"]}").getBytes(StandardCharsets.UTF_8);
            HttpResponse<String> authResp = client.send(
                    HttpRequest.newBuilder(URI.create("http://127.0.0.1:" + port + HandshakeServer.ROUTE_AUTH))
                            .POST(HttpRequest.BodyPublishers.ofByteArray(oversizedAuthBody))
                            .build(),
                    HttpResponse.BodyHandlers.ofString(StandardCharsets.UTF_8)
            );
            assertEquals(413, authResp.statusCode(), "Public /pack/auth must keep 64 KB DoS cap");
            JsonValue.JsonObject errObj = StrictJsonParser.parseObject(authResp.body().getBytes(StandardCharsets.UTF_8));
            assertEquals(HandshakeServer.MAX_REQUEST_BODY_BYTES,
                    ((JsonValue.JsonNumber) errObj.get("max_bytes")).asIntExact());
        }
    }

    @Test
    void enforcesConfiguredMaxPublishBodyBytesAndValidatesConfigBounds(@TempDir Path tempDir) throws Exception {
        KeyPair keyA = Ed25519Keys.generateKeyPair();
        String pubB64 = Ed25519Keys.encodePublicKeyBase64(keyA.getPublic());
        Path cfgFile = tempDir.resolve("chiffon-updater-server.json");
        Files.writeString(cfgFile, """
                {
                  "bind_host": "127.0.0.1",
                  "port": 0,
                  "data_dir": "./data",
                  "channel": "stable",
                  "max_publish_body_bytes": 131072,
                  "trusted_keys": [
                    { "key_id": "k-pub", "public_key": "%s" }
                  ]
                }
                """.formatted(pubB64), StandardCharsets.UTF_8);

        ServerConfig loaded = ServerConfig.loadJson(cfgFile);
        assertEquals(131_072, loaded.maxPublishBodyBytes());

        try (HandshakeServer server = new HandshakeServer(loaded)) {
            server.start();
            String adminToken = server.oneTimeAdminToken().orElseThrow();
            int port = server.port();
            HttpClient client = HttpClient.newHttpClient();

            byte[] tooLarge = buildLargeReleaseJson("1.0.0", "k-pub", 160 * 1024);
            String sig = Ed25519Signer.signBase64(tooLarge, keyA.getPrivate());
            HttpResponse<String> resp = client.send(
                    HttpRequest.newBuilder(URI.create("http://127.0.0.1:" + port + HandshakeServer.ROUTE_PUBLISH))
                            .POST(HttpRequest.BodyPublishers.ofByteArray(tooLarge))
                            .header("Authorization", "Bearer " + adminToken)
                            .header(HandshakeServer.HEADER_SIGNATURE, sig)
                            .build(),
                    HttpResponse.BodyHandlers.ofString(StandardCharsets.UTF_8)
            );
            assertEquals(413, resp.statusCode());
            JsonValue.JsonObject errObj = StrictJsonParser.parseObject(resp.body().getBytes(StandardCharsets.UTF_8));
            assertEquals(131_072, ((JsonValue.JsonNumber) errObj.get("max_bytes")).asIntExact());
            assertTrue(((JsonValue.JsonNumber) errObj.get("actual_bytes")).asLongExact() > 131_072L);
        }

        // Bounds validation: < 64 KB or > 16 MB must be rejected
        TrustedKey trusted = TrustedKey.of("k-pub", keyA.getPublic());
        assertThrows(IllegalArgumentException.class, () -> ServerConfig.builder(tempDir.resolve("bad1"), List.of(trusted))
                .maxPublishBodyBytes(32 * 1024)
                .build());
        assertThrows(IllegalArgumentException.class, () -> ServerConfig.builder(tempDir.resolve("bad2"), List.of(trusted))
                .maxPublishBodyBytes(32 * 1024 * 1024)
                .build());
    }

    private static byte[] buildLargeReleaseJson(String version, String keyId, int targetBytes) {
        StringBuilder sb = new StringBuilder(targetBytes + 512);
        sb.append("{\n");
        sb.append("  \"schema_version\": 1,\n");
        sb.append("  \"version\": \"").append(version).append("\",\n");
        sb.append("  \"channel\": \"stable\",\n");
        sb.append("  \"published\": \"2026-06-01T12:00:00Z\",\n");
        sb.append("  \"key_id\": \"").append(keyId).append("\",\n");
        sb.append("  \"mcef_runtime_padding\": {\n");
        int idx = 0;
        while (sb.length() < targetBytes) {
            if (idx > 0) {
                sb.append(",\n");
            }
            sb.append("    \"locales/file_").append(idx++).append(".pak\": \"")
                    .append("a".repeat(64)).append("\"");
        }
        sb.append("\n  }\n}\n");
        return sb.toString().getBytes(StandardCharsets.UTF_8);
    }
}
