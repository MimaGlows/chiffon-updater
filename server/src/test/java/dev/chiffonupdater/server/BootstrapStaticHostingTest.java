package dev.chiffonupdater.server;

import dev.chiffonupdater.core.crypto.Ed25519Keys;
import dev.chiffonupdater.core.crypto.Ed25519Signer;
import dev.chiffonupdater.core.crypto.TrustedKey;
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

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

class BootstrapStaticHostingTest {

    @Test
    void returns404WhenBootstrapFilePathIsNotConfigured(@TempDir Path tempDir) throws Exception {
        KeyPair keyA = Ed25519Keys.generateKeyPair();
        ServerConfig cfg = ServerConfig.builder(tempDir.resolve("data"), List.of(TrustedKey.of("k1", keyA.getPublic())))
                .bindHost("127.0.0.1")
                .port(0)
                .build();

        try (HandshakeServer server = new HandshakeServer(cfg)) {
            server.start();
            int port = server.port();
            HttpClient client = HttpClient.newHttpClient();

            HttpResponse<String> r1 = client.send(
                    HttpRequest.newBuilder(URI.create("http://127.0.0.1:" + port + "/.well-known/chiffon.json")).GET().build(),
                    HttpResponse.BodyHandlers.ofString()
            );
            HttpResponse<String> r2 = client.send(
                    HttpRequest.newBuilder(URI.create("http://127.0.0.1:" + port + "/.well-known/chiffon.json.sig")).GET().build(),
                    HttpResponse.BodyHandlers.ofString()
            );
            assertEquals(404, r1.statusCode());
            assertEquals(404, r2.statusCode());
        }
    }

    @Test
    void servesPreSignedBootstrapFilesReadOnlyWithSecurityHeaders(@TempDir Path tempDir) throws Exception {
        KeyPair keyA = Ed25519Keys.generateKeyPair();
        Path bootstrapDir = tempDir.resolve("static");
        Files.createDirectories(bootstrapDir);

        byte[] rawJson = """
                {
                  "schema_version": 1,
                  "pack_name": "Static Hosted Pack",
                  "release_url": "https://cdn.example.com/release.json",
                  "allowed_hosts": ["cdn.example.com"]
                }
                """.getBytes(StandardCharsets.UTF_8);
        byte[] rawSig = (Ed25519Signer.signBase64(rawJson, keyA.getPrivate()) + "\n").getBytes(StandardCharsets.UTF_8);

        Path jsonFile = bootstrapDir.resolve("chiffon.json");
        Path sigFile = bootstrapDir.resolve("chiffon.json.sig");
        Files.write(jsonFile, rawJson);
        Files.write(sigFile, rawSig);

        // Verify ServerConfig.loadJson parses relative bootstrap_file_path
        Path serverCfgJson = tempDir.resolve("chiffon-updater-server.json");
        Files.writeString(serverCfgJson, """
                {
                  "bind_host": "127.0.0.1",
                  "port": 0,
                  "data_dir": "./data",
                  "bootstrap_file_path": "./static/chiffon.json",
                  "trusted_keys": [
                    {
                      "key_id": "k1",
                      "public_key": "%s"
                    }
                  ]
                }
                """.formatted(Ed25519Keys.encodePublicKeyBase64(keyA.getPublic())), StandardCharsets.UTF_8);

        ServerConfig cfg = ServerConfig.loadJson(serverCfgJson);
        assertEquals(jsonFile.toAbsolutePath().normalize(), cfg.bootstrapFilePath());

        try (HandshakeServer server = new HandshakeServer(cfg)) {
            server.start();
            int port = server.port();
            HttpClient client = HttpClient.newHttpClient();

            HttpResponse<byte[]> jsonResp = client.send(
                    HttpRequest.newBuilder(URI.create("http://127.0.0.1:" + port + "/.well-known/chiffon.json")).GET().build(),
                    HttpResponse.BodyHandlers.ofByteArray()
            );
            assertEquals(200, jsonResp.statusCode());
            assertArrayEquals(rawJson, jsonResp.body());
            assertTrue(jsonResp.headers().firstValue("Cache-Control").orElse("").contains("max-age="));
            assertEquals("nosniff", jsonResp.headers().firstValue("X-Content-Type-Options").orElse(""));
            assertEquals("default-src 'none'", jsonResp.headers().firstValue("Content-Security-Policy").orElse(""));
            assertEquals("no-referrer", jsonResp.headers().firstValue("Referrer-Policy").orElse(""));

            HttpResponse<byte[]> sigResp = client.send(
                    HttpRequest.newBuilder(URI.create("http://127.0.0.1:" + port + "/.well-known/chiffon.json.sig")).GET().build(),
                    HttpResponse.BodyHandlers.ofByteArray()
            );
            assertEquals(200, sigResp.statusCode());
            assertArrayEquals(rawSig, sigResp.body());
            assertEquals("nosniff", sigResp.headers().firstValue("X-Content-Type-Options").orElse(""));

            // Non-GET rejected with 405
            HttpResponse<String> postResp = client.send(
                    HttpRequest.newBuilder(URI.create("http://127.0.0.1:" + port + "/.well-known/chiffon.json"))
                            .POST(HttpRequest.BodyPublishers.ofString("{}"))
                            .build(),
                    HttpResponse.BodyHandlers.ofString()
            );
            assertEquals(405, postResp.statusCode());
        }
    }
}
