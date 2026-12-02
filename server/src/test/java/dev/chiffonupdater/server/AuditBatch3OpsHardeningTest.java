package dev.chiffonupdater.server;

import com.sun.net.httpserver.Headers;
import com.sun.net.httpserver.HttpContext;
import com.sun.net.httpserver.HttpExchange;
import com.sun.net.httpserver.HttpPrincipal;
import dev.chiffonupdater.core.crypto.Ed25519Keys;
import dev.chiffonupdater.core.crypto.TrustedKey;
import dev.chiffonupdater.core.json.JsonValue;
import dev.chiffonupdater.core.json.StrictJsonParser;
import dev.chiffonupdater.server.admin.AdminHttpHandler;
import dev.chiffonupdater.server.cdn.CdnSignerConfig;
import dev.chiffonupdater.server.security.ClientIpResolver;
import dev.chiffonupdater.server.security.SaltedSecretHash;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.io.ByteArrayOutputStream;
import java.io.InputStream;
import java.io.OutputStream;
import java.io.PrintStream;
import java.net.InetSocketAddress;
import java.net.Socket;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.KeyPair;
import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import java.util.Set;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

class AuditBatch3OpsHardeningTest {

    @Test
    void f07_rejectsWildcardZeroCidrsSupportsCfConnectingIpAndWarnsOnUntrustedPeer() {
        assertThrows(IllegalArgumentException.class, () -> ClientIpResolver.validateCidr("0.0.0.0/0"));
        assertThrows(IllegalArgumentException.class, () -> ClientIpResolver.validateCidr("::/0"));

        List<String> warnings = new ArrayList<>();
        // Default trustCfConnectingIp=false ignores CF-Connecting-IP (falls back to peer IP)
        ClientIpResolver defaultResolver = new ClientIpResolver(true, List.of("172.16.0.0/12"), warnings::add);
        HttpExchange trustedCf = stubExchange("172.18.0.2", "CF-Connecting-IP", "203.0.113.42");
        assertEquals("172.18.0.2", defaultResolver.resolve(trustedCf));

        // Explicit trustCfConnectingIp=true honors CF-Connecting-IP from trusted proxy CIDR
        ClientIpResolver resolver = new ClientIpResolver(true, List.of("172.16.0.0/12"), true, warnings::add);
        assertEquals("203.0.113.42", resolver.resolve(trustedCf));
        assertTrue(warnings.isEmpty());

        // Untrusted proxy peer sending X-Forwarded-For -> falls back to peer IP and logs warning once
        HttpExchange untrusted = stubExchange("10.0.0.5", "X-Forwarded-For", "198.51.100.7");
        assertEquals("10.0.0.5", resolver.resolve(untrusted));
        assertEquals(1, warnings.size());
        assertTrue(warnings.get(0).contains("10.0.0.5"));
    }

    @Test
    void f08_resetAdminTokenPreservesKeyBAndRotatesToken(@TempDir Path tempDir) throws Exception {
        KeyPair keyA = Ed25519Keys.generateKeyPair();
        Path dataDir = tempDir.resolve("data");
        Path cfgFile = tempDir.resolve("chiffon-updater-server.json");
        String cfgJson = """
                {
                  "bind_host": "127.0.0.1",
                  "port": 0,
                  "data_dir": "%s",
                  "channel": "stable",
                  "trusted_keys": [
                    { "key_id": "key-a-1", "public_key": "%s" }
                  ]
                }
                """.formatted(
                dataDir.toString().replace("\\", "\\\\"),
                Ed25519Keys.encodePublicKeyBase64(keyA.getPublic())
        );
        Files.writeString(cfgFile, cfgJson, StandardCharsets.UTF_8);

        ServerStateStore store = new ServerStateStore(dataDir);
        ServerStateStore.BootstrapResult initial = store.initializeOrLoadIdentity(
                List.of(TrustedKey.of("key-a-1", keyA.getPublic())), null
        );
        String originalKeyB = Ed25519Keys.encodePublicKeyBase64(initial.keyB().getPublic());
        String originalToken = initial.oneTimeAdminToken().orElseThrow();

        ByteArrayOutputStream outBuf = new ByteArrayOutputStream();
        ByteArrayOutputStream errBuf = new ByteArrayOutputStream();
        int exitCode = ServerMain.run(
                new String[]{"--config", cfgFile.toString(), "--reset-admin-token"},
                new PrintStream(outBuf, true, StandardCharsets.UTF_8),
                new PrintStream(errBuf, true, StandardCharsets.UTF_8)
        );
        assertEquals(0, exitCode, errBuf.toString(StandardCharsets.UTF_8));
        String stdout = outBuf.toString(StandardCharsets.UTF_8);
        assertTrue(stdout.contains("new_admin_token : "));

        ServerStateStore.BootstrapResult after = store.initializeOrLoadIdentity(
                List.of(TrustedKey.of("key-a-1", keyA.getPublic())), null
        );
        assertEquals(originalKeyB, Ed25519Keys.encodePublicKeyBase64(after.keyB().getPublic()),
                "Key B MUST remain strictly unchanged after --reset-admin-token");
        assertTrue(!after.adminTokenHash().verify(originalToken), "Old admin token must be invalidated");
    }

    @Test
    void f08_adminWebUiBlocksDnsRebindingHostAndValidatesSessionCsrfToken(@TempDir Path tempDir) throws Exception {
        KeyPair keyA = Ed25519Keys.generateKeyPair();
        ServerConfig cfg = new ServerConfig(
                "127.0.0.1", 0, tempDir.resolve("data"),
                List.of(TrustedKey.of("key-a-1", keyA.getPublic())),
                "stable", Set.of("127.0.0.1"), 120, 5, Duration.ofSeconds(60),
                CdnSignerConfig.none(),
                true, "127.0.0.1", 0, false, ClientIpResolver.DEFAULT_TRUSTED_PROXY_CIDRS, false
        );

        try (HandshakeServer server = new HandshakeServer(cfg)) {
            server.start();
            String token = server.oneTimeAdminToken().orElseThrow();
            int adminPort = server.adminPort();

            // 1. Spoofed Host header (DNS rebinding attack on loopback) MUST return 403 forbidden_host
            try (Socket sock = new Socket("127.0.0.1", adminPort)) {
                OutputStream out = sock.getOutputStream();
                out.write(("GET / HTTP/1.1\r\nHost: evil.attacker.example:" + adminPort + "\r\nConnection: close\r\n\r\n")
                        .getBytes(StandardCharsets.US_ASCII));
                out.flush();
                String rawResp = new String(sock.getInputStream().readAllBytes(), StandardCharsets.UTF_8);
                assertTrue(rawResp.startsWith("HTTP/1.1 403"), "Expected 403 on DNS rebinding Host, got: " + rawResp);
                assertTrue(rawResp.contains("forbidden_host"), rawResp);
            }

            // 2. Login returns session cookie + per-session csrf_token
            HttpClient http = HttpClient.newHttpClient();
            URI adminBase = URI.create("http://127.0.0.1:" + adminPort);
            HttpResponse<String> loginResp = http.send(
                    HttpRequest.newBuilder(adminBase.resolve("/api/admin/login"))
                            .header("X-Chiffon-Admin", "1")
                            .header("Content-Type", "application/json")
                            .POST(HttpRequest.BodyPublishers.ofString("{\"token\":\"" + token + "\"}"))
                            .build(),
                    HttpResponse.BodyHandlers.ofString()
            );
            assertEquals(200, loginResp.statusCode());
            String cookieHeader = loginResp.headers().firstValue("Set-Cookie").orElseThrow().split(";", 2)[0];
            JsonValue.JsonObject loginJson = StrictJsonParser.parseObject(loginResp.body().getBytes(StandardCharsets.UTF_8));
            String csrfToken = ((JsonValue.JsonString) loginJson.get("csrf_token")).value();
            assertTrue(csrfToken.length() >= 32);

            // 3. Wrong X-Chiffon-Csrf MUST be rejected with 403 invalid_csrf_token
            HttpResponse<String> badCsrf = http.send(
                    HttpRequest.newBuilder(adminBase.resolve("/api/admin/maintenance"))
                            .header("Cookie", cookieHeader)
                            .header("X-Chiffon-Admin", "1")
                            .header(AdminHttpHandler.CSRF_TOKEN_HEADER_NAME, "forged-token")
                            .header("Content-Type", "application/json")
                            .POST(HttpRequest.BodyPublishers.ofString("{\"enabled\":true}"))
                            .build(),
                    HttpResponse.BodyHandlers.ofString()
            );
            assertEquals(403, badCsrf.statusCode());
            assertTrue(badCsrf.body().contains("invalid_csrf_token"));

            // 4. Valid X-Chiffon-Csrf succeeds
            HttpResponse<String> goodCsrf = http.send(
                    HttpRequest.newBuilder(adminBase.resolve("/api/admin/maintenance"))
                            .header("Cookie", cookieHeader)
                            .header("X-Chiffon-Admin", "1")
                            .header(AdminHttpHandler.CSRF_TOKEN_HEADER_NAME, csrfToken)
                            .header("Content-Type", "application/json")
                            .POST(HttpRequest.BodyPublishers.ofString("{\"enabled\":true}"))
                            .build(),
                    HttpResponse.BodyHandlers.ofString()
            );
            assertEquals(200, goodCsrf.statusCode());
        }
    }

    @Test
    void s175_pbkdf2DefaultIterationsUpgradedTo600kWithBackwardCompatibleVerification() {
        SaltedSecretHash modern = SaltedSecretHash.hashPasscode("my-passcode");
        assertEquals(600_000, modern.iterations());
        assertTrue(modern.verify("my-passcode"));
        assertNotEquals(60_000, modern.iterations());

        // Legacy 60k hashes continue to verify seamlessly
        SaltedSecretHash legacy = SaltedSecretHash.hashPasscode("legacy-pass", 60_000);
        assertEquals(60_000, legacy.iterations());
        assertTrue(legacy.verify("legacy-pass"));
    }

    private static HttpExchange stubExchange(String peerIp, String headerName, String headerValue) {
        Headers reqHeaders = new Headers();
        if (headerName != null && headerValue != null) {
            reqHeaders.add(headerName, headerValue);
        }
        InetSocketAddress remote = new InetSocketAddress(peerIp, 54321);
        return new HttpExchange() {
            @Override public Headers getRequestHeaders() { return reqHeaders; }
            @Override public Headers getResponseHeaders() { return new Headers(); }
            @Override public URI getRequestURI() { return URI.create("/"); }
            @Override public String getRequestMethod() { return "GET"; }
            @Override public HttpContext getHttpContext() { return null; }
            @Override public void close() {}
            @Override public InputStream getRequestBody() { return InputStream.nullInputStream(); }
            @Override public OutputStream getResponseBody() { return OutputStream.nullOutputStream(); }
            @Override public void sendResponseHeaders(int rCode, long responseLength) {}
            @Override public InetSocketAddress getRemoteAddress() { return remote; }
            @Override public int getResponseCode() { return 200; }
            @Override public InetSocketAddress getLocalAddress() { return new InetSocketAddress("127.0.0.1", 8080); }
            @Override public String getProtocol() { return "HTTP/1.1"; }
            @Override public Object getAttribute(String name) { return null; }
            @Override public void setAttribute(String name, Object value) {}
            @Override public void setStreams(InputStream i, OutputStream o) {}
            @Override public HttpPrincipal getPrincipal() { return null; }
        };
    }
}
