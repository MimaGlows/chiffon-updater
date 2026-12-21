package dev.chiffonupdater.server.workbench;

import dev.chiffonupdater.core.crypto.Ed25519Keys;
import dev.chiffonupdater.core.crypto.TrustedKey;
import dev.chiffonupdater.core.json.JsonValue;
import dev.chiffonupdater.core.json.StrictJsonParser;
import dev.chiffonupdater.server.HandshakeServer;
import dev.chiffonupdater.server.ServerConfig;
import dev.chiffonupdater.server.ServerMode;
import dev.chiffonupdater.server.admin.AdminHttpHandler;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.net.URI;
import java.net.URLEncoder;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.nio.file.Path;
import java.security.KeyPair;
import java.time.Duration;
import java.util.ArrayList;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Set;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * M3 acceptance test suite for the v3 Workbench WebUI:
 * <ul>
 *   <li>Static HTML/CSS/JS serving, Content-Type, {@code Cache-Control: no-cache}, strict CSP, and traversal blocking</li>
 *   <li>100% offline compliance (zero external CDN links, zero inline scripts/handlers, zero {@code innerHTML})</li>
 *   <li>Business-port hard {@code 403} isolation for workbench HTML, assets, and {@code /api/workbench/*}</li>
 *   <li>Branding asset upload/read authentication, Chinese filename UTF-8 symmetry, SVG rejection, and traversal blocking</li>
 *   <li>Static API contract verification ensuring every frontend {@code /api/workbench/*} &amp; {@code /api/admin/*} route matches real backend routes</li>
 * </ul>
 */
class WorkbenchWebUiServingTest {
    private static final Pattern EXTERNAL_URL_PATTERN = Pattern.compile("(?i)(https?://)");
    private static final Pattern INLINE_HANDLER_PATTERN = Pattern.compile("(?i)\\bon[a-z]+\\s*=");
    private static final Pattern INLINE_STYLE_ATTR_PATTERN = Pattern.compile("(?i)\\sstyle\\s*=");
    private static final Pattern API_ROUTE_PATTERN = Pattern.compile("['\"](/api/(?:workbench|admin)/[A-Za-z0-9_./-]*)");

    // Minimal valid 1x1 PNG bytes (8-byte PNG signature + IHDR + IDAT + IEND)
    private static final byte[] MINIMAL_PNG_BYTES = new byte[]{
            (byte) 0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A,
            0x00, 0x00, 0x00, 0x0D, 0x49, 0x48, 0x44, 0x52,
            0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x01,
            0x08, 0x06, 0x00, 0x00, 0x00, 0x1F, 0x15, (byte) 0xC4, (byte) 0x89,
            0x00, 0x00, 0x00, 0x0A, 0x49, 0x44, 0x41, 0x54,
            0x78, (byte) 0x9C, 0x63, 0x00, 0x01, 0x00, 0x00, 0x05, 0x00, 0x01,
            0x0D, 0x0A, 0x2D, (byte) 0xB4,
            0x00, 0x00, 0x00, 0x00, 0x49, 0x45, 0x4E, 0x44,
            (byte) 0xAE, 0x42, 0x60, (byte) 0x82
    };

    private static final Set<String> REGISTERED_EXACT_ROUTES = Set.of(
            "/api/admin/login",
            "/api/admin/logout",
            "/api/admin/session",
            "/api/admin/status",
            "/api/admin/notice",
            "/api/admin/auth-config",
            "/api/admin/maintenance",
            "/api/admin/refresh",
            "/api/admin/rate-limit/unblock",
            "/api/admin/mods",
            "/api/admin/mods/upload",
            "/api/admin/mods/download",
            "/api/admin/mods/delete",
            "/api/admin/policy",
            "/api/workbench/setup",
            "/api/workbench/setup/updater-mod",
            "/api/workbench/setup/probe-address",
            "/api/workbench/loader-versions",
            "/api/workbench/scan/preview",
            "/api/workbench/scan/commit",
            "/api/workbench/import-pack/analyze",
            "/api/workbench/import-pack/commit",
            "/api/workbench/import-pack/cancel",
            "/api/workbench/mods",
            "/api/workbench/modrinth/search",
            "/api/workbench/modrinth/install",
            "/api/workbench/optional-content",
            "/api/workbench/optional-content/items",
            "/api/workbench/optional-groups",
            "/api/workbench/configs",
            "/api/workbench/ignores",
            "/api/workbench/ignores/unignore",
            "/api/workbench/ignores/restore",
            "/api/workbench/ignores/custom",
            "/api/workbench/branding",
            "/api/workbench/branding/logo",
            "/api/workbench/branding/asset",
            "/api/workbench/launcher",
            "/api/workbench/status/test",
            "/api/workbench/publish",
            "/api/workbench/export/mrpack",
            "/api/workbench/export/mrpack/preview",
            "/api/workbench/deploy-kit/preview"
    );

    private static final List<String> REGISTERED_DYNAMIC_PREFIXES = List.of(
            "/api/workbench/mods/",
            "/api/workbench/modrinth/projects/",
            "/api/workbench/optional-content/",
            "/api/workbench/optional-groups/",
            "/api/workbench/publish/"
    );

    private final HttpClient http = HttpClient.newBuilder()
            .connectTimeout(Duration.ofSeconds(5))
            .followRedirects(HttpClient.Redirect.NEVER)
            .build();

    @Test
    void workbenchStaticAssetsStrictCspOfflineSafetyBusinessPortIsolationAndContractCheck(@TempDir Path tempDir) throws Exception {
        KeyPair keyA = Ed25519Keys.generateKeyPair();
        ServerConfig cfg = ServerConfig.builder(tempDir.resolve("data"), List.of(TrustedKey.of("k-a", keyA.getPublic())))
                .mode(ServerMode.STANDALONE)
                .bindHost("127.0.0.1")
                .port(0)
                .staticPackDir(tempDir.resolve("pack"))
                .adminUiEnabled(true)
                .adminBindHost("127.0.0.1")
                .adminBindPort(0)
                .build();

        try (HandshakeServer server = new HandshakeServer(cfg)) {
            server.start();
            URI admin = URI.create("http://127.0.0.1:" + server.adminPort());
            URI biz = URI.create("http://127.0.0.1:" + server.port());

            // 1. Verify / and /workbench.html return 200 OK, text/html, Cache-Control: no-cache, strict CSP
            String htmlBody = null;
            for (String pagePath : List.of("/", "/workbench.html")) {
                HttpResponse<String> resp = http.send(
                        HttpRequest.newBuilder(admin.resolve(pagePath)).GET().build(),
                        HttpResponse.BodyHandlers.ofString(StandardCharsets.UTF_8)
                );
                assertEquals(200, resp.statusCode(), "Expected 200 for " + pagePath);
                assertEquals("text/html; charset=utf-8", resp.headers().firstValue("Content-Type").orElse(""));
                assertEquals("no-cache", resp.headers().firstValue("Cache-Control").orElse(""));
                assertEquals("DENY", resp.headers().firstValue("X-Frame-Options").orElse(""));
                assertEquals("nosniff", resp.headers().firstValue("X-Content-Type-Options").orElse(""));
                assertTrue(resp.headers().firstValue("Access-Control-Allow-Origin").isEmpty(), "CORS must never be emitted");

                String csp = resp.headers().firstValue("Content-Security-Policy").orElse("");
                assertFalse(csp.contains("unsafe-inline"), "CSP must not relax with unsafe-inline: " + csp);
                assertFalse(csp.contains("unsafe-eval"), "CSP must not relax with unsafe-eval: " + csp);
                assertTrue(csp.contains("default-src 'none'"), csp);
                assertTrue(csp.contains("style-src 'self'"), csp);
                assertTrue(csp.contains("script-src 'self'"), csp);
                assertTrue(csp.contains("frame-ancestors 'none'"), csp);

                htmlBody = resp.body();
                // Zero inline script blocks, zero inline style tags, zero inline event handlers, zero style="..."
                assertFalse(htmlBody.contains("<style"), "workbench.html must not contain inline <style>");
                assertFalse(Pattern.compile("(?is)<script(?![^>]*\\bsrc=)[^>]*>").matcher(htmlBody).find(),
                        "workbench.html must not contain inline <script>");
                assertFalse(INLINE_HANDLER_PATTERN.matcher(htmlBody).find(),
                        "workbench.html must not contain inline event handlers");
                assertFalse(INLINE_STYLE_ATTR_PATTERN.matcher(htmlBody).find(),
                        "workbench.html must not contain inline style= attributes");
                assertFalse(EXTERNAL_URL_PATTERN.matcher(htmlBody).find(),
                        "workbench.html must be 100% offline with zero external URLs");
            }

            // 2. Verify all workbench CSS & JS assets return 200, exact Content-Type, no-cache, strict CSP & offline safety
            Set<String> discoveredApiRoutes = new LinkedHashSet<>();
            for (String route : AdminHttpHandler.workbenchAssetRoutes()) {
                HttpResponse<String> resp = http.send(
                        HttpRequest.newBuilder(admin.resolve(route)).GET().build(),
                        HttpResponse.BodyHandlers.ofString(StandardCharsets.UTF_8)
                );
                assertEquals(200, resp.statusCode(), "Expected 200 for asset " + route);
                assertEquals("no-cache", resp.headers().firstValue("Cache-Control").orElse(""));
                String expectedCt = route.endsWith(".css")
                        ? "text/css; charset=utf-8"
                        : "application/javascript; charset=utf-8";
                assertEquals(expectedCt, resp.headers().firstValue("Content-Type").orElse(""));
                String csp = resp.headers().firstValue("Content-Security-Policy").orElse("");
                assertTrue(csp.contains("default-src 'none'"), csp);
                assertFalse(csp.contains("unsafe-inline"), csp);

                String content = resp.body();
                assertFalse(content.isBlank(), "Asset must not be empty: " + route);

                if (route.endsWith(".css")) {
                    assertFalse(content.contains("@import"), "CSS must not use external @import");
                    assertFalse(EXTERNAL_URL_PATTERN.matcher(content).find(), "CSS must not reference external URLs");
                } else {
                    assertFalse(content.contains("innerHTML"), "JS must NEVER use innerHTML (XSS red line): " + route);
                    if (route.endsWith("page-publish.js")) {
                        assertFalse(EXTERNAL_URL_PATTERN.matcher(content).find(),
                                "page-publish.js must not contain hardcoded http(s) URL literals: " + route);
                    }
                    assertFalse(content.contains("setAttribute('style'") || content.contains("setAttribute(\"style\""),
                            "JS must NEVER use setAttribute('style', ...): " + route);
                    assertFalse(content.contains("card.style.setProperty") || content.contains("stage.style.setProperty"),
                            "JS must NEVER mutate DOM element inline style attributes (use setStylesheetRuleVar instead): " + route);
                    assertFalse(Pattern.compile("(?i)<script|https?://cdn\\.|https?://fonts\\.").matcher(content).find(),
                            "JS must not reference external CDN scripts/fonts: " + route);

                    Matcher m = API_ROUTE_PATTERN.matcher(content);
                    while (m.find()) {
                        discoveredApiRoutes.add(m.group(1));
                    }
                }
            }

            // 3. Static API Contract Verification: every extracted frontend route must match backend routes
            assertFalse(discoveredApiRoutes.isEmpty(), "Expected frontend JS to reference /api/workbench/* and /api/admin/* routes");
            List<String> unmatched = new ArrayList<>();
            for (String r : discoveredApiRoutes) {
                boolean ok = REGISTERED_EXACT_ROUTES.contains(r)
                        || REGISTERED_DYNAMIC_PREFIXES.stream().anyMatch(r::startsWith);
                if (!ok) {
                    unmatched.add(r);
                }
            }
            assertTrue(unmatched.isEmpty(), "Frontend JS references unregistered backend API routes: " + unmatched);

            // 4. Path traversal & unknown asset protection on admin port
            for (String badAsset : List.of(
                    "/assets/../admin/admin.html",
                    "/assets/%2e%2e/admin/admin.html",
                    "/assets/does-not-exist.js"
            )) {
                HttpResponse<String> r = http.send(
                        HttpRequest.newBuilder(URI.create("http://127.0.0.1:" + server.adminPort() + badAsset)).GET().build(),
                        HttpResponse.BodyHandlers.ofString()
                );
                assertTrue(r.statusCode() == 400 || r.statusCode() == 403 || r.statusCode() == 404,
                        "Expected 400/403/404 for " + badAsset + ", got " + r.statusCode());
            }

            // 5. Business port (8765) MUST hard-return 403 for workbench homepage, CSS/JS assets, and /api/workbench/*
            for (String forbiddenBizRoute : List.of(
                    "/",
                    "/workbench.html",
                    "/admin.html",
                    "/assets/workbench.css",
                    "/assets/app.js",
                    "/assets/page-launcher.js",
                    "/api/workbench/setup",
                    "/api/workbench/mods",
                    "/api/workbench/launcher",
                    "/api/workbench/status/test",
                    "/api/admin/session",
                    "/api/admin/status"
            )) {
                HttpResponse<String> r = http.send(
                        HttpRequest.newBuilder(biz.resolve(forbiddenBizRoute)).GET().build(),
                        HttpResponse.BodyHandlers.ofString()
                );
                assertEquals(403, r.statusCode(), "Business port MUST hard-block " + forbiddenBizRoute + " with 403");
            }

            // 6. P2-04: Cold-load session probe & favicon must not emit 401/404 console errors on admin port
            HttpResponse<String> sessionProbe = http.send(
                    HttpRequest.newBuilder(admin.resolve("/api/admin/session")).GET().build(),
                    HttpResponse.BodyHandlers.ofString(StandardCharsets.UTF_8)
            );
            assertEquals(200, sessionProbe.statusCode());
            assertTrue(sessionProbe.body().contains("\"authenticated\":false"), sessionProbe.body());

            HttpResponse<String> favResp = http.send(
                    HttpRequest.newBuilder(admin.resolve("/favicon.ico")).GET().build(),
                    HttpResponse.BodyHandlers.ofString(StandardCharsets.UTF_8)
            );
            assertEquals(204, favResp.statusCode());
        }
    }

    @Test
    void brandingAssetEndpointEnforcesAuthChineseFilenameSvgBlockAndPathContainment(@TempDir Path tempDir) throws Exception {
        KeyPair keyA = Ed25519Keys.generateKeyPair();
        ServerConfig cfg = ServerConfig.builder(tempDir.resolve("data"), List.of(TrustedKey.of("k-a", keyA.getPublic())))
                .mode(ServerMode.STANDALONE)
                .bindHost("127.0.0.1")
                .port(0)
                .staticPackDir(tempDir.resolve("pack"))
                .adminUiEnabled(true)
                .adminBindHost("127.0.0.1")
                .adminBindPort(0)
                .build();

        try (HandshakeServer server = new HandshakeServer(cfg)) {
            server.start();
            URI admin = URI.create("http://127.0.0.1:" + server.adminPort());
            String token = server.oneTimeAdminToken().orElseThrow();

            // Unauthenticated GET /api/workbench/branding/asset -> 401
            HttpResponse<String> unauth = http.send(
                    HttpRequest.newBuilder(admin.resolve("/api/workbench/branding/asset?path=branding/logo.png")).GET().build(),
                    HttpResponse.BodyHandlers.ofString()
            );
            assertEquals(401, unauth.statusCode());

            // Login
            HttpResponse<String> login = http.send(
                    HttpRequest.newBuilder(admin.resolve("/api/admin/login"))
                            .header("Content-Type", "application/json")
                            .header(AdminHttpHandler.CSRF_HEADER_NAME, AdminHttpHandler.CSRF_HEADER_VALUE)
                            .POST(HttpRequest.BodyPublishers.ofString("{\"token\":\"" + token + "\"}"))
                            .build(),
                    HttpResponse.BodyHandlers.ofString()
            );
            assertEquals(200, login.statusCode());
            String cookie = login.headers().firstValue("Set-Cookie").orElseThrow().split(";")[0];
            String csrf = ((JsonValue.JsonString) StrictJsonParser.parseObject(login.body()).get("csrf_token")).value();

            // Uploading SVG MUST be rejected (stored XSS protection)
            byte[] svgBytes = "<svg xmlns=\"http://www.w3.org/2000/svg\"><script>alert(1)</script></svg>"
                    .getBytes(StandardCharsets.UTF_8);
            HttpResponse<String> svgUp = http.send(
                    HttpRequest.newBuilder(admin.resolve("/api/workbench/branding/logo"))
                            .header("Cookie", cookie)
                            .header(AdminHttpHandler.CSRF_HEADER_NAME, AdminHttpHandler.CSRF_HEADER_VALUE)
                            .header(AdminHttpHandler.CSRF_TOKEN_HEADER_NAME, csrf)
                            .header("Content-Type", "application/octet-stream")
                            .header("X-Chiffon-Filename", "evil.svg")
                            .header("X-Chiffon-Slot", "logo")
                            .POST(HttpRequest.BodyPublishers.ofByteArray(svgBytes))
                            .build(),
                    HttpResponse.BodyHandlers.ofString()
            );
            assertEquals(400, svgUp.statusCode(), "SVG upload must be rejected: " + svgUp.body());

            // Uploading PNG with URL-encoded Chinese filename succeeds & downloads cleanly
            String chineseFilename = URLEncoder.encode("服务器图标.png", StandardCharsets.UTF_8);
            HttpResponse<String> pngUp = http.send(
                    HttpRequest.newBuilder(admin.resolve("/api/workbench/branding/logo"))
                            .header("Cookie", cookie)
                            .header(AdminHttpHandler.CSRF_HEADER_NAME, AdminHttpHandler.CSRF_HEADER_VALUE)
                            .header(AdminHttpHandler.CSRF_TOKEN_HEADER_NAME, csrf)
                            .header("Content-Type", "application/octet-stream")
                            .header("X-Chiffon-Filename", chineseFilename)
                            .header("X-Chiffon-Slot", "logo")
                            .POST(HttpRequest.BodyPublishers.ofByteArray(MINIMAL_PNG_BYTES))
                            .build(),
                    HttpResponse.BodyHandlers.ofString()
            );
            assertEquals(200, pngUp.statusCode(), pngUp.body());
            String assetRel = ((JsonValue.JsonString) StrictJsonParser.parseObject(pngUp.body()).get("asset_rel_path")).value();
            assertTrue(assetRel.startsWith("branding/"), assetRel);

            HttpResponse<byte[]> fetched = http.send(
                    HttpRequest.newBuilder(admin.resolve("/api/workbench/branding/asset?path=" + URLEncoder.encode(assetRel, StandardCharsets.UTF_8)))
                            .header("Cookie", cookie)
                            .GET()
                            .build(),
                    HttpResponse.BodyHandlers.ofByteArray()
            );
            assertEquals(200, fetched.statusCode());
            assertEquals("image/png", fetched.headers().firstValue("Content-Type").orElse(""));
            assertArrayEquals(MINIMAL_PNG_BYTES, fetched.body());

            // Traversal, non-branding path, and .svg requests on asset endpoint MUST be forbidden (403)
            for (String badPath : List.of(
                    "../workspace.json",
                    "branding/../workspace.json",
                    "mods/foo.jar",
                    "branding/evil.svg"
            )) {
                HttpResponse<String> blocked = http.send(
                        HttpRequest.newBuilder(admin.resolve("/api/workbench/branding/asset?path=" + URLEncoder.encode(badPath, StandardCharsets.UTF_8)))
                                .header("Cookie", cookie)
                                .GET()
                                .build(),
                        HttpResponse.BodyHandlers.ofString()
                );
                assertEquals(403, blocked.statusCode(), "Expected 403 for branding asset path: " + badPath);
            }
        }
    }
}
