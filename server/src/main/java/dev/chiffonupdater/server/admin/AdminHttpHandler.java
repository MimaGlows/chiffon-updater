package dev.chiffonupdater.server.admin;

import com.sun.net.httpserver.HttpExchange;
import dev.chiffonupdater.core.handshake.LiveNotice;
import dev.chiffonupdater.core.handshake.MaintenanceStatus;
import dev.chiffonupdater.core.json.JsonParseException;
import dev.chiffonupdater.core.json.JsonValue;
import dev.chiffonupdater.core.json.JsonWriter;
import dev.chiffonupdater.core.json.StrictJsonParser;
import dev.chiffonupdater.server.DownloadAuthUpdate;
import dev.chiffonupdater.server.UpstreamReleasePoller;
import dev.chiffonupdater.server.security.ClientIpResolver;
import dev.chiffonupdater.server.security.IpRateLimiter;
import dev.chiffonupdater.server.workbench.WorkbenchApiHandler;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.URLDecoder;
import java.nio.charset.StandardCharsets;
import java.security.SecureRandom;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.OffsetDateTime;
import java.time.format.DateTimeParseException;
import java.util.ArrayList;
import java.util.Base64;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;
import java.util.UUID;

/**
 * Isolated HTTP handler for the lightweight Key B ops WebUI ({@code admin.html} + {@code /api/admin/*}).
 *
 * <p>Implements all 5 mandatory public-HTTPS security defenses plus per-request CSP nonces and dynamic HSTS:
 * <ol>
 *   <li>In-memory high-entropy session cookie ({@code HttpOnly; SameSite=Strict; Path=/}; 2h idle expiry;
 *       dynamic {@code Secure} + {@code Strict-Transport-Security} ONLY when {@code trust_proxy_headers=true}
 *       &amp; trusted CIDR &amp; {@code X-Forwarded-Proto: https})</li>
 *   <li>No CORS ({@code Access-Control-Allow-Origin} never emitted) + mandatory {@code X-Chiffon-Admin: 1} CSRF header on all writes</li>
 *   <li>Dedicated per-IP admin login brute-force lockout (5 consecutive failures -&gt; 15 min 429 lockout) with trusted CIDR real-IP resolution</li>
 *   <li>Write-only secrets (never echo plaintext passcode, admin token, or CDN secrets) + strict nonce-based CSP headers</li>
 *   <li>Structured operation audit logging ({@code admin-audit.log}) with zero secret leakage</li>
 * </ol>
 */
public final class AdminHttpHandler {
    public static final String ADMIN_HTML_RESOURCE = "/dev/chiffonupdater/server/admin/admin.html";
    public static final String WORKBENCH_RESOURCE_PREFIX = "/dev/chiffonupdater/server/workbench/";
    public static final String WORKBENCH_CSP =
            "default-src 'none'; style-src 'self'; script-src 'self'; img-src 'self' data: blob:; "
                    + "font-src 'self'; connect-src 'self'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'";
    public static final String ASSET_CSP = "default-src 'none'; frame-ancestors 'none'";
    public static final String CSRF_HEADER_NAME = "X-Chiffon-Admin";
    public static final String CSRF_HEADER_VALUE = "1";
    public static final String CSRF_TOKEN_HEADER_NAME = "X-Chiffon-Csrf";
    public static final int ADMIN_LOGIN_MAX_FAILURES = 5;
    public static final Duration ADMIN_LOGIN_LOCKOUT = Duration.ofMinutes(15);
    private static final int MAX_BODY_BYTES = 64 * 1024;
    private static final long MAX_JSON_UPLOAD_BODY_BYTES = 16L * 1024 * 1024;
    private static final String CSP_NONCE_PLACEHOLDER = "__CSP_NONCE__";

    public record StaticAsset(String routePath, String resourceName, String contentType, byte[] bytes) {
    }

    private static final Map<String, String> WORKBENCH_STATIC_ROUTES = createWorkbenchStaticRoutes();

    private static Map<String, String> createWorkbenchStaticRoutes() {
        Map<String, String> routes = new LinkedHashMap<>();
        routes.put("/assets/workbench.css", "workbench.css|text/css; charset=utf-8");
        routes.put("/assets/api.js", "api.js|application/javascript; charset=utf-8");
        routes.put("/assets/wizard.js", "wizard.js|application/javascript; charset=utf-8");
        routes.put("/assets/page-content.js", "page-content.js|application/javascript; charset=utf-8");
        routes.put("/assets/page-optional.js", "page-optional.js|application/javascript; charset=utf-8");
        routes.put("/assets/page-configs.js", "page-configs.js|application/javascript; charset=utf-8");
        routes.put("/assets/page-branding.js", "page-branding.js|application/javascript; charset=utf-8");
        routes.put("/assets/page-launcher.js", "page-launcher.js|application/javascript; charset=utf-8");
        routes.put("/assets/page-publish.js", "page-publish.js|application/javascript; charset=utf-8");
        routes.put("/assets/app.js", "app.js|application/javascript; charset=utf-8");
        return java.util.Collections.unmodifiableMap(routes);
    }

    public static List<String> workbenchAssetRoutes() {
        return List.copyOf(WORKBENCH_STATIC_ROUTES.keySet());
    }

    public record KeyInfo(String keyId, String shortFingerprint) {
    }

    public record AdminStatusSnapshot(
            String version,
            String channel,
            String releaseSha256Short,
            String publishedRaw,
            List<KeyInfo> keyAKeys,
            String keyBShortFingerprint,
            String keyBFingerprint64,
            String cdnSignerType,
            Optional<LiveNotice> liveNotice,
            Optional<Instant> liveNoticeExpiresAt,
            boolean downloadAuthRequired,
            boolean passcodeConfigured,
            Map<String, String> downloadAuthHint,
            List<IpRateLimiter.RateLimitRecord> playerRateLimitedIps,
            MaintenanceStatus maintenance,
            UpstreamReleasePoller.SyncStatus upstreamStatus
    ) {
        public AdminStatusSnapshot {
            maintenance = maintenance != null ? maintenance : MaintenanceStatus.DISABLED;
            upstreamStatus = upstreamStatus != null ? upstreamStatus : UpstreamReleasePoller.SyncStatus.unconfigured();
        }
    }

    public interface OpsBridge {
        boolean verifyAdminToken(String candidateToken);

        AdminStatusSnapshot statusSnapshot() throws IOException;

        void updateLiveNotice(Optional<LiveNotice> noticeOpt, Optional<Instant> expiresAtOpt) throws IOException;

        void updateDownloadAuth(DownloadAuthUpdate update) throws IOException;

        void updateMaintenance(MaintenanceStatus maintenance) throws IOException;

        UpstreamReleasePoller.SyncStatus triggerUpstreamRefresh();

        boolean unblockPlayerIp(String ip);
    }

    private final OpsBridge bridge;
    private final ClientIpResolver ipResolver;
    private final AdminSessionManager sessionManager;
    private final IpRateLimiter adminLoginLimiter;
    private final AdminAuditLogger auditLogger;
    private final AdminContentStore contentStore;
    private final Clock clock;
    private final List<String> allowedHosts;
    private final boolean requireLoopbackPeer;
    private final WorkbenchApiHandler workbenchHandler;
    private final SecureRandom nonceRandom = new SecureRandom();
    private final String adminHtmlTemplate;
    private final byte[] workbenchHtmlBytes;
    private final Map<String, StaticAsset> workbenchAssets;

    public AdminHttpHandler(
            OpsBridge bridge,
            ClientIpResolver ipResolver,
            AdminAuditLogger auditLogger,
            AdminContentStore contentStore,
            Clock clock
    ) {
        this(bridge, ipResolver, auditLogger, contentStore, clock, List.of(), false, null);
    }

    public AdminHttpHandler(
            OpsBridge bridge,
            ClientIpResolver ipResolver,
            AdminAuditLogger auditLogger,
            AdminContentStore contentStore,
            Clock clock,
            List<String> allowedHosts
    ) {
        this(bridge, ipResolver, auditLogger, contentStore, clock, allowedHosts, false, null);
    }

    public AdminHttpHandler(
            OpsBridge bridge,
            ClientIpResolver ipResolver,
            AdminAuditLogger auditLogger,
            AdminContentStore contentStore,
            Clock clock,
            List<String> allowedHosts,
            boolean requireLoopbackPeer
    ) {
        this(bridge, ipResolver, auditLogger, contentStore, clock, allowedHosts, requireLoopbackPeer, null);
    }

    public AdminHttpHandler(
            OpsBridge bridge,
            ClientIpResolver ipResolver,
            AdminAuditLogger auditLogger,
            AdminContentStore contentStore,
            Clock clock,
            List<String> allowedHosts,
            boolean requireLoopbackPeer,
            WorkbenchApiHandler workbenchHandler
    ) {
        this.bridge = Objects.requireNonNull(bridge, "bridge");
        this.ipResolver = Objects.requireNonNull(ipResolver, "ipResolver");
        this.auditLogger = Objects.requireNonNull(auditLogger, "auditLogger");
        this.contentStore = Objects.requireNonNull(contentStore, "contentStore");
        this.clock = Objects.requireNonNull(clock, "clock");
        this.allowedHosts = allowedHosts != null
                ? allowedHosts.stream().filter(Objects::nonNull).map(h -> h.trim().toLowerCase(Locale.ROOT)).filter(h -> !h.isEmpty()).toList()
                : List.of();
        this.requireLoopbackPeer = requireLoopbackPeer;
        this.workbenchHandler = workbenchHandler;
        this.sessionManager = new AdminSessionManager(this.clock);
        this.adminLoginLimiter = new IpRateLimiter(
                60,
                ADMIN_LOGIN_MAX_FAILURES,
                ADMIN_LOGIN_LOCKOUT,
                this.clock,
                "admin_login"
        );
        this.adminHtmlTemplate = loadAdminHtmlResource();
        this.workbenchHtmlBytes = loadEmbeddedResourceBytes(WORKBENCH_RESOURCE_PREFIX + "workbench.html");
        this.workbenchAssets = loadWorkbenchAssets();
    }

    public void clearSessions() {
        sessionManager.clearAll();
        if (workbenchHandler != null) {
            workbenchHandler.close();
        }
    }

    public void handle(HttpExchange exchange) throws IOException {
        try {
            applySecurityHeaders(exchange);
            if (requireLoopbackPeer && !isDirectLoopbackPeer(exchange)) {
                sendError(exchange, 403, "loopback_only", "Admin interface is strictly restricted to loopback connections");
                return;
            }
            if (!verifyHostHeaderAgainstDnsRebinding(exchange)) {
                return;
            }
            String path = exchange.getRequestURI().getRawPath();
            String method = exchange.getRequestMethod();
            String clientIp = ipResolver.resolve(exchange);

            if (path == null) {
                sendError(exchange, 404, "not_found", "Not found");
                return;
            }

            if (path.startsWith("/api/workbench/")) {
                if (workbenchHandler == null) {
                    sendError(exchange, 404, "not_found", "Workbench API is not configured");
                    return;
                }
                boolean isWrite = !"GET".equalsIgnoreCase(method) && !"HEAD".equalsIgnoreCase(method);
                if (!authorizeWorkbenchRequest(exchange, isWrite)) {
                    return;
                }
                workbenchHandler.handle(exchange, path, method, clientIp);
                return;
            }

            if (path.startsWith("/assets/")) {
                if (path.contains("..") || path.contains("\\") || path.toLowerCase(Locale.ROOT).contains("%2e")
                        || path.toLowerCase(Locale.ROOT).contains("%2f") || path.toLowerCase(Locale.ROOT).contains("%5c")) {
                    sendError(exchange, 400, "invalid_asset_path", "Path traversal is forbidden");
                    return;
                }
                if (!"GET".equalsIgnoreCase(method) && !"HEAD".equalsIgnoreCase(method)) {
                    sendMethodNotAllowed(exchange, "GET, HEAD");
                    return;
                }
                StaticAsset asset = workbenchAssets.get(path);
                if (asset == null) {
                    sendError(exchange, 404, "not_found", "Static asset not found");
                    return;
                }
                sendStaticAsset(exchange, asset, "HEAD".equalsIgnoreCase(method));
                return;
            }

            switch (path) {
                case "/", "/workbench.html" -> {
                    if (!"GET".equalsIgnoreCase(method) && !"HEAD".equalsIgnoreCase(method)) {
                        sendMethodNotAllowed(exchange, "GET, HEAD");
                        return;
                    }
                    sendWorkbenchHtml(exchange, "HEAD".equalsIgnoreCase(method));
                }
                case "/favicon.ico" -> {
                    if (!"GET".equalsIgnoreCase(method) && !"HEAD".equalsIgnoreCase(method)) {
                        sendMethodNotAllowed(exchange, "GET, HEAD");
                        return;
                    }
                    exchange.getResponseHeaders().set("Cache-Control", "public, max-age=86400");
                    exchange.sendResponseHeaders(204, -1);
                }
                case "/admin.html" -> {
                    if (!"GET".equalsIgnoreCase(method)) {
                        sendMethodNotAllowed(exchange, "GET");
                        return;
                    }
                    sendAdminHtml(exchange);
                }
                case "/api/admin/session" -> {
                    if (!"GET".equalsIgnoreCase(method)) {
                        sendMethodNotAllowed(exchange, "GET");
                        return;
                    }
                    handleSessionProbe(exchange);
                }
                case "/api/admin/login" -> {
                    if (!"POST".equalsIgnoreCase(method)) {
                        sendMethodNotAllowed(exchange, "POST");
                        return;
                    }
                    if (!verifyCsrfHeader(exchange)) {
                        return;
                    }
                    handleLogin(exchange, clientIp);
                }
                case "/api/admin/logout" -> {
                    if (!"POST".equalsIgnoreCase(method)) {
                        sendMethodNotAllowed(exchange, "POST");
                        return;
                    }
                    if (!verifyCsrfHeader(exchange)) {
                        return;
                    }
                    handleLogout(exchange, clientIp);
                }
                case "/api/admin/status" -> {
                    if (!"GET".equalsIgnoreCase(method)) {
                        sendMethodNotAllowed(exchange, "GET");
                        return;
                    }
                    if (!requireAuthenticatedSession(exchange)) {
                        return;
                    }
                    handleStatus(exchange);
                }
                case "/api/admin/notice" -> {
                    if (!"POST".equalsIgnoreCase(method)) {
                        sendMethodNotAllowed(exchange, "POST");
                        return;
                    }
                    if (!verifyCsrfHeader(exchange) || !requireAuthenticatedSession(exchange)) {
                        return;
                    }
                    handleNotice(exchange, clientIp);
                }
                case "/api/admin/auth-config" -> {
                    if (!"POST".equalsIgnoreCase(method)) {
                        sendMethodNotAllowed(exchange, "POST");
                        return;
                    }
                    if (!verifyCsrfHeader(exchange) || !requireAuthenticatedSession(exchange)) {
                        return;
                    }
                    handleAuthConfig(exchange, clientIp);
                }
                case "/api/admin/maintenance" -> {
                    if (!"POST".equalsIgnoreCase(method)) {
                        sendMethodNotAllowed(exchange, "POST");
                        return;
                    }
                    if (!verifyCsrfHeader(exchange) || !requireAuthenticatedSession(exchange)) {
                        return;
                    }
                    handleMaintenance(exchange, clientIp);
                }
                case "/api/admin/refresh" -> {
                    if (!"POST".equalsIgnoreCase(method)) {
                        sendMethodNotAllowed(exchange, "POST");
                        return;
                    }
                    if (!verifyCsrfHeader(exchange) || !requireAuthenticatedSession(exchange)) {
                        return;
                    }
                    handleUpstreamRefresh(exchange, clientIp);
                }
                case "/api/admin/rate-limit/unblock" -> {
                    if (!"POST".equalsIgnoreCase(method)) {
                        sendMethodNotAllowed(exchange, "POST");
                        return;
                    }
                    if (!verifyCsrfHeader(exchange) || !requireAuthenticatedSession(exchange)) {
                        return;
                    }
                    handleUnblock(exchange, clientIp);
                }
                // ==================== Mod Staging Management ====================
                case "/api/admin/mods" -> {
                    if (!"GET".equalsIgnoreCase(method)) {
                        sendMethodNotAllowed(exchange, "GET");
                        return;
                    }
                    if (!requireAuthenticatedSession(exchange)) {
                        return;
                    }
                    handleListMods(exchange);
                }
                case "/api/admin/mods/upload" -> {
                    if (!"POST".equalsIgnoreCase(method)) {
                        sendMethodNotAllowed(exchange, "POST");
                        return;
                    }
                    if (!verifyCsrfHeader(exchange) || !requireAuthenticatedSession(exchange)) {
                        return;
                    }
                    handleUploadMod(exchange, clientIp);
                }
                case "/api/admin/mods/download" -> {
                    if (!"GET".equalsIgnoreCase(method)) {
                        sendMethodNotAllowed(exchange, "GET");
                        return;
                    }
                    if (!requireAuthenticatedSession(exchange)) {
                        return;
                    }
                    handleDownloadMod(exchange);
                }
                case "/api/admin/mods/delete" -> {
                    if (!"POST".equalsIgnoreCase(method)) {
                        sendMethodNotAllowed(exchange, "POST");
                        return;
                    }
                    if (!verifyCsrfHeader(exchange) || !requireAuthenticatedSession(exchange)) {
                        return;
                    }
                    handleDeleteMod(exchange, clientIp);
                }
                // ==================== Terms of Use & Privacy Policy ====================
                case "/api/admin/policy" -> {
                    if ("GET".equalsIgnoreCase(method)) {
                        if (!requireAuthenticatedSession(exchange)) {
                            return;
                        }
                        handleGetPolicy(exchange);
                    } else if ("POST".equalsIgnoreCase(method)) {
                        if (!verifyCsrfHeader(exchange) || !requireAuthenticatedSession(exchange)) {
                            return;
                        }
                        handleSavePolicy(exchange, clientIp);
                    } else {
                        sendMethodNotAllowed(exchange, "GET, POST");
                    }
                }
                default -> sendError(exchange, 404, "not_found", "Admin route not found");
            }
        } catch (PayloadTooLargeException ptl) {
            sendError(exchange, 413, "payload_too_large", ptl.getMessage());
        } catch (IllegalArgumentException iae) {
            sendError(exchange, 400, "bad_request", iae.getMessage() != null ? iae.getMessage() : "Bad request");
        } catch (Exception e) {
            sendError(exchange, 500, "internal_error", "Internal server error");
        } finally {
            exchange.close();
        }
    }

    private void handleLogin(HttpExchange exchange, String clientIp) throws IOException {
        int lockoutRem = adminLoginLimiter.authLockoutRemainingSeconds(clientIp);
        if (lockoutRem > 0) {
            exchange.getResponseHeaders().set("Retry-After", Integer.toString(lockoutRem));
            auditLogger.record(clientIp, "ADMIN_LOGIN", "RATE_LIMITED_429", "retry_after=" + lockoutRem + "s");
            sendErrorJson(exchange, 429, "rate_limited", "Too many failed admin login attempts",
                    Map.of("retry_after_seconds", JsonValue.JsonNumber.of(lockoutRem)));
            return;
        }

        JsonValue.JsonObject root = readJsonObjectBody(exchange, MAX_BODY_BYTES);
        if (root == null) {
            return;
        }
        String token = optString(root, "token");
        if (token == null || !bridge.verifyAdminToken(token)) {
            IpRateLimiter.AuthFailureResult fail = adminLoginLimiter.recordAuthFailure(clientIp);
            if (fail.lockedOut()) {
                exchange.getResponseHeaders().set("Retry-After", Integer.toString(fail.retryAfterSeconds()));
                auditLogger.record(clientIp, "ADMIN_LOGIN", "LOCKED_429", "retry_after=" + fail.retryAfterSeconds() + "s");
                sendErrorJson(exchange, 429, "rate_limited", "Too many failed admin login attempts",
                        Map.of("retry_after_seconds", JsonValue.JsonNumber.of(fail.retryAfterSeconds())));
            } else {
                auditLogger.record(clientIp, "ADMIN_LOGIN", "FAILED", "remaining=" + fail.remainingAttempts());
                sendErrorJson(exchange, 401, "invalid_token", "Invalid admin token",
                        Map.of("remaining_attempts", JsonValue.JsonNumber.of(fail.remainingAttempts())));
            }
            return;
        }

        adminLoginLimiter.resetAuthFailures(clientIp);
        String sessionId = sessionManager.createSession(clientIp);
        boolean secureCookie = ipResolver.isHttpsViaTrustedProxy(exchange);
        String cookie = AdminSessionManager.SESSION_COOKIE_NAME + "=" + sessionId
                + "; HttpOnly; SameSite=Strict; Path=/; Max-Age=" + sessionManager.idleTimeout().toSeconds()
                + (secureCookie ? "; Secure" : "");
        exchange.getResponseHeaders().add("Set-Cookie", cookie);
        auditLogger.record(clientIp, "ADMIN_LOGIN", "SUCCESS", "secure_cookie=" + secureCookie);

        Map<String, JsonValue> resp = new LinkedHashMap<>();
        resp.put("status", new JsonValue.JsonString("authenticated"));
        String csrfToken = sessionManager.getCsrfToken(sessionId);
        if (csrfToken != null) {
            resp.put("csrf_token", new JsonValue.JsonString(csrfToken));
        }
        sendJson(exchange, 200, new JsonValue.JsonObject(resp));
    }

    private void handleLogout(HttpExchange exchange, String clientIp) throws IOException {
        String sid = extractSessionCookie(exchange);
        if (sid != null) {
            sessionManager.invalidate(sid);
        }
        boolean secureCookie = ipResolver.isHttpsViaTrustedProxy(exchange);
        String clearCookie = AdminSessionManager.SESSION_COOKIE_NAME + "=; HttpOnly; SameSite=Strict; Path=/; Max-Age=0"
                + (secureCookie ? "; Secure" : "");
        exchange.getResponseHeaders().add("Set-Cookie", clearCookie);
        auditLogger.record(clientIp, "ADMIN_LOGOUT", "SUCCESS", "");

        Map<String, JsonValue> resp = new LinkedHashMap<>();
        resp.put("status", new JsonValue.JsonString("logged_out"));
        sendJson(exchange, 200, new JsonValue.JsonObject(resp));
    }

    private void handleSessionProbe(HttpExchange exchange) throws IOException {
        String sid = extractSessionCookie(exchange);
        boolean authenticated = sessionManager.validateAndTouch(sid);
        Map<String, JsonValue> resp = new LinkedHashMap<>();
        resp.put("authenticated", new JsonValue.JsonBoolean(authenticated));
        sendJson(exchange, 200, new JsonValue.JsonObject(resp));
    }

    private void handleStatus(HttpExchange exchange) throws IOException {
        AdminStatusSnapshot snap = bridge.statusSnapshot();
        Map<String, JsonValue> root = new LinkedHashMap<>();
        root.put("version", nullableString(snap.version()));
        root.put("channel", nullableString(snap.channel()));
        root.put("release_sha256_16", nullableString(snap.releaseSha256Short()));
        root.put("published", nullableString(snap.publishedRaw()));
        root.put("key_b_fingerprint_16", new JsonValue.JsonString(snap.keyBShortFingerprint()));
        root.put("key_b_fingerprint_64", new JsonValue.JsonString(snap.keyBFingerprint64()));
        root.put("cdn_signer_type", new JsonValue.JsonString(snap.cdnSignerType()));

        List<JsonValue> keyAArr = new ArrayList<>();
        for (KeyInfo ki : snap.keyAKeys()) {
            Map<String, JsonValue> ko = new LinkedHashMap<>();
            ko.put("key_id", new JsonValue.JsonString(ki.keyId()));
            ko.put("fingerprint_16", new JsonValue.JsonString(ki.shortFingerprint()));
            keyAArr.add(new JsonValue.JsonObject(ko));
        }
        root.put("key_a_keys", new JsonValue.JsonArray(keyAArr));

        root.put("live_notice", snap.liveNotice()
                .map(n -> (JsonValue) n.toJson())
                .orElse(JsonValue.JsonNull.INSTANCE));
        root.put("live_notice_expires_at", snap.liveNoticeExpiresAt()
                .map(exp -> (JsonValue) new JsonValue.JsonString(exp.toString()))
                .orElse(JsonValue.JsonNull.INSTANCE));

        // Write-only secret discipline: NEVER emit plaintext passcode, passcode hash, or CDN secrets!
        Map<String, JsonValue> authObj = new LinkedHashMap<>();
        authObj.put("required", new JsonValue.JsonBoolean(snap.downloadAuthRequired()));
        authObj.put("passcode_configured", new JsonValue.JsonBoolean(snap.passcodeConfigured()));
        Map<String, JsonValue> hintObj = new LinkedHashMap<>();
        for (Map.Entry<String, String> e : snap.downloadAuthHint().entrySet()) {
            hintObj.put(e.getKey(), new JsonValue.JsonString(e.getValue()));
        }
        authObj.put("hint", new JsonValue.JsonObject(hintObj));
        root.put("download_auth", new JsonValue.JsonObject(authObj));
        root.put("maintenance", snap.maintenance().toJson());
        root.put("upstream", buildUpstreamStatusJson(snap.upstreamStatus()));

        // Merge player + admin 429 rate-limited IP lists
        List<IpRateLimiter.RateLimitRecord> mergedLimits = new ArrayList<>(snap.playerRateLimitedIps());
        mergedLimits.addAll(adminLoginLimiter.listRateLimitedIps());
        List<JsonValue> rlArr = new ArrayList<>(mergedLimits.size());
        for (IpRateLimiter.RateLimitRecord rec : mergedLimits) {
            Map<String, JsonValue> item = new LinkedHashMap<>();
            item.put("ip", new JsonValue.JsonString(rec.ip()));
            item.put("scope", new JsonValue.JsonString(rec.scope()));
            item.put("last_triggered_at", new JsonValue.JsonString(rec.lastTriggeredAt().toString()));
            item.put("remaining_seconds", JsonValue.JsonNumber.of(rec.remainingSeconds()));
            item.put("currently_blocked", new JsonValue.JsonBoolean(rec.currentlyBlocked()));
            rlArr.add(new JsonValue.JsonObject(item));
        }
        root.put("rate_limited_ips", new JsonValue.JsonArray(rlArr));

        // Content module summary counts (safe non-secret metadata)
        Map<String, JsonValue> contentSummary = new LinkedHashMap<>();
        contentSummary.put("staged_mods_count", JsonValue.JsonNumber.of(contentStore.listMods().size()));
        Optional<AdminContentStore.PolicyDocument> pol = contentStore.getPolicy();
        contentSummary.put("policy_configured", new JsonValue.JsonBoolean(pol.isPresent()));
        contentSummary.put("policy_public", new JsonValue.JsonBoolean(pol.map(p -> p.input().publicEnabled()).orElse(false)));
        root.put("content_summary", new JsonValue.JsonObject(contentSummary));

        String sid = extractSessionCookie(exchange);
        String csrfToken = sessionManager.getCsrfToken(sid);
        if (csrfToken != null) {
            root.put("csrf_token", new JsonValue.JsonString(csrfToken));
        }

        sendJson(exchange, 200, new JsonValue.JsonObject(root));
    }

    private void handleNotice(HttpExchange exchange, String clientIp) throws IOException {
        JsonValue.JsonObject root = readJsonObjectBody(exchange, MAX_BODY_BYTES);
        if (root == null) {
            return;
        }
        String action = optString(root, "action");
        if ("clear".equalsIgnoreCase(action)) {
            bridge.updateLiveNotice(Optional.empty(), Optional.empty());
            auditLogger.record(clientIp, "NOTICE_CLEAR", "SUCCESS", "");
            sendJson(exchange, 200, new JsonValue.JsonObject(Map.of("status", new JsonValue.JsonString("cleared"))));
            return;
        }

        Map<String, String> title = parseStringMap(root.get("title"), "title");
        Map<String, String> body = parseStringMap(root.get("body"), "body");
        if (body.isEmpty()) {
            sendError(exchange, 400, "invalid_notice", "'body' must contain at least one localized entry (zh_cn or en_us)");
            return;
        }
        String id = optString(root, "id");
        if (id == null) {
            id = "notice-" + UUID.randomUUID().toString().substring(0, 8);
        }
        OffsetDateTime nowOdt = OffsetDateTime.now(clock);
        String publishedRaw = nowOdt.toString();

        Optional<Instant> expiresAt = Optional.empty();
        String expiresAtRaw = optString(root, "expires_at");
        if (expiresAtRaw != null) {
            try {
                Instant parsedExp = OffsetDateTime.parse(expiresAtRaw).toInstant();
                if (!parsedExp.isAfter(clock.instant())) {
                    sendError(exchange, 400, "invalid_expiry", "'expires_at' must be in the future");
                    return;
                }
                expiresAt = Optional.of(parsedExp);
            } catch (DateTimeParseException e) {
                sendError(exchange, 400, "invalid_expiry", "Invalid ISO-8601 'expires_at'");
                return;
            }
        } else if (root.get("ttl_seconds") instanceof JsonValue.JsonNumber num && num.isInteger()) {
            long ttlSec = num.asLongExact();
            if (ttlSec < 0) {
                sendError(exchange, 400, "invalid_expiry", "'ttl_seconds' must be >= 0");
                return;
            }
            if (ttlSec > 0) {
                expiresAt = Optional.of(clock.instant().plusSeconds(ttlSec));
            }
        }

        LiveNotice notice = new LiveNotice(id, publishedRaw, nowOdt, title, body);
        bridge.updateLiveNotice(Optional.of(notice), expiresAt);
        auditLogger.record(clientIp, "NOTICE_UPDATE", "SUCCESS",
                "id=" + id + " locales=" + body.keySet()
                        + (expiresAt.isPresent() ? " expires_at=" + expiresAt.get() : " expires_at=never"));

        Map<String, JsonValue> resp = new LinkedHashMap<>();
        resp.put("status", new JsonValue.JsonString("updated"));
        resp.put("id", new JsonValue.JsonString(id));
        expiresAt.ifPresent(exp -> resp.put("expires_at", new JsonValue.JsonString(exp.toString())));
        sendJson(exchange, 200, new JsonValue.JsonObject(resp));
    }

    private void handleAuthConfig(HttpExchange exchange, String clientIp) throws IOException {
        JsonValue.JsonObject root = readJsonObjectBody(exchange, MAX_BODY_BYTES);
        if (root == null) {
            return;
        }
        JsonValue reqVal = root.get("required");
        if (!(reqVal instanceof JsonValue.JsonBoolean reqBool)) {
            sendError(exchange, 400, "invalid_auth_config", "'required' boolean field is required");
            return;
        }
        String newPasscode = optString(root, "passcode");
        Map<String, String> hint = parseStringMap(root.get("hint"), "hint");
        bridge.updateDownloadAuth(new DownloadAuthUpdate(reqBool.value(), newPasscode, hint));
        // Audit log records ONLY boolean flags — NEVER logs plaintext passcode!
        auditLogger.record(clientIp, "AUTH_CONFIG_UPDATE", "SUCCESS",
                "required=" + reqBool.value() + " passcode_rotated=" + (newPasscode != null && !newPasscode.isEmpty())
                        + " hint_locales=" + hint.keySet());

        Map<String, JsonValue> resp = new LinkedHashMap<>();
        resp.put("status", new JsonValue.JsonString("updated"));
        resp.put("required", new JsonValue.JsonBoolean(reqBool.value()));
        sendJson(exchange, 200, new JsonValue.JsonObject(resp));
    }

    private void handleMaintenance(HttpExchange exchange, String clientIp) throws IOException {
        JsonValue.JsonObject root = readJsonObjectBody(exchange, MAX_BODY_BYTES);
        if (root == null) {
            return;
        }
        JsonValue enabledVal = root.get("enabled");
        if (!(enabledVal instanceof JsonValue.JsonBoolean enabledBool)) {
            sendError(exchange, 400, "invalid_maintenance", "'enabled' boolean field is required");
            return;
        }
        Map<String, String> message = parseStringMap(root.get("message"), "message");
        String eta = optString(root, "eta");
        MaintenanceStatus next = MaintenanceStatus.of(enabledBool.value(), message, eta);
        bridge.updateMaintenance(next);
        auditLogger.record(clientIp, "MAINTENANCE_UPDATE", "SUCCESS",
                "enabled=" + next.enabled()
                        + " locales=" + next.message().keySet()
                        + " eta=" + next.eta().orElse("none"));

        Map<String, JsonValue> resp = new LinkedHashMap<>();
        resp.put("status", new JsonValue.JsonString("updated"));
        resp.put("maintenance", next.toJson());
        sendJson(exchange, 200, new JsonValue.JsonObject(resp));
    }

    private void handleUpstreamRefresh(HttpExchange exchange, String clientIp) throws IOException {
        // Consume any optional empty/JSON request body safely within limit
        readBoundedRawBody(exchange, MAX_BODY_BYTES, "64 KB");
        UpstreamReleasePoller.SyncStatus syncStatus;
        try {
            syncStatus = bridge.triggerUpstreamRefresh();
        } catch (UpstreamReleasePoller.RefreshThrottledException rte) {
            int retryAfter = Math.max(1, rte.retryAfterSeconds());
            exchange.getResponseHeaders().set("Retry-After", Integer.toString(retryAfter));
            auditLogger.record(clientIp, "UPSTREAM_REFRESH", "THROTTLED_429",
                    "in_progress=" + rte.inProgress() + " retry_after=" + retryAfter + "s");
            sendErrorJson(exchange, 429, "refresh_throttled", rte.getMessage(),
                    Map.of("retry_after_seconds", JsonValue.JsonNumber.of(retryAfter)));
            return;
        } catch (IllegalStateException ise) {
            auditLogger.record(clientIp, "UPSTREAM_REFRESH", "UNCONFIGURED", ise.getMessage());
            sendError(exchange, 400, "upstream_not_configured", ise.getMessage());
            return;
        }
        auditLogger.record(clientIp, "UPSTREAM_REFRESH",
                "error".equals(syncStatus.lastResult()) ? "FAILED" : "SUCCESS",
                "result=" + syncStatus.lastResult()
                        + " version=" + (syncStatus.syncedVersion() != null ? syncStatus.syncedVersion() : "none"));

        Map<String, JsonValue> resp = new LinkedHashMap<>();
        resp.put("status", new JsonValue.JsonString(syncStatus.lastResult()));
        resp.put("upstream", buildUpstreamStatusJson(syncStatus));
        int httpStatus = "error".equals(syncStatus.lastResult()) ? 502 : 200;
        sendJson(exchange, httpStatus, new JsonValue.JsonObject(resp));
    }

    private static JsonValue.JsonObject buildUpstreamStatusJson(UpstreamReleasePoller.SyncStatus st) {
        Map<String, JsonValue> obj = new LinkedHashMap<>();
        obj.put("configured", new JsonValue.JsonBoolean(st.configured()));
        obj.put("release_url", nullableString(st.releaseUrl()));
        obj.put("poll_interval_seconds", JsonValue.JsonNumber.of(st.pollIntervalSeconds()));
        obj.put("synced_version", nullableString(st.syncedVersion()));
        obj.put("last_sync_at", st.lastSyncAt() != null
                ? new JsonValue.JsonString(st.lastSyncAt().toString())
                : JsonValue.JsonNull.INSTANCE);
        obj.put("last_result", nullableString(st.lastResult()));
        obj.put("last_message", nullableString(st.lastMessage()));
        obj.put("etag", nullableString(st.etag()));
        return new JsonValue.JsonObject(obj);
    }

    private void handleUnblock(HttpExchange exchange, String clientIp) throws IOException {
        JsonValue.JsonObject root = readJsonObjectBody(exchange, MAX_BODY_BYTES);
        if (root == null) {
            return;
        }
        String targetIp = optString(root, "ip");
        if (targetIp == null) {
            sendError(exchange, 400, "invalid_ip", "'ip' string field is required");
            return;
        }
        boolean playerCleared = bridge.unblockPlayerIp(targetIp);
        boolean adminCleared = adminLoginLimiter.unblockIp(targetIp);
        auditLogger.record(clientIp, "RATE_LIMIT_UNBLOCK", "SUCCESS",
                "target_ip=" + targetIp + " cleared=" + (playerCleared || adminCleared));

        Map<String, JsonValue> resp = new LinkedHashMap<>();
        resp.put("status", new JsonValue.JsonString("unblocked"));
        resp.put("ip", new JsonValue.JsonString(targetIp));
        resp.put("cleared", new JsonValue.JsonBoolean(playerCleared || adminCleared));
        sendJson(exchange, 200, new JsonValue.JsonObject(resp));
    }

    // ==================== Mod Staging Handlers ====================

    private void handleListMods(HttpExchange exchange) throws IOException {
        List<AdminContentStore.StagedModRecord> mods = contentStore.listMods();
        List<JsonValue> arr = new ArrayList<>(mods.size());
        for (AdminContentStore.StagedModRecord m : mods) {
            arr.add(m.toJson());
        }
        Map<String, JsonValue> root = new LinkedHashMap<>();
        root.put("mods", new JsonValue.JsonArray(arr));
        root.put("max_upload_bytes", JsonValue.JsonNumber.of(AdminContentStore.MAX_MOD_UPLOAD_BYTES));
        sendJson(exchange, 200, new JsonValue.JsonObject(root));
    }

    private void handleUploadMod(HttpExchange exchange, String clientIp) throws IOException {
        String contentType = exchange.getRequestHeaders().getFirst("Content-Type");
        String filename;
        String target;
        String note;
        byte[] content;

        if (contentType != null && contentType.toLowerCase(Locale.ROOT).startsWith("application/json")) {
            JsonValue.JsonObject obj = readJsonObjectBody(exchange, MAX_JSON_UPLOAD_BODY_BYTES);
            if (obj == null) {
                return;
            }
            filename = optString(obj, "filename");
            target = optString(obj, "target");
            note = optString(obj, "note");
            String b64 = optString(obj, "content_base64");
            if (b64 == null) {
                sendError(exchange, 400, "missing_content", "'content_base64' is required for JSON upload");
                return;
            }
            try {
                content = Base64.getDecoder().decode(b64);
            } catch (IllegalArgumentException e) {
                sendError(exchange, 400, "invalid_base64", "Invalid Base64 content");
                return;
            }
        } else {
            Map<String, String> query = parseQueryParams(exchange.getRequestURI().getRawQuery());
            filename = firstNonBlank(decodeHeaderValue(exchange.getRequestHeaders().getFirst("X-Chiffon-Filename")), query.get("filename"));
            target = firstNonBlank(decodeHeaderValue(exchange.getRequestHeaders().getFirst("X-Chiffon-Target")), query.get("target"));
            note = firstNonBlank(decodeHeaderValue(exchange.getRequestHeaders().getFirst("X-Chiffon-Note")), query.get("note"));
            content = readBoundedRawBody(exchange, AdminContentStore.MAX_MOD_UPLOAD_BYTES, "64 MB");
        }

        AdminContentStore.StagedModRecord rec = contentStore.uploadMod(filename, target, note, content);
        auditLogger.record(clientIp, "MOD_UPLOAD", "SUCCESS",
                "id=" + rec.id() + " file=" + rec.filename() + " target=" + rec.target()
                        + " bytes=" + rec.sizeBytes() + " sha16=" + rec.sha256().substring(0, 16));

        Map<String, JsonValue> resp = new LinkedHashMap<>();
        resp.put("status", new JsonValue.JsonString("uploaded"));
        resp.put("mod", rec.toJson());
        sendJson(exchange, 200, new JsonValue.JsonObject(resp));
    }

    private void handleDownloadMod(HttpExchange exchange) throws IOException {
        Map<String, String> query = parseQueryParams(exchange.getRequestURI().getRawQuery());
        String id = query.get("id");
        Optional<AdminContentStore.DownloadedAsset> opt = contentStore.loadModAsset(id);
        if (opt.isEmpty()) {
            sendError(exchange, 404, "not_found", "Staged mod not found");
            return;
        }
        AdminContentStore.DownloadedAsset asset = opt.get();
        exchange.getResponseHeaders().set("Content-Type", asset.contentType());
        exchange.getResponseHeaders().set("Content-Disposition",
                "attachment; filename=\"" + sanitizeHeaderFilename(asset.filename()) + "\"");
        exchange.sendResponseHeaders(200, asset.bytes().length);
        try (OutputStream out = exchange.getResponseBody()) {
            out.write(asset.bytes());
        }
    }

    private void handleDeleteMod(HttpExchange exchange, String clientIp) throws IOException {
        JsonValue.JsonObject obj = readJsonObjectBody(exchange, MAX_BODY_BYTES);
        if (obj == null) {
            return;
        }
        String id = optString(obj, "id");
        Optional<AdminContentStore.StagedModRecord> removed = contentStore.deleteMod(id);
        if (removed.isEmpty()) {
            sendError(exchange, 404, "not_found", "Staged mod not found");
            return;
        }
        auditLogger.record(clientIp, "MOD_DELETE", "SUCCESS",
                "id=" + removed.get().id() + " file=" + removed.get().filename());
        sendJson(exchange, 200, new JsonValue.JsonObject(Map.of(
                "status", new JsonValue.JsonString("deleted"),
                "id", new JsonValue.JsonString(removed.get().id())
        )));
    }

    // ==================== Policy & Privacy Handlers ====================

    private void handleGetPolicy(HttpExchange exchange) throws IOException {
        Optional<AdminContentStore.PolicyDocument> opt = contentStore.getPolicy();
        if (opt.isEmpty()) {
            Map<String, JsonValue> empty = new LinkedHashMap<>();
            empty.put("configured", new JsonValue.JsonBoolean(false));
            empty.put("public_enabled", new JsonValue.JsonBoolean(false));
            sendJson(exchange, 200, new JsonValue.JsonObject(empty));
            return;
        }
        sendJson(exchange, 200, opt.get().toAdminJson());
    }

    private void handleSavePolicy(HttpExchange exchange, String clientIp) throws IOException {
        JsonValue.JsonObject root = readJsonObjectBody(exchange, 128L * 1024L);
        if (root == null) {
            return;
        }
        String action = optString(root, "action");
        if ("clear".equalsIgnoreCase(action)) {
            contentStore.clearPolicy();
            auditLogger.record(clientIp, "POLICY_CLEAR", "SUCCESS", "");
            sendJson(exchange, 200, new JsonValue.JsonObject(Map.of("status", new JsonValue.JsonString("cleared"))));
            return;
        }

        AdminContentStore.PolicyInput input = new AdminContentStore.PolicyInput(
                optString(root, "pack_name"),
                optString(root, "operator_name"),
                optString(root, "contact"),
                optString(root, "effective_date"),
                optBoolean(root, "collects_ip_rate_limit", true),
                optBoolean(root, "uses_third_party_cdn", true),
                optBoolean(root, "collects_crash_diagnostics", false),
                optStringRaw(root, "custom_terms_zh"),
                optStringRaw(root, "custom_terms_en"),
                optStringRaw(root, "custom_privacy_zh"),
                optStringRaw(root, "custom_privacy_en"),
                optBoolean(root, "public_enabled", false)
        );
        Map<String, String> termsOverrides = parseStringMap(root.get("terms"), "terms");
        Map<String, String> privacyOverrides = parseStringMap(root.get("privacy"), "privacy");
        AdminContentStore.PolicyDocument doc = contentStore.generateAndSavePolicy(input, termsOverrides, privacyOverrides);
        auditLogger.record(clientIp, "POLICY_UPDATE", "SUCCESS",
                "pack=" + doc.input().packName() + " public_enabled=" + doc.input().publicEnabled());

        Map<String, JsonValue> resp = new LinkedHashMap<>(doc.toAdminJson().members());
        resp.put("status", new JsonValue.JsonString("updated"));
        sendJson(exchange, 200, new JsonValue.JsonObject(resp));
    }

    // ==================== Security & HTTP Helpers ====================

    private static boolean isDirectLoopbackPeer(HttpExchange exchange) {
        java.net.InetSocketAddress remote = exchange.getRemoteAddress();
        return remote != null && remote.getAddress() != null && remote.getAddress().isLoopbackAddress();
    }

    private boolean verifyHostHeaderAgainstDnsRebinding(HttpExchange exchange) throws IOException {
        String hostHeader = exchange.getRequestHeaders().getFirst("Host");
        if (hostHeader == null || hostHeader.isBlank()) {
            return true;
        }
        String normalizedHost = extractHostWithoutPort(hostHeader.trim()).toLowerCase(Locale.ROOT);
        if (!ipResolver.trustProxyHeaders()) {
            if ("127.0.0.1".equals(normalizedHost) || "localhost".equals(normalizedHost) || "::1".equals(normalizedHost)) {
                return true;
            }
            sendError(exchange, 403, "forbidden_host",
                    "Host header '" + hostHeader.trim() + "' rejected (loopback DNS rebinding protection; enable trust_proxy_headers if behind a reverse proxy)");
            return false;
        }
        if (!allowedHosts.isEmpty() && !allowedHosts.contains(normalizedHost)) {
            sendError(exchange, 403, "forbidden_host",
                    "Host header '" + hostHeader.trim() + "' is not in admin_allowed_hosts");
            return false;
        }
        return true;
    }

    private static String extractHostWithoutPort(String hostHeader) {
        if (hostHeader.startsWith("[")) {
            int close = hostHeader.indexOf(']');
            return close > 1 ? hostHeader.substring(1, close) : hostHeader;
        }
        int colon = hostHeader.indexOf(':');
        return colon > 0 ? hostHeader.substring(0, colon) : hostHeader;
    }

    /**
     * Enforces mandatory {@code X-Chiffon-Admin: 1} on all write requests, AND mandatory session-bound
     * {@code X-Chiffon-Csrf} token on all authenticated write requests (login/logout exempt from session CSRF token) (§2.4).
     */
    private boolean verifyCsrfHeader(HttpExchange exchange) throws IOException {
        String val = exchange.getRequestHeaders().getFirst(CSRF_HEADER_NAME);
        if (!CSRF_HEADER_VALUE.equals(val != null ? val.trim() : null)) {
            sendError(exchange, 403, "csrf_header_required", "Missing or invalid " + CSRF_HEADER_NAME + ": 1 header");
            return false;
        }
        String path = exchange.getRequestURI().getRawPath();
        boolean isLoginOrLogout = "/api/admin/login".equals(path) || "/api/admin/logout".equals(path);
        if (!isLoginOrLogout) {
            String sid = extractSessionCookie(exchange);
            if (sid != null && sessionManager.getCsrfToken(sid) != null) {
                String providedCsrf = exchange.getRequestHeaders().getFirst(CSRF_TOKEN_HEADER_NAME);
                if (providedCsrf == null || providedCsrf.isBlank() || !sessionManager.verifyCsrfToken(sid, providedCsrf)) {
                    sendError(exchange, 403, "invalid_csrf_token",
                            "Missing or invalid session CSRF token (" + CSRF_TOKEN_HEADER_NAME + ")");
                    return false;
                }
            }
        }
        return true;
    }

    private boolean authorizeWorkbenchRequest(HttpExchange exchange, boolean isWrite) throws IOException {
        String authHeader = exchange.getRequestHeaders().getFirst("Authorization");
        if (authHeader != null && authHeader.regionMatches(true, 0, "Bearer ", 0, 7)) {
            String token = authHeader.substring(7).trim();
            if (!bridge.verifyAdminToken(token)) {
                sendError(exchange, 401, "invalid_admin_token", "Invalid Bearer admin token");
                return false;
            }
            if (isWrite) {
                String csrfHdr = exchange.getRequestHeaders().getFirst(CSRF_HEADER_NAME);
                if (!CSRF_HEADER_VALUE.equals(csrfHdr != null ? csrfHdr.trim() : null)) {
                    sendError(exchange, 403, "csrf_header_required", "Missing or invalid " + CSRF_HEADER_NAME + ": 1 header");
                    return false;
                }
            }
            return true;
        }
        if (isWrite && !verifyCsrfHeader(exchange)) {
            return false;
        }
        return requireAuthenticatedSession(exchange);
    }

    private boolean requireAuthenticatedSession(HttpExchange exchange) throws IOException {
        String sid = extractSessionCookie(exchange);
        if (!sessionManager.validateAndTouch(sid)) {
            sendError(exchange, 401, "unauthorized", "Valid admin session cookie is required");
            return false;
        }
        return true;
    }

    private static String extractSessionCookie(HttpExchange exchange) {
        List<String> cookieHeaders = exchange.getRequestHeaders().get("Cookie");
        if (cookieHeaders == null) {
            return null;
        }
        for (String header : cookieHeaders) {
            if (header == null) {
                continue;
            }
            for (String part : header.split(";")) {
                String trimmed = part.trim();
                int eq = trimmed.indexOf('=');
                if (eq > 0) {
                    String name = trimmed.substring(0, eq).trim();
                    if (AdminSessionManager.SESSION_COOKIE_NAME.equals(name)) {
                        return trimmed.substring(eq + 1).trim();
                    }
                }
            }
        }
        return null;
    }

    private void applySecurityHeaders(HttpExchange exchange) {
        // Strict security headers; NEVER set Access-Control-Allow-Origin
        exchange.getResponseHeaders().set("X-Frame-Options", "DENY");
        exchange.getResponseHeaders().set("X-Content-Type-Options", "nosniff");
        exchange.getResponseHeaders().set("Referrer-Policy", "no-referrer");
        exchange.getResponseHeaders().set("Cache-Control", "no-store");
        if (ipResolver.isHttpsViaTrustedProxy(exchange)) {
            exchange.getResponseHeaders().set("Strict-Transport-Security", "max-age=31536000; includeSubDomains");
        }
    }

    private void sendWorkbenchHtml(HttpExchange exchange, boolean headOnly) throws IOException {
        exchange.getResponseHeaders().set("Content-Type", "text/html; charset=utf-8");
        exchange.getResponseHeaders().set("Cache-Control", "no-cache");
        exchange.getResponseHeaders().set("Content-Security-Policy", WORKBENCH_CSP);
        if (headOnly) {
            exchange.sendResponseHeaders(200, -1);
            return;
        }
        exchange.sendResponseHeaders(200, workbenchHtmlBytes.length);
        try (OutputStream out = exchange.getResponseBody()) {
            out.write(workbenchHtmlBytes);
        }
    }

    private void sendStaticAsset(HttpExchange exchange, StaticAsset asset, boolean headOnly) throws IOException {
        exchange.getResponseHeaders().set("Content-Type", asset.contentType());
        exchange.getResponseHeaders().set("Cache-Control", "no-cache");
        exchange.getResponseHeaders().set("Content-Security-Policy", ASSET_CSP);
        if (headOnly) {
            exchange.sendResponseHeaders(200, -1);
            return;
        }
        exchange.sendResponseHeaders(200, asset.bytes().length);
        try (OutputStream out = exchange.getResponseBody()) {
            out.write(asset.bytes());
        }
    }

    private void sendAdminHtml(HttpExchange exchange) throws IOException {
        byte[] nonceBytes = new byte[16];
        nonceRandom.nextBytes(nonceBytes);
        String nonce = Base64.getEncoder().encodeToString(nonceBytes);
        byte[] rendered = adminHtmlTemplate.replace(CSP_NONCE_PLACEHOLDER, nonce).getBytes(StandardCharsets.UTF_8);

        exchange.getResponseHeaders().set("Content-Type", "text/html; charset=utf-8");
        exchange.getResponseHeaders().set("Content-Security-Policy",
                "default-src 'none'; style-src 'nonce-" + nonce + "'; script-src 'nonce-" + nonce + "'; "
                        + "connect-src 'self'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'");
        exchange.sendResponseHeaders(200, rendered.length);
        try (OutputStream out = exchange.getResponseBody()) {
            out.write(rendered);
        }
    }

    private JsonValue.JsonObject readJsonObjectBody(HttpExchange exchange, long maxBytes) throws IOException {
        byte[] raw = readBoundedRawBody(exchange, maxBytes, (maxBytes / 1024) + " KB");
        try {
            return StrictJsonParser.parseObject(raw);
        } catch (JsonParseException e) {
            sendError(exchange, 400, "invalid_json", "Request body must be valid JSON");
            return null;
        }
    }

    private byte[] readBoundedRawBody(HttpExchange exchange, long maxBytes, String humanLimit) throws IOException {
        String contentLengthHeader = exchange.getRequestHeaders().getFirst("Content-Length");
        if (contentLengthHeader != null && !contentLengthHeader.isBlank()) {
            try {
                long declared = Long.parseLong(contentLengthHeader.trim());
                if (declared > maxBytes) {
                    throw new PayloadTooLargeException("Request body exceeds " + humanLimit + " limit");
                }
            } catch (NumberFormatException ignored) {
            }
        }
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        byte[] buf = new byte[8192];
        long total = 0;
        try (InputStream in = exchange.getRequestBody()) {
            int n;
            while ((n = in.read(buf)) != -1) {
                total += n;
                if (total > maxBytes) {
                    throw new PayloadTooLargeException("Request body exceeds " + humanLimit + " limit");
                }
                out.write(buf, 0, n);
            }
        }
        return out.toByteArray();
    }

    private static Map<String, String> parseQueryParams(String rawQuery) {
        Map<String, String> map = new LinkedHashMap<>();
        if (rawQuery == null || rawQuery.isBlank()) {
            return map;
        }
        for (String pair : rawQuery.split("&")) {
            if (pair.isEmpty()) {
                continue;
            }
            int eq = pair.indexOf('=');
            String k = eq >= 0 ? pair.substring(0, eq) : pair;
            String v = eq >= 0 ? pair.substring(eq + 1) : "";
            try {
                map.put(URLDecoder.decode(k, StandardCharsets.UTF_8), URLDecoder.decode(v, StandardCharsets.UTF_8));
            } catch (IllegalArgumentException ignored) {
            }
        }
        return map;
    }

    private static String decodeHeaderValue(String raw) {
        if (raw == null || raw.isBlank()) {
            return null;
        }
        try {
            return URLDecoder.decode(raw.trim(), StandardCharsets.UTF_8);
        } catch (IllegalArgumentException e) {
            return raw.trim();
        }
    }

    private static String firstNonBlank(String a, String b) {
        if (a != null && !a.isBlank()) {
            return a;
        }
        return (b != null && !b.isBlank()) ? b : null;
    }

    private static String sanitizeHeaderFilename(String filename) {
        return filename.replaceAll("[^A-Za-z0-9._-]", "_");
    }

    private static void sendJson(HttpExchange exchange, int status, JsonValue.JsonObject payload) throws IOException {
        byte[] bytes = JsonWriter.writeCompact(payload).getBytes(StandardCharsets.UTF_8);
        exchange.getResponseHeaders().set("Content-Type", "application/json; charset=utf-8");
        exchange.sendResponseHeaders(status, bytes.length);
        try (OutputStream out = exchange.getResponseBody()) {
            out.write(bytes);
        }
    }

    private static void sendError(HttpExchange exchange, int status, String code, String message) throws IOException {
        sendErrorJson(exchange, status, code, message, Map.of());
    }

    private static void sendErrorJson(
            HttpExchange exchange,
            int status,
            String code,
            String message,
            Map<String, JsonValue> extras
    ) throws IOException {
        Map<String, JsonValue> obj = new LinkedHashMap<>();
        obj.put("error", new JsonValue.JsonString(code));
        obj.put("message", new JsonValue.JsonString(message));
        obj.putAll(extras);
        sendJson(exchange, status, new JsonValue.JsonObject(obj));
    }

    private static void sendMethodNotAllowed(HttpExchange exchange, String allowed) throws IOException {
        exchange.getResponseHeaders().set("Allow", allowed);
        sendError(exchange, 405, "method_not_allowed", "Allowed method: " + allowed);
    }

    private static String optString(JsonValue.JsonObject obj, String key) {
        JsonValue val = obj.get(key);
        return (val instanceof JsonValue.JsonString s && !s.value().isBlank()) ? s.value().trim() : null;
    }

    private static String optStringRaw(JsonValue.JsonObject obj, String key) {
        JsonValue val = obj.get(key);
        return (val instanceof JsonValue.JsonString s) ? s.value() : "";
    }

    private static boolean optBoolean(JsonValue.JsonObject obj, String key, boolean def) {
        JsonValue val = obj.get(key);
        return (val instanceof JsonValue.JsonBoolean b) ? b.value() : def;
    }

    private static int optInt(JsonValue.JsonObject obj, String key, int def) {
        JsonValue val = obj.get(key);
        if (val instanceof JsonValue.JsonNumber n && n.isInteger()) {
            return n.asIntExact();
        }
        return def;
    }

    private static JsonValue nullableString(String value) {
        return value == null ? JsonValue.JsonNull.INSTANCE : new JsonValue.JsonString(value);
    }

    private static Map<String, String> parseStringMap(JsonValue val, String field) {
        if (val == null || val instanceof JsonValue.JsonNull) {
            return Map.of();
        }
        if (!(val instanceof JsonValue.JsonObject obj)) {
            throw new IllegalArgumentException("'" + field + "' must be a JSON object");
        }
        Map<String, String> map = new LinkedHashMap<>();
        for (Map.Entry<String, JsonValue> e : obj.members().entrySet()) {
            if (!(e.getValue() instanceof JsonValue.JsonString s)) {
                throw new IllegalArgumentException("'" + field + "." + e.getKey() + "' must be a string");
            }
            if (!s.value().isBlank()) {
                map.put(e.getKey(), s.value());
            }
        }
        return map;
    }

    private static String loadAdminHtmlResource() {
        return new String(loadEmbeddedResourceBytes(ADMIN_HTML_RESOURCE), StandardCharsets.UTF_8);
    }

    private static Map<String, StaticAsset> loadWorkbenchAssets() {
        Map<String, StaticAsset> loaded = new LinkedHashMap<>();
        for (Map.Entry<String, String> entry : WORKBENCH_STATIC_ROUTES.entrySet()) {
            String[] spec = entry.getValue().split("\\|", 2);
            String resName = spec[0];
            String contentType = spec[1];
            byte[] bytes = loadEmbeddedResourceBytes(WORKBENCH_RESOURCE_PREFIX + resName);
            loaded.put(entry.getKey(), new StaticAsset(entry.getKey(), resName, contentType, bytes));
        }
        return java.util.Collections.unmodifiableMap(loaded);
    }

    private static byte[] loadEmbeddedResourceBytes(String resourcePath) {
        try (InputStream in = AdminHttpHandler.class.getResourceAsStream(resourcePath)) {
            if (in == null) {
                throw new IllegalStateException("Missing embedded resource: " + resourcePath);
            }
            return in.readAllBytes();
        } catch (IOException e) {
            throw new IllegalStateException("Failed to load embedded resource: " + resourcePath, e);
        }
    }

    private static final class PayloadTooLargeException extends RuntimeException {
        PayloadTooLargeException(String message) {
            super(message);
        }
    }
}
