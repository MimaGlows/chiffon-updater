package dev.chiffonupdater.core.auth;

import dev.chiffonupdater.core.download.UrlValidator;
import dev.chiffonupdater.core.handshake.DownloadAuthDescriptor;
import dev.chiffonupdater.core.handshake.HandshakeClient;
import dev.chiffonupdater.core.handshake.MaintenanceStatus;
import dev.chiffonupdater.core.json.JsonParseException;
import dev.chiffonupdater.core.json.JsonValue;
import dev.chiffonupdater.core.json.JsonWriter;
import dev.chiffonupdater.core.json.StrictJsonParser;
import dev.chiffonupdater.core.security.HostPolicy;
import dev.chiffonupdater.core.security.SecurityPolicyException;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.time.Instant;
import java.time.format.DateTimeParseException;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Objects;
import java.util.OptionalLong;
import java.util.Set;

/**
 * Generic, CDN-vendor-agnostic {@link DownloadAuthorizer} talking to {@code POST /pack/auth}.
 *
 * <p>Sends ONLY {@code /files/...} object paths and an optional in-memory passcode, and receives ONLY
 * opaque {@code query_params}, {@code headers}, {@code redact_keys}, and {@code expires_at} (FR-3.14).
 * Never persists or logs the passcode or any granted credentials.
 */
public final class HandshakeDownloadAuthorizer implements DownloadAuthorizer {
    public static final int DEFAULT_BATCH_SIZE = 200;
    public static final Duration DEFAULT_TIMEOUT = Duration.ofSeconds(10);
    private static final long MAX_RESPONSE_BYTES = 512L * 1024;
    private static final String USER_AGENT = "ChiffonUpdater/1.0 (Java 21)";
    private static final Set<String> ALLOWED_RESPONSE_KEYS = Set.of("expires_at", "redact_keys", "grants");
    private static final Set<String> ALLOWED_GRANT_KEYS = Set.of("query_params", "headers");

    private final URI authEndpoint;
    private final DownloadAuthDescriptor descriptor;
    private final UrlValidator urlValidator;
    private final Duration timeout;
    private final int batchSize;
    private final HttpClient httpClient;

    public HandshakeDownloadAuthorizer(URI verifyUrl, DownloadAuthDescriptor descriptor) {
        this(
                HandshakeClient.deriveAuthEndpoint(Objects.requireNonNull(verifyUrl, "verifyUrl")),
                descriptor,
                UrlValidator.httpsWithSsrfGuard(),
                DEFAULT_TIMEOUT,
                DEFAULT_BATCH_SIZE
        );
    }

    public HandshakeDownloadAuthorizer(
            URI authEndpoint,
            DownloadAuthDescriptor descriptor,
            UrlValidator urlValidator,
            Duration timeout
    ) {
        this(authEndpoint, descriptor, urlValidator, timeout, DEFAULT_BATCH_SIZE);
    }

    public HandshakeDownloadAuthorizer(
            URI authEndpoint,
            DownloadAuthDescriptor descriptor,
            UrlValidator urlValidator,
            Duration timeout,
            int batchSize
    ) {
        this.authEndpoint = Objects.requireNonNull(authEndpoint, "authEndpoint");
        this.descriptor = descriptor != null ? descriptor : DownloadAuthDescriptor.NOT_REQUIRED;
        this.urlValidator = Objects.requireNonNull(urlValidator, "urlValidator");
        this.timeout = Objects.requireNonNull(timeout, "timeout");
        if (batchSize < 1 || batchSize > 256) {
            throw new IllegalArgumentException("batchSize must be in [1, 256], got " + batchSize);
        }
        this.batchSize = batchSize;
        this.httpClient = HttpClient.newBuilder()
                .connectTimeout(timeout)
                .followRedirects(HttpClient.Redirect.NEVER)
                .build();
    }

    @Override
    public boolean requiresPasscode() {
        return descriptor.required();
    }

    @Override
    public Map<String, String> passcodeHint() {
        return descriptor.hint();
    }

    public URI authEndpoint() {
        return authEndpoint;
    }

    /**
     * Extracts a canonical {@code /files/...} or {@code /bundles/...} object path from a download URI if present,
     * otherwise returns {@code null} (e.g. for external origins like Modrinth or npmmirror).
     */
    public static String extractFilesObjectPath(URI downloadUri) {
        if (downloadUri == null) {
            return null;
        }
        String rawPath = downloadUri.getRawPath();
        if (rawPath == null || rawPath.isBlank()) {
            return null;
        }
        int filesIdx = rawPath.indexOf("/files/");
        if (filesIdx >= 0) {
            String sub = rawPath.substring(filesIdx);
            return sub.length() > "/files/".length() ? sub : null;
        }
        int bundlesIdx = rawPath.indexOf("/bundles/");
        if (bundlesIdx >= 0) {
            String sub = rawPath.substring(bundlesIdx);
            return sub.length() > "/bundles/".length() ? sub : null;
        }
        return null;
    }

    @Override
    public AuthorizationGrant authorize(List<String> normalizedRelativePaths, String optionalPasscode)
            throws DownloadAuthException {
        Objects.requireNonNull(normalizedRelativePaths, "normalizedRelativePaths");
        if (normalizedRelativePaths.isEmpty()) {
            return AuthorizationGrant.EMPTY;
        }

        // Convert to canonical /files/... or /bundles/... paths; skip non-pack external paths
        List<String> filesPaths = new ArrayList<>();
        for (String raw : normalizedRelativePaths) {
            if (raw == null || raw.isBlank()) {
                continue;
            }
            String candidate = raw.replace('\\', '/').trim();
            if (!candidate.startsWith("/")) {
                candidate = "/" + candidate;
            }
            boolean allowedPrefix = (candidate.startsWith("/files/") && candidate.length() > "/files/".length())
                    || (candidate.startsWith("/bundles/") && candidate.length() > "/bundles/".length());
            if (allowedPrefix) {
                filesPaths.add(candidate);
            }
        }
        if (filesPaths.isEmpty()) {
            if (!descriptor.required()) {
                return AuthorizationGrant.EMPTY;
            }
            // Passcode required even though batch only contains non-/files/ assets:
            // validate passcode using a sentinel check only if paths were non-files?
            // All pack-hosted files use /files/...; if none exist, return empty grant without leaking paths.
            return AuthorizationGrant.EMPTY;
        }

        // Red Line 3: Strictly forbid submitting passcodes or auth requests over cleartext http://
        if ("http".equalsIgnoreCase(authEndpoint.getScheme())
                && (urlValidator.forbidsPlaintextCredentials() || !isLoopbackHost(authEndpoint.getHost()))) {
            throw DownloadAuthException.plaintextAuthForbidden(
                    "Refusing to submit /pack/auth credentials or passcode over cleartext http:// ("
                            + SensitiveDataRedactor.redactUrl(authEndpoint, Set.of()) + "); HTTPS is mandatory for download auth"
            );
        }

        URI validatedEndpoint;
        try {
            validatedEndpoint = urlValidator.validate(authEndpoint.toASCIIString());
        } catch (SecurityPolicyException e) {
            throw DownloadAuthException.authFailed("Auth endpoint rejected by URL policy: " + e.getMessage(), e);
        }
        if ("http".equalsIgnoreCase(validatedEndpoint.getScheme())
                && (urlValidator.forbidsPlaintextCredentials() || !isLoopbackHost(validatedEndpoint.getHost()))) {
            throw DownloadAuthException.plaintextAuthForbidden(
                    "Refusing to submit /pack/auth credentials or passcode over cleartext http://"
            );
        }

        Map<String, PathAuthMaterial> mergedGrants = new LinkedHashMap<>();
        Set<String> mergedRedactKeys = new LinkedHashSet<>();
        Instant earliestExpiry = null;

        for (int start = 0; start < filesPaths.size(); start += batchSize) {
            int end = Math.min(start + batchSize, filesPaths.size());
            List<String> chunk = filesPaths.subList(start, end);
            AuthorizationGrant part = executeAuthRequest(validatedEndpoint, chunk, optionalPasscode);
            mergedGrants.putAll(part.perPathGrants());
            mergedRedactKeys.addAll(part.redactKeys());
            if (part.expiresAt() != null && (earliestExpiry == null || part.expiresAt().isBefore(earliestExpiry))) {
                earliestExpiry = part.expiresAt();
            }
        }

        return new AuthorizationGrant(mergedGrants, mergedRedactKeys, earliestExpiry);
    }

    private AuthorizationGrant executeAuthRequest(URI endpoint, List<String> paths, String optionalPasscode)
            throws DownloadAuthException {
        URI validatedEndpoint;
        try {
            validatedEndpoint = urlValidator.validate(endpoint.toASCIIString());
        } catch (SecurityPolicyException e) {
            throw DownloadAuthException.authFailed("Auth endpoint rejected by URL/SSRF policy: " + e.getMessage(), e);
        }
        Map<String, JsonValue> bodyObj = new LinkedHashMap<>();
        if (optionalPasscode != null) {
            bodyObj.put("passcode", new JsonValue.JsonString(optionalPasscode));
        }
        List<JsonValue> pathArray = new ArrayList<>(paths.size());
        for (String p : paths) {
            pathArray.add(new JsonValue.JsonString(p));
        }
        bodyObj.put("paths", new JsonValue.JsonArray(pathArray));
        byte[] requestBytes = JsonWriter.writeCompact(new JsonValue.JsonObject(bodyObj)).getBytes(StandardCharsets.UTF_8);

        HttpRequest request = HttpRequest.newBuilder(validatedEndpoint)
                .POST(HttpRequest.BodyPublishers.ofByteArray(requestBytes))
                .timeout(timeout)
                .header("User-Agent", USER_AGENT)
                .header("Content-Type", "application/json; charset=utf-8")
                .header("Cache-Control", "no-store")
                .build();

        HttpResponse<InputStream> response;
        try {
            response = httpClient.send(request, HttpResponse.BodyHandlers.ofInputStream());
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            throw DownloadAuthException.authFailed("Download authorization request interrupted", e);
        } catch (IOException e) {
            throw DownloadAuthException.authFailed(
                    "Failed to contact download authorization endpoint "
                            + SensitiveDataRedactor.redactUrl(endpoint, Set.of()) + ": "
                            + SensitiveDataRedactor.redactText(e.getMessage(), Set.of()),
                    e
            );
        }

        int status = response.statusCode();
        byte[] responseBytes;
        try {
            responseBytes = readBounded(response);
        } catch (IOException e) {
            throw DownloadAuthException.authFailed("Failed reading authorization response: " + e.getMessage(), e);
        }

        if (status == 429) {
            JsonValue.JsonObject errObj = tryParseObject(responseBytes);
            int retryAfter = parseIntField(errObj, "retry_after_seconds", -1);
            if (retryAfter <= 0) {
                retryAfter = parseRetryAfterHeader(response.headers().firstValue("Retry-After").orElse(null));
            }
            String reason = parseStringField(errObj, "reason", "");
            boolean isPasscodeLockout = "passcode_locked".equalsIgnoreCase(reason)
                    || (reason.isBlank() && descriptor.required() && optionalPasscode != null);
            if (isPasscodeLockout) {
                Map<String, String> hints = mergeHints(parseHints(errObj), descriptor.hint());
                throw DownloadAuthException.rateLimited(
                        "Too many failed download passcode attempts (HTTP 429)",
                        Math.max(1, retryAfter),
                        hints
                );
            }
            throw DownloadAuthException.globalRateLimited(
                    "Download authorization temporarily rate limited (HTTP 429, retry after "
                            + Math.max(1, retryAfter) + "s)",
                    Math.max(1, retryAfter)
            );
        }

        if (status == 401 || status == 403) {
            JsonValue.JsonObject errObj = tryParseObject(responseBytes);
            String errCode = parseStringField(errObj, "error", "");
            int remaining = parseIntField(errObj, "remaining_attempts", -1);
            Map<String, String> hints = mergeHints(parseHints(errObj), descriptor.hint());
            if ("passcode_required".equalsIgnoreCase(errCode) || (optionalPasscode == null && status == 401)) {
                throw DownloadAuthException.passcodeRequired("Download passcode required (HTTP " + status + ")", hints);
            }
            throw DownloadAuthException.invalidPasscode("Invalid download passcode (HTTP " + status + ")", remaining, hints);
        }

        if (status == 503) {
            JsonValue.JsonObject errObj = tryParseObject(responseBytes);
            String errCode = parseStringField(errObj, "error", "");
            if ("maintenance_mode".equalsIgnoreCase(errCode)) {
                MaintenanceStatus maint = parseMaintenanceObject(errObj != null ? errObj.get("maintenance") : null);
                throw DownloadAuthException.maintenanceMode(
                        "Server entered maintenance mode during download authorization (HTTP 503)",
                        maint
                );
            }
        }

        if (status < 200 || status >= 300) {
            throw DownloadAuthException.authFailed(
                    "Download authorization endpoint returned HTTP " + status + " ("
                            + SensitiveDataRedactor.redactUrl(endpoint, Set.of()) + ")",
                    null
            );
        }

        return parseGrantResponse(responseBytes);
    }

    private AuthorizationGrant parseGrantResponse(byte[] responseBytes) throws DownloadAuthException {
        JsonValue.JsonObject root;
        try {
            root = StrictJsonParser.parseObject(responseBytes);
        } catch (JsonParseException e) {
            throw DownloadAuthException.authFailed("Authorization response is not valid JSON", e);
        }

        // Enforce FR-3.14: never accept hostnames, URLs, or file hashes in auth grant response
        for (String key : root.members().keySet()) {
            if (!ALLOWED_RESPONSE_KEYS.contains(key)) {
                throw DownloadAuthException.authFailed(
                        "Authorization response contains disallowed field '" + key + "' (FR-3.14)",
                        null
                );
            }
        }

        Instant expiresAt = null;
        JsonValue expVal = root.get("expires_at");
        if (expVal instanceof JsonValue.JsonString expStr && !expStr.value().isBlank()) {
            try {
                expiresAt = Instant.parse(expStr.value().trim());
            } catch (DateTimeParseException e) {
                throw DownloadAuthException.authFailed("Invalid 'expires_at' timestamp in authorization response", e);
            }
        }

        Set<String> redactKeys = new LinkedHashSet<>();
        JsonValue redactVal = root.get("redact_keys");
        if (redactVal instanceof JsonValue.JsonArray arr) {
            for (int i = 0; i < arr.size(); i++) {
                if (arr.get(i) instanceof JsonValue.JsonString s && !s.value().isBlank()) {
                    redactKeys.add(s.value().trim().toLowerCase(Locale.ROOT));
                }
            }
        }

        Map<String, PathAuthMaterial> grants = new LinkedHashMap<>();
        JsonValue grantsVal = root.get("grants");
        if (!(grantsVal instanceof JsonValue.JsonObject grantsObj)) {
            throw DownloadAuthException.authFailed("Authorization response missing 'grants' object", null);
        }

        for (Map.Entry<String, JsonValue> entry : grantsObj.members().entrySet()) {
            String pathKey = entry.getKey();
            if (!(entry.getValue() instanceof JsonValue.JsonObject matObj)) {
                throw DownloadAuthException.authFailed("Grant entry for '" + pathKey + "' must be an object", null);
            }
            for (String matKey : matObj.members().keySet()) {
                if (!ALLOWED_GRANT_KEYS.contains(matKey)) {
                    throw DownloadAuthException.authFailed(
                            "Grant entry contains disallowed field '" + matKey + "' (FR-3.14)",
                            null
                    );
                }
            }
            Map<String, String> queryParams = parseStringMap(matObj.get("query_params"), "query_params");
            Map<String, String> headers = parseStringMap(matObj.get("headers"), "headers");
            // Automatically mark all returned param/header keys for redaction too
            for (String qk : queryParams.keySet()) {
                redactKeys.add(qk.trim().toLowerCase(Locale.ROOT));
            }
            for (String hk : headers.keySet()) {
                redactKeys.add(hk.trim().toLowerCase(Locale.ROOT));
            }
            grants.put(pathKey, new PathAuthMaterial(queryParams, headers));
        }

        return new AuthorizationGrant(grants, redactKeys, expiresAt);
    }

    private static Map<String, String> parseStringMap(JsonValue val, String field) throws DownloadAuthException {
        if (val == null || val instanceof JsonValue.JsonNull) {
            return Map.of();
        }
        if (!(val instanceof JsonValue.JsonObject obj)) {
            throw DownloadAuthException.authFailed("Grant '" + field + "' must be an object", null);
        }
        Map<String, String> out = new LinkedHashMap<>();
        for (Map.Entry<String, JsonValue> e : obj.members().entrySet()) {
            if (!(e.getValue() instanceof JsonValue.JsonString s)) {
                throw DownloadAuthException.authFailed("Grant '" + field + "." + e.getKey() + "' must be a string", null);
            }
            out.put(e.getKey(), s.value());
        }
        return out;
    }

    private static byte[] readBounded(HttpResponse<InputStream> response) throws IOException {
        OptionalLong contentLen = response.headers().firstValueAsLong("Content-Length");
        if (contentLen.isPresent() && contentLen.getAsLong() > MAX_RESPONSE_BYTES) {
            try (InputStream ignored = response.body()) {
                throw new IOException("Authorization response exceeds " + MAX_RESPONSE_BYTES + " bytes");
            }
        }
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        byte[] buf = new byte[4096];
        long total = 0L;
        try (InputStream in = response.body()) {
            int read;
            while ((read = in.read(buf)) != -1) {
                total += read;
                if (total > MAX_RESPONSE_BYTES) {
                    throw new IOException("Authorization response stream exceeds " + MAX_RESPONSE_BYTES + " bytes");
                }
                out.write(buf, 0, read);
            }
        }
        return out.toByteArray();
    }

    private static JsonValue.JsonObject tryParseObject(byte[] bytes) {
        if (bytes == null || bytes.length == 0) {
            return null;
        }
        try {
            return StrictJsonParser.parseObject(bytes);
        } catch (JsonParseException e) {
            return null;
        }
    }

    private static String parseStringField(JsonValue.JsonObject obj, String field, String fallback) {
        if (obj == null) {
            return fallback;
        }
        JsonValue val = obj.get(field);
        return (val instanceof JsonValue.JsonString s) ? s.value() : fallback;
    }

    private static int parseIntField(JsonValue.JsonObject obj, String field, int fallback) {
        if (obj == null) {
            return fallback;
        }
        JsonValue val = obj.get(field);
        if (val instanceof JsonValue.JsonNumber num && num.isInteger()) {
            try {
                return num.asIntExact();
            } catch (NumberFormatException ignored) {
            }
        }
        return fallback;
    }

    private static int parseRetryAfterHeader(String headerVal) {
        if (headerVal == null || headerVal.isBlank()) {
            return 60;
        }
        try {
            return Math.max(1, Integer.parseInt(headerVal.trim()));
        } catch (NumberFormatException e) {
            return 60;
        }
    }

    private static MaintenanceStatus parseMaintenanceObject(JsonValue val) {
        if (!(val instanceof JsonValue.JsonObject obj)) {
            return MaintenanceStatus.of(true, Map.of(), null);
        }
        boolean enabled = !(obj.get("enabled") instanceof JsonValue.JsonBoolean b) || b.value();
        Map<String, String> message = new LinkedHashMap<>();
        if (obj.get("message") instanceof JsonValue.JsonObject msgObj) {
            for (Map.Entry<String, JsonValue> e : msgObj.members().entrySet()) {
                if (e.getValue() instanceof JsonValue.JsonString s) {
                    message.put(e.getKey(), s.value());
                }
            }
        }
        String eta = parseStringField(obj, "eta", null);
        return MaintenanceStatus.of(enabled, message, eta);
    }

    private static Map<String, String> parseHints(JsonValue.JsonObject obj) {
        if (obj == null) {
            return Map.of();
        }
        JsonValue val = obj.get("hint");
        if (!(val instanceof JsonValue.JsonObject hintObj)) {
            return Map.of();
        }
        Map<String, String> res = new LinkedHashMap<>();
        for (Map.Entry<String, JsonValue> e : hintObj.members().entrySet()) {
            if (e.getValue() instanceof JsonValue.JsonString s) {
                res.put(e.getKey(), s.value());
            }
        }
        return res;
    }

    private static Map<String, String> mergeHints(Map<String, String> primary, Map<String, String> fallback) {
        return !primary.isEmpty() ? primary : fallback;
    }

    private static boolean isLoopbackHost(String host) {
        if (host == null || host.isBlank()) {
            return false;
        }
        String lower = host.trim().toLowerCase(Locale.ROOT);
        return "127.0.0.1".equals(lower) || "localhost".equals(lower) || "::1".equals(lower) || "[::1]".equals(lower);
    }
}
