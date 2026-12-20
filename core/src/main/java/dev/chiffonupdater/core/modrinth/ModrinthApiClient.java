package dev.chiffonupdater.core.modrinth;

import dev.chiffonupdater.core.bootstrap.BootstrapErrorCode;
import dev.chiffonupdater.core.bootstrap.BootstrapException;
import dev.chiffonupdater.core.bootstrap.SsrfGuard;
import dev.chiffonupdater.core.json.JsonParseException;
import dev.chiffonupdater.core.json.JsonValue;
import dev.chiffonupdater.core.json.JsonWriter;
import dev.chiffonupdater.core.json.StrictJsonParser;
import dev.chiffonupdater.core.mod.ModLoaderType;

import java.io.IOException;
import java.net.URI;
import java.net.URLEncoder;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Collection;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Objects;
import java.util.Set;

/**
 * Pure Java 21 Modrinth API v2 client built on JDK {@link HttpClient}.
 *
 * <p>Features:
 * <ul>
 *   <li>Search ({@code GET /v2/search}) with project_type / MC version / loader facets</li>
 *   <li>Project version listing &amp; dependency info ({@code GET /v2/project/{id}/version})</li>
 *   <li>Batch project metadata fetch ({@code GET /v2/projects?ids=[...]})</li>
 *   <li>Batch SHA-512 file hash lookup ({@code POST /v2/version_files})</li>
 *   <li>Optional mirror API routing + same-path CDN download URL rewrite + RFC-3986 URL encoding</li>
 *   <li>Standard {@code User-Agent}, connect/read timeouts, bounded exponential backoff on HTTP 429/5xx,
 *       and strict {@code https://} + {@link SsrfGuard} validation</li>
 * </ul>
 */
public final class ModrinthApiClient {
    private static final int BATCH_HASH_CHUNK_SIZE = 100;
    private static final int MAX_RESPONSE_BYTES = 8 * 1024 * 1024;
    private static final long MAX_RETRY_DELAY_MS = 10_000L;

    private final ModrinthClientConfig config;
    private final HttpClient httpClient;

    public ModrinthApiClient() {
        this(ModrinthClientConfig.defaults());
    }

    public ModrinthApiClient(ModrinthClientConfig config) {
        this(config, null);
    }

    public ModrinthApiClient(ModrinthClientConfig config, HttpClient customHttpClient) {
        this.config = Objects.requireNonNull(config, "config");
        this.httpClient = customHttpClient != null
                ? customHttpClient
                : HttpClient.newBuilder()
                        .connectTimeout(config.connectTimeout())
                        .followRedirects(HttpClient.Redirect.NEVER)
                        .build();
    }

    public ModrinthClientConfig config() {
        return config;
    }

    public List<String> requiredAllowedHosts() {
        return config.requiredAllowedHosts();
    }

    /**
     * Searches Modrinth projects ({@code GET /v2/search}).
     */
    public ModrinthModels.SearchResult search(ModrinthModels.SearchRequest request) {
        Objects.requireNonNull(request, "request");
        List<JsonValue> facets = new ArrayList<>();
        facets.add(new JsonValue.JsonArray(List.of(new JsonValue.JsonString("project_type:" + request.projectType()))));
        if (request.mcVersion() != null) {
            facets.add(new JsonValue.JsonArray(List.of(new JsonValue.JsonString("versions:" + request.mcVersion()))));
        }
        String normalizedLoader = normalizeModrinthLoader(request.loader());
        if (normalizedLoader != null) {
            facets.add(new JsonValue.JsonArray(List.of(new JsonValue.JsonString("categories:" + normalizedLoader))));
        }
        String facetsJson = JsonWriter.writeCompact(new JsonValue.JsonArray(facets));

        StringBuilder q = new StringBuilder("/v2/search?");
        if (!request.query().isEmpty()) {
            q.append("query=").append(urlEncode(request.query())).append('&');
        }
        q.append("facets=").append(urlEncode(facetsJson));
        q.append("&limit=").append(request.limit());
        q.append("&offset=").append(request.offset());

        byte[] body = executeGet(config.resolveApiEndpoint(q.toString()));
        JsonValue.JsonObject root = parseJsonObject(body, "GET /v2/search");
        List<ModrinthModels.SearchHit> hits = new ArrayList<>();
        if (root.get("hits") instanceof JsonValue.JsonArray arr) {
            for (int i = 0; i < arr.size(); i++) {
                if (arr.get(i) instanceof JsonValue.JsonObject ho) {
                    hits.add(parseSearchHit(ho));
                }
            }
        }
        int offset = optInt(root, "offset", request.offset());
        int limit = optInt(root, "limit", request.limit());
        int totalHits = optInt(root, "total_hits", hits.size());
        return new ModrinthModels.SearchResult(hits, offset, limit, totalHits);
    }

    /**
     * Loader-aware convenience search using {@link ModLoaderType} ({@code VANILLA}/{@code UNKNOWN} omit loader filter).
     */
    public ModrinthModels.SearchResult search(
            String query,
            String projectType,
            String mcVersion,
            ModLoaderType loaderType,
            int limit,
            int offset
    ) {
        String loaderSlug = (loaderType != null && "mod".equalsIgnoreCase(projectType))
                ? loaderType.modrinthLoaderSlug()
                : null;
        return search(new ModrinthModels.SearchRequest(query, projectType, mcVersion, loaderSlug, limit, offset));
    }

    /**
     * Lists versions for a Modrinth project ({@code GET /v2/project/{id}/version}),
     * optionally filtered by MC version and {@link ModLoaderType}.
     */
    public List<ModrinthModels.VersionInfo> getProjectVersions(String projectId, String mcVersion, ModLoaderType loaderType) {
        String loaderSlug = loaderType != null ? loaderType.modrinthLoaderSlug() : null;
        return getProjectVersionsInternal(projectId, mcVersion, loaderSlug, false);
    }

    /**
     * Lists versions for a Modrinth project preserving raw metadata verbatim:
     * {@code files[].url} is NOT rewritten to mirror hosts, and missing {@code version_type}
     * is NOT defaulted to {@code "release"}. Intended for strict official updater resolution.
     */
    public List<ModrinthModels.VersionInfo> getProjectVersionsRaw(String projectId, String mcVersion, ModLoaderType loaderType) {
        String loaderSlug = loaderType != null ? loaderType.modrinthLoaderSlug() : null;
        return getProjectVersionsInternal(projectId, mcVersion, loaderSlug, true);
    }

    /**
     * Lists versions for a Modrinth project ({@code GET /v2/project/{id}/version}),
     * optionally filtered by MC version and loader.
     */
    public List<ModrinthModels.VersionInfo> getProjectVersions(String projectId, String mcVersion, String loader) {
        return getProjectVersionsInternal(projectId, mcVersion, loader, false);
    }

    public List<ModrinthModels.VersionInfo> getProjectVersionsRaw(String projectId, String mcVersion, String loader) {
        return getProjectVersionsInternal(projectId, mcVersion, loader, true);
    }

    private List<ModrinthModels.VersionInfo> getProjectVersionsInternal(
            String projectId,
            String mcVersion,
            String loader,
            boolean preserveRawMetadata
    ) {
        if (projectId == null || projectId.isBlank()) {
            throw new IllegalArgumentException("projectId must not be blank");
        }
        String cleanId = validatePathSegment(projectId.trim(), "projectId");
        StringBuilder path = new StringBuilder("/v2/project/").append(cleanId).append("/version");
        List<String> params = new ArrayList<>();
        String normalizedLoader = normalizeModrinthLoader(loader);
        if (normalizedLoader != null) {
            String loadersJson = JsonWriter.writeCompact(
                    new JsonValue.JsonArray(List.of(new JsonValue.JsonString(normalizedLoader)))
            );
            params.add("loaders=" + urlEncode(loadersJson));
        }
        if (mcVersion != null && !mcVersion.isBlank()) {
            String versionsJson = JsonWriter.writeCompact(
                    new JsonValue.JsonArray(List.of(new JsonValue.JsonString(mcVersion.trim())))
            );
            params.add("game_versions=" + urlEncode(versionsJson));
        }
        if (!params.isEmpty()) {
            path.append('?').append(String.join("&", params));
        }

        byte[] body = executeGet(config.resolveApiEndpoint(path.toString()));
        JsonValue parsed = parseJsonValue(body, "GET /v2/project/" + cleanId + "/version");
        if (!(parsed instanceof JsonValue.JsonArray arr)) {
            throw new ModrinthApiException(ModrinthApiException.ErrorCode.PARSE_ERROR,
                    "Expected JSON array from Modrinth /v2/project/{id}/version");
        }
        List<ModrinthModels.VersionInfo> out = new ArrayList<>(arr.size());
        for (int i = 0; i < arr.size(); i++) {
            if (arr.get(i) instanceof JsonValue.JsonObject vo) {
                out.add(parseVersionInfo(vo, preserveRawMetadata));
            }
        }
        return List.copyOf(out);
    }

    private static String normalizeModrinthLoader(String rawLoader) {
        if (rawLoader == null || rawLoader.isBlank()) {
            return null;
        }
        String lower = rawLoader.trim().toLowerCase(Locale.ROOT);
        if ("vanilla".equals(lower) || "unknown".equals(lower) || "none".equals(lower)) {
            return null;
        }
        if ("fabric-loader".equals(lower) || "fabric_loader".equals(lower)) {
            return "fabric";
        }
        return lower;
    }

    /**
     * Batch-fetches project metadata ({@code GET /v2/projects?ids=[...]}) to resolve
     * {@code client_side}, {@code server_side}, {@code slug}, and {@code title}.
     */
    public Map<String, ModrinthModels.ProjectInfo> getProjects(Collection<String> projectIds) {
        if (projectIds == null || projectIds.isEmpty()) {
            return Map.of();
        }
        Set<String> uniqueSet = new LinkedHashSet<>();
        for (String id : projectIds) {
            if (id != null && !id.isBlank()) {
                uniqueSet.add(id.trim());
            }
        }
        List<String> uniqueIds = new ArrayList<>(uniqueSet);
        if (uniqueIds.isEmpty()) {
            return Map.of();
        }
        Map<String, ModrinthModels.ProjectInfo> result = new LinkedHashMap<>();
        for (int start = 0; start < uniqueIds.size(); start += BATCH_HASH_CHUNK_SIZE) {
            List<String> chunk = uniqueIds.subList(start, Math.min(uniqueIds.size(), start + BATCH_HASH_CHUNK_SIZE));
            List<JsonValue> arr = new ArrayList<>(chunk.size());
            for (String id : chunk) {
                arr.add(new JsonValue.JsonString(id));
            }
            String idsParam = JsonWriter.writeCompact(new JsonValue.JsonArray(arr));
            byte[] body = executeGet(config.resolveApiEndpoint("/v2/projects?ids=" + urlEncode(idsParam)));
            JsonValue parsed = parseJsonValue(body, "GET /v2/projects");
            if (parsed instanceof JsonValue.JsonArray pArr) {
                for (int i = 0; i < pArr.size(); i++) {
                    if (pArr.get(i) instanceof JsonValue.JsonObject po) {
                        ModrinthModels.ProjectInfo info = parseProjectInfo(po);
                        result.put(info.id(), info);
                    }
                }
            }
        }
        return result;
    }

    /**
     * Batch-resolves local file SHA-512 digests against Modrinth ({@code POST /v2/version_files}),
     * enriching matched entries with project metadata ({@code client_side} / {@code server_side} / {@code slug})
     * via {@code GET /v2/projects} and applying configured CDN mirror URL rewriting.
     */
    public ModrinthModels.BatchHashLookupResult lookupFilesBySha512(Collection<String> sha512Hashes) {
        if (sha512Hashes == null || sha512Hashes.isEmpty()) {
            return new ModrinthModels.BatchHashLookupResult(Map.of(), List.of());
        }
        List<String> normalized = new ArrayList<>();
        Set<String> seen = new LinkedHashSet<>();
        for (String h : sha512Hashes) {
            if (h != null && !h.isBlank()) {
                String lower = h.trim().toLowerCase(Locale.ROOT);
                if (seen.add(lower)) {
                    normalized.add(lower);
                }
            }
        }
        if (normalized.isEmpty()) {
            return new ModrinthModels.BatchHashLookupResult(Map.of(), List.of());
        }

        Map<String, ModrinthModels.VersionInfo> rawMatches = new LinkedHashMap<>();
        Set<String> projectIds = new LinkedHashSet<>();

        for (int start = 0; start < normalized.size(); start += BATCH_HASH_CHUNK_SIZE) {
            List<String> chunk = normalized.subList(start, Math.min(normalized.size(), start + BATCH_HASH_CHUNK_SIZE));
            List<JsonValue> hashesArr = new ArrayList<>(chunk.size());
            for (String h : chunk) {
                hashesArr.add(new JsonValue.JsonString(h));
            }
            Map<String, JsonValue> reqObj = new LinkedHashMap<>();
            reqObj.put("hashes", new JsonValue.JsonArray(hashesArr));
            reqObj.put("algorithm", new JsonValue.JsonString("sha512"));
            byte[] reqBytes = JsonWriter.writeCompact(new JsonValue.JsonObject(reqObj)).getBytes(StandardCharsets.UTF_8);

            byte[] respBytes = executePostJson(config.resolveApiEndpoint("/v2/version_files"), reqBytes);
            JsonValue.JsonObject respObj = parseJsonObject(respBytes, "POST /v2/version_files");
            for (Map.Entry<String, JsonValue> entry : respObj.members().entrySet()) {
                if (entry.getValue() instanceof JsonValue.JsonObject vo) {
                    ModrinthModels.VersionInfo vInfo = parseVersionInfo(vo);
                    String lowerHash = entry.getKey().toLowerCase(Locale.ROOT);
                    rawMatches.put(lowerHash, vInfo);
                    projectIds.add(vInfo.projectId());
                }
            }
        }

        Map<String, ModrinthModels.ProjectInfo> projects = Map.of();
        if (!projectIds.isEmpty()) {
            try {
                projects = getProjects(projectIds);
            } catch (ModrinthApiException ignored) {
                // Best-effort project metadata enrichment; keep version matches even if /v2/projects is unavailable
            }
        }

        Map<String, ModrinthModels.HashMatch> matches = new LinkedHashMap<>();
        List<String> unmatched = new ArrayList<>();
        for (String h : normalized) {
            ModrinthModels.VersionInfo vInfo = rawMatches.get(h);
            if (vInfo == null) {
                unmatched.add(h);
                continue;
            }
            ModrinthModels.VersionFile matchedFile = findFileBySha512(vInfo, h);
            ModrinthModels.ProjectInfo projectInfo = projects.get(vInfo.projectId());
            matches.put(h, new ModrinthModels.HashMatch(h, vInfo, matchedFile, projectInfo));
        }
        return new ModrinthModels.BatchHashLookupResult(matches, unmatched);
    }

    private byte[] executeGet(URI uri) {
        validateOutboundUri(uri);
        HttpRequest req = HttpRequest.newBuilder(uri)
                .timeout(config.requestTimeout())
                .header("User-Agent", config.userAgent())
                .header("Accept", "application/json")
                .GET()
                .build();
        return sendWithRetry(req, uri);
    }

    private byte[] executePostJson(URI uri, byte[] jsonBody) {
        validateOutboundUri(uri);
        HttpRequest req = HttpRequest.newBuilder(uri)
                .timeout(config.requestTimeout())
                .header("User-Agent", config.userAgent())
                .header("Accept", "application/json")
                .header("Content-Type", "application/json; charset=utf-8")
                .POST(HttpRequest.BodyPublishers.ofByteArray(jsonBody))
                .build();
        return sendWithRetry(req, uri);
    }

    private void validateOutboundUri(URI uri) {
        try {
            SsrfGuard.validateTargetUrl(uri, config.allowLocalHttpForTesting(), config.dnsResolver());
        } catch (BootstrapException e) {
            ModrinthApiException.ErrorCode code = switch (e.errorCode()) {
                case INSECURE_SCHEME -> ModrinthApiException.ErrorCode.INSECURE_SCHEME;
                case SSRF_BLOCKED -> ModrinthApiException.ErrorCode.SSRF_BLOCKED;
                case NETWORK_ERROR -> ModrinthApiException.ErrorCode.NETWORK_ERROR;
                default -> ModrinthApiException.ErrorCode.INVALID_URL;
            };
            throw new ModrinthApiException(code, e.getMessage(), e);
        }
    }

    private byte[] sendWithRetry(HttpRequest request, URI uri) {
        int maxAttempts = config.maxRetries() + 1;
        ModrinthApiException lastEx = null;
        for (int attempt = 1; attempt <= maxAttempts; attempt++) {
            try {
                HttpResponse<byte[]> resp = httpClient.send(request, HttpResponse.BodyHandlers.ofByteArray());
                int status = resp.statusCode();
                byte[] body = resp.body() != null ? resp.body() : new byte[0];
                if (body.length > MAX_RESPONSE_BYTES) {
                    throw new ModrinthApiException(ModrinthApiException.ErrorCode.HTTP_ERROR, status,
                            "Modrinth API response exceeded maximum size (" + MAX_RESPONSE_BYTES + " bytes)");
                }
                if (status >= 200 && status < 300) {
                    return body;
                }
                boolean retryable = (status == 429 || (status >= 500 && status <= 599));
                ModrinthApiException.ErrorCode code = status == 429
                        ? ModrinthApiException.ErrorCode.RATE_LIMITED
                        : ModrinthApiException.ErrorCode.HTTP_ERROR;
                lastEx = new ModrinthApiException(code, status,
                        "Modrinth API returned HTTP " + status + " for " + uri.getRawPath());
                if (!retryable || attempt >= maxAttempts) {
                    throw lastEx;
                }
                long delayMs = computeRetryDelayMs(resp, attempt);
                sleepBounded(delayMs);
            } catch (ModrinthApiException e) {
                throw e;
            } catch (InterruptedException ie) {
                Thread.currentThread().interrupt();
                throw new ModrinthApiException(ModrinthApiException.ErrorCode.NETWORK_ERROR,
                        "Modrinth API request interrupted", ie);
            } catch (IOException ioe) {
                lastEx = new ModrinthApiException(ModrinthApiException.ErrorCode.NETWORK_ERROR,
                        "Modrinth API I/O error: " + ioe.getMessage(), ioe);
                if (attempt >= maxAttempts) {
                    throw lastEx;
                }
                sleepBounded(computeBackoffMs(attempt));
            }
        }
        throw lastEx != null ? lastEx
                : new ModrinthApiException(ModrinthApiException.ErrorCode.NETWORK_ERROR, "Modrinth API request failed");
    }

    private long computeRetryDelayMs(HttpResponse<?> resp, int attempt) {
        String retryAfter = resp.headers().firstValue("Retry-After").orElse(null);
        if (retryAfter != null && !retryAfter.isBlank()) {
            try {
                long seconds = Long.parseLong(retryAfter.trim());
                if (seconds >= 0L) {
                    return Math.min(MAX_RETRY_DELAY_MS, seconds * 1000L);
                }
            } catch (NumberFormatException ignored) {
            }
        }
        return computeBackoffMs(attempt);
    }

    private long computeBackoffMs(int attempt) {
        long base = config.initialBackoffMs();
        if (base <= 0L) {
            return 0L;
        }
        long shift = Math.min(attempt - 1, 6);
        return Math.min(MAX_RETRY_DELAY_MS, base * (1L << shift));
    }

    private static void sleepBounded(long millis) {
        if (millis <= 0L) {
            return;
        }
        try {
            Thread.sleep(millis);
        } catch (InterruptedException ie) {
            Thread.currentThread().interrupt();
            throw new ModrinthApiException(ModrinthApiException.ErrorCode.NETWORK_ERROR,
                    "Interrupted during Modrinth API retry backoff", ie);
        }
    }

    private ModrinthModels.SearchHit parseSearchHit(JsonValue.JsonObject obj) {
        String projectId = optStr(obj, "project_id", optStr(obj, "id", ""));
        return new ModrinthModels.SearchHit(
                projectId,
                optStr(obj, "slug", projectId),
                optStr(obj, "title", projectId),
                optStr(obj, "description", ""),
                optStr(obj, "project_type", "mod"),
                optStr(obj, "author", ""),
                optStr(obj, "icon_url", null),
                optLong(obj, "downloads", 0L),
                optStr(obj, "client_side", "unknown"),
                optStr(obj, "server_side", "unknown"),
                optStringList(obj.get("versions")),
                optStringList(obj.get("categories"))
        );
    }

    private ModrinthModels.ProjectInfo parseProjectInfo(JsonValue.JsonObject obj) {
        String id = optStr(obj, "id", "");
        return new ModrinthModels.ProjectInfo(
                id,
                optStr(obj, "slug", id),
                optStr(obj, "title", id),
                optStr(obj, "description", ""),
                optStr(obj, "project_type", "mod"),
                optStr(obj, "client_side", "unknown"),
                optStr(obj, "server_side", "unknown"),
                optStr(obj, "icon_url", null)
        );
    }

    private ModrinthModels.VersionInfo parseVersionInfo(JsonValue.JsonObject obj) {
        return parseVersionInfo(obj, false);
    }

    private ModrinthModels.VersionInfo parseVersionInfo(JsonValue.JsonObject obj, boolean preserveRawMetadata) {
        String id = optStr(obj, "id", "");
        String projectId = optStr(obj, "project_id", "");
        String name = optStr(obj, "name", id);
        String versionNumber = optStr(obj, "version_number", "");
        String versionType = optStr(obj, "version_type", preserveRawMetadata ? "" : "release");
        String datePublished = optStr(obj, "date_published", "");
        List<String> gameVersions = optStringList(obj.get("game_versions"));
        List<String> loaders = optStringList(obj.get("loaders"));

        List<ModrinthModels.VersionDependency> deps = new ArrayList<>();
        if (obj.get("dependencies") instanceof JsonValue.JsonArray depArr) {
            for (int i = 0; i < depArr.size(); i++) {
                if (depArr.get(i) instanceof JsonValue.JsonObject dObj) {
                    deps.add(new ModrinthModels.VersionDependency(
                            optStr(dObj, "version_id", null),
                            optStr(dObj, "project_id", null),
                            optStr(dObj, "file_name", null),
                            optStr(dObj, "dependency_type", "optional")
                    ));
                }
            }
        }

        List<ModrinthModels.VersionFile> files = new ArrayList<>();
        if (obj.get("files") instanceof JsonValue.JsonArray fArr) {
            for (int i = 0; i < fArr.size(); i++) {
                if (fArr.get(i) instanceof JsonValue.JsonObject fObj) {
                    String filename = optStr(fObj, "filename", "");
                    String rawUrl = optStr(fObj, "url", "");
                    if (filename.isBlank() || rawUrl.isBlank()) {
                        continue;
                    }
                    String effectiveUrl = preserveRawMetadata ? rawUrl : config.rewriteDownloadUrl(rawUrl);
                    long size = optLong(fObj, "size", -1L);
                    boolean primary = optBool(fObj, "primary", false);
                    String sha512 = null;
                    String sha1 = null;
                    if (fObj.get("hashes") instanceof JsonValue.JsonObject hObj) {
                        sha512 = optStr(hObj, "sha512", null);
                        sha1 = optStr(hObj, "sha1", null);
                    }
                    files.add(new ModrinthModels.VersionFile(filename, effectiveUrl, size, primary, sha512, sha1));
                }
            }
        }

        return new ModrinthModels.VersionInfo(
                id, projectId, name, versionNumber, versionType, datePublished,
                gameVersions, loaders, deps, files
        );
    }

    private static ModrinthModels.VersionFile findFileBySha512(ModrinthModels.VersionInfo vInfo, String sha512Lower) {
        for (ModrinthModels.VersionFile f : vInfo.files()) {
            if (f.sha512() != null && f.sha512().equalsIgnoreCase(sha512Lower)) {
                return f;
            }
        }
        return vInfo.primaryFile();
    }

    private static JsonValue.JsonObject parseJsonObject(byte[] body, String context) {
        try {
            return StrictJsonParser.parseObject(body);
        } catch (JsonParseException e) {
            throw new ModrinthApiException(ModrinthApiException.ErrorCode.PARSE_ERROR,
                    "Invalid JSON object from Modrinth (" + context + "): " + e.getMessage(), e);
        }
    }

    private static JsonValue parseJsonValue(byte[] body, String context) {
        try {
            return StrictJsonParser.parse(body);
        } catch (JsonParseException e) {
            throw new ModrinthApiException(ModrinthApiException.ErrorCode.PARSE_ERROR,
                    "Invalid JSON from Modrinth (" + context + "): " + e.getMessage(), e);
        }
    }

    private static String validatePathSegment(String raw, String field) {
        for (int i = 0; i < raw.length(); i++) {
            char c = raw.charAt(i);
            boolean ok = (c >= 'A' && c <= 'Z')
                    || (c >= 'a' && c <= 'z')
                    || (c >= '0' && c <= '9')
                    || c == '-' || c == '_' || c == '.';
            if (!ok) {
                throw new IllegalArgumentException("Illegal character in Modrinth " + field + ": " + raw);
            }
        }
        if (".".equals(raw) || "..".equals(raw)) {
            throw new IllegalArgumentException("Illegal Modrinth " + field + ": " + raw);
        }
        return raw;
    }

    private static String urlEncode(String value) {
        return URLEncoder.encode(value, StandardCharsets.UTF_8);
    }

    private static String optStr(JsonValue.JsonObject obj, String key, String fallback) {
        JsonValue val = obj.get(key);
        return (val instanceof JsonValue.JsonString s) ? s.value() : fallback;
    }

    private static int optInt(JsonValue.JsonObject obj, String key, int fallback) {
        JsonValue val = obj.get(key);
        if (val instanceof JsonValue.JsonNumber n && n.isInteger()) {
            try {
                return n.asIntExact();
            } catch (NumberFormatException ignored) {
            }
        }
        return fallback;
    }

    private static long optLong(JsonValue.JsonObject obj, String key, long fallback) {
        JsonValue val = obj.get(key);
        if (val instanceof JsonValue.JsonNumber n && n.isInteger()) {
            try {
                return n.asLongExact();
            } catch (NumberFormatException ignored) {
            }
        }
        return fallback;
    }

    private static boolean optBool(JsonValue.JsonObject obj, String key, boolean fallback) {
        JsonValue val = obj.get(key);
        return (val instanceof JsonValue.JsonBoolean b) ? b.value() : fallback;
    }

    private static List<String> optStringList(JsonValue val) {
        if (!(val instanceof JsonValue.JsonArray arr)) {
            return List.of();
        }
        List<String> out = new ArrayList<>(arr.size());
        for (int i = 0; i < arr.size(); i++) {
            if (arr.get(i) instanceof JsonValue.JsonString s) {
                out.add(s.value());
            }
        }
        return out;
    }
}
