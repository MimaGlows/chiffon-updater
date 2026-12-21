package dev.chiffonupdater.server.workbench;

import dev.chiffonupdater.core.json.JsonParseException;
import dev.chiffonupdater.core.json.JsonValue;
import dev.chiffonupdater.core.json.StrictJsonParser;
import dev.chiffonupdater.core.mod.ModLoaderType;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.net.URI;
import java.net.URLEncoder;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Objects;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Queries official mod loader metadata APIs (Fabric Meta, NeoForge Maven, Forge Promotions/Maven)
 * to return supported loader versions for a given Minecraft version, with in-memory TTL caching
 * and graceful offline fallback.
 */
public final class LoaderVersionLookupService {
    private static final Duration HTTP_TIMEOUT = Duration.ofSeconds(4);
    private static final Duration CACHE_TTL = Duration.ofMinutes(15);
    private static final int MAX_RESPONSE_BYTES = 4 * 1024 * 1024;
    private static final int MAX_RETURNED_VERSIONS = 60;
    private static final String USER_AGENT = "ChiffonUpdater-Workbench/1.0 (Java 21)";

    private static final String FABRIC_META_BASE = "https://meta.fabricmc.net/v2/versions/loader/";
    private static final String NEOFORGE_MAVEN_URL = "https://maven.neoforged.net/api/maven/versions/releases/net/neoforged/neoforge";
    private static final String NEOFORGE_LEGACY_1201_URL = "https://maven.neoforged.net/api/maven/versions/releases/net/neoforged/forge";
    private static final String FORGE_PROMOTIONS_URL = "https://files.minecraftforge.net/net/minecraftforge/forge/promotions_slim.json";
    private static final String FORGE_MAVEN_XML_URL = "https://maven.minecraftforge.net/net/minecraftforge/forge/maven-metadata.xml";

    private static final Pattern XML_VERSION_PATTERN = Pattern.compile("<version>([^<]+)</version>");

    public record LookupResult(
            String loader,
            String mcVersion,
            List<String> versions,
            String recommended,
            String latest,
            boolean offlineFallback,
            String message
    ) {
        public JsonValue.JsonObject toJson() {
            Map<String, JsonValue> m = new LinkedHashMap<>();
            m.put("loader", new JsonValue.JsonString(loader));
            m.put("mc_version", new JsonValue.JsonString(mcVersion));
            m.put("versions", WorkspaceModels.stringListJson(versions));
            m.put("recommended", WorkspaceModels.strOrNull(recommended));
            m.put("latest", WorkspaceModels.strOrNull(latest));
            m.put("offline_fallback", new JsonValue.JsonBoolean(offlineFallback));
            m.put("message", WorkspaceModels.strOrNull(message));
            return new JsonValue.JsonObject(m);
        }
    }

    @FunctionalInterface
    public interface RemoteFetcher {
        byte[] fetchGet(URI uri) throws IOException, InterruptedException;
    }

    private record CacheEntry(LookupResult result, Instant expiresAt) {
    }

    private final RemoteFetcher fetcher;
    private final Clock clock;
    private final ConcurrentHashMap<String, CacheEntry> cache = new ConcurrentHashMap<>();

    public LoaderVersionLookupService() {
        this(defaultFetcher(), Clock.systemUTC());
    }

    public LoaderVersionLookupService(RemoteFetcher fetcher, Clock clock) {
        this.fetcher = Objects.requireNonNull(fetcher, "fetcher");
        this.clock = Objects.requireNonNull(clock, "clock");
    }

    private static RemoteFetcher defaultFetcher() {
        HttpClient client = HttpClient.newBuilder()
                .connectTimeout(HTTP_TIMEOUT)
                .followRedirects(HttpClient.Redirect.NORMAL)
                .build();
        return uri -> {
            HttpRequest req = HttpRequest.newBuilder(uri)
                    .timeout(HTTP_TIMEOUT)
                    .header("User-Agent", USER_AGENT)
                    .header("Accept", "application/json, application/xml, text/xml;q=0.9, */*;q=0.8")
                    .GET()
                    .build();
            HttpResponse<InputStream> resp = client.send(req, HttpResponse.BodyHandlers.ofInputStream());
            if (resp.statusCode() != 200) {
                try (InputStream ignored = resp.body()) {
                    // drain/close
                }
                throw new IOException("HTTP " + resp.statusCode() + " from " + uri.getHost());
            }
            try (InputStream in = resp.body()) {
                return readBounded(in, MAX_RESPONSE_BYTES);
            }
        };
    }

    public LookupResult lookup(ModLoaderType loader, String rawMcVersion) {
        String mc = rawMcVersion != null ? rawMcVersion.trim() : "";
        if (loader == null || loader == ModLoaderType.VANILLA || loader == ModLoaderType.UNKNOWN) {
            return new LookupResult(
                    loader != null ? loader.jsonValue() : "vanilla",
                    mc,
                    List.of(),
                    null,
                    null,
                    false,
                    null
            );
        }
        if (mc.isEmpty() || mc.length() > 64 || !mc.matches("^[A-Za-z0-9._-]+$")) {
            return new LookupResult(loader.jsonValue(), mc, List.of(), null, null, false, "请输入有效的 Minecraft 版本号");
        }

        String cacheKey = loader.jsonValue() + "|" + mc.toLowerCase(Locale.ROOT);
        Instant now = clock.instant();
        CacheEntry cached = cache.get(cacheKey);
        if (cached != null && now.isBefore(cached.expiresAt())) {
            return cached.result();
        }

        LookupResult fresh;
        try {
            fresh = switch (loader) {
                case FABRIC -> lookupFabric(mc);
                case NEOFORGE -> lookupNeoForge(mc);
                case FORGE -> lookupForge(mc);
                default -> new LookupResult(loader.jsonValue(), mc, List.of(), null, null, false, null);
            };
            if (!fresh.offlineFallback()) {
                cache.put(cacheKey, new CacheEntry(fresh, now.plus(CACHE_TTL)));
            }
        } catch (Exception ex) {
            fresh = new LookupResult(
                    loader.jsonValue(),
                    mc,
                    List.of(),
                    null,
                    null,
                    true,
                    "暂未能连接到官方版本源，可手动输入加载器版本。"
            );
        }
        return fresh;
    }

    private LookupResult lookupFabric(String mcVersion) throws IOException, InterruptedException {
        URI uri = URI.create(FABRIC_META_BASE + URLEncoder.encode(mcVersion, StandardCharsets.UTF_8));
        byte[] raw = fetcher.fetchGet(uri);
        JsonValue parsed;
        try {
            parsed = StrictJsonParser.parse(raw);
        } catch (JsonParseException e) {
            throw new IOException("Invalid Fabric Meta JSON", e);
        }
        if (!(parsed instanceof JsonValue.JsonArray arr)) {
            throw new IOException("Expected JSON array from Fabric Meta");
        }
        List<String> versions = new ArrayList<>();
        Set<String> seen = new LinkedHashSet<>();
        String recommended = null;
        String latest = null;
        for (int i = 0; i < arr.size() && versions.size() < MAX_RETURNED_VERSIONS; i++) {
            if (arr.get(i) instanceof JsonValue.JsonObject item
                    && item.get("loader") instanceof JsonValue.JsonObject loaderObj
                    && loaderObj.get("version") instanceof JsonValue.JsonString verStr) {
                String v = verStr.value().trim();
                if (v.isEmpty() || !seen.add(v)) continue;
                versions.add(v);
                if (latest == null) {
                    latest = v;
                }
                boolean stable = loaderObj.get("stable") instanceof JsonValue.JsonBoolean b && b.value();
                if (recommended == null && stable) {
                    recommended = v;
                }
            }
        }
        if (recommended == null) {
            recommended = latest;
        }
        String msg = versions.isEmpty() ? ("未找到适配 MC " + mcVersion + " 的 Fabric 版本，可手动输入。") : null;
        return new LookupResult("fabric", mcVersion, List.copyOf(versions), recommended, latest, false, msg);
    }

    private LookupResult lookupNeoForge(String mcVersion) throws IOException, InterruptedException {
        if ("1.20.1".equals(mcVersion)) {
            return lookupLegacyNeoForge1201(mcVersion);
        }
        String prefix = deriveNeoForgePrefix(mcVersion);
        if (prefix == null) {
            return new LookupResult(
                    "neoforge", mcVersion, List.of(), null, null, false,
                    "NeoForge 不支持 MC " + mcVersion + "（NeoForge 适用于 1.20.1 及以上版本）。"
            );
        }
        byte[] raw = fetcher.fetchGet(URI.create(NEOFORGE_MAVEN_URL));
        JsonValue.JsonObject root;
        try {
            root = StrictJsonParser.parseObject(raw);
        } catch (JsonParseException e) {
            throw new IOException("Invalid NeoForge Maven JSON", e);
        }
        List<String> matched = new ArrayList<>();
        if (root.get("versions") instanceof JsonValue.JsonArray arr) {
            for (int i = 0; i < arr.size(); i++) {
                if (arr.get(i) instanceof JsonValue.JsonString s) {
                    String v = s.value().trim();
                    if (v.startsWith(prefix)) {
                        matched.add(v);
                    }
                }
            }
        }
        // Maven list is oldest-first; reverse so newest versions are first
        Collections.reverse(matched);
        if (matched.size() > MAX_RETURNED_VERSIONS) {
            matched = new ArrayList<>(matched.subList(0, MAX_RETURNED_VERSIONS));
        }
        String latest = matched.isEmpty() ? null : matched.get(0);
        String recommended = null;
        for (String v : matched) {
            String lower = v.toLowerCase(Locale.ROOT);
            if (!lower.contains("beta") && !lower.contains("alpha") && !lower.contains("snapshot")) {
                recommended = v;
                break;
            }
        }
        if (recommended == null) {
            recommended = latest;
        }
        String msg = matched.isEmpty() ? ("未找到适配 MC " + mcVersion + " 的 NeoForge 版本，可手动输入。") : null;
        return new LookupResult("neoforge", mcVersion, List.copyOf(matched), recommended, latest, false, msg);
    }

    private LookupResult lookupLegacyNeoForge1201(String mcVersion) throws IOException, InterruptedException {
        byte[] raw = fetcher.fetchGet(URI.create(NEOFORGE_LEGACY_1201_URL));
        JsonValue.JsonObject root;
        try {
            root = StrictJsonParser.parseObject(raw);
        } catch (JsonParseException e) {
            throw new IOException("Invalid NeoForge 1.20.1 Maven JSON", e);
        }
        List<String> matched = new ArrayList<>();
        if (root.get("versions") instanceof JsonValue.JsonArray arr) {
            for (int i = 0; i < arr.size(); i++) {
                if (arr.get(i) instanceof JsonValue.JsonString s) {
                    String v = s.value().trim();
                    if (v.startsWith("1.20.1-")) {
                        matched.add(v.substring("1.20.1-".length()));
                    }
                }
            }
        }
        Collections.reverse(matched);
        if (matched.size() > MAX_RETURNED_VERSIONS) {
            matched = new ArrayList<>(matched.subList(0, MAX_RETURNED_VERSIONS));
        }
        String latest = matched.isEmpty() ? null : matched.get(0);
        String msg = matched.isEmpty() ? ("未找到适配 MC 1.20.1 的 NeoForge 版本，可手动输入。") : null;
        return new LookupResult("neoforge", mcVersion, List.copyOf(matched), latest, latest, false, msg);
    }

    static String deriveNeoForgePrefix(String mcVersion) {
        if (mcVersion == null || mcVersion.isBlank()) return null;
        String core = mcVersion.trim().split("-", 2)[0];
        String[] parts = core.split("\\.");
        if (parts.length < 2) return null;
        try {
            int first = Integer.parseInt(parts[0]);
            if (first >= 26) {
                return core + ".";
            }
            if (first == 1) {
                int minor = Integer.parseInt(parts[1]);
                if (minor < 20) return null;
                int patch = parts.length >= 3 ? Integer.parseInt(parts[2]) : 0;
                return minor + "." + patch + ".";
            }
        } catch (NumberFormatException ignored) {
            return null;
        }
        return null;
    }

    private LookupResult lookupForge(String mcVersion) throws IOException, InterruptedException {
        String recommended = null;
        String latest = null;
        try {
            byte[] promoRaw = fetcher.fetchGet(URI.create(FORGE_PROMOTIONS_URL));
            JsonValue.JsonObject promoRoot = StrictJsonParser.parseObject(promoRaw);
            if (promoRoot.get("promos") instanceof JsonValue.JsonObject promos) {
                if (promos.get(mcVersion + "-recommended") instanceof JsonValue.JsonString s && !s.value().isBlank()) {
                    recommended = s.value().trim();
                }
                if (promos.get(mcVersion + "-latest") instanceof JsonValue.JsonString s && !s.value().isBlank()) {
                    latest = s.value().trim();
                }
            }
        } catch (IOException | JsonParseException ignored) {
            // Best-effort promos lookup; still try Maven metadata below
        }

        List<String> mavenMatched = new ArrayList<>();
        try {
            byte[] xmlRaw = fetcher.fetchGet(URI.create(FORGE_MAVEN_XML_URL));
            String xml = new String(xmlRaw, StandardCharsets.UTF_8);
            String targetPrefix = mcVersion + "-";
            Matcher m = XML_VERSION_PATTERN.matcher(xml);
            while (m.find()) {
                String full = m.group(1).trim();
                if (full.startsWith(targetPrefix)) {
                    String loaderVer = full.substring(targetPrefix.length());
                    // Strip trailing -<mcVersion> suffix seen in some 1.7.10/1.8.9 artifacts
                    if (loaderVer.endsWith("-" + mcVersion)) {
                        loaderVer = loaderVer.substring(0, loaderVer.length() - ("-" + mcVersion).length());
                    }
                    if (!loaderVer.isBlank()) {
                        mavenMatched.add(loaderVer);
                    }
                }
            }
        } catch (IOException ignored) {
            if (recommended == null && latest == null) {
                throw ignored;
            }
        }

        Set<String> ordered = new LinkedHashSet<>();
        if (recommended != null) ordered.add(recommended);
        if (latest != null) ordered.add(latest);
        // Maven metadata for Forge is newest-first on newer versions or oldest-first depending on mirror;
        // deduplicate keeping promo items at top
        for (String v : mavenMatched) {
            if (ordered.size() >= MAX_RETURNED_VERSIONS) break;
            ordered.add(v);
        }
        if (latest == null && !ordered.isEmpty()) {
            latest = ordered.iterator().next();
        }
        if (recommended == null) {
            recommended = latest;
        }
        List<String> versions = List.copyOf(ordered);
        String msg = versions.isEmpty() ? ("未找到适配 MC " + mcVersion + " 的 Forge 版本，可手动输入。") : null;
        return new LookupResult("forge", mcVersion, versions, recommended, latest, false, msg);
    }

    private static byte[] readBounded(InputStream in, int maxBytes) throws IOException {
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        byte[] buf = new byte[16 * 1024];
        int total = 0;
        int n;
        while ((n = in.read(buf)) != -1) {
            total += n;
            if (total > maxBytes) {
                throw new IOException("Remote metadata exceeds " + maxBytes + " bytes limit");
            }
            out.write(buf, 0, n);
        }
        return out.toByteArray();
    }
}
