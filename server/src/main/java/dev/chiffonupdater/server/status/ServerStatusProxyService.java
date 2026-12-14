package dev.chiffonupdater.server.status;

import dev.chiffonupdater.core.handshake.MaintenanceStatus;
import dev.chiffonupdater.core.json.JsonValue;
import dev.chiffonupdater.core.status.MinecraftSlpClient;
import dev.chiffonupdater.core.status.SlpProbeConfig;
import dev.chiffonupdater.core.status.SlpStatusResult;

import java.time.Clock;
import java.time.Instant;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.TimeoutException;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.function.Supplier;

/**
 * L2 real-time Minecraft status proxy service backing {@code GET /api/v1/status} and admin-only
 * {@code POST /api/workbench/status/test}.
 *
 * <p>Enforces all three L2 security red lines:
 * <ol>
 *   <li><b>Never authoritative</b>: responses are unsigned, always carry {@code "advisory_only": true},
 *       and never contain release URLs, manifest hashes, or update commands.</li>
 *   <li><b>Zero SSRF / zero topology leakage</b>: public queries strictly target server-configured
 *       whitelisted IDs; responses NEVER include internal {@code host}, {@code port}, IPs, or raw
 *       socket exception text.</li>
 *   <li><b>Anti-amplification</b>: per-target TTL cache (default 20s, bounded 5s..120s) + Single-Flight
 *       concurrent request coalescing ensures at most 1 live SLP probe per target per TTL window.</li>
 * </ol>
 */
public final class ServerStatusProxyService implements AutoCloseable {
    public static final int CURRENT_SCHEMA_VERSION = 1;
    public static final int DEFAULT_CACHE_TTL_SECONDS = 20;
    public static final int MIN_CACHE_TTL_SECONDS = 5;
    public static final int MAX_CACHE_TTL_SECONDS = 120;
    private static final int PROBE_POOL_THREADS = 4;

    public record EffectiveStatusSettings(
            boolean enabled,
            int cacheTtlSeconds,
            List<StatusTargetConfig> targets
    ) {
        public EffectiveStatusSettings {
            cacheTtlSeconds = clampTtlSeconds(cacheTtlSeconds);
            targets = List.copyOf(Objects.requireNonNullElse(targets, List.of()));
        }
    }

    public record SanitizedTargetStatus(
            String id,
            String name,
            boolean primary,
            String status,
            boolean reachable,
            int online,
            int max,
            long latencyMs,
            String motd,
            String version,
            String probedAt,
            String errorCode
    ) {
        public JsonValue.JsonObject toPublicJson() {
            Map<String, JsonValue> m = new LinkedHashMap<>();
            m.put("id", new JsonValue.JsonString(id));
            m.put("name", new JsonValue.JsonString(name));
            m.put("primary", JsonValue.JsonBoolean.of(primary));
            m.put("status", new JsonValue.JsonString(status));
            m.put("reachable", JsonValue.JsonBoolean.of(reachable));
            m.put("online", JsonValue.JsonNumber.of(online));
            m.put("max", JsonValue.JsonNumber.of(max));
            m.put("latency_ms", JsonValue.JsonNumber.of(latencyMs));
            if (motd != null && !motd.isEmpty()) {
                m.put("motd", new JsonValue.JsonString(motd));
            }
            if (version != null && !version.isEmpty()) {
                m.put("version", new JsonValue.JsonString(version));
            }
            m.put("probed_at", new JsonValue.JsonString(probedAt));
            if (!reachable && errorCode != null && !errorCode.isEmpty()) {
                m.put("error_code", new JsonValue.JsonString(errorCode));
            }
            return new JsonValue.JsonObject(m);
        }
    }

    public record StatusQueryResponse(
            int httpStatus,
            JsonValue.JsonObject body
    ) {
    }

    private record CachedProbe(
            String hostPortKey,
            SlpStatusResult result,
            long probedEpochMillis
    ) {
    }

    private final MinecraftSlpClient slpClient;
    private final SlpProbeConfig defaultProbeConfig;
    private final Clock clock;
    private final Supplier<EffectiveStatusSettings> settingsSupplier;
    private final Supplier<MaintenanceStatus> maintenanceSupplier;
    private final ConcurrentHashMap<String, CachedProbe> cache = new ConcurrentHashMap<>();
    private final ConcurrentHashMap<String, CompletableFuture<SlpStatusResult>> inFlight = new ConcurrentHashMap<>();
    private final ExecutorService probeExecutor;

    public ServerStatusProxyService(
            MinecraftSlpClient slpClient,
            SlpProbeConfig defaultProbeConfig,
            Clock clock,
            Supplier<EffectiveStatusSettings> settingsSupplier,
            Supplier<MaintenanceStatus> maintenanceSupplier
    ) {
        this.slpClient = Objects.requireNonNull(slpClient, "slpClient");
        this.defaultProbeConfig = defaultProbeConfig != null ? defaultProbeConfig : SlpProbeConfig.defaults();
        this.clock = Objects.requireNonNull(clock, "clock");
        this.settingsSupplier = Objects.requireNonNull(settingsSupplier, "settingsSupplier");
        this.maintenanceSupplier = Objects.requireNonNull(maintenanceSupplier, "maintenanceSupplier");
        AtomicInteger tid = new AtomicInteger(1);
        this.probeExecutor = Executors.newFixedThreadPool(PROBE_POOL_THREADS, r -> {
            Thread t = new Thread(r, "chiffon-slp-probe-" + tid.getAndIncrement());
            t.setDaemon(true);
            return t;
        });
    }

    public static int clampTtlSeconds(int raw) {
        if (raw <= 0) {
            return DEFAULT_CACHE_TTL_SECONDS;
        }
        return Math.max(MIN_CACHE_TTL_SECONDS, Math.min(MAX_CACHE_TTL_SECONDS, raw));
    }

    /**
     * Public {@code GET /api/v1/status} query (optional {@code targetIdFilter} strictly matched against
     * server-configured whitelisted IDs).
     */
    public StatusQueryResponse queryPublicStatus(String targetIdFilter) {
        Instant now = clock.instant();
        MaintenanceStatus maintenance = maintenanceSupplier.get();
        if (maintenance != null && maintenance.enabled()) {
            return new StatusQueryResponse(200, buildMaintenanceResponse(maintenance, now));
        }

        EffectiveStatusSettings settings = settingsSupplier.get();
        List<StatusTargetConfig> enabledTargets = new ArrayList<>();
        if (settings != null && settings.enabled()) {
            for (StatusTargetConfig t : settings.targets()) {
                if (t.enabled()) {
                    enabledTargets.add(t);
                }
            }
        }

        int ttlSeconds = settings != null ? settings.cacheTtlSeconds() : DEFAULT_CACHE_TTL_SECONDS;

        if (targetIdFilter != null && !targetIdFilter.isBlank()) {
            String trimmed = targetIdFilter.trim();
            StatusTargetConfig matched = null;
            for (StatusTargetConfig t : enabledTargets) {
                if (t.id().equals(trimmed)) {
                    matched = t;
                    break;
                }
            }
            if (matched == null) {
                Map<String, JsonValue> err = new LinkedHashMap<>();
                err.put("schema_version", JsonValue.JsonNumber.of(CURRENT_SCHEMA_VERSION));
                err.put("advisory_only", JsonValue.JsonBoolean.TRUE);
                err.put("error", new JsonValue.JsonString("unknown_status_target"));
                err.put("message", new JsonValue.JsonString("Requested status target is not configured or not enabled"));
                return new StatusQueryResponse(404, new JsonValue.JsonObject(err));
            }
            enabledTargets = List.of(matched);
        }

        if (enabledTargets.isEmpty()) {
            return new StatusQueryResponse(200, buildEmptyResponse(ttlSeconds, now));
        }

        // Launch or join Single-Flight probes concurrently for all requested whitelisted targets
        List<CompletableFuture<SlpStatusResult>> futures = new ArrayList<>(enabledTargets.size());
        for (StatusTargetConfig target : enabledTargets) {
            futures.add(probeWithCacheAndSingleFlight(target, ttlSeconds));
        }

        List<SanitizedTargetStatus> sanitizedTargets = new ArrayList<>(enabledTargets.size());
        boolean hasAnyPrimary = enabledTargets.stream().anyMatch(StatusTargetConfig::primary);

        int aggregatedOnline = 0;
        int aggregatedMax = 0;
        int totalReachable = 0;
        int primaryCount = 0;
        int primaryReachable = 0;
        String primaryMotd = "";
        String primaryVersion = "";
        long primaryLatency = -1L;

        long waitBudgetMs = (long) defaultProbeConfig.connectTimeoutMs() + defaultProbeConfig.readTimeoutMs() + 1_500L;
        for (int i = 0; i < enabledTargets.size(); i++) {
            StatusTargetConfig target = enabledTargets.get(i);
            SlpStatusResult res = awaitSafely(futures.get(i), waitBudgetMs, now);
            String targetState = res.reachable() ? "ONLINE" : "OFFLINE";
            SanitizedTargetStatus view = new SanitizedTargetStatus(
                    target.id(),
                    target.name(),
                    target.primary(),
                    targetState,
                    res.reachable(),
                    res.onlinePlayers(),
                    res.maxPlayers(),
                    res.latencyMs(),
                    res.motdPlain(),
                    res.versionName(),
                    res.probedAt().toString(),
                    res.reachable() ? "" : res.errorCode().name()
            );
            sanitizedTargets.add(view);

            if (target.primary()) {
                primaryCount++;
            }
            if (res.reachable()) {
                totalReachable++;
                if (target.primary()) {
                    primaryReachable++;
                }
                // Velocity proxy double-count prevention:
                // When one or more targets are marked primary=true, sum ONLY primary targets at top level.
                if (!hasAnyPrimary || target.primary()) {
                    aggregatedOnline += res.onlinePlayers();
                    aggregatedMax += res.maxPlayers();
                    if (primaryMotd.isEmpty() && !res.motdPlain().isEmpty()) {
                        primaryMotd = res.motdPlain();
                    }
                    if (primaryVersion.isEmpty() && !res.versionName().isEmpty()) {
                        primaryVersion = res.versionName();
                    }
                    if (primaryLatency < 0L || (res.latencyMs() >= 0L && res.latencyMs() < primaryLatency)) {
                        primaryLatency = res.latencyMs();
                    }
                }
            }
        }

        String overallStatus;
        if (totalReachable == 0) {
            overallStatus = "OFFLINE";
        } else if (hasAnyPrimary) {
            overallStatus = (primaryReachable == primaryCount && totalReachable == enabledTargets.size())
                    ? "ONLINE"
                    : "DEGRADED";
        } else {
            overallStatus = (totalReachable == enabledTargets.size()) ? "ONLINE" : "DEGRADED";
        }

        Map<String, JsonValue> root = new LinkedHashMap<>();
        root.put("schema_version", JsonValue.JsonNumber.of(CURRENT_SCHEMA_VERSION));
        root.put("advisory_only", JsonValue.JsonBoolean.TRUE);
        root.put("status", new JsonValue.JsonString(overallStatus));
        root.put("online_players", JsonValue.JsonNumber.of(aggregatedOnline));
        root.put("max_players", JsonValue.JsonNumber.of(aggregatedMax));
        root.put("aggregation_mode", new JsonValue.JsonString(hasAnyPrimary ? "primary_only" : "sum_all"));
        if (!primaryMotd.isEmpty()) {
            root.put("motd", new JsonValue.JsonString(primaryMotd));
        }
        if (!primaryVersion.isEmpty()) {
            root.put("version", new JsonValue.JsonString(primaryVersion));
        }
        if (primaryLatency >= 0L) {
            root.put("latency_ms", JsonValue.JsonNumber.of(primaryLatency));
        }
        root.put("cache_ttl_seconds", JsonValue.JsonNumber.of(ttlSeconds));
        root.put("updated_at", new JsonValue.JsonString(now.toString()));

        List<JsonValue> targetArr = new ArrayList<>(sanitizedTargets.size());
        for (SanitizedTargetStatus t : sanitizedTargets) {
            targetArr.add(t.toPublicJson());
        }
        root.put("targets", new JsonValue.JsonArray(targetArr));
        return new StatusQueryResponse(200, new JsonValue.JsonObject(root));
    }

    /**
     * Admin-only live diagnostic probe (invoked ONLY from loopback/authenticated admin port
     * {@code POST /api/workbench/status/test}). Bypasses TTL cache and returns full SLP diagnostics.
     */
    public SlpStatusResult diagnoseDirect(String host, int port, Optional<Integer> protocolOverride) {
        SlpProbeConfig cfg = protocolOverride.isPresent()
                ? defaultProbeConfig.withProtocolVersion(protocolOverride.get())
                : defaultProbeConfig;
        return slpClient.probe(host, port, cfg);
    }

    public void invalidateCache() {
        cache.clear();
    }

    private CompletableFuture<SlpStatusResult> probeWithCacheAndSingleFlight(
            StatusTargetConfig target,
            int ttlSeconds
    ) {
        long nowMs = clock.millis();
        long ttlMs = ttlSeconds * 1000L;
        String hostPortKey = target.host() + ":" + target.port();

        CachedProbe cached = cache.get(target.id());
        if (cached != null
                && cached.hostPortKey().equals(hostPortKey)
                && (nowMs - cached.probedEpochMillis()) < ttlMs) {
            return CompletableFuture.completedFuture(cached.result());
        }

        // Single-Flight coalescing: only the thread winning putIfAbsent triggers a real TCP SLP probe
        CompletableFuture<SlpStatusResult> candidate = new CompletableFuture<>();
        CompletableFuture<SlpStatusResult> existing = inFlight.putIfAbsent(target.id(), candidate);
        if (existing != null) {
            return existing;
        }

        try {
            probeExecutor.execute(() -> {
                try {
                    SlpStatusResult fresh = slpClient.probe(target.host(), target.port(), defaultProbeConfig);
                    cache.put(target.id(), new CachedProbe(hostPortKey, fresh, clock.millis()));
                    candidate.complete(fresh);
                } catch (Throwable t) {
                    SlpStatusResult fail = SlpStatusResult.unreachable(SlpStatusResult.ErrorCode.IO_ERROR, clock.instant());
                    candidate.complete(fail);
                } finally {
                    inFlight.remove(target.id(), candidate);
                }
            });
        } catch (RuntimeException rejected) {
            inFlight.remove(target.id(), candidate);
            SlpStatusResult fail = SlpStatusResult.unreachable(SlpStatusResult.ErrorCode.IO_ERROR, clock.instant());
            candidate.complete(fail);
        }
        return candidate;
    }

    private static SlpStatusResult awaitSafely(CompletableFuture<SlpStatusResult> future, long budgetMs, Instant fallbackTime) {
        try {
            return future.get(budgetMs, TimeUnit.MILLISECONDS);
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            return SlpStatusResult.unreachable(SlpStatusResult.ErrorCode.IO_ERROR, fallbackTime);
        } catch (TimeoutException e) {
            return SlpStatusResult.unreachable(SlpStatusResult.ErrorCode.READ_TIMEOUT, fallbackTime);
        } catch (ExecutionException e) {
            return SlpStatusResult.unreachable(SlpStatusResult.ErrorCode.IO_ERROR, fallbackTime);
        }
    }

    private static JsonValue.JsonObject buildMaintenanceResponse(MaintenanceStatus maintenance, Instant now) {
        Map<String, JsonValue> root = new LinkedHashMap<>();
        root.put("schema_version", JsonValue.JsonNumber.of(CURRENT_SCHEMA_VERSION));
        root.put("advisory_only", JsonValue.JsonBoolean.TRUE);
        root.put("status", new JsonValue.JsonString("MAINTENANCE"));
        root.put("online_players", JsonValue.JsonNumber.of(0));
        root.put("max_players", JsonValue.JsonNumber.of(0));
        root.put("maintenance", maintenance.toJson());
        root.put("updated_at", new JsonValue.JsonString(now.toString()));
        root.put("targets", new JsonValue.JsonArray(List.of()));
        return new JsonValue.JsonObject(root);
    }

    private static JsonValue.JsonObject buildEmptyResponse(int ttlSeconds, Instant now) {
        Map<String, JsonValue> root = new LinkedHashMap<>();
        root.put("schema_version", JsonValue.JsonNumber.of(CURRENT_SCHEMA_VERSION));
        root.put("advisory_only", JsonValue.JsonBoolean.TRUE);
        root.put("status", new JsonValue.JsonString("UNCONFIGURED"));
        root.put("online_players", JsonValue.JsonNumber.of(0));
        root.put("max_players", JsonValue.JsonNumber.of(0));
        root.put("cache_ttl_seconds", JsonValue.JsonNumber.of(ttlSeconds));
        root.put("updated_at", new JsonValue.JsonString(now.toString()));
        root.put("targets", new JsonValue.JsonArray(List.of()));
        return new JsonValue.JsonObject(root);
    }

    @Override
    public void close() {
        probeExecutor.shutdownNow();
    }
}
