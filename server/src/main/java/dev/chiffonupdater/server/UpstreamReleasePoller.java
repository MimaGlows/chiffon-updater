package dev.chiffonupdater.server;

import dev.chiffonupdater.core.bootstrap.BootstrapException;
import dev.chiffonupdater.core.bootstrap.SsrfGuard;
import dev.chiffonupdater.core.crypto.SignatureVerificationResult;
import dev.chiffonupdater.core.crypto.TrustedKeyRing;
import dev.chiffonupdater.core.json.JsonParseException;
import dev.chiffonupdater.core.json.JsonValue;
import dev.chiffonupdater.core.json.StrictJsonParser;
import dev.chiffonupdater.core.packwiz.PackUrlEncoder;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.Objects;
import java.util.Optional;
import java.util.OptionalLong;
import java.util.concurrent.Executors;
import java.util.concurrent.ScheduledExecutorService;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicReference;
import java.util.concurrent.locks.ReentrantLock;
import java.util.function.Consumer;
import java.util.logging.Logger;

/**
 * Vendor-neutral HTTPS upstream poller using standard {@code ETag} ({@code If-None-Match}) and
 * {@code If-Modified-Since} conditional GET requests (P0-3).
 *
 * <p>Security &amp; reliability guarantees:
 * <ul>
 *   <li>Every hop (including up to 3 manual redirects) is validated through {@link SsrfGuard}</li>
 *   <li>Strict response byte caps prevent OOM ({@value #MAX_RELEASE_BYTES} bytes for release.json,
 *       {@value #MAX_BOOTSTRAP_BYTES} bytes for chiffon.json, {@value #MAX_SIGNATURE_BYTES} bytes for .sig)</li>
 *   <li>Verifies raw untouched bytes using Key A <strong>public keys only</strong> before atomic state swap</li>
 *   <li>Retains the last verified valid cache and logs a {@code WARN} on any network, SSRF, or signature failure</li>
 * </ul>
 */
public final class UpstreamReleasePoller {
    private static final Logger LOG = Logger.getLogger(UpstreamReleasePoller.class.getName());
    private static final String USER_AGENT = "ChiffonServer/1.0 (Java 21)";
    private static final int MAX_REDIRECTS = 3;
    private static final Duration REQUEST_TIMEOUT = Duration.ofSeconds(15);

    public static final int MAX_RELEASE_BYTES = 1024 * 1024;
    public static final int MAX_BOOTSTRAP_BYTES = 256 * 1024;
    public static final int MAX_SIGNATURE_BYTES = 4 * 1024;
    public static final Duration MANUAL_REFRESH_COOLDOWN = Duration.ofSeconds(5);

    /**
     * Thrown by {@link #triggerManualRefresh()} when an upstream sync is already in progress
     * or within the minimum manual refresh cooldown window.
     */
    public static final class RefreshThrottledException extends RuntimeException {
        private final int retryAfterSeconds;
        private final boolean inProgress;

        public RefreshThrottledException(int retryAfterSeconds, boolean inProgress, String message) {
            super(message);
            this.retryAfterSeconds = Math.max(1, retryAfterSeconds);
            this.inProgress = inProgress;
        }

        public int retryAfterSeconds() {
            return retryAfterSeconds;
        }

        public boolean inProgress() {
            return inProgress;
        }
    }

    @FunctionalInterface
    public interface ReleaseApplier {
        /**
         * Applies a Key A verified release to server state, returning the committed version string.
         */
        String applyVerifiedRelease(byte[] rawReleaseBytes, String sigBase64) throws IOException;
    }

    public record BootstrapCache(byte[] jsonBytes, byte[] sigBytes, String etag, Instant updatedAt) {
        public BootstrapCache {
            jsonBytes = Objects.requireNonNull(jsonBytes, "jsonBytes").clone();
            sigBytes = Objects.requireNonNull(sigBytes, "sigBytes").clone();
        }
    }

    public record SyncStatus(
            boolean configured,
            String releaseUrl,
            int pollIntervalSeconds,
            String syncedVersion,
            Instant lastSyncAt,
            String lastResult,
            String lastMessage,
            String etag
    ) {
        public static SyncStatus unconfigured() {
            return new SyncStatus(false, null, 0, null, null, "unconfigured", null, null);
        }
    }

    private record ConditionalFetchResult(int statusCode, byte[] body, String etag, String lastModified) {
    }

    private final UpstreamConfig config;
    private final TrustedKeyRing keyARing;
    private final ReleaseApplier releaseApplier;
    private final Clock clock;
    private final SsrfGuard.DnsResolver dnsResolver;
    private final Consumer<String> warnSink;
    private final int maxReleaseBytes;
    private final HttpClient httpClient;

    private final ReentrantLock syncLock = new ReentrantLock();
    private final AtomicBoolean refreshing = new AtomicBoolean(false);
    private final AtomicReference<Instant> lastManualRefreshAt = new AtomicReference<>();
    private final AtomicReference<BootstrapCache> bootstrapCache = new AtomicReference<>();
    private final AtomicReference<SyncStatus> statusRef;

    private String lastReleaseEtag;
    private String lastReleaseModified;
    private String lastBootstrapEtag;
    private String lastBootstrapModified;
    private String lastSyncedVersion;

    private ScheduledExecutorService scheduler;

    public UpstreamReleasePoller(
            UpstreamConfig config,
            ReleaseApplier releaseApplier,
            Clock clock,
            SsrfGuard.DnsResolver dnsResolver,
            Consumer<String> warnSink
    ) {
        this(config, releaseApplier, clock, dnsResolver, warnSink, MAX_RELEASE_BYTES);
    }

    public UpstreamReleasePoller(
            UpstreamConfig config,
            ReleaseApplier releaseApplier,
            Clock clock,
            SsrfGuard.DnsResolver dnsResolver,
            Consumer<String> warnSink,
            int maxReleaseBytes
    ) {
        this.config = Objects.requireNonNull(config, "config");
        this.keyARing = config.keyARing();
        this.releaseApplier = Objects.requireNonNull(releaseApplier, "releaseApplier");
        this.clock = Objects.requireNonNull(clock, "clock");
        this.dnsResolver = dnsResolver != null ? dnsResolver : SsrfGuard.SYSTEM_DNS;
        this.warnSink = warnSink != null ? warnSink : LOG::warning;
        this.maxReleaseBytes = Math.max(MAX_RELEASE_BYTES, maxReleaseBytes);
        this.httpClient = HttpClient.newBuilder()
                .connectTimeout(REQUEST_TIMEOUT)
                .followRedirects(HttpClient.Redirect.NEVER)
                .build();
        this.statusRef = new AtomicReference<>(new SyncStatus(
                true,
                config.releaseUrl().toASCIIString(),
                config.pollIntervalSeconds(),
                null,
                null,
                "idle",
                null,
                null
        ));
    }

    public synchronized void start() {
        if (scheduler != null || !config.backgroundPollingEnabled()) {
            return;
        }
        ScheduledExecutorService pool = Executors.newSingleThreadScheduledExecutor(r -> {
            Thread t = new Thread(r, "chiffon-upstream-poller");
            t.setDaemon(true);
            return t;
        });
        long intervalSec = config.pollIntervalSeconds();
        pool.scheduleWithFixedDelay(this::syncNowSafe, 0L, intervalSec, TimeUnit.SECONDS);
        this.scheduler = pool;
    }

    public synchronized void stop() {
        if (scheduler != null) {
            scheduler.shutdownNow();
            try {
                scheduler.awaitTermination(3, TimeUnit.SECONDS);
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
            }
            scheduler = null;
        }
    }

    public SyncStatus status() {
        return statusRef.get();
    }

    public Optional<BootstrapCache> cachedBootstrap() {
        return Optional.ofNullable(bootstrapCache.get());
    }

    private void syncNowSafe() {
        try {
            syncNow();
        } catch (Throwable t) {
            warn("Unexpected error during scheduled upstream sync: " + t.getMessage());
        }
    }

    /**
     * Triggers an admin-initiated manual upstream refresh with non-blocking re-entrancy guard and
     * minimum cooldown ({@link #MANUAL_REFRESH_COOLDOWN}). Scheduled polling via {@link #syncNow()}
     * is unaffected by the manual cooldown.
     *
     * @throws RefreshThrottledException if another sync is currently running or cooldown has not elapsed
     */
    public SyncStatus triggerManualRefresh() {
        int defaultRetry = (int) Math.max(1L, MANUAL_REFRESH_COOLDOWN.toSeconds());
        if (!refreshing.compareAndSet(false, true)) {
            throw new RefreshThrottledException(
                    defaultRetry,
                    true,
                    "Upstream refresh is already in progress; please retry shortly"
            );
        }
        try {
            Instant now = clock.instant();
            Instant prev = lastManualRefreshAt.get();
            if (prev != null) {
                Instant nextAllowed = prev.plus(MANUAL_REFRESH_COOLDOWN);
                if (now.isBefore(nextAllowed)) {
                    Duration rem = Duration.between(now, nextAllowed);
                    int retryAfter = (int) Math.max(1L, rem.toSeconds() + (rem.toNanosPart() > 0 ? 1L : 0L));
                    throw new RefreshThrottledException(
                            retryAfter,
                            false,
                            "Manual upstream refresh is cooling down; retry in " + retryAfter + "s"
                    );
                }
            }
            if (!syncLock.tryLock()) {
                throw new RefreshThrottledException(
                        defaultRetry,
                        true,
                        "Upstream refresh is already in progress; please retry shortly"
                );
            }
            try {
                return performSyncLocked();
            } finally {
                lastManualRefreshAt.set(clock.instant());
                syncLock.unlock();
            }
        } finally {
            refreshing.set(false);
        }
    }

    /**
     * Synchronously performs one conditional GET cycle against {@code upstream.release_url}
     * (and optional {@code upstream.bootstrap_url}). On any failure, retains the previous verified cache.
     */
    public SyncStatus syncNow() {
        syncLock.lock();
        try {
            return performSyncLocked();
        } finally {
            syncLock.unlock();
        }
    }

    private SyncStatus performSyncLocked() {
        Instant now = clock.instant();
        String resultCode;
        String message;
        try {
            ConditionalFetchResult relRes = fetchConditional(
                    config.releaseUrl(),
                    lastReleaseEtag,
                    lastReleaseModified,
                    maxReleaseBytes,
                    "release.json"
            );
            if (relRes.statusCode() == 304) {
                resultCode = "not_modified";
                message = "Upstream release unchanged (HTTP 304)";
            } else {
                URI sigUri = deriveSignatureUrl(config.releaseUrl());
                ConditionalFetchResult sigRes = fetchConditional(
                        sigUri,
                        null,
                        null,
                        MAX_SIGNATURE_BYTES,
                        "release.json.sig"
                );
                String sigBase64 = new String(sigRes.body(), StandardCharsets.UTF_8).trim();
                verifyRawBytesWithKeyA(relRes.body(), sigBase64, "release.json");

                String appliedVersion = releaseApplier.applyVerifiedRelease(relRes.body(), sigBase64);
                this.lastSyncedVersion = appliedVersion;
                if (relRes.etag() != null) {
                    this.lastReleaseEtag = relRes.etag();
                }
                if (relRes.lastModified() != null) {
                    this.lastReleaseModified = relRes.lastModified();
                }
                resultCode = "updated";
                message = "Synced verified release " + appliedVersion;
            }

            if (config.bootstrapUrl() != null) {
                syncBootstrapLocked(now);
            }
        } catch (Exception e) {
            resultCode = "error";
            message = e.getMessage() != null ? e.getMessage() : e.getClass().getSimpleName();
            warn("Upstream release sync failed (retaining last verified cache): " + message);
        }

        SyncStatus next = new SyncStatus(
                true,
                config.releaseUrl().toASCIIString(),
                config.pollIntervalSeconds(),
                lastSyncedVersion,
                now,
                resultCode,
                message,
                lastReleaseEtag
        );
        statusRef.set(next);
        return next;
    }

    private void syncBootstrapLocked(Instant now) {
        try {
            ConditionalFetchResult bootRes = fetchConditional(
                    config.bootstrapUrl(),
                    lastBootstrapEtag,
                    lastBootstrapModified,
                    MAX_BOOTSTRAP_BYTES,
                    "chiffon.json"
            );
            if (bootRes.statusCode() == 304) {
                return;
            }
            URI sigUri = deriveSignatureUrl(config.bootstrapUrl());
            ConditionalFetchResult sigRes = fetchConditional(
                    sigUri,
                    null,
                    null,
                    MAX_SIGNATURE_BYTES,
                    "chiffon.json.sig"
            );
            String sigBase64 = new String(sigRes.body(), StandardCharsets.UTF_8).trim();
            verifyRawBytesWithKeyA(bootRes.body(), sigBase64, "chiffon.json");

            bootstrapCache.set(new BootstrapCache(bootRes.body(), sigRes.body(), bootRes.etag(), now));
            if (bootRes.etag() != null) {
                this.lastBootstrapEtag = bootRes.etag();
            }
            if (bootRes.lastModified() != null) {
                this.lastBootstrapModified = bootRes.lastModified();
            }
        } catch (Exception e) {
            warn("Upstream bootstrap sync failed (retaining last verified bootstrap cache): " + e.getMessage());
        }
    }

    private void verifyRawBytesWithKeyA(byte[] rawBytes, String sigBase64, String label) throws IOException {
        if (rawBytes == null || rawBytes.length == 0) {
            throw new IOException("Upstream " + label + " is empty");
        }
        if (sigBase64 == null || sigBase64.isBlank()) {
            throw new IOException("Upstream " + label + ".sig is empty");
        }
        JsonValue.JsonObject root;
        try {
            root = StrictJsonParser.parseObject(rawBytes);
        } catch (JsonParseException e) {
            throw new IOException("Upstream " + label + " is not valid JSON: " + e.getMessage(), e);
        }
        String keyId = null;
        if (root.get("key_id") instanceof JsonValue.JsonString ks && !ks.value().isBlank()) {
            keyId = ks.value().trim();
        }
        SignatureVerificationResult vr;
        if (keyId != null) {
            vr = keyARing.verifyWithKeyId(keyId, rawBytes, sigBase64);
        } else {
            // For manifests without top-level key_id (e.g. chiffon.json), try all configured Key A public keys
            vr = keyARing.verifyAny(rawBytes, sigBase64);
        }
        if (!vr.valid()) {
            throw new IOException("Key A raw-byte Ed25519 verification failed for upstream " + label);
        }
    }

    private ConditionalFetchResult fetchConditional(
            URI initialUri,
            String ifNoneMatch,
            String ifModifiedSince,
            int maxBytes,
            String label
    ) throws IOException {
        boolean allowTestHttp = config.allowPrivateAndLoopbackHttpForTesting();
        URI currentUri = initialUri;
        HttpResponse<InputStream> response = null;

        try {
            for (int hop = 0; hop <= MAX_REDIRECTS; hop++) {
                try {
                    currentUri = SsrfGuard.validateTargetUrl(currentUri, allowTestHttp, dnsResolver);
                } catch (BootstrapException be) {
                    throw new IOException("SSRF/URL guard rejected upstream " + label + ": " + be.getMessage(), be);
                }

                HttpRequest.Builder rb = HttpRequest.newBuilder(currentUri)
                        .GET()
                        .timeout(REQUEST_TIMEOUT)
                        .header("User-Agent", USER_AGENT)
                        .header("Cache-Control", "no-cache");
                if (hop == 0 && ifNoneMatch != null && !ifNoneMatch.isBlank()) {
                    rb.header("If-None-Match", ifNoneMatch);
                }
                if (hop == 0 && ifModifiedSince != null && !ifModifiedSince.isBlank()) {
                    rb.header("If-Modified-Since", ifModifiedSince);
                }

                try {
                    response = httpClient.send(rb.build(), HttpResponse.BodyHandlers.ofInputStream());
                } catch (InterruptedException ie) {
                    Thread.currentThread().interrupt();
                    throw new IOException("Upstream fetch interrupted for " + label, ie);
                }

                int status = response.statusCode();
                if (status == 301 || status == 302 || status == 303 || status == 307 || status == 308) {
                    String loc = response.headers().firstValue("Location").orElse(null);
                    closeQuietly(response.body());
                    response = null;
                    if (loc == null || loc.isBlank()) {
                        throw new IOException("Upstream redirect HTTP " + status + " missing Location for " + label);
                    }
                    if (hop == MAX_REDIRECTS) {
                        throw new IOException("Too many redirects (>" + MAX_REDIRECTS + ") fetching upstream " + label);
                    }
                    try {
                        currentUri = PackUrlEncoder.resolveRedirectLocation(currentUri, loc);
                    } catch (IllegalArgumentException iae) {
                        throw new IOException("Upstream redirect HTTP " + status + " has invalid Location for "
                                + label + ": " + iae.getMessage(), iae);
                    }
                    continue;
                }
                break;
            }

            if (response == null) {
                throw new IOException("No HTTP response received for upstream " + label);
            }

            int status = response.statusCode();
            String etag = response.headers().firstValue("ETag").orElse(null);
            String lastMod = response.headers().firstValue("Last-Modified").orElse(null);

            if (status == 304) {
                closeQuietly(response.body());
                return new ConditionalFetchResult(304, null, etag, lastMod);
            }

            if (status < 200 || status >= 300) {
                closeQuietly(response.body());
                throw new IOException("Upstream " + label + " returned HTTP " + status);
            }

            OptionalLong declaredLen = response.headers().firstValueAsLong("Content-Length");
            if (declaredLen.isPresent() && declaredLen.getAsLong() > maxBytes) {
                closeQuietly(response.body());
                throw new IOException("Upstream " + label + " exceeds size cap (" + declaredLen.getAsLong() + " > " + maxBytes + ")");
            }

            ByteArrayOutputStream out = new ByteArrayOutputStream();
            byte[] buf = new byte[8192];
            int total = 0;
            try (InputStream in = response.body()) {
                int read;
                while ((read = in.read(buf)) != -1) {
                    total += read;
                    if (total > maxBytes) {
                        throw new IOException("Upstream " + label + " stream exceeded size cap (" + maxBytes + " bytes)");
                    }
                    out.write(buf, 0, read);
                }
            }
            return new ConditionalFetchResult(status, out.toByteArray(), etag, lastMod);
        } catch (IOException e) {
            if (response != null) {
                closeQuietly(response.body());
            }
            throw e;
        }
    }

    public static URI deriveSignatureUrl(URI baseUri) {
        String raw = baseUri.toASCIIString();
        int q = raw.indexOf('?');
        if (q >= 0) {
            return URI.create(raw.substring(0, q) + ".sig" + raw.substring(q));
        }
        return URI.create(raw + ".sig");
    }

    private void warn(String msg) {
        warnSink.accept("[Chiffon UpstreamReleasePoller] " + msg);
    }

    private static void closeQuietly(InputStream in) {
        if (in != null) {
            try {
                in.close();
            } catch (IOException ignored) {
            }
        }
    }
}
