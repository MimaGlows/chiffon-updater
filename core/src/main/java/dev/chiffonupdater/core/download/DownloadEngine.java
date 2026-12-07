package dev.chiffonupdater.core.download;

import dev.chiffonupdater.core.auth.AuthorizationGrant;
import dev.chiffonupdater.core.auth.DownloadAuthException;
import dev.chiffonupdater.core.auth.DownloadAuthorizer;
import dev.chiffonupdater.core.auth.NoOpDownloadAuthorizer;
import dev.chiffonupdater.core.auth.PasscodePromptCallback;
import dev.chiffonupdater.core.auth.PasscodePromptContext;
import dev.chiffonupdater.core.auth.PathAuthMaterial;
import dev.chiffonupdater.core.auth.SensitiveDataRedactor;
import dev.chiffonupdater.core.config.UpdaterConfig;
import dev.chiffonupdater.core.crypto.HashAlgorithm;
import dev.chiffonupdater.core.crypto.HashUtil;
import dev.chiffonupdater.core.packwiz.PackUrlEncoder;
import dev.chiffonupdater.core.progress.ProgressTracker;
import dev.chiffonupdater.core.security.HostPolicy;
import dev.chiffonupdater.core.security.SecurityPolicyException;

import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.Path;
import java.nio.file.StandardOpenOption;
import java.security.MessageDigest;
import java.time.Duration;
import java.util.ArrayList;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;
import java.util.OptionalLong;
import java.util.Set;
import java.util.UUID;
import java.util.concurrent.Callable;
import java.util.concurrent.CancellationException;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.TimeoutException;
import java.util.concurrent.atomic.AtomicInteger;

/**
 * Concurrent Java 21 {@link HttpClient} download engine implementing:
 * <ul>
 *   <li>Per-file SHA-256 / SHA-512 verification; failed downloads never land at destination (FR-9.2)</li>
 *   <li>Up to 3 backoff retries + {@code ?v=<hash8>} cache-buster on hash mismatch + mirror fallback (FR-8.6, A12)</li>
 *   <li>Streaming hard byte limit: pre-checks {@code Content-Length} and aborts mid-stream if exceeded (FR-9.9, A37)</li>
 *   <li>Manual redirect validation via {@link UrlValidator} so every hop enforces {@link HostPolicy} (FR-3.7)</li>
 *   <li>Configurable concurrency pool (default 4, range 1..8) with {@link ProgressTracker} updates (FR-9.4, NFR-4)</li>
 * </ul>
 */
public final class DownloadEngine implements AutoCloseable {
    private static final int STREAM_BUFFER_SIZE = 16 * 1024;
    private static final int MAX_MIRROR_HOT_SWITCHES = 16;
    private static final String USER_AGENT = "ChiffonUpdater/1.0 (Java 21)";

    private final DownloadConfig config;
    private final UrlValidator urlValidator;
    private final DownloadAuthorizer authorizer;
    private final PasscodePromptCallback passcodePromptCallback;
    private final DownloadRuntimeControl runtimeControl;
    private final HttpClient httpClient;
    private final ExecutorService executor;

    private final Object authLock = new Object();
    private final ConcurrentHashMap<String, PathAuthMaterial> activeGrants = new ConcurrentHashMap<>();
    private final Set<String> activeRedactKeys = ConcurrentHashMap.newKeySet();
    private volatile String sessionPasscode;

    public DownloadEngine(HostPolicy hostPolicy) {
        this(DownloadConfig.defaults(), UrlValidator.fromHostPolicy(Objects.requireNonNull(hostPolicy, "hostPolicy")));
    }

    public DownloadEngine(DownloadConfig config, HostPolicy hostPolicy) {
        this(config, UrlValidator.fromHostPolicy(Objects.requireNonNull(hostPolicy, "hostPolicy")));
    }

    public DownloadEngine(DownloadConfig config, UrlValidator urlValidator) {
        this(config, urlValidator, NoOpDownloadAuthorizer.INSTANCE, PasscodePromptCallback.NO_PROMPT);
    }

    public DownloadEngine(
            DownloadConfig config,
            UrlValidator urlValidator,
            DownloadAuthorizer authorizer,
            PasscodePromptCallback passcodePromptCallback
    ) {
        this(
                config,
                urlValidator,
                authorizer,
                passcodePromptCallback,
                new DownloadRuntimeControl(config.concurrency(), 0L, null)
        );
    }

    public DownloadEngine(
            DownloadConfig config,
            UrlValidator urlValidator,
            DownloadAuthorizer authorizer,
            PasscodePromptCallback passcodePromptCallback,
            DownloadRuntimeControl runtimeControl
    ) {
        this.config = Objects.requireNonNull(config, "config");
        this.urlValidator = Objects.requireNonNull(urlValidator, "urlValidator");
        this.authorizer = authorizer != null ? authorizer : NoOpDownloadAuthorizer.INSTANCE;
        this.passcodePromptCallback = passcodePromptCallback != null ? passcodePromptCallback : PasscodePromptCallback.NO_PROMPT;
        this.runtimeControl = runtimeControl != null
                ? runtimeControl
                : new DownloadRuntimeControl(config.concurrency(), 0L, null);
        this.httpClient = HttpClient.newBuilder()
                .connectTimeout(config.connectTimeout())
                .followRedirects(HttpClient.Redirect.NEVER)
                .build();
        AtomicInteger threadId = new AtomicInteger(1);
        this.executor = Executors.newFixedThreadPool(UpdaterConfig.MAX_CONCURRENCY, r -> {
            Thread t = new Thread(r, "chiffon-download-" + threadId.getAndIncrement());
            t.setDaemon(true);
            return t;
        });
    }

    public DownloadConfig config() {
        return config;
    }

    public DownloadRuntimeControl runtimeControl() {
        return runtimeControl;
    }

    public Set<String> activeRedactKeys() {
        return Set.copyOf(activeRedactKeys);
    }

    /**
     * Downloads and verifies a batch of requests concurrently, cancelling remaining work on the first failure.
     * Requests opaque authorization grants for the entire batch upfront when an authorizer is configured.
     */
    public List<DownloadResult> downloadAll(List<DownloadRequest> requests, ProgressTracker progress) throws IOException {
        Objects.requireNonNull(requests, "requests");
        if (requests.isEmpty()) {
            return List.of();
        }
        List<String> batchPaths = collectUniqueAuthPaths(requests);
        ensureAuthorized(batchPaths);

        List<DownloadScheduler.ScheduledItem> scheduled = DownloadScheduler.interleave(requests);
        List<Future<DownloadResult>> futures = new ArrayList<>(scheduled.size());
        for (DownloadScheduler.ScheduledItem item : scheduled) {
            DownloadRequest request = item.request();
            Callable<DownloadResult> task = () -> {
                runtimeControl.acquireWorkerSlot();
                try {
                    return downloadInternal(request, progress, true);
                } finally {
                    runtimeControl.releaseWorkerSlot();
                }
            };
            futures.add(executor.submit(task));
        }

        DownloadResult[] orderedResults = new DownloadResult[requests.size()];
        Throwable firstError = null;
        for (int i = 0; i < futures.size(); i++) {
            Future<DownloadResult> future = futures.get(i);
            int originalIndex = scheduled.get(i).originalIndex();
            try {
                orderedResults[originalIndex] = future.get();
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
                firstError = new DownloadException(
                        DownloadFailureReason.NETWORK_ERROR,
                        "Download interrupted",
                        List.of(),
                        -1,
                        null,
                        null,
                        0L,
                        null,
                        e
                );
                break;
            } catch (ExecutionException e) {
                firstError = e.getCause();
                break;
            }
        }

        if (firstError != null) {
            for (Future<DownloadResult> future : futures) {
                future.cancel(true);
            }
            if (firstError instanceof IOException ioe) {
                throw ioe;
            }
            if (firstError instanceof RuntimeException re) {
                throw re;
            }
            throw new IOException("Download failed: " + firstError.getMessage(), firstError);
        }
        return List.of(orderedResults);
    }

    /**
     * Downloads and verifies a small file directly into memory (bounded by {@code maxBytes}),
     * used for Packwiz {@code .pw.toml} metafiles.
     */
    public byte[] fetchVerifiedBytes(
            String label,
            URI primaryUrl,
            List<URI> mirrorUrls,
            HashAlgorithm hashAlgorithm,
            String expectedHash,
            long maxBytes
    ) throws IOException {
        Path tempFile = Files.createTempFile("chiffon-meta-", ".tmp");
        try {
            DownloadRequest req = new DownloadRequest(
                    label,
                    primaryUrl,
                    mirrorUrls,
                    tempFile,
                    hashAlgorithm,
                    expectedHash,
                    maxBytes
            );
            // Manifest metadata fetches must never trigger interactive passcode prompts on up-to-date launches.
            if (authorizer != NoOpDownloadAuthorizer.INSTANCE && !authorizer.requiresPasscode()) {
                trySilentReauthorize(req.authPathKey());
            }
            downloadInternal(req, null, true);
            return Files.readAllBytes(tempFile);
        } finally {
            AtomicFileOps.deleteQuietly(tempFile);
        }
    }

    /**
     * Downloads a single file to {@code request.destination()}, verifying its cryptographic hash and
     * enforcing streaming byte limits before atomically moving it into place.
     */
    public DownloadResult download(DownloadRequest request, ProgressTracker progress) throws IOException {
        Objects.requireNonNull(request, "request");
        return downloadInternal(request, progress, false);
    }

    private DownloadResult downloadInternal(
            DownloadRequest request,
            ProgressTracker progress,
            boolean batchPreAuthorized
    ) throws IOException {
        long startNanos = System.nanoTime();
        if (!batchPreAuthorized) {
            ensureAuthorized(List.of(request.authPathKey()));
        }

        List<URI> attemptedUrls = new ArrayList<>();
        int totalAttempts = 0;
        int lastHttpStatus = -1;
        String lastActualHash = null;
        boolean sawHashMismatch = false;
        boolean sawSizeLimitExceeded = false;
        boolean reauthorizedWithoutProgress = false;
        int total403Reauths = 0;
        final int maxTotal403Reauths = 8;
        Throwable lastCause = null;
        String lastFailureDetail = null;

        if (progress != null) {
            progress.onItemStarted(request.label(), "Downloading " + request.label());
        }

        for (int mirrorSwitchCount = 0; mirrorSwitchCount <= MAX_MIRROR_HOT_SWITCHES; mirrorSwitchCount++) {
            long mirrorGen = runtimeControl.mirrorGeneration();
            List<URI> candidates = runtimeControl.orderCandidates(request.primaryUrl(), request.mirrorUrls());
            boolean restartedForMirrorSwitch = false;

            candidateLoop:
            for (int candidateIdx = 0; candidateIdx < candidates.size(); candidateIdx++) {
                URI baseCandidate = candidates.get(candidateIdx);
                boolean isMirror = !baseCandidate.equals(request.primaryUrl());
                boolean useCacheBuster = false;

                int maxAttemptsForCandidate = 1 + config.maxRetries();
                for (int attempt = 0; attempt < maxAttemptsForCandidate; attempt++) {
                    if (runtimeControl.mirrorGeneration() != mirrorGen) {
                        restartedForMirrorSwitch = true;
                        break candidateLoop;
                    }
                    if (Thread.currentThread().isInterrupted()) {
                        throw new DownloadException(
                                DownloadFailureReason.NETWORK_ERROR,
                                "Download cancelled for " + request.label(),
                                attemptedUrls,
                                lastHttpStatus,
                                request.expectedHash(),
                                lastActualHash,
                                elapsedMillis(startNanos),
                                null,
                                null
                        );
                    }

                    PathAuthMaterial material = activeGrants.getOrDefault(request.authPathKey(), PathAuthMaterial.EMPTY);
                    boolean sigV4Presigned = hasSigV4SignatureParam(material);
                    URI attemptUri = (useCacheBuster && !sigV4Presigned)
                            ? PackUrlEncoder.withCacheBuster(baseCandidate, request.expectedHash())
                            : baseCandidate;
                    boolean sendNoCacheHeader = useCacheBuster && sigV4Presigned;

                    URI validatedUri;
                    try {
                        validatedUri = urlValidator.validate(attemptUri.toASCIIString());
                    } catch (SecurityPolicyException spe) {
                        throw new DownloadException(
                                DownloadFailureReason.HOST_NOT_ALLOWED,
                                SensitiveDataRedactor.redactText(
                                        "URL rejected by host policy for " + request.label() + ": " + spe.getMessage(),
                                        activeRedactKeys
                                ),
                                List.of(SensitiveDataRedactor.redactUrl(attemptUri, activeRedactKeys)),
                                -1,
                                request.expectedHash(),
                                null,
                                elapsedMillis(startNanos),
                                "URL 域名不在 allowed_hosts 白名单内或非 HTTPS",
                                spe
                        );
                    }

                    attemptedUrls.add(SensitiveDataRedactor.redactUrl(validatedUri, activeRedactKeys));
                    totalAttempts++;

                    long partSizeBefore = currentPartFileSize(request);
                    AttemptOutcome outcome = executeSingleAttempt(validatedUri, request, material, progress, sendNoCacheHeader);
                    long partSizeAfter = currentPartFileSize(request);
                    if (partSizeAfter > partSizeBefore) {
                        // C8: Progress was made via Range resume, so allow another silent 403 re-auth if a slow download crosses another token TTL
                        reauthorizedWithoutProgress = false;
                    }
                    if (outcome.mirrorSwitched() || runtimeControl.mirrorGeneration() != mirrorGen) {
                        restartedForMirrorSwitch = true;
                        break candidateLoop;
                    }
                    if (outcome.succeeded()) {
                        if (progress != null) {
                            progress.onItemCompleted(request.label());
                        }
                        return new DownloadResult(
                                request.label(),
                                request.destination(),
                                SensitiveDataRedactor.redactUrl(outcome.finalUri(), activeRedactKeys),
                                request.hashAlgorithm(),
                                outcome.actualHash(),
                                outcome.bytesDownloaded(),
                                totalAttempts,
                                useCacheBuster,
                                isMirror,
                                elapsedMillis(startNanos)
                        );
                    }

                    // Silent re-authorization on HTTP 403 (e.g. short-lived query/header token expired; C8 allows multiple renewals when bytes advance)
                    if (outcome.httpStatus() == 403
                            && !reauthorizedWithoutProgress
                            && total403Reauths < maxTotal403Reauths
                            && authorizer != NoOpDownloadAuthorizer.INSTANCE) {
                        reauthorizedWithoutProgress = true;
                        total403Reauths++;
                        if (trySilentReauthorize(request.authPathKey())) {
                            PathAuthMaterial refreshed = activeGrants.getOrDefault(request.authPathKey(), PathAuthMaterial.EMPTY);
                            totalAttempts++;
                            long retryPartBefore = currentPartFileSize(request);
                            outcome = executeSingleAttempt(
                                    validatedUri,
                                    request,
                                    refreshed,
                                    progress,
                                    useCacheBuster && hasSigV4SignatureParam(refreshed)
                            );
                            if (currentPartFileSize(request) > retryPartBefore) {
                                reauthorizedWithoutProgress = false;
                            }
                            if (outcome.mirrorSwitched() || runtimeControl.mirrorGeneration() != mirrorGen) {
                                restartedForMirrorSwitch = true;
                                break candidateLoop;
                            }
                            if (outcome.succeeded()) {
                                if (progress != null) {
                                    progress.onItemCompleted(request.label());
                                }
                                return new DownloadResult(
                                        request.label(),
                                        request.destination(),
                                        SensitiveDataRedactor.redactUrl(outcome.finalUri(), activeRedactKeys),
                                        request.hashAlgorithm(),
                                        outcome.actualHash(),
                                        outcome.bytesDownloaded(),
                                        totalAttempts,
                                        useCacheBuster,
                                        isMirror,
                                        elapsedMillis(startNanos)
                                );
                            }
                        }
                    }

                    lastHttpStatus = outcome.httpStatus();
                    lastCause = outcome.cause();
                    lastFailureDetail = SensitiveDataRedactor.redactText(outcome.detail(), activeRedactKeys);

                    if (outcome.reason() == DownloadFailureReason.HOST_NOT_ALLOWED) {
                        throw new DownloadException(
                                DownloadFailureReason.HOST_NOT_ALLOWED,
                                lastFailureDetail,
                                attemptedUrls,
                                lastHttpStatus,
                                request.expectedHash(),
                                lastActualHash,
                                elapsedMillis(startNanos),
                                "重定向目标不在 allowed_hosts 白名单内或非 HTTPS",
                                outcome.cause()
                        );
                    }

                    if (outcome.reason() == DownloadFailureReason.SIZE_LIMIT_EXCEEDED) {
                        sawSizeLimitExceeded = true;
                        break;
                    }

                    if (outcome.reason() == DownloadFailureReason.HASH_MISMATCH_POSSIBLE_STALE_CDN) {
                        sawHashMismatch = true;
                        lastActualHash = outcome.actualHash();
                        if (!useCacheBuster) {
                            useCacheBuster = true;
                        }
                    } else if (outcome.httpStatus() >= 400 && outcome.httpStatus() < 500
                            && outcome.httpStatus() != 429 && outcome.httpStatus() != 416) {
                        break;
                    }

                    if (attempt + 1 < maxAttemptsForCandidate) {
                        sleepBackoff(attempt, mirrorGen, outcome.retryAfterMillis());
                        if (runtimeControl.mirrorGeneration() != mirrorGen) {
                            restartedForMirrorSwitch = true;
                            break candidateLoop;
                        }
                    }
                }
            }

            if (!restartedForMirrorSwitch) {
                break;
            }
        }

        DownloadFailureReason finalReason;
        String hint;
        if (sawSizeLimitExceeded && !sawHashMismatch) {
            finalReason = DownloadFailureReason.SIZE_LIMIT_EXCEEDED;
            hint = "文件体积超过允许上限 (" + request.maxFileBytes() + " bytes)，已断开连接并清理临时文件";
        } else if (sawHashMismatch) {
            finalReason = DownloadFailureReason.HASH_MISMATCH_POSSIBLE_STALE_CDN;
            hint = "校验哈希持续不符，可能 CDN 缓存未刷新，请稍后重试或联系服主";
        } else if (lastHttpStatus >= 400) {
            finalReason = DownloadFailureReason.HTTP_ERROR;
            hint = "服务器返回 HTTP " + lastHttpStatus;
        } else {
            finalReason = DownloadFailureReason.NETWORK_ERROR;
            hint = "网络连接失败，请检查网络或代理设置";
        }

        throw new DownloadException(
                finalReason,
                SensitiveDataRedactor.redactText(
                        "Failed to download '" + request.label() + "': " + (lastFailureDetail != null ? lastFailureDetail : finalReason),
                        activeRedactKeys
                ),
                attemptedUrls,
                lastHttpStatus,
                request.expectedHash(),
                lastActualHash,
                elapsedMillis(startNanos),
                hint,
                lastCause
        );
    }

    private static final int MAX_GLOBAL_AUTH_RATE_LIMIT_RETRIES = 2;
    private static final int MAX_GLOBAL_AUTH_RATE_LIMIT_SLEEP_SECONDS = 15;

    private void ensureAuthorized(List<String> normalizedPaths) throws IOException {
        if (authorizer == NoOpDownloadAuthorizer.INSTANCE || normalizedPaths.isEmpty()) {
            return;
        }
        synchronized (authLock) {
            String currentPasscode = sessionPasscode;
            if (authorizer.requiresPasscode() && currentPasscode == null) {
                authorizeWithPromptLoop(normalizedPaths, PasscodePromptContext.initial(authorizer.passcodeHint()));
                return;
            }
            for (int rateRetry = 0; rateRetry <= MAX_GLOBAL_AUTH_RATE_LIMIT_RETRIES; rateRetry++) {
                try {
                    AuthorizationGrant grant = authorizer.authorize(normalizedPaths, currentPasscode);
                    applyGrant(grant);
                    return;
                } catch (DownloadAuthException e) {
                    if (e.errorCode() == DownloadAuthException.ErrorCode.GLOBAL_RATE_LIMITED_429) {
                        if (rateRetry >= MAX_GLOBAL_AUTH_RATE_LIMIT_RETRIES) {
                            throw e;
                        }
                        int waitSec = Math.max(1, Math.min(e.retryAfterSeconds(), MAX_GLOBAL_AUTH_RATE_LIMIT_SLEEP_SECONDS));
                        try {
                            Thread.sleep(waitSec * 1000L);
                        } catch (InterruptedException ie) {
                            Thread.currentThread().interrupt();
                            throw DownloadAuthException.authFailed("Download authorization interrupted during rate-limit backoff", ie);
                        }
                        continue;
                    }
                    if (isPromptRecoverable(e.errorCode())) {
                        authorizeWithPromptLoop(
                                normalizedPaths,
                                PasscodePromptContext.fromAuthException(e, authorizer.passcodeHint())
                        );
                        return;
                    }
                    throw e;
                }
            }
        }
    }

    private void authorizeWithPromptLoop(List<String> normalizedPaths, PasscodePromptContext initialContext)
            throws IOException {
        PasscodePromptContext context = initialContext;
        while (true) {
            Optional<String> entered;
            try {
                entered = passcodePromptCallback.requestPasscode(context);
            } catch (InterruptedException ie) {
                Thread.currentThread().interrupt();
                throw DownloadAuthException.authFailed("Download authorization interrupted", ie);
            }
            if (entered == null || entered.isEmpty()) {
                throw DownloadAuthException.passcodeRequired(
                        "Download passcode prompt cancelled or unavailable",
                        context.hints()
                );
            }
            String candidatePasscode = entered.get();
            try {
                AuthorizationGrant grant = authorizer.authorize(normalizedPaths, candidatePasscode);
                sessionPasscode = candidatePasscode;
                applyGrant(grant);
                return;
            } catch (DownloadAuthException e) {
                if (isPromptRecoverable(e.errorCode())) {
                    context = PasscodePromptContext.fromAuthException(e, authorizer.passcodeHint());
                    continue;
                }
                throw e;
            }
        }
    }

    private boolean trySilentReauthorize(String normalizedPath) {
        synchronized (authLock) {
            try {
                AuthorizationGrant refreshed = authorizer.authorize(List.of(normalizedPath), sessionPasscode);
                applyGrant(refreshed);
                return true;
            } catch (DownloadAuthException e) {
                return false;
            }
        }
    }

    private void applyGrant(AuthorizationGrant grant) {
        if (grant == null) {
            return;
        }
        activeRedactKeys.addAll(grant.redactKeys());
        activeGrants.putAll(grant.perPathGrants());
    }

    private static boolean isPromptRecoverable(DownloadAuthException.ErrorCode code) {
        return code == DownloadAuthException.ErrorCode.PASSCODE_REQUIRED
                || code == DownloadAuthException.ErrorCode.INVALID_PASSCODE
                || code == DownloadAuthException.ErrorCode.RATE_LIMITED_429;
    }

    private static List<String> collectUniqueAuthPaths(List<DownloadRequest> requests) {
        Set<String> unique = new LinkedHashSet<>(requests.size());
        for (DownloadRequest request : requests) {
            unique.add(request.authPathKey());
        }
        return List.copyOf(unique);
    }

    /**
     * Returns the deterministic resumable {@code .part} file path for a destination &amp; expected hash (FR-9.4, A7).
     *
     * <p>Includes a short SHA-256 digest of the destination filename (lowercased for Windows case-insensitivity)
     * in addition to the content hash prefix so multiple distinct files in the same directory with identical
     * content/hash never collide on the same concurrent {@code .part} file.
     */
    public static Path resumablePartPath(Path destination, String expectedHash) {
        Path dest = destination.toAbsolutePath().normalize();
        String hashPrefix = expectedHash.length() >= 16 ? expectedHash.substring(0, 16) : expectedHash;
        String fileName = dest.getFileName() != null ? dest.getFileName().toString().toLowerCase(Locale.ROOT) : "";
        String nameHash = HashUtil.sha256Hex(fileName.getBytes(StandardCharsets.UTF_8)).substring(0, 8);
        String partName = ".chiffon-resume-" + nameHash + "-" + hashPrefix + ".part";
        Path parent = dest.getParent();
        return parent != null ? parent.resolve(partName) : dest.resolveSibling(partName);
    }

    private static long currentPartFileSize(DownloadRequest request) {
        try {
            Path part = resumablePartPath(request.destination(), request.expectedHash());
            return Files.isRegularFile(part) ? Files.size(part) : 0L;
        } catch (IOException ignored) {
            return 0L;
        }
    }

    static boolean hasSigV4SignatureParam(PathAuthMaterial material) {
        if (material == null || material.queryParams().isEmpty()) {
            return false;
        }
        for (String key : material.queryParams().keySet()) {
            if (key != null && "x-amz-signature".equalsIgnoreCase(key.trim())) {
                return true;
            }
        }
        return false;
    }

    private AttemptOutcome executeSingleAttempt(
            URI initialUri,
            DownloadRequest request,
            PathAuthMaterial authMaterial,
            ProgressTracker progress,
            boolean noCacheHeader
    ) {
        URI currentUri = initialUri;
        PathAuthMaterial material = authMaterial != null ? authMaterial : PathAuthMaterial.EMPTY;
        HttpResponse<InputStream> response = null;
        int status = -1;

        Path destination = request.destination().toAbsolutePath().normalize();
        Path partFile = resumablePartPath(destination, request.expectedHash());
        long resumeOffset = 0L;
        try {
            if (Files.isRegularFile(partFile)) {
                long existingLen = Files.size(partFile);
                if (existingLen > 0 && existingLen <= request.maxFileBytes()) {
                    resumeOffset = existingLen;
                } else if (existingLen > request.maxFileBytes()) {
                    AtomicFileOps.deleteQuietly(partFile);
                }
            }
        } catch (IOException ignored) {
            resumeOffset = 0L;
        }

        DownloadRuntimeControl.ActiveTransferHandle transferHandle = runtimeControl.registerTransfer();
        boolean triedCanonicalModrinthFallback = false;
        URI safeUri;
        try {
            while (true) {
            for (int redirectCount = 0; redirectCount <= config.maxRedirects(); redirectCount++) {
                if (transferHandle.wasAbortedForMirrorSwitch()) {
                    return AttemptOutcome.mirrorSwitchedOutcome();
                }
                // Re-validate immediately before issuing socket connection (minimizes DNS rebinding window)
                try {
                    currentUri = urlValidator.validate(currentUri.toASCIIString());
                } catch (SecurityPolicyException spe) {
                    return AttemptOutcome.fail(
                            DownloadFailureReason.HOST_NOT_ALLOWED,
                            status,
                            null,
                            "Target rejected by host/SSRF policy: "
                                    + SensitiveDataRedactor.redactUrl(currentUri, activeRedactKeys),
                            spe
                    );
                }
                URI wireUri = redirectCount == 0
                        ? SensitiveDataRedactor.appendOpaqueQueryParams(currentUri, material.queryParams())
                        : currentUri;
                // Red Line 3: Never transmit auth headers or credential query parameters over cleartext HTTP
                if ("http".equalsIgnoreCase(wireUri.getScheme())
                        && urlValidator.forbidsPlaintextCredentials()
                        && (!material.headers().isEmpty() || !material.queryParams().isEmpty())) {
                    return AttemptOutcome.fail(
                            DownloadFailureReason.HOST_NOT_ALLOWED,
                            status,
                            null,
                            "Plaintext credential headers or auth parameters are forbidden over http:// transport",
                            null
                    );
                }
                HttpRequest.Builder reqBuilder = HttpRequest.newBuilder(wireUri)
                        .GET()
                        .timeout(config.requestTimeout())
                        .header("User-Agent", USER_AGENT);
                if (resumeOffset > 0L) {
                    reqBuilder.header("Range", "bytes=" + resumeOffset + "-");
                }
                boolean hasCustomCacheControl = false;
                if (redirectCount == 0 && !material.headers().isEmpty()) {
                    for (Map.Entry<String, String> h : material.headers().entrySet()) {
                        if ("cache-control".equalsIgnoreCase(h.getKey())) {
                            hasCustomCacheControl = true;
                        }
                        reqBuilder.header(h.getKey(), h.getValue());
                    }
                }
                if (noCacheHeader && !hasCustomCacheControl) {
                    reqBuilder.header("Cache-Control", "no-cache");
                }
                HttpRequest httpRequest = reqBuilder.build();

                CompletableFuture<HttpResponse<InputStream>> responseFuture =
                        httpClient.sendAsync(httpRequest, HttpResponse.BodyHandlers.ofInputStream());
                transferHandle.bindFuture(responseFuture);
                try {
                    response = responseFuture.get(config.requestTimeout().toMillis(), TimeUnit.MILLISECONDS);
                } catch (CancellationException ce) {
                    if (transferHandle.wasAbortedForMirrorSwitch()) {
                        return AttemptOutcome.mirrorSwitchedOutcome();
                    }
                    return AttemptOutcome.fail(DownloadFailureReason.NETWORK_ERROR, status, null, "Cancelled", ce);
                } catch (TimeoutException te) {
                    responseFuture.cancel(true);
                    return AttemptOutcome.fail(DownloadFailureReason.NETWORK_ERROR, status, null, "Request timed out", te);
                } catch (ExecutionException ee) {
                    if (transferHandle.wasAbortedForMirrorSwitch()) {
                        return AttemptOutcome.mirrorSwitchedOutcome();
                    }
                    Throwable cause = ee.getCause();
                    if (cause instanceof IOException ioe) {
                        throw ioe;
                    }
                    return AttemptOutcome.fail(
                            DownloadFailureReason.NETWORK_ERROR,
                            status,
                            null,
                            "Download error: " + (cause != null ? cause.getMessage() : ee.getMessage()),
                            cause
                    );
                }
                status = response.statusCode();
                transferHandle.bindStream(response.body());

                if (isRedirect(status)) {
                    String location = response.headers().firstValue("Location").orElse(null);
                    closeQuietly(response.body());
                    transferHandle.bindStream(null);
                    response = null;
                    if (location == null || location.isBlank()) {
                        return AttemptOutcome.fail(
                                DownloadFailureReason.HTTP_ERROR,
                                status,
                                null,
                                "HTTP " + status + " redirect missing Location header",
                                null
                        );
                    }
                    URI nextUri;
                    try {
                        nextUri = PackUrlEncoder.resolveRedirectLocation(currentUri, location);
                    } catch (IllegalArgumentException iae) {
                        return AttemptOutcome.fail(
                                DownloadFailureReason.HTTP_ERROR,
                                status,
                                null,
                                "HTTP " + status + " redirect has invalid Location header: " + iae.getMessage(),
                                iae
                        );
                    }
                    try {
                        // Red Line 4: Strictly forbid https:// -> http:// redirect protocol downgrade
                        UrlValidator.rejectHttpsToHttpDowngrade(currentUri, nextUri);
                        currentUri = urlValidator.validate(nextUri.toASCIIString());
                    } catch (SecurityPolicyException spe) {
                        return AttemptOutcome.fail(
                                DownloadFailureReason.HOST_NOT_ALLOWED,
                                status,
                                null,
                                "Redirect target rejected by host policy: "
                                        + SensitiveDataRedactor.redactUrl(nextUri, activeRedactKeys),
                                spe
                        );
                    }
                    continue;
                }
                break;
            }

            if (response == null) {
                return AttemptOutcome.fail(
                        DownloadFailureReason.HTTP_ERROR,
                        status,
                        null,
                        "Exceeded maximum redirects (" + config.maxRedirects() + ")",
                        null
                );
            }

            safeUri = SensitiveDataRedactor.redactUrl(currentUri, activeRedactKeys);

            // Handle 416 Range Not Satisfiable when partial file may already be complete or stale
            if (status == 416 && resumeOffset > 0L) {
                closeQuietly(response.body());
                String existingHash = HashUtil.hashHex(request.hashAlgorithm(), partFile);
                if (HashUtil.constantTimeEqualsHex(request.expectedHash(), existingHash)) {
                    AtomicFileOps.fsyncFile(partFile);
                    AtomicFileOps.moveAtomicallyWithFallback(partFile, destination);
                    if (!Files.isRegularFile(destination, LinkOption.NOFOLLOW_LINKS)) {
                        return AttemptOutcome.fail(
                                DownloadFailureReason.NETWORK_ERROR,
                                status,
                                existingHash,
                                "Staged destination missing immediately after move: " + destination,
                                null
                        );
                    }
                    return AttemptOutcome.ok(safeUri, 206, existingHash, resumeOffset);
                }
                AtomicFileOps.deleteQuietly(partFile);
                return AttemptOutcome.fail(
                        DownloadFailureReason.NETWORK_ERROR,
                        status,
                        existingHash,
                        "HTTP 416 Range Not Satisfiable for " + safeUri + "; cleared stale partial file for full retry",
                        null
                );
            }

            if (status < 200 || status >= 300) {
                long retryAfterMs = (status == 429 || status == 503)
                        ? parseRetryAfterMillis(response.headers().firstValue("Retry-After").orElse(null))
                        : 0L;
                closeQuietly(response.body());
                // P0-02 resilience: if a Modrinth mirror (e.g. mod.mcimirror.top/data/...) or its 302
                // target fails with 400/404/5xx, fall back once to canonical cdn.modrinth.com (validated
                // through urlValidator so allowed_hosts and HTTPS-only red lines remain strictly enforced).
                if (!triedCanonicalModrinthFallback && (status == 400 || status == 404 || status >= 500)) {
                    URI canonicalFallback = resolveCanonicalModrinthFallbackUri(initialUri);
                    if (canonicalFallback != null) {
                        triedCanonicalModrinthFallback = true;
                        try {
                            currentUri = urlValidator.validate(canonicalFallback.toASCIIString());
                            response = null;
                            continue;
                        } catch (SecurityPolicyException ignored) {
                            // Fall through to report the original HTTP error if cdn.modrinth.com is not allowlisted
                        }
                    }
                }
                return AttemptOutcome.fail(
                        DownloadFailureReason.HTTP_ERROR,
                        status,
                        null,
                        "Unexpected HTTP status " + status + " from " + safeUri,
                        null,
                        retryAfterMs
                );
            }
            break;
            }

            boolean appendingResume = false;
            if (status == 206 && resumeOffset > 0L) {
                String contentRange = response.headers().firstValue("Content-Range").orElse("");
                long declaredTotal = parseContentRangeTotalIfMatchesOffset(contentRange, resumeOffset);
                if (declaredTotal == -2L) {
                    closeQuietly(response.body());
                    AtomicFileOps.deleteQuietly(partFile);
                    return AttemptOutcome.fail(
                            DownloadFailureReason.NETWORK_ERROR,
                            status,
                            null,
                            "Invalid Content-Range '" + contentRange + "' for requested offset " + resumeOffset + " from " + safeUri,
                            null
                    );
                }
                if (declaredTotal > request.maxFileBytes()) {
                    closeQuietly(response.body());
                    AtomicFileOps.deleteQuietly(partFile);
                    return AttemptOutcome.fail(
                            DownloadFailureReason.SIZE_LIMIT_EXCEEDED,
                            status,
                            null,
                            "Declared Content-Range total " + declaredTotal + " exceeds max_file_bytes "
                                    + request.maxFileBytes() + " for " + safeUri,
                            null
                    );
                }
                appendingResume = true;
            } else {
                // Server returned 200 OK (ignoring Range) or no partial existed -> start from byte 0
                resumeOffset = 0L;
            }

            // FR-9.9 Step 1: Pre-flight Content-Length check before downloading any bytes
            OptionalLong contentLength = response.headers().firstValueAsLong("Content-Length");
            if (contentLength.isPresent()) {
                long declaredLen = contentLength.getAsLong();
                long projectedTotal = appendingResume ? (resumeOffset + declaredLen) : declaredLen;
                if (projectedTotal > request.maxFileBytes()) {
                    closeQuietly(response.body());
                    AtomicFileOps.deleteQuietly(partFile);
                    return AttemptOutcome.fail(
                            DownloadFailureReason.SIZE_LIMIT_EXCEEDED,
                            status,
                            null,
                            "Declared Content-Length " + projectedTotal + " exceeds max_file_bytes "
                                    + request.maxFileBytes() + " for " + safeUri,
                            null
                    );
                }
                if (progress != null && declaredLen > 0 && request.expectedSizeBytes() <= 0L) {
                    progress.addKnownTotalBytes(declaredLen);
                }
            }

            return streamVerifyAndCommitPart(
                    response.body(), safeUri, status, request, partFile, appendingResume, resumeOffset, progress, transferHandle
            );
        } catch (InterruptedException e) {
            if (response != null) {
                closeQuietly(response.body());
            }
            if (transferHandle.wasAbortedForMirrorSwitch()) {
                return AttemptOutcome.mirrorSwitchedOutcome();
            }
            Thread.currentThread().interrupt();
            return AttemptOutcome.fail(DownloadFailureReason.NETWORK_ERROR, status, null, "Interrupted", e);
        } catch (IOException e) {
            if (response != null) {
                closeQuietly(response.body());
            }
            if (transferHandle.wasAbortedForMirrorSwitch()) {
                return AttemptOutcome.mirrorSwitchedOutcome();
            }
            return AttemptOutcome.fail(
                    DownloadFailureReason.NETWORK_ERROR,
                    status,
                    null,
                    "I/O error downloading " + SensitiveDataRedactor.redactUrl(currentUri, activeRedactKeys)
                            + ": " + e.getMessage(),
                    e
            );
        } finally {
            runtimeControl.unregisterTransfer(transferHandle);
        }
    }

    private AttemptOutcome streamVerifyAndCommitPart(
            InputStream bodyStream,
            URI resolvedUri,
            int status,
            DownloadRequest request,
            Path partFile,
            boolean appendingResume,
            long resumeOffset,
            ProgressTracker progress,
            DownloadRuntimeControl.ActiveTransferHandle transferHandle
    ) throws IOException, InterruptedException {
        Path destination = request.destination().toAbsolutePath().normalize();
        Path parent = destination.getParent();
        if (parent != null) {
            Files.createDirectories(parent);
        }

        boolean committed = false;
        boolean preservePartOnIoFailure = false;
        long totalFileBytes = appendingResume ? resumeOffset : 0L;
        MessageDigest digest = appendingResume ? null : HashUtil.newDigest(request.hashAlgorithm());
        byte[] buffer = new byte[STREAM_BUFFER_SIZE];

        try (InputStream in = new ReadTimeoutInputStream(bodyStream, config.readTimeout())) {
            try (OutputStream out = appendingResume
                    ? Files.newOutputStream(partFile, StandardOpenOption.CREATE, StandardOpenOption.WRITE, StandardOpenOption.APPEND)
                    : Files.newOutputStream(partFile, StandardOpenOption.CREATE, StandardOpenOption.TRUNCATE_EXISTING, StandardOpenOption.WRITE)) {
                int read;
                while ((read = in.read(buffer)) != -1) {
                    if (transferHandle.wasAbortedForMirrorSwitch()) {
                        if (totalFileBytes > 0L) {
                            preservePartOnIoFailure = true;
                        }
                        return AttemptOutcome.mirrorSwitchedOutcome();
                    }
                    runtimeControl.bandwidthLimiter().acquire(read);
                    if (transferHandle.wasAbortedForMirrorSwitch()) {
                        if (totalFileBytes > 0L) {
                            preservePartOnIoFailure = true;
                        }
                        return AttemptOutcome.mirrorSwitchedOutcome();
                    }
                    totalFileBytes += read;
                    // FR-9.9 Step 2: Streaming hard cap — disconnect immediately on overflow (A37)
                    if (totalFileBytes > request.maxFileBytes()) {
                        return AttemptOutcome.fail(
                                DownloadFailureReason.SIZE_LIMIT_EXCEEDED,
                                status,
                                null,
                                "Stream exceeded max_file_bytes (" + request.maxFileBytes()
                                        + " bytes) after reading " + totalFileBytes + " bytes from " + resolvedUri,
                                null
                        );
                    }
                    if (digest != null) {
                        digest.update(buffer, 0, read);
                    }
                    out.write(buffer, 0, read);
                    if (progress != null) {
                        progress.onBytesTransferred(read, request.label());
                    }
                }
                out.flush();
            } catch (IOException ioe) {
                // FR-9.4 / A7: Keep partial file for Range resume on transient I/O errors or mirror hot-switch
                if (totalFileBytes > 0L
                        && (transferHandle.wasAbortedForMirrorSwitch()
                        || totalFileBytes >= config.resumeThresholdBytes()
                        || (request.expectedSizeBytes() > 0L && request.expectedSizeBytes() >= config.resumeThresholdBytes()))) {
                    preservePartOnIoFailure = true;
                }
                if (transferHandle.wasAbortedForMirrorSwitch()) {
                    return AttemptOutcome.mirrorSwitchedOutcome();
                }
                throw ioe;
            }

            // Compute full-file hash (for resumed files, hash the complete file from byte 0 to EOF)
            String actualHash = digest != null
                    ? HashUtil.formatHex(digest.digest())
                    : HashUtil.hashHex(request.hashAlgorithm(), partFile);
            if (!HashUtil.constantTimeEqualsHex(request.expectedHash(), actualHash)) {
                return AttemptOutcome.fail(
                        DownloadFailureReason.HASH_MISMATCH_POSSIBLE_STALE_CDN,
                        status,
                        actualHash,
                        "Hash mismatch for " + request.label() + " from " + resolvedUri
                                + ": expected " + request.expectedHash() + " but got " + actualHash,
                        null
                );
            }

            AtomicFileOps.fsyncFile(partFile);
            AtomicFileOps.moveAtomicallyWithFallback(partFile, destination);
            if (!Files.isRegularFile(destination, LinkOption.NOFOLLOW_LINKS)) {
                return AttemptOutcome.fail(
                        DownloadFailureReason.NETWORK_ERROR,
                        status,
                        actualHash,
                        "Staged destination missing immediately after move: " + destination,
                        null
                );
            }
            committed = true;
            return AttemptOutcome.ok(resolvedUri, status, actualHash, totalFileBytes);
        } finally {
            if (!committed && !preservePartOnIoFailure) {
                AtomicFileOps.deleteQuietly(partFile);
            }
        }
    }

    /**
     * Parses RFC 9110 {@code Content-Range: bytes <start>-<end>/<total|*>} and verifies {@code start == expectedOffset}.
     * Returns declared total length (or {@code -1} if {@code *}), or {@code -2} if malformed or offset mismatch.
     */
    private static long parseContentRangeTotalIfMatchesOffset(String headerValue, long expectedOffset) {
        if (headerValue == null || headerValue.isBlank()) {
            return -2L;
        }
        String trimmed = headerValue.trim();
        if (!trimmed.regionMatches(true, 0, "bytes ", 0, 6)) {
            return -2L;
        }
        String spec = trimmed.substring(6).trim();
        int slash = spec.indexOf('/');
        if (slash <= 0) {
            return -2L;
        }
        String rangePart = spec.substring(0, slash).trim();
        String totalPart = spec.substring(slash + 1).trim();
        int dash = rangePart.indexOf('-');
        if (dash <= 0) {
            return -2L;
        }
        try {
            long start = Long.parseLong(rangePart.substring(0, dash).trim());
            long end = Long.parseLong(rangePart.substring(dash + 1).trim());
            if (start != expectedOffset || end < start) {
                return -2L;
            }
            if ("*".equals(totalPart)) {
                return -1L;
            }
            long total = Long.parseLong(totalPart);
            return total >= end + 1 ? total : -2L;
        } catch (NumberFormatException e) {
            return -2L;
        }
    }

    private static final long MAX_RETRY_AFTER_MS = 15_000L;

    private static long parseRetryAfterMillis(String headerValue) {
        if (headerValue == null || headerValue.isBlank()) {
            return 0L;
        }
        try {
            long seconds = Long.parseLong(headerValue.trim());
            if (seconds <= 0L) {
                return 0L;
            }
            return Math.min(TimeUnit.SECONDS.toMillis(seconds), MAX_RETRY_AFTER_MS);
        } catch (NumberFormatException ignored) {
            return 0L;
        }
    }

    private void sleepBackoff(int attemptIndex, long expectedMirrorGen, long retryAfterMillis) {
        long baseMillis = config.initialBackoff().toMillis();
        long delayMillis = baseMillis > 0L ? baseMillis * (1L << Math.min(attemptIndex, 5)) : 0L;
        if (retryAfterMillis > 0L) {
            delayMillis = Math.max(delayMillis, Math.min(retryAfterMillis, MAX_RETRY_AFTER_MS));
        }
        if (delayMillis <= 0L) {
            return;
        }
        long deadline = System.nanoTime() + TimeUnit.MILLISECONDS.toNanos(delayMillis);
        while (System.nanoTime() < deadline) {
            if (runtimeControl.mirrorGeneration() != expectedMirrorGen) {
                return;
            }
            long remMs = Math.max(1L, Math.min(50L, TimeUnit.NANOSECONDS.toMillis(deadline - System.nanoTime())));
            try {
                Thread.sleep(remMs);
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
                return;
            }
        }
    }

    private static boolean isRedirect(int status) {
        return status == 301 || status == 302 || status == 303 || status == 307 || status == 308;
    }

    public static URI resolveCanonicalModrinthFallbackUri(URI initialUri) {
        if (initialUri == null || !"https".equalsIgnoreCase(initialUri.getScheme())) {
            return null;
        }
        String host = initialUri.getHost();
        if (host == null || host.equalsIgnoreCase(dev.chiffonupdater.core.modrinth.ModrinthClientConfig.DEFAULT_CDN_HOST)) {
            return null;
        }
        String rawPath = initialUri.getRawPath();
        if (rawPath == null || !rawPath.startsWith("/data/") || !rawPath.contains("/versions/")) {
            return null;
        }
        String rawQuery = initialUri.getRawQuery() != null ? ("?" + initialUri.getRawQuery()) : "";
        return URI.create("https://" + dev.chiffonupdater.core.modrinth.ModrinthClientConfig.DEFAULT_CDN_HOST + rawPath + rawQuery);
    }

    private static void closeQuietly(InputStream in) {
        if (in != null) {
            try {
                in.close();
            } catch (IOException ignored) {
            }
        }
    }

    private static long elapsedMillis(long startNanos) {
        return Duration.ofNanos(System.nanoTime() - startNanos).toMillis();
    }

    @Override
    public void close() {
        executor.shutdownNow();
    }

    private record AttemptOutcome(
            boolean succeeded,
            boolean mirrorSwitched,
            URI finalUri,
            int httpStatus,
            DownloadFailureReason reason,
            String actualHash,
            long bytesDownloaded,
            String detail,
            Throwable cause,
            long retryAfterMillis
    ) {
        static AttemptOutcome ok(URI finalUri, int status, String actualHash, long bytes) {
            return new AttemptOutcome(true, false, finalUri, status, null, actualHash, bytes, null, null, 0L);
        }

        static AttemptOutcome mirrorSwitchedOutcome() {
            return new AttemptOutcome(false, true, null, -1, null, null, 0L, "Mirror switched", null, 0L);
        }

        static AttemptOutcome fail(
                DownloadFailureReason reason,
                int status,
                String actualHash,
                String detail,
                Throwable cause
        ) {
            return fail(reason, status, actualHash, detail, cause, 0L);
        }

        static AttemptOutcome fail(
                DownloadFailureReason reason,
                int status,
                String actualHash,
                String detail,
                Throwable cause,
                long retryAfterMillis
        ) {
            return new AttemptOutcome(false, false, null, status, reason, actualHash, 0L, detail, cause, retryAfterMillis);
        }
    }
}
