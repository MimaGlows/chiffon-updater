package dev.chiffonupdater.core.handshake;

import dev.chiffonupdater.core.auth.SensitiveDataRedactor;
import dev.chiffonupdater.core.config.VerifyConfig;
import dev.chiffonupdater.core.crypto.Ed25519Keys;
import dev.chiffonupdater.core.download.UrlValidator;
import dev.chiffonupdater.core.manifest.VerifiedRelease;
import dev.chiffonupdater.core.packwiz.PackUrlEncoder;
import dev.chiffonupdater.core.security.HostPolicy;
import dev.chiffonupdater.core.security.SecurityPolicyException;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.security.PublicKey;
import java.security.SecureRandom;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.ZonedDateTime;
import java.time.format.DateTimeFormatter;
import java.time.format.DateTimeParseException;
import java.util.Base64;
import java.util.List;
import java.util.Objects;
import java.util.Optional;
import java.util.OptionalLong;
import java.util.Set;

/**
 * Second-anchor HTTP handshake client supporting both dynamic {@code HandshakeServer} and static
 * {@code handshake.json} endpoints identically (FR-3.12 ~ FR-3.19b, A27, A29, A30, A32).
 *
 * <p>Uses a default 5-second timeout (FR-3.16) and enforces {@code verify_required} policy:
 * blocks on failure when {@code true}, logs/returns a structured warning when {@code false}.
 */
public final class HandshakeClient {
    public static final Duration DEFAULT_TIMEOUT = Duration.ofSeconds(5);
    public static final long MAX_HANDSHAKE_BYTES = 64L * 1024;
    private static final String USER_AGENT = "ChiffonUpdater/1.0 (Java 21)";
    private static final int MAX_REDIRECTS = 3;

    private final UrlValidator urlValidator;
    private final HostPolicy redirectHostPolicy;
    private final Duration timeout;
    private final Clock clock;
    private final SecureRandom nonceRandom = new SecureRandom();
    private final HttpClient httpClient;

    public HandshakeClient() {
        this(UrlValidator.httpsWithSsrfGuard(), null, DEFAULT_TIMEOUT, Clock.systemUTC());
    }

    public HandshakeClient(HostPolicy redirectHostPolicy) {
        this(UrlValidator.httpsWithSsrfGuard(), redirectHostPolicy, DEFAULT_TIMEOUT, Clock.systemUTC());
    }

    public HandshakeClient(UrlValidator urlValidator, Duration timeout) {
        this(urlValidator, null, timeout, Clock.systemUTC());
    }

    public HandshakeClient(UrlValidator urlValidator, Duration timeout, Clock clock) {
        this(urlValidator, null, timeout, clock);
    }

    public HandshakeClient(UrlValidator urlValidator, HostPolicy redirectHostPolicy, Duration timeout, Clock clock) {
        this.urlValidator = Objects.requireNonNull(urlValidator, "urlValidator");
        this.redirectHostPolicy = redirectHostPolicy;
        this.timeout = Objects.requireNonNull(timeout, "timeout");
        this.clock = Objects.requireNonNull(clock, "clock");
        if (timeout.isNegative() || timeout.isZero()) {
            throw new IllegalArgumentException("Handshake timeout must be positive");
        }
        this.httpClient = HttpClient.newBuilder()
                .connectTimeout(timeout)
                .followRedirects(HttpClient.Redirect.NEVER)
                .build();
    }

    public Duration timeout() {
        return timeout;
    }

    /**
     * Executes the second-anchor verification according to {@code verifyConfig}.
     *
     * @throws HandshakeVerificationException if {@code verifyConfig.verifyRequired()} is {@code true}
     *                                        and the handshake fails, times out, has an invalid Key B signature,
     *                                        or disagrees with the Key A verified release.
     */
    public HandshakeVerificationResult verify(VerifyConfig verifyConfig, VerifiedRelease verifiedRelease) {
        Objects.requireNonNull(verifyConfig, "verifyConfig");
        Objects.requireNonNull(verifiedRelease, "verifiedRelease");

        if (!verifyConfig.isConfigured()) {
            return HandshakeVerificationResult.skipped();
        }

        URI verifyUri = verifyConfig.verifyUrl().orElseThrow();
        List<PublicKey> keyBs = verifyConfig.verifyPublicKeys();
        String primaryKeyBShortFp = Ed25519Keys.shortFingerprint(keyBs.get(0));
        boolean required = verifyConfig.verifyRequired();

        String nonce = generateNonce();
        URI requestUri = appendNonceQueryParam(verifyUri, nonce);

        FetchedHandshake fetched;
        try {
            fetched = fetchHandshakeBytes(requestUri);
        } catch (HandshakeVerificationException e) {
            if (required) {
                throw e;
            }
            return HandshakeVerificationResult.warning(
                    HandshakeVerificationResult.Status.WARN_UNREACHABLE_OR_TIMEOUT,
                    primaryKeyBShortFp,
                    e.getMessage()
            );
        }

        boolean requireFreshnessAndNonce = required && !isStaticHandshakeEndpoint(verifyUri);
        Instant now = clock.instant();

        try {
            HandshakeVerifier.VerifiedClientHandshake verified = HandshakeVerifier.verifyAgainstReleaseForClient(
                    fetched.rawBytes(),
                    keyBs,
                    verifiedRelease,
                    now,
                    nonce,
                    requireFreshnessAndNonce
            );
            String matchedFp = Ed25519Keys.shortFingerprint(verified.matchedKeyB());
            return HandshakeVerificationResult.verified(verified.payload(), matchedFp);
        } catch (HandshakeVerificationException e) {
            HandshakeVerificationException diagnosed = diagnoseClockSkewIfApplicable(e, fetched.serverDate(), now);
            if (required) {
                throw diagnosed;
            }
            HandshakeVerificationResult.Status warnStatus = switch (diagnosed.errorCode()) {
                case VERSION_MISMATCH, CHANNEL_MISMATCH, RELEASE_SHA256_MISMATCH ->
                        HandshakeVerificationResult.Status.WARN_FINGERPRINT_MISMATCH;
                default -> HandshakeVerificationResult.Status.WARN_INVALID_SIGNATURE;
            };
            return HandshakeVerificationResult.warning(warnStatus, primaryKeyBShortFp, diagnosed.getMessage());
        }
    }

    private static final long CLOCK_SKEW_DIAGNOSIS_THRESHOLD_SECONDS = 120L;

    private record FetchedHandshake(byte[] rawBytes, Optional<Instant> serverDate) {
    }

    private static HandshakeVerificationException diagnoseClockSkewIfApplicable(
            HandshakeVerificationException original,
            Optional<Instant> serverDate,
            Instant localNow
    ) {
        if (original.errorCode() != HandshakeVerificationException.ErrorCode.HANDSHAKE_EXPIRED
                || serverDate.isEmpty()) {
            return original;
        }
        long skewSeconds = Math.abs(Duration.between(serverDate.get(), localNow).getSeconds());
        if (skewSeconds > CLOCK_SKEW_DIAGNOSIS_THRESHOLD_SECONDS) {
            return new HandshakeVerificationException(
                    HandshakeVerificationException.ErrorCode.CLOCK_SKEW,
                    "Local system clock differs from server time by " + skewSeconds
                            + "s (server=" + serverDate.get() + ", local=" + localNow
                            + "); please synchronize your operating system clock",
                    serverDate.get().toString(),
                    localNow.toString(),
                    original
            );
        }
        return original;
    }

    private static Optional<Instant> parseHttpDateHeader(String rawDate) {
        if (rawDate == null || rawDate.isBlank()) {
            return Optional.empty();
        }
        try {
            return Optional.of(ZonedDateTime.parse(rawDate.trim(), DateTimeFormatter.RFC_1123_DATE_TIME).toInstant());
        } catch (DateTimeParseException ignored) {
            return Optional.empty();
        }
    }

    private static boolean isStaticHandshakeEndpoint(URI verifyUri) {
        if (verifyUri == null) {
            return false;
        }
        String rawPath = verifyUri.getRawPath();
        return rawPath != null && rawPath.toLowerCase(java.util.Locale.ROOT).endsWith(".json");
    }

    private String generateNonce() {
        byte[] bytes = new byte[16];
        nonceRandom.nextBytes(bytes);
        return Base64.getUrlEncoder().withoutPadding().encodeToString(bytes);
    }

    static URI appendNonceQueryParam(URI baseUri, String nonce) {
        String raw = baseUri.toASCIIString();
        String fragment = "";
        int hashIdx = raw.indexOf('#');
        if (hashIdx >= 0) {
            fragment = raw.substring(hashIdx);
            raw = raw.substring(0, hashIdx);
        }
        String sep = raw.contains("?") ? "&" : "?";
        return URI.create(raw + sep + "nonce=" + nonce + fragment);
    }

    private FetchedHandshake fetchHandshakeBytes(URI initialUri) {
        URI currentUri = validateHandshakeUri(initialUri, "Handshake URL rejected by URL policy: ");
        String initialHost = normalizeHost(currentUri.getHost());

        HttpResponse<InputStream> response = null;
        try {
            for (int hop = 0; hop <= MAX_REDIRECTS; hop++) {
                // Re-validate immediately before opening socket (reduces DNS rebinding TOCTOU window)
                currentUri = validateHandshakeUri(currentUri, "Handshake URL rejected before request: ");
                HttpRequest request = HttpRequest.newBuilder(currentUri)
                        .GET()
                        .timeout(timeout)
                        .header("User-Agent", USER_AGENT)
                        .header("Cache-Control", "no-cache")
                        .header("Pragma", "no-cache")
                        .build();
                response = httpClient.send(request, HttpResponse.BodyHandlers.ofInputStream());
                int status = response.statusCode();
                if (status == 301 || status == 302 || status == 303 || status == 307 || status == 308) {
                    String location = response.headers().firstValue("Location").orElse(null);
                    closeQuietly(response.body());
                    response = null;
                    if (location == null || location.isBlank()) {
                        throw new HandshakeVerificationException(
                                HandshakeVerificationException.ErrorCode.HTTP_ERROR,
                                "Handshake redirect HTTP " + status + " missing Location header"
                        );
                    }
                    if (hop == MAX_REDIRECTS) {
                        throw new HandshakeVerificationException(
                                HandshakeVerificationException.ErrorCode.HTTP_ERROR,
                                "Too many redirects (>" + MAX_REDIRECTS + ") fetching handshake"
                        );
                    }
                    URI next;
                    try {
                        next = PackUrlEncoder.resolveRedirectLocation(currentUri, location);
                    } catch (IllegalArgumentException e) {
                        throw new HandshakeVerificationException(
                                HandshakeVerificationException.ErrorCode.HTTP_ERROR,
                                "Malformed handshake redirect Location: " + e.getMessage(),
                                e
                        );
                    }
                    try {
                        UrlValidator.rejectHttpsToHttpDowngrade(currentUri, next);
                    } catch (SecurityPolicyException e) {
                        throw new HandshakeVerificationException(
                                HandshakeVerificationException.ErrorCode.TIMEOUT_OR_UNREACHABLE,
                                "Handshake redirect downgrade blocked: " + e.getMessage(),
                                e
                        );
                    }
                    URI validatedNext = validateHandshakeUri(next, "Handshake redirect target rejected: ");
                    String nextHost = normalizeHost(validatedNext.getHost());
                    boolean sameOriginalHost = initialHost != null && initialHost.equals(nextHost);
                    boolean allowedByPolicy = redirectHostPolicy != null
                            && nextHost != null
                            && redirectHostPolicy.isHostAllowed(nextHost);
                    if (!sameOriginalHost && !allowedByPolicy) {
                        throw new HandshakeVerificationException(
                                HandshakeVerificationException.ErrorCode.TIMEOUT_OR_UNREACHABLE,
                                "Handshake cross-host redirect blocked: '" + nextHost
                                        + "' does not match verify_url host '" + initialHost + "' or allowed_hosts"
                        );
                    }
                    currentUri = validatedNext;
                    continue;
                }
                // Final host consistency verification
                URI finalResponseUri = response.uri();
                if (finalResponseUri != null && finalResponseUri.getHost() != null) {
                    String respHost = normalizeHost(finalResponseUri.getHost());
                    String expectedHost = normalizeHost(currentUri.getHost());
                    if (expectedHost != null && !expectedHost.equals(respHost)) {
                        closeQuietly(response.body());
                        throw new HandshakeVerificationException(
                                HandshakeVerificationException.ErrorCode.TIMEOUT_OR_UNREACHABLE,
                                "Handshake final response host '" + respHost
                                        + "' diverged from validated target '" + expectedHost + "'"
                        );
                    }
                }
                break;
            }

            URI safeUri = SensitiveDataRedactor.redactUrl(currentUri, Set.of());
            if (response == null) {
                throw new HandshakeVerificationException(
                        HandshakeVerificationException.ErrorCode.HTTP_ERROR,
                        "Too many redirects fetching handshake from " + safeUri
                );
            }
            int status = response.statusCode();
            if (status < 200 || status >= 300) {
                closeQuietly(response.body());
                throw new HandshakeVerificationException(
                        HandshakeVerificationException.ErrorCode.HTTP_ERROR,
                        "Handshake endpoint returned HTTP " + status + " (" + safeUri + ")"
                );
            }

            OptionalLong contentLen = response.headers().firstValueAsLong("Content-Length");
            if (contentLen.isPresent() && contentLen.getAsLong() > MAX_HANDSHAKE_BYTES) {
                closeQuietly(response.body());
                throw new HandshakeVerificationException(
                        HandshakeVerificationException.ErrorCode.INVALID_ENVELOPE,
                        "Handshake response exceeds maximum allowed 64 KB size limit"
                );
            }

            ByteArrayOutputStream out = new ByteArrayOutputStream();
            byte[] buf = new byte[4096];
            long total = 0L;
            try (InputStream in = response.body()) {
                int read;
                while ((read = in.read(buf)) != -1) {
                    total += read;
                    if (total > MAX_HANDSHAKE_BYTES) {
                        throw new HandshakeVerificationException(
                                HandshakeVerificationException.ErrorCode.INVALID_ENVELOPE,
                                "Handshake stream exceeded maximum allowed 64 KB size limit"
                        );
                    }
                    out.write(buf, 0, read);
                }
            }
            Optional<Instant> serverDate = parseHttpDateHeader(response.headers().firstValue("Date").orElse(null));
            return new FetchedHandshake(out.toByteArray(), serverDate);
        } catch (HandshakeVerificationException e) {
            throw e;
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            if (response != null) {
                closeQuietly(response.body());
            }
            throw new HandshakeVerificationException(
                    HandshakeVerificationException.ErrorCode.TIMEOUT_OR_UNREACHABLE,
                    "Handshake request interrupted",
                    e
            );
        } catch (IOException e) {
            if (response != null) {
                closeQuietly(response.body());
            }
            throw new HandshakeVerificationException(
                    HandshakeVerificationException.ErrorCode.TIMEOUT_OR_UNREACHABLE,
                    "Handshake request failed or timed out (" + timeout.toMillis() + "ms): "
                            + SensitiveDataRedactor.redactText(e.getMessage(), Set.of()),
                    e
            );
        }
    }

    /**
     * Derives the default {@code POST /pack/auth} endpoint from a configured {@code verify_url}
     * (e.g. {@code https://host/pack/handshake} -> {@code https://host/pack/auth}).
     */
    public static URI deriveAuthEndpoint(URI verifyUrl) {
        Objects.requireNonNull(verifyUrl, "verifyUrl");
        String path = verifyUrl.getRawPath();
        String newPath;
        if (path == null || path.isEmpty() || "/".equals(path)) {
            newPath = "/pack/auth";
        } else if (path.endsWith("/handshake")) {
            newPath = path.substring(0, path.length() - "/handshake".length()) + "/auth";
        } else if (path.endsWith("/handshake.json")) {
            newPath = path.substring(0, path.length() - "/handshake.json".length()) + "/auth";
        } else {
            int lastSlash = path.lastIndexOf('/');
            newPath = (lastSlash >= 0 ? path.substring(0, lastSlash) : "") + "/auth";
        }
        return URI.create(verifyUrl.getScheme() + "://" + verifyUrl.getRawAuthority() + newPath);
    }

    private URI validateHandshakeUri(URI uri, String errorPrefix) {
        try {
            return urlValidator.validate(uri.toASCIIString());
        } catch (SecurityPolicyException e) {
            throw new HandshakeVerificationException(
                    HandshakeVerificationException.ErrorCode.TIMEOUT_OR_UNREACHABLE,
                    errorPrefix + e.getMessage(),
                    e
            );
        }
    }

    private static String normalizeHost(String host) {
        return (host == null || host.isBlank()) ? null : host.trim().toLowerCase(java.util.Locale.ROOT);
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
