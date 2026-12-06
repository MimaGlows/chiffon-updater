package dev.chiffonupdater.neoforge.client.runtime;

import dev.chiffonupdater.core.auth.SensitiveDataRedactor;
import dev.chiffonupdater.core.download.UrlValidator;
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
import java.time.Duration;
import java.util.Objects;
import java.util.OptionalLong;
import java.util.Set;

/**
 * Bounded, redirect-validated HTTP fetcher for small manifest metadata ({@code release.json},
 * {@code release.json.sig}, {@code pack.toml}, {@code index.toml}) enforcing HTTPS and {@link HostPolicy}
 * on every hop (FR-3.1, FR-3.7, FR-8.3).
 */
public final class ManifestHttpFetcher {
    private static final String USER_AGENT = "ChiffonUpdater/1.0 (Java 21)";
    private static final int MAX_REDIRECTS = 5;
    private static final int BUFFER_SIZE = 8192;

    public static final long MAX_MANIFEST_BYTES = 16L * 1024 * 1024;

    private final UrlValidator urlValidator;
    private final HttpClient httpClient;

    public ManifestHttpFetcher(HostPolicy hostPolicy) {
        this(UrlValidator.fromHostPolicy(Objects.requireNonNull(hostPolicy, "hostPolicy")));
    }

    public ManifestHttpFetcher(UrlValidator urlValidator) {
        this.urlValidator = Objects.requireNonNull(urlValidator, "urlValidator");
        this.httpClient = HttpClient.newBuilder()
                .connectTimeout(Duration.ofSeconds(15))
                .followRedirects(HttpClient.Redirect.NEVER)
                .build();
    }

    public byte[] fetchBytes(URI initialUri, boolean noCache, long maxBytes) throws ManifestFetchException {
        Objects.requireNonNull(initialUri, "initialUri");
        URI currentUri;
        try {
            currentUri = urlValidator.validate(initialUri.toASCIIString());
        } catch (SecurityPolicyException e) {
            throw new ManifestFetchException(
                    SensitiveDataRedactor.redactUrl(initialUri, Set.of()),
                    -1,
                    "Manifest URL rejected by host policy: " + e.getMessage(),
                    e
            );
        }

        HttpResponse<InputStream> response = null;
        int status = -1;
        try {
            for (int hop = 0; hop <= MAX_REDIRECTS; hop++) {
                // Re-validate immediately before every hop request (enforces HostPolicy + SsrfGuard, P1-2)
                try {
                    currentUri = urlValidator.validate(currentUri.toASCIIString());
                } catch (SecurityPolicyException e) {
                    throw new ManifestFetchException(
                            SensitiveDataRedactor.redactUrl(currentUri, Set.of()),
                            status,
                            "Manifest URL rejected by host/SSRF policy: " + e.getMessage(),
                            e
                    );
                }
                HttpRequest.Builder reqBuilder = HttpRequest.newBuilder(currentUri)
                        .GET()
                        .timeout(Duration.ofSeconds(30))
                        .header("User-Agent", USER_AGENT);
                if (noCache) {
                    reqBuilder.header("Cache-Control", "no-cache");
                    reqBuilder.header("Pragma", "no-cache");
                }
                response = httpClient.send(reqBuilder.build(), HttpResponse.BodyHandlers.ofInputStream());
                status = response.statusCode();

                if (status == 301 || status == 302 || status == 303 || status == 307 || status == 308) {
                    String location = response.headers().firstValue("Location").orElse(null);
                    closeQuietly(response.body());
                    response = null;
                    if (location == null || location.isBlank()) {
                        throw new ManifestFetchException(
                                SensitiveDataRedactor.redactUrl(currentUri, Set.of()),
                                status,
                                "HTTP " + status + " redirect missing Location header",
                                null
                        );
                    }
                    URI next;
                    try {
                        next = PackUrlEncoder.resolveRedirectLocation(currentUri, location);
                    } catch (IllegalArgumentException iae) {
                        throw new ManifestFetchException(
                                SensitiveDataRedactor.redactUrl(currentUri, Set.of()),
                                status,
                                "HTTP " + status + " redirect has invalid Location header: " + iae.getMessage(),
                                iae
                        );
                    }
                    try {
                        // Red Line 4: Strictly forbid https:// -> http:// redirect downgrade
                        UrlValidator.rejectHttpsToHttpDowngrade(currentUri, next);
                        currentUri = urlValidator.validate(next.toASCIIString());
                    } catch (SecurityPolicyException e) {
                        throw new ManifestFetchException(
                                SensitiveDataRedactor.redactUrl(next, Set.of()),
                                status,
                                "Redirect target rejected by host/SSRF policy: " + e.getMessage(),
                                e
                        );
                    }
                    continue;
                }
                URI responseUri = response.uri();
                if (responseUri != null && responseUri.getHost() != null
                        && currentUri.getHost() != null
                        && !responseUri.getHost().equalsIgnoreCase(currentUri.getHost())) {
                    closeQuietly(response.body());
                    throw new ManifestFetchException(
                            SensitiveDataRedactor.redactUrl(responseUri, Set.of()),
                            status,
                            "Manifest final host '" + responseUri.getHost() + "' diverged from validated host '"
                                    + currentUri.getHost() + "'",
                            null
                    );
                }
                break;
            }

            URI safeUri = SensitiveDataRedactor.redactUrl(currentUri, Set.of());
            if (response == null) {
                throw new ManifestFetchException(safeUri, status, "Too many HTTP redirects", null);
            }
            if (status < 200 || status >= 300) {
                closeQuietly(response.body());
                throw new ManifestFetchException(safeUri, status, "HTTP " + status + " fetching " + safeUri, null);
            }

            OptionalLong contentLen = response.headers().firstValueAsLong("Content-Length");
            if (contentLen.isPresent() && contentLen.getAsLong() > maxBytes) {
                closeQuietly(response.body());
                throw new ManifestFetchException(
                        safeUri,
                        status,
                        "Manifest exceeds size limit (" + contentLen.getAsLong() + " > " + maxBytes + ")",
                        null
                );
            }

            ByteArrayOutputStream out = new ByteArrayOutputStream();
            byte[] buf = new byte[BUFFER_SIZE];
            long total = 0L;
            try (InputStream in = response.body()) {
                int read;
                while ((read = in.read(buf)) != -1) {
                    total += read;
                    if (total > maxBytes) {
                        throw new ManifestFetchException(
                                safeUri,
                                status,
                                "Manifest stream exceeded size limit (" + maxBytes + " bytes)",
                                null
                        );
                    }
                    out.write(buf, 0, read);
                }
            }
            return out.toByteArray();
        } catch (ManifestFetchException e) {
            throw e;
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            if (response != null) {
                closeQuietly(response.body());
            }
            throw new ManifestFetchException(
                    SensitiveDataRedactor.redactUrl(currentUri, Set.of()),
                    status,
                    "Manifest fetch interrupted",
                    e
            );
        } catch (IOException e) {
            if (response != null) {
                closeQuietly(response.body());
            }
            throw new ManifestFetchException(
                    SensitiveDataRedactor.redactUrl(currentUri, Set.of()),
                    status,
                    "Network error fetching " + SensitiveDataRedactor.redactUrl(currentUri, Set.of()) + ": " + e.getMessage(),
                    e
            );
        }
    }

    public static URI deriveSignatureUrl(URI releaseUrl) {
        String raw = releaseUrl.toASCIIString();
        int q = raw.indexOf('?');
        if (q >= 0) {
            return URI.create(raw.substring(0, q) + ".sig" + raw.substring(q));
        }
        return URI.create(raw + ".sig");
    }

    private static void closeQuietly(InputStream in) {
        if (in != null) {
            try {
                in.close();
            } catch (IOException ignored) {
            }
        }
    }

    public static final class ManifestFetchException extends IOException {
        private final URI redactedUrl;
        private final int httpStatus;

        public ManifestFetchException(URI redactedUrl, int httpStatus, String message, Throwable cause) {
            super(message, cause);
            this.redactedUrl = redactedUrl;
            this.httpStatus = httpStatus;
        }

        public URI redactedUrl() {
            return redactedUrl;
        }

        public int httpStatus() {
            return httpStatus;
        }
    }
}
