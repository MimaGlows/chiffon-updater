package dev.chiffonupdater.core.bootstrap;

import dev.chiffonupdater.core.config.UpdaterConfig;
import dev.chiffonupdater.core.crypto.Ed25519Keys;
import dev.chiffonupdater.core.crypto.Ed25519Verifier;
import dev.chiffonupdater.core.download.UrlValidator;
import dev.chiffonupdater.core.packwiz.PackUrlEncoder;
import dev.chiffonupdater.core.security.HostPolicy;
import dev.chiffonupdater.core.security.SignedHttpOrigin;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.net.URI;
import java.net.URISyntaxException;
import java.net.URLDecoder;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.security.PublicKey;
import java.time.Duration;
import java.util.Locale;
import java.util.Objects;

/**
 * Pure Java 21 {@code chiffon://} decentralized bootstrap URI resolver and Ed25519 signature verifier.
 *
 * <p>Zero Minecraft / NeoForge dependencies so the future standalone Chiffon Launcher can reuse it directly.
 */
public final class ChiffonUriResolver {
    public static final String SCHEME = "chiffon";
    public static final String SCHEME_SIGNED_HTTP = "chiffon-http";
    public static final String DEFAULT_WELL_KNOWN_PATH = "/.well-known/chiffon.json";
    public static final int MAX_BOOTSTRAP_JSON_BYTES = 256 * 1024;
    public static final int MAX_SIGNATURE_BYTES = 4 * 1024;
    public static final int MAX_REDIRECTS = 3;
    public static final Duration DEFAULT_TIMEOUT = Duration.ofSeconds(10);
    private static final String USER_AGENT = "ChiffonUpdater/1.0 (Java 21)";

    /**
     * Controlled resolution options. Production callers MUST use {@link #strictProduction()}.
     */
    public record ResolveOptions(
            boolean allowPrivateAndLoopbackHttpForTesting,
            SsrfGuard.DnsResolver dnsResolver,
            Duration timeout,
            HttpClient customHttpClient
    ) {
        public static ResolveOptions strictProduction() {
            return new ResolveOptions(false, SsrfGuard.SYSTEM_DNS, DEFAULT_TIMEOUT, null);
        }

        public static ResolveOptions strictWithDns(SsrfGuard.DnsResolver dnsResolver) {
            return new ResolveOptions(false, dnsResolver, DEFAULT_TIMEOUT, null);
        }

        /**
         * Explicitly permits loopback / local HTTP transport strictly for unit tests or local integration testing.
         */
        public static ResolveOptions forLocalTesting(boolean useHttpInsteadOfHttps) {
            return new ResolveOptions(useHttpInsteadOfHttps, SsrfGuard.SYSTEM_DNS, DEFAULT_TIMEOUT, null);
        }

        public static ResolveOptions forLocalTesting(boolean useHttpInsteadOfHttps, HttpClient httpClient) {
            return new ResolveOptions(useHttpInsteadOfHttps, SsrfGuard.SYSTEM_DNS, DEFAULT_TIMEOUT, httpClient);
        }
    }

    /**
     * Verified result of resolving a {@code chiffon://} URI. Ready for mandatory human confirmation
     * before persisting {@link #updaterConfig()} to {@code config/chiffon-updater.json}.
     */
    public record ResolvedBootstrap(
            ParsedChiffonUri parsedUri,
            BootstrapManifest manifest,
            UpdaterConfig updaterConfig,
            byte[] rawManifestBytes,
            String signatureBase64
    ) {
        public ResolvedBootstrap {
            Objects.requireNonNull(parsedUri, "parsedUri");
            Objects.requireNonNull(manifest, "manifest");
            Objects.requireNonNull(updaterConfig, "updaterConfig");
            rawManifestBytes = Objects.requireNonNull(rawManifestBytes, "rawManifestBytes").clone();
            Objects.requireNonNull(signatureBase64, "signatureBase64");
        }

        public String keyAShortFingerprint() {
            return parsedUri.keyAShortFingerprint();
        }

        public String keyAFullFingerprint() {
            return parsedUri.keyAFingerprint();
        }
    }

    private final ResolveOptions options;

    public ChiffonUriResolver() {
        this(ResolveOptions.strictProduction());
    }

    public ChiffonUriResolver(ResolveOptions options) {
        this.options = options != null ? options : ResolveOptions.strictProduction();
    }

    /**
     * Builds a canonical shareable {@code chiffon://} URI from host, optional JSON path, and Key A public key.
     */
    public static String buildUri(String host, String optionalJsonPath, PublicKey keyA) {
        return buildUriWithScheme(SCHEME, host, -1, optionalJsonPath, keyA);
    }

    /**
     * Builds a canonical shareable {@code chiffon-http://} URI for signed-HTTP tunnel/LAN deployments.
     */
    public static String buildSignedHttpUri(String host, int port, String optionalJsonPath, PublicKey keyA) {
        return buildUriWithScheme(SCHEME_SIGNED_HTTP, host, port, optionalJsonPath, keyA);
    }

    /**
     * Builds a canonical {@code chiffon://} URI with an optional non-default port.
     */
    public static String buildUri(String host, int port, String optionalJsonPath, PublicKey keyA) {
        return buildUriWithScheme(SCHEME, host, port, optionalJsonPath, keyA);
    }

    private static String buildUriWithScheme(
            String scheme,
            String host,
            int port,
            String optionalJsonPath,
            PublicKey keyA
    ) {
        Objects.requireNonNull(keyA, "keyA");
        String normalizedHost;
        if (host != null && host.trim().startsWith("[") && host.trim().endsWith("]")) {
            normalizedHost = host.trim().toLowerCase(Locale.ROOT);
        } else {
            normalizedHost = HostPolicy.normalizeAndValidateHost(host);
        }
        if (port == 0 || port > 65535 || port < -1) {
            throw new IllegalArgumentException("Invalid port for bootstrap URI: " + port);
        }
        boolean omitDefaultPort = (SCHEME.equals(scheme) && port == 443)
                || (SCHEME_SIGNED_HTTP.equals(scheme) && port == 80);
        String authority = (port > 0 && !omitDefaultPort) ? (normalizedHost + ":" + port) : normalizedHost;
        String k = Ed25519Keys.encodeRawPublicKeyBase64Url(keyA);
        if (optionalJsonPath == null || optionalJsonPath.isBlank() || "/".equals(optionalJsonPath.trim())) {
            return scheme + "://" + authority + "?k=" + k;
        }
        String path = normalizeAndValidateJsonPath(optionalJsonPath.trim());
        if (DEFAULT_WELL_KNOWN_PATH.equals(path)) {
            return scheme + "://" + authority + "?k=" + k;
        }
        return scheme + "://" + authority + path + "?k=" + k;
    }

    /**
     * Parses and validates a {@code chiffon://} URI without performing any network calls.
     */
    public static ParsedChiffonUri parseUri(String rawUri) {
        return parseUri(rawUri, false);
    }

    public static ParsedChiffonUri parseUri(String rawUri, boolean useHttpForLocalTesting) {
        if (rawUri == null || rawUri.isBlank()) {
            throw new BootstrapException(BootstrapErrorCode.INVALID_URI, "Bootstrap URI must not be blank");
        }
        String trimmed = rawUri.trim();
        for (int i = 0; i < trimmed.length(); i++) {
            char ch = trimmed.charAt(i);
            if (ch <= 0x20 || ch == 0x7F || ch == '\\') {
                throw new BootstrapException(
                        BootstrapErrorCode.INVALID_URI,
                        "Bootstrap URI contains illegal whitespace, control character, or backslash"
                );
            }
        }

        URI uri;
        try {
            uri = new URI(trimmed);
        } catch (URISyntaxException e) {
            throw new BootstrapException(
                    BootstrapErrorCode.INVALID_URI,
                    "Malformed bootstrap URI: " + e.getMessage(),
                    e
            );
        }

        String scheme = uri.getScheme();
        boolean signedHttp = SCHEME_SIGNED_HTTP.equalsIgnoreCase(scheme);
        if (scheme == null || (!SCHEME.equalsIgnoreCase(scheme) && !signedHttp)) {
            throw new BootstrapException(
                    BootstrapErrorCode.INVALID_URI,
                    "Bootstrap URI must start with 'chiffon://' or 'chiffon-http://', got '" + scheme + "'"
            );
        }
        if (uri.getRawFragment() != null) {
            throw new BootstrapException(BootstrapErrorCode.INVALID_URI, "Bootstrap URI must not contain a fragment (#)");
        }
        if (uri.getRawUserInfo() != null || (uri.getRawAuthority() != null && uri.getRawAuthority().contains("@"))) {
            throw new BootstrapException(BootstrapErrorCode.INVALID_URI, "Bootstrap URI userinfo ('user@host') is forbidden");
        }

        String host = uri.getHost();
        if (host == null || host.isBlank()) {
            throw new BootstrapException(BootstrapErrorCode.INVALID_URI, "Bootstrap URI is missing a valid host");
        }
        String normalizedHost;
        if (host.startsWith("[") && host.endsWith("]")) {
            normalizedHost = host.toLowerCase(Locale.ROOT);
        } else {
            try {
                normalizedHost = HostPolicy.normalizeAndValidateHost(host);
            } catch (IllegalArgumentException e) {
                throw new BootstrapException(
                        BootstrapErrorCode.INVALID_URI,
                        "Invalid host in bootstrap URI: " + e.getMessage(),
                        e
                );
            }
        }

        int port = uri.getPort();
        if (port == 0 || port > 65535) {
            throw new BootstrapException(BootstrapErrorCode.INVALID_URI, "Invalid port in bootstrap URI: " + port);
        }

        String rawPath = uri.getRawPath();
        String mappedPath;
        if (rawPath == null || rawPath.isEmpty() || "/".equals(rawPath)) {
            mappedPath = DEFAULT_WELL_KNOWN_PATH;
        } else {
            mappedPath = normalizeAndValidateJsonPath(rawPath);
        }

        String kParam = extractMandatoryKParam(uri.getRawQuery());
        PublicKey keyA;
        try {
            keyA = Ed25519Keys.decodeRawPublicKeyBase64Url(kParam);
        } catch (IllegalArgumentException e) {
            throw new BootstrapException(
                    BootstrapErrorCode.MISSING_OR_INVALID_PUBLIC_KEY,
                    "Invalid bootstrap public key parameter 'k': " + e.getMessage(),
                    e
            );
        }

        String transportScheme = (signedHttp || useHttpForLocalTesting) ? "http" : "https";
        String authority = port > 0 ? (normalizedHost + ":" + port) : normalizedHost;
        URI manifestUrl = URI.create(transportScheme + "://" + authority + mappedPath);
        URI signatureUrl = URI.create(transportScheme + "://" + authority + mappedPath + ".sig");

        String fullFp = Ed25519Keys.fingerprint(keyA);
        String shortFp = Ed25519Keys.shortFingerprint(keyA);

        return new ParsedChiffonUri(
                trimmed,
                normalizedHost,
                port,
                mappedPath,
                manifestUrl,
                signatureUrl,
                keyA,
                kParam,
                fullFp,
                shortFp,
                signedHttp
        );
    }

    /**
     * Resolves a {@code chiffon://} URI over HTTPS with SSRF protection, fetches {@code chiffon.json} and
     * {@code .sig}, verifies exact raw bytes with {@code k}, validates content consistency and key isolation,
     * and returns a {@link ResolvedBootstrap} ready for user confirmation.
     */
    public ResolvedBootstrap resolve(String rawUri) {
        boolean allowTestHttp = options.allowPrivateAndLoopbackHttpForTesting();
        ParsedChiffonUri parsed = parseUri(rawUri, allowTestHttp);
        SignedHttpOrigin signedHttpOrigin = parsed.signedHttpOrigin();

        HttpClient client = options.customHttpClient() != null
                ? options.customHttpClient()
                : HttpClient.newBuilder()
                        .connectTimeout(options.timeout())
                        .followRedirects(HttpClient.Redirect.NEVER)
                        .build();

        byte[] rawJsonBytes = fetchBoundedBytes(client, parsed.manifestUrl(), MAX_BOOTSTRAP_JSON_BYTES, "chiffon.json", signedHttpOrigin);
        byte[] rawSigBytes = fetchBoundedBytes(client, parsed.signatureUrl(), MAX_SIGNATURE_BYTES, "chiffon.json.sig", signedHttpOrigin);
        String sigBase64 = new String(rawSigBytes, StandardCharsets.UTF_8).trim();

        return verifyAndBuild(parsed, rawJsonBytes, sigBase64, allowTestHttp);
    }

    /**
     * Offline verification & conversion helper for already-fetched {@code chiffon.json} + {@code .sig} raw bytes.
     */
    public static ResolvedBootstrap verifyAndBuild(
            ParsedChiffonUri parsed,
            byte[] rawJsonBytes,
            String signatureBase64,
            boolean allowLoopbackHttpForTesting
    ) {
        Objects.requireNonNull(parsed, "parsed");
        Objects.requireNonNull(rawJsonBytes, "rawJsonBytes");
        if (rawJsonBytes.length == 0) {
            throw new BootstrapException(BootstrapErrorCode.INVALID_MANIFEST, "chiffon.json is empty");
        }
        if (rawJsonBytes.length > MAX_BOOTSTRAP_JSON_BYTES) {
            throw new BootstrapException(
                    BootstrapErrorCode.RESPONSE_TOO_LARGE,
                    "chiffon.json exceeds " + MAX_BOOTSTRAP_JSON_BYTES + " bytes"
            );
        }

        // 3. Raw-byte offline Ed25519 verification strictly using 'k' from the bootstrap link (Red Line 2)
        if (!Ed25519Verifier.verifyBase64(rawJsonBytes, signatureBase64, parsed.keyA())) {
            throw new BootstrapException(
                    BootstrapErrorCode.INVALID_SIGNATURE,
                    "Ed25519 signature verification failed for chiffon.json against link key 'k' (fp="
                            + parsed.keyAShortFingerprint() + ")"
            );
        }

        // 4. Content consistency & key isolation validation
        BootstrapManifest manifest = BootstrapManifestParser.parseAndValidate(
                rawJsonBytes,
                parsed.keyA(),
                allowLoopbackHttpForTesting,
                parsed.signedHttpOrigin()
        );
        UpdaterConfig updaterConfig = manifest.toUpdaterConfig(parsed.keyA());

        return new ResolvedBootstrap(parsed, manifest, updaterConfig, rawJsonBytes, signatureBase64.trim());
    }

    private byte[] fetchBoundedBytes(
            HttpClient client,
            URI initialUri,
            int maxBytes,
            String label,
            SignedHttpOrigin signedHttpOrigin
    ) {
        boolean allowTestHttp = options.allowPrivateAndLoopbackHttpForTesting();
        URI currentUri = initialUri;

        for (int hop = 0; hop <= MAX_REDIRECTS; hop++) {
            // Re-validate immediately before every hop request (strict HTTPS or exact signed-HTTP origin + SsrfGuard)
            currentUri = SsrfGuard.validateTargetUrl(currentUri, allowTestHttp, signedHttpOrigin, options.dnsResolver());
            HttpRequest req = HttpRequest.newBuilder(currentUri)
                    .GET()
                    .timeout(options.timeout())
                    .header("User-Agent", USER_AGENT)
                    .header("Cache-Control", "no-cache")
                    .build();

            HttpResponse<InputStream> response;
            try {
                response = client.send(req, HttpResponse.BodyHandlers.ofInputStream());
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
                throw new BootstrapException(
                        BootstrapErrorCode.NETWORK_ERROR,
                        "Interrupted while fetching " + label + " from " + currentUri,
                        e
                );
            } catch (IOException e) {
                throw new BootstrapException(
                        BootstrapErrorCode.NETWORK_ERROR,
                        "Network error fetching " + label + " from " + currentUri + ": " + e.getMessage(),
                        e
                );
            }

            int status = response.statusCode();
            if (status == 301 || status == 302 || status == 303 || status == 307 || status == 308) {
                String location = response.headers().firstValue("Location").orElse(null);
                closeQuietly(response.body());
                if (location == null || location.isBlank()) {
                    throw new BootstrapException(
                            BootstrapErrorCode.REDIRECT_BLOCKED,
                            "HTTP " + status + " redirect missing Location header for " + label,
                            status
                    );
                }
                if (hop == MAX_REDIRECTS) {
                    throw new BootstrapException(
                            BootstrapErrorCode.REDIRECT_BLOCKED,
                            "Too many redirects (>" + MAX_REDIRECTS + ") while fetching " + label,
                            status
                    );
                }
                URI nextUri;
                try {
                    nextUri = PackUrlEncoder.resolveRedirectLocation(currentUri, location);
                } catch (IllegalArgumentException e) {
                    throw new BootstrapException(
                            BootstrapErrorCode.REDIRECT_BLOCKED,
                            "Malformed redirect Location for " + label + ": " + location,
                            status,
                            e
                    );
                }
                try {
                    // Red Line 4: NEVER allow https:// -> http:// redirect downgrade
                    UrlValidator.rejectHttpsToHttpDowngradeForBootstrap(currentUri, nextUri);
                    currentUri = SsrfGuard.validateTargetUrl(nextUri, allowTestHttp, signedHttpOrigin, options.dnsResolver());
                } catch (BootstrapException e) {
                    BootstrapErrorCode redirectCode = (e.errorCode() == BootstrapErrorCode.INSECURE_SCHEME
                            || e.errorCode() == BootstrapErrorCode.SSRF_BLOCKED)
                            ? e.errorCode()
                            : BootstrapErrorCode.REDIRECT_BLOCKED;
                    throw new BootstrapException(
                            redirectCode,
                            "Redirect target rejected for " + label + ": " + e.getMessage(),
                            status,
                            e
                    );
                }
                continue;
            }

            // Final target host consistency check (guards against custom HttpClient auto-redirects or host drift)
            URI responseUri = response.uri();
            if (responseUri != null && responseUri.getHost() != null
                    && !responseUri.getHost().equalsIgnoreCase(currentUri.getHost())) {
                closeQuietly(response.body());
                throw new BootstrapException(
                        BootstrapErrorCode.REDIRECT_BLOCKED,
                        "Final response host '" + responseUri.getHost()
                                + "' does not match validated host '" + currentUri.getHost() + "' for " + label,
                        status
                );
            }

            if (status < 200 || status >= 300) {
                closeQuietly(response.body());
                throw new BootstrapException(
                        BootstrapErrorCode.HTTP_ERROR,
                        "HTTP " + status + " while fetching " + label + " from " + currentUri,
                        status
                );
            }

            try (InputStream in = response.body()) {
                ByteArrayOutputStream out = new ByteArrayOutputStream();
                byte[] buf = new byte[8192];
                int total = 0;
                int read;
                while ((read = in.read(buf)) != -1) {
                    total += read;
                    if (total > maxBytes) {
                        throw new BootstrapException(
                                BootstrapErrorCode.RESPONSE_TOO_LARGE,
                                label + " exceeds maximum allowed size of " + maxBytes + " bytes"
                        );
                    }
                    out.write(buf, 0, read);
                }
                return out.toByteArray();
            } catch (IOException e) {
                throw new BootstrapException(
                        BootstrapErrorCode.NETWORK_ERROR,
                        "Error reading response body for " + label + ": " + e.getMessage(),
                        e
                );
            }
        }

        throw new BootstrapException(BootstrapErrorCode.REDIRECT_BLOCKED, "Redirect loop aborted for " + label);
    }

    private static String normalizeAndValidateJsonPath(String rawPath) {
        String path = rawPath.startsWith("/") ? rawPath : ("/" + rawPath);
        if (!path.toLowerCase(Locale.ROOT).endsWith(".json")) {
            throw new BootstrapException(
                    BootstrapErrorCode.INVALID_URI,
                    "Explicit bootstrap URI path must end with '.json', got: " + path
            );
        }
        if (path.contains("//") || path.contains("\\") || path.contains("\0")) {
            throw new BootstrapException(
                    BootstrapErrorCode.INVALID_URI,
                    "Bootstrap URI path contains forbidden characters: " + path
            );
        }
        String[] segments = path.substring(1).split("/", -1);
        for (String seg : segments) {
            if (seg.isEmpty() || ".".equals(seg) || "..".equals(seg)) {
                throw new BootstrapException(
                        BootstrapErrorCode.INVALID_URI,
                        "Bootstrap URI path contains forbidden segment: " + path
                );
            }
        }
        return path;
    }

    private static String extractMandatoryKParam(String rawQuery) {
        if (rawQuery == null || rawQuery.isBlank()) {
            throw new BootstrapException(
                    BootstrapErrorCode.MISSING_OR_INVALID_PUBLIC_KEY,
                    "Bootstrap URI is missing mandatory Key A public key query parameter '?k=<43-char-Base64URL>'"
            );
        }
        String found = null;
        String[] pairs = rawQuery.split("&", -1);
        for (String pair : pairs) {
            if (pair.isEmpty()) {
                continue;
            }
            int eq = pair.indexOf('=');
            String key = eq >= 0 ? pair.substring(0, eq) : pair;
            String val = eq >= 0 ? pair.substring(eq + 1) : "";
            if ("k".equals(key)) {
                if (found != null) {
                    throw new BootstrapException(
                            BootstrapErrorCode.MISSING_OR_INVALID_PUBLIC_KEY,
                            "Duplicate 'k' parameter in bootstrap URI"
                    );
                }
                found = URLDecoder.decode(val, StandardCharsets.UTF_8);
            }
        }
        if (found == null || found.isBlank()) {
            throw new BootstrapException(
                    BootstrapErrorCode.MISSING_OR_INVALID_PUBLIC_KEY,
                    "Bootstrap URI is missing mandatory Key A public key query parameter '?k=<43-char-Base64URL>'"
            );
        }
        return found;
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
