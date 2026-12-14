package dev.chiffonupdater.cli.cmd;

import dev.chiffonupdater.cli.CliArgs;
import dev.chiffonupdater.cli.CliException;
import dev.chiffonupdater.cli.build.BuildRulesConfig;
import dev.chiffonupdater.cli.util.CliUrlValidator;
import dev.chiffonupdater.cli.util.KeyFiles;
import dev.chiffonupdater.core.auth.DownloadAuthorizer;
import dev.chiffonupdater.core.auth.HandshakeDownloadAuthorizer;
import dev.chiffonupdater.core.auth.NoOpDownloadAuthorizer;
import dev.chiffonupdater.core.auth.PasscodePromptCallback;
import dev.chiffonupdater.core.auth.SensitiveDataRedactor;
import dev.chiffonupdater.core.bootstrap.BootstrapException;
import dev.chiffonupdater.core.bootstrap.BootstrapManifest;
import dev.chiffonupdater.core.bootstrap.BootstrapManifestParser;
import dev.chiffonupdater.core.bootstrap.ChiffonUriResolver;
import dev.chiffonupdater.core.bundle.BundleSpec;
import dev.chiffonupdater.core.config.ConfigValidationException;
import dev.chiffonupdater.core.config.UpdaterConfig;
import dev.chiffonupdater.core.config.UpdaterConfigLoader;
import dev.chiffonupdater.core.config.VerifyConfig;
import dev.chiffonupdater.core.crypto.Ed25519Verifier;
import dev.chiffonupdater.core.crypto.HashAlgorithm;
import dev.chiffonupdater.core.crypto.HashUtil;
import dev.chiffonupdater.core.crypto.TrustedKey;
import dev.chiffonupdater.core.crypto.TrustedKeyRing;
import dev.chiffonupdater.core.download.AtomicFileOps;
import dev.chiffonupdater.core.download.DownloadConfig;
import dev.chiffonupdater.core.download.DownloadEngine;
import dev.chiffonupdater.core.download.DownloadException;
import dev.chiffonupdater.core.download.DownloadFailureReason;
import dev.chiffonupdater.core.download.DownloadRequest;
import dev.chiffonupdater.core.download.DownloadResult;
import dev.chiffonupdater.core.download.ReadTimeoutInputStream;
import dev.chiffonupdater.core.env.EnvironmentSpec;
import dev.chiffonupdater.core.ffmpeg.TarGzExtractor;
import dev.chiffonupdater.core.handshake.HandshakeClient;
import dev.chiffonupdater.core.handshake.HandshakeVerificationException;
import dev.chiffonupdater.core.handshake.HandshakeVerificationResult;
import dev.chiffonupdater.core.manifest.FfmpegArtifact;
import dev.chiffonupdater.core.manifest.McefRuntimeArtifact;
import dev.chiffonupdater.core.manifest.ReleaseManifest;
import dev.chiffonupdater.core.manifest.ServerIndexReference;
import dev.chiffonupdater.core.manifest.SignatureChainException;
import dev.chiffonupdater.core.manifest.SignatureChainVerifier;
import dev.chiffonupdater.core.manifest.VerifiedIndexToml;
import dev.chiffonupdater.core.manifest.VerifiedPackToml;
import dev.chiffonupdater.core.manifest.VerifiedRelease;
import dev.chiffonupdater.core.mcef.McefArchiveExtractor;
import dev.chiffonupdater.core.packwiz.IndexFileEntry;
import dev.chiffonupdater.core.packwiz.IndexToml;
import dev.chiffonupdater.core.packwiz.IndexTomlParser;
import dev.chiffonupdater.core.packwiz.ModSide;
import dev.chiffonupdater.core.packwiz.PackFileSpec;
import dev.chiffonupdater.core.packwiz.PackUrlEncoder;
import dev.chiffonupdater.core.packwiz.PackwizMetaFetcher;
import dev.chiffonupdater.core.packwiz.PackwizParseException;
import dev.chiffonupdater.core.packwiz.PackwizResolver;
import dev.chiffonupdater.core.packwiz.PwTomlMeta;
import dev.chiffonupdater.core.packwiz.PwTomlParser;
import dev.chiffonupdater.core.security.PathSafetyPolicy;
import dev.chiffonupdater.core.security.SecurityErrorCode;
import dev.chiffonupdater.core.security.SecurityPolicyException;
import dev.chiffonupdater.server.cdn.CdnSigner;
import dev.chiffonupdater.server.cdn.CdnSignerAuthorizerAdapter;
import dev.chiffonupdater.server.cdn.CdnSignerConfig;
import dev.chiffonupdater.server.cdn.CdnSignerFactory;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.io.PrintStream;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardOpenOption;
import java.security.MessageDigest;
import java.security.PublicKey;
import java.time.Duration;
import java.util.ArrayList;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.zip.ZipEntry;
import java.util.zip.ZipInputStream;

/**
 * {@code chiffon-updater-cli verify}: performs an end-to-end readback verification of a published
 * remote HTTPS or local loopback HTTP release using the exact client raw-byte signature chain
 * ({@link SignatureChainVerifier}) and full manifest + file hash readback (§2.1, §3.2, FR-8.4~8.5, A21, A33).
 */
public final class VerifyCommand {
    private static final String USER_AGENT = "ChiffonUpdater/1.0 (Java 21)";
    private static final long MAX_RELEASE_JSON_BYTES = 4L * 1024 * 1024;
    private static final long MAX_SIGNATURE_BYTES = 4L * 1024;
    private static final long MAX_MANIFEST_TOML_BYTES = 16L * 1024 * 1024;
    private static final long MAX_PW_TOML_BYTES = 2L * 1024 * 1024;
    private static final int MAX_REDIRECTS = 5;
    private static final int DEFAULT_CONNECT_TIMEOUT_SECONDS = 15;
    private static final int DEFAULT_READ_TIMEOUT_SECONDS = 30;
    private static final int DEFAULT_RETRIES = 3;
    private static final long DEFAULT_RETRY_BACKOFF_MS = 500L;
    private static final long MAX_RETRY_BACKOFF_MS = 15_000L;

    private record VerifyHttpPolicy(
            Duration connectTimeout,
            Duration readTimeout,
            int maxRetries,
            Duration initialBackoff,
            AtomicInteger recoveredRetries
    ) {
    }

    private static final Set<String> VALUE_OPTIONS = Set.of(
            "--release-url",
            "--sig-url",
            "--config",
            "--key-id",
            "--public-key",
            "--allowed-host",
            "--channel",
            "--verify-url",
            "--verify-public-key",
            "--cdn-signer",
            "--cdn-config",
            "--cdn-secret-env",
            "--cdn-sign-param",
            "--cdn-time-param",
            "--cdn-hash-alg",
            "--cdn-ttl",
            "--cdn-time-format",
            "--cdn-header-name",
            "--cdn-path-prefix",
            "--build-rules",
            "--bootstrap-file",
            "--bootstrap-uri",
            "--connect-timeout",
            "--read-timeout",
            "--retries",
            "--retry-backoff-ms"
    );
    private static final Set<String> BOOLEAN_FLAGS = Set.of(
            "--skip-ffmpeg",
            "--skip-mcef",
            "--skip-external-files"
    );

    private VerifyCommand() {
    }

    public static void execute(String[] rawArgs, PrintStream out) throws IOException {
        CliArgs args = CliArgs.parse(rawArgs, BOOLEAN_FLAGS);
        if (args.hasHelp()) {
            out.println(usage());
            return;
        }
        args.rejectUnknownOptions(VALUE_OPTIONS, BOOLEAN_FLAGS);

        Optional<Path> configPathOpt = args.getOptionalPath("--config");
        UpdaterConfig loadedConfig = null;
        if (configPathOpt.isPresent()) {
            try {
                loadedConfig = UpdaterConfigLoader.loadAllowingLoopbackHttp(configPathOpt.get());
            } catch (ConfigValidationException e) {
                throw CliException.failure("Invalid --config file: " + e.getMessage(), e);
            }
        }

        String releaseUrlRaw = args.getOptional("--release-url")
                .orElse(loadedConfig != null ? loadedConfig.releaseUrl().toASCIIString() : null);
        if (releaseUrlRaw == null || releaseUrlRaw.isBlank()) {
            throw CliException.usage("Missing --release-url <url> (or specify --config <chiffon-updater.json>)");
        }

        // Resolve TrustedKeyRing from --config and/or explicit --key-id / --public-key pairs
        List<TrustedKey> keys = new ArrayList<>();
        if (loadedConfig != null) {
            keys.addAll(loadedConfig.trustedKeys());
        }
        List<String> cliKeyIds = args.getAll("--key-id");
        List<String> cliPubKeys = args.getAll("--public-key");
        if (cliKeyIds.size() != cliPubKeys.size()) {
            throw CliException.usage("Each --key-id must be paired with a matching --public-key");
        }
        for (int i = 0; i < cliKeyIds.size(); i++) {
            String keyId = KeyFiles.validateKeyId(cliKeyIds.get(i));
            PublicKey pub = KeyFiles.readPublicKeyOrBase64(cliPubKeys.get(i));
            keys.add(TrustedKey.of(keyId, pub));
        }
        if (keys.isEmpty()) {
            throw CliException.usage("Provide trusted public keys via --config <file> or --key-id <id> --public-key <base64-or-file>");
        }
        TrustedKeyRing keyRing;
        try {
            keyRing = new TrustedKeyRing(keys);
        } catch (IllegalArgumentException e) {
            throw CliException.failure("Invalid trusted key set: " + e.getMessage(), e);
        }

        // Validate release URL and build allowed host set
        URI releaseUri;
        try {
            releaseUri = CliUrlValidator.validateBaseUrl(releaseUrlRaw);
        } catch (SecurityPolicyException e) {
            throw CliException.failure("Invalid --release-url: " + e.getMessage(), e);
        }

        String sigUrlRaw = args.getOptional("--sig-url").orElseGet(() -> deriveSigUrl(releaseUri));
        URI sigUri;
        try {
            sigUri = CliUrlValidator.validateBaseUrl(sigUrlRaw);
        } catch (SecurityPolicyException e) {
            throw CliException.failure("Invalid --sig-url: " + e.getMessage(), e);
        }

        Set<String> allowedHosts = new LinkedHashSet<>();
        if (loadedConfig != null) {
            allowedHosts.addAll(loadedConfig.allowedHosts());
        }
        for (String h : args.getAll("--allowed-host")) {
            try {
                allowedHosts.add(CliUrlValidator.normalizeHostAllowingIpv6Loopback(h));
            } catch (IllegalArgumentException e) {
                throw CliException.usage("Invalid --allowed-host '" + h + "': " + e.getMessage());
            }
        }
        String releaseHost = CliUrlValidator.normalizeHostAllowingIpv6Loopback(releaseUri.getHost());
        String sigHost = CliUrlValidator.normalizeHostAllowingIpv6Loopback(sigUri.getHost());
        if (loadedConfig == null || CliUrlValidator.isLoopbackHost(releaseHost)) {
            allowedHosts.add(releaseHost);
        }
        if (loadedConfig == null || CliUrlValidator.isLoopbackHost(sigHost)) {
            allowedHosts.add(sigHost);
        }

        boolean allowLoopbackHttp = "http".equalsIgnoreCase(releaseUri.getScheme())
                || "http".equalsIgnoreCase(sigUri.getScheme());
        CliUrlValidator urlValidator = new CliUrlValidator(allowedHosts, allowLoopbackHttp);

        String expectedChannel = args.getOptional("--channel")
                .orElse(loadedConfig != null ? loadedConfig.channel() : null);
        List<URI> mirrors = loadedConfig != null ? loadedConfig.mirrors() : List.of();
        boolean skipFfmpeg = args.hasFlag("--skip-ffmpeg");
        boolean skipMcef = args.hasFlag("--skip-mcef");
        boolean skipExternalFiles = args.hasFlag("--skip-external-files");

        // Resolve optional pluggable vendor-neutral CDN signer for anti-hotlink readback verification
        CdnSignerConfig cdnSignerConfig;
        CdnSigner cdnSigner;
        try {
            cdnSignerConfig = ServeCommand.parseCdnSignerConfig(args);
            cdnSigner = CdnSignerFactory.create(cdnSignerConfig);
        } catch (IllegalArgumentException e) {
            throw CliException.usage("Invalid CDN signer configuration: " + e.getMessage());
        }
        DownloadAuthorizer cdnAuthorizer = "none".equals(cdnSigner.type())
                ? NoOpDownloadAuthorizer.INSTANCE
                : new CdnSignerAuthorizerAdapter(cdnSigner);
        Set<String> redactKeys = cdnSigner.redactKeys();

        int connectTimeoutSec = parseBoundedIntOption(args, "--connect-timeout", DEFAULT_CONNECT_TIMEOUT_SECONDS, 1, 300);
        int readTimeoutSec = parseBoundedIntOption(args, "--read-timeout", DEFAULT_READ_TIMEOUT_SECONDS, 1, 600);
        int maxRetries = parseBoundedIntOption(args, "--retries", DEFAULT_RETRIES, 0, 10);
        long retryBackoffMs = parseBoundedLongOption(args, "--retry-backoff-ms", DEFAULT_RETRY_BACKOFF_MS, 0L, 30_000L);
        VerifyHttpPolicy httpPolicy = new VerifyHttpPolicy(
                Duration.ofSeconds(connectTimeoutSec),
                Duration.ofSeconds(readTimeoutSec),
                maxRetries,
                Duration.ofMillis(retryBackoffMs),
                new AtomicInteger()
        );

        HttpClient httpClient = HttpClient.newBuilder()
                .connectTimeout(httpPolicy.connectTimeout())
                .followRedirects(HttpClient.Redirect.NEVER)
                .build();

        // 1. Fetch release.json raw bytes and release.json.sig (no-cache, untouched bytes)
        byte[] rawReleaseBytes = fetchRawBytes(httpClient, releaseUri, urlValidator, MAX_RELEASE_JSON_BYTES, "release.json", null, httpPolicy);
        byte[] rawSigBytes = fetchRawBytes(httpClient, sigUri, urlValidator, MAX_SIGNATURE_BYTES, "release.json.sig", null, httpPolicy);
        String sigText = new String(rawSigBytes, StandardCharsets.UTF_8);

        // 2. Stage 1: Raw-byte Ed25519 signature verification via core's SignatureChainVerifier
        PathSafetyPolicy pathPolicy = new PathSafetyPolicy();
        SignatureChainVerifier chainVerifier = new SignatureChainVerifier(pathPolicy);
        VerifiedRelease verifiedRelease;
        try {
            verifiedRelease = chainVerifier.verifyRelease(rawReleaseBytes, sigText, keyRing, urlValidator, expectedChannel);
        } catch (SignatureChainException e) {
            throw CliException.failure(e.getMessage(), e);
        }

        // 2b. Optional second-anchor handshake verification (--verify-url / --config verify_url)
        HandshakeVerificationResult handshakeResult = HandshakeVerificationResult.skipped();
        VerifyConfig verifyCfg = resolveVerifyConfig(args, loadedConfig);
        if (verifyCfg.isConfigured()) {
            URI vUri = verifyCfg.verifyUrl().orElseThrow();
            boolean allowLoopbackVerify = "http".equalsIgnoreCase(vUri.getScheme());
            Set<String> verifyHosts = new LinkedHashSet<>(allowedHosts);
            verifyHosts.add(CliUrlValidator.normalizeHostAllowingIpv6Loopback(vUri.getHost()));
            CliUrlValidator verifyUrlValidator = new CliUrlValidator(verifyHosts, allowLoopbackVerify);
            HandshakeClient handshakeClient = new HandshakeClient(verifyUrlValidator, HandshakeClient.DEFAULT_TIMEOUT);
            try {
                handshakeResult = handshakeClient.verify(verifyCfg, verifiedRelease);
            } catch (HandshakeVerificationException e) {
                throw CliException.failure("[HANDSHAKE/" + e.errorCode() + "] " + e.getMessage(), e);
            }
        }

        ReleaseManifest manifest = verifiedRelease.manifest();

        // 3. Stage 2: Fetch & verify pack.toml raw bytes SHA-256
        byte[] rawPackBytes = fetchRawBytes(httpClient, manifest.pack().url(), urlValidator, MAX_MANIFEST_TOML_BYTES, "pack.toml", releaseUri, httpPolicy);
        VerifiedPackToml verifiedPack;
        try {
            verifiedPack = chainVerifier.verifyPackToml(verifiedRelease, rawPackBytes);
        } catch (SignatureChainException e) {
            throw CliException.failure(e.getMessage(), e);
        }

        // 4. Stage 3: Fetch & verify index-<hash8>.toml raw bytes SHA-256
        URI packBaseUri = PackUrlEncoder.parentDirectoryUri(manifest.pack().url());
        URI indexUri = PackUrlEncoder.resolveRelative(packBaseUri, verifiedPack.indexInfo().file());
        byte[] rawIndexBytes = fetchRawBytes(httpClient, indexUri, urlValidator, MAX_MANIFEST_TOML_BYTES, verifiedPack.indexInfo().file(), releaseUri, httpPolicy);
        VerifiedIndexToml verifiedIndex;
        try {
            verifiedIndex = chainVerifier.verifyIndexToml(verifiedPack, rawIndexBytes);
        } catch (SignatureChainException e) {
            throw CliException.failure(e.getMessage(), e);
        }

        // 4b. Verify optional Terms of Use / Privacy Policy agreement file hash
        long agreementVerifiedBytes = 0L;
        if (manifest.agreement().isPresent()) {
            dev.chiffonupdater.core.manifest.AgreementManifest ag = manifest.agreement().get();
            URI agUri = PackUrlEncoder.resolveRelative(packBaseUri, ag.contentFile());
            byte[] agBytes = fetchRawBytes(httpClient, agUri, urlValidator, 256 * 1024, ag.contentFile(), releaseUri, httpPolicy);
            String actualAgSha = HashUtil.sha256Hex(agBytes);
            if (!HashUtil.constantTimeEqualsHex(ag.sha256(), actualAgSha)) {
                throw CliException.failure("agreement.content_file SHA-256 mismatch for '" + ag.contentFile()
                        + "': expected " + ag.sha256() + " but got " + actualAgSha);
            }
            agreementVerifiedBytes = agBytes.length;
        }

        // 5. Parse index.toml and verify every metafile + file hash via core's PackwizResolver & DownloadEngine
        IndexToml indexToml;
        try {
            indexToml = IndexTomlParser.parse(verifiedIndex.rawBytes(), pathPolicy);
        } catch (PackwizParseException e) {
            throw CliException.failure("Invalid index.toml: " + e.getMessage(), e);
        }

        // 5a. Stage 11 optional_groups & v0.2.1 optional_categories/optional_items consistency check
        verifyOptionalGroupsConsistency(manifest, indexToml);
        verifyOptionalItemsConsistency(manifest, indexToml);

        Duration effectiveRequestTimeout = httpPolicy.readTimeout().compareTo(Duration.ofMinutes(5)) > 0
                ? httpPolicy.readTimeout()
                : Duration.ofMinutes(5);
        DownloadConfig downloadConfig = new DownloadConfig(
                DownloadConfig.defaults().concurrency(),
                DownloadConfig.DEFAULT_MAX_FILE_BYTES,
                httpPolicy.maxRetries(),
                httpPolicy.connectTimeout(),
                effectiveRequestTimeout,
                httpPolicy.initialBackoff(),
                MAX_REDIRECTS,
                DownloadConfig.DEFAULT_RESUME_THRESHOLD_BYTES,
                httpPolicy.readTimeout()
        );
        long effectiveMaxFileBytes = downloadConfig.resolveEffectiveMaxFileBytes(manifest.maxFileBytes());

        Path tempRoot = Files.createTempDirectory("chiffon-cli-verify-");
        Path fakeInstanceRoot = tempRoot.resolve("instance");
        Path downloadStageDir = tempRoot.resolve("files");
        Files.createDirectories(fakeInstanceRoot);
        Files.createDirectories(downloadStageDir);

        int verifiedMetafiles = 0;
        int verifiedFiles = 0;
        int verifiedServerIndexFiles = 0;
        int skippedExternalCount = 0;
        int verifiedFfmpegCount = 0;
        int verifiedMcefCount = 0;
        long totalVerifiedBytes = rawReleaseBytes.length + rawPackBytes.length + rawIndexBytes.length + agreementVerifiedBytes;

        BuildRulesConfig buildRules = args.getOptionalPath("--build-rules").isPresent()
                ? BuildRulesConfig.loadFromFile(args.getOptionalPath("--build-rules").get(), List.of())
                : BuildRulesConfig.defaults();

        try (DownloadEngine downloadEngine = new DownloadEngine(
                downloadConfig,
                urlValidator,
                cdnAuthorizer,
                PasscodePromptCallback.NO_PROMPT
        )) {
            Map<String, byte[]> verifiedMetaCache = new java.util.concurrent.ConcurrentHashMap<>();
            Set<String> verifiedObjectKeys = java.util.concurrent.ConcurrentHashMap.newKeySet();

            AtomicInteger metaCounter = new AtomicInteger();
            PackwizMetaFetcher metaFetcher = (primaryUrl, mirrorUrls, algo, expectedHash) -> {
                String cacheKey = primaryUrl.toASCIIString() + "|" + algo.packwizName() + "|" + expectedHash;
                byte[] cached = verifiedMetaCache.get(cacheKey);
                if (cached != null) {
                    return cached;
                }
                byte[] bytes = downloadEngine.fetchVerifiedBytes(
                        primaryUrl.getPath(),
                        primaryUrl,
                        mirrorUrls,
                        algo,
                        expectedHash,
                        Math.min(MAX_PW_TOML_BYTES, effectiveMaxFileBytes)
                );
                verifiedMetaCache.put(cacheKey, bytes);
                metaCounter.incrementAndGet();
                return bytes;
            };

            // Cross-isolation assertion on client index: index-client must NOT contain any side=server .pw.toml
            if (manifest.serverIndex().isPresent()) {
                for (IndexFileEntry entry : indexToml.files()) {
                    if (entry.metafile()) {
                        URI metaUrl = PackUrlEncoder.resolveRelative(packBaseUri, entry.file());
                        byte[] pwBytes = metaFetcher.fetchVerifiedBytes(metaUrl, List.of(), entry.hashFormat(), entry.hash());
                        PwTomlMeta meta = PwTomlParser.parse(pwBytes, entry.file());
                        if (meta.side() == ModSide.SERVER) {
                            throw CliException.failure("Cross-isolation assertion FAILED: client index contains side=server metafile '"
                                    + entry.file() + "'");
                        }
                    }
                }
            }

            PackwizResolver resolver = new PackwizResolver(pathPolicy);
            List<PackFileSpec> specs;
            try {
                specs = resolver.resolve(fakeInstanceRoot, manifest.pack().url(), mirrors, indexToml, metaFetcher, ModSide.CLIENT);
            } catch (DownloadException de) {
                throw CliException.failure(formatDownloadFailure("Packwiz resolution / metafile verification failed", de, redactKeys), de);
            } catch (PackwizParseException | SecurityPolicyException e) {
                throw CliException.failure("Packwiz resolution / metafile verification failed: "
                        + SensitiveDataRedactor.redactText(e.getMessage(), redactKeys), e);
            }

            String packOriginHost = CliUrlValidator.normalizeHostAllowingIpv6Loopback(manifest.pack().url().getHost());
            List<DownloadRequest> fileRequests = new ArrayList<>();
            int idx = 0;
            for (PackFileSpec spec : specs) {
                String fileHost = CliUrlValidator.normalizeHostAllowingIpv6Loopback(spec.primaryUrl().getHost());
                if (skipExternalFiles && !fileHost.equals(packOriginHost)) {
                    skippedExternalCount++;
                    continue;
                }
                String objKey = spec.primaryUrl().toASCIIString() + "|" + spec.hashFormat().packwizName() + "|" + spec.expectedHash();
                verifiedObjectKeys.add(objKey);
                Path dest = downloadStageDir.resolve("file-" + (idx++) + ".bin");
                String authPath = HandshakeDownloadAuthorizer.extractFilesObjectPath(spec.primaryUrl());
                fileRequests.add(new DownloadRequest(
                        spec.relativePath(),
                        spec.primaryUrl(),
                        spec.mirrorUrls(),
                        dest,
                        spec.hashFormat(),
                        spec.expectedHash(),
                        effectiveMaxFileBytes,
                        authPath != null ? authPath : spec.relativePath(),
                        spec.sizeBytes()
                ));
            }

            List<DownloadResult> results;
            try {
                results = downloadEngine.downloadAll(fileRequests, null);
            } catch (DownloadException de) {
                String hint = isHostNotAllowed(de)
                        ? " (hint: pass --allowed-host <host> or --skip-external-files)"
                        : "";
                throw CliException.failure(formatDownloadFailure("File hash readback verification failed", de, redactKeys) + hint, de);
            } catch (SecurityPolicyException e) {
                String hint = isHostNotAllowed(e)
                        ? " (hint: pass --allowed-host <host> or --skip-external-files)"
                        : "";
                throw CliException.failure("File hash readback verification failed: "
                        + SensitiveDataRedactor.redactText(e.getMessage(), redactKeys) + hint, e);
            }
            verifiedFiles = results.size();
            for (DownloadResult r : results) {
                totalVerifiedBytes += r.bytesDownloaded();
                if (r.attemptsUsed() > 1) {
                    httpPolicy.recoveredRetries().addAndGet(r.attemptsUsed() - 1);
                }
                AtomicFileOps.deleteQuietly(r.destination());
            }

            // 5a-2. Verify client bundles[] if declared
            totalVerifiedBytes += verifyRemoteBundles(
                    manifest.bundles(), indexToml, false, downloadEngine, downloadStageDir,
                    effectiveMaxFileBytes, pathPolicy, redactKeys
            );

            // 5b. Verify optional server_index (existence, SHA-256, file_count, cross-isolation assertions, and server files)
            if (manifest.serverIndex().isPresent()) {
                ServerIndexReference serverIdxRef = manifest.serverIndex().get();
                byte[] rawServerIndexBytes = fetchRawBytes(
                        httpClient, serverIdxRef.url(), urlValidator, MAX_MANIFEST_TOML_BYTES, "server_index", releaseUri, httpPolicy
                );
                totalVerifiedBytes += rawServerIndexBytes.length;
                String actualServerIndexSha = HashUtil.sha256Hex(rawServerIndexBytes);
                if (!HashUtil.constantTimeEqualsHex(serverIdxRef.sha256(), actualServerIndexSha)) {
                    throw CliException.failure("server_index SHA-256 mismatch: expected "
                            + serverIdxRef.sha256() + " but got " + actualServerIndexSha);
                }

                IndexToml serverIndexToml;
                try {
                    serverIndexToml = IndexTomlParser.parse(rawServerIndexBytes, pathPolicy);
                } catch (PackwizParseException e) {
                    throw CliException.failure("Invalid server_index TOML: " + e.getMessage(), e);
                }
                if (serverIndexToml.files().size() != serverIdxRef.fileCount()) {
                    throw CliException.failure("server_index file_count mismatch: release.json declared "
                            + serverIdxRef.fileCount() + " but index contains " + serverIndexToml.files().size());
                }

                // Cross-isolation assertions on server_index:
                // 1) No entry may carry client optional group tag
                // 2) No entry may match client_only_paths
                // 3) No .pw.toml metafile may declare side=client
                Set<String> optionalTargetPathsLower = new java.util.LinkedHashSet<>();
                for (dev.chiffonupdater.core.manifest.OptionalItemSpec item : manifest.optionalItems()) {
                    optionalTargetPathsLower.add(item.targetRelPath().toLowerCase(java.util.Locale.ROOT));
                }
                for (IndexFileEntry entry : serverIndexToml.files()) {
                    if (entry.group() != null) {
                        throw CliException.failure("Cross-isolation assertion FAILED: server_index entry '"
                                + entry.effectiveLocalRelativePath() + "' must not carry optional group '" + entry.group() + "'");
                    }
                    if (entry.optionalItemId() != null) {
                        throw CliException.failure("Cross-isolation assertion FAILED: server_index entry '"
                                + entry.effectiveLocalRelativePath() + "' must not carry optional-item-id '" + entry.optionalItemId() + "'");
                    }
                    if (entry.metafile()) {
                        URI metaUrl = PackUrlEncoder.resolveRelative(packBaseUri, entry.file());
                        byte[] pwBytes = metaFetcher.fetchVerifiedBytes(metaUrl, List.of(), entry.hashFormat(), entry.hash());
                        PwTomlMeta meta = PwTomlParser.parse(pwBytes, entry.file());
                        if (meta.side() == ModSide.CLIENT) {
                            throw CliException.failure("Cross-isolation assertion FAILED: server_index contains side=client metafile '"
                                    + entry.file() + "'");
                        }
                        String targetPath = entry.alias() != null && !entry.alias().isBlank()
                                ? entry.alias()
                                : resolveParentPrefix(entry.file()) + meta.filename();
                        if (optionalTargetPathsLower.contains(targetPath.toLowerCase(java.util.Locale.ROOT))) {
                            throw CliException.failure("Cross-isolation assertion FAILED: server_index metafile target '"
                                    + targetPath + "' belongs to optional_items and must not enter server_index");
                        }
                        Optional<String> clientOnlyHit = buildRules.matchingClientOnlyPattern(targetPath);
                        if (clientOnlyHit.isPresent()) {
                            throw CliException.failure("Cross-isolation assertion FAILED: server_index metafile target '"
                                    + targetPath + "' matches client_only_paths ('" + clientOnlyHit.get() + "')");
                        }
                    } else {
                        String targetPath = entry.effectiveLocalRelativePath();
                        if (optionalTargetPathsLower.contains(targetPath.toLowerCase(java.util.Locale.ROOT))) {
                            throw CliException.failure("Cross-isolation assertion FAILED: server_index entry '"
                                    + targetPath + "' belongs to optional_items and must not enter server_index");
                        }
                        if (targetPath.toLowerCase(java.util.Locale.ROOT).startsWith("saves/")) {
                            throw CliException.failure("Cross-isolation assertion FAILED: server_index entry '"
                                    + targetPath + "' must never target saves/");
                        }
                        Optional<String> clientOnlyHit = buildRules.matchingClientOnlyPattern(targetPath);
                        if (clientOnlyHit.isPresent()) {
                            throw CliException.failure("Cross-isolation assertion FAILED: server_index entry '"
                                    + targetPath + "' matches client_only_paths ('" + clientOnlyHit.get() + "')");
                        }
                    }
                }

                List<PackFileSpec> serverSpecs;
                try {
                    serverSpecs = resolver.resolve(fakeInstanceRoot, manifest.pack().url(), mirrors, serverIndexToml, metaFetcher, ModSide.SERVER);
                } catch (PackwizParseException | DownloadException | SecurityPolicyException e) {
                    throw CliException.failure("server_index Packwiz resolution failed: "
                            + SensitiveDataRedactor.redactText(e.getMessage(), redactKeys), e);
                }

                List<DownloadRequest> serverOnlyRequests = new ArrayList<>();
                for (PackFileSpec spec : serverSpecs) {
                    String fileHost = CliUrlValidator.normalizeHostAllowingIpv6Loopback(spec.primaryUrl().getHost());
                    if (skipExternalFiles && !fileHost.equals(packOriginHost)) {
                        skippedExternalCount++;
                        continue;
                    }
                    String objKey = spec.primaryUrl().toASCIIString() + "|" + spec.hashFormat().packwizName() + "|" + spec.expectedHash();
                    if (!verifiedObjectKeys.add(objKey)) {
                        // Already downloaded and hash-verified via shared /files/ object pool during client pass
                        continue;
                    }
                    Path dest = downloadStageDir.resolve("server-file-" + (idx++) + ".bin");
                    String authPath = HandshakeDownloadAuthorizer.extractFilesObjectPath(spec.primaryUrl());
                    serverOnlyRequests.add(new DownloadRequest(
                            spec.relativePath(),
                            spec.primaryUrl(),
                            spec.mirrorUrls(),
                            dest,
                            spec.hashFormat(),
                            spec.expectedHash(),
                            effectiveMaxFileBytes,
                            authPath != null ? authPath : spec.relativePath(),
                            spec.sizeBytes()
                    ));
                }

                if (!serverOnlyRequests.isEmpty()) {
                    try {
                        List<DownloadResult> serverResults = downloadEngine.downloadAll(serverOnlyRequests, null);
                        for (DownloadResult r : serverResults) {
                            totalVerifiedBytes += r.bytesDownloaded();
                            if (r.attemptsUsed() > 1) {
                                httpPolicy.recoveredRetries().addAndGet(r.attemptsUsed() - 1);
                            }
                            AtomicFileOps.deleteQuietly(r.destination());
                        }
                    } catch (DownloadException de) {
                        String hint = isHostNotAllowed(de)
                                ? " (hint: pass --allowed-host <host> or --skip-external-files)"
                                : "";
                        throw CliException.failure(formatDownloadFailure("server_index file hash readback verification failed", de, redactKeys) + hint, de);
                    } catch (SecurityPolicyException e) {
                        String hint = isHostNotAllowed(e)
                                ? " (hint: pass --allowed-host <host> or --skip-external-files)"
                                : "";
                        throw CliException.failure("server_index file hash readback verification failed: "
                                + SensitiveDataRedactor.redactText(e.getMessage(), redactKeys) + hint, e);
                    }
                }
                verifiedServerIndexFiles = serverIndexToml.files().size();
                totalVerifiedBytes += verifyRemoteBundles(
                        manifest.serverBundles(), serverIndexToml, true, downloadEngine, downloadStageDir,
                        effectiveMaxFileBytes, pathPolicy, redactKeys
                );
            }

            verifiedMetafiles = metaCounter.get();

            // 6. Verify FFmpeg artifacts (archive_sha256 + extracted binary_sha256) if declared
            if (!skipFfmpeg && !manifest.ffmpeg().isEmpty()) {
                Path ffmpegTempDir = tempRoot.resolve("ffmpeg");
                Files.createDirectories(ffmpegTempDir);
                for (Map.Entry<String, FfmpegArtifact> entry : manifest.ffmpeg().entrySet()) {
                    String platformKey = entry.getKey();
                    FfmpegArtifact artifact = entry.getValue();
                    totalVerifiedBytes += verifyFfmpegArtifact(
                            platformKey,
                            artifact,
                            downloadEngine,
                            ffmpegTempDir,
                            effectiveMaxFileBytes
                    );
                    verifiedFfmpegCount++;
                }
            }

            // 6b. Verify MCEF runtime contract consistency & optionally download/extract/verify required_files
            if (!manifest.mcefRuntime().isEmpty()) {
                verifyMcefRuntimeConsistency(manifest, pathPolicy);
                if (!skipMcef) {
                    Path mcefTempDir = tempRoot.resolve("mcef");
                    Files.createDirectories(mcefTempDir);
                    for (Map.Entry<String, McefRuntimeArtifact> entry : manifest.mcefRuntime().entrySet()) {
                        totalVerifiedBytes += verifyMcefRuntimeArtifact(
                                entry.getKey(),
                                entry.getValue(),
                                downloadEngine,
                                pathPolicy,
                                fakeInstanceRoot,
                                mcefTempDir,
                                effectiveMaxFileBytes
                        );
                        verifiedMcefCount++;
                    }
                }
            }
            // 6c. Verify optional SAVES archives (dedicated safe channel, never in index.toml)
            if (!manifest.optionalItems().isEmpty()) {
                Path savesTempDir = tempRoot.resolve("saves");
                for (dev.chiffonupdater.core.manifest.OptionalItemSpec item : manifest.optionalItems()) {
                    if (!item.isSaveArchive()) {
                        continue;
                    }
                    String saveHost = CliUrlValidator.normalizeHostAllowingIpv6Loopback(item.downloadUrl().getHost());
                    boolean isExternal = !saveHost.equalsIgnoreCase(packOriginHost);
                    if (skipExternalFiles && isExternal) {
                        skippedExternalCount++;
                        continue;
                    }
                    Files.createDirectories(savesTempDir);
                    Path tmpSaveZip = savesTempDir.resolve("save-" + item.id() + ".zip");
                    try {
                        DownloadRequest req = new DownloadRequest(
                                item.targetRelPath(),
                                item.downloadUrl(),
                                List.of(),
                                tmpSaveZip,
                                HashAlgorithm.SHA256,
                                item.sha256(),
                                Math.max(effectiveMaxFileBytes, 512L * 1024L * 1024L)
                        );
                        DownloadResult res = downloadEngine.download(req, null);
                        dev.chiffonupdater.core.saves.SaveArchiveInspector.inspect(
                                tmpSaveZip,
                                item.effectiveWorldFolderName(),
                                pathPolicy,
                                dev.chiffonupdater.core.saves.SaveArchiveInspector.DEFAULT_MAX_UNCOMPRESSED_BYTES,
                                dev.chiffonupdater.core.saves.SaveArchiveInspector.DEFAULT_MAX_ENTRIES
                        );
                        totalVerifiedBytes += res.bytesDownloaded();
                    } catch (DownloadException de) {
                        throw CliException.failure(formatDownloadFailure("Optional save archive verification failed for '" + item.id() + "'", de, redactKeys), de);
                    } catch (SecurityPolicyException e) {
                        throw CliException.failure("Optional save archive security check failed for '" + item.id() + "': " + e.getMessage(), e);
                    } finally {
                        AtomicFileOps.deleteQuietly(tmpSaveZip);
                    }
                }
            }
        } finally {
            AtomicFileOps.deleteRecursivelyQuietly(tempRoot);
        }

        int totalIndexEntries = indexToml.files().size();
        int skippedServerEntries = countServerOnlyMetafiles(totalIndexEntries, verifiedMetafiles, verifiedFiles, skippedExternalCount);

        // 7. Verify bootstrap manifest (explicit --bootstrap-file / --bootstrap-uri, or auto-detected sibling chiffon.json)
        String bootstrapVerifySummary = verifyBootstrapIfPresent(
                args,
                httpClient,
                releaseUri,
                urlValidator,
                keyRing,
                allowLoopbackHttp,
                httpPolicy
        );

        out.println("Verification PASSED (full offline signature chain + manifest & file readback):");
        out.println("  release_url      : " + releaseUri);
        out.println("  version          : " + manifest.version());
        out.println("  channel          : " + manifest.channel());
        out.println("  key_id           : " + verifiedRelease.signingKey().keyId());
        out.println("  key_fingerprint16: " + verifiedRelease.signingKey().shortFingerprint());
        out.println("  release_sha256_16: " + verifiedRelease.releaseSha256().substring(0, 16));
        out.println("  pack_sha256      : " + verifiedPack.packSha256() + " (OK)");
        out.println("  index_file       : " + verifiedPack.indexInfo().file() + " (sha256=" + verifiedIndex.indexSha256() + " OK)");
        if (manifest.environment().isPresent()) {
            EnvironmentSpec env = manifest.environment().get();
            out.println("  environment      : mc=" + env.minecraft().orElse("*")
                    + ", neoforge_min=" + env.neoforgeMin().orElse("*")
                    + (env.neoforgeMax().isPresent() ? ", neoforge_max=" + env.neoforgeMax().get() : "")
                    + (env.javaMin().isPresent() ? ", java_min=" + env.javaMin().getAsInt() : "")
                    + (env.upgradeGuideUrl().isPresent() ? ", guide=https(OK)" : ""));
        }
        if (bootstrapVerifySummary != null) {
            out.println("  bootstrap        : " + bootstrapVerifySummary);
        }
        if (manifest.serverIndex().isPresent()) {
            ServerIndexReference sRef = manifest.serverIndex().get();
            out.println("  server_index     : " + sRef.url() + " (sha256=" + sRef.sha256()
                    + ", files=" + verifiedServerIndexFiles + ", isolation=OK)");
        }
        if (manifest.agreement().isPresent()) {
            dev.chiffonupdater.core.manifest.AgreementManifest ag = manifest.agreement().get();
            out.println("  agreement        : v" + ag.version() + " (" + ag.contentFile()
                    + ", sha256=" + ag.sha256().substring(0, 16) + "... OK, external_links=" + ag.externalLinks().size() + ")");
        }
        if (!manifest.optionalGroups().isEmpty()) {
            out.println("  optional_groups  : " + manifest.optionalGroups().size() + " group(s) (refs & totals OK)");
        }
        if (!manifest.optionalItems().isEmpty()) {
            out.println("  optional_items   : " + manifest.optionalItems().size()
                    + " item(s) across " + manifest.optionalCategories().size() + " category(ies) (refs & totals OK)");
        }
        out.println("  metafiles_ok     : " + verifiedMetafiles);
        out.println("  files_ok         : " + verifiedFiles
                + (skippedServerEntries > 0 ? " (server-only skipped=" + skippedServerEntries + ")" : "")
                + (skippedExternalCount > 0 ? " (external skipped=" + skippedExternalCount + ")" : ""));
        out.println("  ffmpeg_ok        : " + verifiedFfmpegCount + (skipFfmpeg ? " (skipped)" : ""));
        if (!manifest.mcefRuntime().isEmpty()) {
            out.println("  mcef_runtime_ok  : " + verifiedMcefCount + "/" + manifest.mcefRuntime().size()
                    + (skipMcef ? " (downloads skipped, contract OK)" : ""));
        }
        out.println("  cdn_signer       : " + cdnSigner.type());
        if (verifyCfg.isConfigured()) {
            out.println("  handshake        : " + handshakeResult.status());
        }
        if (httpPolicy.recoveredRetries().get() > 0) {
            out.println("  retries_recovered: " + httpPolicy.recoveredRetries().get() + " (transient upstream errors recovered)");
        }
        out.println("  bytes_verified   : " + totalVerifiedBytes);
    }

    private static void verifyMcefRuntimeConsistency(ReleaseManifest manifest, PathSafetyPolicy pathPolicy) {
        Map<String, dev.chiffonupdater.core.manifest.OptionalGroupSpec> groupsById = new java.util.LinkedHashMap<>();
        for (dev.chiffonupdater.core.manifest.OptionalGroupSpec spec : manifest.optionalGroups()) {
            groupsById.put(spec.id(), spec);
        }
        Map<String, dev.chiffonupdater.core.manifest.OptionalItemSpec> itemsById = new java.util.LinkedHashMap<>();
        for (dev.chiffonupdater.core.manifest.OptionalItemSpec item : manifest.optionalItems()) {
            itemsById.put(item.id(), item);
        }
        for (Map.Entry<String, McefRuntimeArtifact> entry : manifest.mcefRuntime().entrySet()) {
            String prefix = "mcef_runtime." + entry.getKey();
            McefRuntimeArtifact art = entry.getValue();
            try {
                pathPolicy.validateMcefLibraryPath(art.targetDir());
                if (art.checksumFile().isPresent()) {
                    pathPolicy.validateMcefLibraryPath(art.checksumFile().get());
                }
                for (String rel : art.requiredFiles().keySet()) {
                    pathPolicy.validateMcefRelativeSubpath(rel);
                    pathPolicy.validateMcefLibraryPath(art.targetDir() + "/" + rel);
                }
            } catch (SecurityPolicyException e) {
                throw CliException.failure("MCEF runtime path policy violation in '" + prefix + "': " + e.getMessage(), e);
            }
            if (art.group().isPresent()) {
                String bindingId = art.group().get();
                dev.chiffonupdater.core.manifest.OptionalGroupSpec boundGroup = groupsById.get(bindingId);
                dev.chiffonupdater.core.manifest.OptionalItemSpec boundItem = itemsById.get(bindingId);
                if (boundGroup == null && boundItem == null) {
                    throw CliException.failure("MCEF runtime '" + prefix + ".group' references unknown optional group or item '"
                            + bindingId + "'");
                }
                if (boundGroup != null && boundGroup.applyMode() != dev.chiffonupdater.core.manifest.ApplyMode.RESTART) {
                    throw CliException.failure("Optional group '" + boundGroup.id()
                            + "' bound to '" + prefix + "' must use apply_mode='restart'");
                }
                if (boundItem != null && boundItem.applyMode() != dev.chiffonupdater.core.manifest.ApplyMode.RESTART) {
                    throw CliException.failure("Optional item '" + boundItem.id()
                            + "' bound to '" + prefix + "' must use apply_mode='restart'");
                }
            }
        }
    }

    private static long verifyMcefRuntimeArtifact(
            String platformKey,
            McefRuntimeArtifact artifact,
            DownloadEngine downloadEngine,
            PathSafetyPolicy pathPolicy,
            Path fakeInstanceRoot,
            Path mcefTempDir,
            long effectiveMaxFileBytes
    ) throws IOException {
        String urlPath = artifact.url().getPath();
        String ext = (urlPath != null && urlPath.toLowerCase(java.util.Locale.ROOT).endsWith(".zip"))
                ? ".zip"
                : ".tar.gz";
        Path archiveDest = mcefTempDir.resolve("mcef-" + platformKey + ext);
        Path extractDir = mcefTempDir.resolve("extract-" + platformKey);
        long downloadCap = Math.max(effectiveMaxFileBytes, 512L * 1024L * 1024L);
        if (artifact.archiveBytes().isPresent()) {
            downloadCap = Math.max(downloadCap, artifact.archiveBytes().getAsLong() + 1024L * 1024L);
        }
        try {
            DownloadRequest req = new DownloadRequest(
                    "mcef-runtime/" + platformKey,
                    artifact.url(),
                    List.of(),
                    archiveDest,
                    HashAlgorithm.SHA256,
                    artifact.archiveSha256(),
                    downloadCap
            );
            DownloadResult res = downloadEngine.download(req, null);
            long extractCap = McefArchiveExtractor.DEFAULT_MAX_EXTRACTED_BYTES;
            if (artifact.uncompressedBytes().isPresent()) {
                extractCap = Math.max(extractCap, artifact.uncompressedBytes().getAsLong() + 64L * 1024L * 1024L);
            }
            McefArchiveExtractor extractor = new McefArchiveExtractor(pathPolicy);
            extractor.verifyAndExtract(archiveDest, fakeInstanceRoot, extractDir, artifact, extractCap);
            return res.bytesDownloaded();
        } catch (DownloadException de) {
            throw CliException.failure(formatDownloadFailure("MCEF runtime verification failed for platform '" + platformKey + "'", de, Set.of()), de);
        } catch (SecurityPolicyException e) {
            throw CliException.failure("MCEF runtime verification failed for platform '" + platformKey
                    + "': " + e.getMessage(), e);
        } finally {
            AtomicFileOps.deleteQuietly(archiveDest);
            AtomicFileOps.deleteRecursivelyQuietly(extractDir);
        }
    }

    private static void verifyOptionalGroupsConsistency(ReleaseManifest manifest, IndexToml clientIndex) {
        Map<String, dev.chiffonupdater.core.manifest.OptionalGroupSpec> declaredById = new java.util.LinkedHashMap<>();
        for (dev.chiffonupdater.core.manifest.OptionalGroupSpec spec : manifest.optionalGroups()) {
            declaredById.put(spec.id(), spec);
        }

        Map<String, Integer> actualCounts = new java.util.LinkedHashMap<>();
        Map<String, Long> actualBytes = new java.util.LinkedHashMap<>();
        Map<String, Boolean> hasUnknownSize = new java.util.LinkedHashMap<>();
        for (String id : declaredById.keySet()) {
            actualCounts.put(id, 0);
            actualBytes.put(id, 0L);
            hasUnknownSize.put(id, Boolean.FALSE);
        }

        for (IndexFileEntry entry : clientIndex.files()) {
            String groupId = entry.group();
            if (groupId == null) {
                continue;
            }
            if (!declaredById.containsKey(groupId)) {
                throw CliException.failure("index-client.toml entry '" + entry.effectiveLocalRelativePath()
                        + "' references undeclared optional group '" + groupId + "' (not found in release.json optional_groups)");
            }
            actualCounts.merge(groupId, 1, Integer::sum);
            if (entry.sizeBytes() >= 0L) {
                actualBytes.merge(groupId, entry.sizeBytes(), Long::sum);
            } else {
                hasUnknownSize.put(groupId, Boolean.TRUE);
            }
        }

        for (dev.chiffonupdater.core.manifest.OptionalGroupSpec spec : manifest.optionalGroups()) {
            if (spec.fileCount() >= 0) {
                int actualCount = actualCounts.getOrDefault(spec.id(), 0);
                if (actualCount != spec.fileCount()) {
                    throw CliException.failure("optional_groups['" + spec.id() + "'].file_count mismatch: release.json declared "
                            + spec.fileCount() + " but index-client.toml tagged " + actualCount + " file(s)");
                }
            }
            boolean groupUnknownSize = Boolean.TRUE.equals(hasUnknownSize.get(spec.id()));
            if (groupUnknownSize) {
                if (spec.totalBytes() >= 0L) {
                    throw CliException.failure("optional_groups['" + spec.id() + "'].total_bytes mismatch: group contains file(s) without known size so release.json must declare -1 (unknown), got "
                            + spec.totalBytes());
                }
            } else if (spec.totalBytes() >= 0L) {
                long actualTotal = actualBytes.getOrDefault(spec.id(), 0L);
                if (actualTotal != spec.totalBytes()) {
                    throw CliException.failure("optional_groups['" + spec.id() + "'].total_bytes mismatch: release.json declared "
                            + spec.totalBytes() + " bytes but index-client.toml summed " + actualTotal + " bytes");
                }
            }
        }
    }

    private static void verifyOptionalItemsConsistency(ReleaseManifest manifest, IndexToml clientIndex) {
        if (manifest.optionalItems().isEmpty() && manifest.optionalCategories().isEmpty()) {
            return;
        }
        Map<dev.chiffonupdater.core.manifest.OptionalCategory, Integer> actualCounts = new java.util.LinkedHashMap<>();
        Map<dev.chiffonupdater.core.manifest.OptionalCategory, Long> actualBytes = new java.util.LinkedHashMap<>();
        Map<dev.chiffonupdater.core.manifest.OptionalCategory, Boolean> hasUnknown = new java.util.LinkedHashMap<>();
        Set<String> declaredItemIds = new java.util.LinkedHashSet<>();

        for (dev.chiffonupdater.core.manifest.OptionalItemSpec item : manifest.optionalItems()) {
            declaredItemIds.add(item.id());
            actualCounts.merge(item.category(), 1, Integer::sum);
            if (item.sizeBytes() >= 0L) {
                actualBytes.merge(item.category(), item.sizeBytes(), Long::sum);
            } else {
                hasUnknown.put(item.category(), Boolean.TRUE);
            }
        }

        Set<String> indexItemIds = new java.util.LinkedHashSet<>();
        Set<String> indexPathsLower = new java.util.LinkedHashSet<>();
        for (IndexFileEntry entry : clientIndex.files()) {
            String rel = entry.effectiveLocalRelativePath();
            String relLower = rel.toLowerCase(java.util.Locale.ROOT);
            if (relLower.startsWith("saves/")) {
                throw CliException.failure("index-client.toml must never contain saves/ entry '"
                        + rel + "' (SAVES must be declared exclusively in optional_items)");
            }
            if (entry.optionalItemId() != null) {
                if (!declaredItemIds.contains(entry.optionalItemId())) {
                    throw CliException.failure("index-client.toml entry '" + rel
                            + "' references undeclared optional-item-id '" + entry.optionalItemId() + "'");
                }
                indexItemIds.add(entry.optionalItemId());
            }
            indexPathsLower.add(relLower);
        }

        // P2-07: Reverse coverage assertion — every declared non-SAVES (raw) optional item MUST exist in index-client.toml
        for (dev.chiffonupdater.core.manifest.OptionalItemSpec item : manifest.optionalItems()) {
            if (item.category() == dev.chiffonupdater.core.manifest.OptionalCategory.SAVES
                    || item.archiveFormat() == dev.chiffonupdater.core.manifest.OptionalArchiveFormat.ZIP_DIR) {
                continue;
            }
            boolean covered = indexItemIds.contains(item.id())
                    || indexPathsLower.contains(item.targetRelPath().toLowerCase(java.util.Locale.ROOT));
            if (!covered) {
                throw CliException.failure("optional_items['" + item.id() + "'] ('" + item.targetRelPath()
                        + "') is declared in release.json but has no matching entry in index-client.toml");
            }
        }

        for (dev.chiffonupdater.core.manifest.OptionalCategorySpec cat : manifest.optionalCategories()) {
            int count = actualCounts.getOrDefault(cat.id(), 0);
            if (cat.itemCount() != count) {
                throw CliException.failure("optional_categories['" + cat.id().jsonValue()
                        + "'].item_count mismatch: declared " + cat.itemCount() + " but optional_items has " + count);
            }
            boolean unknownSize = Boolean.TRUE.equals(hasUnknown.get(cat.id()));
            if (unknownSize) {
                if (cat.totalBytes() >= 0L) {
                    throw CliException.failure("optional_categories['" + cat.id().jsonValue()
                            + "'].total_bytes must be -1 when category contains unknown-size items");
                }
            } else if (cat.totalBytes() >= 0L) {
                long sum = actualBytes.getOrDefault(cat.id(), 0L);
                if (cat.totalBytes() != sum) {
                    throw CliException.failure("optional_categories['" + cat.id().jsonValue()
                            + "'].total_bytes mismatch: declared " + cat.totalBytes() + " but summed " + sum);
                }
            }
        }
    }

    private static String verifyBootstrapIfPresent(
            CliArgs args,
            HttpClient httpClient,
            URI releaseUri,
            CliUrlValidator urlValidator,
            TrustedKeyRing keyRing,
            boolean allowLoopbackHttp,
            VerifyHttpPolicy httpPolicy
    ) throws IOException {
        Optional<Path> fileOpt = args.getOptionalPath("--bootstrap-file");
        if (fileOpt.isPresent()) {
            Path jsonPath = fileOpt.get().toAbsolutePath().normalize();
            Path sigPath = jsonPath.resolveSibling(jsonPath.getFileName().toString() + ".sig");
            if (!Files.isRegularFile(jsonPath)) {
                throw CliException.failure("Bootstrap file does not exist: " + jsonPath);
            }
            if (!Files.isRegularFile(sigPath)) {
                throw CliException.failure("Bootstrap signature file does not exist: " + sigPath);
            }
            byte[] rawJson = Files.readAllBytes(jsonPath);
            String sigText = Files.readString(sigPath, StandardCharsets.UTF_8).trim();
            return verifyBootstrapBytesAgainstRing(rawJson, sigText, keyRing, allowLoopbackHttp, jsonPath.getFileName().toString());
        }

        Optional<String> uriOpt = args.getOptional("--bootstrap-uri");
        if (uriOpt.isPresent()) {
            ChiffonUriResolver resolver = new ChiffonUriResolver(
                    allowLoopbackHttp
                            ? ChiffonUriResolver.ResolveOptions.forLocalTesting(true)
                            : ChiffonUriResolver.ResolveOptions.strictProduction()
            );
            try {
                ChiffonUriResolver.ResolvedBootstrap resolved = resolver.resolve(uriOpt.get());
                return resolved.manifest().packName()
                        + " (fp=" + resolved.keyAShortFingerprint()
                        + ", hosts=" + resolved.manifest().allowedHosts().size() + " OK)";
            } catch (BootstrapException e) {
                throw CliException.failure("Bootstrap URI verification failed [" + e.errorCode() + "]: " + e.getMessage(), e);
            }
        }

        // Auto-detect optional sibling chiffon.json next to release.json (silently skip on HTTP 404/410)
        URI siblingBootstrap = PackUrlEncoder.resolveRelative(PackUrlEncoder.parentDirectoryUri(releaseUri), "chiffon.json");
        byte[] probed = fetchOptionalRawBytes(httpClient, siblingBootstrap, urlValidator, ChiffonUriResolver.MAX_BOOTSTRAP_JSON_BYTES, httpPolicy);
        if (probed == null) {
            return null;
        }
        URI siblingSig = PackUrlEncoder.resolveRelative(PackUrlEncoder.parentDirectoryUri(releaseUri), "chiffon.json.sig");
        byte[] sigBytes = fetchRawBytes(httpClient, siblingSig, urlValidator, ChiffonUriResolver.MAX_SIGNATURE_BYTES, "chiffon.json.sig", null, httpPolicy);
        String sigText = new String(sigBytes, StandardCharsets.UTF_8).trim();
        return verifyBootstrapBytesAgainstRing(probed, sigText, keyRing, allowLoopbackHttp, "chiffon.json");
    }

    private static String verifyBootstrapBytesAgainstRing(
            byte[] rawJson,
            String sigBase64,
            TrustedKeyRing keyRing,
            boolean allowLoopbackHttp,
            String label
    ) {
        TrustedKey matchedKey = null;
        for (TrustedKey candidate : keyRing.keys()) {
            if (Ed25519Verifier.verifyBase64(rawJson, sigBase64, candidate.publicKey())) {
                matchedKey = candidate;
                break;
            }
        }
        if (matchedKey == null) {
            throw CliException.failure("Bootstrap manifest '" + label + "' failed Ed25519 signature verification against trusted keys");
        }
        try {
            BootstrapManifest manifest = BootstrapManifestParser.parseAndValidate(rawJson, matchedKey.publicKey(), allowLoopbackHttp);
            return manifest.packName() + " (key=" + matchedKey.keyId() + ", fp=" + matchedKey.shortFingerprint() + " OK)";
        } catch (BootstrapException e) {
            throw CliException.failure("Bootstrap manifest '" + label + "' validation failed [" + e.errorCode() + "]: " + e.getMessage(), e);
        }
    }

    private static byte[] fetchOptionalRawBytes(
            HttpClient client,
            URI uri,
            CliUrlValidator urlValidator,
            long maxBytes,
            VerifyHttpPolicy httpPolicy
    ) throws IOException {
        URI validated;
        try {
            validated = urlValidator.validate(uri.toASCIIString());
        } catch (SecurityPolicyException e) {
            return null;
        }
        int maxAttempts = 1 + httpPolicy.maxRetries();
        Duration headerTimeout = httpPolicy.connectTimeout().plus(httpPolicy.readTimeout());
        for (int attempt = 0; attempt < maxAttempts; attempt++) {
            HttpRequest req = HttpRequest.newBuilder(validated)
                    .GET()
                    .timeout(headerTimeout)
                    .header("User-Agent", USER_AGENT)
                    .header("Cache-Control", "no-cache")
                    .build();
            HttpResponse<InputStream> response;
            try {
                response = client.send(req, HttpResponse.BodyHandlers.ofInputStream());
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
                return null;
            } catch (IOException e) {
                if (attempt + 1 < maxAttempts) {
                    sleepRetryBackoff(httpPolicy.initialBackoff(), attempt, 0L);
                    continue;
                }
                return null;
            }
            int status = response.statusCode();
            if (status == 404 || status == 410) {
                closeQuietly(response.body());
                return null;
            }
            if (isTransientStatus(status)) {
                long retryAfterMs = parseRetryAfterMillis(response.headers().firstValue("Retry-After").orElse(null));
                closeQuietly(response.body());
                if (attempt + 1 < maxAttempts) {
                    sleepRetryBackoff(httpPolicy.initialBackoff(), attempt, retryAfterMs);
                    continue;
                }
                throw CliException.failure("[UPSTREAM_TRANSIENT (HTTP " + status + ")] Upstream returned transient HTTP "
                        + status + " while probing optional bootstrap manifest at " + validated
                        + " after " + maxAttempts + " attempt(s)");
            }
            if (status < 200 || status >= 300) {
                closeQuietly(response.body());
                throw CliException.failure("HTTP " + status + " while probing optional bootstrap manifest at " + validated);
            }
            try (InputStream in = new ReadTimeoutInputStream(response.body(), httpPolicy.readTimeout())) {
                ByteArrayOutputStream out = new ByteArrayOutputStream();
                byte[] buf = new byte[8192];
                long total = 0L;
                int read;
                while ((read = in.read(buf)) != -1) {
                    total += read;
                    if (total > maxBytes) {
                        throw CliException.failure("Bootstrap manifest exceeds maximum allowed size of " + maxBytes + " bytes");
                    }
                    out.write(buf, 0, read);
                }
                if (attempt > 0) {
                    httpPolicy.recoveredRetries().addAndGet(attempt);
                }
                return out.toByteArray();
            } catch (IOException e) {
                if (attempt + 1 < maxAttempts) {
                    sleepRetryBackoff(httpPolicy.initialBackoff(), attempt, 0L);
                    continue;
                }
                return null;
            }
        }
        return null;
    }

    private static VerifyConfig resolveVerifyConfig(CliArgs args, UpdaterConfig loadedConfig) throws IOException {
        Optional<String> urlOpt = args.getOptional("--verify-url");
        Optional<String> keyOpt = args.getOptional("--verify-public-key");
        if (urlOpt.isPresent() || keyOpt.isPresent()) {
            if (urlOpt.isEmpty() || keyOpt.isEmpty()) {
                throw CliException.usage("--verify-url and --verify-public-key must be provided together");
            }
            URI vUri;
            try {
                vUri = CliUrlValidator.validateBaseUrl(urlOpt.get());
            } catch (SecurityPolicyException e) {
                throw CliException.failure("Invalid --verify-url: " + e.getMessage(), e);
            }
            PublicKey keyB = KeyFiles.readPublicKeyOrBase64(keyOpt.get());
            return VerifyConfig.of(vUri, keyB, true);
        }
        return loadedConfig != null ? loadedConfig.verify() : VerifyConfig.DISABLED;
    }

    private static long verifyFfmpegArtifact(
            String platformKey,
            FfmpegArtifact artifact,
            DownloadEngine downloadEngine,
            Path workDir,
            long maxFileBytes
    ) throws IOException {
        Path archivePath = workDir.resolve(platformKey + ".archive");
        Path binaryPath = workDir.resolve(platformKey + ".bin");
        try {
            DownloadRequest req = new DownloadRequest(
                    "ffmpeg:" + platformKey,
                    artifact.url(),
                    List.of(),
                    archivePath,
                    HashAlgorithm.SHA256,
                    artifact.archiveSha256(),
                    maxFileBytes
            );
            DownloadResult downloaded;
            try {
                downloaded = downloadEngine.download(req, null);
            } catch (DownloadException de) {
                throw CliException.failure(formatDownloadFailure("FFmpeg archive verification failed for " + platformKey, de, Set.of()), de);
            } catch (SecurityPolicyException e) {
                throw CliException.failure("FFmpeg archive verification failed for " + platformKey + ": " + e.getMessage(), e);
            }

            String urlPathLower = artifact.url().getPath().toLowerCase(Locale.ROOT);
            String actualBinarySha256;
            if (urlPathLower.endsWith(".zip")) {
                actualBinarySha256 = extractSingleZipEntrySha256(archivePath, artifact.binaryPathInArchive(), binaryPath, maxFileBytes);
            } else {
                TarGzExtractor.ExtractedBinary extracted = TarGzExtractor.extractSingleEntry(
                        archivePath,
                        artifact.binaryPathInArchive(),
                        binaryPath,
                        maxFileBytes
                );
                actualBinarySha256 = extracted.sha256();
            }

            if (!HashUtil.constantTimeEqualsHex(artifact.binarySha256(), actualBinarySha256)) {
                throw CliException.failure("FFmpeg binary SHA-256 mismatch for " + platformKey
                        + ": expected " + artifact.binarySha256() + " but got " + actualBinarySha256);
            }
            return downloaded.bytesDownloaded();
        } finally {
            AtomicFileOps.deleteQuietly(archivePath);
            AtomicFileOps.deleteQuietly(binaryPath);
        }
    }

    private static String extractSingleZipEntrySha256(
            Path zipPath,
            String expectedEntryPath,
            Path destinationFile,
            long maxBytes
    ) throws IOException {
        String normalizedExpected = expectedEntryPath.replace('\\', '/');
        if (normalizedExpected.startsWith("./")) {
            normalizedExpected = normalizedExpected.substring(2);
        }
        try (ZipInputStream zis = new ZipInputStream(Files.newInputStream(zipPath))) {
            ZipEntry entry;
            while ((entry = zis.getNextEntry()) != null) {
                if (entry.isDirectory()) {
                    continue;
                }
                String name = entry.getName().replace('\\', '/');
                if (name.startsWith("./")) {
                    name = name.substring(2);
                }
                if (name.equals(normalizedExpected)) {
                    MessageDigest md = HashUtil.newDigest(HashAlgorithm.SHA256);
                    byte[] buf = new byte[16 * 1024];
                    long total = 0L;
                    try (OutputStream out = Files.newOutputStream(destinationFile,
                            StandardOpenOption.CREATE, StandardOpenOption.TRUNCATE_EXISTING, StandardOpenOption.WRITE)) {
                        int read;
                        while ((read = zis.read(buf)) != -1) {
                            total += read;
                            if (total > maxBytes) {
                                throw CliException.failure("Extracted FFmpeg binary exceeds max_file_bytes: " + maxBytes);
                            }
                            md.update(buf, 0, read);
                            out.write(buf, 0, read);
                        }
                    }
                    return HashUtil.formatHex(md.digest());
                }
            }
        }
        throw CliException.failure("FFmpeg zip archive does not contain entry '" + expectedEntryPath + "'");
    }

    private static byte[] fetchRawBytes(
            HttpClient client,
            URI initialUri,
            CliUrlValidator urlValidator,
            long maxBytes,
            String label,
            URI releaseUriForHint,
            VerifyHttpPolicy httpPolicy
    ) throws IOException {
        URI startUri;
        try {
            startUri = urlValidator.validate(initialUri.toASCIIString());
        } catch (SecurityPolicyException e) {
            throw CliException.failure("URL rejected for " + label + ": " + e.getMessage(), e);
        }

        int maxAttempts = 1 + httpPolicy.maxRetries();
        Duration headerTimeout = httpPolicy.connectTimeout().plus(httpPolicy.readTimeout());
        int lastTransientStatus = -1;
        IOException lastIoException = null;
        URI lastAttemptedUri = startUri;

        for (int attempt = 0; attempt < maxAttempts; attempt++) {
            URI currentUri = startUri;
            boolean shouldRetry = false;
            long retryAfterMs = 0L;

            for (int hop = 0; hop <= MAX_REDIRECTS; hop++) {
                lastAttemptedUri = currentUri;
                HttpRequest request = HttpRequest.newBuilder(currentUri)
                        .GET()
                        .timeout(headerTimeout)
                        .header("User-Agent", USER_AGENT)
                        .header("Cache-Control", "no-cache")
                        .build();

                HttpResponse<InputStream> response;
                try {
                    response = client.send(request, HttpResponse.BodyHandlers.ofInputStream());
                } catch (InterruptedException e) {
                    Thread.currentThread().interrupt();
                    throw CliException.failure("Interrupted while fetching " + label + " from " + currentUri, e);
                } catch (IOException e) {
                    lastIoException = e;
                    lastTransientStatus = -1;
                    if (attempt + 1 < maxAttempts) {
                        shouldRetry = true;
                        break;
                    }
                    String reason = describeIoException(e);
                    String originHint = buildOriginHint(releaseUriForHint, currentUri);
                    throw CliException.failure("[UPSTREAM_TRANSIENT (network/timeout)] Failed to fetch " + label
                            + " from " + currentUri + " after " + maxAttempts + " attempt(s): "
                            + reason + originHint, e);
                }

                int status = response.statusCode();
                if (status == 301 || status == 302 || status == 303 || status == 307 || status == 308) {
                    String location = response.headers().firstValue("Location").orElse(null);
                    closeQuietly(response.body());
                    if (location == null || location.isBlank()) {
                        throw CliException.failure("HTTP " + status + " redirect missing Location header for " + label);
                    }
                    URI nextUri;
                    try {
                        nextUri = PackUrlEncoder.resolveRedirectLocation(currentUri, location);
                    } catch (IllegalArgumentException iae) {
                        throw CliException.failure("HTTP " + status + " redirect has invalid Location header for "
                                + label + ": " + iae.getMessage(), iae);
                    }
                    try {
                        currentUri = urlValidator.validate(nextUri.toASCIIString());
                    } catch (SecurityPolicyException e) {
                        throw CliException.failure("Redirect target rejected for " + label + ": " + e.getMessage(), e);
                    }
                    if (hop == MAX_REDIRECTS) {
                        throw CliException.failure("Too many redirects while fetching " + label);
                    }
                    continue;
                }

                if (status == 404 || status == 410) {
                    closeQuietly(response.body());
                    throw CliException.failure("[MISSING_FILE (HTTP " + status + ")] Resource not found for "
                            + label + " at " + currentUri
                            + " (definite missing file; confirm it was uploaded to your CDN/origin)");
                }

                if (isTransientStatus(status)) {
                    lastTransientStatus = status;
                    lastIoException = null;
                    retryAfterMs = parseRetryAfterMillis(response.headers().firstValue("Retry-After").orElse(null));
                    closeQuietly(response.body());
                    if (attempt + 1 < maxAttempts) {
                        shouldRetry = true;
                        break;
                    }
                    throw CliException.failure("[UPSTREAM_TRANSIENT (HTTP " + status + ")] Upstream/CDN returned transient HTTP "
                            + status + " while fetching " + label + " from " + currentUri
                            + " after " + maxAttempts + " attempt(s) (upstream instability, NOT a confirmed missing file)");
                }

                if (status < 200 || status >= 300) {
                    closeQuietly(response.body());
                    throw CliException.failure("HTTP " + status + " while fetching " + label + " from " + currentUri);
                }

                try (InputStream in = new ReadTimeoutInputStream(response.body(), httpPolicy.readTimeout())) {
                    ByteArrayOutputStream out = new ByteArrayOutputStream();
                    byte[] buf = new byte[8192];
                    long total = 0L;
                    int read;
                    while ((read = in.read(buf)) != -1) {
                        total += read;
                        if (total > maxBytes) {
                            throw CliException.failure(label + " exceeds maximum allowed size of " + maxBytes + " bytes");
                        }
                        out.write(buf, 0, read);
                    }
                    if (attempt > 0) {
                        httpPolicy.recoveredRetries().addAndGet(attempt);
                    }
                    return out.toByteArray();
                } catch (IOException e) {
                    lastIoException = e;
                    lastTransientStatus = -1;
                    if (attempt + 1 < maxAttempts) {
                        shouldRetry = true;
                        break;
                    }
                    String reason = describeIoException(e);
                    String originHint = buildOriginHint(releaseUriForHint, currentUri);
                    throw CliException.failure("[UPSTREAM_TRANSIENT (read timeout/stream)] Failed while reading "
                            + label + " from " + currentUri + " after " + maxAttempts + " attempt(s): "
                            + reason + originHint, e);
                }
            }

            if (shouldRetry) {
                sleepRetryBackoff(httpPolicy.initialBackoff(), attempt, retryAfterMs);
            }
        }

        if (lastTransientStatus > 0) {
            throw CliException.failure("[UPSTREAM_TRANSIENT (HTTP " + lastTransientStatus + ")] Failed to fetch "
                    + label + " from " + lastAttemptedUri + " after " + maxAttempts + " attempt(s)");
        }
        throw CliException.failure("[UPSTREAM_TRANSIENT] Failed to fetch " + label + " from " + lastAttemptedUri, lastIoException);
    }

    private static boolean isTransientStatus(int status) {
        return status == 429 || (status >= 500 && status <= 599);
    }

    private static long parseRetryAfterMillis(String headerValue) {
        if (headerValue == null || headerValue.isBlank()) {
            return 0L;
        }
        try {
            long sec = Long.parseLong(headerValue.trim());
            if (sec <= 0L) {
                return 0L;
            }
            return Math.min(sec * 1000L, MAX_RETRY_BACKOFF_MS);
        } catch (NumberFormatException ignored) {
            return 0L;
        }
    }

    private static void sleepRetryBackoff(Duration initialBackoff, int attemptIndex, long retryAfterMs) {
        long baseMs = initialBackoff != null ? initialBackoff.toMillis() : 0L;
        long delayMs = baseMs > 0L ? Math.min(baseMs * (1L << Math.min(attemptIndex, 5)), MAX_RETRY_BACKOFF_MS) : 0L;
        if (retryAfterMs > 0L) {
            delayMs = Math.max(delayMs, Math.min(retryAfterMs, MAX_RETRY_BACKOFF_MS));
        }
        if (delayMs <= 0L) {
            return;
        }
        try {
            Thread.sleep(delayMs);
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
        }
    }

    private static String buildOriginHint(URI releaseUriForHint, URI currentUri) {
        if (releaseUriForHint != null && hasDifferentOrigin(releaseUriForHint, currentUri)) {
            return " (note: release.json points to " + currentUri
                    + " while --release-url used " + releaseUriForHint
                    + "; ensure --base-url matches the server address)";
        }
        return "";
    }

    private static String formatDownloadFailure(String context, DownloadException e, Set<String> redactKeys) {
        String safeMsg = SensitiveDataRedactor.redactText(e.getMessage(), redactKeys);
        int status = e.lastHttpStatus();
        if (status == 404 || status == 410) {
            return "[MISSING_FILE (HTTP " + status + ")] " + context + ": " + safeMsg
                    + " (definite missing file on CDN/origin)";
        }
        if (isTransientStatus(status)) {
            return "[UPSTREAM_TRANSIENT (HTTP " + status + ")] " + context + ": " + safeMsg
                    + " (transient upstream/CDN error after retries, NOT a confirmed missing file)";
        }
        if (e.reason() == DownloadFailureReason.NETWORK_ERROR) {
            return "[UPSTREAM_TRANSIENT (network/timeout)] " + context + ": " + safeMsg;
        }
        return context + ": " + safeMsg;
    }

    private static int parseBoundedIntOption(CliArgs args, String option, int defaultVal, int min, int max) {
        Optional<String> rawOpt = args.getOptional(option);
        if (rawOpt.isEmpty()) {
            return defaultVal;
        }
        try {
            int val = Integer.parseInt(rawOpt.get().trim());
            if (val < min || val > max) {
                throw CliException.usage("Option " + option + " must be in [" + min + ", " + max + "], got " + val);
            }
            return val;
        } catch (NumberFormatException e) {
            throw CliException.usage("Option " + option + " must be an integer, got: " + rawOpt.get());
        }
    }

    private static long parseBoundedLongOption(CliArgs args, String option, long defaultVal, long min, long max) {
        Optional<String> rawOpt = args.getOptional(option);
        if (rawOpt.isEmpty()) {
            return defaultVal;
        }
        try {
            long val = Long.parseLong(rawOpt.get().trim());
            if (val < min || val > max) {
                throw CliException.usage("Option " + option + " must be in [" + min + ", " + max + "], got " + val);
            }
            return val;
        } catch (NumberFormatException e) {
            throw CliException.usage("Option " + option + " must be an integer, got: " + rawOpt.get());
        }
    }

    private static String deriveSigUrl(URI releaseUri) {
        String raw = releaseUri.toASCIIString();
        int queryIdx = raw.indexOf('?');
        if (queryIdx >= 0) {
            return raw.substring(0, queryIdx) + ".sig" + raw.substring(queryIdx);
        }
        return raw + ".sig";
    }

    private static int countServerOnlyMetafiles(int totalEntries, int metafiles, int verifiedFiles, int skippedExternal) {
        int diff = totalEntries - verifiedFiles - skippedExternal;
        return Math.max(0, Math.min(metafiles, diff));
    }

    private static String resolveParentPrefix(String path) {
        int lastSlash = path.lastIndexOf('/');
        return lastSlash >= 0 ? path.substring(0, lastSlash + 1) : "";
    }

    private static void closeQuietly(InputStream in) {
        if (in != null) {
            try {
                in.close();
            } catch (IOException ignored) {
            }
        }
    }

    private static boolean isHostNotAllowed(Throwable error) {
        Throwable cursor = error;
        while (cursor != null) {
            if (cursor instanceof SecurityPolicyException spe
                    && spe.getErrorCode() == SecurityErrorCode.HOST_NOT_ALLOWED) {
                return true;
            }
            if (cursor.getMessage() != null && cursor.getMessage().contains("[HOST_NOT_ALLOWED]")) {
                return true;
            }
            cursor = cursor.getCause();
        }
        return false;
    }

    private static String describeIoException(IOException e) {
        Throwable cursor = e;
        while (cursor != null) {
            String msg = cursor.getMessage();
            if (msg != null && !msg.isBlank()) {
                return cursor.getClass().getSimpleName() + ": " + msg;
            }
            cursor = cursor.getCause();
        }
        if (e instanceof java.net.ConnectException) {
            return "Connection refused (ConnectException)";
        }
        return e.getClass().getSimpleName();
    }

    private static long verifyRemoteBundles(
            List<BundleSpec> bundles,
            IndexToml targetIndex,
            boolean isServerSide,
            DownloadEngine downloadEngine,
            Path downloadStageDir,
            long effectiveMaxFileBytes,
            PathSafetyPolicy pathPolicy,
            Set<String> redactKeys
    ) throws IOException {
        if (bundles == null || bundles.isEmpty()) {
            return 0L;
        }
        Map<String, IndexFileEntry> indexByLower = new java.util.LinkedHashMap<>();
        for (IndexFileEntry e : targetIndex.files()) {
            if (!e.metafile() && !e.extract()) {
                indexByLower.put(e.effectiveLocalRelativePath().toLowerCase(Locale.ROOT), e);
            }
        }
        long verifiedBytes = 0L;
        byte[] buf = new byte[16 * 1024];
        for (int i = 0; i < bundles.size(); i++) {
            BundleSpec bundle = bundles.get(i);
            if (isServerSide && bundle.isOptionalScoped()) {
                throw CliException.failure("Cross-isolation assertion FAILED: server bundle '"
                        + bundle.id() + "' must not carry optional group/item scope");
            }
            Path dest = downloadStageDir.resolve((isServerSide ? "server-bundle-" : "client-bundle-") + i + ".zip");
            try {
                String authPath = HandshakeDownloadAuthorizer.extractFilesObjectPath(bundle.url());
                DownloadRequest req = new DownloadRequest(
                        bundle.path(),
                        bundle.url(),
                        List.of(),
                        dest,
                        HashAlgorithm.SHA256,
                        bundle.sha256(),
                        Math.max(effectiveMaxFileBytes, bundle.sizeBytes()),
                        authPath != null ? authPath : bundle.path(),
                        bundle.sizeBytes()
                );
                DownloadResult res = downloadEngine.download(req, null);
                verifiedBytes += res.bytesDownloaded();
                if (Files.size(dest) != bundle.sizeBytes()) {
                    throw CliException.failure("Bundle size mismatch for '" + bundle.path() + "'");
                }
                Map<String, BundleSpec.Entry> declaredByLower = bundle.entriesByLowerPath();
                Set<String> seen = new LinkedHashSet<>();
                try (java.util.zip.ZipFile zf = new java.util.zip.ZipFile(dest.toFile(), StandardCharsets.UTF_8)) {
                    var en = zf.entries();
                    while (en.hasMoreElements()) {
                        ZipEntry ze = en.nextElement();
                        if (ze.isDirectory()) {
                            continue;
                        }
                        String normPath = pathPolicy.validateManifestRelativePath(ze.getName());
                        String lower = normPath.toLowerCase(Locale.ROOT);
                        BundleSpec.Entry declared = declaredByLower.get(lower);
                        if (declared == null) {
                            throw CliException.failure("Bundle '" + bundle.id() + "' contains undeclared entry '" + normPath + "'");
                        }
                        seen.add(lower);
                        MessageDigest md = HashUtil.newDigest(HashAlgorithm.SHA256);
                        try (InputStream in = zf.getInputStream(ze)) {
                            int n;
                            while ((n = in.read(buf)) != -1) {
                                md.update(buf, 0, n);
                            }
                        }
                        String actualSha = HashUtil.formatHex(md.digest());
                        if (!HashUtil.constantTimeEqualsHex(declared.sha256(), actualSha)) {
                            throw CliException.failure("Bundle '" + bundle.id() + "' entry '" + normPath + "' SHA-256 mismatch");
                        }
                        IndexFileEntry idxEntry = indexByLower.get(lower);
                        if (idxEntry == null) {
                            throw CliException.failure("Bundle '" + bundle.id() + "' entry '" + normPath + "' missing from target index");
                        }
                        if (idxEntry.hashFormat() == HashAlgorithm.SHA256
                                && !HashUtil.constantTimeEqualsHex(idxEntry.hash(), actualSha)) {
                            throw CliException.failure("Bundle '" + bundle.id() + "' entry '" + normPath + "' hash diverges from index");
                        }
                        if (!java.util.Objects.equals(bundle.optionalGroup(), idxEntry.group())
                                || !java.util.Objects.equals(bundle.optionalItemId(), idxEntry.optionalItemId())) {
                            throw CliException.failure("Bundle '" + bundle.id() + "' entry '" + normPath + "' violates optional scope isolation");
                        }
                    }
                }
                if (seen.size() != declaredByLower.size()) {
                    throw CliException.failure("Bundle '" + bundle.id() + "' is missing one or more declared entries");
                }
            } catch (DownloadException de) {
                throw CliException.failure(formatDownloadFailure("Bundle readback verification failed", de, redactKeys), de);
            } catch (SecurityPolicyException spe) {
                throw CliException.failure("Bundle verification security violation: "
                        + SensitiveDataRedactor.redactText(spe.getMessage(), redactKeys), spe);
            } finally {
                AtomicFileOps.deleteQuietly(dest);
            }
        }
        return verifiedBytes;
    }

    private static boolean hasDifferentOrigin(URI a, URI b) {
        if (a == null || b == null) {
            return false;
        }
        int portA = a.getPort() > 0 ? a.getPort() : ("https".equalsIgnoreCase(a.getScheme()) ? 443 : 80);
        int portB = b.getPort() > 0 ? b.getPort() : ("https".equalsIgnoreCase(b.getScheme()) ? 443 : 80);
        return !String.valueOf(a.getScheme()).equalsIgnoreCase(String.valueOf(b.getScheme()))
                || !String.valueOf(a.getHost()).equalsIgnoreCase(String.valueOf(b.getHost()))
                || portA != portB;
    }

    public static String usage() {
        return """
                Usage: chiffon-updater-tools verify --release-url <url> [--config <chiffon-updater.json>] [options]
                       chiffon-updater-tools verify --release-url <url> --key-id <id> --public-key <base64-or-file> [options]

                Options:
                  --release-url <url>            Remote HTTPS or local loopback HTTP release.json URL
                  --sig-url <url>                Override signature URL (default: <release-url>.sig)
                  --config <file.json>           Load trusted_keys, allowed_hosts, channel, and mirrors
                  --key-id <id>                  Trusted key_id (repeatable, paired with --public-key)
                  --public-key <b64-or-file>     Base64 Ed25519 public key or .pub file path (repeatable)
                  --allowed-host <host>          Additional allowed hostname (repeatable)
                  --channel <name>               Expected release channel
                  --verify-url <url>             Optional second-anchor handshake endpoint to verify
                  --verify-public-key <b64|file> Key B public key paired with --verify-url
                  --cdn-signer <type>            Pluggable CDN auth: none|generic-hmac|url-type-a|url-type-d|header-token
                  --cdn-config <file.json>       JSON config file for pluggable CDN signer
                  --cdn-secret-env <VAR>         Environment variable holding CDN signing secret
                  --cdn-sign-param <name>        Override signature query parameter name
                  --cdn-time-param <name>        Override timestamp query parameter name
                  --cdn-hash-alg <MD5|SHA-256>   Override hash algorithm for url-type-a / url-type-d
                  --cdn-ttl <seconds>            Override short-lived credential TTL
                  --cdn-time-format <fmt>        unix | unix_hex | iso8601
                  --cdn-header-name <name>       Custom header name for header-token strategy
                  --cdn-path-prefix <prefix>     Optional CDN URL prefix prepended before /files/...
                  --skip-ffmpeg                  Skip downloading/verifying FFmpeg archives
                  --skip-mcef                    Skip downloading/verifying MCEF runtime archives
                  --skip-external-files          Skip downloading files hosted on external origins (.pw.toml)
                  --connect-timeout <seconds>    HTTP connect timeout in seconds (1..300, default: 15)
                  --read-timeout <seconds>       Per-read socket stall timeout in seconds (1..600, default: 30)
                  --retries <count>              Retries for transient 5xx/514/429/timeout errors (0..10, default: 3)
                  --retry-backoff-ms <ms>        Initial exponential retry backoff in ms (0..30000, default: 500)
                  --bootstrap-file <chiffon.json> Verify local signed chiffon.json + .sig alongside release
                  --bootstrap-uri <chiffon://...> Verify remote chiffon:// bootstrap URI end-to-end

                Verifies the exact client raw-byte Ed25519 signature chain and reads back all manifests and file hashes.""";
    }
}
