package dev.chiffonupdater.cli.cmd;

import dev.chiffonupdater.cli.CliArgs;
import dev.chiffonupdater.cli.CliException;
import dev.chiffonupdater.cli.util.CliUrlValidator;
import dev.chiffonupdater.cli.util.KeyFiles;
import dev.chiffonupdater.core.auth.DownloadAuthorizer;
import dev.chiffonupdater.core.auth.NoOpDownloadAuthorizer;
import dev.chiffonupdater.core.auth.PasscodePromptCallback;
import dev.chiffonupdater.core.auth.SensitiveDataRedactor;
import dev.chiffonupdater.core.config.ConfigValidationException;
import dev.chiffonupdater.core.config.UpdaterConfig;
import dev.chiffonupdater.core.config.UpdaterConfigLoader;
import dev.chiffonupdater.core.config.VerifyConfig;
import dev.chiffonupdater.core.crypto.HashUtil;
import dev.chiffonupdater.core.crypto.TrustedKey;
import dev.chiffonupdater.core.crypto.TrustedKeyRing;
import dev.chiffonupdater.core.download.DiskSpaceChecker;
import dev.chiffonupdater.core.download.DownloadConfig;
import dev.chiffonupdater.core.download.DownloadEngine;
import dev.chiffonupdater.core.download.SafeZipExtractor;
import dev.chiffonupdater.core.ffmpeg.FfmpegInstaller;
import dev.chiffonupdater.core.ffmpeg.PlatformDetector;
import dev.chiffonupdater.core.ffmpeg.RuntimePlatform;
import dev.chiffonupdater.core.handshake.HandshakeClient;
import dev.chiffonupdater.core.handshake.HandshakeVerificationException;
import dev.chiffonupdater.core.manifest.ReleaseManifest;
import dev.chiffonupdater.core.manifest.ServerIndexReference;
import dev.chiffonupdater.core.manifest.SignatureChainException;
import dev.chiffonupdater.core.manifest.SignatureChainVerifier;
import dev.chiffonupdater.core.manifest.VerifiedRelease;
import dev.chiffonupdater.core.packwiz.IndexToml;
import dev.chiffonupdater.core.packwiz.IndexTomlParser;
import dev.chiffonupdater.core.packwiz.ModSide;
import dev.chiffonupdater.core.packwiz.PackFileSpec;
import dev.chiffonupdater.core.packwiz.PackUrlEncoder;
import dev.chiffonupdater.core.packwiz.PackwizMetaFetcher;
import dev.chiffonupdater.core.packwiz.PackwizResolver;
import dev.chiffonupdater.core.security.PathSafetyPolicy;
import dev.chiffonupdater.core.security.SecurityPolicyException;
import dev.chiffonupdater.core.security.TofuKeyGuard;
import dev.chiffonupdater.core.security.VersionGuard;
import dev.chiffonupdater.core.state.LocalIntegrityChecker;
import dev.chiffonupdater.core.state.LocalState;
import dev.chiffonupdater.core.state.StateLoadResult;
import dev.chiffonupdater.core.state.StateStore;
import dev.chiffonupdater.core.tx.CommitResult;
import dev.chiffonupdater.core.tx.JournalStore;
import dev.chiffonupdater.core.tx.PlannedOperation;
import dev.chiffonupdater.core.tx.StagedTransaction;
import dev.chiffonupdater.core.tx.SyncPlan;
import dev.chiffonupdater.core.tx.SyncPlanner;
import dev.chiffonupdater.core.tx.TransactionCommitter;
import dev.chiffonupdater.core.tx.TransactionJournal;
import dev.chiffonupdater.core.tx.TransactionStager;
import dev.chiffonupdater.server.cdn.CdnSigner;
import dev.chiffonupdater.server.cdn.CdnSignerAuthorizerAdapter;
import dev.chiffonupdater.server.cdn.CdnSignerConfig;
import dev.chiffonupdater.server.cdn.CdnSignerFactory;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.PrintStream;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.PublicKey;
import java.time.Duration;
import java.util.ArrayList;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Optional;
import java.util.Set;

/**
 * {@code chiffon-updater-tools sync-server --dir <server-dir>}: verifies a Key A signed release and
 * synchronizes the target Minecraft server directory against {@code release.json}'s {@code server_index},
 * reusing {@code core}'s signature verification, incremental planner, streaming downloader, and atomic
 * transaction committer.
 */
public final class SyncServerCommand {
    private static final String USER_AGENT = "ChiffonUpdater/1.0 (Java 21)";
    private static final long MAX_MANIFEST_BYTES = 16L * 1024 * 1024;
    private static final long MAX_SIG_BYTES = 4L * 1024;
    private static final long MAX_PW_TOML_BYTES = 2L * 1024 * 1024;
    private static final int MAX_REDIRECTS = 5;

    private static final Set<String> VALUE_OPTIONS = Set.of(
            "--dir",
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
            "--cdn-path-prefix"
    );
    private static final Set<String> BOOLEAN_FLAGS = Set.of(
            "--repair",
            "--dry-run",
            "--confirm-key-change"
    );

    private SyncServerCommand() {
    }

    public static void execute(String[] rawArgs, PrintStream out) throws IOException {
        CliArgs args = CliArgs.parse(rawArgs, BOOLEAN_FLAGS);
        if (args.hasHelp()) {
            out.println(usage());
            return;
        }
        args.rejectUnknownOptions(VALUE_OPTIONS, BOOLEAN_FLAGS);

        Path serverDir = args.getRequiredPath("--dir").toAbsolutePath().normalize();
        boolean repair = args.hasFlag("--repair");
        boolean dryRun = args.hasFlag("--dry-run");
        boolean confirmKeyChange = args.hasFlag("--confirm-key-change");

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
            keys.add(TrustedKey.of(
                    KeyFiles.validateKeyId(cliKeyIds.get(i)),
                    KeyFiles.readPublicKeyOrBase64(cliPubKeys.get(i))
            ));
        }
        if (keys.isEmpty()) {
            throw CliException.usage("Provide trusted public keys via --config <file> or --key-id <id> --public-key <b64-or-file>");
        }
        TrustedKeyRing keyRing = new TrustedKeyRing(keys);

        URI releaseUri;
        URI sigUri;
        try {
            releaseUri = CliUrlValidator.validateBaseUrl(releaseUrlRaw);
            String sigRaw = args.getOptional("--sig-url").orElseGet(() -> deriveSigUrl(releaseUri));
            sigUri = CliUrlValidator.validateBaseUrl(sigRaw);
        } catch (SecurityPolicyException e) {
            throw CliException.failure("Invalid URL: " + e.getMessage(), e);
        }

        Set<String> allowedHosts = new LinkedHashSet<>();
        if (loadedConfig != null) {
            allowedHosts.addAll(loadedConfig.allowedHosts());
        }
        for (String h : args.getAll("--allowed-host")) {
            allowedHosts.add(CliUrlValidator.normalizeHostAllowingIpv6Loopback(h));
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

        CdnSignerConfig cdnCfg = ServeCommand.parseCdnSignerConfig(args);
        CdnSigner cdnSigner = CdnSignerFactory.create(cdnCfg);
        DownloadAuthorizer authorizer = "none".equals(cdnSigner.type())
                ? NoOpDownloadAuthorizer.INSTANCE
                : new CdnSignerAuthorizerAdapter(cdnSigner);
        Set<String> redactKeys = cdnSigner.redactKeys();

        HttpClient httpClient = HttpClient.newBuilder()
                .connectTimeout(Duration.ofSeconds(15))
                .followRedirects(HttpClient.Redirect.NEVER)
                .build();

        // 1. Fetch & verify Key A raw-byte signature on release.json
        byte[] rawReleaseBytes = fetchRawBytes(httpClient, releaseUri, urlValidator, MAX_MANIFEST_BYTES, "release.json");
        byte[] rawSigBytes = fetchRawBytes(httpClient, sigUri, urlValidator, MAX_SIG_BYTES, "release.json.sig");
        String sigText = new String(rawSigBytes, StandardCharsets.UTF_8);

        PathSafetyPolicy pathPolicy = new PathSafetyPolicy();
        SignatureChainVerifier chainVerifier = new SignatureChainVerifier(pathPolicy);
        VerifiedRelease verifiedRelease;
        try {
            verifiedRelease = chainVerifier.verifyRelease(rawReleaseBytes, sigText, keyRing, urlValidator, expectedChannel);
        } catch (SignatureChainException e) {
            throw CliException.failure("Release signature verification failed: " + e.getMessage(), e);
        }

        // 1b. Optional Key B handshake check
        VerifyConfig verifyCfg = resolveVerifyConfig(args, loadedConfig);
        if (verifyCfg.isConfigured()) {
            URI vUri = verifyCfg.verifyUrl().orElseThrow();
            boolean allowLoopbackVerify = "http".equalsIgnoreCase(vUri.getScheme());
            Set<String> verifyHosts = new LinkedHashSet<>(allowedHosts);
            verifyHosts.add(CliUrlValidator.normalizeHostAllowingIpv6Loopback(vUri.getHost()));
            CliUrlValidator verifyValidator = new CliUrlValidator(verifyHosts, allowLoopbackVerify);
            try {
                new HandshakeClient(verifyValidator, HandshakeClient.DEFAULT_TIMEOUT).verify(verifyCfg, verifiedRelease);
            } catch (HandshakeVerificationException e) {
                throw CliException.failure("[HANDSHAKE/" + e.errorCode() + "] " + e.getMessage(), e);
            }
        }

        ReleaseManifest manifest = verifiedRelease.manifest();
        if (manifest.serverIndex().isEmpty()) {
            throw CliException.failure("release.json does not declare a 'server_index' object; rebuild with dual-target CLI build");
        }
        ServerIndexReference serverIdxRef = manifest.serverIndex().get();

        // 2. Fetch & SHA-256 verify server_index TOML
        byte[] rawServerIndexBytes = fetchRawBytes(httpClient, serverIdxRef.url(), urlValidator, MAX_MANIFEST_BYTES, "server_index");
        String actualServerIdxSha = HashUtil.sha256Hex(rawServerIndexBytes);
        if (!HashUtil.constantTimeEqualsHex(serverIdxRef.sha256(), actualServerIdxSha)) {
            throw CliException.failure("server_index SHA-256 mismatch: expected "
                    + serverIdxRef.sha256() + " but got " + actualServerIdxSha);
        }
        IndexToml serverIndexToml = IndexTomlParser.parse(rawServerIndexBytes, pathPolicy);
        if (serverIndexToml.files().size() != serverIdxRef.fileCount()) {
            throw CliException.failure("server_index file_count mismatch: expected "
                    + serverIdxRef.fileCount() + " but got " + serverIndexToml.files().size());
        }

        if (!dryRun) {
            Files.createDirectories(serverDir);
        }

        // 3. Recover any unfinished journal before opening a new transaction
        if (!dryRun) {
            Optional<TransactionJournal> pending = JournalStore.load(serverDir);
            if (pending.isPresent()) {
                TransactionCommitter committer = new TransactionCommitter(pathPolicy);
                CommitResult rec = committer.commit(serverDir, pending.get(), null);
                if (!rec.succeeded()) {
                    throw CliException.failure("Failed to recover unfinished server journal: "
                            + (rec.failure() != null ? rec.failure().messageEnUs() : "unknown"));
                }
            }
        }

        // 4. Load state & enforce VersionGuard + TofuKeyGuard
        StateLoadResult stateLoad = StateStore.load(serverDir);
        LocalState currentState = stateLoad.state();
        try {
            VersionGuard.check(currentState.installedVersion(), manifest.version());
            TofuKeyGuard.enforce(currentState.lastKeyId(), manifest.keyId(), keyRing, confirmKeyChange);
        } catch (SecurityPolicyException e) {
            throw CliException.failure("Server sync security policy rejected: " + e.getMessage(), e);
        }

        // 5. Resolve server-side files & plan incremental update
        DownloadConfig dlConfig = DownloadConfig.defaults();
        long effectiveMaxFileBytes = dlConfig.resolveEffectiveMaxFileBytes(manifest.maxFileBytes());
        RuntimePlatform platform = PlatformDetector.detectCurrent();

        try (DownloadEngine downloadEngine = new DownloadEngine(
                dlConfig,
                urlValidator,
                authorizer,
                PasscodePromptCallback.NO_PROMPT
        )) {
            PackwizMetaFetcher metaFetcher = (primaryUrl, mirrorUrls, algo, expectedHash) ->
                    downloadEngine.fetchVerifiedBytes(
                            primaryUrl.getPath(),
                            primaryUrl,
                            mirrorUrls,
                            algo,
                            expectedHash,
                            Math.min(MAX_PW_TOML_BYTES, effectiveMaxFileBytes)
                    );

            PackwizResolver resolver = new PackwizResolver(pathPolicy);
            List<PackFileSpec> desiredServerFiles = resolver.resolve(
                    serverDir,
                    manifest.pack().url(),
                    mirrors,
                    serverIndexToml,
                    metaFetcher,
                    ModSide.SERVER
            );

            LocalIntegrityChecker integrityChecker = new LocalIntegrityChecker();
            SyncPlanner planner = new SyncPlanner(pathPolicy, integrityChecker);
            SyncPlan plan = planner.plan(
                    serverDir,
                    manifest.version(),
                    platform,
                    actualServerIdxSha,
                    manifest.keyId(),
                    desiredServerFiles,
                    Optional.empty(), // Servers do not install client FFmpeg
                    stateLoad,
                    repair
            ).withBundles(manifest.serverBundles(), mirrors);

            if (dryRun) {
                out.println("Dry-run server sync plan (no files modified):");
                out.println("  server_dir       : " + serverDir);
                out.println("  version          : " + manifest.version());
                out.println("  changes          : " + plan.summary().formatEnUs());
                if (!plan.availableBundles().isEmpty()) {
                    out.println("  server_bundles   : " + plan.availableBundles().size());
                }
                for (PlannedOperation op : plan.operations()) {
                    out.println("  [" + op.type() + "] " + op.targetRelativePath());
                }
                return;
            }

            if (plan.isNoOp()) {
                LocalState updated = new LocalState(
                        LocalState.CURRENT_SCHEMA_VERSION,
                        manifest.version(),
                        platform.manifestKey(),
                        actualServerIdxSha,
                        manifest.keyId(),
                        plan.retainedManagedFiles(),
                        Optional.empty(),
                        Optional.empty()
                );
                StateStore.save(serverDir, updated);
                out.println("Server directory is already up to date (version=" + manifest.version() + ").");
                return;
            }

            TransactionStager stager = new TransactionStager(
                    downloadEngine,
                    new SafeZipExtractor(pathPolicy),
                    new FfmpegInstaller(downloadEngine, pathPolicy),
                    pathPolicy,
                    integrityChecker,
                    new DiskSpaceChecker()
            );
            StagedTransaction staged = stager.stage(serverDir, plan, currentState, effectiveMaxFileBytes, null);

            TransactionCommitter committer = new TransactionCommitter(pathPolicy);
            CommitResult commitResult = committer.commit(serverDir, staged.journal(), null);
            if (!commitResult.succeeded()) {
                throw CliException.failure("Server sync transaction commit failed: "
                        + (commitResult.failure() != null ? commitResult.failure().messageEnUs() : "unknown"));
            }

            out.println("Server directory synchronized successfully:");
            out.println("  server_dir       : " + serverDir);
            out.println("  version          : " + manifest.version());
            out.println("  server_index_sha : " + actualServerIdxSha.substring(0, 16));
            out.println("  changes          : " + staged.updatedSummary().formatEnUs());
            out.println("  committed_ops    : " + commitResult.committedOperations() + "/" + commitResult.totalOperations());
        } catch (CliException ce) {
            throw ce;
        } catch (Exception e) {
            throw CliException.failure("Server sync failed: "
                    + SensitiveDataRedactor.redactText(e.getMessage(), redactKeys), e);
        }
    }

    private static VerifyConfig resolveVerifyConfig(CliArgs args, UpdaterConfig loadedConfig) throws IOException {
        Optional<String> urlOpt = args.getOptional("--verify-url");
        Optional<String> keyOpt = args.getOptional("--verify-public-key");
        if (urlOpt.isPresent() || keyOpt.isPresent()) {
            if (urlOpt.isEmpty() || keyOpt.isEmpty()) {
                throw CliException.usage("--verify-url and --verify-public-key must be provided together");
            }
            URI vUri = CliUrlValidator.validateBaseUrl(urlOpt.get());
            PublicKey keyB = KeyFiles.readPublicKeyOrBase64(keyOpt.get());
            return VerifyConfig.of(vUri, keyB, true);
        }
        return loadedConfig != null ? loadedConfig.verify() : VerifyConfig.DISABLED;
    }

    private static byte[] fetchRawBytes(
            HttpClient client,
            URI initialUri,
            CliUrlValidator urlValidator,
            long maxBytes,
            String label
    ) throws IOException {
        URI currentUri = urlValidator.validate(initialUri.toASCIIString());
        for (int hop = 0; hop <= MAX_REDIRECTS; hop++) {
            HttpRequest req = HttpRequest.newBuilder(currentUri)
                    .GET()
                    .timeout(Duration.ofSeconds(30))
                    .header("User-Agent", USER_AGENT)
                    .header("Cache-Control", "no-cache")
                    .build();
            HttpResponse<InputStream> resp;
            try {
                resp = client.send(req, HttpResponse.BodyHandlers.ofInputStream());
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
                throw CliException.failure("Interrupted while fetching " + label, e);
            }
            int status = resp.statusCode();
            if (status == 301 || status == 302 || status == 303 || status == 307 || status == 308) {
                String loc = resp.headers().firstValue("Location").orElse(null);
                resp.body().close();
                if (loc == null || loc.isBlank()) {
                    throw CliException.failure("Redirect missing Location for " + label);
                }
                try {
                    currentUri = urlValidator.validate(PackUrlEncoder.resolveRedirectLocation(currentUri, loc).toASCIIString());
                } catch (IllegalArgumentException iae) {
                    throw CliException.failure("Redirect has invalid Location for " + label + ": " + iae.getMessage(), iae);
                }
                continue;
            }
            if (status < 200 || status >= 300) {
                resp.body().close();
                throw CliException.failure("HTTP " + status + " while fetching " + label + " from " + currentUri);
            }
            try (InputStream in = resp.body()) {
                ByteArrayOutputStream out = new ByteArrayOutputStream();
                byte[] buf = new byte[8192];
                long total = 0L;
                int n;
                while ((n = in.read(buf)) != -1) {
                    total += n;
                    if (total > maxBytes) {
                        throw CliException.failure(label + " exceeds max allowed bytes: " + maxBytes);
                    }
                    out.write(buf, 0, n);
                }
                return out.toByteArray();
            }
        }
        throw CliException.failure("Too many redirects while fetching " + label);
    }

    private static String deriveSigUrl(URI releaseUri) {
        String raw = releaseUri.toASCIIString();
        int q = raw.indexOf('?');
        return q >= 0 ? raw.substring(0, q) + ".sig" + raw.substring(q) : raw + ".sig";
    }

    public static String usage() {
        return """
                Usage: chiffon-updater-tools sync-server --dir <server-dir> --release-url <url> [--config <chiffon-updater.json>] [options]
                       chiffon-updater-tools sync-server --dir <server-dir> --release-url <url> --key-id <id> --public-key <b64-or-file> [options]

                Options:
                  --dir <server-dir>             Target dedicated server directory to synchronize
                  --release-url <url>            Remote HTTPS or local loopback HTTP release.json URL
                  --sig-url <url>                Override signature URL (default: <release-url>.sig)
                  --config <file.json>           Load trusted_keys, allowed_hosts, channel, and mirrors
                  --key-id / --public-key        Trusted Key A key_id + Base64/.pub path (repeatable)
                  --allowed-host <host>          Additional allowed hostname (repeatable)
                  --channel <name>               Expected release channel
                  --verify-url / --verify-public-key  Optional Key B handshake verification
                  --repair                       Bypass local size+mtime cache and re-verify all managed files
                  --dry-run                      Plan changes without modifying the target server directory
                  --confirm-key-change           Allow intentional TOFU key_id rotation

                Synchronizes a dedicated server directory strictly against the signed server_index.""";
    }
}
