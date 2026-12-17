package dev.chiffonupdater.cli.cmd;

import dev.chiffonupdater.cli.CliArgs;
import dev.chiffonupdater.cli.CliException;
import dev.chiffonupdater.cli.util.GitRepoGuard;
import dev.chiffonupdater.cli.util.KeyFiles;
import dev.chiffonupdater.core.bootstrap.BootstrapException;
import dev.chiffonupdater.core.bootstrap.BootstrapManifest;
import dev.chiffonupdater.core.bootstrap.BootstrapManifestParser;
import dev.chiffonupdater.core.bootstrap.ChiffonUriResolver;
import dev.chiffonupdater.core.config.ConfigValidationException;
import dev.chiffonupdater.core.config.MirrorSpec;
import dev.chiffonupdater.core.config.UpdaterConfig;
import dev.chiffonupdater.core.config.UpdaterConfigLoader;
import dev.chiffonupdater.core.config.VerifyConfig;
import dev.chiffonupdater.core.crypto.Ed25519Keys;
import dev.chiffonupdater.core.crypto.Ed25519Signer;
import dev.chiffonupdater.core.crypto.Ed25519Verifier;
import dev.chiffonupdater.core.download.AtomicFileOps;
import dev.chiffonupdater.core.json.JsonWriter;
import dev.chiffonupdater.core.launcher.GameEndpoint;
import dev.chiffonupdater.core.security.HostPolicy;
import dev.chiffonupdater.core.security.SecurityPolicyException;

import java.io.IOException;
import java.io.PrintStream;
import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.util.ArrayList;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Optional;
import java.util.Set;

/**
 * {@code chiffon-updater-tools export-bootstrap} (alias {@code export-uri}):
 * generates and offline-signs {@code chiffon.json} + {@code chiffon.json.sig} using Key A,
 * validates all bootstrap security constraints, and prints a shareable {@code chiffon://...} URI.
 */
public final class ExportBootstrapCommand {
    private static final Set<String> VALUE_OPTIONS = Set.of(
            "--private-key",
            "--public-key",
            "--config",
            "--pack-name",
            "--key-id",
            "--release-url",
            "--allowed-host",
            "--mirror",
            "--verify-url",
            "--verify-public-key",
            "--launcher-descriptor-url",
            "--game-host",
            "--game-port",
            "--feature",
            "--host",
            "--path",
            "--out-dir",
            "--out"
    );
    private static final Set<String> BOOLEAN_FLAGS = Set.of(
            "--verify-required",
            "--allow-loopback-http"
    );

    private ExportBootstrapCommand() {
    }

    public static void execute(String[] rawArgs, PrintStream out) throws IOException {
        CliArgs args = CliArgs.parse(rawArgs, BOOLEAN_FLAGS);
        if (args.hasHelp()) {
            out.println(usage());
            return;
        }
        args.rejectUnknownOptions(VALUE_OPTIONS, BOOLEAN_FLAGS);

        boolean allowLoopbackHttp = args.hasFlag("--allow-loopback-http");

        Path privateKeyPath = args.getRequiredPath("--private-key").toAbsolutePath().normalize();
        GitRepoGuard.assertNotInsideGitRepository(privateKeyPath, "Key A private key");
        PrivateKey privateKey = KeyFiles.readPrivateKey(privateKeyPath);

        UpdaterConfig loadedConfig = null;
        Optional<Path> configOpt = args.getOptionalPath("--config");
        if (configOpt.isPresent()) {
            try {
                loadedConfig = allowLoopbackHttp
                        ? UpdaterConfigLoader.loadAllowingLoopbackHttp(configOpt.get())
                        : UpdaterConfigLoader.load(configOpt.get());
            } catch (ConfigValidationException e) {
                throw CliException.failure("Invalid --config file: " + e.getMessage(), e);
            }
        }

        PublicKey keyA = resolvePublicKey(args, privateKeyPath, loadedConfig);
        assertKeyPairMatches(privateKey, keyA);

        String packName = args.getOptional("--pack-name")
                .orElse(loadedConfig != null ? loadedConfig.packName() : null);
        if (packName == null || packName.isBlank()) {
            throw CliException.usage("Missing --pack-name <name> (or provide --config <chiffon-updater.json>)");
        }

        String releaseUrlRaw = args.getOptional("--release-url")
                .orElse(loadedConfig != null ? loadedConfig.releaseUrl().toASCIIString() : null);
        if (releaseUrlRaw == null || releaseUrlRaw.isBlank()) {
            throw CliException.usage("Missing --release-url <https://...> (or provide --config <chiffon-updater.json>)");
        }
        URI releaseUrl = parseUrl(releaseUrlRaw, "--release-url", allowLoopbackHttp);

        final UpdaterConfig effectiveLoadedConfig = loadedConfig;
        String keyId = args.getOptional("--key-id")
                .map(KeyFiles::validateKeyId)
                .orElseGet(() -> {
                    if (effectiveLoadedConfig != null) {
                        for (var tk : effectiveLoadedConfig.trustedKeys()) {
                            if (Ed25519Keys.samePublicKey(tk.publicKey(), keyA)) {
                                return tk.keyId();
                            }
                        }
                    }
                    return "bootstrap-" + Ed25519Keys.shortFingerprint(keyA).substring(0, 8);
                });

        List<MirrorSpec> mirrors = new ArrayList<>();
        List<String> cliMirrors = args.getAll("--mirror");
        if (!cliMirrors.isEmpty()) {
            for (int i = 0; i < cliMirrors.size(); i++) {
                URI mUri = parseUrl(cliMirrors.get(i), "--mirror", allowLoopbackHttp);
                String id = "mirror-" + (i + 1);
                String label = mUri.getHost() != null ? mUri.getHost() : id;
                mirrors.add(new MirrorSpec(id, label, mUri));
            }
        } else if (loadedConfig != null) {
            mirrors.addAll(loadedConfig.mirrorSpecs());
        }

        Set<String> allowedHosts = new LinkedHashSet<>();
        if (loadedConfig != null) {
            allowedHosts.addAll(loadedConfig.allowedHosts());
        }
        for (String h : args.getAll("--allowed-host")) {
            try {
                allowedHosts.add(HostPolicy.normalizeAndValidateHost(h));
            } catch (IllegalArgumentException e) {
                throw CliException.usage("Invalid --allowed-host '" + h + "': " + e.getMessage());
            }
        }
        if (releaseUrl.getHost() != null) {
            allowedHosts.add(HostPolicy.normalizeAndValidateHost(releaseUrl.getHost()));
        }
        for (MirrorSpec m : mirrors) {
            if (m.baseUrl().getHost() != null) {
                allowedHosts.add(HostPolicy.normalizeAndValidateHost(m.baseUrl().getHost()));
            }
        }

        VerifyConfig verifyCfg = resolveVerifyConfig(args, loadedConfig, allowLoopbackHttp);

        Optional<BootstrapManifest.LauncherPointer> launcherPointer = Optional.empty();
        if (args.getOptional("--launcher-descriptor-url").isPresent()) {
            URI descUrl = parseUrl(args.getOptional("--launcher-descriptor-url").get(), "--launcher-descriptor-url", allowLoopbackHttp);
            if (descUrl.getHost() != null) {
                allowedHosts.add(HostPolicy.normalizeAndValidateHost(descUrl.getHost()));
            }
            Optional<GameEndpoint> endpoint = Optional.empty();
            if (args.getOptional("--game-host").isPresent()) {
                int gamePort = GameEndpoint.DEFAULT_MINECRAFT_PORT;
                if (args.getOptional("--game-port").isPresent()) {
                    try {
                        gamePort = Integer.parseInt(args.getOptional("--game-port").get().trim());
                    } catch (NumberFormatException e) {
                        throw CliException.usage("Invalid integer for --game-port");
                    }
                }
                try {
                    endpoint = Optional.of(new GameEndpoint(args.getOptional("--game-host").get(), gamePort));
                } catch (IllegalArgumentException e) {
                    throw CliException.usage("Invalid game endpoint: " + e.getMessage());
                }
            }
            launcherPointer = Optional.of(new BootstrapManifest.LauncherPointer(
                    descUrl, endpoint, args.getAll("--feature")
            ));
        }

        BootstrapManifest draft = new BootstrapManifest(
                BootstrapManifest.CURRENT_SCHEMA_VERSION,
                packName.trim(),
                Optional.of(keyId),
                releaseUrl,
                mirrors,
                List.copyOf(allowedHosts),
                verifyCfg,
                Optional.empty(),
                false,
                false,
                launcherPointer
        );

        byte[] rawJsonBytes = JsonWriter.writePrettyBytes(draft.toJsonObject());
        // Strict validation via core BootstrapManifestParser (enforces HTTPS, allowed_hosts, verify_public_key != Key A)
        try {
            BootstrapManifestParser.parseAndValidate(rawJsonBytes, keyA, allowLoopbackHttp);
        } catch (BootstrapException e) {
            throw CliException.failure("Bootstrap manifest validation failed [" + e.errorCode() + "]: " + e.getMessage(), e);
        }

        String signatureBase64 = Ed25519Signer.signBase64(rawJsonBytes, privateKey);

        Path outFile = resolveOutputFile(args);
        Path sigFile = outFile.resolveSibling(outFile.getFileName().toString() + ".sig");
        AtomicFileOps.writeAtomically(outFile, rawJsonBytes);
        AtomicFileOps.writeAtomically(sigFile, (signatureBase64 + "\n").getBytes(StandardCharsets.UTF_8));

        String bootstrapHost = args.getOptional("--host")
                .orElse(releaseUrl.getHost());
        String bootstrapPath = args.getOptional("--path").orElse(null);
        String shareUri;
        try {
            shareUri = ChiffonUriResolver.buildUri(bootstrapHost, bootstrapPath, keyA);
        } catch (IllegalArgumentException | BootstrapException e) {
            throw CliException.failure("Failed to construct chiffon:// URI: " + e.getMessage(), e);
        }

        String fullFp = Ed25519Keys.fingerprint(keyA);
        String shortFp = Ed25519Keys.shortFingerprint(keyA);

        out.println("Exported and offline-signed Chiffon bootstrap manifest:");
        out.println("  pack_name        : " + draft.packName());
        out.println("  key_id           : " + keyId);
        out.println("  key_fingerprint16: " + shortFp);
        out.println("  key_fingerprint  : " + fullFp);
        out.println("  bootstrap_file   : " + outFile);
        out.println("  signature_file   : " + sigFile);
        out.println("  chiffon_uri      : " + shareUri);
    }

    private static PublicKey resolvePublicKey(CliArgs args, Path privateKeyPath, UpdaterConfig loadedConfig) throws IOException {
        Optional<String> pubOpt = args.getOptional("--public-key");
        if (pubOpt.isPresent()) {
            return KeyFiles.readPublicKeyOrBase64(pubOpt.get());
        }
        String privName = privateKeyPath.getFileName().toString();
        if (privName.endsWith(".priv")) {
            Path siblingPub = privateKeyPath.resolveSibling(privName.substring(0, privName.length() - 5) + ".pub");
            if (Files.isRegularFile(siblingPub)) {
                return KeyFiles.readPublicKeyOrBase64(siblingPub.toString());
            }
        }
        if (loadedConfig != null && loadedConfig.trustedKeys().size() == 1) {
            return loadedConfig.trustedKeys().get(0).publicKey();
        }
        throw CliException.usage("Missing --public-key <keyA.pub-or-base64> (sibling .pub not found)");
    }

    private static void assertKeyPairMatches(PrivateKey privateKey, PublicKey publicKey) {
        byte[] probe = "chiffon-bootstrap-keypair-check".getBytes(StandardCharsets.UTF_8);
        String sig = Ed25519Signer.signBase64(probe, privateKey);
        if (!Ed25519Verifier.verifyBase64(probe, sig, publicKey)) {
            throw CliException.failure("Provided --private-key and Key A --public-key do not form a matching Ed25519 key pair");
        }
    }

    private static URI parseUrl(String raw, String option, boolean allowLoopbackHttp) {
        try {
            if (allowLoopbackHttp && raw.regionMatches(true, 0, "http://", 0, 7)) {
                String normalized = normalizeIpv6LoopbackHttp(raw);
                URI equiv = HostPolicy.validateHttpsUrl("https://" + normalized.substring(7));
                String host = equiv.getHost();
                if (!"127.0.0.1".equalsIgnoreCase(host) && !"localhost".equalsIgnoreCase(host)) {
                    throw CliException.failure(option + " must use https:// for non-loopback hosts");
                }
                return URI.create(normalized);
            }
            return HostPolicy.validateHttpsUrl(raw);
        } catch (SecurityPolicyException e) {
            throw CliException.failure("Invalid " + option + ": " + e.getMessage(), e);
        }
    }

    /**
     * Core HostPolicy deliberately accepts only {@code 127.0.0.1} and {@code localhost} as loopback
     * hosts, while the CLI contract also accepts the IPv6 loopback literal {@code [::1]}. Normalize
     * that literal to {@code localhost} before handing it to the shared validator so the explicit
     * {@code --allow-loopback-http} path remains usable without weakening non-loopback HTTP checks.
     */
    private static String normalizeIpv6LoopbackHttp(String raw) {
        URI uri;
        try {
            uri = URI.create(raw);
        } catch (IllegalArgumentException e) {
            return raw;
        }
        if (uri.getRawUserInfo() != null) {
            return raw;
        }
        String host = uri.getHost();
        if (!"[::1]".equals(host) && !"::1".equals(host)) {
            return raw;
        }
        StringBuilder normalized = new StringBuilder("http://localhost");
        if (uri.getPort() != -1) {
            normalized.append(':').append(uri.getPort());
        }
        if (uri.getRawPath() != null) {
            normalized.append(uri.getRawPath());
        }
        if (uri.getRawQuery() != null) {
            normalized.append('?').append(uri.getRawQuery());
        }
        if (uri.getRawFragment() != null) {
            normalized.append('#').append(uri.getRawFragment());
        }
        return normalized.toString();
    }

    private static VerifyConfig resolveVerifyConfig(
            CliArgs args,
            UpdaterConfig loadedConfig,
            boolean allowLoopbackHttp
    ) throws IOException {
        Optional<String> urlOpt = args.getOptional("--verify-url");
        Optional<String> keyOpt = args.getOptional("--verify-public-key");
        boolean flagRequired = args.hasFlag("--verify-required");

        if (urlOpt.isPresent() || keyOpt.isPresent()) {
            if (urlOpt.isEmpty() || keyOpt.isEmpty()) {
                throw CliException.usage("--verify-url and --verify-public-key must be provided together");
            }
            URI vUri = parseUrl(urlOpt.get(), "--verify-url", allowLoopbackHttp);
            PublicKey vKey = KeyFiles.readPublicKeyOrBase64(keyOpt.get());
            return VerifyConfig.of(vUri, vKey, flagRequired);
        }
        if (loadedConfig != null && loadedConfig.verify().isConfigured()) {
            VerifyConfig base = loadedConfig.verify();
            return VerifyConfig.of(
                    base.verifyUrl().orElseThrow(),
                    base.verifyPublicKey().orElseThrow(),
                    flagRequired || base.verifyRequired()
            );
        }
        if (flagRequired) {
            throw CliException.usage("--verify-required requires both --verify-url and --verify-public-key");
        }
        return VerifyConfig.DISABLED;
    }

    private static Path resolveOutputFile(CliArgs args) {
        Optional<Path> outOpt = args.getOptionalPath("--out");
        Optional<Path> outDirOpt = args.getOptionalPath("--out-dir");
        if (outOpt.isPresent() && outDirOpt.isPresent()) {
            throw CliException.usage("Specify either --out <file> or --out-dir <dir>, not both");
        }
        if (outOpt.isPresent()) {
            return outOpt.get().toAbsolutePath().normalize();
        }
        if (outDirOpt.isPresent()) {
            return outDirOpt.get().toAbsolutePath().normalize().resolve("chiffon.json");
        }
        throw CliException.usage("Missing output destination: specify --out-dir <dir> or --out <chiffon.json>");
    }

    public static String usage() {
        return """
                Usage: chiffon-updater-tools export-bootstrap --private-key <keyA.priv> --out-dir <dir> [options]

                Generates and offline-signs chiffon.json + chiffon.json.sig with Key A and prints a shareable chiffon:// URI.
                Refuses any private key located inside a Git repository.

                Options:
                  --private-key <keyA.priv>      Offline Key A Ed25519 private key file (required)
                  --public-key <b64-or-pubfile>  Key A public key (auto-detected from sibling .pub if omitted)
                  --config <chiffon-updater.json> Populate metadata from an existing client config file
                  --pack-name <name>             Modpack display name
                  --key-id <id>                  Trusted Key A key_id
                  --release-url <https://...>    Signed release.json HTTPS URL
                  --allowed-host <host>          Allowed host entry (repeatable)
                  --mirror <https://...>         Mirror base URL (repeatable; must match allowed_hosts)
                  --verify-url <https://...>     Optional handshake server URL
                  --verify-public-key <b64|file> Optional Key B public key (must differ from Key A)
                  --verify-required              Mark handshake verification as required
                  --allow-loopback-http          Allow http://127.0.0.1, localhost, or [::1] for local testing
                  --host <domain>                Bootstrap host used in printed chiffon:// URI (defaults to release_url host)
                  --path </path/chiffon.json>    Optional explicit JSON path in chiffon:// URI (defaults to /.well-known/chiffon.json)
                  --out-dir <dir>                Output directory for chiffon.json & chiffon.json.sig
                  --out <file>                   Exact output file path (signature written to <file>.sig)""";
    }
}
