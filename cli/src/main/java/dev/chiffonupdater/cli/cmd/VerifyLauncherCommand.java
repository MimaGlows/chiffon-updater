package dev.chiffonupdater.cli.cmd;

import dev.chiffonupdater.cli.CliArgs;
import dev.chiffonupdater.cli.CliException;
import dev.chiffonupdater.cli.util.KeyFiles;
import dev.chiffonupdater.core.crypto.TrustedKey;
import dev.chiffonupdater.core.crypto.TrustedKeyRing;
import dev.chiffonupdater.core.download.UrlValidator;
import dev.chiffonupdater.core.launcher.LauncherManifest;
import dev.chiffonupdater.core.launcher.VerifiedLauncherManifest;
import dev.chiffonupdater.core.manifest.SignatureChainException;
import dev.chiffonupdater.core.manifest.SignatureChainVerifier;
import dev.chiffonupdater.core.security.HostPolicy;
import dev.chiffonupdater.core.security.SignedHttpOrigin;

import java.io.IOException;
import java.io.PrintStream;
import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.Path;
import java.security.PublicKey;
import java.util.ArrayList;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Set;

/**
 * {@code chiffon-updater-tools verify-launcher}: offline Key A raw-byte Ed25519 signature and
 * URL/schema verification for L0 {@code chiffon-launcher.json} + {@code chiffon-launcher.json.sig}.
 */
public final class VerifyLauncherCommand {
    private static final Set<String> VALUE_OPTIONS = Set.of(
            "--file",
            "--launcher",
            "--sig",
            "--key-id",
            "--public-key",
            "--allowed-host",
            "--allow-signed-http-origin"
    );

    private VerifyLauncherCommand() {
    }

    public static void execute(String[] rawArgs, PrintStream out) throws IOException {
        CliArgs args = CliArgs.parse(rawArgs, Set.of());
        if (args.hasHelp()) {
            out.println(usage());
            return;
        }
        args.rejectUnknownOptions(VALUE_OPTIONS, Set.of());

        Path filePath = args.getOptionalPath("--file")
                .or(() -> args.getOptionalPath("--launcher"))
                .orElseThrow(() -> CliException.usage("Missing required option: --file (or --launcher)"))
                .toAbsolutePath().normalize();
        Path sigPath = args.getOptionalPath("--sig")
                .map(p -> p.toAbsolutePath().normalize())
                .orElseGet(() -> filePath.resolveSibling(filePath.getFileName().toString() + ".sig"));

        if (!Files.isRegularFile(filePath, LinkOption.NOFOLLOW_LINKS)) {
            throw CliException.failure("chiffon-launcher.json does not exist: " + filePath);
        }
        if (!Files.isRegularFile(sigPath, LinkOption.NOFOLLOW_LINKS)) {
            throw CliException.failure("Signature file does not exist: " + sigPath);
        }

        String keyId = KeyFiles.validateKeyId(args.getRequired("--key-id"));
        PublicKey pubKey = KeyFiles.readPublicKeyOrBase64(args.getRequired("--public-key"));

        SignedHttpOrigin signedHttpOrigin = null;
        if (args.getOptional("--allow-signed-http-origin").isPresent()) {
            String rawOrigin = args.getOptional("--allow-signed-http-origin").get().trim();
            try {
                signedHttpOrigin = SignedHttpOrigin.fromHttpUri(URI.create(rawOrigin));
            } catch (IllegalArgumentException e) {
                throw CliException.usage("Invalid --allow-signed-http-origin: " + e.getMessage());
            }
        }

        Set<String> allowedHosts = new LinkedHashSet<>();
        for (String h : args.getAll("--allowed-host")) {
            try {
                allowedHosts.add(HostPolicy.normalizeAndValidateHost(h));
            } catch (IllegalArgumentException e) {
                throw CliException.usage("Invalid --allowed-host '" + h + "': " + e.getMessage());
            }
        }
        if (signedHttpOrigin != null) {
            allowedHosts.add(signedHttpOrigin.host());
        }

        UrlValidator urlValidator;
        if (!allowedHosts.isEmpty()) {
            HostPolicy hp = new HostPolicy(new ArrayList<>(allowedHosts));
            urlValidator = signedHttpOrigin != null
                    ? UrlValidator.fromHostPolicyWithSignedHttp(hp, signedHttpOrigin, true, dev.chiffonupdater.core.bootstrap.SsrfGuard.SYSTEM_DNS)
                    : UrlValidator.fromHostPolicy(hp, true, dev.chiffonupdater.core.bootstrap.SsrfGuard.SYSTEM_DNS);
        } else {
            final SignedHttpOrigin finalOrigin = signedHttpOrigin;
            urlValidator = rawUrl -> HostPolicy.validateHttpOrHttpsUrl(rawUrl, finalOrigin);
        }

        byte[] rawBytes = Files.readAllBytes(filePath);
        String sigBase64 = Files.readString(sigPath, StandardCharsets.UTF_8).trim();

        VerifiedLauncherManifest verified;
        try {
            TrustedKeyRing ring = new TrustedKeyRing(List.of(TrustedKey.of(keyId, pubKey)));
            verified = new SignatureChainVerifier().verifyLauncherManifest(rawBytes, sigBase64, ring, urlValidator);
        } catch (SignatureChainException e) {
            throw CliException.failure("Launcher manifest verification FAILED [" + e.getErrorCode() + "]: " + e.getMessage(), e);
        }

        LauncherManifest m = verified.manifest();
        out.println("Launcher Manifest Verification PASSED:");
        out.println("  file             : " + filePath);
        out.println("  server_id        : " + m.serverId());
        out.println("  display_name     : " + m.displayName());
        out.println("  key_id           : " + verified.signingKey().keyId());
        out.println("  key_fingerprint16: " + verified.signingKey().shortFingerprint());
        out.println("  payload_sha256_16: " + verified.payloadSha256().substring(0, 16));
        out.println("  profiles         : " + m.profiles().size());
        out.println("  banners          : " + m.banners().size());
        out.println("  links            : " + m.links().size());
        m.statusUrl().ifPresent(u -> out.println("  status_url       : " + u));
    }

    public static String usage() {
        return """
                Usage: chiffon-updater-tools verify-launcher --file <chiffon-launcher.json> --key-id <id> --public-key <b64|file> [options]

                Options:
                  --file <path>                         Path to chiffon-launcher.json
                  --sig <path>                          Signature path (default: <file>.sig)
                  --key-id <id>                         Trusted Key A key_id
                  --public-key <b64|file>               Key A Ed25519 public key (Base64 or .pub file)
                  --allowed-host <host>                 Optional allowed host allowlist (repeatable)
                  --allow-signed-http-origin <http://>  Optional bound signed-HTTP primary origin

                Verifies exact raw-byte Ed25519 signature and L0 schema/URL rules offline.""";
    }
}
