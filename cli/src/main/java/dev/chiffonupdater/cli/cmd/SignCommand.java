package dev.chiffonupdater.cli.cmd;

import dev.chiffonupdater.cli.CliArgs;
import dev.chiffonupdater.cli.CliException;
import dev.chiffonupdater.cli.util.GitRepoGuard;
import dev.chiffonupdater.cli.util.KeyFiles;
import dev.chiffonupdater.core.crypto.Ed25519Signer;
import dev.chiffonupdater.core.crypto.HashUtil;
import dev.chiffonupdater.core.download.AtomicFileOps;
import dev.chiffonupdater.core.json.JsonParseException;
import dev.chiffonupdater.core.json.JsonValue;
import dev.chiffonupdater.core.json.StrictJsonParser;

import java.io.IOException;
import java.io.PrintStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.Path;
import java.security.PrivateKey;
import java.util.Set;

/**
 * {@code chiffon-updater-cli sign}: signs the exact untouched raw bytes of {@code release.json}
 * with Key A (Ed25519) to produce {@code release.json.sig} (§3.2, §3.3, FR-3.3, A33).
 *
 * <p>NEVER re-serializes or reformats {@code release.json}, and refuses any private key located inside a Git repository.
 */
public final class SignCommand {
    private static final Set<String> VALUE_OPTIONS = Set.of(
            "--release",
            "--launcher",
            "--private-key",
            "--out"
    );

    private SignCommand() {
    }

    public static void execute(String[] rawArgs, PrintStream out) throws IOException {
        CliArgs args = CliArgs.parse(rawArgs, Set.of());
        if (args.hasHelp()) {
            out.println(usage());
            return;
        }
        args.rejectUnknownOptions(VALUE_OPTIONS, Set.of());

        java.util.Optional<Path> releaseOpt = args.getOptionalPath("--release");
        java.util.Optional<Path> launcherOpt = args.getOptionalPath("--launcher");
        if (releaseOpt.isPresent() == launcherOpt.isPresent()) {
            throw CliException.usage("Specify exactly one of --release <release.json> or --launcher <chiffon-launcher.json>");
        }
        boolean isLauncher = launcherOpt.isPresent();
        String docLabel = isLauncher ? "chiffon-launcher.json" : "release.json";
        Path targetPath = (isLauncher ? launcherOpt.get() : releaseOpt.get()).toAbsolutePath().normalize();
        Path privateKeyPath = args.getRequiredPath("--private-key").toAbsolutePath().normalize();
        Path sigOutPath = args.getOptionalPath("--out")
                .map(p -> p.toAbsolutePath().normalize())
                .orElseGet(() -> targetPath.resolveSibling(targetPath.getFileName().toString() + ".sig"));

        // §3.3: Refuse private key inside any Git repository
        GitRepoGuard.assertNotInsideGitRepository(privateKeyPath, "Key A private key");

        if (!Files.isRegularFile(targetPath, LinkOption.NOFOLLOW_LINKS)) {
            throw CliException.failure(docLabel + " does not exist or is not a regular file: " + targetPath);
        }

        // §3.2 / A33: Read raw bytes directly — NEVER re-serialize or format the signed JSON!
        byte[] rawBytes = Files.readAllBytes(targetPath);
        if (rawBytes.length == 0) {
            throw CliException.failure(docLabel + " is empty: " + targetPath);
        }

        // Read-only structural check + key_id extraction (rawBytes is never modified)
        String keyId;
        try {
            JsonValue.JsonObject parsed = StrictJsonParser.parseObject(rawBytes);
            JsonValue keyIdVal = parsed.get("key_id");
            if (!(keyIdVal instanceof JsonValue.JsonString keyIdStr) || keyIdStr.value().isBlank()) {
                throw CliException.failure(docLabel + " is missing required string field 'key_id'");
            }
            keyId = keyIdStr.value();
        } catch (JsonParseException e) {
            throw CliException.failure(docLabel + " is not valid JSON: " + e.getMessage(), e);
        }

        PrivateKey privateKey = KeyFiles.readPrivateKey(privateKeyPath);
        String signatureBase64 = Ed25519Signer.signBase64(rawBytes, privateKey);
        String sha256 = HashUtil.sha256Hex(rawBytes);

        AtomicFileOps.writeAtomically(sigOutPath, (signatureBase64 + "\n").getBytes(StandardCharsets.UTF_8));

        out.println("Signed " + docLabel + " raw bytes with Ed25519 (Key A):");
        out.println("  signed_file      : " + targetPath);
        out.println("  signature_file   : " + sigOutPath);
        out.println("  key_id           : " + keyId);
        out.println("  payload_sha256_16: " + sha256.substring(0, 16));
        out.println("  payload_sha256   : " + sha256);
        out.println("  signed_bytes     : " + rawBytes.length);
    }

    public static String usage() {
        return """
                Usage: chiffon-updater-tools sign --release <release.json> --private-key <key.priv> [--out <release.json.sig>]
                       chiffon-updater-tools sign --launcher <chiffon-launcher.json> --private-key <key.priv> [--out <chiffon-launcher.json.sig>]

                Signs the exact raw bytes of release.json or chiffon-launcher.json with Key A (never reformats JSON).
                Refuses any private key path located inside a Git repository.""";
    }
}
