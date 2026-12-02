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

        Path releasePath = args.getRequiredPath("--release").toAbsolutePath().normalize();
        Path privateKeyPath = args.getRequiredPath("--private-key").toAbsolutePath().normalize();
        Path sigOutPath = args.getOptionalPath("--out")
                .map(p -> p.toAbsolutePath().normalize())
                .orElseGet(() -> releasePath.resolveSibling(releasePath.getFileName().toString() + ".sig"));

        // §3.3: Refuse private key inside any Git repository
        GitRepoGuard.assertNotInsideGitRepository(privateKeyPath, "Key A private key");

        if (!Files.isRegularFile(releasePath, LinkOption.NOFOLLOW_LINKS)) {
            throw CliException.failure("release.json does not exist or is not a regular file: " + releasePath);
        }

        // §3.2 / A33: Read raw bytes directly — NEVER re-serialize or format release.json!
        byte[] rawReleaseBytes = Files.readAllBytes(releasePath);
        if (rawReleaseBytes.length == 0) {
            throw CliException.failure("release.json is empty: " + releasePath);
        }

        // Read-only structural check + key_id extraction (rawReleaseBytes is never modified)
        String keyId;
        try {
            JsonValue.JsonObject parsed = StrictJsonParser.parseObject(rawReleaseBytes);
            JsonValue keyIdVal = parsed.get("key_id");
            if (!(keyIdVal instanceof JsonValue.JsonString keyIdStr) || keyIdStr.value().isBlank()) {
                throw CliException.failure("release.json is missing required string field 'key_id'");
            }
            keyId = keyIdStr.value();
        } catch (JsonParseException e) {
            throw CliException.failure("release.json is not valid JSON: " + e.getMessage(), e);
        }

        PrivateKey privateKey = KeyFiles.readPrivateKey(privateKeyPath);
        String signatureBase64 = Ed25519Signer.signBase64(rawReleaseBytes, privateKey);
        String releaseSha256 = HashUtil.sha256Hex(rawReleaseBytes);

        AtomicFileOps.writeAtomically(sigOutPath, (signatureBase64 + "\n").getBytes(StandardCharsets.UTF_8));

        out.println("Signed release.json raw bytes with Ed25519 (Key A):");
        out.println("  release_file     : " + releasePath);
        out.println("  signature_file   : " + sigOutPath);
        out.println("  key_id           : " + keyId);
        out.println("  release_sha256_16: " + releaseSha256.substring(0, 16));
        out.println("  release_sha256   : " + releaseSha256);
        out.println("  signed_bytes     : " + rawReleaseBytes.length);
    }

    public static String usage() {
        return """
                Usage: chiffon-updater-tools sign --release <release.json> --private-key <key.priv> [--out <release.json.sig>]

                Signs the exact raw bytes of release.json with Key A (never reformats JSON).
                Refuses any private key path located inside a Git repository.""";
    }
}
