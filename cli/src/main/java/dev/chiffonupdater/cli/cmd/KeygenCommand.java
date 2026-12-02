package dev.chiffonupdater.cli.cmd;

import dev.chiffonupdater.cli.CliArgs;
import dev.chiffonupdater.cli.CliException;
import dev.chiffonupdater.cli.util.GitRepoGuard;
import dev.chiffonupdater.cli.util.KeyFiles;
import dev.chiffonupdater.core.crypto.Ed25519Keys;

import java.io.IOException;
import java.io.PrintStream;
import java.nio.file.Path;
import java.security.KeyPair;
import java.util.Optional;
import java.util.Set;

/**
 * {@code chiffon-updater-cli keygen}: generates an offline Ed25519 release signing key pair (Key A)
 * using Java 21 native cryptography (§2.1, §3.3).
 *
 * <p>Strictly refuses to write keys anywhere inside a Git repository.
 */
public final class KeygenCommand {
    private static final Set<String> VALUE_OPTIONS = Set.of(
            "--key-id",
            "--out-dir",
            "--private-out",
            "--public-out"
    );
    private static final Set<String> BOOLEAN_FLAGS = Set.of("--force");

    private KeygenCommand() {
    }

    public static void execute(String[] rawArgs, PrintStream out) throws IOException {
        CliArgs args = CliArgs.parse(rawArgs, BOOLEAN_FLAGS);
        if (args.hasHelp()) {
            out.println(usage());
            return;
        }
        args.rejectUnknownOptions(VALUE_OPTIONS, BOOLEAN_FLAGS);

        String keyId = KeyFiles.validateKeyId(args.getRequired("--key-id"));
        Optional<Path> outDirOpt = args.getOptionalPath("--out-dir");
        Optional<Path> privateOutOpt = args.getOptionalPath("--private-out");
        Optional<Path> publicOutOpt = args.getOptionalPath("--public-out");
        boolean force = args.hasFlag("--force");

        if (outDirOpt.isEmpty() && (privateOutOpt.isEmpty() || publicOutOpt.isEmpty())) {
            throw CliException.usage("Specify --out-dir <dir> (or both --private-out <file> and --public-out <file>)");
        }

        Path privateOut = privateOutOpt
                .orElseGet(() -> outDirOpt.orElseThrow().resolve(keyId + ".priv"))
                .toAbsolutePath()
                .normalize();
        Path publicOut = publicOutOpt
                .orElseGet(() -> outDirOpt.orElseThrow().resolve(keyId + ".pub"))
                .toAbsolutePath()
                .normalize();

        // §3.3: Refuse BEFORE creating any directory or writing any file if target is inside any Git repo
        if (outDirOpt.isPresent()) {
            GitRepoGuard.assertNotInsideGitRepository(outDirOpt.get(), "Key A output directory");
        }
        GitRepoGuard.assertNotInsideGitRepository(privateOut, "Key A private key output");
        GitRepoGuard.assertNotInsideGitRepository(publicOut, "Key A public key output");

        KeyPair pair = Ed25519Keys.generateKeyPair();
        KeyFiles.writePrivateKey(privateOut, pair.getPrivate(), force);
        KeyFiles.writePublicKey(publicOut, pair.getPublic(), force);

        String pubBase64 = Ed25519Keys.encodePublicKeyBase64(pair.getPublic());
        String fullFp = Ed25519Keys.fingerprint(pair.getPublic());
        String shortFp = Ed25519Keys.shortFingerprint(pair.getPublic());

        out.println("Generated Ed25519 release signing key pair (Key A):");
        out.println("  key_id            : " + keyId);
        out.println("  public_key        : " + pubBase64);
        out.println("  fingerprint_16    : " + shortFp);
        out.println("  fingerprint_sha256: " + fullFp);
        out.println("  private_key_file  : " + privateOut);
        out.println("  public_key_file   : " + publicOut);
        out.println();
        out.println("trusted_keys entry for config/chiffon-updater.json:");
        out.println("  { \"key_id\": \"" + keyId + "\", \"public_key\": \"" + pubBase64 + "\" }");
    }

    public static String usage() {
        return """
                Usage: chiffon-updater-tools keygen --key-id <id> --out-dir <dir> [--force]
                       chiffon-updater-tools keygen --key-id <id> --private-out <file.priv> --public-out <file.pub> [--force]

                Generates an offline Ed25519 release signing key pair (Key A).
                Refuses to write inside any Git repository directory.""";
    }
}
