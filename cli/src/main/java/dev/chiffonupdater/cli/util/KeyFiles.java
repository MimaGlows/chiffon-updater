package dev.chiffonupdater.cli.util;

import dev.chiffonupdater.cli.CliException;
import dev.chiffonupdater.core.crypto.Ed25519Keys;
import dev.chiffonupdater.core.download.AtomicFileOps;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.Path;
import java.nio.file.attribute.PosixFilePermissions;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.util.Objects;
import java.util.regex.Pattern;

/**
 * Helpers for reading, writing, and validating Ed25519 Key A files ({@code *.priv} / {@code *.pub}).
 */
public final class KeyFiles {
    private static final Pattern KEY_ID_PATTERN = Pattern.compile("^[A-Za-z0-9._-]{1,64}$");

    private KeyFiles() {
    }

    public static String validateKeyId(String keyId) {
        if (keyId == null || !KEY_ID_PATTERN.matcher(keyId).matches()) {
            throw CliException.usage("Invalid --key-id '" + keyId + "': must match [A-Za-z0-9._-]{1,64}");
        }
        return keyId;
    }

    public static void writePrivateKey(Path path, PrivateKey privateKey, boolean force) throws IOException {
        Objects.requireNonNull(path, "path");
        Objects.requireNonNull(privateKey, "privateKey");
        checkOverwrite(path, force, "private key");
        String encoded = Ed25519Keys.encodePrivateKeyBase64(privateKey) + "\n";
        AtomicFileOps.writeAtomically(path, encoded.getBytes(StandardCharsets.UTF_8));
        setPosixOwnerOnly600(path);
    }

    public static void writePublicKey(Path path, PublicKey publicKey, boolean force) throws IOException {
        Objects.requireNonNull(path, "path");
        Objects.requireNonNull(publicKey, "publicKey");
        checkOverwrite(path, force, "public key");
        String encoded = Ed25519Keys.encodePublicKeyBase64(publicKey) + "\n";
        AtomicFileOps.writeAtomically(path, encoded.getBytes(StandardCharsets.UTF_8));
    }

    public static PrivateKey readPrivateKey(Path path) throws IOException {
        Objects.requireNonNull(path, "path");
        if (!Files.isRegularFile(path, LinkOption.NOFOLLOW_LINKS)) {
            throw CliException.failure("Private key file does not exist or is not a regular file: " + path);
        }
        String raw = Files.readString(path, StandardCharsets.UTF_8).trim();
        try {
            return Ed25519Keys.decodePrivateKeyBase64(raw);
        } catch (IllegalArgumentException e) {
            throw CliException.failure("Invalid Ed25519 private key in " + path + ": " + e.getMessage(), e);
        }
    }

    /**
     * Resolves either a Base64-encoded Ed25519 public key string or a path to a {@code .pub} file.
     */
    public static PublicKey readPublicKeyOrBase64(String base64OrFilePath) throws IOException {
        if (base64OrFilePath == null || base64OrFilePath.isBlank()) {
            throw CliException.usage("Public key must not be blank");
        }
        String trimmed = base64OrFilePath.trim();
        String content = trimmed;
        boolean loadedFromFile = false;
        try {
            Path maybePath = Path.of(trimmed);
            if (Files.isRegularFile(maybePath)) {
                content = Files.readString(maybePath, StandardCharsets.UTF_8).trim();
                loadedFromFile = true;
            }
        } catch (Exception ignored) {
            // Treat as literal Base64 if not a valid path
        }
        if (!loadedFromFile && looksLikeFilePath(trimmed)) {
            throw CliException.failure("Public key file does not exist or is not a regular file: " + trimmed);
        }
        try {
            return Ed25519Keys.decodePublicKeyBase64(content);
        } catch (IllegalArgumentException e) {
            throw CliException.failure("Invalid Ed25519 public key '" + base64OrFilePath + "': " + e.getMessage(), e);
        }
    }

    private static boolean looksLikeFilePath(String value) {
        String lower = value.toLowerCase(java.util.Locale.ROOT);
        if (value.contains("\\") || value.contains(":")
                || lower.endsWith(".pub") || lower.endsWith(".pem")
                || lower.endsWith(".key") || lower.endsWith(".txt")) {
            return true;
        }
        // Standard Base64 Ed25519 X.509 public key is 60 chars and contains only [A-Za-z0-9+/=].
        // A path with '/' and a dot extension (e.g. "keys/foo.pub" or "./key") is clearly a path, not Base64.
        return value.startsWith("./") || value.startsWith("../") || value.startsWith("/");
    }

    private static void checkOverwrite(Path path, boolean force, String label) {
        if (!force && Files.exists(path, LinkOption.NOFOLLOW_LINKS)) {
            throw CliException.failure("Refusing to overwrite existing " + label + " file: "
                    + path.toAbsolutePath().normalize() + " (pass --force to overwrite)");
        }
    }

    private static void setPosixOwnerOnly600(Path path) {
        try {
            if (Files.getFileStore(path).supportsFileAttributeView("posix")) {
                Files.setPosixFilePermissions(path, PosixFilePermissions.fromString("rw-------"));
            }
        } catch (IOException | UnsupportedOperationException ignored) {
            // Non-POSIX filesystem (e.g. Windows NTFS)
        }
    }
}
