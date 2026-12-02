package dev.chiffonupdater.core.crypto;

import java.io.IOException;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.HexFormat;
import java.util.Locale;
import java.util.Objects;

/**
 * Cryptographic hashing helpers (SHA-256 / SHA-512) and constant-time hex comparison.
 */
public final class HashUtil {
    private static final HexFormat HEX = HexFormat.of();
    private static final int BUFFER_SIZE = 8192;

    private HashUtil() {
    }

    public static String sha256Hex(byte[] data) {
        Objects.requireNonNull(data, "data");
        return digestHex("SHA-256", data);
    }

    public static String sha512Hex(byte[] data) {
        Objects.requireNonNull(data, "data");
        return digestHex("SHA-512", data);
    }

    public static String sha256Hex(Path path) throws IOException {
        return hashHex(HashAlgorithm.SHA256, path);
    }

    public static String sha512Hex(Path path) throws IOException {
        return hashHex(HashAlgorithm.SHA512, path);
    }

    public static String hashHex(HashAlgorithm algorithm, byte[] data) {
        Objects.requireNonNull(algorithm, "algorithm");
        Objects.requireNonNull(data, "data");
        return digestHex(algorithm.jcaName(), data);
    }

    public static String hashHex(HashAlgorithm algorithm, Path path) throws IOException {
        Objects.requireNonNull(algorithm, "algorithm");
        Objects.requireNonNull(path, "path");
        MessageDigest md = newDigest(algorithm);
        byte[] buffer = new byte[BUFFER_SIZE];
        try (InputStream in = Files.newInputStream(path)) {
            int read;
            while ((read = in.read(buffer)) != -1) {
                md.update(buffer, 0, read);
            }
        }
        return HEX.formatHex(md.digest());
    }

    public static MessageDigest newDigest(HashAlgorithm algorithm) {
        Objects.requireNonNull(algorithm, "algorithm");
        return newDigest(algorithm.jcaName());
    }

    public static String formatHex(byte[] digestBytes) {
        Objects.requireNonNull(digestBytes, "digestBytes");
        return HEX.formatHex(digestBytes);
    }

    public static boolean isValidSha256Hex(String value) {
        return isValidHex(value, 64);
    }

    public static boolean isValidSha512Hex(String value) {
        return isValidHex(value, 128);
    }

    public static boolean isValidHex(HashAlgorithm algorithm, String value) {
        Objects.requireNonNull(algorithm, "algorithm");
        return isValidHex(value, algorithm.hexLength());
    }

    public static String normalizeSha256Hex(String value) {
        return normalizeHex(HashAlgorithm.SHA256, value);
    }

    public static String normalizeHex(HashAlgorithm algorithm, String value) {
        Objects.requireNonNull(algorithm, "algorithm");
        if (!isValidHex(value, algorithm.hexLength())) {
            throw new IllegalArgumentException("Expected " + algorithm.hexLength() + "-character "
                    + algorithm.jcaName() + " hex string");
        }
        return value.toLowerCase(Locale.ROOT);
    }

    public static boolean constantTimeEqualsHex(String expectedHex, String actualHex) {
        if (expectedHex == null || actualHex == null) {
            return false;
        }
        byte[] a = expectedHex.toLowerCase(Locale.ROOT).getBytes(StandardCharsets.US_ASCII);
        byte[] b = actualHex.toLowerCase(Locale.ROOT).getBytes(StandardCharsets.US_ASCII);
        return MessageDigest.isEqual(a, b);
    }

    private static String digestHex(String algorithm, byte[] data) {
        MessageDigest md = newDigest(algorithm);
        return HEX.formatHex(md.digest(data));
    }

    private static MessageDigest newDigest(String algorithm) {
        try {
            return MessageDigest.getInstance(algorithm);
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException("JDK missing required digest algorithm: " + algorithm, e);
        }
    }

    private static boolean isValidHex(String value, int expectedLength) {
        if (value == null || value.length() != expectedLength) {
            return false;
        }
        for (int i = 0; i < value.length(); i++) {
            char ch = value.charAt(i);
            boolean hex = (ch >= '0' && ch <= '9')
                    || (ch >= 'a' && ch <= 'f')
                    || (ch >= 'A' && ch <= 'F');
            if (!hex) {
                return false;
            }
        }
        return true;
    }
}
