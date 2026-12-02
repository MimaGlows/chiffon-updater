package dev.chiffonupdater.server.security;

import dev.chiffonupdater.core.json.JsonValue;

import javax.crypto.SecretKeyFactory;
import javax.crypto.spec.PBEKeySpec;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.security.SecureRandom;
import java.util.Arrays;
import java.util.Base64;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.Objects;

/**
 * Salted one-way hash storage and constant-time verification for admin tokens and download passcodes.
 * Plaintext secrets are never written to disk.
 */
public record SaltedSecretHash(
        String algorithm,
        int iterations,
        String saltBase64,
        String hashBase64
) {
    public static final String ALG_SHA256 = "sha256";
    public static final String ALG_PBKDF2_SHA256 = "pbkdf2-sha256";
    public static final int DEFAULT_PBKDF2_ITERATIONS = 600_000;
    private static final int PBKDF2_KEY_BITS = 256;
    private static final SecureRandom RANDOM = new SecureRandom();

    public SaltedSecretHash {
        Objects.requireNonNull(algorithm, "algorithm");
        Objects.requireNonNull(saltBase64, "saltBase64");
        Objects.requireNonNull(hashBase64, "hashBase64");
        if (!ALG_SHA256.equals(algorithm) && !ALG_PBKDF2_SHA256.equals(algorithm)) {
            throw new IllegalArgumentException("Unsupported salted hash algorithm: " + algorithm);
        }
        if (ALG_PBKDF2_SHA256.equals(algorithm) && iterations < 10_000) {
            throw new IllegalArgumentException("PBKDF2 iterations must be >= 10000, got " + iterations);
        }
    }

    /**
     * Generates a cryptographically strong 32-byte URL-safe random admin token.
     */
    public static String generateRandomToken() {
        byte[] raw = new byte[32];
        RANDOM.nextBytes(raw);
        return Base64.getUrlEncoder().withoutPadding().encodeToString(raw);
    }

    /**
     * Computes a salted SHA-256 hash suitable for high-entropy random tokens (admin token).
     */
    public static SaltedSecretHash hashHighEntropyToken(String token) {
        Objects.requireNonNull(token, "token");
        if (token.isEmpty()) {
            throw new IllegalArgumentException("Token must not be empty");
        }
        byte[] salt = new byte[32];
        RANDOM.nextBytes(salt);
        byte[] digest = computeSaltedSha256(salt, token);
        return new SaltedSecretHash(
                ALG_SHA256,
                1,
                Base64.getEncoder().encodeToString(salt),
                Base64.getEncoder().encodeToString(digest)
        );
    }

    /**
     * Computes a salted PBKDF2-HMAC-SHA256 hash suitable for human-entered passcodes.
     */
    public static SaltedSecretHash hashPasscode(String passcode) {
        return hashPasscode(passcode, DEFAULT_PBKDF2_ITERATIONS);
    }

    public static SaltedSecretHash hashPasscode(String passcode, int iterations) {
        Objects.requireNonNull(passcode, "passcode");
        if (passcode.isEmpty()) {
            throw new IllegalArgumentException("Passcode must not be empty");
        }
        byte[] salt = new byte[16];
        RANDOM.nextBytes(salt);
        byte[] derived = computePbkdf2(salt, passcode, iterations);
        return new SaltedSecretHash(
                ALG_PBKDF2_SHA256,
                iterations,
                Base64.getEncoder().encodeToString(salt),
                Base64.getEncoder().encodeToString(derived)
        );
    }

    /**
     * Constant-time verification of {@code candidate} against this salted hash.
     */
    public boolean verify(String candidate) {
        if (candidate == null || candidate.isEmpty()) {
            return false;
        }
        byte[] salt;
        byte[] expected;
        try {
            salt = Base64.getDecoder().decode(saltBase64);
            expected = Base64.getDecoder().decode(hashBase64);
        } catch (IllegalArgumentException e) {
            return false;
        }
        byte[] actual = switch (algorithm) {
            case ALG_SHA256 -> computeSaltedSha256(salt, candidate);
            case ALG_PBKDF2_SHA256 -> computePbkdf2(salt, candidate, iterations);
            default -> throw new IllegalStateException("Unsupported algorithm: " + algorithm);
        };
        return MessageDigest.isEqual(expected, actual);
    }

    public JsonValue.JsonObject toJson() {
        Map<String, JsonValue> obj = new LinkedHashMap<>();
        obj.put("algorithm", new JsonValue.JsonString(algorithm));
        obj.put("iterations", JsonValue.JsonNumber.of(iterations));
        obj.put("salt_b64", new JsonValue.JsonString(saltBase64));
        obj.put("hash_b64", new JsonValue.JsonString(hashBase64));
        return new JsonValue.JsonObject(obj);
    }

    public static SaltedSecretHash fromJson(JsonValue.JsonObject obj) {
        Objects.requireNonNull(obj, "obj");
        String alg = requireString(obj, "algorithm");
        int iter = 1;
        JsonValue iterVal = obj.get("iterations");
        if (iterVal instanceof JsonValue.JsonNumber num && num.isInteger()) {
            iter = num.asIntExact();
        }
        String salt = requireString(obj, "salt_b64");
        String hash = requireString(obj, "hash_b64");
        return new SaltedSecretHash(alg, iter, salt, hash);
    }

    private static byte[] computeSaltedSha256(byte[] salt, String secret) {
        try {
            MessageDigest md = MessageDigest.getInstance("SHA-256");
            md.update(salt);
            md.update((byte) ':');
            md.update(secret.getBytes(StandardCharsets.UTF_8));
            return md.digest();
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException("SHA-256 unavailable", e);
        }
    }

    private static byte[] computePbkdf2(byte[] salt, String passcode, int iterations) {
        char[] chars = passcode.toCharArray();
        PBEKeySpec spec = new PBEKeySpec(chars, salt, iterations, PBKDF2_KEY_BITS);
        try {
            SecretKeyFactory skf = SecretKeyFactory.getInstance("PBKDF2WithHmacSHA256");
            return skf.generateSecret(spec).getEncoded();
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException("PBKDF2WithHmacSHA256 unavailable in Java 21 runtime", e);
        } finally {
            spec.clearPassword();
            Arrays.fill(chars, '\0');
        }
    }

    private static String requireString(JsonValue.JsonObject obj, String key) {
        JsonValue val = obj.get(key);
        if (!(val instanceof JsonValue.JsonString s) || s.value().isBlank()) {
            throw new IllegalArgumentException("Missing required string field '" + key + "'");
        }
        return s.value();
    }
}
