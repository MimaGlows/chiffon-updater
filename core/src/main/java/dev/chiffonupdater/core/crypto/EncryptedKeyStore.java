package dev.chiffonupdater.core.crypto;

import dev.chiffonupdater.core.download.AtomicFileOps;
import dev.chiffonupdater.core.json.JsonParseException;
import dev.chiffonupdater.core.json.JsonValue;
import dev.chiffonupdater.core.json.JsonWriter;
import dev.chiffonupdater.core.json.StrictJsonParser;

import javax.crypto.AEADBadTagException;
import javax.crypto.Cipher;
import javax.crypto.SecretKeyFactory;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.PBEKeySpec;
import javax.crypto.spec.SecretKeySpec;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.Path;
import java.security.GeneralSecurityException;
import java.security.KeyFactory;
import java.security.KeyPair;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.security.SecureRandom;
import java.security.spec.PKCS8EncodedKeySpec;
import java.util.Arrays;
import java.util.Base64;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.Objects;
import java.util.regex.Pattern;

/**
 * Pure Java 21 password-encrypted Ed25519 Key A keystore ({@code key-a.enc.json}) intended
 * EXCLUSIVELY for {@code standalone} single-machine / tunnel server mode.
 *
 * <p>Cryptographic parameters:
 * <ul>
 *   <li>KDF: {@code PBKDF2WithHmacSHA256}, 32-byte random salt, default {@value #DEFAULT_PBKDF2_ITERATIONS} iterations
 *       (minimum enforced on load: {@value #MIN_PBKDF2_ITERATIONS})</li>
 *   <li>Cipher: {@code AES/GCM/NoPadding}, 256-bit derived key, 12-byte random IV, 128-bit GCM auth tag</li>
 *   <li>AAD: binds {@code schema_version}, {@code key_id}, canonical public key fingerprint, KDF algorithm and iterations
 *       so metadata tampering invalidates decryption</li>
 *   <li>Password policy: length {@code >= 8} characters strictly enforced</li>
 *   <li>Storage hardening: atomic write + best-effort POSIX {@code 0600} (no-op on Windows NTFS);
 *       refuses symbolic links ({@link LinkOption#NOFOLLOW_LINKS})</li>
 * </ul>
 */
public final class EncryptedKeyStore {
    public static final int CURRENT_SCHEMA_VERSION = 1;
    public static final int MIN_PASSWORD_LENGTH = 8;
    public static final String KDF_ALGORITHM = "PBKDF2WithHmacSHA256";
    public static final String CIPHER_ALGORITHM = "AES/GCM/NoPadding";
    public static final int DEFAULT_PBKDF2_ITERATIONS = 600_000;
    public static final int MIN_PBKDF2_ITERATIONS = 100_000;
    public static final int MAX_PBKDF2_ITERATIONS = 5_000_000;
    public static final int AES_KEY_BITS = 256;
    public static final int SALT_BYTES = 32;
    public static final int GCM_IV_BYTES = 12;
    public static final int GCM_TAG_BITS = 128;

    private static final Pattern KEY_ID_PATTERN = Pattern.compile("^[A-Za-z0-9._-]{1,64}$");
    private static final SecureRandom SECURE_RANDOM = new SecureRandom();

    public static final class KeyStoreUnlockException extends Exception {
        public KeyStoreUnlockException(String message) {
            super(message);
        }

        public KeyStoreUnlockException(String message, Throwable cause) {
            super(message, cause);
        }
    }

    /**
     * Public, non-secret metadata readable from {@code key-a.enc.json} without unlocking the private key.
     */
    public record KeyStoreMetadata(
            int schemaVersion,
            String keyId,
            PublicKey publicKey,
            String publicKeyBase64,
            String fingerprint,
            String shortFingerprint,
            String kdfAlgorithm,
            int iterations,
            String cipherAlgorithm
    ) {
        public TrustedKey toTrustedKey() {
            return TrustedKey.of(keyId, publicKey);
        }
    }

    /**
     * In-memory unlocked Ed25519 Key A handle for signing operations in {@code standalone} mode.
     */
    public static final class UnlockedKeyHandle implements AutoCloseable {
        private final String keyId;
        private final PublicKey publicKey;
        private final String fingerprint;
        private final String shortFingerprint;
        private volatile PrivateKey privateKey;

        UnlockedKeyHandle(String keyId, PublicKey publicKey, PrivateKey privateKey) {
            this.keyId = Objects.requireNonNull(keyId, "keyId");
            this.publicKey = Objects.requireNonNull(publicKey, "publicKey");
            this.privateKey = Objects.requireNonNull(privateKey, "privateKey");
            this.fingerprint = Ed25519Keys.fingerprint(publicKey);
            this.shortFingerprint = Ed25519Keys.shortFingerprint(publicKey);
        }

        public String keyId() {
            return keyId;
        }

        public PublicKey publicKey() {
            return publicKey;
        }

        public String fingerprint() {
            return fingerprint;
        }

        public String shortFingerprint() {
            return shortFingerprint;
        }

        public TrustedKey toTrustedKey() {
            return TrustedKey.of(keyId, publicKey);
        }

        public boolean isUnlocked() {
            return privateKey != null;
        }

        public byte[] sign(byte[] rawBytes) {
            PrivateKey key = this.privateKey;
            if (key == null) {
                throw new IllegalStateException("Key A handle has been locked/closed");
            }
            return Ed25519Signer.sign(rawBytes, key);
        }

        public String signBase64(byte[] rawBytes) {
            PrivateKey key = this.privateKey;
            if (key == null) {
                throw new IllegalStateException("Key A handle has been locked/closed");
            }
            return Ed25519Signer.signBase64(rawBytes, key);
        }

        @Override
        public void close() {
            PrivateKey key = this.privateKey;
            this.privateKey = null;
            if (key != null) {
                try {
                    key.destroy();
                } catch (Exception ignored) {
                    // SunEC Ed25519 PrivateKey does not always implement Destroyable.destroy()
                }
            }
        }
    }

    private EncryptedKeyStore() {
    }

    /**
     * Generates a brand-new Ed25519 Key A pair, encrypts the private key with {@code password},
     * atomically writes {@code storePath}, and applies best-effort POSIX {@code 0600} permissions.
     */
    public static KeyStoreMetadata generateAndSave(Path storePath, String keyId, char[] password) throws IOException {
        return generateAndSave(storePath, keyId, password, DEFAULT_PBKDF2_ITERATIONS);
    }

    public static KeyStoreMetadata generateAndSave(
            Path storePath,
            String keyId,
            char[] password,
            int iterations
    ) throws IOException {
        KeyPair keyPair = Ed25519Keys.generateKeyPair();
        return save(storePath, keyId, keyPair, password, iterations);
    }

    /**
     * Encrypts an existing Ed25519 {@link KeyPair} with {@code password} and persists atomically to {@code storePath}.
     */
    public static KeyStoreMetadata save(Path storePath, String keyId, KeyPair keyPair, char[] password) throws IOException {
        return save(storePath, keyId, keyPair, password, DEFAULT_PBKDF2_ITERATIONS);
    }

    public static KeyStoreMetadata save(
            Path storePath,
            String keyId,
            KeyPair keyPair,
            char[] password,
            int iterations
    ) throws IOException {
        Objects.requireNonNull(storePath, "storePath");
        Objects.requireNonNull(keyPair, "keyPair");
        String validatedKeyId = validateKeyId(keyId);
        validatePasswordStrength(password);
        validateIterations(iterations);

        Path normalized = storePath.toAbsolutePath().normalize();
        if (Files.exists(normalized, LinkOption.NOFOLLOW_LINKS) && Files.isSymbolicLink(normalized)) {
            throw new IOException("Refusing to write encrypted key store through symbolic link: " + normalized);
        }

        PublicKey publicKey = Objects.requireNonNull(keyPair.getPublic(), "keyPair.public");
        PrivateKey privateKey = Objects.requireNonNull(keyPair.getPrivate(), "keyPair.private");
        verifyKeyPairConsistency(publicKey, privateKey);

        String pubB64 = Ed25519Keys.encodePublicKeyBase64(publicKey);
        String fp = Ed25519Keys.fingerprint(publicKey);
        String shortFp = Ed25519Keys.shortFingerprint(publicKey);

        byte[] salt = new byte[SALT_BYTES];
        byte[] iv = new byte[GCM_IV_BYTES];
        SECURE_RANDOM.nextBytes(salt);
        SECURE_RANDOM.nextBytes(iv);

        byte[] pkcs8Plain = privateKey.getEncoded();
        if (pkcs8Plain == null || pkcs8Plain.length == 0) {
            throw new IllegalArgumentException("Ed25519 private key does not expose PKCS#8 encoding");
        }
        byte[] derivedKeyBytes = null;
        byte[] ciphertext;
        try {
            derivedKeyBytes = deriveAesKeyBytes(password, salt, iterations);
            byte[] aad = buildAad(CURRENT_SCHEMA_VERSION, validatedKeyId, fp, KDF_ALGORITHM, iterations);
            Cipher cipher = Cipher.getInstance(CIPHER_ALGORITHM);
            cipher.init(Cipher.ENCRYPT_MODE, new SecretKeySpec(derivedKeyBytes, "AES"), new GCMParameterSpec(GCM_TAG_BITS, iv));
            cipher.updateAAD(aad);
            ciphertext = cipher.doFinal(pkcs8Plain);
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException("Failed to encrypt Key A with AES-256-GCM", e);
        } finally {
            Arrays.fill(pkcs8Plain, (byte) 0);
            if (derivedKeyBytes != null) {
                Arrays.fill(derivedKeyBytes, (byte) 0);
            }
        }

        Map<String, JsonValue> kdfObj = new LinkedHashMap<>();
        kdfObj.put("algorithm", new JsonValue.JsonString(KDF_ALGORITHM));
        kdfObj.put("iterations", JsonValue.JsonNumber.of(iterations));
        kdfObj.put("salt_base64", new JsonValue.JsonString(Base64.getEncoder().encodeToString(salt)));

        Map<String, JsonValue> cipherObj = new LinkedHashMap<>();
        cipherObj.put("algorithm", new JsonValue.JsonString(CIPHER_ALGORITHM));
        cipherObj.put("iv_base64", new JsonValue.JsonString(Base64.getEncoder().encodeToString(iv)));
        cipherObj.put("tag_bits", JsonValue.JsonNumber.of(GCM_TAG_BITS));
        cipherObj.put("ciphertext_base64", new JsonValue.JsonString(Base64.getEncoder().encodeToString(ciphertext)));

        Map<String, JsonValue> root = new LinkedHashMap<>();
        root.put("schema_version", JsonValue.JsonNumber.of(CURRENT_SCHEMA_VERSION));
        root.put("key_id", new JsonValue.JsonString(validatedKeyId));
        root.put("algorithm", new JsonValue.JsonString(Ed25519Keys.ALGORITHM));
        root.put("public_key", new JsonValue.JsonString(pubB64));
        root.put("fingerprint", new JsonValue.JsonString(fp));
        root.put("kdf", new JsonValue.JsonObject(kdfObj));
        root.put("cipher", new JsonValue.JsonObject(cipherObj));

        byte[] jsonBytes = JsonWriter.writePrettyBytes(new JsonValue.JsonObject(root));
        AtomicFileOps.writeAtomically(normalized, jsonBytes);
        restrictOwnerOnlyCrossPlatform(normalized);

        return new KeyStoreMetadata(
                CURRENT_SCHEMA_VERSION,
                validatedKeyId,
                publicKey,
                pubB64,
                fp,
                shortFp,
                KDF_ALGORITHM,
                iterations,
                CIPHER_ALGORITHM
        );
    }

    /**
     * Reads and validates non-secret public metadata from {@code storePath} without unlocking the private key.
     */
    public static KeyStoreMetadata loadMetadata(Path storePath) throws IOException {
        ParsedStore parsed = parseStoreFile(storePath);
        return parsed.metadata();
    }

    /**
     * Unlocks {@code storePath} using {@code password}, decrypts and validates the Ed25519 Key A private key,
     * and returns an in-memory {@link UnlockedKeyHandle}.
     *
     * @throws KeyStoreUnlockException if password is wrong, too short, or keystore authentication/integrity fails
     */
    public static UnlockedKeyHandle unlock(Path storePath, char[] password)
            throws IOException, KeyStoreUnlockException {
        Objects.requireNonNull(storePath, "storePath");
        if (password == null || password.length < MIN_PASSWORD_LENGTH) {
            throw new KeyStoreUnlockException(
                    "Invalid keystore password (minimum length is " + MIN_PASSWORD_LENGTH + " characters)"
            );
        }

        ParsedStore parsed = parseStoreFile(storePath);
        byte[] derivedKeyBytes = null;
        byte[] pkcs8Plain = null;
        try {
            derivedKeyBytes = deriveAesKeyBytes(password, parsed.salt(), parsed.metadata().iterations());
            byte[] aad = buildAad(
                    parsed.metadata().schemaVersion(),
                    parsed.metadata().keyId(),
                    parsed.metadata().fingerprint(),
                    parsed.metadata().kdfAlgorithm(),
                    parsed.metadata().iterations()
            );
            Cipher cipher = Cipher.getInstance(CIPHER_ALGORITHM);
            cipher.init(
                    Cipher.DECRYPT_MODE,
                    new SecretKeySpec(derivedKeyBytes, "AES"),
                    new GCMParameterSpec(parsed.tagBits(), parsed.iv())
            );
            cipher.updateAAD(aad);
            pkcs8Plain = cipher.doFinal(parsed.ciphertext());

            KeyFactory kf = KeyFactory.getInstance(Ed25519Keys.ALGORITHM);
            PrivateKey privateKey = kf.generatePrivate(new PKCS8EncodedKeySpec(pkcs8Plain));
            verifyKeyPairConsistency(parsed.metadata().publicKey(), privateKey);
            return new UnlockedKeyHandle(parsed.metadata().keyId(), parsed.metadata().publicKey(), privateKey);
        } catch (AEADBadTagException e) {
            throw new KeyStoreUnlockException("Incorrect keystore password or corrupted keystore file", e);
        } catch (GeneralSecurityException | IllegalArgumentException e) {
            throw new KeyStoreUnlockException("Failed to unlock encrypted Key A keystore: " + e.getMessage(), e);
        } finally {
            if (derivedKeyBytes != null) {
                Arrays.fill(derivedKeyBytes, (byte) 0);
            }
            if (pkcs8Plain != null) {
                Arrays.fill(pkcs8Plain, (byte) 0);
            }
        }
    }

    public static void validatePasswordStrength(char[] password) {
        if (password == null || password.length < MIN_PASSWORD_LENGTH) {
            throw new IllegalArgumentException(
                    "Keystore password must be at least " + MIN_PASSWORD_LENGTH + " characters long"
            );
        }
    }

    private record ParsedStore(
            KeyStoreMetadata metadata,
            byte[] salt,
            byte[] iv,
            int tagBits,
            byte[] ciphertext
    ) {
    }

    private static ParsedStore parseStoreFile(Path storePath) throws IOException {
        Objects.requireNonNull(storePath, "storePath");
        Path normalized = storePath.toAbsolutePath().normalize();
        if (Files.isSymbolicLink(normalized)) {
            throw new IOException("Refusing to read encrypted key store from symbolic link: " + normalized);
        }
        if (!Files.isRegularFile(normalized, LinkOption.NOFOLLOW_LINKS)) {
            throw new IOException("Encrypted key store file does not exist or is not a regular file: " + normalized);
        }
        long size = Files.size(normalized);
        if (size <= 0L || size > 64 * 1024L) {
            throw new IOException("Encrypted key store file size out of safe bounds: " + size + " bytes");
        }
        byte[] raw = Files.readAllBytes(normalized);
        JsonValue.JsonObject root;
        try {
            root = StrictJsonParser.parseObject(raw);
        } catch (JsonParseException e) {
            throw new IOException("Encrypted key store is not valid JSON: " + e.getMessage(), e);
        }

        int schemaVersion = requireInt(root, "schema_version");
        if (schemaVersion != CURRENT_SCHEMA_VERSION) {
            throw new IOException("Unsupported encrypted key store schema_version: " + schemaVersion);
        }
        String keyId = validateKeyId(requireString(root, "key_id"));
        String algo = requireString(root, "algorithm");
        if (!Ed25519Keys.ALGORITHM.equals(algo)) {
            throw new IOException("Unsupported key algorithm in encrypted key store: " + algo);
        }
        String pubB64 = requireString(root, "public_key");
        PublicKey publicKey = Ed25519Keys.decodePublicKeyBase64(pubB64);
        String computedFp = Ed25519Keys.fingerprint(publicKey);
        String storedFp = requireString(root, "fingerprint");
        if (!HashUtil.constantTimeEqualsHex(computedFp, storedFp)) {
            throw new IOException("Encrypted key store public key fingerprint mismatch");
        }

        JsonValue.JsonObject kdfObj = requireObject(root, "kdf");
        String kdfAlgo = requireString(kdfObj, "algorithm");
        if (!KDF_ALGORITHM.equals(kdfAlgo)) {
            throw new IOException("Unsupported KDF algorithm in encrypted key store: " + kdfAlgo);
        }
        int iterations = requireInt(kdfObj, "iterations");
        validateIterations(iterations);
        byte[] salt = decodeBase64Field(kdfObj, "salt_base64");
        if (salt.length < 16 || salt.length > 64) {
            throw new IOException("Invalid KDF salt length: " + salt.length);
        }

        JsonValue.JsonObject cipherObj = requireObject(root, "cipher");
        String cipherAlgo = requireString(cipherObj, "algorithm");
        if (!CIPHER_ALGORITHM.equals(cipherAlgo)) {
            throw new IOException("Unsupported cipher algorithm in encrypted key store: " + cipherAlgo);
        }
        byte[] iv = decodeBase64Field(cipherObj, "iv_base64");
        if (iv.length != GCM_IV_BYTES) {
            throw new IOException("Invalid AES-GCM IV length: " + iv.length);
        }
        int tagBits = requireInt(cipherObj, "tag_bits");
        if (tagBits != GCM_TAG_BITS) {
            throw new IOException("Unsupported AES-GCM tag length: " + tagBits);
        }
        byte[] ciphertext = decodeBase64Field(cipherObj, "ciphertext_base64");
        if (ciphertext.length <= (GCM_TAG_BITS / 8)) {
            throw new IOException("Encrypted key store ciphertext is truncated");
        }

        KeyStoreMetadata metadata = new KeyStoreMetadata(
                schemaVersion,
                keyId,
                publicKey,
                Ed25519Keys.encodePublicKeyBase64(publicKey),
                computedFp,
                Ed25519Keys.shortFingerprint(publicKey),
                kdfAlgo,
                iterations,
                cipherAlgo
        );
        return new ParsedStore(metadata, salt, iv, tagBits, ciphertext);
    }

    private static byte[] deriveAesKeyBytes(char[] password, byte[] salt, int iterations)
            throws GeneralSecurityException {
        char[] copy = password.clone();
        PBEKeySpec spec = new PBEKeySpec(copy, salt, iterations, AES_KEY_BITS);
        try {
            SecretKeyFactory skf = SecretKeyFactory.getInstance(KDF_ALGORITHM);
            return skf.generateSecret(spec).getEncoded();
        } finally {
            spec.clearPassword();
            Arrays.fill(copy, '\0');
        }
    }

    private static byte[] buildAad(
            int schemaVersion,
            String keyId,
            String fingerprint,
            String kdfAlgorithm,
            int iterations
    ) {
        String aadText = "chiffon-key-a-store|v=" + schemaVersion
                + "|key_id=" + keyId
                + "|fp=" + fingerprint
                + "|kdf=" + kdfAlgorithm
                + "|iter=" + iterations;
        return aadText.getBytes(StandardCharsets.UTF_8);
    }

    private static void verifyKeyPairConsistency(PublicKey publicKey, PrivateKey privateKey) {
        byte[] probe = "chiffon-encrypted-keystore-consistency-probe".getBytes(StandardCharsets.UTF_8);
        byte[] sig = Ed25519Signer.sign(probe, privateKey);
        if (!Ed25519Verifier.verify(probe, sig, publicKey)) {
            throw new IllegalArgumentException("Ed25519 private key does not match public key");
        }
    }

    private static String validateKeyId(String keyId) {
        if (keyId == null || !KEY_ID_PATTERN.matcher(keyId.trim()).matches()) {
            throw new IllegalArgumentException("Invalid key_id '" + keyId + "': must match [A-Za-z0-9._-]{1,64}");
        }
        return keyId.trim();
    }

    private static void validateIterations(int iterations) {
        if (iterations < MIN_PBKDF2_ITERATIONS || iterations > MAX_PBKDF2_ITERATIONS) {
            throw new IllegalArgumentException(
                    "PBKDF2 iterations must be in [" + MIN_PBKDF2_ITERATIONS + ", " + MAX_PBKDF2_ITERATIONS
                            + "], got " + iterations
            );
        }
    }

    /**
     * Best-effort POSIX {@code 0600} permission restriction; safely no-ops on Windows NTFS / non-POSIX filesystems.
     */
    private static void restrictOwnerOnlyCrossPlatform(Path path) {
        try {
            AtomicFileOps.setPosixOwnerReadWrite600(path);
        } catch (UnsupportedOperationException | IOException ignored) {
            // Non-POSIX filesystems such as Windows NTFS do not support POSIX file permissions
        }
    }

    private static JsonValue.JsonObject requireObject(JsonValue.JsonObject obj, String key) throws IOException {
        JsonValue val = obj.get(key);
        if (!(val instanceof JsonValue.JsonObject child)) {
            throw new IOException("Missing required object field '" + key + "'");
        }
        return child;
    }

    private static String requireString(JsonValue.JsonObject obj, String key) throws IOException {
        JsonValue val = obj.get(key);
        if (!(val instanceof JsonValue.JsonString s) || s.value().isBlank()) {
            throw new IOException("Missing required string field '" + key + "'");
        }
        return s.value().trim();
    }

    private static int requireInt(JsonValue.JsonObject obj, String key) throws IOException {
        JsonValue val = obj.get(key);
        if (!(val instanceof JsonValue.JsonNumber n) || !n.isInteger()) {
            throw new IOException("Missing required integer field '" + key + "'");
        }
        try {
            return n.asIntExact();
        } catch (NumberFormatException e) {
            throw new IOException("Integer field '" + key + "' out of range", e);
        }
    }

    private static byte[] decodeBase64Field(JsonValue.JsonObject obj, String key) throws IOException {
        String raw = requireString(obj, key);
        try {
            return Base64.getDecoder().decode(raw);
        } catch (IllegalArgumentException e) {
            throw new IOException("Invalid Base64 in field '" + key + "'", e);
        }
    }
}
