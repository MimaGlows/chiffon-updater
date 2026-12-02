package dev.chiffonupdater.core.crypto;

import java.security.KeyFactory;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.security.spec.InvalidKeySpecException;
import java.security.spec.PKCS8EncodedKeySpec;
import java.security.spec.X509EncodedKeySpec;
import java.util.Arrays;
import java.util.Base64;
import java.util.Objects;

/**
 * Java 21 native Ed25519 key codec, canonical comparison, and SHA-256 fingerprint utilities.
 * Supports both canonical X.509 SubjectPublicKeyInfo (44 bytes) and raw Ed25519 (32 bytes) Base64 public keys.
 */
public final class Ed25519Keys {
    public static final String ALGORITHM = "Ed25519";
    public static final int RAW_PUBLIC_KEY_LENGTH = 32;
    public static final int RAW_PUBLIC_KEY_BASE64URL_LENGTH = 43;
    public static final int SPKI_PUBLIC_KEY_LENGTH = 44;
    public static final int SIGNATURE_LENGTH = 64;
    public static final int SHORT_FINGERPRINT_LENGTH = 16;

    /**
     * RFC 8410 ASN.1 DER prefix for Ed25519 SubjectPublicKeyInfo (OID 1.3.101.112).
     */
    private static final byte[] ED25519_SPKI_PREFIX = new byte[] {
            0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x21, 0x00
    };

    private Ed25519Keys() {
    }

    public static KeyPair generateKeyPair() {
        try {
            KeyPairGenerator generator = KeyPairGenerator.getInstance(ALGORITHM);
            return generator.generateKeyPair();
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException("Java 21 native Ed25519 KeyPairGenerator unavailable", e);
        }
    }

    public static String encodePublicKeyBase64(PublicKey publicKey) {
        byte[] spki = canonicalSpkiBytes(publicKey);
        return Base64.getEncoder().encodeToString(spki);
    }

    public static String encodeRawPublicKeyBase64(PublicKey publicKey) {
        byte[] spki = canonicalSpkiBytes(publicKey);
        byte[] raw = Arrays.copyOfRange(spki, ED25519_SPKI_PREFIX.length, spki.length);
        return Base64.getEncoder().encodeToString(raw);
    }

    /**
     * Encodes the 32-byte raw Ed25519 public key using unpadded Base64URL (always exactly 43 characters).
     * Used as the {@code k} parameter in {@code chiffon://} bootstrap URIs.
     */
    public static String encodeRawPublicKeyBase64Url(PublicKey publicKey) {
        byte[] spki = canonicalSpkiBytes(publicKey);
        byte[] raw = Arrays.copyOfRange(spki, ED25519_SPKI_PREFIX.length, spki.length);
        return Base64.getUrlEncoder().withoutPadding().encodeToString(raw);
    }

    /**
     * Strictly decodes a 43-character unpadded Base64URL raw 32-byte Ed25519 public key into a canonical Java {@link PublicKey}.
     */
    public static PublicKey decodeRawPublicKeyBase64Url(String base64Url) {
        if (base64Url == null || base64Url.isBlank()) {
            throw new IllegalArgumentException("Ed25519 Base64URL public key must not be blank");
        }
        if (base64Url.length() != RAW_PUBLIC_KEY_BASE64URL_LENGTH) {
            throw new IllegalArgumentException(
                    "Invalid Ed25519 Base64URL public key length: " + base64Url.length()
                            + " chars (expected exactly " + RAW_PUBLIC_KEY_BASE64URL_LENGTH + ")");
        }
        for (int i = 0; i < base64Url.length(); i++) {
            char ch = base64Url.charAt(i);
            boolean valid = (ch >= 'A' && ch <= 'Z')
                    || (ch >= 'a' && ch <= 'z')
                    || (ch >= '0' && ch <= '9')
                    || ch == '-' || ch == '_';
            if (!valid) {
                throw new IllegalArgumentException("Ed25519 Base64URL public key contains illegal character '" + ch + "'");
            }
        }
        byte[] raw;
        try {
            raw = Base64.getUrlDecoder().decode(base64Url);
        } catch (IllegalArgumentException e) {
            throw new IllegalArgumentException("Invalid Base64URL encoding for Ed25519 public key", e);
        }
        if (raw.length != RAW_PUBLIC_KEY_LENGTH) {
            throw new IllegalArgumentException(
                    "Invalid decoded Ed25519 raw public key length: " + raw.length + " bytes (expected 32)");
        }
        // Reject non-canonical trailing bits (RFC 4648 §3.5) by checking round-trip encoding
        String canonical = Base64.getUrlEncoder().withoutPadding().encodeToString(raw);
        if (!canonical.equals(base64Url)) {
            throw new IllegalArgumentException("Non-canonical Base64URL encoding for Ed25519 public key");
        }
        byte[] spki = new byte[SPKI_PUBLIC_KEY_LENGTH];
        System.arraycopy(ED25519_SPKI_PREFIX, 0, spki, 0, ED25519_SPKI_PREFIX.length);
        System.arraycopy(raw, 0, spki, ED25519_SPKI_PREFIX.length, RAW_PUBLIC_KEY_LENGTH);
        try {
            KeyFactory factory = KeyFactory.getInstance(ALGORITHM);
            PublicKey key = factory.generatePublic(new X509EncodedKeySpec(spki));
            canonicalSpkiBytes(key);
            return key;
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException("Java 21 native Ed25519 KeyFactory unavailable", e);
        } catch (InvalidKeySpecException e) {
            throw new IllegalArgumentException("Invalid Ed25519 public key material", e);
        }
    }

    /**
     * Decodes an Ed25519 public key encoded either as standard Base64 (32-byte raw or 44-byte X.509 SPKI)
     * or as 43-character unpadded Base64URL (32-byte raw).
     */
    public static PublicKey decodePublicKeyAnyFormat(String encoded) {
        if (encoded == null || encoded.isBlank()) {
            throw new IllegalArgumentException("Ed25519 public key must not be blank");
        }
        String trimmed = encoded.trim();
        if (trimmed.length() == RAW_PUBLIC_KEY_BASE64URL_LENGTH
                && trimmed.indexOf('=') < 0
                && trimmed.indexOf('+') < 0
                && trimmed.indexOf('/') < 0) {
            try {
                return decodeRawPublicKeyBase64Url(trimmed);
            } catch (IllegalArgumentException ignored) {
                // Fall through to standard Base64 decoder
            }
        }
        return decodePublicKeyBase64(trimmed);
    }

    public static PublicKey decodePublicKeyBase64(String base64) {
        if (base64 == null || base64.isBlank()) {
            throw new IllegalArgumentException("Ed25519 public key Base64 must not be blank");
        }
        byte[] decoded;
        try {
            decoded = Base64.getDecoder().decode(base64.trim());
        } catch (IllegalArgumentException e) {
            throw new IllegalArgumentException("Invalid Base64 encoding for Ed25519 public key", e);
        }

        byte[] spki;
        if (decoded.length == RAW_PUBLIC_KEY_LENGTH) {
            spki = new byte[SPKI_PUBLIC_KEY_LENGTH];
            System.arraycopy(ED25519_SPKI_PREFIX, 0, spki, 0, ED25519_SPKI_PREFIX.length);
            System.arraycopy(decoded, 0, spki, ED25519_SPKI_PREFIX.length, RAW_PUBLIC_KEY_LENGTH);
        } else if (decoded.length == SPKI_PUBLIC_KEY_LENGTH) {
            if (!hasEd25519SpkiPrefix(decoded)) {
                throw new IllegalArgumentException("Invalid Ed25519 X.509 SubjectPublicKeyInfo header");
            }
            spki = decoded;
        } else {
            throw new IllegalArgumentException(
                    "Invalid Ed25519 public key length: " + decoded.length + " bytes (expected 32 raw or 44 X.509 SPKI)");
        }

        try {
            KeyFactory factory = KeyFactory.getInstance(ALGORITHM);
            PublicKey key = factory.generatePublic(new X509EncodedKeySpec(spki));
            canonicalSpkiBytes(key);
            return key;
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException("Java 21 native Ed25519 KeyFactory unavailable", e);
        } catch (InvalidKeySpecException e) {
            throw new IllegalArgumentException("Invalid Ed25519 public key material", e);
        }
    }

    public static String encodePrivateKeyBase64(PrivateKey privateKey) {
        Objects.requireNonNull(privateKey, "privateKey");
        byte[] encoded = privateKey.getEncoded();
        if (encoded == null || encoded.length == 0) {
            throw new IllegalArgumentException("Private key does not expose PKCS#8 encoding");
        }
        return Base64.getEncoder().encodeToString(encoded);
    }

    public static PrivateKey decodePrivateKeyBase64(String base64) {
        if (base64 == null || base64.isBlank()) {
            throw new IllegalArgumentException("Ed25519 private key Base64 must not be blank");
        }
        byte[] decoded;
        try {
            decoded = Base64.getDecoder().decode(base64.trim());
        } catch (IllegalArgumentException e) {
            throw new IllegalArgumentException("Invalid Base64 encoding for Ed25519 private key", e);
        }
        try {
            KeyFactory factory = KeyFactory.getInstance(ALGORITHM);
            return factory.generatePrivate(new PKCS8EncodedKeySpec(decoded));
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException("Java 21 native Ed25519 KeyFactory unavailable", e);
        } catch (InvalidKeySpecException e) {
            throw new IllegalArgumentException("Invalid Ed25519 PKCS#8 private key material", e);
        }
    }

    /**
     * Returns the full 64-character lowercase SHA-256 hex fingerprint of the canonical X.509 SPKI public key bytes.
     */
    public static String fingerprint(PublicKey publicKey) {
        return HashUtil.sha256Hex(canonicalSpkiBytes(publicKey));
    }

    /**
     * Returns the first 16 lowercase hex characters of {@link #fingerprint(PublicKey)} (FR-3.4 / FR-3.20).
     */
    public static String shortFingerprint(PublicKey publicKey) {
        return fingerprint(publicKey).substring(0, SHORT_FINGERPRINT_LENGTH);
    }

    /**
     * Constant-time equality comparison of canonical Ed25519 public key material.
     * Prevents encoding-level bypasses (e.g. raw 32-byte vs X.509 44-byte Base64 of the same key).
     */
    public static boolean samePublicKey(PublicKey first, PublicKey second) {
        if (first == null || second == null) {
            return false;
        }
        return MessageDigest.isEqual(canonicalSpkiBytes(first), canonicalSpkiBytes(second));
    }

    public static byte[] canonicalSpkiBytes(PublicKey publicKey) {
        Objects.requireNonNull(publicKey, "publicKey");
        byte[] encoded = publicKey.getEncoded();
        if (encoded == null || encoded.length != SPKI_PUBLIC_KEY_LENGTH || !hasEd25519SpkiPrefix(encoded)) {
            throw new IllegalArgumentException("Public key is not a valid canonical Ed25519 X.509 key");
        }
        return encoded.clone();
    }

    private static boolean hasEd25519SpkiPrefix(byte[] bytes) {
        if (bytes.length < ED25519_SPKI_PREFIX.length) {
            return false;
        }
        for (int i = 0; i < ED25519_SPKI_PREFIX.length; i++) {
            if (bytes[i] != ED25519_SPKI_PREFIX[i]) {
                return false;
            }
        }
        return true;
    }
}
