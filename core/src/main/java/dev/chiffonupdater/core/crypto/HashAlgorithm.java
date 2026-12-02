package dev.chiffonupdater.core.crypto;

import java.util.Locale;

/**
 * Supported cryptographic digest algorithms for Packwiz manifests and file verification (FR-9.2).
 */
public enum HashAlgorithm {
    SHA256("sha256", "SHA-256", 64),
    SHA512("sha512", "SHA-512", 128);

    private final String packwizName;
    private final String jcaName;
    private final int hexLength;

    HashAlgorithm(String packwizName, String jcaName, int hexLength) {
        this.packwizName = packwizName;
        this.jcaName = jcaName;
        this.hexLength = hexLength;
    }

    public String packwizName() {
        return packwizName;
    }

    public String jcaName() {
        return jcaName;
    }

    public int hexLength() {
        return hexLength;
    }

    public static HashAlgorithm fromPackwizName(String raw) {
        if (raw == null || raw.isBlank()) {
            throw new IllegalArgumentException("Hash algorithm must not be blank");
        }
        String normalized = raw.trim().toLowerCase(Locale.ROOT);
        return switch (normalized) {
            case "sha256", "sha-256" -> SHA256;
            case "sha512", "sha-512" -> SHA512;
            default -> throw new IllegalArgumentException("Unsupported hash algorithm: " + raw);
        };
    }
}
