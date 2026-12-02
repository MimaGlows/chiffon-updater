package dev.chiffonupdater.server.cdn;

import dev.chiffonupdater.core.auth.PathAuthMaterial;
import dev.chiffonupdater.core.crypto.HashUtil;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.security.SecureRandom;
import java.time.Duration;
import java.time.Instant;
import java.util.LinkedHashMap;
import java.util.Locale;
import java.util.Map;
import java.util.Objects;
import java.util.Set;
import java.util.function.Supplier;

/**
 * {@code url-type-a}: vendor-neutral Type-A URL timestamp authentication algorithm
 * ({@code <sign_param>=<timestamp>-<rand>-<uid>-<hash>} where {@code hash = Digest(path-timestamp-rand-uid-secret)}).
 *
 * <p>All parameter names, hash algorithm ({@code MD5}/{@code SHA-256}), TTL, uid, and timestamp format are
 * strictly configuration-driven.
 */
public final class UrlTypeACdnSigner implements CdnSigner {
    private static final char[] RAND_ALPHABET = "0123456789abcdefghijklmnopqrstuvwxyz".toCharArray();
    private static final SecureRandom SECURE_RANDOM = new SecureRandom();

    private final String secret;
    private final CdnSignerConfig config;
    private final String signParam;
    private final String hashAlgorithm;
    private final String timeFormat;
    private final String uid;
    private final Duration ttl;
    private final Set<String> redactKeys;
    private final Supplier<String> randSupplier;

    public UrlTypeACdnSigner(String secret, CdnSignerConfig config) {
        this(secret, config, () -> randomAlphanumeric(config.randLength()));
    }

    public UrlTypeACdnSigner(String secret, CdnSignerConfig config, Supplier<String> randSupplier) {
        this.secret = Objects.requireNonNull(secret, "secret");
        if (secret.isEmpty()) {
            throw new IllegalArgumentException("url-type-a secret must not be empty");
        }
        this.config = Objects.requireNonNull(config, "config");
        this.signParam = config.signParam() != null ? config.signParam() : "auth_key";
        this.hashAlgorithm = normalizeDigestAlgorithm(config.hashAlgorithm() != null ? config.hashAlgorithm() : "MD5");
        this.timeFormat = config.timeFormat() != null ? config.timeFormat().toLowerCase(Locale.ROOT) : "unix";
        this.uid = config.uid();
        this.ttl = Duration.ofSeconds(config.ttlSeconds());
        this.redactKeys = Set.of(signParam.toLowerCase(Locale.ROOT));
        this.randSupplier = Objects.requireNonNull(randSupplier, "randSupplier");
    }

    @Override
    public String type() {
        return "url-type-a";
    }

    @Override
    public PathAuthMaterial sign(String normalizedFilesPath, Instant now) {
        Objects.requireNonNull(normalizedFilesPath, "normalizedFilesPath");
        Objects.requireNonNull(now, "now");
        String fullPath = config.applyPathPrefix(normalizedFilesPath);
        Instant targetTime = config.useExpiryTimestamp() ? now.plus(ttl) : now;
        String ts = GenericHmacCdnSigner.formatTimestamp(targetTime, timeFormat);
        String rand = randSupplier.get();
        String sstring = fullPath + "-" + ts + "-" + rand + "-" + uid + "-" + secret;
        String digestHex = digestHex(hashAlgorithm, sstring);
        String value = ts + "-" + rand + "-" + uid + "-" + digestHex;

        Map<String, String> query = new LinkedHashMap<>();
        query.put(signParam, value);
        return new PathAuthMaterial(query, Map.of());
    }

    @Override
    public Set<String> redactKeys() {
        return redactKeys;
    }

    @Override
    public Duration ttl() {
        return ttl;
    }

    static String normalizeDigestAlgorithm(String alg) {
        String upper = alg.trim().toUpperCase(Locale.ROOT);
        return switch (upper) {
            case "MD5" -> "MD5";
            case "SHA256", "SHA-256" -> "SHA-256";
            case "SHA512", "SHA-512" -> "SHA-512";
            default -> throw new IllegalArgumentException("Unsupported hash_algorithm for URL auth: " + alg);
        };
    }

    static String digestHex(String algorithm, String text) {
        try {
            MessageDigest md = MessageDigest.getInstance(algorithm);
            return HashUtil.formatHex(md.digest(text.getBytes(StandardCharsets.UTF_8)));
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException("Digest algorithm unavailable: " + algorithm, e);
        }
    }

    private static String randomAlphanumeric(int length) {
        StringBuilder sb = new StringBuilder(length);
        for (int i = 0; i < length; i++) {
            sb.append(RAND_ALPHABET[SECURE_RANDOM.nextInt(RAND_ALPHABET.length)]);
        }
        return sb.toString();
    }
}
