package dev.chiffonupdater.core.config;

import dev.chiffonupdater.core.crypto.Ed25519Keys;

import java.net.URI;
import java.security.PublicKey;
import java.util.ArrayList;
import java.util.List;
import java.util.Objects;
import java.util.Optional;

/**
 * Second-anchor handshake verification configuration (FR-3.12, FR-3.13, A28, F-01).
 *
 * <p>Supports 1 or 2 Key B public keys via {@code verifyPublicKeys} so maintainers can perform
 * zero-downtime Key B rotation without breaking existing players.
 */
public record VerifyConfig(
        Optional<URI> verifyUrl,
        Optional<PublicKey> verifyPublicKey,
        Optional<String> verifyPublicKeyFingerprint,
        boolean verifyRequired,
        List<PublicKey> verifyPublicKeys
) {
    public static final int MAX_VERIFY_PUBLIC_KEYS = 2;

    public static final VerifyConfig DISABLED = new VerifyConfig(
            Optional.empty(),
            Optional.empty(),
            Optional.empty(),
            false,
            List.of()
    );

    /**
     * Backward-compatible 4-arg constructor for a single Key B public key.
     */
    public VerifyConfig(
            Optional<URI> verifyUrl,
            Optional<PublicKey> verifyPublicKey,
            Optional<String> verifyPublicKeyFingerprint,
            boolean verifyRequired
    ) {
        this(
                verifyUrl,
                verifyPublicKey,
                verifyPublicKeyFingerprint,
                verifyRequired,
                verifyPublicKey != null && verifyPublicKey.isPresent() ? List.of(verifyPublicKey.get()) : List.of()
        );
    }

    public VerifyConfig {
        Objects.requireNonNull(verifyUrl, "verifyUrl");
        Objects.requireNonNull(verifyPublicKey, "verifyPublicKey");
        Objects.requireNonNull(verifyPublicKeyFingerprint, "verifyPublicKeyFingerprint");
        List<PublicKey> normalizedKeys = new ArrayList<>();
        if (verifyPublicKeys != null && !verifyPublicKeys.isEmpty()) {
            for (PublicKey k : verifyPublicKeys) {
                if (k != null) {
                    normalizedKeys.add(k);
                }
            }
        } else if (verifyPublicKey.isPresent()) {
            normalizedKeys.add(verifyPublicKey.get());
        }
        if (normalizedKeys.size() > MAX_VERIFY_PUBLIC_KEYS) {
            throw new IllegalArgumentException("At most " + MAX_VERIFY_PUBLIC_KEYS + " Key B public keys are allowed");
        }
        verifyPublicKeys = List.copyOf(normalizedKeys);
        if (verifyPublicKey.isEmpty() && !verifyPublicKeys.isEmpty()) {
            verifyPublicKey = Optional.of(verifyPublicKeys.get(0));
            verifyPublicKeyFingerprint = Optional.of(Ed25519Keys.fingerprint(verifyPublicKeys.get(0)));
        }
    }

    public boolean isConfigured() {
        return verifyUrl.isPresent() && !verifyPublicKeys.isEmpty();
    }

    public static VerifyConfig of(URI verifyUrl, PublicKey verifyPublicKey, boolean verifyRequired) {
        Objects.requireNonNull(verifyUrl, "verifyUrl");
        Objects.requireNonNull(verifyPublicKey, "verifyPublicKey");
        return ofKeys(verifyUrl, List.of(verifyPublicKey), verifyRequired);
    }

    public static VerifyConfig ofKeys(URI verifyUrl, List<PublicKey> verifyPublicKeys, boolean verifyRequired) {
        Objects.requireNonNull(verifyUrl, "verifyUrl");
        Objects.requireNonNull(verifyPublicKeys, "verifyPublicKeys");
        if (verifyPublicKeys.isEmpty() || verifyPublicKeys.size() > MAX_VERIFY_PUBLIC_KEYS) {
            throw new IllegalArgumentException("verifyPublicKeys must contain 1.." + MAX_VERIFY_PUBLIC_KEYS + " keys");
        }
        PublicKey primary = Objects.requireNonNull(verifyPublicKeys.get(0), "verifyPublicKeys[0]");
        return new VerifyConfig(
                Optional.of(verifyUrl),
                Optional.of(primary),
                Optional.of(Ed25519Keys.fingerprint(primary)),
                verifyRequired,
                verifyPublicKeys
        );
    }
}
