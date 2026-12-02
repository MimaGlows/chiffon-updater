package dev.chiffonupdater.server.cdn;

import dev.chiffonupdater.core.auth.PathAuthMaterial;

import java.time.Duration;
import java.time.Instant;
import java.util.Set;

/**
 * {@code none} strategy: passcode-gate only; issues empty opaque query parameters and headers.
 */
public final class NoneCdnSigner implements CdnSigner {
    private final Duration ttl;

    public NoneCdnSigner() {
        this(Duration.ofSeconds(CdnSignerConfig.DEFAULT_TTL_SECONDS));
    }

    public NoneCdnSigner(Duration ttl) {
        this.ttl = ttl != null && !ttl.isNegative() && !ttl.isZero()
                ? ttl
                : Duration.ofSeconds(CdnSignerConfig.DEFAULT_TTL_SECONDS);
    }

    @Override
    public String type() {
        return "none";
    }

    @Override
    public PathAuthMaterial sign(String normalizedFilesPath, Instant now) {
        return PathAuthMaterial.EMPTY;
    }

    @Override
    public Set<String> redactKeys() {
        return Set.of();
    }

    @Override
    public Duration ttl() {
        return ttl;
    }
}
