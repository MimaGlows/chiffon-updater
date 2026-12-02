package dev.chiffonupdater.server.cdn;

import dev.chiffonupdater.core.auth.PathAuthMaterial;

import java.time.Duration;
import java.time.Instant;
import java.util.Set;

/**
 * Pluggable, cloud-vendor-neutral CDN download authorization signer strategy.
 *
 * <p>Implementations return strictly opaque per-path query parameters and/or HTTP headers
 * (never hostnames, full URLs, or file hashes, per FR-3.14).
 */
public interface CdnSigner {
    /**
     * Canonical strategy identifier: {@code none}, {@code generic-hmac}, {@code url-type-a},
     * {@code url-type-d}, or {@code header-token}.
     */
    String type();

    /**
     * Generates opaque short-lived query parameters and/or headers for a validated {@code /files/...} path.
     *
     * @param normalizedFilesPath validated object path starting with {@code /files/}
     * @param now                 current signing instant
     * @return opaque {@link PathAuthMaterial}
     */
    PathAuthMaterial sign(String normalizedFilesPath, Instant now);

    /**
     * Lowercase query parameter and HTTP header names that MUST be redacted from all logs and diagnostics.
     */
    Set<String> redactKeys();

    /**
     * Short-lived validity duration of generated credentials.
     */
    Duration ttl();
}
