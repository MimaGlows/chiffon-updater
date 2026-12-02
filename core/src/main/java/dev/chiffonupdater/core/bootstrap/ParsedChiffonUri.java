package dev.chiffonupdater.core.bootstrap;

import dev.chiffonupdater.core.crypto.Ed25519Keys;

import java.net.URI;
import java.security.PublicKey;
import java.util.Objects;

/**
 * Parsed and validated {@code chiffon://} bootstrap URI with derived HTTPS manifest and {@code .sig} endpoints.
 */
public record ParsedChiffonUri(
        String rawUri,
        String host,
        int port,
        String manifestPath,
        URI manifestUrl,
        URI signatureUrl,
        PublicKey keyA,
        String keyABase64Url,
        String keyAFingerprint,
        String keyAShortFingerprint
) {
    public ParsedChiffonUri {
        Objects.requireNonNull(rawUri, "rawUri");
        Objects.requireNonNull(host, "host");
        Objects.requireNonNull(manifestPath, "manifestPath");
        Objects.requireNonNull(manifestUrl, "manifestUrl");
        Objects.requireNonNull(signatureUrl, "signatureUrl");
        Objects.requireNonNull(keyA, "keyA");
        Objects.requireNonNull(keyABase64Url, "keyABase64Url");
        Objects.requireNonNull(keyAFingerprint, "keyAFingerprint");
        Objects.requireNonNull(keyAShortFingerprint, "keyAShortFingerprint");
    }

    public String keyABase64Spki() {
        return Ed25519Keys.encodePublicKeyBase64(keyA);
    }

    public String displayHost() {
        return port > 0 ? (host + ":" + port) : host;
    }
}
