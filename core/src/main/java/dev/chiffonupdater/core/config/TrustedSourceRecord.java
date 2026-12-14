package dev.chiffonupdater.core.config;

import dev.chiffonupdater.core.crypto.HashUtil;

import java.time.Instant;
import java.util.Locale;
import java.util.Objects;

/**
 * Player-local trust record persisted strictly in {@code config/chiffon-updater-user.json}
 * under {@code trusted_sources[source_id]}.
 *
 * <p>Server-controlled manifests ({@code release.json}, {@code chiffon.json},
 * {@code config/chiffon-updater.json}) are NEVER permitted to pre-approve or bypass trust records.
 */
public record TrustedSourceRecord(
        String keyAFingerprint,
        String sourceOrigin,
        TransportMode transportMode,
        Instant confirmedAt,
        int schemaVersion
) {
    public static final int CURRENT_SCHEMA_VERSION = 1;

    public enum TransportMode {
        HTTPS("https"),
        SIGNED_HTTP("signed_http");

        private final String jsonValue;

        TransportMode(String jsonValue) {
            this.jsonValue = jsonValue;
        }

        public String jsonValue() {
            return jsonValue;
        }

        public static TransportMode parse(String raw) {
            if (raw == null || raw.isBlank()) {
                throw new IllegalArgumentException("transport_mode must not be blank");
            }
            return switch (raw.trim().toLowerCase(Locale.ROOT)) {
                case "https" -> HTTPS;
                case "signed_http", "signed-http", "http" -> SIGNED_HTTP;
                default -> throw new IllegalArgumentException(
                        "Unsupported transport_mode '" + raw + "' (expected https or signed_http)");
            };
        }
    }

    public TrustedSourceRecord {
        if (!HashUtil.isValidSha256Hex(keyAFingerprint)) {
            throw new IllegalArgumentException("keyAFingerprint must be a 64-character SHA-256 hex digest");
        }
        keyAFingerprint = HashUtil.normalizeSha256Hex(keyAFingerprint);
        Objects.requireNonNull(sourceOrigin, "sourceOrigin");
        sourceOrigin = sourceOrigin.trim();
        if (sourceOrigin.isEmpty()) {
            throw new IllegalArgumentException("sourceOrigin must not be blank");
        }
        Objects.requireNonNull(transportMode, "transportMode");
        Objects.requireNonNull(confirmedAt, "confirmedAt");
        if (schemaVersion <= 0) {
            schemaVersion = CURRENT_SCHEMA_VERSION;
        }
    }

    public static TrustedSourceRecord of(
            String keyAFingerprint,
            String sourceOrigin,
            TransportMode transportMode,
            Instant confirmedAt
    ) {
        return new TrustedSourceRecord(
                keyAFingerprint,
                sourceOrigin,
                transportMode,
                confirmedAt,
                CURRENT_SCHEMA_VERSION
        );
    }
}
