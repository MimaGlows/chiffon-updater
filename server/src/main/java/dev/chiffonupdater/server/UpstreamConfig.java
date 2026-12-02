package dev.chiffonupdater.server;

import dev.chiffonupdater.core.crypto.Ed25519Keys;
import dev.chiffonupdater.core.crypto.TrustedKey;
import dev.chiffonupdater.core.crypto.TrustedKeyRing;
import dev.chiffonupdater.core.json.JsonValue;
import dev.chiffonupdater.core.security.HostPolicy;

import java.net.URI;
import java.security.PublicKey;
import java.util.ArrayList;
import java.util.List;
import java.util.Objects;

/**
 * Optional vendor-neutral HTTPS upstream polling configuration inside {@link ServerConfig} (P0-3).
 *
 * <p>Strictly read-only public keys only ({@code key_a_public_keys}): never accepts or stores Key A private keys.
 */
public record UpstreamConfig(
        URI releaseUrl,
        List<TrustedKey> keyAPublicKeys,
        int pollIntervalSeconds,
        URI bootstrapUrl,
        boolean allowPrivateAndLoopbackHttpForTesting
) {
    public static final int DEFAULT_POLL_INTERVAL_SECONDS = 300;

    public UpstreamConfig(
            URI releaseUrl,
            List<TrustedKey> keyAPublicKeys,
            int pollIntervalSeconds,
            URI bootstrapUrl
    ) {
        this(releaseUrl, keyAPublicKeys, pollIntervalSeconds, bootstrapUrl, false);
    }

    public UpstreamConfig {
        Objects.requireNonNull(releaseUrl, "releaseUrl");
        if (!allowPrivateAndLoopbackHttpForTesting) {
            HostPolicy.validateHttpsUrl(releaseUrl.toASCIIString());
        }
        keyAPublicKeys = List.copyOf(Objects.requireNonNull(keyAPublicKeys, "keyAPublicKeys"));
        if (keyAPublicKeys.isEmpty()) {
            throw new IllegalArgumentException("upstream.key_a_public_keys must not be empty");
        }
        if (pollIntervalSeconds < 0) {
            throw new IllegalArgumentException("upstream.poll_interval_seconds must be >= 0, got " + pollIntervalSeconds);
        }
        if (bootstrapUrl != null && !allowPrivateAndLoopbackHttpForTesting) {
            HostPolicy.validateHttpsUrl(bootstrapUrl.toASCIIString());
        }
    }

    public TrustedKeyRing keyARing() {
        return new TrustedKeyRing(keyAPublicKeys);
    }

    public boolean backgroundPollingEnabled() {
        return pollIntervalSeconds > 0;
    }

    public static UpstreamConfig fromJson(JsonValue.JsonObject obj, List<TrustedKey> fallbackKeyAKeys) {
        Objects.requireNonNull(obj, "obj");
        String releaseRaw = requireString(obj, "release_url");
        URI releaseUrl = HostPolicy.validateHttpsUrl(releaseRaw);

        List<TrustedKey> keys;
        JsonValue keysVal = obj.get("key_a_public_keys");
        if (keysVal == null || keysVal instanceof JsonValue.JsonNull) {
            if (fallbackKeyAKeys == null || fallbackKeyAKeys.isEmpty()) {
                throw new IllegalArgumentException("upstream.key_a_public_keys is required");
            }
            keys = List.copyOf(fallbackKeyAKeys);
        } else if (keysVal instanceof JsonValue.JsonArray arr && !arr.isEmpty()) {
            keys = new ArrayList<>(arr.size());
            for (int i = 0; i < arr.size(); i++) {
                JsonValue elem = arr.get(i);
                if (elem instanceof JsonValue.JsonObject ko) {
                    String keyId = requireString(ko, "key_id");
                    String pubRaw = requireString(ko, "public_key");
                    PublicKey pub = Ed25519Keys.decodePublicKeyBase64(pubRaw);
                    keys.add(TrustedKey.of(keyId, pub));
                } else if (elem instanceof JsonValue.JsonString ks && !ks.value().isBlank()) {
                    PublicKey pub = Ed25519Keys.decodePublicKeyBase64(ks.value());
                    String matchedId = findMatchingKeyId(pub, fallbackKeyAKeys, "upstream-key-" + (i + 1));
                    keys.add(TrustedKey.of(matchedId, pub));
                } else {
                    throw new IllegalArgumentException("upstream.key_a_public_keys[" + i + "] must be a public key string or {key_id, public_key} object");
                }
            }
        } else {
            throw new IllegalArgumentException("upstream.key_a_public_keys must be a non-empty array");
        }

        int pollInterval = DEFAULT_POLL_INTERVAL_SECONDS;
        JsonValue pollVal = obj.get("poll_interval_seconds");
        if (pollVal != null && !(pollVal instanceof JsonValue.JsonNull)) {
            if (!(pollVal instanceof JsonValue.JsonNumber num) || !num.isInteger()) {
                throw new IllegalArgumentException("upstream.poll_interval_seconds must be an integer >= 0");
            }
            try {
                pollInterval = num.asIntExact();
            } catch (NumberFormatException e) {
                throw new IllegalArgumentException("upstream.poll_interval_seconds out of range", e);
            }
            if (pollInterval < 0) {
                throw new IllegalArgumentException("upstream.poll_interval_seconds must be >= 0");
            }
        }

        URI bootstrapUrl = null;
        JsonValue bootVal = obj.get("bootstrap_url");
        if (bootVal instanceof JsonValue.JsonString bs && !bs.value().isBlank()) {
            bootstrapUrl = HostPolicy.validateHttpsUrl(bs.value().trim());
        }

        return new UpstreamConfig(releaseUrl, keys, pollInterval, bootstrapUrl, false);
    }

    private static String findMatchingKeyId(PublicKey pub, List<TrustedKey> fallback, String defaultId) {
        if (fallback != null) {
            for (TrustedKey k : fallback) {
                if (Ed25519Keys.samePublicKey(k.publicKey(), pub)) {
                    return k.keyId();
                }
            }
        }
        return defaultId;
    }

    private static String requireString(JsonValue.JsonObject obj, String key) {
        JsonValue val = obj.get(key);
        if (!(val instanceof JsonValue.JsonString s) || s.value().isBlank()) {
            throw new IllegalArgumentException("Missing required string field 'upstream." + key + "'");
        }
        return s.value().trim();
    }
}
