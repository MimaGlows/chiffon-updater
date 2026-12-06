package dev.chiffonupdater.core.bootstrap;

import dev.chiffonupdater.core.config.BackgroundConfig;
import dev.chiffonupdater.core.config.BrandingConfig;
import dev.chiffonupdater.core.config.MirrorSpec;
import dev.chiffonupdater.core.config.ThemeConfig;
import dev.chiffonupdater.core.config.UpdaterConfig;
import dev.chiffonupdater.core.config.VerifyConfig;
import dev.chiffonupdater.core.crypto.Ed25519Keys;
import dev.chiffonupdater.core.crypto.TrustedKey;
import dev.chiffonupdater.core.json.JsonValue;

import java.net.URI;
import java.security.PublicKey;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;
import java.util.Set;

/**
 * Validated representation of a Key A signed {@code chiffon.json} bootstrap discovery document.
 */
public record BootstrapManifest(
        int schemaVersion,
        String packName,
        Optional<String> keyId,
        URI releaseUrl,
        List<MirrorSpec> mirrors,
        List<String> allowedHosts,
        VerifyConfig verify,
        Optional<String> packId,
        boolean allowSignedHttp,
        boolean allowOfflineFallback
) {
    public static final int CURRENT_SCHEMA_VERSION = 1;

    public BootstrapManifest(
            int schemaVersion,
            String packName,
            Optional<String> keyId,
            URI releaseUrl,
            List<MirrorSpec> mirrors,
            List<String> allowedHosts,
            VerifyConfig verify,
            Optional<String> packId
    ) {
        this(schemaVersion, packName, keyId, releaseUrl, mirrors, allowedHosts, verify, packId, false, false);
    }

    public BootstrapManifest(
            int schemaVersion,
            String packName,
            Optional<String> keyId,
            URI releaseUrl,
            List<MirrorSpec> mirrors,
            List<String> allowedHosts,
            VerifyConfig verify
    ) {
        this(schemaVersion, packName, keyId, releaseUrl, mirrors, allowedHosts, verify, Optional.empty(), false, false);
    }

    public BootstrapManifest {
        Objects.requireNonNull(packName, "packName");
        keyId = Objects.requireNonNullElse(keyId, Optional.empty());
        Objects.requireNonNull(releaseUrl, "releaseUrl");
        mirrors = List.copyOf(Objects.requireNonNull(mirrors, "mirrors"));
        allowedHosts = List.copyOf(Objects.requireNonNull(allowedHosts, "allowedHosts"));
        verify = Objects.requireNonNullElse(verify, VerifyConfig.DISABLED);
        packId = Objects.requireNonNullElse(packId, Optional.empty());
    }

    public String effectiveKeyId(PublicKey keyA) {
        Objects.requireNonNull(keyA, "keyA");
        if (keyId.isPresent() && !keyId.get().isBlank()) {
            return keyId.get();
        }
        String shortFp = Ed25519Keys.shortFingerprint(keyA);
        return "bootstrap-" + shortFp.substring(0, 8);
    }

    /**
     * Converts this verified bootstrap manifest + its Key A public key into an initial {@link UpdaterConfig}
     * compatible with {@code config/chiffon-updater.json}.
     */
    public UpdaterConfig toUpdaterConfig(PublicKey keyA) {
        Objects.requireNonNull(keyA, "keyA");
        TrustedKey trustedKey = TrustedKey.of(effectiveKeyId(keyA), keyA);
        List<URI> mirrorUris = mirrors.stream().map(MirrorSpec::baseUrl).toList();
        return new UpdaterConfig(
                UpdaterConfig.CURRENT_CONFIG_VERSION,
                packName,
                releaseUrl,
                List.of(trustedKey),
                allowedHosts,
                mirrorUris,
                UpdaterConfig.DEFAULT_CONCURRENCY,
                false,
                ThemeConfig.DEFAULT,
                true,
                UpdaterConfig.DEFAULT_CHANNEL,
                verify,
                mirrors,
                BackgroundConfig.EMPTY,
                BrandingConfig.EMPTY,
                packId,
                allowSignedHttp,
                allowOfflineFallback
        );
    }

    public List<String> mirrorHosts() {
        Set<String> hosts = new LinkedHashSet<>();
        for (MirrorSpec m : mirrors) {
            if (m.baseUrl().getHost() != null && !m.baseUrl().getHost().isBlank()) {
                hosts.add(m.baseUrl().getHost());
            }
        }
        return List.copyOf(hosts);
    }

    /**
     * Serializes this bootstrap manifest into canonical {@code chiffon.json} object representation.
     */
    public JsonValue.JsonObject toJsonObject() {
        Map<String, JsonValue> root = new LinkedHashMap<>();
        root.put("schema_version", JsonValue.JsonNumber.of(schemaVersion));
        root.put("pack_name", new JsonValue.JsonString(packName));
        if (packId.isPresent() && !packId.get().isBlank()) {
            root.put("pack_id", new JsonValue.JsonString(packId.get()));
        }
        if (keyId.isPresent() && !keyId.get().isBlank()) {
            root.put("key_id", new JsonValue.JsonString(keyId.get()));
        }
        root.put("release_url", new JsonValue.JsonString(releaseUrl.toASCIIString()));

        if (!mirrors.isEmpty()) {
            List<JsonValue> mirrorArr = new ArrayList<>(mirrors.size());
            for (MirrorSpec m : mirrors) {
                Map<String, JsonValue> mo = new LinkedHashMap<>();
                mo.put("id", new JsonValue.JsonString(m.id()));
                mo.put("label", new JsonValue.JsonString(m.label()));
                mo.put("base_url", new JsonValue.JsonString(m.baseUrl().toASCIIString()));
                mirrorArr.add(new JsonValue.JsonObject(mo));
            }
            root.put("mirrors", new JsonValue.JsonArray(mirrorArr));
        }

        List<JsonValue> hostArr = new ArrayList<>(allowedHosts.size());
        for (String h : allowedHosts) {
            hostArr.add(new JsonValue.JsonString(h));
        }
        root.put("allowed_hosts", new JsonValue.JsonArray(hostArr));

        if (verify.isConfigured()) {
            root.put("verify_url", new JsonValue.JsonString(verify.verifyUrl().orElseThrow().toASCIIString()));
            root.put("verify_public_key", new JsonValue.JsonString(
                    Ed25519Keys.encodePublicKeyBase64(verify.verifyPublicKey().orElseThrow())
            ));
            root.put("verify_required", new JsonValue.JsonBoolean(verify.verifyRequired()));
        }
        if (allowSignedHttp) {
            root.put("allow_signed_http", new JsonValue.JsonBoolean(true));
        }
        if (allowOfflineFallback) {
            root.put("allow_offline_fallback", new JsonValue.JsonBoolean(true));
        }
        return new JsonValue.JsonObject(root);
    }
}
