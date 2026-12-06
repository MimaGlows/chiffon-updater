package dev.chiffonupdater.core.config;

import dev.chiffonupdater.core.crypto.Ed25519Keys;
import dev.chiffonupdater.core.crypto.TrustedKey;
import dev.chiffonupdater.core.download.AtomicFileOps;
import dev.chiffonupdater.core.json.JsonValue;
import dev.chiffonupdater.core.json.JsonWriter;

import java.io.IOException;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;

/**
 * Canonical JSON serializer and atomic writer for {@code config/chiffon-updater.json}.
 * Always round-trip validates serialized bytes through {@link UpdaterConfigLoader#parse(byte[])}
 * before writing to disk.
 */
public final class UpdaterConfigWriter {
    private UpdaterConfigWriter() {
    }

    public static JsonValue.JsonObject toJsonObject(UpdaterConfig config) {
        Objects.requireNonNull(config, "config");
        Map<String, JsonValue> root = new LinkedHashMap<>();
        root.put("config_version", JsonValue.JsonNumber.of(config.configVersion()));
        root.put("pack_name", new JsonValue.JsonString(config.packName()));
        config.packId().ifPresent(pid -> root.put("pack_id", new JsonValue.JsonString(pid)));
        root.put("release_url", new JsonValue.JsonString(config.releaseUrl().toASCIIString()));

        List<JsonValue> keysArr = new ArrayList<>(config.trustedKeys().size());
        for (TrustedKey key : config.trustedKeys()) {
            Map<String, JsonValue> keyObj = new LinkedHashMap<>();
            keyObj.put("key_id", new JsonValue.JsonString(key.keyId()));
            keyObj.put("public_key", new JsonValue.JsonString(key.publicKeyBase64()));
            keysArr.add(new JsonValue.JsonObject(keyObj));
        }
        root.put("trusted_keys", new JsonValue.JsonArray(keysArr));

        List<JsonValue> hostsArr = new ArrayList<>(config.allowedHosts().size());
        for (String host : config.allowedHosts()) {
            hostsArr.add(new JsonValue.JsonString(host));
        }
        root.put("allowed_hosts", new JsonValue.JsonArray(hostsArr));

        if (!config.mirrorSpecs().isEmpty()) {
            List<JsonValue> mirrorsArr = new ArrayList<>(config.mirrorSpecs().size());
            for (MirrorSpec m : config.mirrorSpecs()) {
                Map<String, JsonValue> mo = new LinkedHashMap<>();
                mo.put("id", new JsonValue.JsonString(m.id()));
                mo.put("label", new JsonValue.JsonString(m.label()));
                mo.put("base_url", new JsonValue.JsonString(m.baseUrl().toASCIIString()));
                mirrorsArr.add(new JsonValue.JsonObject(mo));
            }
            root.put("mirrors", new JsonValue.JsonArray(mirrorsArr));
        }

        root.put("concurrency", JsonValue.JsonNumber.of(config.concurrency()));
        root.put("optional_groups", new JsonValue.JsonBoolean(config.optionalGroups()));

        Map<String, JsonValue> themeObj = new LinkedHashMap<>();
        themeObj.put("accent", new JsonValue.JsonString(config.theme().accent()));
        root.put("theme", new JsonValue.JsonObject(themeObj));

        root.put("restart_after_update", new JsonValue.JsonBoolean(config.restartAfterUpdate()));
        root.put("channel", new JsonValue.JsonString(config.channel()));
        if (config.allowSignedHttp()) {
            root.put("allow_signed_http", new JsonValue.JsonBoolean(true));
        }
        if (config.allowOfflineFallback()) {
            root.put("allow_offline_fallback", new JsonValue.JsonBoolean(true));
        }

        VerifyConfig verify = config.verify();
        if (verify.isConfigured()) {
            root.put("verify_url", new JsonValue.JsonString(verify.verifyUrl().orElseThrow().toASCIIString()));
            if (verify.verifyPublicKeys().size() > 1) {
                List<JsonValue> vkArr = new ArrayList<>(verify.verifyPublicKeys().size());
                for (java.security.PublicKey vk : verify.verifyPublicKeys()) {
                    vkArr.add(new JsonValue.JsonString(Ed25519Keys.encodePublicKeyBase64(vk)));
                }
                root.put("verify_public_keys", new JsonValue.JsonArray(vkArr));
            } else {
                root.put("verify_public_key", new JsonValue.JsonString(
                        Ed25519Keys.encodePublicKeyBase64(verify.verifyPublicKey().orElseThrow())
                ));
            }
            root.put("verify_required", new JsonValue.JsonBoolean(verify.verifyRequired()));
        }

        return new JsonValue.JsonObject(root);
    }

    public static byte[] toValidatedPrettyBytes(UpdaterConfig config) {
        byte[] bytes = JsonWriter.writePrettyBytes(toJsonObject(config));
        UpdaterConfigLoader.parse(bytes);
        return bytes;
    }

    /**
     * Atomically writes {@code config} to {@code targetPath} after strict {@link UpdaterConfigLoader}
     * round-trip validation. Never touches {@code config/chiffon-updater-user.json}.
     */
    public static void writeAtomically(Path targetPath, UpdaterConfig config) throws IOException {
        Objects.requireNonNull(targetPath, "targetPath");
        byte[] bytes = toValidatedPrettyBytes(config);
        AtomicFileOps.writeAtomically(targetPath, bytes);
    }
}
