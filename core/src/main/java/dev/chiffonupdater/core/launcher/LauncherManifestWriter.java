package dev.chiffonupdater.core.launcher;

import dev.chiffonupdater.core.json.JsonValue;
import dev.chiffonupdater.core.json.JsonWriter;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;

/**
 * Canonical JSON serializer for L0 {@code chiffon-launcher.json} (Schema v1).
 */
public final class LauncherManifestWriter {
    private LauncherManifestWriter() {
    }

    public static JsonValue.JsonObject toJsonObject(LauncherManifest manifest) {
        Objects.requireNonNull(manifest, "manifest");
        Map<String, JsonValue> root = new LinkedHashMap<>();
        root.put("schema_version", JsonValue.JsonNumber.of(manifest.schemaVersion()));
        root.put("key_id", new JsonValue.JsonString(manifest.keyId()));
        root.put("server_id", new JsonValue.JsonString(manifest.serverId()));
        root.put("display_name", new JsonValue.JsonString(manifest.displayName()));
        if (!manifest.tagline().isEmpty()) {
            root.put("tagline", new JsonValue.JsonString(manifest.tagline()));
        }
        if (!manifest.description().isEmpty()) {
            root.put("description", new JsonValue.JsonString(manifest.description()));
        }
        manifest.iconUrl().ifPresent(u -> root.put("icon_url", new JsonValue.JsonString(u.toASCIIString())));
        manifest.bannerUrl().ifPresent(u -> root.put("banner_url", new JsonValue.JsonString(u.toASCIIString())));
        root.put("accent_color", new JsonValue.JsonString(manifest.accentColor()));

        if (!manifest.links().isEmpty()) {
            List<JsonValue> arr = new ArrayList<>(manifest.links().size());
            for (LauncherManifest.ExternalLink link : manifest.links()) {
                Map<String, JsonValue> lo = new LinkedHashMap<>();
                lo.put("id", new JsonValue.JsonString(link.id()));
                lo.put("label", new JsonValue.JsonString(link.label()));
                lo.put("url", new JsonValue.JsonString(link.url().toASCIIString()));
                arr.add(new JsonValue.JsonObject(lo));
            }
            root.put("links", new JsonValue.JsonArray(arr));
        }

        if (!manifest.banners().isEmpty()) {
            List<JsonValue> arr = new ArrayList<>(manifest.banners().size());
            for (LauncherManifest.BannerCard card : manifest.banners()) {
                Map<String, JsonValue> co = new LinkedHashMap<>();
                co.put("id", new JsonValue.JsonString(card.id()));
                co.put("title", new JsonValue.JsonString(card.title()));
                if (!card.subtitle().isEmpty()) {
                    co.put("subtitle", new JsonValue.JsonString(card.subtitle()));
                }
                co.put("image_url", new JsonValue.JsonString(card.imageUrl().toASCIIString()));
                card.linkUrl().ifPresent(u -> co.put("link_url", new JsonValue.JsonString(u.toASCIIString())));
                arr.add(new JsonValue.JsonObject(co));
            }
            root.put("banners", new JsonValue.JsonArray(arr));
        }

        List<JsonValue> profArr = new ArrayList<>(manifest.profiles().size());
        for (LauncherManifest.ProfileEntry p : manifest.profiles()) {
            Map<String, JsonValue> po = new LinkedHashMap<>();
            po.put("id", new JsonValue.JsonString(p.id()));
            po.put("name", new JsonValue.JsonString(p.name()));
            po.put("channel", new JsonValue.JsonString(p.channel()));
            po.put("release_url", new JsonValue.JsonString(p.releaseUrl().toASCIIString()));
            p.verifyUrl().ifPresent(u -> po.put("verify_url", new JsonValue.JsonString(u.toASCIIString())));
            p.gameEndpoint().ifPresent(ep -> po.put("game_endpoint", ep.toJsonObject()));
            p.environment().filter(e -> !e.isEmpty()).ifPresent(env -> po.put("environment", env.toJsonObject()));
            po.put("default_profile", JsonValue.JsonBoolean.of(p.defaultProfile()));
            profArr.add(new JsonValue.JsonObject(po));
        }
        root.put("profiles", new JsonValue.JsonArray(profArr));

        manifest.statusUrl().ifPresent(u -> root.put("status_url", new JsonValue.JsonString(u.toASCIIString())));
        return new JsonValue.JsonObject(root);
    }

    public static byte[] toPrettyUtf8Bytes(LauncherManifest manifest) {
        return JsonWriter.writePrettyBytes(toJsonObject(manifest));
    }
}
