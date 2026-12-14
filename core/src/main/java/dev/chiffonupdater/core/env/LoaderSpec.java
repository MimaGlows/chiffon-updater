package dev.chiffonupdater.core.env;

import dev.chiffonupdater.core.json.JsonValue;
import dev.chiffonupdater.core.mod.ModLoaderType;

import java.util.LinkedHashMap;
import java.util.Map;
import java.util.Objects;

/**
 * Standardized mod loader declaration shared across {@code release.json}, {@code workspace.json},
 * {@code pack.toml}, and {@code .mrpack} exports:
 * {@code { "type": "forge" | "neoforge" | "fabric" | "vanilla", "version": "<loaderVersion>" }}.
 */
public record LoaderSpec(
        ModLoaderType type,
        String version
) {
    public static final LoaderSpec VANILLA = new LoaderSpec(ModLoaderType.VANILLA, "");

    public LoaderSpec {
        Objects.requireNonNull(type, "type");
        if (type == ModLoaderType.UNKNOWN) {
            throw new IllegalArgumentException("LoaderSpec type must be neoforge, forge, fabric, or vanilla");
        }
        version = version == null ? "" : version.trim();
        if (type == ModLoaderType.VANILLA) {
            version = "";
        }
    }

    public static LoaderSpec of(String rawType, String version) {
        ModLoaderType parsed = ModLoaderType.parseDeclared(rawType);
        return new LoaderSpec(parsed, version);
    }

    public static LoaderSpec neoforge(String version) {
        return new LoaderSpec(ModLoaderType.NEOFORGE, version);
    }

    public static LoaderSpec forge(String version) {
        return new LoaderSpec(ModLoaderType.FORGE, version);
    }

    public static LoaderSpec fabric(String version) {
        return new LoaderSpec(ModLoaderType.FABRIC, version);
    }

    public static LoaderSpec vanilla() {
        return VANILLA;
    }

    public JsonValue.JsonObject toJsonObject() {
        Map<String, JsonValue> obj = new LinkedHashMap<>();
        obj.put("type", new JsonValue.JsonString(type.jsonValue()));
        obj.put("version", new JsonValue.JsonString(version));
        return new JsonValue.JsonObject(obj);
    }

    public String displayString() {
        if (version.isEmpty()) {
            return type.displayName();
        }
        return type.displayName() + " " + version;
    }
}
