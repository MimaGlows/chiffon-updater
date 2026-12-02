package dev.chiffonupdater.core.manifest;

import java.util.List;
import java.util.Locale;

/**
 * Declares how changes to a managed file or optional content group take effect on the client (OPT-001).
 */
public enum ApplyMode {
    /**
     * Takes effect immediately on next UI/asset read without restarting or reloading resource packs.
     */
    IMMEDIATE("immediate", 0),

    /**
     * Takes effect by invoking {@code Minecraft.reloadResourcePacks()} without restarting the game
     * (typical for {@code resourcepacks/} and {@code shaderpacks/}).
     */
    RELOAD_RESOURCES("reload_resources", 1),

    /**
     * Requires a full game restart (mandatory for {@code mods/}, {@code config/}, {@code defaultconfigs/}, FFmpeg, etc.).
     */
    RESTART("restart", 2);

    private final String jsonValue;
    private final int severity;

    ApplyMode(String jsonValue, int severity) {
        this.jsonValue = jsonValue;
        this.severity = severity;
    }

    public String jsonValue() {
        return jsonValue;
    }

    public boolean requiresRestart() {
        return this == RESTART;
    }

    public static ApplyMode parse(String raw) {
        if (raw == null || raw.isBlank()) {
            throw new IllegalArgumentException("apply_mode must not be blank");
        }
        String normalized = raw.trim().toLowerCase(Locale.ROOT);
        for (ApplyMode mode : values()) {
            if (mode.jsonValue.equals(normalized)) {
                return mode;
            }
        }
        throw new IllegalArgumentException(
                "Invalid apply_mode '" + raw + "' (expected one of: restart, reload_resources, immediate)"
        );
    }

    public static ApplyMode stricter(ApplyMode a, ApplyMode b) {
        if (a == null) {
            return b != null ? b : RESTART;
        }
        if (b == null) {
            return a;
        }
        return a.severity >= b.severity ? a : b;
    }

    public static ApplyMode inferFromPath(String relativePath) {
        if (relativePath == null) {
            return RESTART;
        }
        String norm = relativePath.replace('\\', '/').toLowerCase(Locale.ROOT);
        while (norm.startsWith("./")) {
            norm = norm.substring(2);
        }
        if (norm.startsWith("resourcepacks/") || norm.equals("resourcepacks")
                || norm.startsWith("shaderpacks/") || norm.equals("shaderpacks")) {
            return RELOAD_RESOURCES;
        }
        return RESTART;
    }

    public static ApplyMode inferFromPrefixes(List<String> pathPrefixes) {
        if (pathPrefixes == null || pathPrefixes.isEmpty()) {
            return RESTART;
        }
        ApplyMode result = IMMEDIATE;
        for (String prefix : pathPrefixes) {
            result = stricter(result, inferFromPath(prefix));
        }
        return result;
    }
}
