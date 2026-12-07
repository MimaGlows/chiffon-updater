package dev.chiffonupdater.core.manifest;

import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;

/**
 * Fixed top-level optional content categories (v0.2.1 UX-OPT-001).
 *
 * <p>{@link #SHADERPACK}, {@link #RESOURCEPACK}, {@link #MOD}, and {@link #SAVES} are the four fixed
 * user-facing folders; {@link #OTHER} is a compatibility fallback solely for legacy releases whose
 * entries cannot be classified into the four standard folders.
 */
public enum OptionalCategory {
    SHADERPACK("SHADERPACK", "shaderpacks", ApplyMode.RELOAD_RESOURCES, true, "光影包", "Shader Packs"),
    RESOURCEPACK("RESOURCEPACK", "resourcepacks", ApplyMode.RELOAD_RESOURCES, true, "资源包", "Resource Packs"),
    MOD("MOD", "mods", ApplyMode.RESTART, true, "模组", "Mods"),
    SAVES("SAVES", "saves", ApplyMode.IMMEDIATE, true, "存档", "Saves"),
    OTHER("OTHER", "", ApplyMode.RESTART, false, "其他", "Other");

    public static final List<OptionalCategory> STANDARD_FOLDERS = List.of(
            SHADERPACK,
            RESOURCEPACK,
            MOD,
            SAVES
    );

    private final String jsonValue;
    private final String targetDir;
    private final ApplyMode defaultApplyMode;
    private final boolean standardFolder;
    private final String defaultZhName;
    private final String defaultEnName;

    OptionalCategory(
            String jsonValue,
            String targetDir,
            ApplyMode defaultApplyMode,
            boolean standardFolder,
            String defaultZhName,
            String defaultEnName
    ) {
        this.jsonValue = jsonValue;
        this.targetDir = targetDir;
        this.defaultApplyMode = defaultApplyMode;
        this.standardFolder = standardFolder;
        this.defaultZhName = defaultZhName;
        this.defaultEnName = defaultEnName;
    }

    public String jsonValue() {
        return jsonValue;
    }

    public String targetDir() {
        return targetDir;
    }

    public ApplyMode defaultApplyMode() {
        return defaultApplyMode;
    }

    public boolean isStandardFolder() {
        return standardFolder;
    }

    public Map<String, String> defaultLocalizedName() {
        Map<String, String> map = new LinkedHashMap<>();
        map.put("zh_cn", defaultZhName);
        map.put("en_us", defaultEnName);
        return Map.copyOf(map);
    }

    public String defaultNameFor(String locale) {
        if (locale != null && locale.toLowerCase(Locale.ROOT).startsWith("zh")) {
            return defaultZhName;
        }
        return defaultEnName;
    }

    /**
     * Deterministic compatibility optional-group ID for newly created v0.2.1 RAW optional items
     * without an explicit legacy group.
     */
    public String compatGroupId() {
        return "opt-cat-" + name().toLowerCase(Locale.ROOT);
    }

    public static OptionalCategory parse(String raw) {
        if (raw == null || raw.isBlank()) {
            throw new IllegalArgumentException("Optional category must not be blank");
        }
        return switch (raw.trim().toLowerCase(Locale.ROOT)) {
            case "shaderpack", "shaderpacks", "shader", "shaders" -> SHADERPACK;
            case "resourcepack", "resourcepacks", "resource", "resources" -> RESOURCEPACK;
            case "mod", "mods" -> MOD;
            case "saves", "save", "world", "worlds" -> SAVES;
            case "other" -> OTHER;
            default -> throw new IllegalArgumentException(
                    "Unknown optional category '" + raw + "' (expected SHADERPACK | RESOURCEPACK | MOD | SAVES | OTHER)"
            );
        };
    }

    public static OptionalCategory inferFromTargetPath(String targetRelPath) {
        if (targetRelPath == null || targetRelPath.isBlank()) {
            return OTHER;
        }
        String norm = targetRelPath.replace('\\', '/').trim().toLowerCase(Locale.ROOT);
        if (norm.startsWith("shaderpacks/") || norm.equals("shaderpacks")) {
            return SHADERPACK;
        }
        if (norm.startsWith("resourcepacks/") || norm.equals("resourcepacks")) {
            return RESOURCEPACK;
        }
        if (norm.startsWith("mods/") || norm.equals("mods")) {
            return MOD;
        }
        if (norm.startsWith("saves/") || norm.equals("saves")) {
            return SAVES;
        }
        return OTHER;
    }
}
