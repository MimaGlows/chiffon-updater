package dev.chiffonupdater.core.mod;

import java.util.Locale;

/**
 * Loader taxonomy across Minecraft eras (1.7.10 Forge, 1.13–1.20.1 Forge, NeoForge, Fabric, and Vanilla).
 *
 * <p>Pure Java 21 enum with zero Minecraft/NeoForge runtime dependencies, shared across {@code :core},
 * {@code :server}, {@code :cli}, and future standalone launchers.
 */
public enum ModLoaderType {
    NEOFORGE("neoforge", "NeoForge"),
    FORGE("forge", "Forge"),
    FABRIC("fabric", "Fabric"),
    VANILLA("vanilla", "Vanilla"),
    UNKNOWN("unknown", "Unknown");

    private final String jsonValue;
    private final String displayName;

    ModLoaderType(String jsonValue, String displayName) {
        this.jsonValue = jsonValue;
        this.displayName = displayName;
    }

    public String jsonValue() {
        return jsonValue;
    }

    public String displayName() {
        return displayName;
    }

    /**
     * Parses a loader identifier tolerantly (returns {@link #UNKNOWN} for null, blank, or unrecognized values).
     */
    public static ModLoaderType parse(String raw) {
        if (raw == null || raw.isBlank()) {
            return UNKNOWN;
        }
        return switch (raw.trim().toLowerCase(Locale.ROOT)) {
            case "neoforge", "neo_forge", "neo-forge" -> NEOFORGE;
            case "forge", "minecraftforge", "fml" -> FORGE;
            case "fabric", "fabric-loader", "fabric_loader", "fabricloader" -> FABRIC;
            case "vanilla", "minecraft", "none" -> VANILLA;
            default -> UNKNOWN;
        };
    }

    /**
     * Strict parser for declared runtime environments in {@code release.json} / {@code workspace.json} / CLI.
     * Accepts only {@code neoforge}, {@code forge}, {@code fabric}, or {@code vanilla}.
     */
    public static ModLoaderType parseDeclared(String raw) {
        ModLoaderType parsed = parse(raw);
        if (parsed == UNKNOWN) {
            throw new IllegalArgumentException(
                    "Unsupported loader type '" + raw + "' (expected neoforge, forge, fabric, or vanilla)");
        }
        return parsed;
    }

    /**
     * Returns the Modrinth API v2 loader facet/filter slug, or {@code null} for {@link #VANILLA}/{@link #UNKNOWN}.
     */
    public String modrinthLoaderSlug() {
        return switch (this) {
            case NEOFORGE -> "neoforge";
            case FORGE -> "forge";
            case FABRIC -> "fabric";
            case VANILLA, UNKNOWN -> null;
        };
    }

    /**
     * Returns the Modrinth {@code .mrpack} {@code modrinth.index.json} {@code dependencies} key,
     * or {@code null} for {@link #VANILLA}/{@link #UNKNOWN}.
     */
    public String mrpackDependencyKey() {
        return switch (this) {
            case NEOFORGE -> "neoforge";
            case FORGE -> "forge";
            case FABRIC -> "fabric-loader";
            case VANILLA, UNKNOWN -> null;
        };
    }

    /**
     * Returns the Packwiz {@code pack.toml [versions]} key, or {@code null} for {@link #VANILLA}/{@link #UNKNOWN}.
     */
    public String packTomlVersionKey() {
        return switch (this) {
            case NEOFORGE -> "neoforge";
            case FORGE -> "forge";
            case FABRIC -> "fabric";
            case VANILLA, UNKNOWN -> null;
        };
    }

    public boolean requiresLoaderVersion() {
        return this == NEOFORGE || this == FORGE || this == FABRIC;
    }
}
