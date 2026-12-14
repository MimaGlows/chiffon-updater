package dev.chiffonupdater.core.env;

import dev.chiffonupdater.core.mod.ModLoaderType;

/**
 * Snapshot of the currently running Minecraft, mod loader (NeoForge / Forge / Fabric / Vanilla),
 * and Java runtime environment.
 */
public record RuntimeEnvironment(
        String minecraftVersion,
        ModLoaderType loaderType,
        String loaderVersion,
        int javaFeatureVersion
) {
    /**
     * Backward-compatible 3-argument NeoForge constructor preserved for {@code :neoforge} and existing tests.
     */
    public RuntimeEnvironment(
            String minecraftVersion,
            String neoforgeVersion,
            int javaFeatureVersion
    ) {
        this(minecraftVersion, ModLoaderType.NEOFORGE, neoforgeVersion, javaFeatureVersion);
    }

    public RuntimeEnvironment {
        minecraftVersion = minecraftVersion == null ? "" : minecraftVersion.trim();
        loaderType = loaderType != null ? loaderType : ModLoaderType.UNKNOWN;
        loaderVersion = loaderVersion == null ? "" : loaderVersion.trim();
    }

    /**
     * Legacy accessor preserved for {@code :neoforge}: returns {@link #loaderVersion()} when running
     * on {@link ModLoaderType#NEOFORGE} (or empty string otherwise).
     */
    public String neoforgeVersion() {
        return loaderType == ModLoaderType.NEOFORGE ? loaderVersion : "";
    }

    public String loaderDisplayString() {
        if (loaderType == ModLoaderType.UNKNOWN) {
            return loaderVersion.isEmpty() ? "unknown" : loaderVersion;
        }
        if (loaderVersion.isEmpty()) {
            return loaderType.displayName();
        }
        return loaderType.displayName() + " " + loaderVersion;
    }

    public static int detectCurrentJavaFeatureVersion() {
        return Runtime.version().feature();
    }
}
