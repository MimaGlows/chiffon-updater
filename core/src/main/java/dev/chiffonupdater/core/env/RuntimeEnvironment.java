package dev.chiffonupdater.core.env;

/**
 * Snapshot of the currently running Minecraft, NeoForge loader, and Java runtime environment.
 */
public record RuntimeEnvironment(
        String minecraftVersion,
        String neoforgeVersion,
        int javaFeatureVersion
) {
    public RuntimeEnvironment {
        minecraftVersion = minecraftVersion == null ? "" : minecraftVersion.trim();
        neoforgeVersion = neoforgeVersion == null ? "" : neoforgeVersion.trim();
    }

    public static int detectCurrentJavaFeatureVersion() {
        return Runtime.version().feature();
    }
}
