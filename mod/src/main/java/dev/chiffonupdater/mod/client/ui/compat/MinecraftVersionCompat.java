package dev.chiffonupdater.mod.client.ui.compat;

import net.minecraft.SharedConstants;

/**
 * Stonecutter-preprocessed bridge isolating Minecraft {@code WorldVersion} name accessor changes
 * ({@code getName()} on 1.21.1 vs {@code name()} on 26.x) so loader shells outside {@code mod/src/main}
 * never hardcode version-specific {@code WorldVersion} calls.
 */
public final class MinecraftVersionCompat {
    private MinecraftVersionCompat() {
    }

    public static String currentVersionName() {
        try {
            var current = SharedConstants.getCurrentVersion();
            if (current == null) {
                return "";
            }
            //? if >=26.1 {
            /*return current.name();
            *///?} else {
            return current.getName();
            //?}
        } catch (Throwable ignored) {
            return "";
        }
    }
}
