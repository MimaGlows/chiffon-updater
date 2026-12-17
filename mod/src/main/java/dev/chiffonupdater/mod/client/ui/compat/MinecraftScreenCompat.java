package dev.chiffonupdater.mod.client.ui.compat;

import net.minecraft.client.Minecraft;
import net.minecraft.client.gui.screens.Screen;

/**
 * Stonecutter-preprocessed bridge isolating Minecraft 26.3's relocation of active screen and
 * overlay management from {@code Minecraft} onto {@code Minecraft#gui} ({@code net.minecraft.client.gui.Gui}).
 */
public final class MinecraftScreenCompat {
    private MinecraftScreenCompat() {
    }

    public static Screen currentScreen(Minecraft mc) {
        if (mc == null) {
            return null;
        }
        //? if >=26.3 {
        /*return mc.gui != null ? mc.gui.screen() : null;
        *///?} else {
        return mc.screen;
        //?}
    }

    public static void setScreen(Screen screen) {
        setScreen(Minecraft.getInstance(), screen);
    }

    public static void setScreen(Minecraft mc, Screen screen) {
        if (mc == null) {
            return;
        }
        //? if >=26.3 {
        /*if (mc.gui != null) {
            mc.gui.setScreen(screen);
        }
        *///?} else {
        mc.setScreen(screen);
        //?}
    }

    public static boolean hasOverlay(Minecraft mc) {
        if (mc == null) {
            return false;
        }
        //? if >=26.3 {
        /*return mc.gui != null && mc.gui.overlay() != null;
        *///?} else {
        return mc.getOverlay() != null;
        //?}
    }
}
