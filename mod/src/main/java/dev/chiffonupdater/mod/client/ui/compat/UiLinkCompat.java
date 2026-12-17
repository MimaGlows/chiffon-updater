package dev.chiffonupdater.mod.client.ui.compat;

//? if >=26.3 {
/*import com.mojang.blaze3d.Blaze3D;
*///?} else if >=26.1 {
/*import net.minecraft.util.Util;
*///?} else {
import net.minecraft.Util;
//?}
import net.minecraft.client.Minecraft;
import net.minecraft.client.gui.screens.ConfirmLinkScreen;
import net.minecraft.client.gui.screens.Screen;

import java.net.URI;
import java.util.function.Consumer;

/**
 * Stonecutter-preprocessed external link compatibility bridge isolating:
 * <ul>
 *   <li>{@code net.minecraft.Util} (1.21.1) -&gt; {@code net.minecraft.util.Util} (26.1.2) -&gt; {@code Blaze3D.openUri(URI)} (26.3+)</li>
 *   <li>{@code ConfirmLinkScreen.confirmLinkNow(Screen, String)} (1.21.1 / 26.1.2) -&gt;
 *       {@code ConfirmLinkScreen.confirmLinkNow(Screen, URI)} (26.3+)</li>
 * </ul>
 */
public final class UiLinkCompat {
    private UiLinkCompat() {
    }

    public static void confirmLinkNow(Screen parent, URI uri) {
        if (parent == null || uri == null) {
            return;
        }
        //? if >=26.3 {
        /*ConfirmLinkScreen.confirmLinkNow(parent, uri);
        *///?} else {
        ConfirmLinkScreen.confirmLinkNow(parent, uri.toString());
        //?}
    }

    public static void confirmLinkNow(Screen parent, String url) {
        if (parent == null || url == null || url.isBlank()) {
            return;
        }
        String trimmed = url.trim();
        //? if >=26.3 {
        /*try {
            ConfirmLinkScreen.confirmLinkNow(parent, URI.create(trimmed));
        } catch (IllegalArgumentException ignored) {
            // Ignore malformed URLs safely
        }
        *///?} else {
        ConfirmLinkScreen.confirmLinkNow(parent, trimmed);
        //?}
    }

    public static void openLinkWithConfirmAndFallback(
            Minecraft mc,
            Screen returnTo,
            String url,
            Consumer<Throwable> onOpenFailure
    ) {
        if (mc == null || url == null || url.isBlank()) {
            return;
        }
        String trimmed = url.trim();
        //? if >=26.3 {
        /*URI uri;
        try {
            uri = URI.create(trimmed);
        } catch (IllegalArgumentException e) {
            if (onOpenFailure != null) {
                onOpenFailure.accept(e);
            }
            return;
        }
        MinecraftScreenCompat.setScreen(mc, new ConfirmLinkScreen(confirmed -> {
            MinecraftScreenCompat.setScreen(mc, returnTo);
            if (confirmed) {
                try {
                    Blaze3D.openUri(uri);
                } catch (Throwable t) {
                    if (onOpenFailure != null) {
                        onOpenFailure.accept(t);
                    }
                }
            }
        }, uri, true));
        *///?} else {
        MinecraftScreenCompat.setScreen(mc, new ConfirmLinkScreen(confirmed -> {
            MinecraftScreenCompat.setScreen(mc, returnTo);
            if (confirmed) {
                try {
                    Util.getPlatform().openUri(trimmed);
                } catch (Throwable t) {
                    if (onOpenFailure != null) {
                        onOpenFailure.accept(t);
                    }
                }
            }
        }, trimmed, true));
        //?}
    }
}
