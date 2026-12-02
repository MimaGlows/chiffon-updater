package dev.chiffonupdater.neoforge.client.ui.bg;

import net.minecraft.client.gui.GuiGraphics;

/**
 * Pure client-side background renderer contract for {@code UpdaterLoadingScreen} and {@code UpdaterErrorScreen}.
 *
 * <p>Strictly contains ZERO MCEF or Chromium types so the loading screen never loads optional MCEF classes
 * unless the soft-bridge adapter is explicitly activated.
 */
public interface BackgroundRenderer extends AutoCloseable {

    /**
     * Renders the full-screen background (aspect-ratio-preserving Cover mode).
     */
    void render(GuiGraphics graphics, int screenWidth, int screenHeight, float partialTick);

    /**
     * Notifies the renderer when the pre-download agreement gate has been accepted (or skipped when absent),
     * allowing a {@code remote_url} primary layer to activate only after agreement acceptance.
     */
    default void onAgreementStateChanged(boolean agreementAcceptedOrNotRequired) {
    }

    /**
     * Notifies the renderer if the player toggled {@code disable_web_background} in settings.
     */
    default void onDisableWebBackgroundChanged(boolean disableWebBackground) {
    }

    /**
     * Releases textures and closes only resources owned by this renderer instance.
     */
    @Override
    void close();
}
