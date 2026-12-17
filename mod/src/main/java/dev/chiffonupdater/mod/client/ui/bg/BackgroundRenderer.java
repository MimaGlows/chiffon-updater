package dev.chiffonupdater.mod.client.ui.bg;

import dev.chiffonupdater.mod.client.ui.compat.UiCanvasAdapter;

/**
 * Pure client-side background renderer contract for {@code UpdaterLoadingScreen} and {@code UpdaterErrorScreen}.
 *
 * <p>Strictly contains ZERO MCEF or Chromium types so the loading screen never loads optional MCEF classes
 * unless the soft-bridge adapter is explicitly activated.
 */
public interface BackgroundRenderer extends AutoCloseable {

    /**
     * Snapshot of slideshow pagination state for rendering stationary navigation arrows & synced indicator pills.
     */
    record SlideshowHudSnapshot(
            boolean interactive,
            int slideCount,
            int activeIndex,
            int outgoingIndex,
            double indicatorProgress
    ) {
        public static final SlideshowHudSnapshot EMPTY = new SlideshowHudSnapshot(false, 0, -1, -1, 1.0);
    }

    /**
     * Renders the full-screen background (aspect-ratio-preserving Cover mode).
     */
    void render(UiCanvasAdapter canvas, int screenWidth, int screenHeight, float partialTick);

    default boolean supportsInteractiveSlideshow() {
        return false;
    }

    default SlideshowHudSnapshot slideshowHudSnapshot() {
        return SlideshowHudSnapshot.EMPTY;
    }

    default void nextSlide() {
    }

    default void prevSlide() {
    }

    default void jumpToSlide(int index) {
    }

    default boolean onSlideshowPointerDown(double mouseX, double mouseY, int button, int screenWidth, int screenHeight) {
        return false;
    }

    default boolean onSlideshowPointerDrag(double mouseX, double mouseY, int button, int screenWidth, int screenHeight) {
        return false;
    }

    default boolean onSlideshowPointerUp(double mouseX, double mouseY, int button, int screenWidth, int screenHeight) {
        return false;
    }

    default boolean onSlideshowKeyPressed(int keyCode) {
        return false;
    }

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
