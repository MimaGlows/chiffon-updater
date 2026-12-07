package dev.chiffonupdater.neoforge.client.ui.bg;

import dev.chiffonupdater.core.config.BackgroundConfig;
import dev.chiffonupdater.core.security.HostPolicy;
import dev.chiffonupdater.neoforge.client.runtime.UpdaterFileLogger;
import net.minecraft.client.gui.GuiGraphics;
import net.neoforged.fml.ModList;

import java.nio.file.Files;
import java.nio.file.Path;

/**
 * Coordinates the two-tier Minecraft loading-screen background:
 * <ol>
 *   <li>Primary layer: optional MCEF soft-bridge ({@link McefBackgroundRenderer}) when MCEF is installed,
 *       initialized, enabled by user preference, and passes all security/agreement gates.</li>
 *   <li>Fallback layer: {@link SlideshowBackgroundRenderer} (multi-image Cover slideshow with VRAM <= 2 textures,
 *       downward compatible with legacy {@code background.png} and built-in dark backdrop).</li>
 * </ol>
 */
public final class LayeredBackgroundController implements BackgroundRenderer {
    private final Path instanceRoot;
    private final Path backgroundDir;
    private final BackgroundConfig config;
    private final HostPolicy hostPolicy;
    private final UpdaterFileLogger logger;
    private final SlideshowBackgroundRenderer fallbackRenderer;

    private boolean disableWebBackground;
    private boolean agreementAcceptedOrNotRequired;
    private boolean mcefAttempted;
    private boolean mcefMarkedHealthy;
    private McefBackgroundRenderer mcefRenderer;

    public LayeredBackgroundController(
            Path instanceRoot,
            BackgroundConfig config,
            HostPolicy hostPolicy,
            boolean disableWebBackground,
            boolean initialAgreementAccepted,
            UpdaterFileLogger logger
    ) {
        this.instanceRoot = instanceRoot.toAbsolutePath().normalize();
        this.backgroundDir = this.instanceRoot
                .resolve("config")
                .resolve("chiffon-updater");
        this.config = config != null ? config : BackgroundConfig.EMPTY;
        this.hostPolicy = hostPolicy;
        this.disableWebBackground = disableWebBackground;
        this.agreementAcceptedOrNotRequired = initialAgreementAccepted;
        this.logger = logger;
        this.fallbackRenderer = new SlideshowBackgroundRenderer(
                instanceRoot,
                this.config.fallback().orElse(null),
                logger
        );
    }

    @Override
    public void onAgreementStateChanged(boolean accepted) {
        boolean prev = this.agreementAcceptedOrNotRequired;
        this.agreementAcceptedOrNotRequired = accepted;
        if (!prev && accepted && mcefRenderer == null) {
            // Re-allow primary evaluation once agreement is accepted (for remote_url mode)
            this.mcefAttempted = false;
        }
    }

    @Override
    public void onDisableWebBackgroundChanged(boolean disabled) {
        this.disableWebBackground = disabled;
        if (disabled && mcefRenderer != null) {
            mcefRenderer.close();
            mcefRenderer = null;
        } else if (!disabled && mcefRenderer == null) {
            this.mcefAttempted = false;
        }
    }

    @Override
    public void render(GuiGraphics graphics, int screenWidth, int screenHeight, float partialTick) {
        if (screenWidth <= 0 || screenHeight <= 0) {
            return;
        }

        if (!mcefAttempted && mcefRenderer == null) {
            maybeActivateMcef(screenWidth, screenHeight);
        }

        if (mcefRenderer != null) {
            if (mcefRenderer.isFailed()) {
                mcefRenderer.close();
                mcefRenderer = null;
            } else {
                // Draw slideshow underneath until MCEF produces its first valid OpenGL frame (zero black flash)
                if (!mcefRenderer.isReadyToDisplay()) {
                    fallbackRenderer.render(graphics, screenWidth, screenHeight, partialTick);
                } else if (!mcefMarkedHealthy) {
                    mcefMarkedHealthy = true;
                    McefCrashGuard.markHealthy(instanceRoot);
                }
                mcefRenderer.render(graphics, screenWidth, screenHeight, partialTick);
                return;
            }
        }

        fallbackRenderer.render(graphics, screenWidth, screenHeight, partialTick);
    }

    private boolean isSlideshowInteractive() {
        return (mcefRenderer == null || mcefRenderer.isFailed() || !mcefRenderer.isReadyToDisplay())
                && fallbackRenderer.supportsInteractiveSlideshow();
    }

    @Override
    public boolean supportsInteractiveSlideshow() {
        return isSlideshowInteractive();
    }

    @Override
    public SlideshowHudSnapshot slideshowHudSnapshot() {
        return isSlideshowInteractive() ? fallbackRenderer.slideshowHudSnapshot() : SlideshowHudSnapshot.EMPTY;
    }

    @Override
    public void nextSlide() {
        if (isSlideshowInteractive()) {
            fallbackRenderer.nextSlide();
        }
    }

    @Override
    public void prevSlide() {
        if (isSlideshowInteractive()) {
            fallbackRenderer.prevSlide();
        }
    }

    @Override
    public void jumpToSlide(int index) {
        if (isSlideshowInteractive()) {
            fallbackRenderer.jumpToSlide(index);
        }
    }

    @Override
    public boolean onSlideshowPointerDown(double mouseX, double mouseY, int button, int screenWidth, int screenHeight) {
        return isSlideshowInteractive()
                && fallbackRenderer.onSlideshowPointerDown(mouseX, mouseY, button, screenWidth, screenHeight);
    }

    @Override
    public boolean onSlideshowPointerDrag(double mouseX, double mouseY, int button, int screenWidth, int screenHeight) {
        return isSlideshowInteractive()
                && fallbackRenderer.onSlideshowPointerDrag(mouseX, mouseY, button, screenWidth, screenHeight);
    }

    @Override
    public boolean onSlideshowPointerUp(double mouseX, double mouseY, int button, int screenWidth, int screenHeight) {
        return isSlideshowInteractive()
                && fallbackRenderer.onSlideshowPointerUp(mouseX, mouseY, button, screenWidth, screenHeight);
    }

    @Override
    public boolean onSlideshowKeyPressed(int keyCode) {
        return isSlideshowInteractive() && fallbackRenderer.onSlideshowKeyPressed(keyCode);
    }

    private void maybeActivateMcef(int screenWidth, int screenHeight) {
        mcefAttempted = true;
        if (config.primary().isEmpty()) {
            return;
        }
        BackgroundConfig.PrimaryMcefConfig primary = config.primary().get();
        boolean mcefLoaded = isMcefModLoadedSafe();
        boolean mcefInit = mcefLoaded && McefBackgroundRenderer.isMcefRuntimeInitialized();
        Path localHtmlPath = null;
        boolean localExists = false;
        if (primary.mode() == BackgroundConfig.McefMode.LOCAL_HTML && primary.entry() != null) {
            localHtmlPath = backgroundDir.resolve(primary.entry()).normalize();
            localExists = localHtmlPath.startsWith(backgroundDir) && Files.isRegularFile(localHtmlPath);
        }

        BackgroundConfig.PrimaryActivationDecision decision = BackgroundConfig.evaluatePrimaryActivation(
                config,
                disableWebBackground,
                mcefLoaded,
                mcefInit,
                localExists,
                agreementAcceptedOrNotRequired,
                hostPolicy
        );

        if (!decision.allowMcef()) {
            if (logger != null && !"no_primary_configured".equals(decision.fallbackReason())) {
                logger.info("MCEF primary background inactive (" + decision.fallbackReason() + "); using slideshow fallback");
            }
            return;
        }

        String targetUrl = primary.mode() == BackgroundConfig.McefMode.LOCAL_HTML
                ? localHtmlPath.toUri().toASCIIString()
                : primary.remoteUrl().toASCIIString();

        if (McefCrashGuard.recordAttemptAndCheckAutoDisable(instanceRoot)) {
            this.disableWebBackground = true;
            if (logger != null) {
                logger.warn("Detected repeated unclean MCEF startup crashes; auto-disabled web background and fell back to slideshow (F-09)");
            }
            return;
        }

        McefBackgroundRenderer candidate = new McefBackgroundRenderer(
                targetUrl,
                primary.muted(),
                primary.fpsLimit(),
                logger
        );
        if (candidate.tryStart(screenWidth, screenHeight)) {
            this.mcefRenderer = candidate;
            if (logger != null) {
                logger.info("Activated MCEF primary background (mode=" + primary.mode().jsonValue()
                        + ", muted=" + primary.muted() + ", fps_limit=" + primary.fpsLimit() + ")");
            }
        } else {
            McefCrashGuard.markHealthy(instanceRoot);
        }
    }

    private static boolean isMcefModLoadedSafe() {
        try {
            ModList list = ModList.get();
            return list != null && list.isLoaded("mcef");
        } catch (Throwable t) {
            return false;
        }
    }

    @Override
    public void close() {
        if (mcefRenderer != null) {
            mcefRenderer.close();
            mcefRenderer = null;
        }
        fallbackRenderer.close();
    }
}
