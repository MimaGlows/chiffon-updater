package dev.chiffonupdater.mod.client.ui.bg;

import dev.chiffonupdater.client.port.ClientLogger;
import dev.chiffonupdater.client.port.PlatformEnvironment;
import dev.chiffonupdater.client.port.UiScheduler;
import dev.chiffonupdater.client.port.WebBackgroundBridge;
import dev.chiffonupdater.client.ui.bg.McefCrashGuard;
import dev.chiffonupdater.core.config.BackgroundConfig;
import dev.chiffonupdater.core.security.HostPolicy;
import dev.chiffonupdater.mod.client.ui.compat.UiCanvasAdapter;

import java.nio.file.Files;
import java.nio.file.Path;

/**
 * Coordinates the two-tier client loading-screen background:
 * <ol>
 *   <li>Primary layer: optional pluggable {@link WebBackgroundBridge} (e.g. MCEF soft-bridge) when present,
 *       initialized, enabled by user preference, and passing all security/agreement gates.</li>
 *   <li>Fallback layer: {@link SlideshowBackgroundRenderer} (multi-image Cover slideshow with VRAM <= 2 textures,
 *       downward compatible with legacy {@code background.png} and built-in dark backdrop).</li>
 * </ol>
 */
public final class LayeredBackgroundController implements BackgroundRenderer {
    private final Path instanceRoot;
    private final Path backgroundDir;
    private final BackgroundConfig config;
    private final HostPolicy hostPolicy;
    private final ClientLogger logger;
    private final WebBackgroundBridge webBridge;
    private final BackgroundRenderer fallbackRenderer;

    private boolean disableWebBackground;
    private boolean agreementAcceptedOrNotRequired;
    private boolean webAttempted;
    private boolean webActive;
    private boolean webMarkedHealthy;

    public LayeredBackgroundController(
            Path instanceRoot,
            BackgroundConfig config,
            HostPolicy hostPolicy,
            boolean disableWebBackground,
            boolean initialAgreementAccepted,
            ClientLogger logger,
            PlatformEnvironment platform,
            UiScheduler scheduler
    ) {
        this(
                instanceRoot,
                config,
                hostPolicy,
                disableWebBackground,
                initialAgreementAccepted,
                logger,
                new McefBackgroundRenderer(
                        platform != null ? () -> platform.isModLoaded("mcef") : () -> false,
                        logger
                ),
                new SlideshowBackgroundRenderer(
                        instanceRoot,
                        config != null ? config.fallback().orElse(null) : null,
                        logger,
                        scheduler
                )
        );
    }

    public LayeredBackgroundController(
            Path instanceRoot,
            BackgroundConfig config,
            HostPolicy hostPolicy,
            boolean disableWebBackground,
            boolean initialAgreementAccepted,
            ClientLogger logger,
            WebBackgroundBridge webBridge,
            BackgroundRenderer fallbackRenderer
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
        this.webBridge = webBridge != null ? webBridge : WebBackgroundBridge.unavailable();
        this.fallbackRenderer = fallbackRenderer != null
                ? fallbackRenderer
                : new SlideshowBackgroundRenderer(instanceRoot, this.config.fallback().orElse(null), logger, UiScheduler.direct());
    }

    public boolean isWebActive() {
        return webActive && !webBridge.isFailed();
    }

    @Override
    public void onAgreementStateChanged(boolean accepted) {
        boolean prev = this.agreementAcceptedOrNotRequired;
        this.agreementAcceptedOrNotRequired = accepted;
        if (!prev && accepted && !webActive) {
            this.webAttempted = false;
        }
    }

    @Override
    public void onDisableWebBackgroundChanged(boolean disabled) {
        this.disableWebBackground = disabled;
        if (disabled && webActive) {
            webBridge.close();
            webActive = false;
        } else if (!disabled && !webActive) {
            this.webAttempted = false;
        }
    }

    @Override
    public void render(UiCanvasAdapter canvas, int screenWidth, int screenHeight, float partialTick) {
        if (screenWidth <= 0 || screenHeight <= 0) {
            return;
        }

        if (!webAttempted && !webActive) {
            maybeActivateWeb(screenWidth, screenHeight);
        }

        if (webActive) {
            if (webBridge.isFailed()) {
                webBridge.close();
                webActive = false;
            } else {
                boolean rendered = webBridge.renderFrame(canvas, screenWidth, screenHeight, partialTick);
                if (!rendered || !webBridge.isReadyToDisplay()) {
                    fallbackRenderer.render(canvas, screenWidth, screenHeight, partialTick);
                } else {
                    if (!webMarkedHealthy) {
                        webMarkedHealthy = true;
                        McefCrashGuard.markHealthy(instanceRoot);
                    }
                    return;
                }
                if (webBridge.isFailed()) {
                    webBridge.close();
                    webActive = false;
                }
                return;
            }
        }

        fallbackRenderer.render(canvas, screenWidth, screenHeight, partialTick);
    }

    private boolean isSlideshowInteractive() {
        return (!webActive || webBridge.isFailed() || !webBridge.isReadyToDisplay())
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

    private void maybeActivateWeb(int screenWidth, int screenHeight) {
        webAttempted = true;
        if (config.primary().isEmpty()) {
            return;
        }
        BackgroundConfig.PrimaryMcefConfig primary = config.primary().get();
        boolean mcefLoaded = webBridge.isModPresent();
        boolean mcefInit = mcefLoaded && webBridge.isRuntimeInitialized();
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
                logger.info("Web primary background inactive (" + decision.fallbackReason() + "); using slideshow fallback");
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

        if (webBridge.tryStart(targetUrl, primary.muted(), primary.fpsLimit(), screenWidth, screenHeight)) {
            this.webActive = true;
            if (logger != null) {
                logger.info("Activated web primary background (mode=" + primary.mode().jsonValue()
                        + ", muted=" + primary.muted() + ", fps_limit=" + primary.fpsLimit() + ")");
            }
        } else {
            McefCrashGuard.markHealthy(instanceRoot);
        }
    }

    @Override
    public void close() {
        if (webActive) {
            webBridge.close();
            webActive = false;
        }
        fallbackRenderer.close();
    }
}
