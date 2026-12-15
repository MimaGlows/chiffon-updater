package dev.chiffonupdater.neoforge.client.ui;

import com.mojang.blaze3d.platform.NativeImage;
import com.mojang.blaze3d.systems.RenderSystem;
import dev.chiffonupdater.core.ChiffonCore;
import dev.chiffonupdater.core.auth.DownloadAuthException;
import dev.chiffonupdater.core.auth.PasscodePromptContext;
import dev.chiffonupdater.core.config.BrandingConfig;
import dev.chiffonupdater.core.download.DiskSpaceChecker;
import dev.chiffonupdater.core.manifest.AnnouncementContent;
import dev.chiffonupdater.core.progress.ChangeSummary;
import dev.chiffonupdater.core.progress.ProgressSnapshot;
import dev.chiffonupdater.core.progress.SyncPhase;
import dev.chiffonupdater.neoforge.client.runtime.UpdateSessionController;
import dev.chiffonupdater.neoforge.client.runtime.UpdaterFileLogger;
import dev.chiffonupdater.neoforge.client.ui.bg.BackgroundRenderer;
import dev.chiffonupdater.neoforge.client.ui.bg.LayeredBackgroundController;
import dev.chiffonupdater.neoforge.client.ui.bg.SlideshowBackgroundRenderer;
import net.minecraft.client.Minecraft;
import net.minecraft.client.gui.GuiGraphics;
import net.minecraft.client.gui.components.Button;
import net.minecraft.client.gui.components.EditBox;
import net.minecraft.client.gui.screens.Screen;
import net.minecraft.client.gui.screens.TitleScreen;
import net.minecraft.client.renderer.texture.DynamicTexture;
import net.minecraft.network.chat.Component;
import net.minecraft.network.chat.Style;
import net.minecraft.resources.ResourceLocation;
import net.minecraft.util.FormattedCharSequence;
import org.lwjgl.glfw.GLFW;

import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;
import java.util.Locale;

/**
 * Full-screen immersive update loading screen (FR-4.1 ~ FR-4.11, FR-9.13) with embedded passcode gate modal.
 *
 * <p>Implements the finalized Stage 5A layout and native Minecraft refinements:
 * <ul>
 *   <li>Full-screen Cover-cropped bundled background with top/bottom {@code fillGradient} vignettes only</li>
 *   <li>Floating top-left pack name + single-line transition/change summary (no card frame)</li>
 *   <li>Single-layer right announcement panel (42% width, no nested boxes, no left vertical accent bars)</li>
 *   <li>4px rectangular progress bar using {@code theme.accent}; muted signature fingerprint at bottom-right</li>
 *   <li>All interactive buttons use vanilla Minecraft {@link Button}; 1x font everywhere except optional 2x integer pack name on wide screens</li>
 * </ul>
 */
public final class UpdaterLoadingScreen extends Screen {
    private static final int COLOR_WHITE = 0xFFFFFFFF;
    private static final int COLOR_SECONDARY = 0xFFC8C8C8;
    private static final int COLOR_BOTTOM_META = 0xFFC8CDD6;
    private static final int COLOR_MUTED = 0xFF808080;
    private static final int COLOR_ERROR = 0xFFFF6B6B;
    private static final int COLOR_WARN = 0xFFFFBA42;

    private static final ResourceLocation BRANDING_TEXTURE_ID =
            ResourceLocation.fromNamespaceAndPath(ChiffonCore.MOD_ID, "dynamic/branding");
    private static final long MAX_BRANDING_BYTES = 4L * 1024 * 1024;
    private static final int MAX_BRANDING_DIM = 2048;

    private final UpdateSessionController controller;
    private final TitleScreen parentTitleScreen;
    private final BackgroundRenderer backgroundRenderer;
    private final MarkdownTextRenderer markdownRenderer = new MarkdownTextRenderer();
    private final CollapsibleAnnouncementController announcementController = new CollapsibleAnnouncementController();

    private boolean brandingLoaded;
    private boolean brandingIsLogo;
    private DynamicTexture brandingTexture;
    private int brandingTexW;
    private int brandingTexH;
    private boolean resourcesReleased;

    // Inline passcode modal widgets (visible only when GateStatus == PASSCODE_PROMPT)
    private EditBox passcodeEditBox;
    private Button toggleMaskButton;
    private Button pasteButton;
    private Button confirmPasscodeButton;
    private Button quitButton;
    private Button manualRestartQuitButton;
    private Button readyQuitApplyButton;
    private Button downloadSettingsButton;

    private boolean maskPasscode = true;
    private boolean passcodeModalActive = false;
    private PasscodePromptContext lastPromptContext;
    private int activeCooldownSeconds = 0;
    private long lastCooldownTickMs = 0L;

    // Announcement & interactive slideshow bounds cached each frame for hit-testing & scroll priority
    private int annScrollX;
    private int annScrollY;
    private int annScrollW;
    private int annScrollH;
    private CollapsibleAnnouncementController.Layout lastAnnouncementLayout;
    private CollapsibleAnnouncementController.Rect leftArrowRect;
    private CollapsibleAnnouncementController.Rect rightArrowRect;
    private final java.util.List<CollapsibleAnnouncementController.Rect> dotRects = new java.util.ArrayList<>();
    private boolean slideshowDragActive = false;

    public UpdaterLoadingScreen(UpdateSessionController controller, TitleScreen parentTitleScreen) {
        this(controller, parentTitleScreen, createBackgroundController(controller));
    }

    public UpdaterLoadingScreen(
            UpdateSessionController controller,
            TitleScreen parentTitleScreen,
            BackgroundRenderer backgroundRenderer
    ) {
        super(Component.translatable("chiffon_updater.screen.loading.title"));
        this.controller = controller;
        this.parentTitleScreen = parentTitleScreen;
        this.backgroundRenderer = backgroundRenderer;
    }

    private static BackgroundRenderer createBackgroundController(UpdateSessionController controller) {
        boolean disableWeb = controller.loadCurrentUserPreferences().disableWebBackground();
        return new LayeredBackgroundController(
                controller.instanceRoot(),
                controller.backgroundConfig(),
                controller.hostPolicy(),
                disableWeb,
                controller.isAgreementAcceptedOrNotRequired(),
                new UpdaterFileLogger(controller.instanceRoot())
        );
    }

    @Override
    public boolean shouldCloseOnEsc() {
        return false;
    }

    @Override
    protected void init() {
        super.init();
        clearWidgets();

        int dialogW = Math.min(296, Math.max(220, this.width - 28));
        int dialogH = 128;
        int dialogX = (this.width - dialogW) / 2;
        int dialogY = (this.height - dialogH) / 2;
        int pad = 10;

        int showW = 40;
        int pasteW = 40;
        int gap = 4;
        int inputW = Math.max(80, dialogW - pad * 2 - showW - pasteW - gap * 2);
        int inputY = dialogY + 52;

        String prevValue = passcodeEditBox != null ? passcodeEditBox.getValue() : "";
        passcodeEditBox = new EditBox(
                this.font,
                dialogX + pad,
                inputY,
                inputW,
                18,
                Component.translatable("chiffon_updater.passcode.input_label")
        );
        passcodeEditBox.setMaxLength(128);
        passcodeEditBox.setValue(prevValue);
        passcodeEditBox.setHint(Component.translatable("chiffon_updater.passcode.placeholder"));
        passcodeEditBox.setFormatter((text, firstCharIndex) -> {
            if (!maskPasscode) {
                return FormattedCharSequence.forward(text, Style.EMPTY);
            }
            return FormattedCharSequence.forward("\u2022".repeat(text.length()), Style.EMPTY);
        });
        addRenderableWidget(passcodeEditBox);

        toggleMaskButton = new FlatButton(
                dialogX + pad + inputW + gap,
                inputY - 1,
                showW,
                20,
                Component.translatable(maskPasscode ? "chiffon_updater.button.show" : "chiffon_updater.button.hide"),
                btn -> {
                    maskPasscode = !maskPasscode;
                    btn.setMessage(Component.translatable(
                            maskPasscode ? "chiffon_updater.button.show" : "chiffon_updater.button.hide"
                    ));
                }
        );
        addRenderableWidget(toggleMaskButton);

        pasteButton = new FlatButton(
                dialogX + pad + inputW + gap + showW + gap,
                inputY - 1,
                pasteW,
                20,
                Component.translatable("chiffon_updater.button.paste"),
                btn -> {
                    if (passcodeEditBox != null && activeCooldownSeconds <= 0) {
                        String clip = Minecraft.getInstance().keyboardHandler.getClipboard();
                        if (clip != null && !clip.isEmpty()) {
                            passcodeEditBox.setValue(clip.trim());
                        }
                    }
                }
        );
        addRenderableWidget(pasteButton);

        int btnY = dialogY + dialogH - pad - 20;
        int actionW = 76;
        confirmPasscodeButton = new FlatButton(
                dialogX + dialogW - pad - actionW,
                btnY,
                actionW,
                20,
                Component.translatable("chiffon_updater.button.confirm_download"),
                btn -> submitCurrentPasscode(),
                true
        );
        addRenderableWidget(confirmPasscodeButton);

        quitButton = new FlatButton(
                dialogX + dialogW - pad - actionW * 2 - 6,
                btnY,
                actionW,
                20,
                Component.translatable("chiffon_updater.button.quit"),
                btn -> {
                    closeOwnedResources();
                    controller.cancelPasscode();
                    Minecraft.getInstance().stop();
                }
        );
        addRenderableWidget(quitButton);

        manualRestartQuitButton = new FlatButton(
                (this.width - 96) / 2,
                this.height - 62,
                96,
                20,
                Component.translatable("chiffon_updater.button.quit"),
                btn -> {
                    closeOwnedResources();
                    Minecraft.getInstance().stop();
                }
        );
        addRenderableWidget(manualRestartQuitButton);

        readyQuitApplyButton = new FlatButton(
                (this.width - 136) / 2,
                (this.height / 2) + 12,
                136,
                20,
                Component.translatable("chiffon_updater.button.quit_and_apply"),
                btn -> {
                    closeOwnedResources();
                    controller.quitAndApplyPendingUpdate();
                },
                true
        );
        addRenderableWidget(readyQuitApplyButton);

        boolean narrow = this.width <= 460 || this.height <= 260;
        int mx = narrow ? 12 : 18;
        int settingsW = 74;
        int settingsY = this.height - 64;
        downloadSettingsButton = new FlatButton(
                mx,
                settingsY,
                settingsW,
                18,
                Component.translatable("chiffon_updater.button.download_settings"),
                btn -> Minecraft.getInstance().setScreen(new DownloadSettingsScreen(this, controller))
        );
        addRenderableWidget(downloadSettingsButton);

        syncWidgetVisibility(controller.uiState());
    }

    @Override
    public void tick() {
        super.tick();
        UpdateSessionController.UiState state = controller.uiState();
        Minecraft mc = Minecraft.getInstance();

        backgroundRenderer.onAgreementStateChanged(controller.isAgreementAcceptedOrNotRequired());

        if (state.gateStatus() == UpdateSessionController.GateStatus.MAINTENANCE) {
            releaseBrandingTexture();
            mc.setScreen(new MaintenanceModeScreen(controller, parentTitleScreen, backgroundRenderer));
            return;
        }
        if (state.gateStatus() == UpdateSessionController.GateStatus.ENVIRONMENT_MISMATCH
                && state.environmentCheckResult() != null) {
            releaseBrandingTexture();
            mc.setScreen(new EnvironmentMismatchScreen(controller, parentTitleScreen, backgroundRenderer));
            return;
        }
        if (state.gateStatus() == UpdateSessionController.GateStatus.SOURCE_TRUST_CONFIRMATION
                && controller.pendingSourceTrustPrompt() != null) {
            mc.setScreen(new SourceTrustConfirmScreen(
                    this,
                    controller,
                    backgroundRenderer,
                    controller.pendingSourceTrustPrompt()
            ));
            return;
        }
        if (state.gateStatus() == UpdateSessionController.GateStatus.AGREEMENT_REQUIRED
                && controller.hasAgreement()) {
            mc.setScreen(new ChiffonAgreementScreen(
                    this,
                    controller,
                    backgroundRenderer,
                    controller.currentAgreement(),
                    controller.currentAgreementMarkdown(),
                    false
            ));
            return;
        }
        if (state.gateStatus() == UpdateSessionController.GateStatus.OPTIONAL_GROUPS_PROMPT
                && controller.hasOptionalGroups()) {
            if (controller.hasOptionalItems()) {
                mc.setScreen(OptionalItemsScreen.forStartupGate(
                        this,
                        parentTitleScreen,
                        controller,
                        backgroundRenderer
                ));
            } else {
                mc.setScreen(OptionalGroupsScreen.forStartupGate(
                        this,
                        parentTitleScreen,
                        controller,
                        backgroundRenderer
                ));
            }
            return;
        }
        if (state.gateStatus() == UpdateSessionController.GateStatus.LEGACY_MIGRATION_PROMPT
                && !controller.pendingLegacyDetection().isEmpty()) {
            mc.setScreen(new LegacyModMigrationScreen(
                    this,
                    controller,
                    backgroundRenderer,
                    controller.pendingLegacyDetection()
            ));
            return;
        }
        if (state.gateStatus() == UpdateSessionController.GateStatus.UP_TO_DATE) {
            // Leaving update loading screen (handing off to TitleScreen/FancyMenu): close ONLY our MCEF instance & textures
            closeOwnedResources();
            mc.setScreen(parentTitleScreen);
            return;
        }
        if (state.gateStatus() == UpdateSessionController.GateStatus.RESTARTING) {
            closeOwnedResources();
        }
        if (state.gateStatus() == UpdateSessionController.GateStatus.ERROR && state.errorReport() != null) {
            releaseBrandingTexture();
            mc.setScreen(new UpdaterErrorScreen(controller, parentTitleScreen, backgroundRenderer));
            return;
        }

        if (state.gateStatus() == UpdateSessionController.GateStatus.PASSCODE_PROMPT) {
            PasscodePromptContext ctx = state.passcodePrompt();
            if (ctx != lastPromptContext) {
                lastPromptContext = ctx;
                if (ctx != null && ctx.cooldownSeconds() > 0) {
                    activeCooldownSeconds = ctx.cooldownSeconds();
                    lastCooldownTickMs = System.currentTimeMillis();
                } else {
                    activeCooldownSeconds = 0;
                }
                if (!passcodeModalActive && passcodeEditBox != null) {
                    setFocused(passcodeEditBox);
                    passcodeEditBox.setFocused(true);
                }
            }
            if (activeCooldownSeconds > 0) {
                long now = System.currentTimeMillis();
                if (now - lastCooldownTickMs >= 1000L) {
                    long elapsed = (now - lastCooldownTickMs) / 1000L;
                    activeCooldownSeconds = Math.max(0, activeCooldownSeconds - (int) elapsed);
                    lastCooldownTickMs = now;
                }
            }
        } else {
            lastPromptContext = null;
            activeCooldownSeconds = 0;
        }

        syncWidgetVisibility(state);
    }

    @Override
    public boolean keyPressed(int keyCode, int scanCode, int modifiers) {
        if (passcodeModalActive && (keyCode == GLFW.GLFW_KEY_ENTER || keyCode == GLFW.GLFW_KEY_KP_ENTER)) {
            if (confirmPasscodeButton != null && confirmPasscodeButton.active) {
                submitCurrentPasscode();
                return true;
            }
        }
        UpdateSessionController.UiState state = controller.uiState();
        boolean modalOverlayActive = passcodeModalActive
                || state.gateStatus() == UpdateSessionController.GateStatus.MANUAL_RESTART_REQUIRED
                || state.gateStatus() == UpdateSessionController.GateStatus.READY_TO_APPLY_EXIT;
        if (!modalOverlayActive && backgroundRenderer.onSlideshowKeyPressed(keyCode)) {
            return true;
        }
        return super.keyPressed(keyCode, scanCode, modifiers);
    }

    @Override
    public boolean mouseClicked(double mouseX, double mouseY, int button) {
        UpdateSessionController.UiState state = controller.uiState();
        boolean modalOverlayActive = passcodeModalActive
                || state.gateStatus() == UpdateSessionController.GateStatus.MANUAL_RESTART_REQUIRED
                || state.gateStatus() == UpdateSessionController.GateStatus.READY_TO_APPLY_EXIT;
        if (modalOverlayActive) {
            slideshowDragActive = false;
            return super.mouseClicked(mouseX, mouseY, button);
        }

        // 1. Vanilla interactive widgets (e.g. Download Settings button)
        if (super.mouseClicked(mouseX, mouseY, button)) {
            return true;
        }

        // 2. Collapsible announcement pill & expanded card ALWAYS consume clicks before slideshow
        if (button == 0 && lastAnnouncementLayout != null
                && announcementController.handleMouseClick(mouseX, mouseY, lastAnnouncementLayout, System.nanoTime())) {
            return true;
        }

        // 3. Stationary slideshow navigation arrows & pagination indicator pills
        if (button == 0 && backgroundRenderer.supportsInteractiveSlideshow()) {
            if (leftArrowRect != null && leftArrowRect.contains(mouseX, mouseY)) {
                backgroundRenderer.prevSlide();
                return true;
            }
            if (rightArrowRect != null && rightArrowRect.contains(mouseX, mouseY)) {
                backgroundRenderer.nextSlide();
                return true;
            }
            for (int i = 0; i < dotRects.size(); i++) {
                if (dotRects.get(i).contains(mouseX, mouseY)) {
                    backgroundRenderer.jumpToSlide(i);
                    return true;
                }
            }
            // 4. Begin interactive drag on background viewport
            if (backgroundRenderer.onSlideshowPointerDown(mouseX, mouseY, button, this.width, this.height)) {
                slideshowDragActive = true;
                return true;
            }
        }
        return false;
    }

    @Override
    public boolean mouseDragged(double mouseX, double mouseY, int button, double dragX, double dragY) {
        if (slideshowDragActive && backgroundRenderer.onSlideshowPointerDrag(mouseX, mouseY, button, this.width, this.height)) {
            return true;
        }
        return super.mouseDragged(mouseX, mouseY, button, dragX, dragY);
    }

    @Override
    public boolean mouseReleased(double mouseX, double mouseY, int button) {
        if (slideshowDragActive) {
            slideshowDragActive = false;
            if (backgroundRenderer.onSlideshowPointerUp(mouseX, mouseY, button, this.width, this.height)) {
                return true;
            }
        }
        return super.mouseReleased(mouseX, mouseY, button);
    }

    @Override
    public boolean mouseScrolled(double mouseX, double mouseY, double scrollX, double scrollY) {
        UpdateSessionController.UiState state = controller.uiState();
        boolean modalOverlayActive = passcodeModalActive
                || state.gateStatus() == UpdateSessionController.GateStatus.MANUAL_RESTART_REQUIRED
                || state.gateStatus() == UpdateSessionController.GateStatus.READY_TO_APPLY_EXIT;
        if (!modalOverlayActive && announcementController.shouldConsumeScroll(mouseX, mouseY, lastAnnouncementLayout)) {
            markdownRenderer.mouseScrolled(annScrollX, annScrollY, annScrollW, annScrollH, mouseX, mouseY, scrollY);
            // Always consume scroll inside expanded announcement panel so it never leaks to slideshow
            return true;
        }
        return super.mouseScrolled(mouseX, mouseY, scrollX, scrollY);
    }

    @Override
    public void renderBackground(GuiGraphics graphics, int mouseX, int mouseY, float partialTick) {
        // Custom full-screen background is drawn explicitly in render(); suppress Minecraft 1.21.1 post-blur overlay
    }

    @Override
    public void render(GuiGraphics graphics, int mouseX, int mouseY, float partialTick) {
        UpdateSessionController.UiState state = controller.uiState();
        ProgressSnapshot progress = controller.progressSnapshot();
        String locale = currentLocaleCode();

        // 0. Full-screen two-tier Cover background (MCEF soft-bridge primary -> multi-image slideshow fallback)
        backgroundRenderer.render(graphics, this.width, this.height, partialTick);

        // 1. Top & bottom dark vignettes strengthened to 0xCC000000 for bright slideshow/MCEF readability (P2-1)
        int topScrimH = Math.max(48, (int) Math.round(this.height * 0.24));
        int botScrimH = Math.max(56, (int) Math.round(this.height * 0.30));
        graphics.fillGradient(0, 0, this.width, topScrimH, 0xCC000000, 0x00000000);
        graphics.fillGradient(0, this.height - botScrimH, this.width, this.height, 0x00000000, 0xCC000000);

        boolean narrow = this.width <= 460 || this.height <= 260;
        int mx = narrow ? 12 : 18;
        int my = narrow ? 10 : 16;
        int panelPad = narrow ? 7 : 10;
        int rightW = Math.max(150, (int) Math.round(this.width * 0.42));
        int bottomReserve = narrow ? 44 : 48;

        // 2. Top-left floating pack title & single-line transition/summary (no border frame)
        int leftMaxW = Math.max(100, this.width - mx * 2 - rightW - 12);
        renderTopLeftHeader(graphics, state, progress, locale, mx, my, leftMaxW);

        // 3. Top-right collapsible announcement pill + expandable card & stationary slideshow controls
        boolean modalOverlayActive = passcodeModalActive
                || state.gateStatus() == UpdateSessionController.GateStatus.MANUAL_RESTART_REQUIRED
                || state.gateStatus() == UpdateSessionController.GateStatus.READY_TO_APPLY_EXIT;
        if (!modalOverlayActive) {
            renderSlideshowControls(graphics, mouseX, mouseY, mx);
            renderCollapsibleAnnouncement(graphics, state, progress, locale, mx, my, panelPad, mouseX, mouseY);
        } else {
            lastAnnouncementLayout = null;
            leftArrowRect = null;
            rightArrowRect = null;
            dotRects.clear();
        }

        // 4. Bottom-edge progress bar & subtle signature fingerprint (directly on bottom vignette)
        renderBottomProgress(graphics, state, progress, locale, mx);

        // 5. Flush background & text batches before modal backdrop/dialog and widgets to prevent Z/batch bleed-through
        graphics.flush();
        if (passcodeModalActive) {
            renderPasscodeOverlayFrame(graphics, state, locale);
            graphics.flush();
        } else if (state.gateStatus() == UpdateSessionController.GateStatus.MANUAL_RESTART_REQUIRED
                || state.gateStatus() == UpdateSessionController.GateStatus.READY_TO_APPLY_EXIT) {
            renderManualRestartBanner(graphics, state);
            graphics.flush();
        }

        // 6. Render active vanilla widgets (EditBox & Buttons)
        super.render(graphics, mouseX, mouseY, partialTick);
    }

    private void renderTopLeftHeader(
            GuiGraphics graphics,
            UpdateSessionController.UiState state,
            ProgressSnapshot progress,
            String locale,
            int x,
            int y,
            int maxWidth
    ) {
        ensureBrandingLoaded();
        String packName = state.packName() != null ? state.packName() : "Chiffon Updater";
        int titleHeight;

        if (brandingTexture != null && brandingIsLogo) {
            int maxLogoH = 24;
            int maxLogoW = Math.max(40, (int) Math.floor(maxWidth * 0.80));
            double scale = Math.min((double) maxLogoW / brandingTexW, (double) maxLogoH / brandingTexH);
            int drawW = Math.max(1, (int) Math.round(brandingTexW * scale));
            int drawH = Math.max(1, (int) Math.round(brandingTexH * scale));
            RenderSystem.enableBlend();
            RenderSystem.defaultBlendFunc();
            RenderSystem.setShaderColor(1.0f, 1.0f, 1.0f, 1.0f);
            graphics.blit(BRANDING_TEXTURE_ID, x, y, drawW, drawH, 0.0f, 0.0f, brandingTexW, brandingTexH, brandingTexW, brandingTexH);
            RenderSystem.disableBlend();
            titleHeight = drawH + 2;
        } else {
            int textX = x;
            int availTitleW = maxWidth;
            int iconSize = 0;
            if (brandingTexture != null) {
                iconSize = this.width >= 560 ? 28 : 24;
                RenderSystem.enableBlend();
                RenderSystem.defaultBlendFunc();
                RenderSystem.setShaderColor(1.0f, 1.0f, 1.0f, 1.0f);
                graphics.blit(BRANDING_TEXTURE_ID, x, y, iconSize, iconSize, 0.0f, 0.0f, brandingTexW, brandingTexH, brandingTexW, brandingTexH);
                RenderSystem.disableBlend();
                textX = x + iconSize + 6;
                availTitleW = Math.max(40, maxWidth - iconSize - 6);
            }

            // Uniform 1x bold font across all resolutions (P2-1)
            int textY = iconSize > 0 ? y + Math.max(0, (iconSize - 9) / 2) : y;
            String trimmedTitle = trimWithEllipsis(packName, availTitleW);
            graphics.drawString(
                    this.font,
                    Component.literal(trimmedTitle).withStyle(Style.EMPTY.withBold(true)),
                    textX,
                    textY,
                    COLOR_WHITE,
                    true
            );
            titleHeight = Math.max(iconSize, 12);
        }

        String versionLine = buildVersionLine(state, progress);
        String changeCountsLine = buildChangeCountsLine(progress);
        String estimatedSizeLine = buildEstimatedSizeLine(progress);
        String verifiedLine = buildVerifiedSignatureLine(state);

        int downloadSettingsTopY = this.height - 64;
        LoadingHeaderLayoutHelper.HeaderLayout headerLayout = LoadingHeaderLayoutHelper.resolve(
                y,
                titleHeight,
                maxWidth,
                downloadSettingsTopY,
                versionLine,
                changeCountsLine,
                estimatedSizeLine,
                verifiedLine,
                this.font::width,
                this::trimWithEllipsis
        );
        for (LoadingHeaderLayoutHelper.HeaderLine line : headerLayout.lines()) {
            int color = line.role() == LoadingHeaderLayoutHelper.LineRole.VERIFIED_SIGNATURE
                    ? (state.signedHttpMode() ? COLOR_WARN : COLOR_BOTTOM_META)
                    : COLOR_SECONDARY;
            graphics.drawString(this.font, line.text(), x, line.y(), color, true);
        }
    }

    private void ensureBrandingLoaded() {
        if (brandingLoaded) {
            return;
        }
        brandingLoaded = true;
        BrandingConfig branding = controller.brandingConfig();
        if (branding == null || (branding.logo().isEmpty() && branding.icon().isEmpty())) {
            return;
        }
        Path baseDir = controller.instanceRoot().toAbsolutePath().normalize().resolve("config").resolve("chiffon-updater");
        if (branding.logo().isPresent() && tryLoadBrandingAsset(baseDir, branding.logo().get(), true)) {
            return;
        }
        if (branding.icon().isPresent()) {
            tryLoadBrandingAsset(baseDir, branding.icon().get(), false);
        }
    }

    private boolean tryLoadBrandingAsset(Path baseDir, String relativePath, boolean isLogo) {
        Path p = baseDir.resolve(relativePath).normalize();
        if (!p.startsWith(baseDir) || !Files.isRegularFile(p)) {
            return false;
        }
        NativeImage img = null;
        try {
            long size = Files.size(p);
            if (size <= 0 || size > MAX_BRANDING_BYTES) {
                return false;
            }
            img = SlideshowBackgroundRenderer.decodeImage(Files.readAllBytes(p));
            if (img == null || img.getWidth() <= 0 || img.getHeight() <= 0
                    || img.getWidth() > MAX_BRANDING_DIM || img.getHeight() > MAX_BRANDING_DIM) {
                if (img != null) {
                    img.close();
                }
                return false;
            }
            releaseBrandingTexture();
            brandingTexW = img.getWidth();
            brandingTexH = img.getHeight();
            brandingTexture = new DynamicTexture(img);
            brandingIsLogo = isLogo;
            Minecraft.getInstance().getTextureManager().register(BRANDING_TEXTURE_ID, brandingTexture);
            return true;
        } catch (Throwable t) {
            if (img != null) {
                img.close();
            }
            return false;
        }
    }

    private void releaseBrandingTexture() {
        if (brandingTexture != null) {
            Minecraft mc = Minecraft.getInstance();
            if (mc != null && mc.getTextureManager() != null) {
                mc.getTextureManager().release(BRANDING_TEXTURE_ID);
            }
            brandingTexture.close();
            brandingTexture = null;
        }
    }

    private void closeOwnedResources() {
        if (resourcesReleased) {
            return;
        }
        resourcesReleased = true;
        releaseBrandingTexture();
        if (backgroundRenderer != null) {
            backgroundRenderer.close();
        }
    }

    private void renderSlideshowControls(GuiGraphics graphics, int mouseX, int mouseY, int mx) {
        leftArrowRect = null;
        rightArrowRect = null;
        dotRects.clear();

        BackgroundRenderer.SlideshowHudSnapshot hud = backgroundRenderer.slideshowHudSnapshot();
        if (!hud.interactive() || hud.slideCount() <= 1) {
            return;
        }

        // Stationary left/right chevron controls at vertical center
        int arrowSize = 20;
        int arrowY = Math.max(46, (this.height - 64) / 2 - arrowSize / 2);
        leftArrowRect = new CollapsibleAnnouncementController.Rect(mx, arrowY, arrowSize, arrowSize);
        rightArrowRect = new CollapsibleAnnouncementController.Rect(this.width - mx - arrowSize, arrowY, arrowSize, arrowSize);

        drawArrowChip(graphics, leftArrowRect, "<", leftArrowRect.contains(mouseX, mouseY));
        drawArrowChip(graphics, rightArrowRect, ">", rightArrowRect.contains(mouseX, mouseY));

        // Synchronized bottom capsule pagination indicator bar (positioned safely above progress HUD)
        int count = hud.slideCount();
        int inactiveW = 8;
        int activeW = 22;
        int gap = 5;
        int pillH = 4;
        double t = Math.max(0.0, Math.min(1.0, hud.indicatorProgress()));

        int[] widths = new int[count];
        int totalW = 0;
        for (int i = 0; i < count; i++) {
            double weight;
            if (i == hud.activeIndex()) {
                weight = t;
            } else if (i == hud.outgoingIndex()) {
                weight = 1.0 - t;
            } else {
                weight = 0.0;
            }
            widths[i] = (int) Math.round(inactiveW + (activeW - inactiveW) * weight);
            totalW += widths[i];
            if (i > 0) {
                totalW += gap;
            }
        }

        int dotY = this.height - 46;
        int curX = (this.width - totalW) / 2;
        for (int i = 0; i < count; i++) {
            double weight;
            if (i == hud.activeIndex()) {
                weight = t;
            } else if (i == hud.outgoingIndex()) {
                weight = 1.0 - t;
            } else {
                weight = 0.0;
            }
            int w = widths[i];
            int alpha = (int) Math.round(0x66 + (0xFF - 0x66) * weight);
            int color = (Math.max(0, Math.min(255, alpha)) << 24) | 0x00FFFFFF;
            graphics.fill(curX, dotY, curX + w, dotY + pillH, color);
            // Slightly taller invisible hit target for easy clicking
            dotRects.add(new CollapsibleAnnouncementController.Rect(curX - 2, dotY - 4, w + 4, pillH + 8));
            curX += w + gap;
        }
    }

    private void drawArrowChip(
            GuiGraphics graphics,
            CollapsibleAnnouncementController.Rect rect,
            String glyph,
            boolean hovered
    ) {
        int bg = hovered ? 0xB8000000 : 0x72000000;
        int border = hovered ? 0x66FFFFFF : 0x33FFFFFF;
        graphics.fill(rect.x(), rect.y(), rect.x() + rect.width(), rect.y() + rect.height(), bg);
        graphics.renderOutline(rect.x(), rect.y(), rect.width(), rect.height(), border);
        int gw = this.font.width(glyph);
        graphics.drawString(
                this.font,
                glyph,
                rect.x() + (rect.width() - gw) / 2,
                rect.y() + (rect.height() - 8) / 2,
                hovered ? COLOR_WHITE : COLOR_SECONDARY,
                true
        );
    }

    private void renderCollapsibleAnnouncement(
            GuiGraphics graphics,
            UpdateSessionController.UiState state,
            ProgressSnapshot progress,
            String locale,
            int mx,
            int my,
            int pad,
            int mouseX,
            int mouseY
    ) {
        AnnouncementContent ann = state.announcement();
        boolean hasLiveNotice = state.liveNoticeBody() != null && !state.liveNoticeBody().isBlank();
        boolean hasReleaseAnnouncement = ann != null
                && ((ann.titleFor(locale).isPresent() && !ann.titleFor(locale).get().isBlank())
                || (ann.bodyFor(locale).isPresent() && !ann.bodyFor(locale).get().isBlank()));
        boolean hasAnnouncement = hasReleaseAnnouncement || hasLiveNotice || state.firstInstall();

        long nowNanos = System.nanoTime();
        announcementController.syncVersionContext(
                progress.currentVersion(),
                state.targetVersion(),
                hasAnnouncement,
                nowNanos
        );

        String titleText;
        if (ann != null && ann.titleFor(locale).isPresent() && !ann.titleFor(locale).get().isBlank()) {
            titleText = ann.titleFor(locale).get();
        } else if (state.firstInstall()) {
            titleText = Component.translatable("chiffon_updater.screen.loading.welcome").getString();
        } else {
            titleText = Component.translatable("chiffon_updater.announcement.default_title").getString();
        }

        String pillPrefix = Component.translatable("chiffon_updater.announcement.pill_prefix").getString();
        String verPart = (state.targetVersion() != null && !state.targetVersion().isBlank())
                ? " · v" + state.targetVersion()
                : "";
        String chevron = announcementController.isExpanded() ? " \u25B4" : " \u25BE";
        String summaryPart = titleText.isBlank() ? "" : " · " + titleText;
        String fullPillLabel = pillPrefix + verPart + summaryPart;
        int desiredPillW = this.font.width(fullPillLabel) + this.font.width(chevron) + 18;

        CollapsibleAnnouncementController.Layout layout = announcementController.computeLayout(
                this.width,
                this.height,
                mx,
                my,
                desiredPillW,
                nowNanos
        );
        this.lastAnnouncementLayout = layout;

        // 1. Compact top-right pill bar
        CollapsibleAnnouncementController.Rect pill = layout.pill();
        boolean pillHovered = pill.contains(mouseX, mouseY);
        int pillBg = pillHovered ? 0xC8141A24 : 0xA80F141D;
        int pillBorder = pillHovered ? 0x66FFFFFF : 0x38FFFFFF;
        graphics.fill(pill.x(), pill.y(), pill.x() + pill.width(), pill.y() + pill.height(), pillBg);
        graphics.renderOutline(pill.x(), pill.y(), pill.width(), pill.height(), pillBorder);

        int chevW = this.font.width(chevron);
        int availLabelW = Math.max(40, pill.width() - chevW - 14);
        String trimmedPill = trimWithEllipsis(fullPillLabel, availLabelW);
        int textY = pill.y() + (pill.height() - 8) / 2;
        graphics.drawString(this.font, trimmedPill, pill.x() + 7, textY, COLOR_WHITE, true);
        graphics.drawString(this.font, chevron, pill.x() + pill.width() - chevW - 6, textY, COLOR_SECONDARY, true);

        // 2. Smooth easeOutExpo (0.28s) scissor-clipped expandable card
        double openProgress = layout.openProgress();
        int animH = layout.animatedCardHeight();
        if (openProgress <= 0.01 || animH <= 2) {
            annScrollX = 0;
            annScrollY = 0;
            annScrollW = 0;
            annScrollH = 0;
            return;
        }

        CollapsibleAnnouncementController.Rect card = layout.activeCardBounds();
        int cardBgAlpha = (int) Math.round(0xB4 * openProgress);
        int cardBorderAlpha = (int) Math.round(0x33 * openProgress);
        graphics.enableScissor(card.x(), card.y(), card.x() + card.width(), card.y() + card.height());
        try {
            graphics.fill(card.x(), card.y(), card.x() + card.width(), card.y() + card.height(),
                    (cardBgAlpha << 24) | 0x000A0E14);
            graphics.renderOutline(card.x(), card.y(), card.width(), card.height(),
                    (cardBorderAlpha << 24) | 0x00FFFFFF);

            Component headerComp = Component.literal(titleText).withStyle(Style.EMPTY.withBold(true));
            int headerY = card.y() + pad;
            graphics.drawString(
                    this.font,
                    this.font.plainSubstrByWidth(headerComp.getString(), Math.max(20, card.width() - pad * 2)),
                    card.x() + pad,
                    headerY,
                    COLOR_WHITE,
                    true
            );

            int dividerY = headerY + 13;
            graphics.fill(card.x() + 1, dividerY, card.x() + card.width() - 1, dividerY + 1, 0x24FFFFFF);

            annScrollX = card.x() + pad;
            annScrollY = dividerY + 6;
            annScrollW = Math.max(40, card.width() - pad * 2);
            annScrollH = Math.max(16, (card.y() + card.height()) - annScrollY - pad);

            String bodyMd;
            if (ann != null && ann.bodyFor(locale).isPresent() && !ann.bodyFor(locale).get().isBlank()) {
                bodyMd = ann.bodyFor(locale).get();
            } else if (state.firstInstall()) {
                bodyMd = Component.translatable("chiffon_updater.announcement.welcome_fallback").getString();
            } else {
                bodyMd = Component.translatable("chiffon_updater.announcement.checking_fallback").getString();
            }

            String liveNotice = null;
            if (hasLiveNotice) {
                String prefix = state.liveNoticeTitle() != null && !state.liveNoticeTitle().isBlank()
                        ? "[" + state.liveNoticeTitle() + "] "
                        : "";
                liveNotice = prefix + state.liveNoticeBody();
            }

            markdownRenderer.setContent(
                    this.font,
                    MarkdownTextRenderer.textWrapWidth(annScrollW),
                    liveNotice,
                    state.accentArgb(),
                    bodyMd,
                    Component.translatable("chiffon_updater.announcement.truncated")
            );
            markdownRenderer.render(graphics, this.font, annScrollX, annScrollY, annScrollW, annScrollH);
        } finally {
            graphics.disableScissor();
        }
    }

    private void renderBottomProgress(
            GuiGraphics graphics,
            UpdateSessionController.UiState state,
            ProgressSnapshot progress,
            String locale,
            int mx
    ) {
        int barW = Math.max(80, this.width - mx * 2);
        int sigY = this.height - 16;
        int barY = sigY - 8;
        int infoY = barY - 12;

        String rightText = buildRightMetricsText(state, progress, locale);
        int rightWidth = this.font.width(rightText);
        String leftText = buildLeftStatusText(state, progress);
        int maxLeftW = Math.max(40, barW - rightWidth - 10);
        String trimmedLeft = trimWithEllipsis(leftText, maxLeftW);

        graphics.drawString(this.font, trimmedLeft, mx, infoY, COLOR_WHITE, true);
        if (!rightText.isEmpty()) {
            graphics.drawString(this.font, rightText, mx + barW - rightWidth, infoY, COLOR_SECONDARY, true);
        }

        // 4px sharp rectangular progress bar (only progress fill uses theme.accent)
        graphics.fill(mx, barY, mx + barW, barY + 4, 0xA6000000);
        graphics.renderOutline(mx, barY, barW, 4, 0x24FFFFFF);
        double fraction = state.gateStatus() == UpdateSessionController.GateStatus.PASSCODE_PROMPT
                ? 0.0
                : progress.fraction();
        int fillW = (int) Math.round((barW - 2) * Math.max(0.0, Math.min(1.0, fraction)));
        if (fillW > 0) {
            graphics.fill(mx + 1, barY + 1, mx + 1 + fillW, barY + 3, state.accentArgb());
        }

        // Bottom-left dynamic brand version ("Chiffon Updater Ver <version>") & bottom-right copyright ("© 2026 MimaGlows")
        // Symmetrically aligned at sigY with narrow-screen (427x240) anti-overlap protection
        BottomBarLayoutHelper.BottomBarTexts bottomTexts = BottomBarLayoutHelper.resolveWithCopyright(
                controller.modVersion(),
                barW,
                this.font::width,
                this::trimWithEllipsis
        );
        if (!bottomTexts.leftText().isEmpty()) {
            graphics.drawString(this.font, bottomTexts.leftText(), mx, sigY, COLOR_BOTTOM_META, true);
        }
        if (!bottomTexts.rightText().isEmpty()) {
            int sigW = this.font.width(bottomTexts.rightText());
            graphics.drawString(this.font, bottomTexts.rightText(), mx + barW - sigW, sigY, COLOR_BOTTOM_META, true);
        }
    }

    private void renderPasscodeOverlayFrame(
            GuiGraphics graphics,
            UpdateSessionController.UiState state,
            String locale
    ) {
        graphics.fill(0, 0, this.width, this.height, 0xB8000000);

        int dialogW = Math.min(296, Math.max(220, this.width - 28));
        int dialogH = 128;
        int dialogX = (this.width - dialogW) / 2;
        int dialogY = (this.height - dialogH) / 2;
        int pad = 10;

        graphics.fill(dialogX, dialogY, dialogX + dialogW, dialogY + dialogH, 0xF5101014);
        graphics.renderOutline(dialogX, dialogY, dialogW, dialogH, 0x45FFFFFF);

        // Tweak #3: 1x bold white title; Tweak #1: no left vertical bar
        Component title = Component.translatable("chiffon_updater.passcode.title")
                .withStyle(Style.EMPTY.withBold(true));
        graphics.drawString(this.font, title, dialogX + pad, dialogY + pad, COLOR_WHITE, true);

        PasscodePromptContext ctx = state.passcodePrompt();
        String hintText = ctx != null ? ctx.hintForLocale(locale) : "";
        if (hintText.isBlank()) {
            hintText = Component.translatable("chiffon_updater.passcode.default_hint").getString();
        }
        List<FormattedCharSequence> hintLines = this.font.split(Component.literal(hintText), dialogW - pad * 2);
        int hintY = dialogY + pad + 14;
        for (int i = 0; i < Math.min(2, hintLines.size()); i++) {
            graphics.drawString(this.font, hintLines.get(i), dialogX + pad, hintY + i * 11, COLOR_SECONDARY, true);
        }

        // Tweak #4: Status area below EditBox stays BLANK by default; only displays invalid / 429 cooldown
        int statusY = dialogY + 76;
        if (ctx != null && ctx.errorCode() != null) {
            if (ctx.errorCode() == DownloadAuthException.ErrorCode.RATE_LIMITED_429) {
                Component msg = activeCooldownSeconds > 0
                        ? Component.translatable("chiffon_updater.passcode.cooldown", activeCooldownSeconds)
                        : Component.translatable("chiffon_updater.passcode.cooldown_done");
                graphics.drawString(this.font, msg, dialogX + pad, statusY, COLOR_WARN, true);
            } else if (ctx.errorCode() == DownloadAuthException.ErrorCode.INVALID_PASSCODE) {
                Component msg = ctx.remainingAttempts() >= 0
                        ? Component.translatable("chiffon_updater.passcode.invalid_remaining", ctx.remainingAttempts())
                        : Component.translatable("chiffon_updater.passcode.invalid");
                graphics.drawString(this.font, msg, dialogX + pad, statusY, COLOR_ERROR, true);
            }
        }
    }

    private void renderManualRestartBanner(GuiGraphics graphics, UpdateSessionController.UiState state) {
        graphics.fill(0, 0, this.width, this.height, 0x9E000000);
        int boxW = Math.min(320, this.width - 28);
        int boxH = 86;
        int bx = (this.width - boxW) / 2;
        int by = (this.height - boxH) / 2 - 12;
        graphics.fill(bx, by, bx + boxW, by + boxH, 0xE60E0E10);
        graphics.renderOutline(bx, by, boxW, boxH, 0x3DFFFFFF);

        String noteKey = state.statusNoteKey() != null
                ? state.statusNoteKey()
                : "chiffon_updater.status.manual_restart";
        Component msg = Component.translatable(noteKey);
        List<FormattedCharSequence> lines = this.font.split(msg, boxW - 20);
        int ly = by + 16;
        for (FormattedCharSequence line : lines) {
            graphics.drawCenteredString(this.font, line, this.width / 2, ly, COLOR_WHITE);
            ly += 11;
        }
    }

    private void syncWidgetVisibility(UpdateSessionController.UiState state) {
        passcodeModalActive = state.gateStatus() == UpdateSessionController.GateStatus.PASSCODE_PROMPT;
        boolean manualRestart = state.gateStatus() == UpdateSessionController.GateStatus.MANUAL_RESTART_REQUIRED;
        boolean readyToApplyExit = state.gateStatus() == UpdateSessionController.GateStatus.READY_TO_APPLY_EXIT;
        boolean showDownloadSettings = state.gateStatus() == UpdateSessionController.GateStatus.RUNNING;
        boolean locked = state.passcodeSubmitting() || activeCooldownSeconds > 0;

        if (passcodeEditBox != null) {
            passcodeEditBox.visible = passcodeModalActive;
            passcodeEditBox.setEditable(passcodeModalActive && !locked);
        }
        if (toggleMaskButton != null) {
            toggleMaskButton.visible = passcodeModalActive;
            toggleMaskButton.active = passcodeModalActive && !state.passcodeSubmitting();
        }
        if (pasteButton != null) {
            pasteButton.visible = passcodeModalActive;
            pasteButton.active = passcodeModalActive && !locked;
        }
        if (confirmPasscodeButton != null) {
            confirmPasscodeButton.visible = passcodeModalActive;
            confirmPasscodeButton.active = passcodeModalActive && !locked;
        }
        if (quitButton != null) {
            quitButton.visible = passcodeModalActive;
        }
        if (manualRestartQuitButton != null) {
            manualRestartQuitButton.visible = manualRestart;
            if (manualRestart) {
                manualRestartQuitButton.setY((this.height / 2) + 12);
            }
        }
        if (readyQuitApplyButton != null) {
            readyQuitApplyButton.visible = readyToApplyExit;
            if (readyToApplyExit) {
                readyQuitApplyButton.setY((this.height / 2) + 12);
            }
        }
        if (downloadSettingsButton != null) {
            downloadSettingsButton.visible = showDownloadSettings;
        }
    }

    private void submitCurrentPasscode() {
        if (passcodeEditBox == null || activeCooldownSeconds > 0 || controller.uiState().passcodeSubmitting()) {
            return;
        }
        controller.submitPasscode(passcodeEditBox.getValue());
    }

    private String buildVersionLine(UpdateSessionController.UiState state, ProgressSnapshot progress) {
        String target = state.targetVersion() != null ? state.targetVersion() : progress.targetVersion();
        String current = state.currentVersion() != null ? state.currentVersion() : progress.currentVersion();
        if (state.firstInstall()) {
            // FR-4.5: First install never shows "from X to X"
            return target != null
                    ? Component.translatable("chiffon_updater.screen.loading.welcome_version", target).getString()
                    : Component.translatable("chiffon_updater.screen.loading.welcome").getString();
        }
        if (current != null && target != null && !current.equals(target)) {
            return Component.translatable("chiffon_updater.screen.loading.transition", current, target).getString();
        }
        if (target != null) {
            return Component.translatable("chiffon_updater.screen.loading.updating", target).getString();
        }
        return Component.translatable("chiffon_updater.status.checking").getString();
    }

    private String buildChangeCountsLine(ProgressSnapshot progress) {
        ChangeSummary summary = progress.changeSummary();
        if (summary == null || !summary.hasChanges()) {
            return "";
        }
        return Component.translatable(
                "chiffon_updater.screen.loading.change_counts",
                summary.addedCount(),
                summary.updatedCount(),
                summary.removedCount()
        ).getString();
    }

    private String buildEstimatedSizeLine(ProgressSnapshot progress) {
        ChangeSummary summary = progress.changeSummary();
        if (summary == null || !summary.hasChanges()) {
            return "";
        }
        long bytes = Math.max(summary.totalBytes(), progress.totalBytes());
        if (bytes > 0L) {
            String formatted = DiskSpaceChecker.formatBytes(bytes);
            if (summary.unknownSizeCount() > 0 && progress.totalBytes() <= 0L) {
                return Component.translatable("chiffon_updater.screen.loading.estimated_size_plus", formatted).getString();
            }
            return Component.translatable("chiffon_updater.screen.loading.estimated_size", formatted).getString();
        }
        return Component.translatable("chiffon_updater.screen.loading.size_calculating").getString();
    }

    private String buildVerifiedSignatureLine(UpdateSessionController.UiState state) {
        String fp = state.verifiedKeyFingerprint();
        if (fp == null || fp.isBlank()) {
            return "";
        }
        String key = UpdateSessionController.verifiedSignatureTranslationKey(state.signedHttpMode());
        return Component.translatable(key, fp).getString();
    }

    private String buildLeftStatusText(UpdateSessionController.UiState state, ProgressSnapshot progress) {
        if (state.gateStatus() == UpdateSessionController.GateStatus.PASSCODE_PROMPT) {
            return Component.translatable("chiffon_updater.status.waiting_passcode").getString();
        }
        if (state.gateStatus() == UpdateSessionController.GateStatus.RESTARTING) {
            String key = state.statusNoteKey() != null ? state.statusNoteKey() : "chiffon_updater.status.restarting";
            return Component.translatable(key).getString();
        }
        if ("chiffon_updater.status.helper_in_progress".equals(state.statusNoteKey())) {
            return Component.translatable("chiffon_updater.status.helper_in_progress").getString();
        }
        SyncPhase phase = progress.phase();
        if ("chiffon_updater.status.repairing".equals(state.statusNoteKey())
                && (phase == SyncPhase.CHECKING_RECOVERY || phase == SyncPhase.PLANNING || phase == SyncPhase.RESOLVING_MANIFEST)) {
            return Component.translatable("chiffon_updater.status.repairing").getString();
        }
        if (phase == SyncPhase.STAGING_DOWNLOADS && progress.currentItemPath() != null) {
            String shortName = basename(progress.currentItemPath());
            if (progress.totalItems() > 0) {
                return Component.translatable(
                        "chiffon_updater.status.downloading_item",
                        shortName,
                        Math.min(progress.completedItems() + 1, progress.totalItems()),
                        progress.totalItems()
                ).getString();
            }
            return Component.translatable("chiffon_updater.status.downloading").getString() + " " + shortName;
        }
        return switch (phase) {
            case CHECKING_RECOVERY -> Component.translatable("chiffon_updater.status.checking").getString();
            case VERIFYING_SIGNATURES -> Component.translatable("chiffon_updater.status.verifying").getString();
            case RESOLVING_MANIFEST, PLANNING -> Component.translatable("chiffon_updater.status.planning").getString();
            case STAGING_DOWNLOADS -> Component.translatable("chiffon_updater.status.downloading").getString();
            case EXTRACTING_ARCHIVES -> Component.translatable("chiffon_updater.status.extracting").getString();
            case PREPARING_FFMPEG -> Component.translatable("chiffon_updater.status.ffmpeg").getString();
            case PREPARING_MCEF -> Component.translatable("chiffon_updater.status.mcef").getString();
            case WRITING_JOURNAL, COMMITTING, PENDING_HELPER_COMMIT ->
                    Component.translatable("chiffon_updater.status.committing").getString();
            case COMPLETED -> Component.translatable("chiffon_updater.status.up_to_date").getString();
            default -> Component.translatable("chiffon_updater.status.checking").getString();
        };
    }

    private String buildRightMetricsText(
            UpdateSessionController.UiState state,
            ProgressSnapshot progress,
            String locale
    ) {
        if (state.gateStatus() == UpdateSessionController.GateStatus.PASSCODE_PROMPT) {
            return "";
        }
        if (progress.phase() != SyncPhase.STAGING_DOWNLOADS
                && progress.phase() != SyncPhase.PREPARING_FFMPEG
                && progress.phase() != SyncPhase.PREPARING_MCEF
                && progress.totalItems() <= 0) {
            return "";
        }
        StringBuilder sb = new StringBuilder();
        sb.append(progress.percentInt()).append('%');
        if (progress.bytesPerSecond() > 1.0) {
            sb.append(" \u00B7 ").append(formatSpeed(progress.bytesPerSecond()));
        }
        if (progress.estimatedRemainingSeconds() >= 0) {
            sb.append(" \u00B7 ").append(formatEta(progress.estimatedRemainingSeconds(), locale));
        }
        return sb.toString();
    }

    private String trimWithEllipsis(String text, int maxWidth) {
        if (this.font.width(text) <= maxWidth) {
            return text;
        }
        String ellipsis = "...";
        int target = Math.max(0, maxWidth - this.font.width(ellipsis));
        return this.font.plainSubstrByWidth(text, target) + ellipsis;
    }

    private static String basename(String path) {
        int slash = Math.max(path.lastIndexOf('/'), path.lastIndexOf('\\'));
        return slash >= 0 ? path.substring(slash + 1) : path;
    }

    private static String formatSpeed(double bps) {
        if (bps >= 1024.0 * 1024.0) {
            return String.format(Locale.ROOT, "%.1f MB/s", bps / (1024.0 * 1024.0));
        }
        return String.format(Locale.ROOT, "%.0f KB/s", bps / 1024.0);
    }

    private static String formatEta(long seconds, String locale) {
        long mins = seconds / 60;
        long secs = seconds % 60;
        String clock = String.format(Locale.ROOT, "%02d:%02d", mins, secs);
        return "zh_cn".equals(locale) ? ("剩余 " + clock) : ("ETA " + clock);
    }

    public static String currentLocaleCode() {
        String code = Minecraft.getInstance().getLanguageManager().getSelected();
        return code != null ? code.toLowerCase(Locale.ROOT) : "en_us";
    }
}
