package dev.chiffonupdater.neoforge.client.ui;

import dev.chiffonupdater.neoforge.client.platform.OsFolderOpener;
import dev.chiffonupdater.neoforge.client.runtime.UpdateSessionController;
import dev.chiffonupdater.neoforge.client.runtime.UpdaterDiagnosticFormatter;
import dev.chiffonupdater.neoforge.client.ui.bg.BackgroundRenderer;
import net.minecraft.client.Minecraft;
import net.minecraft.client.gui.GuiGraphics;
import net.minecraft.client.gui.screens.Screen;
import net.minecraft.client.gui.screens.TitleScreen;
import net.minecraft.network.chat.Component;
import net.minecraft.network.chat.Style;
import net.minecraft.util.FormattedCharSequence;

import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.Set;

/**
 * Self-drawn error screen (FR-4.5, FR-5.9 ~ FR-5.11, FR-7.8).
 *
 * <p>Implements native Minecraft flat aesthetics:
 * <ul>
 *   <li>Single-layer outer panel only (NO secondary inner border around scrollable diagnostics)</li>
 *   <li>No left colored vertical accent bars (pure colored 1x bold title)</li>
 *   <li>All actions use dark flat {@link FlatButton} with 1px white hover borders</li>
 *   <li>Header wrapping avoids top-right escape button overlap on both 640x360 and 427x240</li>
 *   <li>ESC disabled so failed verification/commits cannot bypass the startup gate</li>
 * </ul>
 */
public final class UpdaterErrorScreen extends Screen {
    private static final int COLOR_WHITE = 0xFFFFFFFF;
    private static final int COLOR_SECONDARY = 0xFFB8B8B8;
    private static final int COLOR_MUTED = 0xFF808080;
    private static final int COLOR_ERROR = 0xFFFF6B6B;
    private static final int COLOR_WARN = 0xFFFFBA42;
    private static final int LINE_STEP = 11;
    private static final int TOP_ACTION_BTN_H = 18;

    private record DisplayLine(FormattedCharSequence text, int color) {
    }

    private final UpdateSessionController controller;
    private final TitleScreen parentTitleScreen;
    private final BackgroundRenderer backgroundManager;

    private List<DisplayLine> detailLines = List.of();
    private int contentHeight = 0;
    private double scrollOffset = 0.0;
    private int scrollX;
    private int scrollY;
    private int scrollW;
    private int scrollH;
    private int topRightBtnW = 0;
    private int topRightBtnH = 0;

    private String toastMessage;
    private long toastExpireMs;

    public UpdaterErrorScreen(
            UpdateSessionController controller,
            TitleScreen parentTitleScreen,
            BackgroundRenderer backgroundManager
    ) {
        super(Component.translatable("chiffon_updater.screen.error.title"));
        this.controller = controller;
        this.parentTitleScreen = parentTitleScreen;
        this.backgroundManager = backgroundManager;
    }

    /**
     * Determines whether the "Reconfigure Update Source" escape hatch should be offered when
     * bundled config is broken or remote endpoint is unreachable (and no custom source override
     * is active to restore from).
     */
    public static boolean shouldShowReconfigureSourceButton(
            UpdaterDiagnosticFormatter.ErrorReport report,
            boolean usingSourceOverride
    ) {
        return UiFlowHelpers.shouldShowReconfigureSourceButton(report, usingSourceOverride);
    }

    @Override
    public boolean shouldCloseOnEsc() {
        return false;
    }

    @Override
    protected void init() {
        super.init();
        clearWidgets();

        boolean narrow = this.width <= 460 || this.height <= 260;
        int panelW = Math.min(496, Math.max(260, this.width - 24));
        int panelH = Math.max(160, this.height - 20);
        int panelX = (this.width - panelW) / 2;
        int panelY = (this.height - panelH) / 2;
        int pad = narrow ? 8 : 12;

        int btnY = panelY + panelH - pad - 20;
        int gap = 4;
        int availBtnW = panelW - pad * 2;
        int btnW = Math.min(90, Math.max(46, (availBtnW - gap * 4) / 5));

        addRenderableWidget(new FlatButton(
                panelX + pad,
                btnY,
                btnW,
                20,
                Component.translatable("chiffon_updater.button.retry"),
                btn -> {
                    // FR-5.10: Manual retry resets RestartLoopGuard counter
                    controller.retryFromError(true);
                    Minecraft.getInstance().setScreen(new UpdaterLoadingScreen(controller, parentTitleScreen, backgroundManager));
                },
                true
        ));

        // FR-9.11 / A41: Error-screen Integrity Repair button (full scan bypassing local hash cache)
        addRenderableWidget(new FlatButton(
                panelX + pad + (btnW + gap),
                btnY,
                btnW,
                20,
                Component.translatable("chiffon_updater.button.repair"),
                btn -> {
                    controller.startRepair();
                    Minecraft.getInstance().setScreen(new UpdaterLoadingScreen(controller, parentTitleScreen, backgroundManager));
                }
        ));

        addRenderableWidget(new FlatButton(
                panelX + pad + (btnW + gap) * 2,
                btnY,
                btnW,
                20,
                Component.translatable("chiffon_updater.button.open_logs"),
                btn -> {
                    boolean opened = OsFolderOpener.openDirectory(controller.logsDir());
                    if (!opened) {
                        String path = controller.logsDir().toString();
                        Minecraft.getInstance().keyboardHandler.setClipboard(path);
                        showToast(Component.translatable("chiffon_updater.toast.logs_path_copied", path).getString());
                    }
                }
        ));

        addRenderableWidget(new FlatButton(
                panelX + pad + (btnW + gap) * 3,
                btnY,
                btnW,
                20,
                Component.translatable("chiffon_updater.button.copy_diagnostics"),
                btn -> {
                    UpdaterDiagnosticFormatter.ErrorReport report = controller.uiState().errorReport();
                    if (report != null) {
                        String title = Component.translatable(report.titleKey()).getString();
                        String summary = resolveSummary(report);
                        Minecraft.getInstance().keyboardHandler.setClipboard(report.toClipboardText(title, summary));
                        showToast(Component.translatable("chiffon_updater.toast.diagnostics_copied").getString());
                    }
                }
        ));

        int lastX = panelX + pad + (btnW + gap) * 4;
        int lastW = Math.max(btnW, panelX + panelW - pad - lastX);
        addRenderableWidget(new FlatButton(
                lastX,
                btnY,
                Math.min(btnW, lastW),
                20,
                Component.translatable("chiffon_updater.button.quit"),
                btn -> {
                    if (backgroundManager != null) {
                        backgroundManager.close();
                    }
                    Minecraft.getInstance().stop();
                }
        ));

        UpdateSessionController.UiState state = controller.uiState();
        UpdaterDiagnosticFormatter.ErrorReport report = state.errorReport();
        boolean offlineAvailable = state.offlineFallbackAvailable();
        boolean usingOverride = controller.isUsingSourceOverride();
        boolean showReconfigure = !usingOverride && shouldShowReconfigureSourceButton(report, false);
        topRightBtnW = 0;
        topRightBtnH = 0;

        int topBtnY = panelY + pad;
        if (offlineAvailable) {
            int desiredW = usingOverride
                    ? (narrow ? 132 : 172)
                    : (narrow ? 124 : 152);
            topRightBtnW = Math.min(desiredW, Math.max(100, (panelW - pad * 2) / 2));
            addRenderableWidget(new FlatButton(
                    panelX + panelW - pad - topRightBtnW,
                    topBtnY,
                    topRightBtnW,
                    TOP_ACTION_BTN_H,
                    Component.translatable("chiffon_updater.button.enter_offline"),
                    btn -> {
                        if (controller.proceedOfflineWithLocalVersion()) {
                            if (backgroundManager != null) {
                                backgroundManager.close();
                            }
                            Minecraft.getInstance().setScreen(parentTitleScreen);
                        }
                    },
                    true
            ));
            topRightBtnH = TOP_ACTION_BTN_H;
            topBtnY += TOP_ACTION_BTN_H + 3;
        }

        // Anti-brick fallback: when a custom source_override is active, offer one-click restore to bundled default & retry
        if (usingOverride) {
            int btnWidth = topRightBtnW > 0
                    ? topRightBtnW
                    : Math.min(narrow ? 132 : 172, Math.max(100, (panelW - pad * 2) / 2));
            topRightBtnW = btnWidth;
            addRenderableWidget(new FlatButton(
                    panelX + panelW - pad - btnWidth,
                    topBtnY,
                    btnWidth,
                    TOP_ACTION_BTN_H,
                    Component.translatable("chiffon_updater.button.restore_default_and_retry"),
                    btn -> {
                        controller.restoreDefaultSourceAndRetry();
                        Minecraft.getInstance().setScreen(new UpdaterLoadingScreen(controller, parentTitleScreen, backgroundManager));
                    }
            ));
            topRightBtnH = (topBtnY - (panelY + pad)) + TOP_ACTION_BTN_H;
        } else if (showReconfigure) {
            // Escape hatch for broken bundled config or unreachable endpoint -> open Setup Wizard
            int btnWidth = topRightBtnW > 0
                    ? topRightBtnW
                    : Math.min(narrow ? 112 : 136, Math.max(92, (panelW - pad * 2) / 2));
            topRightBtnW = btnWidth;
            addRenderableWidget(new FlatButton(
                    panelX + panelW - pad - btnWidth,
                    topBtnY,
                    btnWidth,
                    TOP_ACTION_BTN_H,
                    Component.translatable("chiffon_updater.button.reconfigure_source"),
                    btn -> Minecraft.getInstance().setScreen(
                            new ChiffonSetupWizardScreen(this, parentTitleScreen, controller, true)
                    )
            ));
            topRightBtnH = (topBtnY - (panelY + pad)) + TOP_ACTION_BTN_H;
        }

        rebuildLines(panelW - pad * 2 - 8);
    }

    @Override
    public boolean mouseScrolled(double mouseX, double mouseY, double scrollX, double scrollY) {
        if (mouseX >= this.scrollX && mouseX <= this.scrollX + this.scrollW
                && mouseY >= this.scrollY && mouseY <= this.scrollY + this.scrollH) {
            int maxScroll = Math.max(0, contentHeight - this.scrollH);
            if (maxScroll > 0) {
                this.scrollOffset = Math.max(0.0, Math.min(maxScroll, this.scrollOffset - scrollY * (LINE_STEP * 2.0)));
                return true;
            }
        }
        return super.mouseScrolled(mouseX, mouseY, scrollX, scrollY);
    }

    @Override
    public void renderBackground(GuiGraphics graphics, int mouseX, int mouseY, float partialTick) {
        // Custom background is drawn explicitly in render(); suppress Minecraft 1.21.1 post-blur overlay
    }

    @Override
    public void render(GuiGraphics graphics, int mouseX, int mouseY, float partialTick) {
        if (backgroundManager != null) {
            backgroundManager.render(graphics, this.width, this.height, partialTick);
        } else {
            graphics.fill(0, 0, this.width, this.height, 0xFF101318);
        }
        graphics.fill(0, 0, this.width, this.height, 0xC7000000);

        boolean narrow = this.width <= 460 || this.height <= 260;
        int panelW = Math.min(496, Math.max(260, this.width - 24));
        int panelH = Math.max(160, this.height - 20);
        int panelX = (this.width - panelW) / 2;
        int panelY = (this.height - panelH) / 2;
        int pad = narrow ? 8 : 12;

        // Single outer panel only (NO inner secondary box)
        graphics.fill(panelX, panelY, panelX + panelW, panelY + panelH, 0xE60E0E10);
        graphics.renderOutline(panelX, panelY, panelW, panelH, 0x3DFFFFFF);

        UpdateSessionController.UiState state = controller.uiState();
        UpdaterDiagnosticFormatter.ErrorReport report = state.errorReport();
        String titleText = report != null
                ? Component.translatable(report.titleKey()).getString()
                : Component.translatable("chiffon_updater.screen.error.title").getString();
        String summaryText = report != null ? resolveSummary(report) : "";

        // Reserve space for top-right button(s) so title & hints NEVER collide with them (P1-6b)
        int fullTextW = panelW - pad * 2;
        int headerWrapW = topRightBtnW > 0
                ? Math.max(72, fullTextW - topRightBtnW - 8)
                : fullTextW;

        Component titleComp = Component.literal(titleText).withStyle(Style.EMPTY.withBold(true));
        List<FormattedCharSequence> titleLines = this.font.split(titleComp, headerWrapW);
        int cursorY = panelY + pad;
        for (int i = 0; i < Math.min(2, titleLines.size()); i++) {
            graphics.drawString(this.font, titleLines.get(i), panelX + pad, cursorY, COLOR_ERROR, true);
            cursorY += 12;
        }
        cursorY += 1;

        if (state.offlineFallbackAvailable() && state.offlineFallbackVersion() != null) {
            Component offlineHint = Component.translatable(
                    "chiffon_updater.error.offline_fallback_hint",
                    state.offlineFallbackVersion()
            );
            List<FormattedCharSequence> hintLines = this.font.split(offlineHint, headerWrapW);
            for (int i = 0; i < Math.min(2, hintLines.size()); i++) {
                graphics.drawString(this.font, hintLines.get(i), panelX + pad, cursorY, COLOR_WARN, true);
                cursorY += LINE_STEP;
            }
        }

        if (controller.isUsingSourceOverride()) {
            Component customSrcWarn = Component.translatable("chiffon_updater.error.custom_source_active");
            List<FormattedCharSequence> warnLines = this.font.split(customSrcWarn, headerWrapW);
            for (int i = 0; i < Math.min(3, warnLines.size()); i++) {
                graphics.drawString(this.font, warnLines.get(i), panelX + pad, cursorY, COLOR_WARN, true);
                cursorY += LINE_STEP;
            }
        }

        if (topRightBtnH > 0) {
            cursorY = Math.max(cursorY, panelY + pad + topRightBtnH + 4);
        }

        List<FormattedCharSequence> summaryLines = this.font.split(Component.literal(summaryText), fullTextW);
        for (int i = 0; i < Math.min(2, summaryLines.size()); i++) {
            graphics.drawString(this.font, summaryLines.get(i), panelX + pad, cursorY, COLOR_SECONDARY, true);
            cursorY += LINE_STEP;
        }

        // Subtle horizontal divider separating header from borderless scrollable details
        int dividerY = cursorY + 3;
        graphics.fill(panelX + pad, dividerY, panelX + panelW - pad, dividerY + 1, 0x22FFFFFF);

        int footerTop = panelY + panelH - pad - 32;
        scrollX = panelX + pad;
        scrollY = dividerY + 6;
        scrollW = Math.max(80, fullTextW);
        scrollH = Math.max(30, footerTop - scrollY);

        int maxScroll = Math.max(0, contentHeight - scrollH);
        if (scrollOffset > maxScroll) {
            scrollOffset = maxScroll;
        }

        graphics.enableScissor(scrollX, scrollY, scrollX + scrollW, scrollY + scrollH);
        int lineY = scrollY - (int) Math.round(scrollOffset);
        for (DisplayLine line : detailLines) {
            if (lineY + LINE_STEP >= scrollY && lineY <= scrollY + scrollH) {
                if (line.text() != FormattedCharSequence.EMPTY) {
                    graphics.drawString(this.font, line.text(), scrollX, lineY, line.color(), true);
                }
            }
            lineY += LINE_STEP;
        }
        graphics.disableScissor();

        if (contentHeight > scrollH) {
            int barX = scrollX + scrollW - 4;
            graphics.fill(barX, scrollY, barX + 4, scrollY + scrollH, 0x59000000);
            int thumbH = Math.max(14, (int) ((double) scrollH * scrollH / contentHeight));
            int thumbY = scrollY + (int) ((scrollOffset / Math.max(1, maxScroll)) * (scrollH - thumbH));
            graphics.fill(barX, thumbY, barX + 4, thumbY + thumbH, 0xFF787880);
        }

        // Trusted key fingerprint line above action buttons (FR-3.21)
        String fp = report != null ? report.trustedFingerprint() : controller.activeTrustedFingerprint();
        if (fp != null && !fp.isBlank()) {
            String fpLine = Component.translatable("chiffon_updater.signature.trusted_fp", fp).getString();
            graphics.drawString(this.font, this.font.plainSubstrByWidth(fpLine, fullTextW), panelX + pad, footerTop + 1, COLOR_MUTED, true);
        }

        super.render(graphics, mouseX, mouseY, partialTick);

        // Plain-text toast (no left vertical bar)
        if (toastMessage != null && System.currentTimeMillis() < toastExpireMs) {
            int tw = this.font.width(toastMessage) + 16;
            int tx = (this.width - tw) / 2;
            int ty = 10;
            graphics.fill(tx, ty, tx + tw, ty + 18, 0xEE0E0E10);
            graphics.renderOutline(tx, ty, tw, 18, 0x40FFFFFF);
            graphics.drawCenteredString(this.font, toastMessage, this.width / 2, ty + 5, COLOR_WHITE);
        }
    }

    private void rebuildLines(int wrapWidth) {
        UpdaterDiagnosticFormatter.ErrorReport report = controller.uiState().errorReport();
        if (report == null) {
            detailLines = List.of();
            contentHeight = 0;
            return;
        }
        int effectiveW = Math.max(80, wrapWidth);
        List<DisplayLine> lines = new ArrayList<>();

        Component techHeader = Component.translatable("chiffon_updater.error.technical_details")
                .withStyle(Style.EMPTY.withBold(true));
        lines.add(new DisplayLine(techHeader.getVisualOrderText(), COLOR_WHITE));

        for (Map.Entry<String, String> entry : report.technicalDetails().entrySet()) {
            String key = entry.getKey();
            int valColor = COLOR_SECONDARY;
            if ("LockedFile".equals(key) || "FailedFile".equals(key) || "ErrorCode".equals(key) || "FailureType".equals(key) || "Category".equals(key)) {
                valColor = COLOR_ERROR;
            } else if ("ActualHash".equals(key) || "ActualSHA256".equals(key) || "RestartAttempts".equals(key)
                    || "RepeatCycles".equals(key) || "RewrittenCount".equals(key)
                    || "RewrittenFilesOmitted".equals(key) || "PreserveHint".equals(key)
                    || key.startsWith("RewrittenFile[")) {
                valColor = COLOR_WARN;
            }
            String raw = key + ": " + entry.getValue();
            for (FormattedCharSequence seq : this.font.split(Component.literal(raw), effectiveW)) {
                lines.add(new DisplayLine(seq, valColor));
            }
        }

        if (!report.adviceKeys().isEmpty()) {
            lines.add(new DisplayLine(FormattedCharSequence.EMPTY, COLOR_SECONDARY));
            Component adviceHeader = Component.translatable("chiffon_updater.error.advice_heading")
                    .withStyle(Style.EMPTY.withBold(true));
            lines.add(new DisplayLine(adviceHeader.getVisualOrderText(), COLOR_WHITE));

            int idx = 1;
            for (String adviceKey : report.adviceKeys()) {
                String text = idx++ + ". " + Component.translatable(adviceKey).getString();
                for (FormattedCharSequence seq : this.font.split(Component.literal(text), effectiveW)) {
                    lines.add(new DisplayLine(seq, COLOR_SECONDARY));
                }
            }
        }

        this.detailLines = List.copyOf(lines);
        this.contentHeight = lines.size() * LINE_STEP;
    }

    private String resolveSummary(UpdaterDiagnosticFormatter.ErrorReport report) {
        if (report.lockedFilePath() != null && !report.lockedFilePath().isBlank()) {
            return Component.translatable(report.summaryKey(), report.lockedFilePath()).getString();
        }
        if (report.summaryDetail() != null && !report.summaryDetail().isBlank()) {
            return Component.translatable(report.summaryKey(), report.summaryDetail()).getString();
        }
        return Component.translatable(report.summaryKey()).getString();
    }

    private void showToast(String message) {
        this.toastMessage = message;
        this.toastExpireMs = System.currentTimeMillis() + 2500L;
    }
}
