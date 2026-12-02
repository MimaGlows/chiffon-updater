package dev.chiffonupdater.neoforge.client.ui;

import dev.chiffonupdater.core.handshake.MaintenanceStatus;
import dev.chiffonupdater.neoforge.client.runtime.UpdateSessionController;
import dev.chiffonupdater.neoforge.client.ui.bg.BackgroundRenderer;
import net.minecraft.client.Minecraft;
import net.minecraft.client.gui.GuiGraphics;
import net.minecraft.client.gui.screens.Screen;
import net.minecraft.client.gui.screens.TitleScreen;
import net.minecraft.network.chat.Component;
import net.minecraft.network.chat.Style;
import net.minecraft.util.FormattedCharSequence;

import java.util.List;

/**
 * Centered single-layer native dark maintenance interception screen ({@code Dist.CLIENT}, P0-3).
 *
 * <p>Shown immediately after Key B handshake verification when {@code maintenance.enabled == true},
 * blocking environment checks, agreement prompts, and downloads. Provides Re-check Status and Quit Game
 * actions, plus Restore Default Source &amp; Retry when {@code source_override} is active.
 */
public final class MaintenanceModeScreen extends Screen {
    private static final int COLOR_WHITE = 0xFFFFFFFF;
    private static final int COLOR_SECONDARY = 0xFFB8B8B8;
    private static final int COLOR_MUTED = 0xFF888888;
    private static final int COLOR_WARN = 0xFFFFBA42;
    private static final int LINE_STEP = 11;

    private final UpdateSessionController controller;
    private final TitleScreen parentTitleScreen;
    private final BackgroundRenderer backgroundRenderer;

    private int panelX;
    private int panelY;
    private int panelW;
    private int panelH;
    private int topRightBtnW;
    private int scrollX;
    private int scrollY;
    private int scrollW;
    private int scrollH;
    private int contentHeight;
    private double scrollOffset;

    public MaintenanceModeScreen(
            UpdateSessionController controller,
            TitleScreen parentTitleScreen,
            BackgroundRenderer backgroundRenderer
    ) {
        super(Component.translatable("chiffon_updater.screen.maintenance.title"));
        this.controller = controller;
        this.parentTitleScreen = parentTitleScreen;
        this.backgroundRenderer = backgroundRenderer;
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
        int pad = narrow ? 8 : 12;
        panelW = Math.min(440, Math.max(270, this.width - (narrow ? 14 : 28)));
        panelH = Math.min(230, Math.max(168, this.height - (narrow ? 14 : 24)));
        panelX = (this.width - panelW) / 2;
        panelY = (this.height - panelH) / 2;

        // Anti-brick action when custom source_override is active
        topRightBtnW = 0;
        if (controller.isUsingSourceOverride()) {
            int restoreW = Math.min(narrow ? 148 : 186, panelW - pad * 2);
            topRightBtnW = restoreW;
            addRenderableWidget(new FlatButton(
                    panelX + panelW - pad - restoreW,
                    panelY + pad - 1,
                    restoreW,
                    18,
                    Component.translatable("chiffon_updater.button.restore_default_and_retry"),
                    btn -> {
                        controller.restoreDefaultSourceAndRetry();
                        Minecraft.getInstance().setScreen(
                                new UpdaterLoadingScreen(controller, parentTitleScreen, backgroundRenderer)
                        );
                    }
            ));
        }

        int btnY = panelY + panelH - pad - 20;
        int gap = 6;
        int innerW = panelW - pad * 2;
        int colW = (innerW - gap) / 2;

        addRenderableWidget(new FlatButton(
                panelX + pad,
                btnY,
                colW,
                20,
                Component.translatable("chiffon_updater.maintenance.button.recheck"),
                btn -> {
                    controller.recheckFromMaintenance();
                    Minecraft.getInstance().setScreen(
                            new UpdaterLoadingScreen(controller, parentTitleScreen, backgroundRenderer)
                    );
                },
                true
        ));

        addRenderableWidget(new FlatButton(
                panelX + pad + colW + gap,
                btnY,
                panelX + panelW - pad - (panelX + pad + colW + gap),
                20,
                Component.translatable("chiffon_updater.button.quit"),
                btn -> {
                    if (backgroundRenderer != null) {
                        backgroundRenderer.close();
                    }
                    Minecraft.getInstance().stop();
                }
        ));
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
        // Suppress Minecraft 1.21.1 post-blur overlay
    }

    @Override
    public void render(GuiGraphics graphics, int mouseX, int mouseY, float partialTick) {
        if (backgroundRenderer != null) {
            backgroundRenderer.render(graphics, this.width, this.height, partialTick);
        } else {
            graphics.fill(0, 0, this.width, this.height, 0xFF101318);
        }
        graphics.fill(0, 0, this.width, this.height, 0xC7000000);
        graphics.flush();

        // Single-layer centered dark panel (zero rounded corners, zero left vertical accent bars)
        graphics.fill(panelX, panelY, panelX + panelW, panelY + panelH, 0xF00E0E10);
        graphics.renderOutline(panelX, panelY, panelW, panelH, 0x45FFFFFF);

        boolean narrow = this.width <= 460 || this.height <= 260;
        int pad = narrow ? 8 : 12;
        int innerW = panelW - pad * 2;
        UpdateSessionController.UiState state = controller.uiState();
        MaintenanceStatus maint = state.maintenanceStatus() != null
                ? state.maintenanceStatus()
                : MaintenanceStatus.DISABLED;

        boolean hasTopRightBtn = controller.isUsingSourceOverride() && topRightBtnW > 0;
        int headerWrapW = hasTopRightBtn
                ? Math.max(72, innerW - topRightBtnW - 8)
                : innerW;

        int cursorY = panelY + pad;
        Component titleComp = Component.translatable("chiffon_updater.screen.maintenance.title")
                .withStyle(Style.EMPTY.withBold(true));
        List<FormattedCharSequence> titleLines = this.font.split(titleComp, headerWrapW);
        for (int i = 0; i < Math.min(2, titleLines.size()); i++) {
            graphics.drawString(this.font, titleLines.get(i), panelX + pad, cursorY, COLOR_WARN, true);
            cursorY += 12;
        }
        cursorY += 1;

        String packHeader = state.packName() != null ? state.packName() : "Chiffon Updater";
        if (state.targetVersion() != null && !state.targetVersion().isBlank()) {
            packHeader += " · v" + state.targetVersion();
        }
        List<FormattedCharSequence> packLines = this.font.split(Component.literal(packHeader), headerWrapW);
        for (int i = 0; i < Math.min(2, packLines.size()); i++) {
            graphics.drawString(this.font, packLines.get(i), panelX + pad, cursorY, COLOR_MUTED, true);
            cursorY += LINE_STEP;
        }
        cursorY += 1;
        if (hasTopRightBtn) {
            cursorY = Math.max(cursorY, panelY + pad + 20);
        }

        graphics.fill(panelX + pad, cursorY, panelX + panelW - pad, cursorY + 1, 0x22FFFFFF);
        cursorY += 8;

        String locale = currentLocaleCode();
        String msgText = maint.messageFor(locale)
                .orElseGet(() -> Component.translatable("chiffon_updater.maintenance.default_message").getString());

        int footerTop = panelY + panelH - pad - 24;
        int etaReserve = maint.eta().isPresent() ? 18 : 0;
        int msgLimitY = footerTop - etaReserve - 4;

        scrollX = panelX + pad;
        scrollY = cursorY;
        scrollW = Math.max(80, innerW);
        scrollH = Math.max(24, msgLimitY - scrollY);

        int msgWrapW = Math.max(72, scrollW - 6);
        List<FormattedCharSequence> lines = this.font.split(Component.literal(msgText), msgWrapW);
        contentHeight = lines.size() * LINE_STEP;
        int maxScroll = Math.max(0, contentHeight - scrollH);
        if (scrollOffset > maxScroll) {
            scrollOffset = maxScroll;
        }

        graphics.enableScissor(scrollX, scrollY, scrollX + scrollW, scrollY + scrollH);
        int lineY = scrollY - (int) Math.round(scrollOffset);
        for (FormattedCharSequence line : lines) {
            if (lineY + LINE_STEP >= scrollY && lineY <= scrollY + scrollH) {
                graphics.drawString(this.font, line, scrollX, lineY, COLOR_WHITE, true);
            }
            lineY += LINE_STEP;
        }
        graphics.disableScissor();

        if (contentHeight > scrollH) {
            int barX = scrollX + scrollW - 2;
            graphics.fill(barX, scrollY, barX + 2, scrollY + scrollH, 0x59000000);
            int thumbH = Math.max(14, (int) ((double) scrollH * scrollH / contentHeight));
            int thumbY = scrollY + (int) ((scrollOffset / Math.max(1, maxScroll)) * (scrollH - thumbH));
            graphics.fill(barX, thumbY, barX + 2, thumbY + thumbH, 0xFF787880);
        }

        if (maint.eta().isPresent()) {
            String etaLine = Component.translatable("chiffon_updater.maintenance.eta", maint.eta().get()).getString();
            int etaY = footerTop - 16;
            graphics.drawString(
                    this.font,
                    this.font.plainSubstrByWidth(etaLine, innerW),
                    panelX + pad,
                    etaY,
                    COLOR_SECONDARY,
                    true
            );
        }

        graphics.flush();
        super.render(graphics, mouseX, mouseY, partialTick);
    }

    private static String currentLocaleCode() {
        try {
            Minecraft mc = Minecraft.getInstance();
            if (mc != null && mc.getLanguageManager() != null) {
                return mc.getLanguageManager().getSelected();
            }
        } catch (Throwable ignored) {
        }
        return "zh_cn";
    }
}
