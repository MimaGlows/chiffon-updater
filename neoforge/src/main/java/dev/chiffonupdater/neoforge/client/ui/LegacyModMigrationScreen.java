package dev.chiffonupdater.neoforge.client.ui;

import dev.chiffonupdater.core.migration.LegacyModDetector;
import dev.chiffonupdater.neoforge.client.runtime.UpdateSessionController;
import dev.chiffonupdater.neoforge.client.ui.bg.BackgroundRenderer;
import net.minecraft.client.Minecraft;
import net.minecraft.client.gui.GuiGraphics;
import net.minecraft.client.gui.screens.Screen;
import net.minecraft.network.chat.Component;
import net.minecraft.network.chat.Style;
import net.minecraft.util.FormattedCharSequence;

import java.util.List;

/**
 * First-takeover legacy unmanaged mods backup confirmation modal ({@code Dist.CLIENT}, Stage 11).
 *
 * <p>Shown BEFORE any downloads begin when {@code .chiffon-state.json} does not exist yet and unmanaged
 * {@code mods/*.jar} files are detected. Clearly lists detected filenames and explains they will be safely
 * moved (NEVER deleted) to {@code mods-backup-pre-chiffon/<timestamp>/}.
 *
 * <p>Native MC flat visual style: single-layer centered panel (no nested inner boxes), zero rounded corners,
 * zero left vertical bars, uniform 1x font, scissored borderless file list separated by a 1px horizontal divider,
 * dark flat {@link FlatButton}s with 1px white hover borders, compatible with {@code 640x360} and {@code 427x240}.
 */
public final class LegacyModMigrationScreen extends Screen {
    private static final int COLOR_WHITE = 0xFFFFFFFF;
    private static final int COLOR_SECONDARY = 0xFFC8C8C8;
    private static final int COLOR_MUTED = 0xFF8C8C94;
    private static final int COLOR_WARN = 0xFFFFBA42;
    private static final int LINE_HEIGHT = 12;
    private static final int SCROLL_HINT_RESERVE_PX = 14;

    private final Screen parentLoadingScreen;
    private final UpdateSessionController controller;
    private final BackgroundRenderer backgroundRenderer;
    private final LegacyModDetector.DetectionResult detection;

    private int panelX;
    private int panelY;
    private int panelW;
    private int panelH;
    private int listX;
    private int listY;
    private int listW;
    private int listH;
    private int visibleRows = 4;
    private int scrollOffset = 0;

    public LegacyModMigrationScreen(
            Screen parentLoadingScreen,
            UpdateSessionController controller,
            BackgroundRenderer backgroundRenderer,
            LegacyModDetector.DetectionResult detection
    ) {
        super(Component.translatable("chiffon_updater.screen.legacy_migration.title"));
        this.parentLoadingScreen = parentLoadingScreen;
        this.controller = controller;
        this.backgroundRenderer = backgroundRenderer;
        this.detection = detection;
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
        panelW = Math.min(460, Math.max(260, this.width - 24));
        panelH = Math.min(284, Math.max(176, this.height - 20));
        panelX = (this.width - panelW) / 2;
        panelY = (this.height - panelH) / 2;

        int btnY = panelY + panelH - pad - 20;
        int gap = 8;
        int availW = panelW - pad * 2;
        int confirmW = Math.min(168, (availW - gap) * 55 / 100);
        int cancelW = Math.min(136, availW - gap - confirmW);

        // Cancel & Quit Game (prevents launching with conflicting duplicate mods)
        addRenderableWidget(new FlatButton(
                panelX + pad,
                btnY,
                cancelW,
                20,
                Component.translatable("chiffon_updater.legacy_migration.button.cancel_exit"),
                btn -> {
                    if (backgroundRenderer != null) {
                        backgroundRenderer.close();
                    }
                    controller.cancelLegacyMigrationAndExit();
                },
                false
        ));

        // Confirm Backup & Continue Update (default recommended)
        addRenderableWidget(new FlatButton(
                panelX + panelW - pad - confirmW,
                btnY,
                confirmW,
                20,
                Component.translatable("chiffon_updater.legacy_migration.button.confirm_backup"),
                btn -> {
                    controller.confirmLegacyMigrationAndContinue();
                    Minecraft.getInstance().setScreen(parentLoadingScreen);
                },
                true
        ));
    }

    @Override
    public boolean mouseScrolled(double mouseX, double mouseY, double scrollX, double scrollY) {
        int maxScroll = Math.max(0, detection.legacyUnmanagedMods().size() - visibleRows);
        if (maxScroll > 0 && mouseX >= listX && mouseX <= listX + listW
                && mouseY >= listY && mouseY <= listY + listH) {
            int next = Math.max(0, Math.min(maxScroll, scrollOffset - (scrollY > 0 ? 1 : -1)));
            if (next != scrollOffset) {
                scrollOffset = next;
                return true;
            }
        }
        return super.mouseScrolled(mouseX, mouseY, scrollX, scrollY);
    }

    @Override
    public void renderBackground(GuiGraphics graphics, int mouseX, int mouseY, float partialTick) {
        // Rendered explicitly in render() to avoid Minecraft 1.21.1 post-blur overlay
    }

    @Override
    public void render(GuiGraphics graphics, int mouseX, int mouseY, float partialTick) {
        if (backgroundRenderer != null) {
            backgroundRenderer.render(graphics, this.width, this.height, partialTick);
        } else if (this.minecraft != null && this.minecraft.level == null) {
            this.renderPanorama(graphics, partialTick);
        }
        graphics.fill(0, 0, this.width, this.height, 0xB8000000);
        graphics.flush();

        boolean narrow = this.width <= 460 || this.height <= 260;
        int pad = narrow ? 8 : 12;

        // Single-layer centered dark flat panel
        graphics.fill(panelX, panelY, panelX + panelW, panelY + panelH, 0xF5101014);
        graphics.renderOutline(panelX, panelY, panelW, panelH, 0x45FFFFFF);

        int textW = panelW - pad * 2;
        Component titleComp = Component.translatable("chiffon_updater.screen.legacy_migration.title")
                .withStyle(Style.EMPTY.withBold(true));
        String hintKey = controller.startupGateHintKey(UpdateSessionController.GateStatus.LEGACY_MIGRATION_PROMPT);
        int titleMaxW = textW;
        if (hintKey != null) {
            String hintText = Component.translatable(hintKey).getString();
            int hw = this.font.width(hintText);
            if (textW - hw - 10 >= 110) {
                graphics.drawString(this.font, hintText, panelX + panelW - pad - hw, panelY + pad, COLOR_MUTED, true);
                titleMaxW = textW - hw - 10;
            }
        }
        graphics.drawString(this.font, this.font.plainSubstrByWidth(titleComp.getString(), titleMaxW),
                panelX + pad, panelY + pad, COLOR_WARN, true);

        int modCount = detection.legacyUnmanagedMods().size();
        Component countSub = Component.translatable("chiffon_updater.legacy_migration.count_subtitle", modCount);
        graphics.drawString(this.font, this.font.plainSubstrByWidth(countSub.getString(), textW),
                panelX + pad, panelY + pad + 12, COLOR_SECONDARY, true);

        int dividerY = panelY + pad + 24;
        graphics.fill(panelX + 1, dividerY, panelX + panelW - 1, dividerY + 1, 0x24FFFFFF);

        // Explanation paragraph
        Component explanation = Component.translatable(
                "chiffon_updater.legacy_migration.explanation",
                modCount,
                detection.backupTimestamp()
        );
        List<FormattedCharSequence> wrapped = this.font.split(explanation, textW);
        int maxExpLines = narrow ? 3 : 4;
        int expY = dividerY + 5;
        int expLinesDrawn = Math.min(maxExpLines, wrapped.size());
        for (int i = 0; i < expLinesDrawn; i++) {
            graphics.drawString(this.font, wrapped.get(i), panelX + pad, expY + i * 10, COLOR_WHITE, true);
        }

        // Borderless scrollable file list separated by a single 1px horizontal divider (P1-6e)
        int footerTop = panelY + panelH - pad - 25;
        int listDividerY = expY + expLinesDrawn * 10 + 5;
        graphics.fill(panelX + pad, listDividerY, panelX + panelW - pad, listDividerY + 1, 0x24FFFFFF);

        listX = panelX + pad;
        listY = listDividerY + 4;
        listW = textW;
        listH = Math.max(LINE_HEIGHT + SCROLL_HINT_RESERVE_PX, footerTop - listY);

        List<String> mods = detection.legacyUnmanagedMods();
        int rawVisibleRows = Math.max(1, listH / LINE_HEIGHT);
        boolean needsScroll = mods.size() > rawVisibleRows;
        int rowsViewportH = needsScroll
                ? Math.max(LINE_HEIGHT, listH - SCROLL_HINT_RESERVE_PX)
                : listH;
        visibleRows = Math.max(1, rowsViewportH / LINE_HEIGHT);
        int maxScroll = Math.max(0, mods.size() - visibleRows);
        if (scrollOffset > maxScroll) {
            scrollOffset = maxScroll;
        }

        int itemMaxW = listW - (maxScroll > 0 ? 10 : 4);
        int countVisible = Math.min(visibleRows, mods.size() - scrollOffset);

        graphics.enableScissor(listX, listY, listX + listW, listY + rowsViewportH);
        for (int i = 0; i < countVisible; i++) {
            String relPath = mods.get(scrollOffset + i);
            String displayName = relPath.startsWith("mods/") ? relPath.substring("mods/".length()) : relPath;
            int ry = listY + i * LINE_HEIGHT;
            graphics.drawString(
                    this.font,
                    this.font.plainSubstrByWidth("- " + displayName, itemMaxW),
                    listX + 2,
                    ry,
                    COLOR_SECONDARY,
                    true
            );
        }
        graphics.disableScissor();

        if (maxScroll > 0) {
            int trackX = listX + listW - 3;
            int trackY = listY;
            int trackH = Math.max(12, rowsViewportH - 2);
            graphics.fill(trackX, trackY, trackX + 2, trackY + trackH, 0x24FFFFFF);
            int thumbH = Math.max(12, (int) Math.round(trackH * ((double) visibleRows / mods.size())));
            int thumbY = trackY + (int) Math.round((trackH - thumbH) * ((double) scrollOffset / maxScroll));
            graphics.fill(trackX, thumbY, trackX + 2, thumbY + thumbH, 0x99FFFFFF);

            String hint = Component.translatable("chiffon_updater.legacy_migration.scroll_hint",
                    scrollOffset + 1, Math.min(mods.size(), scrollOffset + visibleRows), mods.size()).getString();
            int hw = this.font.width(hint);
            int hintY = listY + rowsViewportH + 3;
            graphics.drawString(this.font, this.font.plainSubstrByWidth(hint, listW),
                    listX + Math.max(0, listW - hw), hintY, COLOR_MUTED, true);
        }

        graphics.flush();
        super.render(graphics, mouseX, mouseY, partialTick);
    }
}
