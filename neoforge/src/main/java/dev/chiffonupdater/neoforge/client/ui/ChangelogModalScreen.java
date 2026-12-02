package dev.chiffonupdater.neoforge.client.ui;

import dev.chiffonupdater.core.state.StateStore;
import dev.chiffonupdater.neoforge.client.runtime.ChangelogHistoryStore;
import dev.chiffonupdater.neoforge.client.runtime.UpdateSessionController;
import net.minecraft.client.Minecraft;
import net.minecraft.client.gui.GuiGraphics;
import net.minecraft.client.gui.screens.Screen;
import net.minecraft.network.chat.Component;
import net.minecraft.network.chat.Style;

import java.util.List;

/**
 * Main-menu "Changelog" modal showing recent verified plain-text Markdown announcements and the
 * trusted Ed25519 key fingerprint (FR-4.3, FR-3.21).
 */
public final class ChangelogModalScreen extends Screen {
    private static final int COLOR_WHITE = 0xFFFFFFFF;
    private static final int COLOR_SECONDARY = 0xFFB8B8B8;
    private static final int COLOR_MUTED = 0xFF808080;
    private static final int RAIL_ROW_HEIGHT = 26;

    private final Screen parent;
    private final UpdateSessionController controller;
    private final List<ChangelogHistoryStore.Entry> entries;
    private final String installedVersion;
    private final MarkdownTextRenderer markdownRenderer = new MarkdownTextRenderer();

    private int selectedIndex = 0;
    private double railScrollOffset = 0.0;
    private int dialogX;
    private int dialogY;
    private int dialogW;
    private int dialogH;
    private int railX;
    private int railY;
    private int railW;
    private int railH;
    private int contentX;
    private int contentY;
    private int contentW;
    private int contentH;

    private String toastMessage;
    private long toastExpireMs;

    public ChangelogModalScreen(Screen parent, UpdateSessionController controller) {
        super(Component.translatable("chiffon_updater.screen.changelog.title"));
        this.parent = parent;
        this.controller = controller;
        this.entries = ChangelogHistoryStore.load(controller.instanceRoot());
        this.installedVersion = StateStore.readInstalledVersion(controller.instanceRoot()).orElse("");
    }

    @Override
    protected void init() {
        super.init();
        clearWidgets();

        dialogW = Math.min(468, Math.max(260, this.width - 24));
        dialogH = Math.min(264, Math.max(160, this.height - 20));
        dialogX = (this.width - dialogW) / 2;
        dialogY = (this.height - dialogH) / 2;
        railW = this.width <= 460 ? 74 : 88;

        int headH = 26;
        int footH = 28;
        int bodyY = dialogY + headH;
        int bodyH = Math.max(40, dialogH - headH - footH);

        railX = dialogX + 1;
        railY = bodyY + 1;
        railH = Math.max(RAIL_ROW_HEIGHT, bodyH - 1);

        int maxRailScroll = Math.max(0, entries.size() * RAIL_ROW_HEIGHT - railH);
        if (railScrollOffset > maxRailScroll) {
            railScrollOffset = maxRailScroll;
        }

        contentX = dialogX + railW + 10;
        contentY = bodyY + 8;
        contentW = Math.max(80, dialogW - railW - 18);
        contentH = Math.max(30, bodyH - 16);

        // Flat close button at top-right & bottom-right + Copy Fingerprint
        addRenderableWidget(new FlatButton(
                dialogX + dialogW - 24, dialogY + 3, 20, 20,
                Component.literal("\u00D7"),
                btn -> onClose()
        ));

        int footBtnY = dialogY + dialogH - 24;
        addRenderableWidget(new FlatButton(
                dialogX + dialogW - 62, footBtnY, 54, 20,
                Component.translatable("chiffon_updater.button.close"),
                btn -> onClose()
        ));

        addRenderableWidget(new FlatButton(
                dialogX + dialogW - 134, footBtnY, 68, 20,
                Component.translatable("chiffon_updater.button.copy_fingerprint"),
                btn -> {
                    String fp = activeFingerprint();
                    if (!fp.isBlank()) {
                        Minecraft.getInstance().keyboardHandler.setClipboard(fp);
                        toastMessage = Component.translatable("chiffon_updater.toast.fingerprint_copied", fp).getString();
                        toastExpireMs = System.currentTimeMillis() + 2200L;
                    }
                }
        ));
    }

    @Override
    public void onClose() {
        Minecraft.getInstance().setScreen(parent);
    }

    @Override
    public boolean mouseClicked(double mouseX, double mouseY, int button) {
        if (button == 0 && !entries.isEmpty()) {
            if (mouseX >= railX && mouseX <= dialogX + railW && mouseY >= railY && mouseY <= railY + railH) {
                int idx = (int) ((mouseY - railY + railScrollOffset) / (double) RAIL_ROW_HEIGHT);
                if (idx >= 0 && idx < entries.size()) {
                    selectedIndex = idx;
                    markdownRenderer.resetScroll();
                    return true;
                }
            }
        }
        return super.mouseClicked(mouseX, mouseY, button);
    }

    @Override
    public boolean mouseScrolled(double mouseX, double mouseY, double scrollX, double scrollY) {
        if (mouseX >= railX && mouseX <= dialogX + railW
                && mouseY >= railY && mouseY <= railY + railH) {
            int maxRailScroll = Math.max(0, entries.size() * RAIL_ROW_HEIGHT - railH);
            if (maxRailScroll > 0) {
                railScrollOffset = Math.max(0.0, Math.min(maxRailScroll, railScrollOffset - scrollY * RAIL_ROW_HEIGHT));
                return true;
            }
        }
        if (markdownRenderer.mouseScrolled(contentX, contentY, contentW, contentH, mouseX, mouseY, scrollY)) {
            return true;
        }
        return super.mouseScrolled(mouseX, mouseY, scrollX, scrollY);
    }

    @Override
    public void renderBackground(GuiGraphics graphics, int mouseX, int mouseY, float partialTick) {
        // Custom modal backdrop is drawn explicitly in render(); suppress Minecraft 1.21.1 post-blur overlay
    }

    @Override
    public void render(GuiGraphics graphics, int mouseX, int mouseY, float partialTick) {
        if (this.minecraft != null && this.minecraft.level == null) {
            this.renderPanorama(graphics, partialTick);
        }
        graphics.fill(0, 0, this.width, this.height, 0xB8000000);
        graphics.flush();

        // Single-layer modal dialog
        graphics.fill(dialogX, dialogY, dialogX + dialogW, dialogY + dialogH, 0xE60E0E10);
        graphics.renderOutline(dialogX, dialogY, dialogW, dialogH, 0x3DFFFFFF);

        int headH = 26;
        int footH = 28;
        int bodyY = dialogY + headH;
        int bodyBottom = dialogY + dialogH - footH;
        int accentArgb = controller.uiState().accentArgb();

        // Header (1x bold white title + ellipsis-trimmed current version safe against × button)
        Component titleComp = Component.translatable("chiffon_updater.screen.changelog.title")
                .withStyle(Style.EMPTY.withBold(true));
        int titleX = dialogX + 10;
        graphics.drawString(this.font, titleComp, titleX, dialogY + 9, COLOR_WHITE, true);
        if (!installedVersion.isBlank()) {
            String curText = Component.translatable("chiffon_updater.changelog.current_version", installedVersion).getString();
            int curX = titleX + this.font.width(titleComp) + 8;
            int closeBtnLeft = dialogX + dialogW - 24;
            int maxCurW = closeBtnLeft - 6 - curX;
            if (maxCurW >= 20) {
                graphics.drawString(this.font, trimWithEllipsis(curText, maxCurW), curX, dialogY + 9, COLOR_SECONDARY, true);
            }
        }

        graphics.fill(dialogX + 1, bodyY, dialogX + dialogW - 1, bodyY + 1, 0x24FFFFFF);
        graphics.fill(dialogX + 1, bodyBottom, dialogX + dialogW - 1, bodyBottom + 1, 0x24FFFFFF);
        graphics.fill(dialogX + railW, bodyY + 1, dialogX + railW + 1, bodyBottom, 0x24FFFFFF);

        // Left version rail (independently scrollable with enableScissor + 2px scrollbar)
        int totalRailH = entries.size() * RAIL_ROW_HEIGHT;
        int maxRailScroll = Math.max(0, totalRailH - railH);
        if (railScrollOffset > maxRailScroll) {
            railScrollOffset = maxRailScroll;
        }
        int railTextMaxW = Math.max(24, railW - 12 - (maxRailScroll > 0 ? 4 : 0));

        graphics.enableScissor(railX, railY, dialogX + railW, bodyBottom);
        int rowY = railY - (int) Math.round(railScrollOffset);
        for (int i = 0; i < entries.size(); i++) {
            if (rowY + RAIL_ROW_HEIGHT >= railY && rowY <= bodyBottom) {
                ChangelogHistoryStore.Entry entry = entries.get(i);
                boolean selected = (i == selectedIndex);
                if (selected) {
                    graphics.fill(railX, rowY, dialogX + railW, rowY + RAIL_ROW_HEIGHT, 0x1AFFFFFF);
                }
                int verColor = selected ? accentArgb : COLOR_WHITE;
                graphics.drawString(this.font, this.font.plainSubstrByWidth(entry.version(), railTextMaxW),
                        dialogX + 8, rowY + 4, verColor, true);
                String shortDate = shortDate(entry.published());
                graphics.drawString(this.font, this.font.plainSubstrByWidth(shortDate, railTextMaxW),
                        dialogX + 8, rowY + 14, COLOR_MUTED, true);
                graphics.fill(railX, rowY + RAIL_ROW_HEIGHT - 1, dialogX + railW, rowY + RAIL_ROW_HEIGHT, 0x14FFFFFF);
            }
            rowY += RAIL_ROW_HEIGHT;
        }
        graphics.disableScissor();

        if (maxRailScroll > 0) {
            int trackX = dialogX + railW - 3;
            int trackH = Math.max(12, railH - 4);
            graphics.fill(trackX, railY + 2, trackX + 2, railY + 2 + trackH, 0x24FFFFFF);
            int thumbH = Math.max(14, (int) Math.round(trackH * ((double) railH / totalRailH)));
            int thumbY = railY + 2 + (int) Math.round((trackH - thumbH) * (railScrollOffset / maxRailScroll));
            graphics.fill(trackX, thumbY, trackX + 2, thumbY + thumbH, 0x99FFFFFF);
        }

        // Right scrollable Markdown content (no nested box)
        String locale = UpdaterLoadingScreen.currentLocaleCode();
        if (entries.isEmpty()) {
            graphics.drawString(
                    this.font,
                    Component.translatable("chiffon_updater.changelog.empty"),
                    contentX,
                    contentY,
                    COLOR_MUTED,
                    true
            );
        } else {
            ChangelogHistoryStore.Entry active = entries.get(Math.min(selectedIndex, entries.size() - 1));
            String headerMd = "## " + active.titleFor(locale)
                    + (active.published().isBlank() ? "" : " (" + shortDate(active.published()) + ")") + "\n";
            String bodyMd = headerMd + active.bodyFor(locale);
            markdownRenderer.setContent(
                    this.font,
                    contentW - MarkdownTextRenderer.SCROLLBAR_WIDTH - 4,
                    null,
                    accentArgb,
                    bodyMd,
                    Component.translatable("chiffon_updater.announcement.truncated")
            );
            markdownRenderer.render(graphics, this.font, contentX, contentY, contentW, contentH);
        }

        // Bottom-left muted fingerprint (clipped so it never collides with bottom buttons)
        String fp = activeFingerprint();
        if (!fp.isBlank()) {
            String fpLine = Component.translatable("chiffon_updater.signature.trusted_fp", fp).getString();
            int maxFpW = Math.max(40, (dialogX + dialogW - 140) - (dialogX + 10));
            graphics.drawString(this.font, trimWithEllipsis(fpLine, maxFpW), dialogX + 10, bodyBottom + 10, COLOR_MUTED, true);
        }

        super.render(graphics, mouseX, mouseY, partialTick);

        if (toastMessage != null && System.currentTimeMillis() < toastExpireMs) {
            int tw = this.font.width(toastMessage) + 16;
            int tx = (this.width - tw) / 2;
            int ty = 10;
            graphics.fill(tx, ty, tx + tw, ty + 18, 0xEE0E0E10);
            graphics.renderOutline(tx, ty, tw, 18, 0x40FFFFFF);
            graphics.drawCenteredString(this.font, toastMessage, this.width / 2, ty + 5, COLOR_WHITE);
        }
    }

    private String trimWithEllipsis(String text, int maxWidth) {
        if (this.font.width(text) <= maxWidth) {
            return text;
        }
        String ellipsis = "...";
        int target = Math.max(0, maxWidth - this.font.width(ellipsis));
        return this.font.plainSubstrByWidth(text, target) + ellipsis;
    }

    private String activeFingerprint() {
        if (!entries.isEmpty()) {
            ChangelogHistoryStore.Entry active = entries.get(Math.min(selectedIndex, entries.size() - 1));
            if (active.keyFingerprint16() != null && !active.keyFingerprint16().isBlank()) {
                return active.keyFingerprint16();
            }
        }
        return controller.activeTrustedFingerprint();
    }

    private static String shortDate(String raw) {
        return raw.length() >= 10 ? raw.substring(0, 10) : raw;
    }
}
