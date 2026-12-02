package dev.chiffonupdater.neoforge.client.ui;

import dev.chiffonupdater.core.config.MirrorSpec;
import dev.chiffonupdater.core.config.UpdaterConfig;
import dev.chiffonupdater.core.config.UserPreferences;
import dev.chiffonupdater.neoforge.client.runtime.UpdateSessionController;
import net.minecraft.client.Minecraft;
import net.minecraft.client.gui.GuiGraphics;
import net.minecraft.client.gui.components.Button;
import net.minecraft.client.gui.components.EditBox;
import net.minecraft.client.gui.screens.Screen;
import net.minecraft.network.chat.Component;
import net.minecraft.network.chat.Style;

import java.io.IOException;
import java.util.List;

/**
 * Centered single-layer download settings modal opened from the {@code [Download Settings]} button
 * on {@link UpdaterLoadingScreen} ({@code Dist.CLIENT}).
 *
 * <p>Strictly exposes ONLY: mirror switch, concurrency (1..8), bandwidth limit, and auto-restart toggle.
 * High-risk custom receive-source settings are NEVER exposed here.
 * Clicking Apply immediately persists {@code config/chiffon-updater-user.json} and hot-applies mirror
 * switching &amp; bandwidth throttling to the active download session.
 */
public final class DownloadSettingsScreen extends Screen {
    private static final int COLOR_WHITE = 0xFFFFFFFF;
    private static final int COLOR_MUTED = 0xFF808080;
    private static final int COLOR_ERROR = 0xFFFF6B6B;

    private final UpdaterLoadingScreen parentLoadingScreen;
    private final UpdateSessionController controller;
    private final List<MirrorSpec> mirrors;

    private int selectedMirrorIndex;
    private int concurrency;
    private long bandwidthKbps;
    private boolean autoRestart;

    private Button mirrorButton;
    private Button concMinusButton;
    private Button concPlusButton;
    private Button bwPresetButton;
    private EditBox bwCustomBox;
    private Button autoRestartButton;
    private String errorMessage;

    public DownloadSettingsScreen(UpdaterLoadingScreen parentLoadingScreen, UpdateSessionController controller) {
        super(Component.translatable("chiffon_updater.screen.download_settings.title"));
        this.parentLoadingScreen = parentLoadingScreen;
        this.controller = controller;
        this.mirrors = controller.bundledMirrors();
        UserPreferences prefs = controller.loadCurrentUserPreferences();
        this.selectedMirrorIndex = ChiffonConfigScreen.resolveMirrorIndex(prefs.preferredMirrorId(), mirrors);
        this.concurrency = prefs.effectiveConcurrency(controller.bundledDefaultConcurrency());
        this.bandwidthKbps = prefs.bandwidthLimitKbps();
        this.autoRestart = prefs.autoRestartAfterUpdate();
    }

    @Override
    protected void init() {
        super.init();
        clearWidgets();

        int dialogW = Math.min(350, Math.max(260, this.width - 28));
        int dialogH = 186;
        int dialogX = (this.width - dialogW) / 2;
        int dialogY = (this.height - dialogH) / 2;
        int pad = 10;

        int controlW = 158;
        int controlX = dialogX + dialogW - pad - controlW;
        int rowY = dialogY + pad + 26;
        int step = 25;

        // 1. Mirror switch (hot-applied)
        mirrorButton = new FlatButton(controlX, rowY, controlW, 20, mirrorLabel(), btn -> {
            selectedMirrorIndex = (selectedMirrorIndex + 1) % (mirrors.size() + 1);
            btn.setMessage(mirrorLabel());
        });
        addRenderableWidget(mirrorButton);
        rowY += step;

        // 2. Concurrency (1..8)
        concMinusButton = new FlatButton(controlX, rowY, 24, 20, Component.literal("-"), btn -> {
            if (concurrency > UpdaterConfig.MIN_CONCURRENCY) {
                concurrency--;
                syncConcurrencyButtons();
            }
        });
        addRenderableWidget(concMinusButton);

        concPlusButton = new FlatButton(controlX + controlW - 24, rowY, 24, 20, Component.literal("+"), btn -> {
            if (concurrency < UpdaterConfig.MAX_CONCURRENCY) {
                concurrency++;
                syncConcurrencyButtons();
            }
        });
        addRenderableWidget(concPlusButton);
        syncConcurrencyButtons();
        rowY += step;

        // 3. Bandwidth limit (presets + custom KB/s, hot-applied < 1s)
        int presetW = 78;
        int boxW = controlW - presetW - 4;
        bwPresetButton = new FlatButton(controlX, rowY, presetW, 20, bandwidthPresetLabel(), btn -> {
            long next = ChiffonConfigScreen.nextBandwidthPreset(bandwidthKbps);
            bandwidthKbps = next;
            if (bwCustomBox != null) {
                bwCustomBox.setValue(Long.toString(next));
            }
            btn.setMessage(bandwidthPresetLabel());
        });
        addRenderableWidget(bwPresetButton);

        bwCustomBox = new EditBox(this.font, controlX + presetW + 4, rowY + 1, boxW, 18, Component.literal("KB/s"));
        bwCustomBox.setMaxLength(10);
        bwCustomBox.setValue(Long.toString(bandwidthKbps));
        bwCustomBox.setFilter(s -> s.isEmpty() || s.chars().allMatch(Character::isDigit));
        bwCustomBox.setResponder(v -> {
            if (v == null || v.isBlank()) {
                bandwidthKbps = 0L;
            } else {
                try {
                    bandwidthKbps = Math.max(0L, Long.parseLong(v));
                } catch (NumberFormatException ignored) {
                    bandwidthKbps = 0L;
                }
            }
            if (bwPresetButton != null) {
                bwPresetButton.setMessage(bandwidthPresetLabel());
            }
        });
        addRenderableWidget(bwCustomBox);
        rowY += step;

        // 4. Auto-restart toggle
        autoRestartButton = new FlatButton(controlX, rowY, controlW, 20, autoRestartLabel(), btn -> {
            autoRestart = !autoRestart;
            btn.setMessage(autoRestartLabel());
        });
        addRenderableWidget(autoRestartButton);

        // Footer: Cancel + Apply
        int btnY = dialogY + dialogH - pad - 20;
        int applyW = 76;
        int cancelW = 68;
        addRenderableWidget(new FlatButton(
                dialogX + dialogW - pad - applyW,
                btnY,
                applyW,
                20,
                Component.translatable("chiffon_updater.button.apply"),
                btn -> applyLiveAndClose(),
                true
        ));

        addRenderableWidget(new FlatButton(
                dialogX + dialogW - pad - applyW - 6 - cancelW,
                btnY,
                cancelW,
                20,
                Component.translatable("chiffon_updater.button.cancel"),
                btn -> onClose()
        ));
    }

    @Override
    public void tick() {
        super.tick();
        UpdateSessionController.GateStatus st = controller.uiState().gateStatus();
        if (st != UpdateSessionController.GateStatus.RUNNING) {
            onClose();
        }
    }

    @Override
    public void onClose() {
        Minecraft.getInstance().setScreen(parentLoadingScreen);
    }

    @Override
    public void renderBackground(GuiGraphics graphics, int mouseX, int mouseY, float partialTick) {
        // Suppress Minecraft 1.21.1 post-blur overlay
    }

    @Override
    public void render(GuiGraphics graphics, int mouseX, int mouseY, float partialTick) {
        graphics.fill(0, 0, this.width, this.height, 0xBA000000);
        graphics.flush();

        int dialogW = Math.min(350, Math.max(260, this.width - 28));
        int dialogH = 186;
        int dialogX = (this.width - dialogW) / 2;
        int dialogY = (this.height - dialogH) / 2;
        int pad = 10;

        graphics.fill(dialogX, dialogY, dialogX + dialogW, dialogY + dialogH, 0xF5101014);
        graphics.renderOutline(dialogX, dialogY, dialogW, dialogH, 0x45FFFFFF);

        Component title = Component.translatable("chiffon_updater.screen.download_settings.title")
                .withStyle(Style.EMPTY.withBold(true));
        graphics.drawString(this.font, title, dialogX + pad, dialogY + pad, COLOR_WHITE, true);
        graphics.fill(dialogX + pad, dialogY + pad + 14, dialogX + dialogW - pad, dialogY + pad + 15, 0x22FFFFFF);

        int controlW = 158;
        int controlX = dialogX + dialogW - pad - controlW;
        int rowY = dialogY + pad + 26;
        int step = 25;

        graphics.drawString(this.font, Component.translatable("chiffon_updater.config.mirror_label"), dialogX + pad, rowY + 6, COLOR_WHITE, true);
        rowY += step;

        graphics.drawString(this.font, Component.translatable("chiffon_updater.config.concurrency_label"), dialogX + pad, rowY + 6, COLOR_WHITE, true);
        graphics.drawCenteredString(this.font, Integer.toString(concurrency), controlX + controlW / 2, rowY + 6, COLOR_WHITE);
        rowY += step;

        graphics.drawString(this.font, Component.translatable("chiffon_updater.config.bandwidth_label"), dialogX + pad, rowY + 6, COLOR_WHITE, true);
        rowY += step;

        graphics.drawString(this.font, Component.translatable("chiffon_updater.config.auto_restart_label"), dialogX + pad, rowY + 6, COLOR_WHITE, true);

        if (errorMessage != null) {
            graphics.drawString(this.font, this.font.plainSubstrByWidth(errorMessage, dialogW - pad * 2),
                    dialogX + pad, dialogY + dialogH - pad - 32, COLOR_ERROR, true);
        } else {
            graphics.drawString(this.font,
                    this.font.plainSubstrByWidth(Component.translatable("chiffon_updater.download_settings.live_hint").getString(), dialogW - pad * 2),
                    dialogX + pad, dialogY + dialogH - pad - 32, COLOR_MUTED, true);
        }

        super.render(graphics, mouseX, mouseY, partialTick);
    }

    private void applyLiveAndClose() {
        UserPreferences latest = controller.loadCurrentUserPreferences();
        String mirrorId = selectedMirrorIndex > 0 && selectedMirrorIndex <= mirrors.size()
                ? mirrors.get(selectedMirrorIndex - 1).id()
                : "";
        UserPreferences updated = latest.withDownloadSettings(mirrorId, concurrency, bandwidthKbps, autoRestart);
        try {
            controller.applyLiveDownloadSettings(updated);
            onClose();
        } catch (IOException e) {
            controller.logDiagnosticInfo("Failed to save live download settings: " + e.getMessage());
            this.errorMessage = Component.translatable("chiffon_updater.error.save_preferences_failed").getString();
        }
    }

    private void syncConcurrencyButtons() {
        if (concMinusButton != null) {
            concMinusButton.active = concurrency > UpdaterConfig.MIN_CONCURRENCY;
        }
        if (concPlusButton != null) {
            concPlusButton.active = concurrency < UpdaterConfig.MAX_CONCURRENCY;
        }
    }

    private Component mirrorLabel() {
        if (selectedMirrorIndex <= 0 || selectedMirrorIndex > mirrors.size()) {
            return Component.translatable("chiffon_updater.config.mirror_default");
        }
        return Component.literal(mirrors.get(selectedMirrorIndex - 1).label());
    }

    private Component bandwidthPresetLabel() {
        if (bandwidthKbps <= 0L) {
            return Component.translatable("chiffon_updater.config.bandwidth_unlimited");
        }
        if (bandwidthKbps % 1024L == 0L) {
            return Component.literal((bandwidthKbps / 1024L) + " MB/s");
        }
        return Component.literal(bandwidthKbps + " KB/s");
    }

    private Component autoRestartLabel() {
        return Component.translatable(autoRestart
                ? "chiffon_updater.config.toggle_on"
                : "chiffon_updater.config.toggle_off");
    }
}
