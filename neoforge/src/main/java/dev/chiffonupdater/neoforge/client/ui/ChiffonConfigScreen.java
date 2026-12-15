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
 * Main-menu Mod List configuration screen registered via NeoForge {@code IConfigScreenFactory} ({@code Dist.CLIENT}).
 *
 * <p>Provides basic player download preferences (mirror selection, concurrency 1..8, bandwidth limit with
 * quick presets + custom KB/s input, auto-restart toggle, and Changelog viewer), while keeping high-risk
 * custom receive-source settings strictly isolated in {@link AdvancedSourceScreen}.
 */
public final class ChiffonConfigScreen extends Screen {
    private static final int COLOR_WHITE = 0xFFFFFFFF;
    private static final int COLOR_SECONDARY = 0xFFB8B8B8;
    private static final int COLOR_MUTED = 0xFF808080;
    private static final int COLOR_WARN = 0xFFFFBA42;
    private static final int COLOR_OK = 0xFF7CE38B;

    private static final long[] BANDWIDTH_PRESETS_KBPS = {0L, 2048L, 5120L, 10240L};

    private final Screen parentScreen;
    private final UpdateSessionController controller;
    private final List<MirrorSpec> mirrors;

    private UserPreferences basePrefs;
    private int selectedMirrorIndex; // 0 = default origin, 1..N = mirrors[i-1]
    private int concurrency;
    private long bandwidthKbps;
    private boolean autoRestart;
    private boolean disableWebBackground;

    private Button mirrorButton;
    private Button concMinusButton;
    private Button concPlusButton;
    private Button bwPresetButton;
    private EditBox bwCustomBox;
    private Button autoRestartButton;
    private Button disableWebBgButton;

    private String statusToast;
    private int statusToastColor = COLOR_OK;
    private long statusToastExpireMs;

    /**
     * Package-private constructor so all entry points MUST pass through {@link ConfigWarningScreen}.
     */
    ChiffonConfigScreen(Screen parentScreen, UpdateSessionController controller) {
        super(Component.translatable("chiffon_updater.screen.config.title"));
        this.parentScreen = parentScreen;
        this.controller = controller;
        this.mirrors = controller.bundledMirrors();
        this.basePrefs = controller.loadCurrentUserPreferences();

        this.selectedMirrorIndex = resolveMirrorIndex(basePrefs.preferredMirrorId(), mirrors);
        this.concurrency = basePrefs.effectiveConcurrency(controller.bundledDefaultConcurrency());
        this.bandwidthKbps = basePrefs.bandwidthLimitKbps();
        this.autoRestart = basePrefs.autoRestartAfterUpdate();
        this.disableWebBackground = basePrefs.disableWebBackground();
    }

    @Override
    protected void init() {
        super.init();
        clearWidgets();

        boolean compact = this.width <= 460 || this.height <= 260;
        int panelW = Math.min(450, Math.max(280, this.width - 20));
        int panelH = compact
                ? Math.min(230, Math.max(212, this.height - 10))
                : Math.min(308, Math.max(236, this.height - 16));
        int panelX = (this.width - panelW) / 2;
        int panelY = (this.height - panelH) / 2;
        int pad = compact ? 8 : 12;

        int controlW = compact ? 156 : 172;
        int controlX = panelX + panelW - pad - controlW;
        int rowY = panelY + pad + (compact ? 25 : 30);
        int rowStep = compact ? 21 : 24;
        int btnH = compact ? 18 : 20;

        // 1. Mirror selector
        mirrorButton = new FlatButton(controlX, rowY, controlW, btnH, mirrorLabel(), btn -> {
            selectedMirrorIndex = (selectedMirrorIndex + 1) % (mirrors.size() + 1);
            btn.setMessage(mirrorLabel());
        });
        addRenderableWidget(mirrorButton);
        rowY += rowStep;

        // 2. Concurrency (1..8)
        concMinusButton = new FlatButton(controlX, rowY, 24, btnH, Component.literal("-"), btn -> {
            if (concurrency > UpdaterConfig.MIN_CONCURRENCY) {
                concurrency--;
                syncConcurrencyButtons();
            }
        });
        addRenderableWidget(concMinusButton);

        concPlusButton = new FlatButton(controlX + controlW - 24, rowY, 24, btnH, Component.literal("+"), btn -> {
            if (concurrency < UpdaterConfig.MAX_CONCURRENCY) {
                concurrency++;
                syncConcurrencyButtons();
            }
        });
        addRenderableWidget(concPlusButton);
        syncConcurrencyButtons();
        rowY += rowStep;

        // 3. Bandwidth limit (preset cycle + custom KB/s numeric EditBox)
        int presetW = compact ? 78 : 86;
        int boxW = controlW - presetW - 4;
        bwPresetButton = new FlatButton(controlX, rowY, presetW, btnH, bandwidthPresetLabel(), btn -> {
            long next = nextBandwidthPreset(bandwidthKbps);
            bandwidthKbps = next;
            if (bwCustomBox != null) {
                bwCustomBox.setValue(Long.toString(next));
            }
            btn.setMessage(bandwidthPresetLabel());
        });
        addRenderableWidget(bwPresetButton);

        bwCustomBox = new EditBox(
                this.font,
                controlX + presetW + 4,
                rowY + 1,
                boxW,
                btnH - 2,
                Component.translatable("chiffon_updater.config.bandwidth_label")
        );
        bwCustomBox.setMaxLength(10);
        bwCustomBox.setValue(Long.toString(bandwidthKbps));
        bwCustomBox.setFilter(s -> s.isEmpty() || s.chars().allMatch(Character::isDigit));
        bwCustomBox.setResponder(val -> {
            if (val == null || val.isBlank()) {
                bandwidthKbps = 0L;
            } else {
                try {
                    bandwidthKbps = Math.max(0L, Long.parseLong(val));
                } catch (NumberFormatException ignored) {
                    bandwidthKbps = 0L;
                }
            }
            if (bwPresetButton != null) {
                bwPresetButton.setMessage(bandwidthPresetLabel());
            }
        });
        addRenderableWidget(bwCustomBox);
        rowY += rowStep;

        // 4. Auto-restart after update toggle
        autoRestartButton = new FlatButton(controlX, rowY, controlW, btnH, autoRestartLabel(), btn -> {
            autoRestart = !autoRestart;
            btn.setMessage(autoRestartLabel());
        });
        addRenderableWidget(autoRestartButton);
        rowY += rowStep;

        // 5. Power-saving toggle: disable MCEF web/video background (force slideshow)
        disableWebBgButton = new FlatButton(controlX, rowY, controlW, btnH, disableWebBgLabel(), btn -> {
            disableWebBackground = !disableWebBackground;
            btn.setMessage(disableWebBgLabel());
        });
        addRenderableWidget(disableWebBgButton);
        rowY += rowStep + (compact ? 2 : 4);

        // 6. Optional Components (Shaders / Resource Packs) + Secondary entries
        boolean hasOptional = controller.hasOptionalGroups();
        boolean hasAgreement = controller.hasAgreement();
        int gap = 4;
        if (hasOptional) {
            int optW = panelW - pad * 2;
            addRenderableWidget(new FlatButton(
                    panelX + pad,
                    rowY,
                    optW,
                    btnH,
                    Component.translatable("chiffon_updater.config.button.optional_groups"),
                    btn -> {
                        net.minecraft.client.gui.screens.TitleScreen ts =
                                parentScreen instanceof net.minecraft.client.gui.screens.TitleScreen t ? t : null;
                        Minecraft.getInstance().setScreen(controller.hasOptionalItems()
                                ? OptionalItemsScreen.forConfigManage(this, ts, controller)
                                : OptionalGroupsScreen.forConfigManage(this, ts, controller));
                    },
                    false
            ));
            rowY += btnH + 4;
        }

        int secondaryCols = hasAgreement ? 4 : 3;
        int colW = (panelW - pad * 2 - gap * (secondaryCols - 1)) / secondaryCols;
        int sx = panelX + pad;
        addRenderableWidget(new FlatButton(
                sx, rowY, colW, btnH,
                Component.translatable("chiffon_updater.button.changelog"),
                btn -> Minecraft.getInstance().setScreen(new ChangelogModalScreen(this, controller))
        ));
        sx += colW + gap;

        boolean managedByLauncher = controller.isManagedByLauncher();
        FlatButton wizardBtn = new FlatButton(
                sx, rowY, colW, btnH,
                Component.translatable("chiffon_updater.button.open_setup_wizard"),
                btn -> Minecraft.getInstance().setScreen(new ChiffonSetupWizardScreen(this, null, controller, true))
        );
        wizardBtn.active = !managedByLauncher;
        addRenderableWidget(wizardBtn);
        sx += colW + gap;

        if (hasAgreement) {
            addRenderableWidget(new FlatButton(
                    sx, rowY, colW, btnH,
                    Component.translatable("chiffon_updater.button.view_agreement"),
                    btn -> Minecraft.getInstance().setScreen(new ChiffonAgreementScreen(
                            this,
                            controller,
                            null,
                            controller.currentAgreement(),
                            controller.currentAgreementMarkdown(),
                            true
                    ))
            ));
            sx += colW + gap;
        }

        int lastColW = (panelX + panelW - pad) - sx;
        FlatButton advBtn = new FlatButton(
                sx, rowY, lastColW, btnH,
                Component.translatable("chiffon_updater.button.advanced_source"),
                btn -> Minecraft.getInstance().setScreen(new AdvancedSourceScreen(this, controller))
        );
        advBtn.active = !managedByLauncher;
        addRenderableWidget(advBtn);

        // Bottom actions: Cancel & Save
        int btnY = panelY + panelH - pad - btnH;
        int saveW = compact ? 76 : 84;
        int backW = compact ? 64 : 72;
        addRenderableWidget(new FlatButton(
                panelX + panelW - pad - saveW, btnY, saveW, btnH,
                Component.translatable("chiffon_updater.button.save"),
                btn -> saveAndNotify(),
                true
        ));

        addRenderableWidget(new FlatButton(
                panelX + panelW - pad - saveW - 6 - backW, btnY, backW, btnH,
                Component.translatable("chiffon_updater.button.close"),
                btn -> onClose()
        ));
    }

    @Override
    public void onClose() {
        Minecraft.getInstance().setScreen(parentScreen);
    }

    @Override
    public void renderBackground(GuiGraphics graphics, int mouseX, int mouseY, float partialTick) {
        // Suppress Minecraft 1.21.1 post-blur overlay
    }

    @Override
    public void render(GuiGraphics graphics, int mouseX, int mouseY, float partialTick) {
        if (this.minecraft != null && this.minecraft.level == null) {
            this.renderPanorama(graphics, partialTick);
        }
        graphics.fill(0, 0, this.width, this.height, 0xB8000000);
        graphics.flush();

        boolean compact = this.width <= 460 || this.height <= 260;
        int panelW = Math.min(450, Math.max(280, this.width - 20));
        int panelH = compact
                ? Math.min(230, Math.max(212, this.height - 10))
                : Math.min(308, Math.max(236, this.height - 16));
        int panelX = (this.width - panelW) / 2;
        int panelY = (this.height - panelH) / 2;
        int pad = compact ? 8 : 12;

        graphics.fill(panelX, panelY, panelX + panelW, panelY + panelH, 0xEB0E0E10);
        graphics.renderOutline(panelX, panelY, panelW, panelH, 0x3DFFFFFF);

        Component titleComp = Component.translatable("chiffon_updater.screen.config.title")
                .withStyle(Style.EMPTY.withBold(true));
        graphics.drawString(this.font, titleComp, panelX + pad, panelY + pad, COLOR_WHITE, true);

        Component subComp = controller.isManagedByLauncher()
                ? Component.translatable("chiffon_updater.launcher_managed.banner")
                : (controller.isUsingSourceOverride()
                    ? Component.translatable("chiffon_updater.config.override_active_badge")
                    : Component.translatable("chiffon_updater.screen.config.subtitle"));
        int subColor = controller.isManagedByLauncher()
                ? 0xFF7DD3FC
                : (controller.isUsingSourceOverride() ? COLOR_WARN : COLOR_SECONDARY);
        graphics.drawString(
                this.font,
                this.font.plainSubstrByWidth(subComp.getString(), panelW - pad * 2),
                panelX + pad,
                panelY + pad + (compact ? 11 : 12),
                subColor,
                true
        );

        int dividerY = panelY + pad + (compact ? 22 : 24);
        graphics.fill(panelX + pad, dividerY, panelX + panelW - pad, dividerY + 1, 0x22FFFFFF);

        int controlW = compact ? 156 : 172;
        int controlX = panelX + panelW - pad - controlW;
        int rowY = panelY + pad + (compact ? 25 : 30);
        int rowStep = compact ? 21 : 24;
        int labelOffset = compact ? 5 : 6;
        int labelMaxW = Math.max(60, controlX - (panelX + pad) - 6);

        graphics.drawString(this.font, this.font.plainSubstrByWidth(Component.translatable("chiffon_updater.config.mirror_label").getString(), labelMaxW),
                panelX + pad, rowY + labelOffset, COLOR_WHITE, true);
        rowY += rowStep;

        graphics.drawString(this.font, this.font.plainSubstrByWidth(Component.translatable("chiffon_updater.config.concurrency_label").getString(), labelMaxW),
                panelX + pad, rowY + labelOffset, COLOR_WHITE, true);
        graphics.drawCenteredString(this.font, Integer.toString(concurrency), controlX + controlW / 2, rowY + labelOffset, COLOR_WHITE);
        rowY += rowStep;

        graphics.drawString(this.font, this.font.plainSubstrByWidth(Component.translatable("chiffon_updater.config.bandwidth_label").getString(), labelMaxW),
                panelX + pad, rowY + labelOffset, COLOR_WHITE, true);
        rowY += rowStep;

        graphics.drawString(this.font, this.font.plainSubstrByWidth(Component.translatable("chiffon_updater.config.auto_restart_label").getString(), labelMaxW),
                panelX + pad, rowY + labelOffset, COLOR_WHITE, true);
        rowY += rowStep;

        graphics.drawString(this.font, this.font.plainSubstrByWidth(Component.translatable("chiffon_updater.config.disable_web_bg_label").getString(), labelMaxW),
                panelX + pad, rowY + labelOffset, COLOR_WHITE, true);

        // Subtle note above footer (hidden on very short compact screens when optional button is also shown)
        if (!compact || !controller.hasOptionalGroups()) {
            int hintY = panelY + panelH - pad - (compact ? 29 : 34);
            String hint = Component.translatable("chiffon_updater.config.bandwidth_unit_hint").getString();
            graphics.drawString(this.font, this.font.plainSubstrByWidth(hint, panelW - pad * 2), panelX + pad, hintY, COLOR_MUTED, true);
        }

        super.render(graphics, mouseX, mouseY, partialTick);

        if (statusToast != null && System.currentTimeMillis() < statusToastExpireMs) {
            int tw = this.font.width(statusToast) + 16;
            int tx = (this.width - tw) / 2;
            int ty = 10;
            graphics.fill(tx, ty, tx + tw, ty + 18, 0xEE0E0E10);
            graphics.renderOutline(tx, ty, tw, 18, 0x40FFFFFF);
            graphics.drawCenteredString(this.font, statusToast, this.width / 2, ty + 5, statusToastColor);
        }
    }

    private void saveAndNotify() {
        UserPreferences latest = controller.loadCurrentUserPreferences();
        String mirrorId = selectedMirrorIndex > 0 && selectedMirrorIndex <= mirrors.size()
                ? mirrors.get(selectedMirrorIndex - 1).id()
                : "";
        UserPreferences updated = latest.withDownloadSettings(mirrorId, concurrency, bandwidthKbps, autoRestart, disableWebBackground);
        try {
            controller.saveUserPreferences(updated);
            this.basePrefs = updated;
            showToast(Component.translatable("chiffon_updater.toast.config_saved").getString(), COLOR_OK);
        } catch (IOException e) {
            controller.logDiagnosticInfo("Failed to save user preferences: " + e.getMessage());
            showToast(Component.translatable("chiffon_updater.error.save_preferences_failed").getString(), 0xFFFF6B6B);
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

    private Component disableWebBgLabel() {
        return Component.translatable(disableWebBackground
                ? "chiffon_updater.config.toggle_on"
                : "chiffon_updater.config.toggle_off");
    }

    private void showToast(String msg, int color) {
        this.statusToast = msg;
        this.statusToastColor = color;
        this.statusToastExpireMs = System.currentTimeMillis() + 2600L;
    }

    static int resolveMirrorIndex(String mirrorId, List<MirrorSpec> mirrors) {
        if (mirrorId == null || mirrorId.isBlank()) {
            return 0;
        }
        for (int i = 0; i < mirrors.size(); i++) {
            if (mirrors.get(i).id().equals(mirrorId)) {
                return i + 1;
            }
        }
        return 0;
    }

    static long nextBandwidthPreset(long current) {
        for (int i = 0; i < BANDWIDTH_PRESETS_KBPS.length; i++) {
            if (current == BANDWIDTH_PRESETS_KBPS[i]) {
                return BANDWIDTH_PRESETS_KBPS[(i + 1) % BANDWIDTH_PRESETS_KBPS.length];
            }
        }
        return BANDWIDTH_PRESETS_KBPS[0];
    }
}
