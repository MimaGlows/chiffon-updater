package dev.chiffonupdater.neoforge.client.ui;

import dev.chiffonupdater.core.state.StateStore;
import dev.chiffonupdater.neoforge.client.runtime.UpdateSessionController;
import net.minecraft.Util;
import net.minecraft.client.Minecraft;
import net.minecraft.client.gui.GuiGraphics;
import net.minecraft.client.gui.components.Tooltip;
import net.minecraft.client.gui.screens.ConfirmLinkScreen;
import net.minecraft.client.gui.screens.Screen;
import net.minecraft.client.gui.screens.TitleScreen;
import net.minecraft.network.chat.Component;

/**
 * Dedicated Chiffon Updater hub menu opened from the single TitleScreen brand icon button (REQ-MENU-001).
 *
 * <p>Consolidates Changelog, Integrity Repair, Optional Content, Settings (behind mandatory
 * {@link ConfigWarningScreen}), GitHub repository link with copyable fallback, read-only status summary,
 * and fixed {@code © 2026 MimaGlows} footer.
 */
public final class ChiffonUpdaterMenuScreen extends Screen {
    private static final int COLOR_WHITE = 0xFFFFFFFF;
    private static final int COLOR_SECONDARY = 0xFFB8C0CC;
    private static final int COLOR_MUTED = 0xFF8C96A6;
    private static final int COLOR_OK = 0xFF7CE38B;
    private static final int COLOR_WARN = 0xFFFFBA42;

    private final TitleScreen parentTitleScreen;
    private final UpdateSessionController controller;
    private final String installedVersion;

    private int panelX;
    private int panelY;
    private int panelW;
    private int panelH;

    private String toastText;
    private int toastColor = COLOR_WARN;
    private long toastExpireMs;

    public ChiffonUpdaterMenuScreen(TitleScreen parentTitleScreen, UpdateSessionController controller) {
        super(Component.translatable("chiffon_updater.menu.title"));
        this.parentTitleScreen = parentTitleScreen;
        this.controller = controller;
        this.installedVersion = StateStore.readInstalledVersion(controller.instanceRoot()).orElse("");
    }

    @Override
    protected void init() {
        super.init();
        clearWidgets();

        boolean compact = this.height < 260;
        panelW = Math.min(312, Math.max(230, this.width - 28));
        int btnH = compact ? 18 : 20;
        int btnGap = compact ? 4 : 6;
        int headerH = compact ? 42 : 48;
        int footerH = compact ? 22 : 26;
        int actionCount = 6; // Changelog, Repair, Optional, Settings, GitHub, Back
        panelH = Math.min(this.height - 16, headerH + actionCount * btnH + (actionCount - 1) * btnGap + footerH + 12);
        panelX = (this.width - panelW) / 2;
        panelY = (this.height - panelH) / 2;

        int btnX = panelX + 20;
        int btnW = panelW - 40;
        int curY = panelY + headerH;

        // 1. Changelog
        FlatButton changelogBtn = new FlatButton(
                btnX, curY, btnW, btnH,
                Component.translatable("chiffon_updater.button.changelog"),
                btn -> dispatch(ChiffonMenuRouter.MenuAction.CHANGELOG),
                true
        );
        addRenderableWidget(changelogBtn);
        curY += btnH + btnGap;

        // 2. Integrity Repair (disabled when managed by Chiffon Launcher to avoid conflicting updates)
        boolean managedByLauncher = controller.isManagedByLauncher();
        FlatButton repairBtn = new FlatButton(
                btnX, curY, btnW, btnH,
                Component.translatable("chiffon_updater.button.repair"),
                btn -> dispatch(ChiffonMenuRouter.MenuAction.REPAIR)
        );
        if (managedByLauncher) {
            repairBtn.active = false;
            repairBtn.setTooltip(Tooltip.create(Component.translatable("chiffon_updater.launcher_managed.action_disabled_tooltip")));
        }
        addRenderableWidget(repairBtn);
        curY += btnH + btnGap;

        // 3. Optional Content
        boolean hasOptional = controller.hasOptionalItems() || controller.hasOptionalGroups();
        FlatButton optionalBtn = new FlatButton(
                btnX, curY, btnW, btnH,
                Component.translatable("chiffon_updater.button.optional_groups"),
                btn -> dispatch(ChiffonMenuRouter.MenuAction.OPTIONAL_CONTENT)
        );
        optionalBtn.active = hasOptional;
        if (!hasOptional) {
            optionalBtn.setTooltip(Tooltip.create(Component.translatable("chiffon_updater.menu.optional_unavailable")));
        }
        addRenderableWidget(optionalBtn);
        curY += btnH + btnGap;

        // 4. Settings (always routes through ConfigWarningScreen)
        FlatButton settingsBtn = new FlatButton(
                btnX, curY, btnW, btnH,
                Component.translatable("chiffon_updater.menu.settings"),
                btn -> dispatch(ChiffonMenuRouter.MenuAction.SETTINGS)
        );
        addRenderableWidget(settingsBtn);
        curY += btnH + btnGap;

        // 5. GitHub Repository
        FlatButton githubBtn = new FlatButton(
                btnX, curY, btnW, btnH,
                Component.translatable("chiffon_updater.menu.github"),
                btn -> dispatch(ChiffonMenuRouter.MenuAction.GITHUB)
        );
        addRenderableWidget(githubBtn);
        curY += btnH + btnGap;

        // 6. Back to TitleScreen
        FlatButton backBtn = new FlatButton(
                btnX, curY, btnW, btnH,
                Component.translatable("chiffon_updater.button.back"),
                btn -> onClose()
        );
        addRenderableWidget(backBtn);
    }

    private void dispatch(ChiffonMenuRouter.MenuAction action) {
        Minecraft mc = Minecraft.getInstance();
        if (mc == null) {
            return;
        }
        boolean hasConfiguredSource = controller.hasConfigFile()
                || controller.loadCurrentUserPreferences().sourceOverride().enabled();
        ChiffonMenuRouter.RouteTarget target = ChiffonMenuRouter.resolveAction(
                action,
                hasConfiguredSource,
                controller.hasOptionalItems(),
                controller.hasOptionalGroups()
        );
        switch (target) {
            case CHANGELOG_MODAL -> mc.setScreen(new ChangelogModalScreen(this, controller));
            case SETUP_WIZARD -> mc.setScreen(new ChiffonSetupWizardScreen(this, parentTitleScreen, controller, true));
            case START_REPAIR_AND_LOADING -> {
                controller.startRepair();
                mc.setScreen(new UpdaterLoadingScreen(controller, parentTitleScreen));
            }
            case OPTIONAL_ITEMS_SCREEN -> mc.setScreen(
                    OptionalItemsScreen.forConfigManage(this, parentTitleScreen, controller)
            );
            case OPTIONAL_GROUPS_SCREEN -> mc.setScreen(
                    OptionalGroupsScreen.forConfigManage(this, parentTitleScreen, controller)
            );
            case OPTIONAL_UNAVAILABLE -> showToast(
                    Component.translatable("chiffon_updater.menu.optional_unavailable").getString(),
                    COLOR_WARN
            );
            case CONFIG_WARNING_GATE -> mc.setScreen(ConfigWarningScreen.create(this, controller));
            case OPEN_GITHUB_CONFIRM -> openGitHubConfirm(mc);
        }
    }

    private void openGitHubConfirm(Minecraft mc) {
        mc.setScreen(new ConfirmLinkScreen(confirmed -> {
            mc.setScreen(this);
            if (confirmed) {
                try {
                    Util.getPlatform().openUri(ChiffonMenuRouter.GITHUB_URL);
                } catch (Throwable t) {
                    try {
                        mc.keyboardHandler.setClipboard(ChiffonMenuRouter.GITHUB_URL);
                    } catch (Throwable ignored) {
                    }
                    showToast(
                            Component.translatable(
                                    "chiffon_updater.menu.github_open_failed",
                                    ChiffonMenuRouter.GITHUB_URL
                            ).getString(),
                            COLOR_WARN
                    );
                }
            }
        }, ChiffonMenuRouter.GITHUB_URL, true));
    }

    private void showToast(String message, int color) {
        this.toastText = message;
        this.toastColor = color;
        this.toastExpireMs = System.currentTimeMillis() + 5000L;
    }

    @Override
    public boolean shouldCloseOnEsc() {
        return true;
    }

    @Override
    public void onClose() {
        Minecraft mc = Minecraft.getInstance();
        if (mc != null) {
            mc.setScreen(parentTitleScreen);
        }
    }

    @Override
    public void render(GuiGraphics graphics, int mouseX, int mouseY, float partialTick) {
        this.renderBackground(graphics, mouseX, mouseY, partialTick);
        graphics.fill(0, 0, this.width, this.height, 0x8806080E);

        // Card container
        graphics.fill(panelX, panelY, panelX + panelW, panelY + panelH, 0xE6121620);
        graphics.renderOutline(panelX, panelY, panelW, panelH, 0x45FFFFFF);

        // Title + Mod Version
        String header = this.title.getString() + " · Ver " + controller.modVersion();
        graphics.drawCenteredString(this.font, header, panelX + panelW / 2, panelY + 12, COLOR_WHITE);

        // Read-only source & installed pack version status (or Chiffon Launcher managed notice)
        boolean configured = controller.hasConfigFile()
                || controller.loadCurrentUserPreferences().sourceOverride().enabled();
        String statusLine;
        int statusColor;
        if (controller.isManagedByLauncher()) {
            statusLine = Component.translatable("chiffon_updater.launcher_managed.menu_status").getString();
            statusColor = 0xFF7DD3FC;
        } else if (configured) {
            String verPart = (installedVersion != null && !installedVersion.isBlank())
                    ? installedVersion
                    : Component.translatable("chiffon_updater.menu.status.version_not_installed").getString();
            statusLine = Component.translatable("chiffon_updater.menu.status.configured", verPart).getString();
            statusColor = COLOR_OK;
        } else {
            statusLine = Component.translatable("chiffon_updater.menu.status.unconfigured").getString();
            statusColor = COLOR_WARN;
        }
        String clippedStatus = this.font.plainSubstrByWidth(statusLine, panelW - 28);
        graphics.drawCenteredString(this.font, clippedStatus, panelX + panelW / 2, panelY + 26, statusColor);

        // Fixed copyright footer inside card bottom
        graphics.drawCenteredString(
                this.font,
                ChiffonMenuRouter.COPYRIGHT_TEXT,
                panelX + panelW / 2,
                panelY + panelH - 15,
                COLOR_MUTED
        );

        // Toast banner (e.g., GitHub open fallback with copied URL)
        if (toastText != null && System.currentTimeMillis() < toastExpireMs) {
            String clippedToast = this.font.plainSubstrByWidth(toastText, this.width - 28);
            int tw = this.font.width(clippedToast) + 16;
            int tx = (this.width - tw) / 2;
            int ty = Math.max(4, panelY - 24);
            graphics.fill(tx, ty, tx + tw, ty + 18, 0xEE10141E);
            graphics.renderOutline(tx, ty, tw, 18, 0x66FFFFFF);
            graphics.drawCenteredString(this.font, clippedToast, this.width / 2, ty + 5, toastColor);
        }

        super.render(graphics, mouseX, mouseY, partialTick);
    }
}
