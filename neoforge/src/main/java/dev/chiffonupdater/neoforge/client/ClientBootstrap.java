package dev.chiffonupdater.neoforge.client;

import dev.chiffonupdater.neoforge.client.runtime.UpdateSessionController;
import dev.chiffonupdater.neoforge.client.ui.ChangelogModalScreen;
import dev.chiffonupdater.neoforge.client.ui.ChiffonConfigScreen;
import dev.chiffonupdater.neoforge.client.ui.ChiffonSetupWizardScreen;
import dev.chiffonupdater.neoforge.client.ui.OptionalGroupsScreen;
import dev.chiffonupdater.neoforge.client.ui.OptionalItemsScreen;
import dev.chiffonupdater.neoforge.client.ui.UpdaterLoadingScreen;
import net.minecraft.client.Minecraft;
import net.minecraft.client.gui.GuiGraphics;
import net.minecraft.client.gui.components.AbstractWidget;
import net.minecraft.client.gui.components.Button;
import net.minecraft.client.gui.components.events.GuiEventListener;
import net.minecraft.client.gui.screens.TitleScreen;
import net.minecraft.network.chat.Component;
import net.neoforged.bus.api.EventPriority;
import net.neoforged.fml.ModContainer;
import net.neoforged.neoforge.client.event.ScreenEvent;
import net.neoforged.neoforge.client.gui.IConfigScreenFactory;
import net.neoforged.neoforge.common.NeoForge;

import java.util.ArrayList;
import java.util.List;

/**
 * Registers all NeoForge client-only event hooks for the startup update gate and main-menu changelog entry.
 * Never loaded on {@code Dist.DEDICATED_SERVER}.
 */
public final class ClientBootstrap {
    private final UpdateSessionController controller;
    private TitleScreen activeTitleScreen;
    private List<Button> activeTitleButtons = List.of();
    private String activeToastText;
    private long activeToastExpireMs;

    private ClientBootstrap(UpdateSessionController controller) {
        this.controller = controller;
    }

    public static void init(ModContainer modContainer) {
        String modVersion = (modContainer != null && modContainer.getModInfo() != null && modContainer.getModInfo().getVersion() != null)
                ? modContainer.getModInfo().getVersion().toString()
                : resolveModVersionFromModList();
        UpdateSessionController controller = new UpdateSessionController(modVersion);
        ClientBootstrap bootstrap = new ClientBootstrap(controller);
        if (modContainer != null) {
            modContainer.registerExtensionPoint(
                    IConfigScreenFactory.class,
                    (container, parent) -> new ChiffonConfigScreen(parent, controller)
            );
        }
        NeoForge.EVENT_BUS.addListener(bootstrap::onScreenOpening);
        NeoForge.EVENT_BUS.addListener(bootstrap::onScreenInitPost);
        NeoForge.EVENT_BUS.addListener(EventPriority.HIGH, bootstrap::onMouseButtonPressedPre);
        NeoForge.EVENT_BUS.addListener(bootstrap::onScreenRenderPost);
    }

    private static String resolveModVersionFromModList() {
        try {
            return net.neoforged.fml.ModList.get()
                    .getModContainerById(dev.chiffonupdater.core.ChiffonCore.MOD_ID)
                    .map(c -> c.getModInfo().getVersion().toString())
                    .orElse("dev");
        } catch (Throwable t) {
            return "dev";
        }
    }

    private void onScreenOpening(ScreenEvent.Opening event) {
        if (event.getNewScreen() instanceof TitleScreen titleScreen && !controller.isGateCleared()) {
            UpdateSessionController.StartupDisposition disposition = controller.evaluateStartupDisposition();
            switch (disposition) {
                case SHOW_SETUP_WIZARD -> event.setNewScreen(
                        new ChiffonSetupWizardScreen(titleScreen, titleScreen, controller, false)
                );
                case SKIP_UNCONFIGURED -> controller.skipSetupWizardAndEnterGame(false);
                case RUN_UPDATER -> {
                    controller.startIfNeeded();
                    event.setNewScreen(new UpdaterLoadingScreen(controller, titleScreen));
                }
            }
        }
    }

    private void onScreenInitPost(ScreenEvent.Init.Post event) {
        if (!(event.getScreen() instanceof TitleScreen titleScreen) || !controller.isGateCleared()) {
            return;
        }
        int btnWidth = 96;
        int btnHeight = 20;
        int gap = 4;
        int x = Math.max(8, titleScreen.width - btnWidth - 8);
        int y = 8;

        List<Button> injected = new ArrayList<>(3);

        Button changelogBtn = Button.builder(
                Component.translatable("chiffon_updater.button.changelog"),
                btn -> Minecraft.getInstance().setScreen(new ChangelogModalScreen(titleScreen, controller))
        ).bounds(x, y, btnWidth, btnHeight).build();
        event.addListener(changelogBtn);
        injected.add(changelogBtn);

        // FR-9.11 / A41: Main-menu Integrity Repair button bypassing local size+mtime cache
        Button repairBtn = Button.builder(
                Component.translatable("chiffon_updater.button.repair"),
                btn -> {
                    if (!controller.hasConfigFile() && !controller.loadCurrentUserPreferences().sourceOverride().enabled()) {
                        Minecraft.getInstance().setScreen(new ChiffonSetupWizardScreen(titleScreen, titleScreen, controller, true));
                        return;
                    }
                    controller.startRepair();
                    Minecraft.getInstance().setScreen(new UpdaterLoadingScreen(controller, titleScreen));
                }
        ).bounds(x, y + btnHeight + gap, btnWidth, btnHeight).build();
        event.addListener(repairBtn);
        injected.add(repairBtn);

        // §4.4 / A13 / Stage 11: Optional Content Groups button when declared
        if (controller.hasOptionalGroups()) {
            Button optionalBtn = Button.builder(
                    Component.translatable("chiffon_updater.button.optional_groups"),
                    btn -> Minecraft.getInstance().setScreen(controller.hasOptionalItems()
                            ? OptionalItemsScreen.forConfigManage(titleScreen, titleScreen, controller)
                            : OptionalGroupsScreen.forConfigManage(titleScreen, titleScreen, controller))
            ).bounds(x, y + (btnHeight + gap) * 2, btnWidth, btnHeight).build();
            event.addListener(optionalBtn);
            injected.add(optionalBtn);
        }

        // Diagnose any overlapping widgets registered by other UI mods (e.g. FancyMenu overlays)
        for (GuiEventListener existing : event.getListenersList()) {
            if (!(existing instanceof AbstractWidget widget) || injected.contains(widget)) {
                continue;
            }
            for (Button ours : injected) {
                if (intersects(widget, ours)) {
                    controller.logDiagnosticInfo("TitleScreen widget overlap detected: "
                            + widget.getClass().getName()
                            + " bounds=[" + widget.getX() + "," + widget.getY()
                            + "," + widget.getWidth() + "x" + widget.getHeight()
                            + "] intersects Chiffon button '" + ours.getMessage().getString()
                            + "' bounds=[" + ours.getX() + "," + ours.getY()
                            + "," + ours.getWidth() + "x" + ours.getHeight() + "]");
                }
            }
        }

        this.activeTitleScreen = titleScreen;
        this.activeTitleButtons = List.copyOf(injected);
    }

    /**
     * Ensures our injected TitleScreen buttons receive left-clicks even when an earlier overlay widget
     * (e.g. FancyMenu customization overlay) partially intersects the top-right button column (UI-002).
     */
    private void onMouseButtonPressedPre(ScreenEvent.MouseButtonPressed.Pre event) {
        if (event.getButton() != 0 || !controller.isGateCleared()) {
            return;
        }
        if (!(event.getScreen() instanceof TitleScreen titleScreen) || titleScreen != activeTitleScreen) {
            return;
        }
        double mx = event.getMouseX();
        double my = event.getMouseY();
        for (Button btn : activeTitleButtons) {
            if (btn.visible && btn.active && btn.isMouseOver(mx, my)) {
                if (btn.mouseClicked(mx, my, 0)) {
                    event.setCanceled(true);
                    return;
                }
            }
        }
    }

    private void onScreenRenderPost(ScreenEvent.Render.Post event) {
        if (!(event.getScreen() instanceof TitleScreen titleScreen) || !controller.isGateCleared()) {
            return;
        }
        String pendingToastKey = controller.consumePendingTitleToastKey();
        if (pendingToastKey != null) {
            this.activeToastText = Component.translatable(pendingToastKey).getString();
            this.activeToastExpireMs = System.currentTimeMillis() + 3800L;
        }
        if (activeToastText != null && System.currentTimeMillis() < activeToastExpireMs) {
            GuiGraphics graphics = event.getGuiGraphics();
            Minecraft mc = Minecraft.getInstance();
            int tw = mc.font.width(activeToastText) + 18;
            int tx = (titleScreen.width - tw) / 2;
            int ty = 10;
            graphics.flush();
            graphics.fill(tx, ty, tx + tw, ty + 18, 0xEE101014);
            graphics.renderOutline(tx, ty, tw, 18, 0x50FFFFFF);
            graphics.drawCenteredString(mc.font, activeToastText, titleScreen.width / 2, ty + 5, 0xFFFFFFFF);
        }
    }

    private static boolean intersects(AbstractWidget a, AbstractWidget b) {
        return a.getX() < b.getX() + b.getWidth()
                && a.getX() + a.getWidth() > b.getX()
                && a.getY() < b.getY() + b.getHeight()
                && a.getY() + a.getHeight() > b.getY();
    }
}
