package dev.chiffonupdater.neoforge.client;

import dev.chiffonupdater.neoforge.client.runtime.UpdateSessionController;
import dev.chiffonupdater.neoforge.client.ui.ChiffonIconButton;
import dev.chiffonupdater.neoforge.client.ui.ChiffonMenuRouter;
import dev.chiffonupdater.neoforge.client.ui.ChiffonSetupWizardScreen;
import dev.chiffonupdater.neoforge.client.ui.ChiffonUpdaterMenuScreen;
import dev.chiffonupdater.neoforge.client.ui.ConfigWarningScreen;
import dev.chiffonupdater.neoforge.client.ui.UpdaterLoadingScreen;
import net.minecraft.client.Minecraft;
import net.minecraft.client.gui.GuiGraphics;
import net.minecraft.client.gui.components.AbstractWidget;
import net.minecraft.client.gui.components.events.GuiEventListener;
import net.minecraft.client.gui.screens.TitleScreen;
import net.minecraft.network.chat.Component;
import net.neoforged.bus.api.EventPriority;
import net.neoforged.fml.ModContainer;
import net.neoforged.neoforge.client.event.ScreenEvent;
import net.neoforged.neoforge.client.gui.IConfigScreenFactory;
import net.neoforged.neoforge.common.NeoForge;

import java.util.List;

/**
 * Registers all NeoForge client-only event hooks for the startup update gate and main-menu icon entry.
 * Never loaded on {@code Dist.DEDICATED_SERVER}.
 */
public final class ClientBootstrap {
    private final UpdateSessionController controller;
    private TitleScreen activeTitleScreen;
    private List<AbstractWidget> activeTitleButtons = List.of();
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
            // REQ-MENU-001: Every entry into ChiffonConfigScreen MUST pass through ConfigWarningScreen
            modContainer.registerExtensionPoint(
                    IConfigScreenFactory.class,
                    (container, parent) -> ConfigWarningScreen.create(parent, controller)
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
                case BYPASS_MANAGED_BY_LAUNCHER -> controller.bypassForLauncher();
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
        // REQ-MENU-001: Inject ONLY a single square Chiffon brand icon button at top-right safe area
        int[] bounds = ChiffonMenuRouter.computeTitleIconBounds(
                titleScreen.width,
                titleScreen.height,
                ChiffonIconButton.DEFAULT_SIZE
        );
        ChiffonIconButton iconButton = new ChiffonIconButton(
                bounds[0],
                bounds[1],
                bounds[2],
                () -> Minecraft.getInstance().setScreen(new ChiffonUpdaterMenuScreen(titleScreen, controller))
        );
        event.addListener(iconButton);
        List<AbstractWidget> injected = List.of(iconButton);

        // Diagnose any overlapping widgets registered by other UI mods (e.g. FancyMenu overlays)
        for (GuiEventListener existing : event.getListenersList()) {
            if (!(existing instanceof AbstractWidget widget) || injected.contains(widget)) {
                continue;
            }
            for (AbstractWidget ours : injected) {
                if (intersects(widget, ours)) {
                    controller.logDiagnosticInfo("TitleScreen widget overlap detected: "
                            + widget.getClass().getName()
                            + " bounds=[" + widget.getX() + "," + widget.getY()
                            + "," + widget.getWidth() + "x" + widget.getHeight()
                            + "] intersects Chiffon icon button bounds=[" + ours.getX() + "," + ours.getY()
                            + "," + ours.getWidth() + "x" + ours.getHeight() + "]");
                }
            }
        }

        this.activeTitleScreen = titleScreen;
        this.activeTitleButtons = injected;
    }

    /**
     * Ensures our injected TitleScreen icon button receives left-clicks even when an earlier overlay widget
     * (e.g. FancyMenu customization overlay) partially intersects the top-right corner (UI-002 / REQ-MENU-001).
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
        for (AbstractWidget btn : activeTitleButtons) {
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
