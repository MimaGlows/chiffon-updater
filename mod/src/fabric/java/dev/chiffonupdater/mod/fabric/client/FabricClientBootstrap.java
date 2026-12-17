package dev.chiffonupdater.mod.fabric.client;

import dev.chiffonupdater.client.port.ClientLogger;
import dev.chiffonupdater.client.port.PlatformEnvironment;
import dev.chiffonupdater.client.port.UiScheduler;
import dev.chiffonupdater.client.runtime.UpdateSessionController;
import dev.chiffonupdater.client.ui.ChiffonMenuRouter;
import dev.chiffonupdater.mod.client.port.MinecraftUiScheduler;
import dev.chiffonupdater.mod.client.port.Slf4jClientLogger;
import dev.chiffonupdater.mod.client.ui.ChiffonIconButton;
import dev.chiffonupdater.mod.client.ui.ChiffonSetupWizardScreen;
import dev.chiffonupdater.mod.client.ui.ChiffonUpdaterMenuScreen;
import dev.chiffonupdater.mod.client.ui.UpdaterLoadingScreen;
import dev.chiffonupdater.mod.client.ui.compat.UiCanvasAdapter;
import dev.chiffonupdater.mod.fabric.client.port.FabricPlatformEnvironment;
import dev.chiffonupdater.mod.fabric.mixin.ScreenAccessor;
import net.minecraft.client.Minecraft;
import net.minecraft.client.gui.GuiGraphics;
import net.minecraft.client.gui.components.AbstractWidget;
import net.minecraft.client.gui.components.events.GuiEventListener;
import net.minecraft.client.gui.screens.Screen;
import net.minecraft.client.gui.screens.TitleScreen;
import net.minecraft.network.chat.Component;

import java.util.List;

/**
 * Pure-Mixin Fabric client coordinator mirroring NeoForge {@code ClientBootstrap} without any Fabric API dependency.
 *
 * <p>Coordinates startup gate screen interception (with reentrancy protection), top-right {@link ChiffonIconButton}
 * injection, high-priority anti-FancyMenu click interception, and TitleScreen toast rendering.
 */
public final class FabricClientBootstrap {
    private static volatile FabricClientBootstrap INSTANCE;

    private final UpdateSessionController controller;
    private TitleScreen activeTitleScreen;
    private List<AbstractWidget> activeTitleButtons = List.of();
    private String activeToastText;
    private long activeToastExpireMs;
    private boolean interceptingScreenOpening;

    private FabricClientBootstrap(UpdateSessionController controller) {
        this.controller = controller;
    }

    public static void init() {
        if (INSTANCE != null) {
            return;
        }
        PlatformEnvironment platform = new FabricPlatformEnvironment();
        UiScheduler scheduler = new MinecraftUiScheduler();
        ClientLogger logger = new Slf4jClientLogger("ChiffonUpdater");
        UpdateSessionController controller = new UpdateSessionController(platform, scheduler, logger);
        INSTANCE = new FabricClientBootstrap(controller);
    }

    public static UpdateSessionController requireController() {
        FabricClientBootstrap inst = INSTANCE;
        if (inst == null) {
            init();
            inst = INSTANCE;
        }
        return inst.controller;
    }

    public static boolean isGateCleared() {
        FabricClientBootstrap inst = INSTANCE;
        return inst == null || inst.controller.isGateCleared();
    }

    /**
     * Intercepts {@link TitleScreen} openings before {@code Screen.init()} with reentrancy protection
     * so any nested {@code setScreen} inside disposition handling cannot recurse infinitely.
     */
    public static Screen interceptScreenOpening(Screen incoming) {
        FabricClientBootstrap inst = INSTANCE;
        if (inst == null || incoming == null) {
            return incoming;
        }
        return inst.handleScreenOpening(incoming);
    }

    private Screen handleScreenOpening(Screen incoming) {
        if (interceptingScreenOpening) {
            return incoming;
        }
        if (!(incoming instanceof TitleScreen titleScreen) || controller.isGateCleared()) {
            return incoming;
        }
        interceptingScreenOpening = true;
        try {
            UpdateSessionController.StartupDisposition disposition = controller.evaluateStartupDisposition();
            return switch (disposition) {
                case BYPASS_MANAGED_BY_LAUNCHER -> {
                    controller.bypassForLauncher();
                    yield titleScreen;
                }
                case SHOW_SETUP_WIZARD -> new ChiffonSetupWizardScreen(titleScreen, titleScreen, controller, false);
                case SKIP_UNCONFIGURED -> {
                    controller.skipSetupWizardAndEnterGame(false);
                    yield titleScreen;
                }
                case RUN_UPDATER -> {
                    controller.startIfNeeded();
                    yield new UpdaterLoadingScreen(controller, titleScreen);
                }
            };
        } finally {
            interceptingScreenOpening = false;
        }
    }

    public static void onTitleScreenInitPost(TitleScreen titleScreen) {
        FabricClientBootstrap inst = INSTANCE;
        if (inst == null || titleScreen == null || !inst.controller.isGateCleared()) {
            return;
        }
        inst.injectTitleScreenIcon(titleScreen);
    }

    private void injectTitleScreenIcon(TitleScreen titleScreen) {
        // Avoid duplicate injection if a mod calls TitleScreen.init() twice without clearing widgets
        for (GuiEventListener existing : titleScreen.children()) {
            if (existing instanceof ChiffonIconButton existingBtn) {
                this.activeTitleScreen = titleScreen;
                this.activeTitleButtons = List.of(existingBtn);
                return;
            }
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
        ((ScreenAccessor) (Object) titleScreen).chiffon$addRenderableWidget(iconButton);
        List<AbstractWidget> injected = List.of(iconButton);

        // Diagnose any overlapping widgets registered by other UI mods (e.g. FancyMenu overlays)
        for (GuiEventListener existing : titleScreen.children()) {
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
     * High-priority left-click interceptor invoked before Screen/FancyMenu dispatch (UI-002 / REQ-MENU-001).
     *
     * @return {@code true} if the click was consumed by our injected TitleScreen icon button.
     */
    public static boolean onMouseButtonPressedPre(Screen screen, double mouseX, double mouseY, int button) {
        FabricClientBootstrap inst = INSTANCE;
        if (inst == null || button != 0 || !inst.controller.isGateCleared()) {
            return false;
        }
        if (!(screen instanceof TitleScreen titleScreen) || titleScreen != inst.activeTitleScreen) {
            return false;
        }
        for (AbstractWidget btn : inst.activeTitleButtons) {
            if (btn.visible && btn.active && btn.isMouseOver(mouseX, mouseY)) {
                if (btn.mouseClicked(mouseX, mouseY, 0)) {
                    return true;
                }
            }
        }
        return false;
    }

    public static void onTitleScreenRenderPost(TitleScreen titleScreen, GuiGraphics guiGraphics) {
        FabricClientBootstrap inst = INSTANCE;
        if (inst == null || titleScreen == null || guiGraphics == null || !inst.controller.isGateCleared()) {
            return;
        }
        inst.renderTitleToast(titleScreen, guiGraphics);
    }

    private void renderTitleToast(TitleScreen titleScreen, GuiGraphics guiGraphics) {
        String pendingToastKey = controller.consumePendingTitleToastKey();
        if (pendingToastKey != null) {
            this.activeToastText = Component.translatable(pendingToastKey).getString();
            this.activeToastExpireMs = System.currentTimeMillis() + 3800L;
        }
        if (activeToastText != null && System.currentTimeMillis() < activeToastExpireMs) {
            Minecraft mc = Minecraft.getInstance();
            UiCanvasAdapter canvas = UiCanvasAdapter.wrap(guiGraphics, mc.font);
            int tw = canvas.textWidth(activeToastText) + 18;
            int tx = (titleScreen.width - tw) / 2;
            int ty = 10;
            canvas.flush();
            canvas.fill(tx, ty, tx + tw, ty + 18, 0xEE101014);
            canvas.outline(tx, ty, tw, 18, 0x50FFFFFF);
            canvas.drawCenteredString(activeToastText, titleScreen.width / 2, ty + 5, 0xFFFFFFFF);
        }
    }

    private static boolean intersects(AbstractWidget a, AbstractWidget b) {
        return a.getX() < b.getX() + b.getWidth()
                && a.getX() + a.getWidth() > b.getX()
                && a.getY() < b.getY() + b.getHeight()
                && a.getY() + a.getHeight() > b.getY();
    }
}
