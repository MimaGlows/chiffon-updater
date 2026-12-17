package dev.chiffonupdater.mod.client.ui;

import dev.chiffonupdater.mod.client.ui.compat.MinecraftScreenCompat;
import dev.chiffonupdater.client.runtime.UpdateSessionController;
import dev.chiffonupdater.client.ui.ChiffonMenuRouter;
import dev.chiffonupdater.mod.client.ui.compat.ChiffonBaseScreen;
import dev.chiffonupdater.mod.client.ui.compat.UiCanvasAdapter;
import net.minecraft.client.Minecraft;
import net.minecraft.client.gui.screens.Screen;
import net.minecraft.network.chat.Component;
import net.minecraft.util.FormattedCharSequence;

import java.util.List;

/**
 * Mandatory warning gate displayed EVERY time a user attempts to open {@link ChiffonConfigScreen}
 * (REQ-MENU-001 §7.1.3).
 *
 * <p>Guarantees:
 * <ul>
 *   <li>Defaults keyboard/gamepad initial focus to Cancel; {@code Esc} equals Cancel.</li>
 *   <li>No "don't show again" bypass checkbox — always warns before exposing config controls.</li>
 *   <li>Sole authorized caller that constructs {@link ChiffonConfigScreen}.</li>
 * </ul>
 */
public final class ConfigWarningScreen extends ChiffonBaseScreen {
    private static final int COLOR_WHITE = 0xFFFFFFFF;
    private static final int COLOR_WARN = 0xFFFFC857;
    private static final int COLOR_BODY = 0xFFE6E9F0;

    private final Screen parentScreen;
    private final UpdateSessionController controller;

    private int panelX;
    private int panelY;
    private int panelW;
    private int panelH;

    private ConfigWarningScreen(Screen parentScreen, UpdateSessionController controller) {
        super(Component.translatable("chiffon_updater.config_warning.title"));
        this.parentScreen = parentScreen;
        this.controller = controller;
    }

    /**
     * Entry factory used by all UI entry points (both {@link ChiffonUpdaterMenuScreen} and
     * NeoForge {@code IConfigScreenFactory}) so no path can bypass the warning gate.
     */
    public static ConfigWarningScreen create(Screen parentScreen, UpdateSessionController controller) {
        return new ConfigWarningScreen(parentScreen, controller);
    }

    @Override
    protected void init() {
        super.init();
        clearWidgets();

        panelW = Math.min(380, Math.max(250, this.width - 28));
        int textMaxW = panelW - 32;
        List<FormattedCharSequence> wrapped = this.font.split(
                Component.translatable("chiffon_updater.config_warning.body"),
                textMaxW
        );
        int textBlockH = wrapped.size() * (this.font.lineHeight + 3);
        panelH = Math.max(122, 76 + textBlockH);
        panelX = (this.width - panelW) / 2;
        panelY = (this.height - panelH) / 2;

        int btnY = panelY + panelH - 32;
        int gap = 10;
        int cancelW = 96;
        int continueW = Math.min(156, Math.max(116, panelW - cancelW - gap - 32));
        int totalBtnW = cancelW + gap + continueW;
        int startX = panelX + (panelW - totalBtnW) / 2;

        FlatButton cancelBtn = new FlatButton(
                startX,
                btnY,
                cancelW,
                20,
                Component.translatable("chiffon_updater.config_warning.cancel"),
                btn -> applyDecision(ChiffonMenuRouter.ConfigWarningDecision.CANCEL),
                true
        );
        FlatButton continueBtn = new FlatButton(
                startX + cancelW + gap,
                btnY,
                continueW,
                20,
                Component.translatable("chiffon_updater.config_warning.continue"),
                btn -> applyDecision(ChiffonMenuRouter.ConfigWarningDecision.CONFIRM_CONTINUE),
                false
        );

        addRenderableWidget(cancelBtn);
        addRenderableWidget(continueBtn);
        this.setInitialFocus(cancelBtn);
    }

    private void applyDecision(ChiffonMenuRouter.ConfigWarningDecision decision) {
        Minecraft mc = Minecraft.getInstance();
        if (mc == null) {
            return;
        }
        ChiffonMenuRouter.ConfigGateOutcome outcome = ChiffonMenuRouter.resolveConfigWarning(decision);
        if (outcome == ChiffonMenuRouter.ConfigGateOutcome.OPEN_CONFIG_SCREEN) {
            MinecraftScreenCompat.setScreen(mc, new ChiffonConfigScreen(parentScreen, controller));
        } else {
            MinecraftScreenCompat.setScreen(mc, parentScreen);
        }
    }

    @Override
    public boolean shouldCloseOnEsc() {
        return true;
    }

    @Override
    public void onClose() {
        applyDecision(ChiffonMenuRouter.ConfigWarningDecision.CANCEL);
    }

    @Override
    protected void renderScreenContent(UiCanvasAdapter canvas, int mouseX, int mouseY, float partialTick) {
        renderPanoramaIfNoLevel(canvas, partialTick);
        canvas.fill(0, 0, this.width, this.height, 0x9906080E);

        canvas.fill(panelX, panelY, panelX + panelW, panelY + panelH, 0xEE141822);
        canvas.outline(panelX, panelY, panelW, panelH, 0x99FFC857);

        // Header
        String title = this.title.getString();
        canvas.drawCenteredString(title, panelX + panelW / 2, panelY + 14, COLOR_WARN);
        canvas.fill(panelX + 16, panelY + 29, panelX + panelW - 16, panelY + 30, 0x33FFFFFF);

        // Warning body
        int textMaxW = panelW - 32;
        List<FormattedCharSequence> lines = canvas.splitLines(
                Component.translatable("chiffon_updater.config_warning.body"),
                textMaxW
        );
        int lineY = panelY + 38;
        for (FormattedCharSequence line : lines) {
            canvas.drawCenteredString(line, panelX + panelW / 2, lineY, COLOR_BODY);
            lineY += this.font.lineHeight + 3;
        }

        // Copyright footer outside card if space allows
        if (panelY + panelH + 18 < this.height) {
            canvas.drawCenteredString(
                    ChiffonMenuRouter.COPYRIGHT_TEXT,
                    this.width / 2,
                    this.height - 14,
                    0x88C8CDD6
            );
        }
    }
}
