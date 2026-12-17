package dev.chiffonupdater.mod.client.ui;

import dev.chiffonupdater.mod.client.ui.compat.MinecraftScreenCompat;
import dev.chiffonupdater.client.runtime.UpdateSessionController;
import dev.chiffonupdater.core.env.EnvironmentChecker;
import dev.chiffonupdater.mod.client.ui.bg.BackgroundRenderer;
import dev.chiffonupdater.mod.client.ui.compat.ChiffonBaseScreen;
import dev.chiffonupdater.mod.client.ui.compat.UiCanvasAdapter;
import dev.chiffonupdater.mod.client.ui.compat.UiLinkCompat;
import net.minecraft.client.Minecraft;
import net.minecraft.client.gui.screens.TitleScreen;
import net.minecraft.network.chat.Component;
import net.minecraft.network.chat.Style;
import net.minecraft.util.FormattedCharSequence;

import java.net.URI;
import java.util.ArrayList;
import java.util.List;
import java.util.Optional;

/**
 * Dedicated runtime environment mismatch blocking screen ({@code Dist.CLIENT}).
 *
 * <p>Shown immediately after Ed25519 signature verification when the target release declares an
 * {@code environment} requirement (Minecraft / NeoForge / Java) not satisfied by the active instance.
 * Guarantees zero downloads and zero local file modifications.
 *
 * <p>Native MC styling: single-layer centered dark panel, zero rounded corners, zero left vertical accent bars,
 * uniform 1x font, dark flat rectangular {@link FlatButton} with 1px white hover border, responsive for
 * {@code 640x360} and {@code 427x240}.
 */
public final class EnvironmentMismatchScreen extends ChiffonBaseScreen {
    private static final int COLOR_WHITE = 0xFFFFFFFF;
    private static final int COLOR_SECONDARY = 0xFFB8B8B8;
    private static final int COLOR_MUTED = 0xFF808080;
    private static final int COLOR_ERROR = 0xFFFF6B6B;
    private static final int COLOR_WARN = 0xFFFFBA42;
    private static final int COLOR_OK = 0xFF7CE38B;

    private final UpdateSessionController controller;
    private final TitleScreen parentTitleScreen;
    private final BackgroundRenderer backgroundRenderer;

    private int panelX;
    private int panelY;
    private int panelW;
    private int panelH;

    private String toastMessage;
    private long toastExpireMs;

    public EnvironmentMismatchScreen(
            UpdateSessionController controller,
            TitleScreen parentTitleScreen,
            BackgroundRenderer backgroundRenderer
    ) {
        super(Component.translatable("chiffon_updater.screen.env_mismatch.title"));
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
        panelW = Math.min(480, Math.max(280, this.width - (narrow ? 14 : 28)));
        panelH = Math.min(268, Math.max(188, this.height - (narrow ? 12 : 22)));
        panelX = (this.width - panelW) / 2;
        panelY = (this.height - panelH) / 2;

        UpdateSessionController.UiState state = controller.uiState();
        EnvironmentChecker.CheckResult check = state.environmentCheckResult();
        Optional<URI> guideUrl = (check != null ? check.upgradeGuideUrl() : Optional.<URI>empty())
                .filter(u -> "https".equalsIgnoreCase(u.getScheme()));

        // Anti-brick button when custom source_override is active
        if (controller.isUsingSourceOverride()) {
            int restoreW = Math.min(narrow ? 148 : 186, panelW - pad * 2);
            addRenderableWidget(new FlatButton(
                    panelX + panelW - pad - restoreW,
                    panelY + pad - 1,
                    restoreW,
                    18,
                    Component.translatable("chiffon_updater.button.restore_default_and_retry"),
                    btn -> {
                        controller.restoreDefaultSourceAndRetry();
                        MinecraftScreenCompat.setScreen(
                                new UpdaterLoadingScreen(controller, parentTitleScreen, backgroundRenderer)
                        );
                    }
            ));
        }

        // Bottom actions: Copy Version Info | [Upgrade Guide] | Quit Game
        int btnY = panelY + panelH - pad - 20;
        int gap = 4;
        int innerW = panelW - pad * 2;

        List<FlatButton> bottomButtons = new ArrayList<>(3);
        int buttonCount = guideUrl.isPresent() ? 3 : 2;
        int colW = (innerW - gap * (buttonCount - 1)) / buttonCount;
        int bx = panelX + pad;

        FlatButton copyBtn = new FlatButton(
                bx,
                btnY,
                colW,
                20,
                Component.translatable("chiffon_updater.env.button.copy_info"),
                btn -> {
                    if (check != null) {
                        String report = check.toClipboardReport(state.packName(), state.targetVersion());
                        Minecraft.getInstance().keyboardHandler.setClipboard(report);
                        showToast(Component.translatable("chiffon_updater.env.toast.copied").getString());
                    }
                }
        );
        bottomButtons.add(copyBtn);
        bx += colW + gap;

        if (guideUrl.isPresent()) {
            URI targetGuide = guideUrl.get();
            FlatButton guideBtn = new FlatButton(
                    bx,
                    btnY,
                    colW,
                    20,
                    Component.translatable("chiffon_updater.env.button.upgrade_guide"),
                    btn -> UiLinkCompat.confirmLinkNow(this, targetGuide)
            );
            bottomButtons.add(guideBtn);
            bx += colW + gap;
        }

        int lastW = panelX + panelW - pad - bx;
        FlatButton quitBtn = new FlatButton(
                bx,
                btnY,
                Math.max(64, lastW),
                20,
                Component.translatable("chiffon_updater.button.quit"),
                btn -> {
                    if (backgroundRenderer != null) {
                        backgroundRenderer.close();
                    }
                    Minecraft.getInstance().stop();
                },
                true
        );
        bottomButtons.add(quitBtn);

        for (FlatButton b : bottomButtons) {
            addRenderableWidget(b);
        }
    }

    @Override
    protected void renderScreenContent(UiCanvasAdapter canvas, int mouseX, int mouseY, float partialTick) {
        if (backgroundRenderer != null) {
            backgroundRenderer.render(canvas, this.width, this.height, partialTick);
        } else {
            canvas.fill(0, 0, this.width, this.height, 0xFF101318);
        }
        canvas.fill(0, 0, this.width, this.height, 0xC7000000);
        canvas.flush();

        // Single-layer centered dark panel (zero rounded corners, zero left vertical accent bars)
        canvas.fill(panelX, panelY, panelX + panelW, panelY + panelH, 0xF00E0E10);
        canvas.outline(panelX, panelY, panelW, panelH, 0x45FFFFFF);

        boolean narrow = this.width <= 460 || this.height <= 260;
        int pad = narrow ? 8 : 12;
        UpdateSessionController.UiState state = controller.uiState();
        EnvironmentChecker.CheckResult check = state.environmentCheckResult();

        int cursorY = panelY + pad;
        Component titleComp = Component.translatable("chiffon_updater.screen.env_mismatch.title")
                .withStyle(Style.EMPTY.withBold(true));
        canvas.drawString(titleComp, panelX + pad, cursorY, COLOR_ERROR, true);
        cursorY += 13;

        String subtitle = Component.translatable(
                "chiffon_updater.screen.env_mismatch.subtitle",
                state.packName() != null ? state.packName() : "Modpack",
                state.targetVersion() != null ? state.targetVersion() : "?"
        ).getString();
        canvas.drawString(
                canvas.trimToWidth(subtitle, panelW - pad * 2),
                panelX + pad,
                cursorY,
                COLOR_SECONDARY,
                true
        );
        cursorY += 12;

        canvas.fill(panelX + pad, cursorY, panelX + panelW - pad, cursorY + 1, 0x22FFFFFF);
        cursorY += 6;

        // Comparison table columns
        int innerW = panelW - pad * 2;
        int colCompX = panelX + pad;
        int colCurrX = panelX + pad + (int) (innerW * 0.28);
        int colReqX = panelX + pad + (int) (innerW * 0.60);
        int colStatusX = panelX + panelW - pad - 14;

        canvas.drawString(Component.translatable("chiffon_updater.env.col.component"), colCompX, cursorY, COLOR_MUTED, true);
        canvas.drawString(Component.translatable("chiffon_updater.env.col.current"), colCurrX, cursorY, COLOR_MUTED, true);
        canvas.drawString(Component.translatable("chiffon_updater.env.col.required"), colReqX, cursorY, COLOR_MUTED, true);
        cursorY += 12;

        if (check != null) {
            List<EnvironmentChecker.CheckItem> displayItems = buildDisplayRows(check);
            int currMaxW = Math.max(40, colReqX - colCurrX - 6);
            int reqMaxW = Math.max(40, colStatusX - colReqX - 6);
            int rowStep = narrow ? 15 : 18;

            for (EnvironmentChecker.CheckItem item : displayItems) {
                String compLabel = switch (item.component()) {
                    case MINECRAFT -> "Minecraft";
                    case NEOFORGE -> {
                        String loaderName = check.actual().loaderType().displayName();
                        yield (loaderName == null || loaderName.isBlank() || "Unknown".equalsIgnoreCase(loaderName))
                                ? "Loader"
                                : loaderName;
                    }
                    case JAVA -> "Java";
                };
                int statusColor = item.satisfied() ? COLOR_OK : COLOR_ERROR;
                String mark = item.satisfied() ? "\u2713" : "\u2717";

                canvas.drawString(compLabel, colCompX, cursorY, COLOR_WHITE, true);
                canvas.drawString(
                        canvas.trimToWidth(item.actualValue(), currMaxW),
                        colCurrX,
                        cursorY,
                        item.satisfied() ? COLOR_SECONDARY : COLOR_ERROR,
                        true
                );
                canvas.drawString(
                        canvas.trimToWidth(item.requiredRange(), reqMaxW),
                        colReqX,
                        cursorY,
                        COLOR_WHITE,
                        true
                );
                canvas.drawString(mark, colStatusX, cursorY, statusColor, true);

                cursorY += rowStep;
                canvas.fill(panelX + pad, cursorY - 3, panelX + panelW - pad, cursorY - 2, 0x16FFFFFF);
            }
        }

        cursorY += 4;
        int footerTop = panelY + panelH - pad - 24;
        Component guideBody = Component.translatable("chiffon_updater.env.guidance");
        List<FormattedCharSequence> guideLines = canvas.splitLines(guideBody, innerW);
        for (FormattedCharSequence line : guideLines) {
            if (cursorY + 10 > footerTop) {
                break;
            }
            canvas.drawString(line, panelX + pad, cursorY, COLOR_WARN, true);
            cursorY += 10;
        }

        canvas.flush();
    }

    @Override
    protected void renderScreenOverlay(UiCanvasAdapter canvas, int mouseX, int mouseY, float partialTick) {
        if (toastMessage != null && System.currentTimeMillis() < toastExpireMs) {
            int tw = canvas.textWidth(toastMessage) + 16;
            int tx = (this.width - tw) / 2;
            int ty = 10;
            canvas.fill(tx, ty, tx + tw, ty + 18, 0xEE0E0E10);
            canvas.outline(tx, ty, tw, 18, 0x45FFFFFF);
            canvas.drawCenteredString(toastMessage, this.width / 2, ty + 5, COLOR_WHITE);
        }
    }

    /**
     * Always shows Minecraft and NeoForge rows; shows Java row ONLY when {@code java_min}
     * is configured or unsatisfied.
     */
    private static List<EnvironmentChecker.CheckItem> buildDisplayRows(EnvironmentChecker.CheckResult check) {
        List<EnvironmentChecker.CheckItem> rows = new ArrayList<>(3);

        Optional<EnvironmentChecker.CheckItem> mcItem = check.itemFor(EnvironmentChecker.ComponentType.MINECRAFT);
        if (mcItem.isPresent()) {
            rows.add(mcItem.get());
        } else {
            String actMc = check.actual().minecraftVersion().isEmpty() ? "unknown" : check.actual().minecraftVersion();
            rows.add(new EnvironmentChecker.CheckItem(
                    EnvironmentChecker.ComponentType.MINECRAFT,
                    true,
                    actMc,
                    "*",
                    EnvironmentChecker.MismatchCode.OK
            ));
        }

        Optional<EnvironmentChecker.CheckItem> nfItem = check.itemFor(EnvironmentChecker.ComponentType.NEOFORGE);
        if (nfItem.isPresent()) {
            rows.add(nfItem.get());
        } else {
            String actLoader = check.actual().loaderVersion().isEmpty() ? "unknown" : check.actual().loaderVersion();
            rows.add(new EnvironmentChecker.CheckItem(
                    EnvironmentChecker.ComponentType.NEOFORGE,
                    true,
                    actLoader,
                    "*",
                    EnvironmentChecker.MismatchCode.OK
            ));
        }

        Optional<EnvironmentChecker.CheckItem> javaItem = check.itemFor(EnvironmentChecker.ComponentType.JAVA);
        javaItem.ifPresent(rows::add);
        return rows;
    }

    private void showToast(String msg) {
        this.toastMessage = msg;
        this.toastExpireMs = System.currentTimeMillis() + 2500L;
    }
}
