package dev.chiffonupdater.mod.client.ui;

import dev.chiffonupdater.mod.client.ui.compat.MinecraftScreenCompat;
import dev.chiffonupdater.client.runtime.UpdateSessionController;
import dev.chiffonupdater.core.manifest.AgreementManifest;
import dev.chiffonupdater.mod.client.ui.bg.BackgroundRenderer;
import dev.chiffonupdater.mod.client.ui.compat.ChiffonBaseScreen;
import dev.chiffonupdater.mod.client.ui.compat.UiCanvasAdapter;
import dev.chiffonupdater.mod.client.ui.compat.UiLinkCompat;
import net.minecraft.client.Minecraft;
import net.minecraft.client.gui.screens.Screen;
import net.minecraft.network.chat.Component;
import net.minecraft.network.chat.Style;

import java.util.List;

/**
 * Single-layer centered Terms of Use &amp; Privacy Policy screen ({@code Dist.CLIENT}):
 * <ul>
 *   <li>Gate mode (before any passcode dialog or file download): ESC disabled; "Agree &amp; Continue" persists
 *       {@code accepted_agreement_sha256} bound to {@code source_id}; "Decline &amp; Exit" gracefully exits with
 *       zero downloads and zero local writes.</li>
 *   <li>Read-only mode (opened from {@link ChiffonConfigScreen}): shows Close button only.</li>
 *   <li>Zero rounded corners, zero left vertical accent bars, uniform 1x font, vanilla flat {@link Button},
 *       safe zero-image/zero-HTML {@link MarkdownTextRenderer}, and vanilla {@link ConfirmLinkScreen} for
 *       {@code https://} external links.</li>
 * </ul>
 */
public final class ChiffonAgreementScreen extends ChiffonBaseScreen {
    private static final int COLOR_WHITE = 0xFFFFFFFF;
    private static final int COLOR_SECONDARY = 0xFFB8B8B8;
    private static final int COLOR_MUTED = 0xFF808080;

    private final Screen parentScreen;
    private final UpdateSessionController controller;
    private final BackgroundRenderer backgroundRenderer;
    private final AgreementManifest agreement;
    private final String markdownContent;
    private final boolean readOnlyMode;
    private final MarkdownTextRenderer markdownRenderer = new MarkdownTextRenderer();

    private int panelX;
    private int panelY;
    private int panelW;
    private int panelH;
    private int scrollX;
    private int scrollY;
    private int scrollW;
    private int scrollH;

    public ChiffonAgreementScreen(
            Screen parentScreen,
            UpdateSessionController controller,
            BackgroundRenderer backgroundRenderer,
            AgreementManifest agreement,
            String markdownContent,
            boolean readOnlyMode
    ) {
        super(Component.translatable("chiffon_updater.screen.agreement.title"));
        this.parentScreen = parentScreen;
        this.controller = controller;
        this.backgroundRenderer = backgroundRenderer;
        this.agreement = agreement;
        this.markdownContent = markdownContent != null ? markdownContent : "";
        this.readOnlyMode = readOnlyMode;
    }

    @Override
    public boolean shouldCloseOnEsc() {
        return readOnlyMode;
    }

    @Override
    protected void init() {
        super.init();
        clearWidgets();

        boolean narrow = this.width <= 460 || this.height <= 260;
        int pad = narrow ? 8 : 12;
        panelW = Math.min(480, Math.max(260, this.width - 24));
        panelH = Math.min(286, Math.max(176, this.height - 20));
        panelX = (this.width - panelW) / 2;
        panelY = (this.height - panelH) / 2;

        String locale = UpdaterLoadingScreen.currentLocaleCode();
        List<AgreementManifest.ExternalLink> links = agreement.externalLinks();

        int actionBtnY = panelY + panelH - pad - 20;
        int linksRowH = links.isEmpty() ? 0 : 24;
        int linksY = actionBtnY - linksRowH;

        // Render external https:// links via vanilla ConfirmLinkScreen confirmation
        if (!links.isEmpty()) {
            int maxShow = Math.min(3, links.size());
            int gap = 4;
            int availW = panelW - pad * 2;
            int linkW = Math.max(64, (availW - gap * (maxShow - 1)) / maxShow);
            for (int i = 0; i < maxShow; i++) {
                AgreementManifest.ExternalLink link = links.get(i);
                String label = this.font.plainSubstrByWidth(link.labelFor(locale), linkW - 8);
                int lx = panelX + pad + i * (linkW + gap);
                addRenderableWidget(new FlatButton(
                        lx,
                        linksY,
                        linkW,
                        18,
                        Component.literal(label),
                        btn -> {
                            if ("https".equalsIgnoreCase(link.url().getScheme())) {
                                UiLinkCompat.confirmLinkNow(this, link.url());
                            }
                        }
                ));
            }
        }

        if (readOnlyMode) {
            int closeW = 84;
            addRenderableWidget(new FlatButton(
                    panelX + panelW - pad - closeW,
                    actionBtnY,
                    closeW,
                    20,
                    Component.translatable("chiffon_updater.button.close"),
                    btn -> onClose()
            ));
        } else {
            int agreeW = Math.min(126, (panelW - pad * 2 - 8) / 2);
            int declineW = Math.min(116, (panelW - pad * 2 - 8) / 2);

            addRenderableWidget(new FlatButton(
                    panelX + pad,
                    actionBtnY,
                    declineW,
                    20,
                    Component.translatable("chiffon_updater.button.agreement_decline"),
                    btn -> {
                        if (backgroundRenderer != null) {
                            backgroundRenderer.close();
                        }
                        controller.declineAgreementAndExit();
                    }
            ));

            addRenderableWidget(new FlatButton(
                    panelX + panelW - pad - agreeW,
                    actionBtnY,
                    agreeW,
                    20,
                    Component.translatable("chiffon_updater.button.agreement_accept"),
                    btn -> {
                        controller.acceptAgreement();
                        if (backgroundRenderer != null) {
                            backgroundRenderer.onAgreementStateChanged(true);
                        }
                        MinecraftScreenCompat.setScreen(parentScreen);
                    },
                    true
            ));
        }

        int headerBottom = panelY + pad + 26;
        scrollX = panelX + pad;
        scrollY = headerBottom + 4;
        scrollW = Math.max(80, panelW - pad * 2);
        scrollH = Math.max(40, (linksY - 6) - scrollY);
    }

    @Override
    public void onClose() {
        if (readOnlyMode) {
            MinecraftScreenCompat.setScreen(parentScreen);
        }
    }

    @Override
    protected boolean onPointerScroll(double mouseX, double mouseY, double scrollXIn, double scrollYIn) {
        return markdownRenderer.mouseScrolled(scrollX, scrollY, scrollW, scrollH, mouseX, mouseY, scrollYIn);
    }

    @Override
    protected void renderScreenContent(UiCanvasAdapter canvas, int mouseX, int mouseY, float partialTick) {
        if (backgroundRenderer != null) {
            backgroundRenderer.render(canvas, this.width, this.height, partialTick);
        } else {
            renderPanoramaIfNoLevel(canvas, partialTick);
        }
        canvas.fill(0, 0, this.width, this.height, 0xB8000000);
        canvas.flush();

        // Single-layer centered panel (zero rounded corners, zero left vertical bar)
        canvas.fill(panelX, panelY, panelX + panelW, panelY + panelH, 0xF5101014);
        canvas.outline(panelX, panelY, panelW, panelH, 0x45FFFFFF);

        boolean narrow = this.width <= 460 || this.height <= 260;
        int pad = narrow ? 8 : 12;
        String locale = UpdaterLoadingScreen.currentLocaleCode();
        String titleStr = agreement.titleFor(locale)
                .orElse(Component.translatable("chiffon_updater.screen.agreement.title").getString());
        Component titleComp = Component.literal(titleStr).withStyle(Style.EMPTY.withBold(true));
        int innerW = panelW - pad * 2;
        int titleMaxW = innerW;
        if (!readOnlyMode) {
            String hintKey = controller.startupGateHintKey(UpdateSessionController.GateStatus.AGREEMENT_REQUIRED);
            if (hintKey != null) {
                String hintText = Component.translatable(hintKey).getString();
                int hw = canvas.textWidth(hintText);
                if (innerW - hw - 10 >= 100) {
                    canvas.drawString(hintText, panelX + panelW - pad - hw, panelY + pad, COLOR_MUTED, true);
                    titleMaxW = innerW - hw - 10;
                }
            }
        }
        canvas.drawString(canvas.trimToWidth(titleComp.getString(), titleMaxW),
                panelX + pad, panelY + pad, COLOR_WHITE, true);

        String meta = Component.translatable(
                "chiffon_updater.screen.agreement.meta",
                agreement.version(),
                agreement.sha256().substring(0, 12)
        ).getString();
        canvas.drawString(meta, panelX + pad, panelY + pad + 12, COLOR_MUTED, true);

        int dividerY = panelY + pad + 24;
        canvas.fill(panelX + 1, dividerY, panelX + panelW - 1, dividerY + 1, 0x24FFFFFF);

        markdownRenderer.setContent(
                this.font,
                MarkdownTextRenderer.textWrapWidth(scrollW),
                null,
                controller.uiState().accentArgb(),
                markdownContent,
                Component.translatable("chiffon_updater.announcement.truncated"),
                titleStr
        );
        markdownRenderer.render(canvas, scrollX, scrollY, scrollW, scrollH);

        canvas.flush();
    }
}
