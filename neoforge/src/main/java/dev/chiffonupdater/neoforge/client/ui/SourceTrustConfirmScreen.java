package dev.chiffonupdater.neoforge.client.ui;

import dev.chiffonupdater.core.manifest.AgreementManifest;
import dev.chiffonupdater.core.trust.SourceCompositionSummary;
import dev.chiffonupdater.core.trust.SourceTrustEvaluator;
import dev.chiffonupdater.neoforge.client.runtime.UpdateSessionController;
import dev.chiffonupdater.neoforge.client.ui.bg.BackgroundRenderer;
import net.minecraft.client.Minecraft;
import net.minecraft.client.gui.GuiGraphics;
import net.minecraft.client.gui.screens.ConfirmLinkScreen;
import net.minecraft.client.gui.screens.Screen;
import net.minecraft.network.chat.Component;
import net.minecraft.network.chat.Style;

import java.util.List;

/**
 * Mandatory first-use / Key-A-changed server trust confirmation screen ({@code Dist.CLIENT}).
 *
 * <p>Hard security invariants:
 * <ul>
 *   <li>Invoked strictly AFTER Ed25519 signature verification and BEFORE downloading any modpack file.</li>
 *   <li>Cannot be skipped or pre-approved by any server-controlled file ({@code release.json},
 *       {@code chiffon.json}, or {@code config/chiffon-updater.json}).</li>
 *   <li>Top section is fixed client-owned "Chiffon Security Confirmation"; if the server also declared
 *       an unaccepted {@link AgreementManifest}, it is rendered in a clearly separated bottom section
 *       on the same screen to prevent double-popup fatigue.</li>
 *   <li>"Trust &amp; Continue" stays disabled until the player explicitly checks the confirmation box;
 *       cancelling writes ZERO trust records and downloads ZERO files.</li>
 * </ul>
 */
public final class SourceTrustConfirmScreen extends Screen {
    private static final int COLOR_WHITE = 0xFFFFFFFF;
    private static final int COLOR_SECONDARY = 0xFFC8CDD6;
    private static final int COLOR_MUTED = 0xFF8C96A6;
    private static final int COLOR_WARN = 0xFFFFBA42;
    private static final int COLOR_DANGER_TEXT = 0xFFFF8585;
    private static final int COLOR_DANGER_BG = 0x45B91C1C;
    private static final int COLOR_DANGER_BORDER = 0xCCEF4444;
    private static final int COLOR_OK = 0xFF7CE38B;

    private final Screen parentScreen;
    private final UpdateSessionController controller;
    private final BackgroundRenderer backgroundRenderer;
    private final SourceTrustGateLogic.SourceTrustPrompt prompt;
    private final MarkdownTextRenderer bodyRenderer = new MarkdownTextRenderer();

    private boolean confirmedCheckbox = false;
    private FlatButton checkboxButton;
    private FlatButton confirmButton;
    private FlatButton copyFpButton;

    private int panelX;
    private int panelY;
    private int panelW;
    private int panelH;
    private int scrollX;
    private int scrollY;
    private int scrollW;
    private int scrollH;

    private String toastText;
    private long toastExpireMs;

    public SourceTrustConfirmScreen(
            Screen parentScreen,
            UpdateSessionController controller,
            BackgroundRenderer backgroundRenderer,
            SourceTrustGateLogic.SourceTrustPrompt prompt
    ) {
        super(Component.translatable("chiffon_updater.screen.trust.title"));
        this.parentScreen = parentScreen;
        this.controller = controller;
        this.backgroundRenderer = backgroundRenderer;
        this.prompt = prompt;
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
        panelW = Math.min(500, Math.max(276, this.width - 20));
        panelH = Math.min(316, Math.max(200, this.height - 16));
        panelX = (this.width - panelW) / 2;
        panelY = (this.height - panelH) / 2;

        SourceTrustEvaluator.TrustEvaluationResult eval = prompt.evaluation();
        AgreementManifest ag = prompt.embeddedAgreement();
        String locale = UpdaterLoadingScreen.currentLocaleCode();
        List<AgreementManifest.ExternalLink> links = ag != null ? ag.externalLinks() : List.of();

        int actionBtnY = panelY + panelH - pad - 20;
        int checkboxY = actionBtnY - 24;
        int linksRowH = links.isEmpty() ? 0 : 22;
        int linksY = checkboxY - linksRowH;

        // Copy Key A short fingerprint button in top-right of panel header
        String shortFp = SourceTrustGateLogic.shortFingerprint(eval.currentKeyAFingerprint());
        int copyW = narrow ? 62 : 76;
        copyFpButton = new FlatButton(
                panelX + panelW - pad - copyW,
                panelY + pad,
                copyW,
                16,
                Component.translatable("chiffon_updater.button.copy_fingerprint"),
                btn -> {
                    Minecraft mc = Minecraft.getInstance();
                    if (mc != null && mc.keyboardHandler != null) {
                        mc.keyboardHandler.setClipboard(eval.currentKeyAFingerprint());
                        this.toastText = Component.translatable("chiffon_updater.toast.fingerprint_copied", shortFp).getString();
                        this.toastExpireMs = System.currentTimeMillis() + 3000L;
                    }
                }
        );
        addRenderableWidget(copyFpButton);

        // Optional https:// links from embedded server agreement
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
                                ConfirmLinkScreen.confirmLinkNow(this, link.url());
                            }
                        }
                ));
            }
        }

        // Explicit confirmation checkbox (unchecked by default; mandatory to unlock Trust & Continue)
        checkboxButton = new FlatButton(
                panelX + pad,
                checkboxY,
                panelW - pad * 2,
                18,
                checkboxLabel(),
                btn -> {
                    confirmedCheckbox = !confirmedCheckbox;
                    btn.setMessage(checkboxLabel());
                    if (confirmButton != null) {
                        confirmButton.active = SourceTrustGateLogic.canConfirm(confirmedCheckbox);
                    }
                }
        );
        addRenderableWidget(checkboxButton);

        // Bottom actions: Safe Cancel vs Primary Trust & Continue
        int btnGap = 8;
        int cancelW = Math.min(136, (panelW - pad * 2 - btnGap) / 2);
        int confirmW = Math.min(144, (panelW - pad * 2 - btnGap) / 2);

        addRenderableWidget(new FlatButton(
                panelX + pad,
                actionBtnY,
                cancelW,
                20,
                Component.translatable("chiffon_updater.button.skip_update_exit"),
                btn -> {
                    if (backgroundRenderer != null) {
                        backgroundRenderer.close();
                    }
                    controller.declineSourceTrustAndExit();
                }
        ));

        confirmButton = new FlatButton(
                panelX + panelW - pad - confirmW,
                actionBtnY,
                confirmW,
                20,
                Component.translatable("chiffon_updater.button.trust_and_continue"),
                btn -> {
                    if (!SourceTrustGateLogic.canConfirm(confirmedCheckbox)) {
                        return;
                    }
                    controller.confirmSourceTrustAndContinue(true);
                    if (backgroundRenderer != null && prompt.hasEmbeddedAgreement()) {
                        backgroundRenderer.onAgreementStateChanged(true);
                    }
                    Minecraft.getInstance().setScreen(parentScreen);
                },
                true
        );
        confirmButton.active = SourceTrustGateLogic.canConfirm(confirmedCheckbox);
        addRenderableWidget(confirmButton);

        int keyWarnH = prompt.isKeyChanged() ? 32 : 0;
        int headerBottom = panelY + pad + 26 + keyWarnH;
        scrollX = panelX + pad;
        scrollY = headerBottom + 4;
        scrollW = Math.max(80, panelW - pad * 2);
        scrollH = Math.max(44, (linksY - 6) - scrollY);
    }

    private Component checkboxLabel() {
        String mark = confirmedCheckbox ? "[x] " : "[ ] ";
        return Component.literal(mark + Component.translatable("chiffon_updater.trust.checkbox_confirm").getString());
    }

    @Override
    public boolean mouseScrolled(double mouseX, double mouseY, double scrollXIn, double scrollYIn) {
        if (bodyRenderer.mouseScrolled(scrollX, scrollY, scrollW, scrollH, mouseX, mouseY, scrollYIn)) {
            return true;
        }
        return super.mouseScrolled(mouseX, mouseY, scrollXIn, scrollYIn);
    }

    @Override
    public void renderBackground(GuiGraphics graphics, int mouseX, int mouseY, float partialTick) {
        // Rendered explicitly in render() to avoid 1.21.1 post-blur overlay
    }

    @Override
    public void render(GuiGraphics graphics, int mouseX, int mouseY, float partialTick) {
        if (backgroundRenderer != null) {
            backgroundRenderer.render(graphics, this.width, this.height, partialTick);
        } else if (this.minecraft != null && this.minecraft.level == null) {
            this.renderPanorama(graphics, partialTick);
        }
        graphics.fill(0, 0, this.width, this.height, 0xC4000000);
        graphics.flush();

        // Single-layer flat centered container
        graphics.fill(panelX, panelY, panelX + panelW, panelY + panelH, 0xF510131A);
        graphics.renderOutline(panelX, panelY, panelW, panelH, prompt.isKeyChanged() ? COLOR_DANGER_BORDER : 0x50FFFFFF);

        boolean narrow = this.width <= 460 || this.height <= 260;
        int pad = narrow ? 8 : 12;
        SourceTrustEvaluator.TrustEvaluationResult eval = prompt.evaluation();

        // Header: Fixed Chiffon Security Confirmation badge + title (cannot be modified by server)
        String headerTitle = Component.translatable("chiffon_updater.screen.trust.section_chiffon").getString();
        Component titleComp = Component.literal(headerTitle).withStyle(Style.EMPTY.withBold(true));
        int titleMaxW = Math.max(100, panelW - pad * 2 - (copyFpButton != null ? copyFpButton.getWidth() + 8 : 0));
        graphics.drawString(
                this.font,
                this.font.plainSubstrByWidth(titleComp.getString(), titleMaxW),
                panelX + pad,
                panelY + pad,
                prompt.isKeyChanged() ? COLOR_DANGER_TEXT : COLOR_WARN,
                true
        );

        String transportLabel = Component.translatable(
                SourceTrustGateLogic.transportModeTranslationKey(eval.transportMode())
        ).getString();
        String subLine = eval.sourceOrigin() + " · " + transportLabel;
        graphics.drawString(
                this.font,
                this.font.plainSubstrByWidth(subLine, titleMaxW),
                panelX + pad,
                panelY + pad + 12,
                COLOR_SECONDARY,
                true
        );

        int curY = panelY + pad + 24;
        if (prompt.isKeyChanged()) {
            int boxH = 28;
            graphics.fill(panelX + pad, curY, panelX + panelW - pad, curY + boxH, COLOR_DANGER_BG);
            graphics.renderOutline(panelX + pad, curY, panelW - pad * 2, boxH, COLOR_DANGER_BORDER);
            String warnTitle = Component.translatable("chiffon_updater.screen.trust.key_changed_title").getString();
            String oldFp = SourceTrustGateLogic.shortFingerprint(eval.previousKeyAFingerprint());
            String newFp = SourceTrustGateLogic.shortFingerprint(eval.currentKeyAFingerprint());
            String compareLine = Component.translatable("chiffon_updater.screen.trust.key_changed_compare", oldFp, newFp).getString();
            graphics.drawString(this.font, this.font.plainSubstrByWidth(warnTitle, panelW - pad * 2 - 8),
                    panelX + pad + 4, curY + 4, COLOR_DANGER_TEXT, true);
            graphics.drawString(this.font, this.font.plainSubstrByWidth(compareLine, panelW - pad * 2 - 8),
                    panelX + pad + 4, curY + 15, COLOR_WARN, true);
            curY += boxH + 4;
        }

        graphics.fill(panelX + 1, curY, panelX + panelW - 1, curY + 1, 0x26FFFFFF);

        // Unified scrollable markdown body:
        // Part 1: Chiffon mandatory warning + verifiable facts + SourceCompositionSummary + self-hosted JAR list
        // Part 2 (optional): Clearly separated "From Server Terms" section when unaccepted agreement exists
        String bodyMd = buildCombinedMarkdown(eval);
        bodyRenderer.setContent(
                this.font,
                MarkdownTextRenderer.textWrapWidth(scrollW),
                null,
                controller.uiState().accentArgb(),
                bodyMd,
                Component.translatable("chiffon_updater.announcement.truncated"),
                headerTitle
        );
        bodyRenderer.render(graphics, this.font, scrollX, scrollY, scrollW, scrollH);

        if (toastText != null && System.currentTimeMillis() < toastExpireMs) {
            int tw = this.font.width(toastText) + 16;
            int tx = (this.width - tw) / 2;
            int ty = Math.max(4, panelY - 22);
            graphics.fill(tx, ty, tx + tw, ty + 16, 0xEE10141E);
            graphics.renderOutline(tx, ty, tw, 16, 0x66FFFFFF);
            graphics.drawCenteredString(this.font, toastText, this.width / 2, ty + 4, COLOR_OK);
        }

        graphics.flush();
        super.render(graphics, mouseX, mouseY, partialTick);
    }

    private String buildCombinedMarkdown(SourceTrustEvaluator.TrustEvaluationResult eval) {
        StringBuilder sb = new StringBuilder();
        sb.append("## ").append(Component.translatable("chiffon_updater.screen.trust.warning_headline").getString()).append("\n");
        sb.append(Component.translatable("chiffon_updater.screen.trust.warning_body").getString()).append("\n\n");

        if (prompt.isKeyChanged()) {
            sb.append("- **").append(Component.translatable("chiffon_updater.screen.trust.key_changed_title").getString())
                    .append("**: ")
                    .append(Component.translatable(
                            "chiffon_updater.screen.trust.key_changed_compare",
                            SourceTrustGateLogic.shortFingerprint(eval.previousKeyAFingerprint()),
                            SourceTrustGateLogic.shortFingerprint(eval.currentKeyAFingerprint())
                    ).getString())
                    .append("\n");
        }

        String transportLabel = Component.translatable(
                SourceTrustGateLogic.transportModeTranslationKey(eval.transportMode())
        ).getString();
        sb.append("- **").append(Component.translatable("chiffon_updater.screen.trust.fact_origin").getString())
                .append("**: ").append(eval.sourceOrigin()).append(" (").append(transportLabel).append(")\n");
        sb.append("- **").append(Component.translatable("chiffon_updater.screen.trust.fact_key_fp").getString())
                .append("**: `").append(SourceTrustGateLogic.shortFingerprint(eval.currentKeyAFingerprint())).append("`\n");

        SourceCompositionSummary comp = eval.composition();
        sb.append("\n### ").append(Component.translatable("chiffon_updater.screen.trust.composition_heading").getString()).append("\n");
        sb.append("- ").append(Component.translatable(
                "chiffon_updater.screen.trust.composition_counts",
                comp.totalFileCount(),
                comp.modrinthOfficialFileCount(),
                comp.selfHostedOrThirdPartyFileCount()
        ).getString()).append("\n");
        sb.append("- ").append(Component.translatable(
                "chiffon_updater.screen.trust.self_hosted_jars_count",
                comp.selfHostedJarCount()
        ).getString()).append("\n");
        if (!comp.selfHostedJarSamples().isEmpty()) {
            for (String jar : comp.selfHostedJarSamples()) {
                sb.append("  - `").append(jar).append("`\n");
            }
            if (comp.selfHostedJarCount() > comp.selfHostedJarSamples().size()) {
                sb.append("  - ").append(Component.translatable(
                        "chiffon_updater.screen.trust.self_hosted_jars_more",
                        comp.selfHostedJarCount() - comp.selfHostedJarSamples().size()
                ).getString()).append("\n");
            }
        } else {
            sb.append("  - ").append(Component.translatable("chiffon_updater.screen.trust.self_hosted_jars_none").getString()).append("\n");
        }

        // Clearly separated bottom section for server-provided terms/privacy policy (no double popup)
        AgreementManifest ag = prompt.embeddedAgreement();
        if (ag != null) {
            String locale = UpdaterLoadingScreen.currentLocaleCode();
            String agTitle = ag.titleFor(locale)
                    .orElse(Component.translatable("chiffon_updater.screen.agreement.title").getString());
            sb.append("\n---\n\n");
            sb.append("## ").append(Component.translatable("chiffon_updater.screen.trust.section_server_terms").getString()).append("\n");
            sb.append("**").append(agTitle).append("** · ")
                    .append(Component.translatable(
                            "chiffon_updater.screen.agreement.meta",
                            ag.version(),
                            ag.sha256().substring(0, Math.min(12, ag.sha256().length()))
                    ).getString())
                    .append("\n\n");
            sb.append(prompt.embeddedAgreementMarkdown());
        }
        return sb.toString();
    }
}
