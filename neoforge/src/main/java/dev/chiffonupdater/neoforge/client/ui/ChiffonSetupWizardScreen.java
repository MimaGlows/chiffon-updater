package dev.chiffonupdater.neoforge.client.ui;

import dev.chiffonupdater.core.bootstrap.BootstrapErrorCode;
import dev.chiffonupdater.core.bootstrap.BootstrapException;
import dev.chiffonupdater.core.bootstrap.BootstrapManifest;
import dev.chiffonupdater.core.bootstrap.BootstrapManifestParser;
import dev.chiffonupdater.core.bootstrap.ChiffonUriResolver;
import dev.chiffonupdater.core.bootstrap.ParsedChiffonUri;
import dev.chiffonupdater.core.config.BackgroundConfig;
import dev.chiffonupdater.core.config.BrandingConfig;
import dev.chiffonupdater.core.config.ConfigValidationException;
import dev.chiffonupdater.core.config.MirrorSpec;
import dev.chiffonupdater.core.config.ThemeConfig;
import dev.chiffonupdater.core.config.UpdaterConfig;
import dev.chiffonupdater.core.config.UpdaterConfigLoader;
import dev.chiffonupdater.core.config.UpdaterConfigWriter;
import dev.chiffonupdater.core.config.VerifyConfig;
import dev.chiffonupdater.core.crypto.Ed25519Keys;
import dev.chiffonupdater.core.crypto.Ed25519Verifier;
import dev.chiffonupdater.core.crypto.TrustedKey;
import dev.chiffonupdater.core.json.JsonParseException;
import dev.chiffonupdater.core.json.JsonValue;
import dev.chiffonupdater.core.json.StrictJsonParser;
import dev.chiffonupdater.core.security.HostPolicy;
import dev.chiffonupdater.core.security.SecurityPolicyException;
import dev.chiffonupdater.neoforge.client.platform.OsFolderOpener;
import dev.chiffonupdater.neoforge.client.runtime.UpdateSessionController;
import net.minecraft.client.Minecraft;
import net.minecraft.client.gui.GuiGraphics;
import net.minecraft.client.gui.components.EditBox;
import net.minecraft.client.gui.screens.Screen;
import net.minecraft.client.gui.screens.TitleScreen;
import net.minecraft.network.chat.Component;
import net.minecraft.network.chat.Style;
import net.minecraft.util.FormattedCharSequence;
import org.lwjgl.glfw.GLFW;

import java.io.IOException;
import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.PublicKey;
import java.util.ArrayList;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Set;
import java.util.concurrent.CompletableFuture;

/**
 * First-run setup wizard screen ({@code Dist.CLIENT}) shown when {@code config/chiffon-updater.json}
 * is absent (and {@code source_override} is disabled and {@code dismiss_setup_wizard} is false),
 * or re-opened anytime from {@link ChiffonConfigScreen} or {@link UpdaterErrorScreen}.
 *
 * <p>Never silently writes configuration to disk: {@code chiffon://} bootstrap imports, drag-and-drop
 * {@code chiffon.json} (verified with companion {@code .sig}) / {@code chiffon-updater.json} files, and
 * manual entries all transition through a mandatory read-only human confirmation card.
 */
public final class ChiffonSetupWizardScreen extends Screen {
    private static final int COLOR_WHITE = 0xFFFFFFFF;
    private static final int COLOR_SECONDARY = 0xFFB8B8B8;
    private static final int COLOR_MUTED = 0xFF808080;
    private static final int COLOR_ERROR = 0xFFFF6B6B;
    private static final int COLOR_WARN = 0xFFFFBA42;
    private static final int COLOR_OK = 0xFF7CE38B;

    private enum ViewMode {
        MAIN_URI,
        MANUAL_FORM,
        CONFIRM_CARD
    }

    public record PendingImport(
            UpdaterConfig config,
            String bootstrapHost,
            List<String> mirrorHosts,
            String verifyHost,
            String keyAFingerprint16,
            boolean fromBootstrapUri
    ) {
    }

    private final Screen parentScreen;
    private final TitleScreen titleScreenForPostImport;
    private final UpdateSessionController controller;
    private final boolean openedFromConfig;

    private ViewMode viewMode = ViewMode.MAIN_URI;
    private String uriInputText = "";
    private boolean dismissForeverChecked = false;
    private volatile boolean resolving = false;

    // Manual form fields
    private String manualPackName = "";
    private String manualReleaseUrl = "";
    private String manualKeyId = "maintainer-1";
    private String manualPublicKey = "";
    private String manualAllowedHosts = "";

    private PendingImport pendingImport;
    private String feedbackMessage;
    private int feedbackColor = COLOR_SECONDARY;

    // Active widgets
    private EditBox uriEditBox;
    private FlatButton pasteUriBtn;
    private FlatButton resolveUriBtn;
    private FlatButton openConfigDirBtn;
    private FlatButton recheckConfigBtn;
    private FlatButton manualEntryBtn;
    private FlatButton dismissToggleBtn;
    private FlatButton skipEnterGameBtn;
    private FlatButton closeFromConfigBtn;

    // Manual form widgets
    private EditBox manualPackNameBox;
    private EditBox manualReleaseUrlBox;
    private EditBox manualKeyIdBox;
    private EditBox manualPublicKeyBox;
    private EditBox manualAllowedHostsBox;
    private FlatButton manualBackBtn;
    private FlatButton manualContinueBtn;

    // Confirm card widgets
    private FlatButton confirmBackBtn;
    private FlatButton confirmTrustImportBtn;

    private double confirmScrollOffset = 0.0;
    private int confirmContentHeight = 0;
    private int confirmScrollX;
    private int confirmScrollY;
    private int confirmScrollW;
    private int confirmScrollH;

    private int panelX;
    private int panelY;
    private int panelW;
    private int panelH;

    public ChiffonSetupWizardScreen(
            Screen parentScreen,
            TitleScreen titleScreenForPostImport,
            UpdateSessionController controller,
            boolean openedFromConfig
    ) {
        super(Component.translatable("chiffon_updater.screen.wizard.title"));
        this.parentScreen = parentScreen;
        this.titleScreenForPostImport = titleScreenForPostImport;
        this.controller = controller;
        this.openedFromConfig = openedFromConfig;
    }

    @Override
    public boolean shouldCloseOnEsc() {
        return openedFromConfig && !resolving;
    }

    @Override
    public void onClose() {
        if (resolving) {
            return;
        }
        if (viewMode == ViewMode.MANUAL_FORM || viewMode == ViewMode.CONFIRM_CARD) {
            viewMode = ViewMode.MAIN_URI;
            pendingImport = null;
            feedbackMessage = null;
            rebuildWidgets();
            return;
        }
        if (openedFromConfig) {
            Minecraft.getInstance().setScreen(parentScreen);
        }
    }

    @Override
    public void onFilesDrop(List<Path> paths) {
        if (resolving || paths == null || paths.isEmpty()) {
            return;
        }
        UiFlowHelpers.DroppedFileResult res = UiFlowHelpers.inspectDroppedFiles(paths, uriInputText);
        if (res.isSuccess()) {
            UiFlowHelpers.PendingImport pi = res.pendingImport();
            this.pendingImport = new PendingImport(
                    pi.config(), pi.bootstrapHost(), pi.mirrorHosts(),
                    pi.verifyHost(), pi.keyAFingerprint16(), pi.fromBootstrapUri()
            );
            this.feedbackMessage = null;
            this.viewMode = ViewMode.CONFIRM_CARD;
            rebuildWidgets();
        } else {
            if (res.technicalDetail() != null && !res.technicalDetail().isBlank()) {
                controller.logDiagnosticInfo("Setup wizard file drop rejected: " + res.technicalDetail());
            }
            String localized = (res.errorArg() != null && !res.errorArg().isBlank())
                    ? Component.translatable(res.errorKey(), res.errorArg()).getString()
                    : Component.translatable(res.errorKey()).getString();
            setFeedback(localized, COLOR_ERROR);
        }
    }

    @Override
    protected void init() {
        super.init();
        clearWidgets();

        boolean narrow = this.width <= 460 || this.height <= 260;
        int pad = narrow ? 8 : 12;
        panelW = Math.min(480, Math.max(280, this.width - (narrow ? 14 : 28)));
        panelH = Math.min(286, Math.max(196, this.height - (narrow ? 12 : 22)));
        panelX = (this.width - panelW) / 2;
        panelY = (this.height - panelH) / 2;

        switch (viewMode) {
            case MAIN_URI -> initMainUriView(pad, narrow);
            case MANUAL_FORM -> initManualFormView(pad, narrow);
            case CONFIRM_CARD -> initConfirmCardView(pad, narrow);
        }
    }

    private void initMainUriView(int pad, boolean narrow) {
        int innerW = panelW - pad * 2;
        int gap = 4;
        int pasteW = narrow ? 46 : 68;
        int resolveW = narrow ? 72 : 96;
        int inputW = Math.max(96, innerW - pasteW - resolveW - gap * 2);
        int inputY = panelY + pad + (narrow ? 36 : 44);

        uriEditBox = new EditBox(
                this.font,
                panelX + pad,
                inputY,
                inputW,
                18,
                Component.translatable("chiffon_updater.wizard.uri_label")
        );
        uriEditBox.setMaxLength(1024);
        uriEditBox.setValue(uriInputText);
        uriEditBox.setHint(Component.literal("chiffon://... / chiffon-http://..."));
        uriEditBox.setResponder(v -> uriInputText = v);
        uriEditBox.setEditable(!resolving);
        addRenderableWidget(uriEditBox);

        pasteUriBtn = new FlatButton(
                panelX + pad + inputW + gap,
                inputY - 1,
                pasteW,
                20,
                Component.translatable("chiffon_updater.wizard.button.paste_clipboard"),
                btn -> {
                    if (!resolving) {
                        String clip = Minecraft.getInstance().keyboardHandler.getClipboard();
                        if (clip != null && !clip.isBlank()) {
                            uriInputText = clip.trim();
                            uriEditBox.setValue(uriInputText);
                            feedbackMessage = null;
                        }
                    }
                }
        );
        pasteUriBtn.active = !resolving;
        addRenderableWidget(pasteUriBtn);

        resolveUriBtn = new FlatButton(
                panelX + pad + inputW + gap + pasteW + gap,
                inputY - 1,
                resolveW,
                20,
                Component.translatable(resolving
                        ? "chiffon_updater.wizard.button.resolving"
                        : "chiffon_updater.wizard.button.resolve"),
                btn -> startAsyncUriResolve(),
                true
        );
        resolveUriBtn.active = !resolving;
        addRenderableWidget(resolveUriBtn);

        // Auxiliary row: Open config folder | Re-check config | Manual Setup
        int auxY = panelY + panelH - pad - (narrow ? 50 : 56);
        int auxColW = (innerW - gap * 2) / 3;

        openConfigDirBtn = new FlatButton(
                panelX + pad,
                auxY,
                auxColW,
                20,
                Component.translatable("chiffon_updater.wizard.button.open_config_dir"),
                btn -> {
                    boolean opened = OsFolderOpener.openDirectory(controller.configDir());
                    if (opened) {
                        setFeedback(Component.translatable("chiffon_updater.wizard.status.opened_config_dir").getString(), COLOR_SECONDARY);
                    } else {
                        String path = controller.configDir().toString();
                        Minecraft.getInstance().keyboardHandler.setClipboard(path);
                        setFeedback(Component.translatable("chiffon_updater.toast.logs_path_copied", path).getString(), COLOR_WARN);
                    }
                }
        );
        openConfigDirBtn.active = !resolving;
        addRenderableWidget(openConfigDirBtn);

        recheckConfigBtn = new FlatButton(
                panelX + pad + auxColW + gap,
                auxY,
                auxColW,
                20,
                Component.translatable("chiffon_updater.wizard.button.recheck_config"),
                btn -> recheckDiskConfig()
        );
        recheckConfigBtn.active = !resolving;
        addRenderableWidget(recheckConfigBtn);

        manualEntryBtn = new FlatButton(
                panelX + pad + (auxColW + gap) * 2,
                auxY,
                innerW - (auxColW + gap) * 2,
                20,
                Component.translatable("chiffon_updater.wizard.button.manual_setup"),
                btn -> {
                    viewMode = ViewMode.MANUAL_FORM;
                    feedbackMessage = null;
                    rebuildWidgets();
                }
        );
        manualEntryBtn.active = !resolving;
        addRenderableWidget(manualEntryBtn);

        // Bottom anti-lockout footer
        int footerY = panelY + panelH - pad - 20;
        if (openedFromConfig) {
            int closeW = 84;
            closeFromConfigBtn = new FlatButton(
                    panelX + panelW - pad - closeW,
                    footerY,
                    closeW,
                    20,
                    Component.translatable("chiffon_updater.button.close"),
                    btn -> onClose()
            );
            closeFromConfigBtn.active = !resolving;
            addRenderableWidget(closeFromConfigBtn);
        } else {
            int skipW = Math.min(148, innerW / 2);
            int dismissW = Math.min(140, innerW - skipW - 6);

            dismissToggleBtn = new FlatButton(
                    panelX + pad,
                    footerY,
                    dismissW,
                    20,
                    dismissToggleLabel(),
                    btn -> {
                        dismissForeverChecked = !dismissForeverChecked;
                        btn.setMessage(dismissToggleLabel());
                    }
            );
            dismissToggleBtn.active = !resolving;
            addRenderableWidget(dismissToggleBtn);

            skipEnterGameBtn = new FlatButton(
                    panelX + panelW - pad - skipW,
                    footerY,
                    skipW,
                    20,
                    Component.translatable("chiffon_updater.wizard.button.skip_enter_game"),
                    btn -> {
                        controller.skipSetupWizardAndEnterGame(dismissForeverChecked);
                        Minecraft.getInstance().setScreen(
                                titleScreenForPostImport != null ? titleScreenForPostImport : parentScreen
                        );
                    }
            );
            skipEnterGameBtn.active = !resolving;
            addRenderableWidget(skipEnterGameBtn);
        }

        if (!resolving) {
            setInitialFocus(uriEditBox);
        }
    }

    private void initManualFormView(int pad, boolean narrow) {
        int labelW = narrow ? 76 : 96;
        int fieldX = panelX + pad + labelW;
        int fieldW = Math.max(100, panelW - pad * 2 - labelW);
        int step = narrow ? 20 : 23;
        int y = panelY + pad + (narrow ? 28 : 34);

        manualPackNameBox = new EditBox(this.font, fieldX, y, fieldW, 17,
                Component.translatable("chiffon_updater.wizard.manual.pack_name"));
        manualPackNameBox.setMaxLength(128);
        manualPackNameBox.setValue(manualPackName);
        manualPackNameBox.setHint(Component.translatable("chiffon_updater.wizard.manual.pack_name_hint"));
        manualPackNameBox.setResponder(v -> manualPackName = v);
        addRenderableWidget(manualPackNameBox);
        y += step;

        manualReleaseUrlBox = new EditBox(this.font, fieldX, y, fieldW, 17,
                Component.translatable("chiffon_updater.wizard.manual.release_url"));
        manualReleaseUrlBox.setMaxLength(512);
        manualReleaseUrlBox.setValue(manualReleaseUrl);
        manualReleaseUrlBox.setHint(Component.literal("https://example.com/release.json"));
        manualReleaseUrlBox.setResponder(v -> manualReleaseUrl = v);
        addRenderableWidget(manualReleaseUrlBox);
        y += step;

        manualKeyIdBox = new EditBox(this.font, fieldX, y, fieldW, 17,
                Component.translatable("chiffon_updater.wizard.manual.key_id"));
        manualKeyIdBox.setMaxLength(64);
        manualKeyIdBox.setValue(manualKeyId);
        manualKeyIdBox.setResponder(v -> manualKeyId = v);
        addRenderableWidget(manualKeyIdBox);
        y += step;

        manualPublicKeyBox = new EditBox(this.font, fieldX, y, fieldW, 17,
                Component.translatable("chiffon_updater.wizard.manual.public_key"));
        manualPublicKeyBox.setMaxLength(256);
        manualPublicKeyBox.setValue(manualPublicKey);
        manualPublicKeyBox.setHint(Component.literal("Ed25519 Base64 / Base64URL"));
        manualPublicKeyBox.setResponder(v -> manualPublicKey = v);
        addRenderableWidget(manualPublicKeyBox);
        y += step;

        manualAllowedHostsBox = new EditBox(this.font, fieldX, y, fieldW, 17,
                Component.translatable("chiffon_updater.wizard.manual.allowed_hosts"));
        manualAllowedHostsBox.setMaxLength(512);
        manualAllowedHostsBox.setValue(manualAllowedHosts);
        manualAllowedHostsBox.setHint(Component.translatable("chiffon_updater.advanced.optional_hint"));
        manualAllowedHostsBox.setResponder(v -> manualAllowedHosts = v);
        addRenderableWidget(manualAllowedHostsBox);

        int footerY = panelY + panelH - pad - 20;
        int backW = 76;
        int nextW = narrow ? 102 : 124;

        manualBackBtn = new FlatButton(
                panelX + pad,
                footerY,
                backW,
                20,
                Component.translatable("chiffon_updater.wizard.button.back"),
                btn -> {
                    viewMode = ViewMode.MAIN_URI;
                    feedbackMessage = null;
                    rebuildWidgets();
                }
        );
        addRenderableWidget(manualBackBtn);

        manualContinueBtn = new FlatButton(
                panelX + panelW - pad - nextW,
                footerY,
                nextW,
                20,
                Component.translatable("chiffon_updater.wizard.button.validate_next"),
                btn -> validateManualFormAndProceed(),
                true
        );
        addRenderableWidget(manualContinueBtn);
    }

    private void initConfirmCardView(int pad, boolean narrow) {
        int footerY = panelY + panelH - pad - 20;
        int backW = 84;
        int importW = narrow ? 104 : 124;

        confirmBackBtn = new FlatButton(
                panelX + pad,
                footerY,
                backW,
                20,
                Component.translatable("chiffon_updater.wizard.button.back_edit"),
                btn -> {
                    viewMode = (pendingImport != null && !pendingImport.fromBootstrapUri())
                            ? ViewMode.MANUAL_FORM
                            : ViewMode.MAIN_URI;
                    feedbackMessage = null;
                    rebuildWidgets();
                }
        );
        addRenderableWidget(confirmBackBtn);

        confirmTrustImportBtn = new FlatButton(
                panelX + panelW - pad - importW,
                footerY,
                importW,
                20,
                Component.translatable("chiffon_updater.wizard.button.trust_and_import"),
                btn -> commitConfirmedImport(),
                true
        );
        addRenderableWidget(confirmTrustImportBtn);

        confirmScrollX = panelX + pad;
        confirmScrollY = panelY + pad + 28;
        confirmScrollW = Math.max(100, panelW - pad * 2);
        confirmScrollH = Math.max(40, (footerY - (narrow ? 34 : 38)) - confirmScrollY);
        confirmScrollOffset = 0.0;
    }

    @Override
    public boolean keyPressed(int keyCode, int scanCode, int modifiers) {
        if (viewMode == ViewMode.MAIN_URI && !resolving
                && (keyCode == GLFW.GLFW_KEY_ENTER || keyCode == GLFW.GLFW_KEY_KP_ENTER)) {
            if (uriEditBox != null && uriEditBox.isFocused()) {
                startAsyncUriResolve();
                return true;
            }
        }
        return super.keyPressed(keyCode, scanCode, modifiers);
    }

    @Override
    public boolean mouseScrolled(double mouseX, double mouseY, double scrollXIn, double scrollYIn) {
        if (viewMode == ViewMode.CONFIRM_CARD
                && mouseX >= confirmScrollX && mouseX <= confirmScrollX + confirmScrollW
                && mouseY >= confirmScrollY && mouseY <= confirmScrollY + confirmScrollH) {
            int maxScroll = Math.max(0, confirmContentHeight - confirmScrollH);
            if (maxScroll > 0) {
                confirmScrollOffset = Math.max(0.0, Math.min(maxScroll, confirmScrollOffset - scrollYIn * 22.0));
                return true;
            }
        }
        return super.mouseScrolled(mouseX, mouseY, scrollXIn, scrollYIn);
    }

    @Override
    public void renderBackground(GuiGraphics graphics, int mouseX, int mouseY, float partialTick) {
        // Rendered explicitly in render() to avoid 1.21.1 blur overlay
    }

    @Override
    public void render(GuiGraphics graphics, int mouseX, int mouseY, float partialTick) {
        if (this.minecraft != null && this.minecraft.level == null) {
            this.renderPanorama(graphics, partialTick);
        }
        graphics.fill(0, 0, this.width, this.height, 0xC4000000);
        graphics.flush();

        // Single-layer dark flat panel (zero rounded corners, zero left vertical accent bars)
        graphics.fill(panelX, panelY, panelX + panelW, panelY + panelH, 0xF00E0E10);
        graphics.renderOutline(panelX, panelY, panelW, panelH, 0x45FFFFFF);

        boolean narrow = this.width <= 460 || this.height <= 260;
        int pad = narrow ? 8 : 12;

        switch (viewMode) {
            case MAIN_URI -> renderMainUriContent(graphics, pad, narrow);
            case MANUAL_FORM -> renderManualFormContent(graphics, pad, narrow);
            case CONFIRM_CARD -> renderConfirmCardContent(graphics, pad, narrow);
        }

        graphics.flush();
        super.render(graphics, mouseX, mouseY, partialTick);
    }

    private void renderMainUriContent(GuiGraphics graphics, int pad, boolean narrow) {
        Component titleComp = Component.translatable("chiffon_updater.screen.wizard.title")
                .withStyle(Style.EMPTY.withBold(true));
        graphics.drawString(this.font, titleComp, panelX + pad, panelY + pad, COLOR_WHITE, true);

        String subtitle = Component.translatable("chiffon_updater.screen.wizard.subtitle").getString();
        graphics.drawString(
                this.font,
                this.font.plainSubstrByWidth(subtitle, panelW - pad * 2),
                panelX + pad,
                panelY + pad + 12,
                COLOR_SECONDARY,
                true
        );

        int dividerY = panelY + pad + 24;
        graphics.fill(panelX + pad, dividerY, panelX + panelW - pad, dividerY + 1, 0x22FFFFFF);

        int labelY = panelY + pad + (narrow ? 27 : 33);
        graphics.drawString(
                this.font,
                Component.translatable("chiffon_updater.wizard.uri_label"),
                panelX + pad,
                labelY,
                COLOR_WHITE,
                true
        );

        int msgY = panelY + pad + (narrow ? 60 : 68);
        int maxMsgBottom = panelY + panelH - pad - (narrow ? 56 : 62);
        if (resolving) {
            graphics.drawString(
                    this.font,
                    Component.translatable("chiffon_updater.wizard.status.resolving"),
                    panelX + pad,
                    msgY,
                    COLOR_WARN,
                    true
            );
        } else if (feedbackMessage != null && !feedbackMessage.isBlank()) {
            List<FormattedCharSequence> lines = this.font.split(Component.literal(feedbackMessage), panelW - pad * 2);
            int y = msgY;
            for (FormattedCharSequence line : lines) {
                if (y + 10 > maxMsgBottom) {
                    break;
                }
                graphics.drawString(this.font, line, panelX + pad, y, feedbackColor, true);
                y += 10;
            }
        } else {
            Component hint = Component.translatable("chiffon_updater.wizard.uri_hint");
            List<FormattedCharSequence> lines = this.font.split(hint, panelW - pad * 2);
            int y = msgY;
            for (FormattedCharSequence line : lines) {
                if (y + 10 > maxMsgBottom) {
                    break;
                }
                graphics.drawString(this.font, line, panelX + pad, y, COLOR_MUTED, true);
                y += 10;
            }
        }
    }

    private void renderManualFormContent(GuiGraphics graphics, int pad, boolean narrow) {
        Component titleComp = Component.translatable("chiffon_updater.wizard.manual.title")
                .withStyle(Style.EMPTY.withBold(true));
        graphics.drawString(this.font, titleComp, panelX + pad, panelY + pad, COLOR_WHITE, true);

        String subtitle = Component.translatable("chiffon_updater.wizard.manual.subtitle").getString();
        graphics.drawString(
                this.font,
                this.font.plainSubstrByWidth(subtitle, panelW - pad * 2),
                panelX + pad,
                panelY + pad + 12,
                COLOR_SECONDARY,
                true
        );

        int dividerY = panelY + pad + 23;
        graphics.fill(panelX + pad, dividerY, panelX + panelW - pad, dividerY + 1, 0x22FFFFFF);

        int step = narrow ? 20 : 23;
        int y = panelY + pad + (narrow ? 28 : 34) + 4;
        String[] labels = {
                Component.translatable("chiffon_updater.wizard.manual.pack_name").getString(),
                Component.translatable("chiffon_updater.wizard.manual.release_url").getString(),
                Component.translatable("chiffon_updater.wizard.manual.key_id").getString(),
                Component.translatable("chiffon_updater.wizard.manual.public_key").getString(),
                Component.translatable("chiffon_updater.wizard.manual.allowed_hosts").getString()
        };
        int labelW = narrow ? 72 : 92;
        for (String label : labels) {
            graphics.drawString(this.font, this.font.plainSubstrByWidth(label, labelW), panelX + pad, y, COLOR_SECONDARY, true);
            y += step;
        }

        if (feedbackMessage != null && !feedbackMessage.isBlank()) {
            int errY = panelY + panelH - pad - 34;
            graphics.drawString(
                    this.font,
                    this.font.plainSubstrByWidth(feedbackMessage, panelW - pad * 2),
                    panelX + pad,
                    errY,
                    feedbackColor,
                    true
            );
        }
    }

    private void renderConfirmCardContent(GuiGraphics graphics, int pad, boolean narrow) {
        Component titleComp = Component.translatable("chiffon_updater.wizard.confirm.title")
                .withStyle(Style.EMPTY.withBold(true));
        graphics.drawString(this.font, titleComp, panelX + pad, panelY + pad, COLOR_WHITE, true);

        String sub = Component.translatable("chiffon_updater.wizard.confirm.subtitle").getString();
        graphics.drawString(
                this.font,
                this.font.plainSubstrByWidth(sub, panelW - pad * 2),
                panelX + pad,
                panelY + pad + 12,
                COLOR_OK,
                true
        );

        int dividerY = panelY + pad + 23;
        graphics.fill(panelX + pad, dividerY, panelX + panelW - pad, dividerY + 1, 0x22FFFFFF);

        if (pendingImport != null) {
            List<String[]> rows = new ArrayList<>();
            rows.add(new String[] {
                    Component.translatable("chiffon_updater.wizard.confirm.pack_name").getString(),
                    pendingImport.config().packName()
            });
            rows.add(new String[] {
                    Component.translatable("chiffon_updater.wizard.confirm.bootstrap_host").getString(),
                    pendingImport.bootstrapHost()
            });
            rows.add(new String[] {
                    Component.translatable("chiffon_updater.wizard.confirm.release_url").getString(),
                    pendingImport.config().releaseUrl().toASCIIString()
            });
            rows.add(new String[] {
                    Component.translatable("chiffon_updater.wizard.confirm.mirrors").getString(),
                    pendingImport.mirrorHosts().isEmpty()
                            ? Component.translatable("chiffon_updater.wizard.confirm.none").getString()
                            : String.join(", ", pendingImport.mirrorHosts())
            });
            rows.add(new String[] {
                    Component.translatable("chiffon_updater.wizard.confirm.verify_host").getString(),
                    pendingImport.verifyHost().isEmpty()
                            ? Component.translatable("chiffon_updater.wizard.confirm.none").getString()
                            : pendingImport.verifyHost()
            });
            rows.add(new String[] {
                    Component.translatable("chiffon_updater.wizard.confirm.key_fp").getString(),
                    pendingImport.keyAFingerprint16()
            });

            List<FormattedCharSequence> renderedLines = new ArrayList<>();
            List<Integer> lineColors = new ArrayList<>();
            int wrapW = Math.max(80, confirmScrollW - 8);
            for (String[] row : rows) {
                String full = row[0] + ": " + row[1];
                List<FormattedCharSequence> wrapped = this.font.split(Component.literal(full), wrapW);
                for (FormattedCharSequence seq : wrapped) {
                    renderedLines.add(seq);
                    lineColors.add(row[0].contains("Key") || row[0].contains("指纹") ? COLOR_OK : COLOR_WHITE);
                }
            }
            confirmContentHeight = renderedLines.size() * 11;
            int maxScroll = Math.max(0, confirmContentHeight - confirmScrollH);
            if (confirmScrollOffset > maxScroll) {
                confirmScrollOffset = maxScroll;
            }

            graphics.enableScissor(confirmScrollX, confirmScrollY, confirmScrollX + confirmScrollW, confirmScrollY + confirmScrollH);
            int lineY = confirmScrollY - (int) Math.round(confirmScrollOffset);
            for (int i = 0; i < renderedLines.size(); i++) {
                if (lineY + 11 >= confirmScrollY && lineY <= confirmScrollY + confirmScrollH) {
                    graphics.drawString(this.font, renderedLines.get(i), confirmScrollX, lineY, lineColors.get(i), true);
                }
                lineY += 11;
            }
            graphics.disableScissor();

            if (confirmContentHeight > confirmScrollH) {
                int barX = confirmScrollX + confirmScrollW - 4;
                graphics.fill(barX, confirmScrollY, barX + 4, confirmScrollY + confirmScrollH, 0x59000000);
                int thumbH = Math.max(12, (int) ((double) confirmScrollH * confirmScrollH / confirmContentHeight));
                int thumbY = confirmScrollY + (int) ((confirmScrollOffset / Math.max(1, maxScroll)) * (confirmScrollH - thumbH));
                graphics.fill(barX, thumbY, barX + 4, thumbY + thumbH, 0xFF787880);
            }
        }

        // Prominent security warning above Trust & Import button (zero left vertical bar)
        int warnY = panelY + panelH - pad - (narrow ? 48 : 52);
        boolean signedHttpImport = pendingImport != null && pendingImport.config().isSignedHttpActive();
        Component warnText = feedbackMessage != null && !feedbackMessage.isBlank()
                ? Component.literal(feedbackMessage)
                : Component.translatable(signedHttpImport
                        ? "chiffon_updater.wizard.confirm.signed_http_warning"
                        : "chiffon_updater.wizard.confirm.security_warning");
        int warnColor = (feedbackMessage != null && !feedbackMessage.isBlank()) ? feedbackColor : COLOR_WARN;
        List<FormattedCharSequence> warnLines = this.font.split(warnText, panelW - pad * 2);
        for (int i = 0; i < Math.min(2, warnLines.size()); i++) {
            graphics.drawString(this.font, warnLines.get(i), panelX + pad, warnY + i * 10, warnColor, true);
        }
    }

    private void startAsyncUriResolve() {
        if (resolving) {
            return;
        }
        String candidate = uriInputText != null ? uriInputText.trim() : "";
        if (candidate.isEmpty()) {
            setFeedback(Component.translatable("chiffon_updater.wizard.error.empty_uri").getString(), COLOR_ERROR);
            return;
        }
        resolving = true;
        feedbackMessage = null;
        rebuildWidgets();

        CompletableFuture.supplyAsync(() -> {
            ChiffonUriResolver resolver = new ChiffonUriResolver(ChiffonUriResolver.ResolveOptions.strictProduction());
            return resolver.resolve(candidate);
        }, r -> {
            Thread t = new Thread(r, "chiffon-bootstrap-resolver");
            t.setDaemon(true);
            t.start();
        }).whenComplete((resolved, throwable) -> {
            Minecraft mc = Minecraft.getInstance();
            if (mc == null) {
                return;
            }
            mc.execute(() -> {
                resolving = false;
                if (throwable != null) {
                    Throwable cause = throwable.getCause() != null ? throwable.getCause() : throwable;
                    controller.logDiagnosticInfo("Setup wizard bootstrap resolve failed: " + cause.getMessage());
                    setFeedback(formatBootstrapError(cause), COLOR_ERROR);
                    rebuildWidgets();
                    return;
                }
                String verifyHost = resolved.manifest().verify().verifyUrl()
                        .map(URI::getHost)
                        .orElse("");
                pendingImport = new PendingImport(
                        resolved.updaterConfig(),
                        resolved.parsedUri().displayHost(),
                        resolved.manifest().mirrorHosts(),
                        verifyHost,
                        resolved.keyAShortFingerprint(),
                        true
                );
                feedbackMessage = null;
                viewMode = ViewMode.CONFIRM_CARD;
                rebuildWidgets();
            });
        });
    }

    private void recheckDiskConfig() {
        if (!controller.hasConfigFile()) {
            setFeedback(Component.translatable("chiffon_updater.wizard.error.config_not_found").getString(), COLOR_WARN);
            return;
        }
        try {
            UpdaterConfigLoader.load(controller.configFilePath());
            controller.startAfterSetupImport();
            Minecraft.getInstance().setScreen(new UpdaterLoadingScreen(
                    controller,
                    titleScreenForPostImport != null ? titleScreenForPostImport : new TitleScreen()
            ));
        } catch (ConfigValidationException e) {
            controller.logDiagnosticInfo("Recheck disk config validation failed: " + e.getMessage());
            setFeedback(Component.translatable("chiffon_updater.wizard.error.config_invalid", e.getField()).getString(), COLOR_ERROR);
        } catch (IOException e) {
            controller.logDiagnosticInfo("Recheck disk config I/O error: " + e.getMessage());
            setFeedback(Component.translatable("chiffon_updater.wizard.error.drop_read_failed").getString(), COLOR_ERROR);
        }
    }

    private void validateManualFormAndProceed() {
        String rawRelease = manualReleaseUrl != null ? manualReleaseUrl.trim() : "";
        String rawKeyId = manualKeyId != null ? manualKeyId.trim() : "";
        String rawPubKey = manualPublicKey != null ? manualPublicKey.trim() : "";

        if (rawRelease.isEmpty() || rawKeyId.isEmpty() || rawPubKey.isEmpty()) {
            setFeedback(Component.translatable("chiffon_updater.wizard.manual.error_required").getString(), COLOR_ERROR);
            return;
        }

        URI releaseUri;
        try {
            releaseUri = HostPolicy.validateHttpsUrl(rawRelease);
        } catch (SecurityPolicyException e) {
            controller.logDiagnosticInfo("Manual setup invalid release URL: " + e.getMessage());
            setFeedback(Component.translatable("chiffon_updater.wizard.error.invalid_https_url").getString(), COLOR_ERROR);
            return;
        }

        PublicKey pubKey;
        try {
            pubKey = Ed25519Keys.decodePublicKeyAnyFormat(rawPubKey);
        } catch (IllegalArgumentException e) {
            controller.logDiagnosticInfo("Manual setup invalid public key: " + e.getMessage());
            setFeedback(Component.translatable("chiffon_updater.wizard.error.invalid_public_key").getString(), COLOR_ERROR);
            return;
        }

        Set<String> hosts = new LinkedHashSet<>();
        if (manualAllowedHosts != null && !manualAllowedHosts.isBlank()) {
            for (String token : manualAllowedHosts.split("[,;\\s]+")) {
                if (!token.isBlank()) {
                    try {
                        hosts.add(HostPolicy.normalizeAndValidateHost(token.trim()));
                    } catch (IllegalArgumentException e) {
                        controller.logDiagnosticInfo("Manual setup invalid allowed host '" + token + "': " + e.getMessage());
                        setFeedback(Component.translatable("chiffon_updater.wizard.error.invalid_allowed_host", token).getString(), COLOR_ERROR);
                        return;
                    }
                }
            }
        }
        if (releaseUri.getHost() != null) {
            hosts.add(HostPolicy.normalizeAndValidateHost(releaseUri.getHost()));
        }

        String packName = (manualPackName != null && !manualPackName.isBlank())
                ? manualPackName.trim()
                : (releaseUri.getHost() != null ? releaseUri.getHost() : "Custom Modpack");

        TrustedKey tk = TrustedKey.of(rawKeyId, pubKey);
        UpdaterConfig candidate = new UpdaterConfig(
                UpdaterConfig.CURRENT_CONFIG_VERSION,
                packName,
                releaseUri,
                List.of(tk),
                List.copyOf(hosts),
                List.of(),
                UpdaterConfig.DEFAULT_CONCURRENCY,
                false,
                ThemeConfig.DEFAULT,
                true,
                UpdaterConfig.DEFAULT_CHANNEL,
                VerifyConfig.DISABLED,
                List.of(),
                BackgroundConfig.EMPTY,
                BrandingConfig.EMPTY
        );

        try {
            UpdaterConfigWriter.toValidatedPrettyBytes(candidate);
        } catch (ConfigValidationException e) {
            controller.logDiagnosticInfo("Manual setup config validation failed: " + e.getMessage());
            setFeedback(Component.translatable("chiffon_updater.wizard.error.config_invalid", e.getField()).getString(), COLOR_ERROR);
            return;
        }

        pendingImport = new PendingImport(
                candidate,
                Component.translatable("chiffon_updater.wizard.confirm.manual_source").getString(),
                List.of(),
                "",
                tk.shortFingerprint(),
                false
        );
        feedbackMessage = null;
        viewMode = ViewMode.CONFIRM_CARD;
        rebuildWidgets();
    }

    private void commitConfirmedImport() {
        if (pendingImport == null) {
            return;
        }
        try {
            controller.importConfirmedConfigAndStart(pendingImport.config());
            Minecraft.getInstance().setScreen(new UpdaterLoadingScreen(
                    controller,
                    titleScreenForPostImport != null ? titleScreenForPostImport : new TitleScreen()
            ));
        } catch (IOException | ConfigValidationException e) {
            controller.logDiagnosticInfo("Setup wizard import commit failed: " + e.getMessage());
            setFeedback(Component.translatable("chiffon_updater.wizard.error.import_write_failed").getString(), COLOR_ERROR);
        }
    }

    private String formatBootstrapError(Throwable error) {
        if (error instanceof BootstrapException be) {
            String localized = Component.translatable(UiFlowHelpers.mapBootstrapErrorKey(be.errorCode())).getString();
            if (be.httpStatus() > 0) {
                return localized + " (HTTP " + be.httpStatus() + ")";
            }
            return localized;
        }
        return Component.translatable("chiffon_updater.wizard.error.network").getString();
    }

    private Component dismissToggleLabel() {
        String mark = dismissForeverChecked ? "[x] " : "[ ] ";
        return Component.literal(mark)
                .append(Component.translatable("chiffon_updater.wizard.checkbox.dismiss_forever"));
    }

    private void setFeedback(String msg, int color) {
        this.feedbackMessage = msg;
        this.feedbackColor = color;
    }
}
