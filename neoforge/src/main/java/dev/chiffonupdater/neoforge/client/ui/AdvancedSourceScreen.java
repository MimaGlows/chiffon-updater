package dev.chiffonupdater.neoforge.client.ui;

import dev.chiffonupdater.core.config.ConfigValidationException;
import dev.chiffonupdater.core.config.EffectiveConfigResolver;
import dev.chiffonupdater.core.config.SourceOverrideConfig;
import dev.chiffonupdater.core.config.UserPreferences;
import dev.chiffonupdater.neoforge.client.runtime.UpdateSessionController;
import net.minecraft.client.Minecraft;
import net.minecraft.client.gui.GuiGraphics;
import net.minecraft.client.gui.components.AbstractWidget;
import net.minecraft.client.gui.components.EditBox;
import net.minecraft.client.gui.screens.Screen;
import net.minecraft.network.chat.Component;
import net.minecraft.network.chat.Style;
import net.minecraft.util.FormattedCharSequence;

import java.io.IOException;
import java.util.ArrayList;
import java.util.List;

/**
 * Isolated high-risk custom receive-source configuration screen ({@code Dist.CLIENT}).
 *
 * <p>Strictly separated from basic download settings and NEVER reachable from {@link UpdaterLoadingScreen}.
 * Features a prominent red/amber security warning, a scissored scrollable form viewport for 640x360 and
 * 427x240 resolutions, a dedicated status row above footer buttons, a one-click "Restore Modpack Default Source"
 * button, and a mandatory 2nd confirmation modal before enabling any custom source.
 */
public final class AdvancedSourceScreen extends Screen {
    private static final int COLOR_WHITE = 0xFFFFFFFF;
    private static final int COLOR_SECONDARY = 0xFFB8B8B8;
    private static final int COLOR_MUTED = 0xFF808080;
    private static final int COLOR_ERROR = 0xFFFF6B6B;
    private static final int COLOR_WARN = 0xFFFFBA42;
    private static final int COLOR_OK = 0xFF7CE38B;

    private static final int ROW_STEP = 22;
    private static final int FORM_ROW_COUNT = 7;
    private static final int FORM_CONTENT_HEIGHT = FORM_ROW_COUNT * ROW_STEP;

    private static final String[] ROW_LABEL_KEYS = {
            "chiffon_updater.advanced.enabled_label",
            "chiffon_updater.advanced.field.release_url",
            "chiffon_updater.advanced.field.trusted_keys",
            "chiffon_updater.advanced.field.allowed_hosts",
            "chiffon_updater.advanced.field.verify_url",
            "chiffon_updater.advanced.field.verify_pub_key",
            "chiffon_updater.advanced.field.verify_required"
    };

    private final Screen parentScreen;
    private final UpdateSessionController controller;

    private boolean overrideEnabled;
    private String releaseUrlText;
    private String trustedKeysText;
    private String allowedHostsText;
    private String verifyUrlText;
    private String verifyPubKeyText;
    private boolean verifyRequired;

    private boolean confirmingOverride = false;
    private SourceOverrideConfig pendingConfirmedOverride;

    private FlatButton enabledToggleBtn;
    private EditBox releaseUrlBox;
    private EditBox trustedKeysBox;
    private EditBox allowedHostsBox;
    private EditBox verifyUrlBox;
    private EditBox verifyPubKeyBox;
    private FlatButton verifyRequiredBtn;
    private final List<AbstractWidget> formWidgets = new ArrayList<>(FORM_ROW_COUNT);

    private FlatButton restoreDefaultBtn;
    private FlatButton saveBtn;
    private FlatButton backBtn;

    // 2nd confirmation overlay buttons
    private FlatButton confirmApplyBtn;
    private FlatButton confirmCancelBtn;

    // Layout & scrollable viewport bounds
    private int panelX;
    private int panelY;
    private int panelW;
    private int panelH;
    private int pad;
    private int dividerY;
    private int formX;
    private int formY;
    private int formW;
    private int formH;
    private int labelMaxW;
    private int statusBarY;
    private double formScrollOffset = 0.0;

    private String statusMessage;
    private int statusColor = COLOR_WARN;

    public AdvancedSourceScreen(Screen parentScreen, UpdateSessionController controller) {
        super(Component.translatable("chiffon_updater.screen.advanced_source.title"));
        this.parentScreen = parentScreen;
        this.controller = controller;
        loadFromPrefs(controller.loadCurrentUserPreferences().sourceOverride());
    }

    private void loadFromPrefs(SourceOverrideConfig so) {
        this.overrideEnabled = so.enabled();
        this.releaseUrlText = so.releaseUrl();
        this.trustedKeysText = formatTrustedKeys(so.trustedKeys());
        this.allowedHostsText = String.join(", ", so.allowedHosts());
        this.verifyUrlText = so.verifyUrl();
        this.verifyPubKeyText = so.verifyPublicKey();
        this.verifyRequired = Boolean.TRUE.equals(so.verifyRequired());
    }

    @Override
    protected void init() {
        super.init();
        clearWidgets();
        formWidgets.clear();

        boolean narrow = this.width <= 460 || this.height <= 260;
        pad = narrow ? 8 : 10;
        panelW = Math.min(480, Math.max(300, this.width - 24));
        panelH = Math.min(this.height - 8, Math.max(220, this.height - 20));
        panelX = (this.width - panelW) / 2;
        panelY = (this.height - panelH) / 2;

        Component warn = Component.translatable("chiffon_updater.advanced.danger_warning");
        List<FormattedCharSequence> warnLines = this.font.split(warn, panelW - pad * 2);
        int maxWarnLines = narrow ? 2 : 3;
        int drawnWarnLines = Math.min(maxWarnLines, warnLines.size());
        dividerY = panelY + pad + 13 + drawnWarnLines * 10 + 3;

        int btnY = panelY + panelH - pad - 20;
        statusBarY = btnY - 12;

        formX = panelX + pad;
        formY = dividerY + 4;
        formW = panelW - pad * 2;
        formH = Math.max(44, statusBarY - 3 - formY);

        int maxScroll = Math.max(0, FORM_CONTENT_HEIGHT - formH);
        if (formScrollOffset > maxScroll) {
            formScrollOffset = maxScroll;
        }
        int scrollbarReserve = maxScroll > 0 ? 7 : 0;

        int labelW = narrow ? 88 : 104;
        labelMaxW = Math.max(60, labelW - 6);
        int fieldX = formX + labelW;
        int fieldW = Math.max(108, formW - labelW - scrollbarReserve);
        int toggleW = Math.min(110, fieldW);

        // 7 scrollable form widgets registered with addWidget (rendered inside enableScissor)
        enabledToggleBtn = new FlatButton(
                fieldX, formY, toggleW, 18,
                toggleLabel(overrideEnabled),
                btn -> {
                    overrideEnabled = !overrideEnabled;
                    btn.setMessage(toggleLabel(overrideEnabled));
                    syncWidgetStates();
                },
                overrideEnabled
        );
        addFormWidget(enabledToggleBtn);

        releaseUrlBox = new EditBox(this.font, fieldX, formY, fieldW, 18,
                Component.translatable("chiffon_updater.advanced.field.release_url"));
        releaseUrlBox.setMaxLength(512);
        releaseUrlBox.setValue(releaseUrlText);
        releaseUrlBox.setResponder(v -> releaseUrlText = v);
        addFormWidget(releaseUrlBox);

        trustedKeysBox = new EditBox(this.font, fieldX, formY, fieldW, 18,
                Component.translatable("chiffon_updater.advanced.field.trusted_keys"));
        trustedKeysBox.setMaxLength(1024);
        trustedKeysBox.setValue(trustedKeysText);
        trustedKeysBox.setHint(Component.translatable("chiffon_updater.advanced.trusted_keys_hint"));
        trustedKeysBox.setResponder(v -> trustedKeysText = v);
        addFormWidget(trustedKeysBox);

        allowedHostsBox = new EditBox(this.font, fieldX, formY, fieldW, 18,
                Component.translatable("chiffon_updater.advanced.field.allowed_hosts"));
        allowedHostsBox.setMaxLength(512);
        allowedHostsBox.setValue(allowedHostsText);
        allowedHostsBox.setHint(Component.translatable("chiffon_updater.advanced.optional_hint"));
        allowedHostsBox.setResponder(v -> allowedHostsText = v);
        addFormWidget(allowedHostsBox);

        verifyUrlBox = new EditBox(this.font, fieldX, formY, fieldW, 18,
                Component.translatable("chiffon_updater.advanced.field.verify_url"));
        verifyUrlBox.setMaxLength(512);
        verifyUrlBox.setValue(verifyUrlText);
        verifyUrlBox.setHint(Component.translatable("chiffon_updater.advanced.optional_hint"));
        verifyUrlBox.setResponder(v -> verifyUrlText = v);
        addFormWidget(verifyUrlBox);

        verifyPubKeyBox = new EditBox(this.font, fieldX, formY, fieldW, 18,
                Component.translatable("chiffon_updater.advanced.field.verify_pub_key"));
        verifyPubKeyBox.setMaxLength(256);
        verifyPubKeyBox.setValue(verifyPubKeyText);
        verifyPubKeyBox.setHint(Component.translatable("chiffon_updater.advanced.optional_hint"));
        verifyPubKeyBox.setResponder(v -> verifyPubKeyText = v);
        addFormWidget(verifyPubKeyBox);

        verifyRequiredBtn = new FlatButton(
                fieldX, formY, toggleW, 18,
                toggleLabel(verifyRequired),
                btn -> {
                    verifyRequired = !verifyRequired;
                    btn.setMessage(toggleLabel(verifyRequired));
                }
        );
        addFormWidget(verifyRequiredBtn);

        // Footer actions: Restore Default (left), Close, Save (right) — all FlatButton
        int saveW = narrow ? 62 : 76;
        int backW = narrow ? 54 : 64;
        int restoreW = Math.min(narrow ? 124 : 136, Math.max(88, panelW - pad * 2 - saveW - backW - 12));

        restoreDefaultBtn = new FlatButton(
                panelX + pad, btnY, restoreW, 20,
                Component.translatable("chiffon_updater.button.restore_default_source"),
                btn -> restoreDefaultSource()
        );
        addRenderableWidget(restoreDefaultBtn);

        saveBtn = new FlatButton(
                panelX + panelW - pad - saveW, btnY, saveW, 20,
                Component.translatable("chiffon_updater.button.save"),
                btn -> onSaveClicked(),
                true
        );
        addRenderableWidget(saveBtn);

        backBtn = new FlatButton(
                panelX + panelW - pad - saveW - 6 - backW, btnY, backW, 20,
                Component.translatable("chiffon_updater.button.close"),
                btn -> onClose()
        );
        addRenderableWidget(backBtn);

        // 2nd confirmation modal buttons (centered)
        int dlgW = Math.min(340, Math.max(240, this.width - 36));
        int dlgH = 118;
        int dlgX = (this.width - dlgW) / 2;
        int dlgY = (this.height - dlgH) / 2;
        int cBtnY = dlgY + dlgH - 30;

        confirmApplyBtn = new FlatButton(
                dlgX + dlgW - 10 - 116, cBtnY, 116, 20,
                Component.translatable("chiffon_updater.button.confirm_source_switch"),
                btn -> commitConfirmedOverride(),
                true
        );
        addRenderableWidget(confirmApplyBtn);

        confirmCancelBtn = new FlatButton(
                dlgX + dlgW - 10 - 116 - 6 - 72, cBtnY, 72, 20,
                Component.translatable("chiffon_updater.button.cancel"),
                btn -> {
                    confirmingOverride = false;
                    pendingConfirmedOverride = null;
                    syncWidgetStates();
                }
        );
        addRenderableWidget(confirmCancelBtn);

        repositionFormWidgets();
        syncWidgetStates();
    }

    private void addFormWidget(AbstractWidget widget) {
        formWidgets.add(widget);
        addWidget(widget);
    }

    private void repositionFormWidgets() {
        int scrollPx = (int) Math.round(formScrollOffset);
        for (int i = 0; i < formWidgets.size(); i++) {
            AbstractWidget w = formWidgets.get(i);
            w.setY(formY + i * ROW_STEP - scrollPx);
        }
    }

    @Override
    public boolean mouseScrolled(double mouseX, double mouseY, double scrollXIn, double scrollYIn) {
        if (!confirmingOverride
                && mouseX >= formX && mouseX <= formX + formW
                && mouseY >= formY && mouseY <= formY + formH) {
            int maxScroll = Math.max(0, FORM_CONTENT_HEIGHT - formH);
            if (maxScroll > 0) {
                formScrollOffset = Math.max(0.0, Math.min(maxScroll, formScrollOffset - scrollYIn * ROW_STEP));
                repositionFormWidgets();
                syncWidgetStates();
                return true;
            }
        }
        return super.mouseScrolled(mouseX, mouseY, scrollXIn, scrollYIn);
    }

    @Override
    public boolean mouseClicked(double mouseX, double mouseY, int button) {
        if (!confirmingOverride) {
            boolean inViewport = mouseX >= formX && mouseX <= formX + formW
                    && mouseY >= formY && mouseY <= formY + formH;
            if (!inViewport) {
                // Prevent clipped or scrolled-out form controls from intercepting clicks outside the viewport
                for (AbstractWidget w : formWidgets) {
                    w.visible = false;
                }
                try {
                    return super.mouseClicked(mouseX, mouseY, button);
                } finally {
                    syncWidgetStates();
                }
            }
        }
        return super.mouseClicked(mouseX, mouseY, button);
    }

    @Override
    public void onClose() {
        if (confirmingOverride) {
            confirmingOverride = false;
            pendingConfirmedOverride = null;
            syncWidgetStates();
            return;
        }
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
        graphics.fill(0, 0, this.width, this.height, 0xC4000000);
        graphics.flush();

        boolean narrow = this.width <= 460 || this.height <= 260;

        graphics.fill(panelX, panelY, panelX + panelW, panelY + panelH, 0xEB0E0E10);
        graphics.renderOutline(panelX, panelY, panelW, panelH, 0x3DFFFFFF);

        // Title (1x bold red, zero left vertical bar)
        Component title = Component.translatable("chiffon_updater.screen.advanced_source.title")
                .withStyle(Style.EMPTY.withBold(true));
        graphics.drawString(this.font, title, panelX + pad, panelY + pad, COLOR_ERROR, true);

        // Prominent red/amber high-risk warning banner text
        Component warn = Component.translatable("chiffon_updater.advanced.danger_warning");
        List<FormattedCharSequence> warnLines = this.font.split(warn, panelW - pad * 2);
        int maxWarnLines = narrow ? 2 : 3;
        int wy = panelY + pad + 13;
        for (int i = 0; i < Math.min(maxWarnLines, warnLines.size()); i++) {
            graphics.drawString(this.font, warnLines.get(i), panelX + pad, wy + i * 10, COLOR_WARN, true);
        }

        graphics.fill(panelX + pad, dividerY, panelX + panelW - pad, dividerY + 1, 0x26FFFFFF);

        // Scrollable form viewport with enableScissor clipping both labels and controls
        int maxScroll = Math.max(0, FORM_CONTENT_HEIGHT - formH);
        if (formScrollOffset > maxScroll) {
            formScrollOffset = maxScroll;
            repositionFormWidgets();
            syncWidgetStates();
        }
        int scrollPx = (int) Math.round(formScrollOffset);
        boolean mouseInViewport = !confirmingOverride
                && mouseX >= formX && mouseX <= formX + formW
                && mouseY >= formY && mouseY <= formY + formH;
        int effMouseX = mouseInViewport ? mouseX : -1;
        int effMouseY = mouseInViewport ? mouseY : -1;

        graphics.enableScissor(formX, formY, formX + formW, formY + formH);
        for (int i = 0; i < FORM_ROW_COUNT; i++) {
            int rowY = formY + i * ROW_STEP - scrollPx;
            if (rowY + ROW_STEP < formY || rowY > formY + formH) {
                continue;
            }
            int color = (i == 0) ? COLOR_WHITE : COLOR_SECONDARY;
            String labelText = Component.translatable(ROW_LABEL_KEYS[i]).getString();
            graphics.drawString(
                    this.font,
                    this.font.plainSubstrByWidth(labelText, labelMaxW),
                    formX,
                    rowY + 5,
                    color,
                    true
            );
            if (!confirmingOverride && i < formWidgets.size()) {
                AbstractWidget w = formWidgets.get(i);
                if (w.visible) {
                    w.render(graphics, effMouseX, effMouseY, partialTick);
                }
            }
        }
        graphics.disableScissor();

        if (maxScroll > 0 && !confirmingOverride) {
            int trackX = formX + formW - 3;
            int trackH = Math.max(12, formH - 2);
            graphics.fill(trackX, formY + 1, trackX + 2, formY + 1 + trackH, 0x24FFFFFF);
            int thumbH = Math.max(14, (int) Math.round(trackH * ((double) formH / FORM_CONTENT_HEIGHT)));
            int thumbY = formY + 1 + (int) Math.round((trackH - thumbH) * (formScrollOffset / maxScroll));
            graphics.fill(trackX, thumbY, trackX + 2, thumbY + thumbH, 0x99FFFFFF);
        }

        // Dedicated status row strictly above footer buttons (zero collision with verifyRequiredBtn)
        if (statusMessage != null && !statusMessage.isBlank()) {
            graphics.drawString(
                    this.font,
                    this.font.plainSubstrByWidth(statusMessage, panelW - pad * 2),
                    panelX + pad,
                    statusBarY,
                    statusColor,
                    true
            );
        }

        graphics.flush();
        if (confirmingOverride) {
            renderConfirmationOverlay(graphics);
            graphics.flush();
        }

        super.render(graphics, mouseX, mouseY, partialTick);
    }

    private void renderConfirmationOverlay(GuiGraphics graphics) {
        graphics.fill(0, 0, this.width, this.height, 0xCC000000);
        int dlgW = Math.min(340, Math.max(240, this.width - 36));
        int dlgH = 118;
        int dlgX = (this.width - dlgW) / 2;
        int dlgY = (this.height - dlgH) / 2;
        int dlgPad = 10;

        graphics.fill(dlgX, dlgY, dlgX + dlgW, dlgY + dlgH, 0xF5121216);
        graphics.renderOutline(dlgX, dlgY, dlgW, dlgH, 0x70FF6B6B);

        Component title = Component.translatable("chiffon_updater.advanced.confirm_title")
                .withStyle(Style.EMPTY.withBold(true));
        graphics.drawString(this.font, title, dlgX + dlgPad, dlgY + dlgPad, COLOR_ERROR, true);

        Component body = Component.translatable("chiffon_updater.advanced.confirm_body");
        List<FormattedCharSequence> lines = this.font.split(body, dlgW - dlgPad * 2);
        int ly = dlgY + dlgPad + 16;
        for (int i = 0; i < Math.min(5, lines.size()); i++) {
            graphics.drawString(this.font, lines.get(i), dlgX + dlgPad, ly + i * 11, COLOR_WHITE, true);
        }
    }

    private void onSaveClicked() {
        if (!overrideEnabled) {
            // Disabling override requires no dangerous confirmation
            saveOverrideDirectly(SourceOverrideConfig.DISABLED,
                    Component.translatable("chiffon_updater.toast.default_source_restored").getString());
            return;
        }

        // Validate candidate custom source strictly BEFORE showing 2nd confirmation modal
        try {
            SourceOverrideConfig candidate = buildCandidateOverride("");
            String targetSourceId = EffectiveConfigResolver.computeSourceIdFromOverride(candidate, false);
            this.pendingConfirmedOverride = buildCandidateOverride(targetSourceId);
            this.confirmingOverride = true;
            this.statusMessage = null;
            syncWidgetStates();
        } catch (TrustedKeyFormatException e) {
            controller.logDiagnosticInfo("AdvancedSourceScreen trusted key parse error: " + e.getMessage());
            this.statusMessage = Component.translatable("chiffon_updater.advanced.error.invalid_trusted_keys").getString();
            this.statusColor = COLOR_ERROR;
        } catch (ConfigValidationException e) {
            controller.logDiagnosticInfo("AdvancedSourceScreen validation failed: " + e.getMessage());
            this.statusMessage = Component.translatable("chiffon_updater.advanced.error.invalid_config").getString();
            this.statusColor = COLOR_ERROR;
        } catch (IllegalArgumentException e) {
            controller.logDiagnosticInfo("AdvancedSourceScreen argument error: " + e.getMessage());
            this.statusMessage = Component.translatable("chiffon_updater.advanced.error.invalid_config").getString();
            this.statusColor = COLOR_ERROR;
        }
    }

    private void commitConfirmedOverride() {
        if (pendingConfirmedOverride == null) {
            return;
        }
        saveOverrideDirectly(
                pendingConfirmedOverride,
                Component.translatable("chiffon_updater.toast.custom_source_saved_restart").getString()
        );
        confirmingOverride = false;
        pendingConfirmedOverride = null;
        syncWidgetStates();
    }

    private void restoreDefaultSource() {
        loadFromPrefs(SourceOverrideConfig.DISABLED);
        if (releaseUrlBox != null) releaseUrlBox.setValue("");
        if (trustedKeysBox != null) trustedKeysBox.setValue("");
        if (allowedHostsBox != null) allowedHostsBox.setValue("");
        if (verifyUrlBox != null) verifyUrlBox.setValue("");
        if (verifyPubKeyBox != null) verifyPubKeyBox.setValue("");
        if (enabledToggleBtn != null) enabledToggleBtn.setMessage(toggleLabel(false));
        if (verifyRequiredBtn != null) verifyRequiredBtn.setMessage(toggleLabel(false));
        saveOverrideDirectly(SourceOverrideConfig.DISABLED,
                Component.translatable("chiffon_updater.toast.default_source_restored").getString());
        syncWidgetStates();
    }

    private void saveOverrideDirectly(SourceOverrideConfig overrideCfg, String successMsg) {
        try {
            UserPreferences latest = controller.loadCurrentUserPreferences();
            controller.saveUserPreferences(latest.withSourceOverride(overrideCfg));
            this.statusMessage = successMsg;
            this.statusColor = COLOR_OK;
        } catch (IOException e) {
            controller.logDiagnosticInfo("AdvancedSourceScreen failed to save user preferences: " + e.getMessage());
            this.statusMessage = Component.translatable("chiffon_updater.error.save_preferences_failed").getString();
            this.statusColor = COLOR_ERROR;
        }
    }

    private SourceOverrideConfig buildCandidateOverride(String confirmedSourceId) {
        List<SourceOverrideConfig.TrustedKeyEntry> parsedKeys = parseTrustedKeys(trustedKeysText);
        List<String> parsedHosts = parseCsvList(allowedHostsText);
        Boolean vr = (!verifyUrlText.isBlank() || !verifyPubKeyText.isBlank() || verifyRequired)
                ? verifyRequired
                : null;
        return new SourceOverrideConfig(
                true,
                releaseUrlText,
                parsedKeys,
                parsedHosts,
                verifyUrlText,
                verifyPubKeyText,
                vr,
                confirmedSourceId
        );
    }

    private void syncWidgetStates() {
        boolean baseVisible = !confirmingOverride;
        boolean fieldsEditable = baseVisible && overrideEnabled;

        for (AbstractWidget w : formWidgets) {
            boolean withinViewport = (w.getY() + w.getHeight() > formY) && (w.getY() < formY + formH);
            w.visible = baseVisible && withinViewport;
        }
        if (releaseUrlBox != null) {
            releaseUrlBox.setEditable(fieldsEditable && releaseUrlBox.visible);
        }
        if (trustedKeysBox != null) {
            trustedKeysBox.setEditable(fieldsEditable && trustedKeysBox.visible);
        }
        if (allowedHostsBox != null) {
            allowedHostsBox.setEditable(fieldsEditable && allowedHostsBox.visible);
        }
        if (verifyUrlBox != null) {
            verifyUrlBox.setEditable(fieldsEditable && verifyUrlBox.visible);
        }
        if (verifyPubKeyBox != null) {
            verifyPubKeyBox.setEditable(fieldsEditable && verifyPubKeyBox.visible);
        }
        if (verifyRequiredBtn != null) {
            verifyRequiredBtn.active = fieldsEditable && verifyRequiredBtn.visible;
        }
        if (restoreDefaultBtn != null) restoreDefaultBtn.visible = baseVisible;
        if (saveBtn != null) saveBtn.visible = baseVisible;
        if (backBtn != null) backBtn.visible = baseVisible;

        if (confirmApplyBtn != null) confirmApplyBtn.visible = confirmingOverride;
        if (confirmCancelBtn != null) confirmCancelBtn.visible = confirmingOverride;
    }

    private static Component toggleLabel(boolean on) {
        return Component.translatable(on
                ? "chiffon_updater.config.toggle_on"
                : "chiffon_updater.config.toggle_off");
    }

    private static String formatTrustedKeys(List<SourceOverrideConfig.TrustedKeyEntry> entries) {
        if (entries == null || entries.isEmpty()) {
            return "";
        }
        List<String> parts = new ArrayList<>(entries.size());
        for (SourceOverrideConfig.TrustedKeyEntry e : entries) {
            parts.add(e.keyId() + "=" + e.publicKeyBase64());
        }
        return String.join("; ", parts);
    }

    private static final class TrustedKeyFormatException extends IllegalArgumentException {
        TrustedKeyFormatException(String message) {
            super(message);
        }
    }

    private static List<SourceOverrideConfig.TrustedKeyEntry> parseTrustedKeys(String raw) {
        if (raw == null || raw.isBlank()) {
            return List.of();
        }
        List<SourceOverrideConfig.TrustedKeyEntry> result = new ArrayList<>();
        for (String item : raw.split("[;\\n]+")) {
            String trimmed = item.trim();
            if (trimmed.isEmpty()) {
                continue;
            }
            int eq = trimmed.indexOf('=');
            if (eq <= 0 || eq >= trimmed.length() - 1) {
                throw new TrustedKeyFormatException("Invalid trusted key entry format (expected key_id=Base64PublicKey)");
            }
            result.add(new SourceOverrideConfig.TrustedKeyEntry(
                    trimmed.substring(0, eq).trim(),
                    trimmed.substring(eq + 1).trim()
            ));
        }
        return result;
    }

    private static List<String> parseCsvList(String raw) {
        if (raw == null || raw.isBlank()) {
            return List.of();
        }
        List<String> out = new ArrayList<>();
        for (String s : raw.split("[,;\\s]+")) {
            if (!s.isBlank()) {
                out.add(s.trim());
            }
        }
        return out;
    }
}
