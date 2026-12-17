package dev.chiffonupdater.mod.client.ui;

import dev.chiffonupdater.mod.client.ui.compat.MinecraftScreenCompat;
import dev.chiffonupdater.client.runtime.UpdateSessionController;
import dev.chiffonupdater.client.ui.UiFlowHelpers;
import dev.chiffonupdater.core.config.UserPreferences;
import dev.chiffonupdater.core.download.DiskSpaceChecker;
import dev.chiffonupdater.core.manifest.OptionalGroupSpec;
import dev.chiffonupdater.core.options.OptionalGroupResolver;
import dev.chiffonupdater.mod.client.ui.bg.BackgroundRenderer;
import dev.chiffonupdater.mod.client.ui.compat.ChiffonBaseScreen;
import dev.chiffonupdater.mod.client.ui.compat.UiCanvasAdapter;
import dev.chiffonupdater.mod.client.ui.compat.UiKeyEvent;
import dev.chiffonupdater.mod.client.ui.compat.UiPointerEvent;
import net.minecraft.client.Minecraft;
import net.minecraft.client.gui.screens.Screen;
import net.minecraft.client.gui.screens.TitleScreen;
import net.minecraft.network.chat.Component;
import net.minecraft.network.chat.Style;
import com.mojang.blaze3d.platform.InputConstants;

import java.util.function.BooleanSupplier;

import java.io.IOException;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;

/**
 * Single-layer centered Optional Component Groups selection screen ({@code Dist.CLIENT}, Stage 11).
 *
 * <p>Supports two modes:
 * <ul>
 *   <li>{@link Mode#STARTUP_GATE}: shown before file downloads when {@code release.json} declares new/undecided
 *       optional groups; ESC disabled; provides Quit Game escape hatch on the left and primary
 *       "Confirm &amp; Start Download" (also triggered by Enter key for fast default pass-through) on the right.</li>
 *   <li>{@link Mode#CONFIG_MANAGE}: opened from {@link ChiffonConfigScreen} or TitleScreen; allows toggling groups
 *       at any time with "Save" (takes effect next launch) or "Sync Changes Now" (immediate incremental sync).</li>
 * </ul>
 *
 * <p>Visual style strictly follows native MC flat aesthetics: zero rounded corners, zero left vertical accent bars,
 * uniform 1x font, dark flat rectangular {@link FlatButton}s with 1px white hover borders, scissored list viewport
 * with synchronized click clipping, compatible with {@code 640x360} and {@code 427x240}.
 */
public final class OptionalGroupsScreen extends ChiffonBaseScreen {
    public enum Mode {
        STARTUP_GATE,
        CONFIG_MANAGE
    }

    private static final int COLOR_WHITE = 0xFFFFFFFF;
    private static final int COLOR_SECONDARY = 0xFFB8B8B8;
    private static final int COLOR_MUTED = 0xFF808080;
    private static final int COLOR_WARN = 0xFFFFBA42;
    private static final int COLOR_OK = 0xFF7CE38B;
    private static final int COLOR_NEW_TAG = 0xFF7CE38B;
    private static final int ROW_HEIGHT = 34;

    private final Screen parentScreen;
    private final TitleScreen returnTitleScreen;
    private final UpdateSessionController controller;
    private final BackgroundRenderer backgroundRenderer;
    private final Mode mode;
    private final List<OptionalGroupSpec> specs;
    private final List<OptionalGroupResolver.GroupSummary> summaries;
    private final Set<String> newlyAddedIds;
    private final Set<String> workingSelection;
    private final List<FlatButton> rowToggleButtons = new ArrayList<>();

    private int scrollOffsetRows = 0;
    private int visibleRows = 4;
    private int panelX;
    private int panelY;
    private int panelW;
    private int panelH;
    private int listX;
    private int listY;
    private int listW;
    private int listH;

    private String statusBanner;
    private int statusBannerColor = COLOR_WARN;
    private long statusBannerExpireMs;

    private OptionalGroupsScreen(
            Screen parentScreen,
            TitleScreen returnTitleScreen,
            UpdateSessionController controller,
            BackgroundRenderer backgroundRenderer,
            Mode mode
    ) {
        super(Component.translatable("chiffon_updater.screen.optional_groups.title"));
        this.parentScreen = parentScreen;
        this.returnTitleScreen = returnTitleScreen;
        this.controller = controller;
        this.backgroundRenderer = backgroundRenderer;
        this.mode = mode;
        this.specs = controller.availableOptionalGroups();
        this.summaries = controller.optionalGroupSummaries();
        this.newlyAddedIds = mode == Mode.STARTUP_GATE ? controller.undecidedOptionalGroupIds() : Set.of();

        UserPreferences prefs = controller.loadCurrentUserPreferences();
        Map<String, Boolean> initial = OptionalGroupResolver.resolveInitialSelections(this.specs, prefs.optionalGroupSelections());
        Set<String> initialEnabled = new LinkedHashSet<>();
        for (Map.Entry<String, Boolean> entry : initial.entrySet()) {
            if (Boolean.TRUE.equals(entry.getValue())) {
                initialEnabled.add(entry.getKey());
            }
        }
        this.workingSelection = new LinkedHashSet<>(
                OptionalGroupResolver.normalizeSelection(initialEnabled, this.specs)
        );
    }

    public static OptionalGroupsScreen forStartupGate(
            Screen loadingScreen,
            TitleScreen titleScreen,
            UpdateSessionController controller,
            BackgroundRenderer backgroundRenderer
    ) {
        return new OptionalGroupsScreen(loadingScreen, titleScreen, controller, backgroundRenderer, Mode.STARTUP_GATE);
    }

    public static OptionalGroupsScreen forConfigManage(
            Screen parentScreen,
            TitleScreen returnTitleScreen,
            UpdateSessionController controller
    ) {
        return new OptionalGroupsScreen(parentScreen, returnTitleScreen, controller, null, Mode.CONFIG_MANAGE);
    }

    @Override
    public boolean shouldCloseOnEsc() {
        return mode == Mode.CONFIG_MANAGE;
    }

    @Override
    protected void init() {
        super.init();
        clearWidgets();
        rowToggleButtons.clear();

        boolean narrow = this.width <= 460 || this.height <= 260;
        int pad = narrow ? 8 : 12;
        panelW = Math.min(460, Math.max(260, this.width - 24));
        panelH = Math.min(286, Math.max(176, this.height - 20));
        panelX = (this.width - panelW) / 2;
        panelY = (this.height - panelH) / 2;

        listX = panelX + pad;
        listY = panelY + pad + 26;
        listW = panelW - pad * 2;
        listH = Math.max(ROW_HEIGHT, panelH - pad * 2 - 58);
        visibleRows = Math.max(1, listH / ROW_HEIGHT);

        int maxScroll = Math.max(0, specs.size() - visibleRows);
        if (scrollOffsetRows > maxScroll) {
            scrollOffsetRows = maxScroll;
        }

        int toggleW = narrow ? 56 : 64;
        int scrollbarReserve = maxScroll > 0 ? 6 : 0;
        for (int i = 0; i < Math.min(visibleRows, specs.size() - scrollOffsetRows); i++) {
            int idx = scrollOffsetRows + i;
            OptionalGroupSpec spec = specs.get(idx);
            int rowY = listY + i * ROW_HEIGHT;
            boolean enabled = workingSelection.contains(spec.id());
            FlatButton toggleBtn = new FlatButton(
                    listX + listW - scrollbarReserve - toggleW,
                    rowY + 6,
                    toggleW,
                    20,
                    toggleLabel(enabled),
                    b -> onToggleGroup(spec.id()),
                    enabled
            );
            // Registered with addWidget so row toggle buttons are clipped inside enableScissor in render() (P1-6d)
            rowToggleButtons.add(toggleBtn);
            addWidget(toggleBtn);
        }

        int btnY = panelY + panelH - pad - 20;
        if (mode == Mode.STARTUP_GATE) {
            int gap = 8;
            int availW = panelW - pad * 2;
            int quitW = Math.min(narrow ? 78 : 96, (availW - gap) / 3);
            int confirmW = Math.min(168, availW - gap - quitW);

            addRenderableWidget(new FlatButton(
                    panelX + pad,
                    btnY,
                    quitW,
                    20,
                    Component.translatable("chiffon_updater.button.quit"),
                    btn -> {
                        if (backgroundRenderer != null) {
                            backgroundRenderer.close();
                        }
                        controller.cancelOptionalGroupsGateAndExit();
                    },
                    false
            ));

            addRenderableWidget(new FlatButton(
                    panelX + panelW - pad - confirmW,
                    btnY,
                    confirmW,
                    20,
                    Component.translatable("chiffon_updater.optional_groups.button.confirm_start"),
                    btn -> confirmGateAndContinue(),
                    true
            ));
        } else {
            int gap = 4;
            int syncW = narrow ? 88 : 108;
            int saveW = narrow ? 56 : 68;
            int closeW = narrow ? 48 : 60;
            int rightEdge = panelX + panelW - pad;

            boolean managedByLauncher = controller.isManagedByLauncher();
            FlatButton syncBtn = new FlatButton(
                    rightEdge - syncW,
                    btnY,
                    syncW,
                    20,
                    Component.translatable(managedByLauncher
                            ? "chiffon_updater.optional_groups.button.sync_in_launcher"
                            : "chiffon_updater.optional_groups.button.sync_now"),
                    btn -> applyAndSyncNow(),
                    !managedByLauncher
            );
            syncBtn.active = !managedByLauncher;
            addRenderableWidget(syncBtn);
            addRenderableWidget(new FlatButton(
                    rightEdge - syncW - gap - saveW,
                    btnY,
                    saveW,
                    20,
                    Component.translatable("chiffon_updater.button.save"),
                    btn -> saveOnlyAndNotify(),
                    false
            ));
            addRenderableWidget(new FlatButton(
                    panelX + pad,
                    btnY,
                    closeW,
                    20,
                    Component.translatable("chiffon_updater.button.close"),
                    btn -> onClose(),
                    false
            ));
        }
    }

    @Override
    public void onClose() {
        if (mode == Mode.CONFIG_MANAGE) {
            MinecraftScreenCompat.setScreen(parentScreen);
        }
    }

    @Override
    protected boolean onKeyPressed(UiKeyEvent event) {
        // P2-2: One-key Enter pass-through on recommended defaults in startup gate
        if (mode == Mode.STARTUP_GATE
                && (event.keyCode() == InputConstants.KEY_RETURN || event.keyCode() == InputConstants.KEY_NUMPADENTER)) {
            confirmGateAndContinue();
            return true;
        }
        return false;
    }

    @Override
    protected boolean dispatchWidgetPointerDown(UiPointerEvent event, BooleanSupplier superDispatch) {
        boolean inListViewport = event.x() >= listX && event.x() <= listX + listW
                && event.y() >= listY && event.y() <= listY + listH;
        if (!inListViewport && !rowToggleButtons.isEmpty()) {
            // Restrict row button hit-testing strictly to the scissored list viewport (P1-6d)
            for (FlatButton btn : rowToggleButtons) {
                btn.visible = false;
            }
            try {
                return superDispatch.getAsBoolean();
            } finally {
                for (FlatButton btn : rowToggleButtons) {
                    btn.visible = true;
                }
            }
        }
        return superDispatch.getAsBoolean();
    }

    @Override
    protected boolean onPointerScroll(double mouseX, double mouseY, double scrollX, double scrollY) {
        int maxScroll = Math.max(0, specs.size() - visibleRows);
        if (maxScroll > 0 && mouseX >= listX && mouseX <= listX + listW
                && mouseY >= listY && mouseY <= listY + listH) {
            int next = Math.max(0, Math.min(maxScroll, scrollOffsetRows - (scrollY > 0 ? 1 : -1)));
            if (next != scrollOffsetRows) {
                scrollOffsetRows = next;
                init();
                return true;
            }
        }
        return false;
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

        boolean narrow = this.width <= 460 || this.height <= 260;
        int pad = narrow ? 8 : 12;

        // Single-layer centered dark flat panel (zero rounded corners, zero left vertical accent bar)
        canvas.fill(panelX, panelY, panelX + panelW, panelY + panelH, 0xF5101014);
        canvas.outline(panelX, panelY, panelW, panelH, 0x45FFFFFF);

        Component titleComp = Component.translatable(mode == Mode.STARTUP_GATE
                        ? "chiffon_updater.optional_groups.gate.title"
                        : "chiffon_updater.screen.optional_groups.title")
                .withStyle(Style.EMPTY.withBold(true));
        canvas.drawString(titleComp, panelX + pad, panelY + pad, COLOR_WHITE, true);

        // Lightweight guidance step hint on title bar right in startup gate (P2-2)
        if (mode == Mode.STARTUP_GATE) {
            String hintKey = controller.startupGateHintKey(UpdateSessionController.GateStatus.OPTIONAL_GROUPS_PROMPT);
            if (hintKey != null) {
                String hintText = Component.translatable(hintKey).getString();
                int availHintW = (panelW - pad * 2) - canvas.textWidth(titleComp) - 10;
                if (availHintW >= 40) {
                    String clippedHint = canvas.trimToWidth(hintText, availHintW);
                    int hw = canvas.textWidth(clippedHint);
                    canvas.drawString(clippedHint, panelX + panelW - pad - hw, panelY + pad, COLOR_MUTED, true);
                }
            }
        }

        boolean managedByLauncher = controller.isManagedByLauncher();
        Component subComp = Component.translatable(managedByLauncher
                ? "chiffon_updater.launcher_managed.banner"
                : (mode == Mode.STARTUP_GATE
                        ? "chiffon_updater.optional_groups.gate.subtitle"
                        : "chiffon_updater.screen.optional_groups.subtitle"));
        canvas.drawString(canvas.trimToWidth(subComp.getString(), panelW - pad * 2),
                panelX + pad, panelY + pad + 12, managedByLauncher ? COLOR_WARN : COLOR_SECONDARY, true);

        int dividerY = panelY + pad + 23;
        canvas.fill(panelX + 1, dividerY, panelX + panelW - 1, dividerY + 1, 0x24FFFFFF);

        String locale = UpdaterLoadingScreen.currentLocaleCode();
        int maxScroll = Math.max(0, specs.size() - visibleRows);
        int toggleW = narrow ? 56 : 64;
        int scrollbarReserve = maxScroll > 0 ? 6 : 0;
        String unknownSizeLabel = Component.translatable("chiffon_updater.optional_groups.size_unknown").getString();

        boolean mouseInList = mouseX >= listX && mouseX <= listX + listW
                && mouseY >= listY && mouseY <= listY + listH;
        int effMouseX = mouseInList ? mouseX : -1;
        int effMouseY = mouseInList ? mouseY : -1;

        canvas.enableScissor(listX, listY, listX + listW, listY + listH);
        if (specs.isEmpty()) {
            canvas.drawCenteredString(
                    Component.translatable("chiffon_updater.optional_groups.empty"),
                    this.width / 2,
                    listY + 20,
                    COLOR_MUTED
            );
        } else {
            int maxTextW = Math.max(80, listW - toggleW - scrollbarReserve - 10);
            int countVisible = Math.min(visibleRows, specs.size() - scrollOffsetRows);
            for (int i = 0; i < countVisible; i++) {
                int idx = scrollOffsetRows + i;
                OptionalGroupSpec spec = specs.get(idx);
                OptionalGroupResolver.GroupSummary summary = idx < summaries.size() ? summaries.get(idx) : null;
                int rowY = listY + i * ROW_HEIGHT;

                String nameStr = spec.nameFor(locale);
                String sizeSuffix = formatSizeSuffix(spec, summary, unknownSizeLabel);
                String newPrefix = newlyAddedIds.contains(spec.id())
                        ? "[" + Component.translatable("chiffon_updater.optional_groups.new_badge").getString() + "] "
                        : "";
                int nameX = listX;
                if (!newPrefix.isEmpty()) {
                    canvas.drawString(newPrefix, nameX, rowY + 4, COLOR_NEW_TAG, true);
                    int badgeW = canvas.textWidth(newPrefix);
                    nameX += badgeW;
                    canvas.drawString(canvas.trimToWidth(nameStr + sizeSuffix, Math.max(24, maxTextW - badgeW)),
                            nameX, rowY + 4, COLOR_WHITE, true);
                } else {
                    canvas.drawString(canvas.trimToWidth(nameStr + sizeSuffix, maxTextW),
                            nameX, rowY + 4, COLOR_WHITE, true);
                }

                String secondLine = buildSecondLine(spec, locale);
                if (!secondLine.isEmpty()) {
                    canvas.drawString(canvas.trimToWidth(secondLine, maxTextW),
                            listX, rowY + 17, COLOR_MUTED, true);
                }

                if (i < rowToggleButtons.size()) {
                    canvas.renderWidget(rowToggleButtons.get(i), effMouseX, effMouseY, partialTick);
                }

                if (i + 1 < countVisible) {
                    canvas.fill(listX, rowY + ROW_HEIGHT - 2, listX + listW - scrollbarReserve, rowY + ROW_HEIGHT - 1, 0x18FFFFFF);
                }
            }

            // Crisp 2px flat scrollbar indicator when list overflows
            if (maxScroll > 0) {
                int trackX = listX + listW - 3;
                int trackH = Math.max(12, listH - 4);
                canvas.fill(trackX, listY + 2, trackX + 2, listY + 2 + trackH, 0x24FFFFFF);
                int thumbH = Math.max(14, (int) Math.round(trackH * ((double) visibleRows / specs.size())));
                int thumbY = listY + 2 + (int) Math.round((trackH - thumbH) * ((double) scrollOffsetRows / maxScroll));
                canvas.fill(trackX, thumbY, trackX + 2, thumbY + thumbH, 0x99FFFFFF);
            }
        }
        canvas.disableScissor();

        // Bottom divider above action bar
        int footerDividerY = panelY + panelH - pad - 25;
        canvas.fill(panelX + 1, footerDividerY, panelX + panelW - 1, footerDividerY + 1, 0x20FFFFFF);

        canvas.flush();
    }

    @Override
    protected void renderScreenOverlay(UiCanvasAdapter canvas, int mouseX, int mouseY, float partialTick) {
        if (statusBanner != null && System.currentTimeMillis() < statusBannerExpireMs) {
            int maxToastW = Math.max(120, this.width - 20);
            String clipped = canvas.trimToWidth(statusBanner, maxToastW - 16);
            int bw = canvas.textWidth(clipped) + 16;
            int bx = (this.width - bw) / 2;
            int by = 10;
            canvas.fill(bx, by, bx + bw, by + 18, 0xEE101014);
            canvas.outline(bx, by, bw, 18, 0x45FFFFFF);
            canvas.drawCenteredString(clipped, this.width / 2, by + 5, statusBannerColor);
        }
    }

    private void onToggleGroup(String groupId) {
        boolean currentlyEnabled = workingSelection.contains(groupId);
        try {
            OptionalGroupResolver.SelectionChange change = currentlyEnabled
                    ? OptionalGroupResolver.disableGroup(groupId, workingSelection, specs)
                    : OptionalGroupResolver.enableGroup(groupId, workingSelection, specs);
            workingSelection.clear();
            workingSelection.addAll(change.enabledGroups());

            List<String> notes = new ArrayList<>();
            if (!change.autoEnabledDependencies().isEmpty()) {
                notes.add(Component.translatable(
                        "chiffon_updater.optional_groups.auto_enabled",
                        String.join(", ", change.autoEnabledDependencies())
                ).getString());
            }
            if (!change.autoDisabledConflicts().isEmpty()) {
                notes.add(Component.translatable(
                        "chiffon_updater.optional_groups.auto_disabled_conflict",
                        String.join(", ", change.autoDisabledConflicts())
                ).getString());
            }
            if (!change.autoDisabledDependents().isEmpty()) {
                notes.add(Component.translatable(
                        "chiffon_updater.optional_groups.auto_disabled_dependent",
                        String.join(", ", change.autoDisabledDependents())
                ).getString());
            }
            if (!notes.isEmpty()) {
                showBanner(String.join(" | ", notes), COLOR_WARN);
            }
            init();
        } catch (IllegalStateException ex) {
            controller.logDiagnosticInfo("Optional group toggle conflict for '" + groupId + "': " + ex.getMessage());
            showBanner(Component.translatable("chiffon_updater.optional_groups.error.constraint_conflict").getString(), COLOR_WARN);
        }
    }

    private Map<String, Boolean> buildSelectionMap() {
        Map<String, Boolean> map = new LinkedHashMap<>();
        for (OptionalGroupSpec spec : specs) {
            map.put(spec.id(), workingSelection.contains(spec.id()));
        }
        return map;
    }

    private void confirmGateAndContinue() {
        controller.confirmOptionalGroupsGate(buildSelectionMap());
        MinecraftScreenCompat.setScreen(parentScreen);
    }

    private void saveOnlyAndNotify() {
        try {
            controller.saveOptionalGroupSelections(buildSelectionMap());
            String msgKey = controller.isManagedByLauncher()
                    ? "chiffon_updater.optional_groups.saved_launcher_managed"
                    : "chiffon_updater.optional_groups.saved_next_launch";
            showBanner(Component.translatable(msgKey).getString(),
                    controller.isManagedByLauncher() ? COLOR_WARN : COLOR_OK);
        } catch (IOException e) {
            controller.logDiagnosticInfo("Failed to save optional group selections: " + e.getMessage());
            showBanner(Component.translatable("chiffon_updater.error.save_preferences_failed").getString(), 0xFFFF6B6B);
        }
    }

    private void applyAndSyncNow() {
        if (controller.isManagedByLauncher()) {
            saveOnlyAndNotify();
            return;
        }
        try {
            controller.applyOptionalGroupSelectionsAndSync(buildSelectionMap());
            TitleScreen title = returnTitleScreen != null
                    ? returnTitleScreen
                    : (parentScreen instanceof TitleScreen ts ? ts : new TitleScreen());
            MinecraftScreenCompat.setScreen(new UpdaterLoadingScreen(controller, title));
        } catch (IOException e) {
            controller.logDiagnosticInfo("Failed to save & sync optional groups: " + e.getMessage());
            showBanner(Component.translatable("chiffon_updater.error.save_preferences_failed").getString(), 0xFFFF6B6B);
        }
    }

    private void showBanner(String message, int color) {
        this.statusBanner = message;
        this.statusBannerColor = color;
        this.statusBannerExpireMs = System.currentTimeMillis() + 3600L;
    }

    private Component toggleLabel(boolean enabled) {
        return Component.translatable(enabled
                ? "chiffon_updater.optional_groups.enabled"
                : "chiffon_updater.optional_groups.disabled");
    }

    /**
     * Formats the optional group size/count suffix, displaying a localized "Size unknown" label
     * whenever {@code total_bytes < 0} (e.g. a {@code .pw.toml} entry lacks {@code [download].size}, P2-3).
     */
    public static String formatSizeSuffix(
            OptionalGroupSpec spec,
            OptionalGroupResolver.GroupSummary summary,
            String unknownSizeLabel
    ) {
        return UiFlowHelpers.formatOptionalGroupSizeSuffix(spec, summary, unknownSizeLabel);
    }

    private static String buildSecondLine(OptionalGroupSpec spec, String locale) {
        String desc = spec.descriptionFor(locale);
        String constraints = buildConstraintMeta(spec);
        if (!desc.isBlank() && !constraints.isEmpty()) {
            return desc + " · " + constraints;
        }
        if (!desc.isBlank()) {
            return desc;
        }
        return constraints;
    }

    private static String buildConstraintMeta(OptionalGroupSpec spec) {
        List<String> parts = new ArrayList<>();
        if (!spec.requires().isEmpty()) {
            parts.add(Component.translatable(
                    "chiffon_updater.optional_groups.requires",
                    String.join(", ", spec.requires())
            ).getString());
        }
        if (!spec.conflicts().isEmpty()) {
            parts.add(Component.translatable(
                    "chiffon_updater.optional_groups.conflicts",
                    String.join(", ", spec.conflicts())
            ).getString());
        }
        return String.join(" · ", parts);
    }
}
