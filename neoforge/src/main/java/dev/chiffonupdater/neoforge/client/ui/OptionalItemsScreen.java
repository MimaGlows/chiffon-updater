package dev.chiffonupdater.neoforge.client.ui;

import dev.chiffonupdater.core.config.UserPreferences;
import dev.chiffonupdater.core.download.DiskSpaceChecker;
import dev.chiffonupdater.core.manifest.OptionalCategory;
import dev.chiffonupdater.core.manifest.OptionalCategorySpec;
import dev.chiffonupdater.core.manifest.OptionalGroupSpec;
import dev.chiffonupdater.core.manifest.OptionalItemSpec;
import dev.chiffonupdater.core.options.OptionalItemInstallStatusChecker;
import dev.chiffonupdater.core.options.OptionalItemResolver;
import dev.chiffonupdater.neoforge.client.runtime.UpdateSessionController;
import dev.chiffonupdater.neoforge.client.ui.bg.BackgroundRenderer;
import net.minecraft.client.Minecraft;
import net.minecraft.client.gui.GuiGraphics;
import net.minecraft.client.gui.screens.Screen;
import net.minecraft.client.gui.screens.TitleScreen;
import net.minecraft.network.chat.Component;
import net.minecraft.network.chat.Style;
import org.lwjgl.glfw.GLFW;

import java.io.IOException;
import java.util.ArrayList;
import java.util.EnumMap;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;

/**
 * Folder-level optional content selection screen (v0.2.1 UX-OPT-001):
 * <ul>
 *   <li>Groups optional items under fixed collapsible folders (Shader Packs / Resource Packs / Mods / Saves,
 *       plus Other only when legacy items fall back to it)</li>
 *   <li>Per-folder [All / None] toggles and per-item independent checkboxes</li>
 *   <li>Client-local {@code Installed / Not Installed} badges computed asynchronously without hitching render thread</li>
 *   <li>Non-destructive save uncheck secondary confirmation preferring "Uncheck &amp; Keep Local Save"</li>
 * </ul>
 */
public final class OptionalItemsScreen extends Screen {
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
    private static final int COLOR_NOT_INSTALLED = 0xFF9AA4B2;
    private static final int ROW_HEIGHT = 24;

    private record DisplayRow(
            boolean isFolderHeader,
            OptionalCategory category,
            OptionalItemSpec item,
            int categoryItemCount,
            long categoryKnownBytes,
            boolean categoryHasUnknownBytes
    ) {
    }

    private final Screen parentScreen;
    private final TitleScreen returnTitleScreen;
    private final UpdateSessionController controller;
    private final BackgroundRenderer backgroundRenderer;
    private final Mode mode;
    private final List<OptionalItemSpec> allItems;
    private final List<OptionalGroupSpec> legacyGroups;
    private final Set<String> newlyDiscoveredIds;
    private final Set<String> workingSelection;
    private final EnumMap<OptionalCategory, OptionalCategorySpec> categorySpecs = new EnumMap<>(OptionalCategory.class);
    private final EnumMap<OptionalCategory, Boolean> collapsedFolders = new EnumMap<>(OptionalCategory.class);
    private final Map<String, OptionalItemInstallStatusChecker.ItemInstallState> localInstallStates = new ConcurrentHashMap<>();

    private final List<DisplayRow> displayRows = new ArrayList<>();
    private final List<FlatButton> listRowButtons = new ArrayList<>();

    private int scrollOffsetRows = 0;
    private int visibleRows = 6;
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

    // Non-destructive secondary confirmation modal when unchecking a locally installed SAVES item
    private OptionalItemSpec pendingSaveUncheckItem;
    private String pendingSaveInstalledFolder;
    private FlatButton saveKeepButton;
    private FlatButton saveDeleteButton;
    private FlatButton saveCancelButton;

    private OptionalItemsScreen(
            Screen parentScreen,
            TitleScreen returnTitleScreen,
            UpdateSessionController controller,
            BackgroundRenderer backgroundRenderer,
            Mode mode
    ) {
        super(Component.translatable("chiffon_updater.optional_items.title"));
        this.parentScreen = parentScreen;
        this.returnTitleScreen = returnTitleScreen;
        this.controller = controller;
        this.backgroundRenderer = backgroundRenderer;
        this.mode = mode;
        this.allItems = controller.availableOptionalItems();
        this.legacyGroups = controller.availableOptionalGroups();
        this.newlyDiscoveredIds = mode == Mode.STARTUP_GATE ? controller.undecidedOptionalItemIds() : Set.of();

        UserPreferences prefs = controller.loadCurrentUserPreferences();
        Set<String> enabled = OptionalItemResolver.resolveEnabledItemIds(
                this.allItems,
                this.legacyGroups,
                prefs.optionalItemSelections(),
                prefs.optionalGroupSelections(),
                Optional.empty()
        );
        this.workingSelection = new LinkedHashSet<>(enabled);

        for (OptionalCategory cat : OptionalCategory.values()) {
            collapsedFolders.put(cat, Boolean.FALSE);
        }
        for (OptionalCategorySpec spec : controller.availableOptionalCategories()) {
            if (spec != null && spec.id() != null) {
                categorySpecs.put(spec.id(), spec);
            }
        }

        // Kick off background client-local installation status computation
        refreshLocalInstallStatesAsync();
    }

    public static OptionalItemsScreen forStartupGate(
            Screen loadingScreen,
            TitleScreen titleScreen,
            UpdateSessionController controller,
            BackgroundRenderer backgroundRenderer
    ) {
        return new OptionalItemsScreen(loadingScreen, titleScreen, controller, backgroundRenderer, Mode.STARTUP_GATE);
    }

    public static OptionalItemsScreen forConfigManage(
            Screen parentScreen,
            TitleScreen returnTitleScreen,
            UpdateSessionController controller
    ) {
        return new OptionalItemsScreen(parentScreen, returnTitleScreen, controller, null, Mode.CONFIG_MANAGE);
    }

    private void refreshLocalInstallStatesAsync() {
        Thread t = new Thread(() -> {
            Map<String, OptionalItemInstallStatusChecker.ItemInstallState> computed =
                    controller.computeOptionalItemInstallStates();
            localInstallStates.clear();
            localInstallStates.putAll(computed);
        }, "chiffon-optional-install-check");
        t.setDaemon(true);
        t.start();
    }

    private void rebuildDisplayRows() {
        displayRows.clear();
        Map<OptionalCategory, List<OptionalItemSpec>> grouped = new EnumMap<>(OptionalCategory.class);
        for (OptionalCategory c : OptionalCategory.values()) {
            grouped.put(c, new ArrayList<>());
        }
        for (OptionalItemSpec item : allItems) {
            grouped.get(item.category()).add(item);
        }

        List<OptionalCategory> order = new ArrayList<>(OptionalCategory.STANDARD_FOLDERS);
        if (!grouped.get(OptionalCategory.OTHER).isEmpty()) {
            order.add(OptionalCategory.OTHER);
        }

        for (OptionalCategory cat : order) {
            List<OptionalItemSpec> items = grouped.get(cat);
            if (items.isEmpty()) {
                continue;
            }
            long knownBytes = 0L;
            boolean hasUnknown = false;
            for (OptionalItemSpec it : items) {
                if (it.sizeBytes() >= 0L) {
                    knownBytes += it.sizeBytes();
                } else {
                    hasUnknown = true;
                }
            }
            displayRows.add(new DisplayRow(true, cat, null, items.size(), knownBytes, hasUnknown));
            if (!Boolean.TRUE.equals(collapsedFolders.get(cat))) {
                for (OptionalItemSpec it : items) {
                    displayRows.add(new DisplayRow(false, cat, it, 0, 0L, false));
                }
            }
        }
    }

    @Override
    protected void init() {
        clearWidgets();
        listRowButtons.clear();
        rebuildDisplayRows();

        boolean compact = this.width <= 460 || this.height <= 260;
        panelW = Math.min(480, Math.max(270, this.width - 24));
        panelH = Math.min(300, Math.max(180, this.height - 20));
        panelX = (this.width - panelW) / 2;
        panelY = (this.height - panelH) / 2;

        int pad = compact ? 8 : 12;
        int headerH = compact ? 34 : 38;
        int footerH = 30;
        listX = panelX + pad;
        listY = panelY + headerH;
        listW = panelW - pad * 2;
        listH = Math.max(ROW_HEIGHT, panelH - headerH - footerH - 8);
        visibleRows = Math.max(1, listH / ROW_HEIGHT);
        clampScroll();

        int maxVisible = Math.min(displayRows.size(), scrollOffsetRows + visibleRows);
        for (int i = scrollOffsetRows; i < maxVisible; i++) {
            DisplayRow row = displayRows.get(i);
            int rowY = listY + (i - scrollOffsetRows) * ROW_HEIGHT;

            if (row.isFolderHeader()) {
                OptionalCategory cat = row.category();
                int btnH = 16;
                int btnY = rowY + (ROW_HEIGHT - btnH) / 2;
                int noneW = compact ? 38 : 44;
                int allW = compact ? 36 : 42;
                int noneX = listX + listW - noneW - 4;
                int allX = noneX - allW - 4;

                FlatButton collapseBtn = new FlatButton(
                        listX + 2,
                        btnY,
                        Math.max(80, allX - listX - 8),
                        btnH,
                        Component.literal(""),
                        b -> {
                            if (pendingSaveUncheckItem != null) return;
                            collapsedFolders.put(cat, !Boolean.TRUE.equals(collapsedFolders.get(cat)));
                            init();
                        },
                        false
                );
                FlatButton allBtn = new FlatButton(
                        allX,
                        btnY,
                        allW,
                        btnH,
                        Component.translatable("chiffon_updater.optional_items.select_all"),
                        b -> {
                            if (pendingSaveUncheckItem != null) return;
                            onToggleCategory(cat, true);
                        },
                        false
                );
                FlatButton noneBtn = new FlatButton(
                        noneX,
                        btnY,
                        noneW,
                        btnH,
                        Component.translatable("chiffon_updater.optional_items.select_none"),
                        b -> {
                            if (pendingSaveUncheckItem != null) return;
                            onToggleCategory(cat, false);
                        },
                        false
                );
                listRowButtons.add(collapseBtn);
                listRowButtons.add(allBtn);
                listRowButtons.add(noneBtn);
                addWidget(collapseBtn);
                addWidget(allBtn);
                addWidget(noneBtn);
            } else {
                OptionalItemSpec item = row.item();
                boolean checked = workingSelection.contains(item.id());
                int chkW = 24;
                int chkH = 16;
                int chkY = rowY + (ROW_HEIGHT - chkH) / 2;
                FlatButton chkBtn = new FlatButton(
                        listX + 12,
                        chkY,
                        chkW,
                        chkH,
                        Component.literal(checked ? "[x]" : "[ ]"),
                        b -> {
                            if (pendingSaveUncheckItem != null) return;
                            onToggleItem(item);
                        },
                        checked
                );
                listRowButtons.add(chkBtn);
                addWidget(chkBtn);
            }
        }

        // Footer buttons
        int btnH = 20;
        int footerY = panelY + panelH - btnH - 8;
        if (mode == Mode.STARTUP_GATE) {
            int quitW = compact ? 76 : 92;
            int confirmW = compact ? 128 : 156;
            addRenderableWidget(new FlatButton(
                    panelX + pad,
                    footerY,
                    quitW,
                    btnH,
                    Component.translatable("chiffon_updater.button.quit"),
                    b -> controller.cancelOptionalGroupsGateAndExit(),
                    false
            ));
            addRenderableWidget(new FlatButton(
                    panelX + panelW - pad - confirmW,
                    footerY,
                    confirmW,
                    btnH,
                    Component.translatable("chiffon_updater.optional_groups.button.confirm_start"),
                    b -> confirmGateAndContinue(),
                    true
            ));
        } else {
            int closeW = compact ? 54 : 64;
            int saveW = compact ? 58 : 72;
            int syncW = compact ? 104 : 126;
            addRenderableWidget(new FlatButton(
                    panelX + pad,
                    footerY,
                    closeW,
                    btnH,
                    Component.translatable("chiffon_updater.button.close"),
                    b -> onClose(),
                    false
            ));
            addRenderableWidget(new FlatButton(
                    panelX + panelW - pad - syncW - saveW - 6,
                    footerY,
                    saveW,
                    btnH,
                    Component.translatable("chiffon_updater.button.save"),
                    b -> saveOnly(),
                    false
            ));
            boolean managedByLauncher = controller.isManagedByLauncher();
            FlatButton syncBtn = new FlatButton(
                    panelX + panelW - pad - syncW,
                    footerY,
                    syncW,
                    btnH,
                    Component.translatable(managedByLauncher
                            ? "chiffon_updater.optional_groups.button.sync_in_launcher"
                            : "chiffon_updater.optional_groups.button.sync_now"),
                    b -> applyAndSyncNow(),
                    !managedByLauncher
            );
            syncBtn.active = !managedByLauncher;
            addRenderableWidget(syncBtn);
        }

        // Secondary confirmation overlay buttons for unchecking an installed SAVES item
        if (pendingSaveUncheckItem != null) {
            int modalW = Math.min(340, this.width - 32);
            int modalH = 114;
            int modalX = (this.width - modalW) / 2;
            int modalY = (this.height - modalH) / 2;
            int mPad = 10;
            int mBtnH = 18;

            saveKeepButton = new FlatButton(
                    modalX + mPad,
                    modalY + modalH - mBtnH * 2 - 14,
                    modalW - mPad * 2,
                    mBtnH,
                    Component.translatable("chiffon_updater.optional_items.save_uncheck.keep"),
                    b -> finishSaveUncheck(false),
                    true
            );
            int halfW = (modalW - mPad * 2 - 6) / 2;
            saveDeleteButton = new FlatButton(
                    modalX + mPad,
                    modalY + modalH - mBtnH - 8,
                    halfW,
                    mBtnH,
                    Component.translatable("chiffon_updater.optional_items.save_uncheck.delete"),
                    b -> finishSaveUncheck(true),
                    false
            );
            saveCancelButton = new FlatButton(
                    modalX + mPad + halfW + 6,
                    modalY + modalH - mBtnH - 8,
                    modalW - mPad * 2 - halfW - 6,
                    mBtnH,
                    Component.translatable("chiffon_updater.button.cancel"),
                    b -> {
                        pendingSaveUncheckItem = null;
                        pendingSaveInstalledFolder = null;
                        init();
                    },
                    false
            );
            addRenderableWidget(saveKeepButton);
            addRenderableWidget(saveDeleteButton);
            addRenderableWidget(saveCancelButton);
        } else {
            saveKeepButton = null;
            saveDeleteButton = null;
            saveCancelButton = null;
        }
    }

    private void onToggleCategory(OptionalCategory category, boolean enable) {
        if (!enable && category == OptionalCategory.SAVES) {
            // Unchecking SAVES never deletes local worlds silently; simply uncheck tracking & inform player
            OptionalItemResolver.ItemSelectionChange change = OptionalItemResolver.toggleCategory(
                    category, false, workingSelection, allItems, legacyGroups
            );
            workingSelection.clear();
            workingSelection.addAll(change.enabledItemIds());
            init();
            return;
        }
        OptionalItemResolver.ItemSelectionChange change = OptionalItemResolver.toggleCategory(
                category, enable, workingSelection, allItems, legacyGroups
        );
        workingSelection.clear();
        workingSelection.addAll(change.enabledItemIds());
        if (!change.skippedConflictItems().isEmpty()) {
            showBanner(
                    Component.translatable(
                            "chiffon_updater.optional_items.status.batch_conflicts_skipped",
                            change.skippedConflictItems().size()
                    ).getString(),
                    COLOR_WARN
            );
        }
        init();
    }

    private void onToggleItem(OptionalItemSpec item) {
        boolean currentlyEnabled = workingSelection.contains(item.id());
        if (currentlyEnabled) {
            // Non-destructive guard for SAVES: if installed locally, prompt explicit secondary confirmation
            if (item.isSaveArchive()) {
                OptionalItemInstallStatusChecker.ItemInstallState st = localInstallStates.get(item.id());
                if (st != null && st.isInstalled()) {
                    this.pendingSaveUncheckItem = item;
                    this.pendingSaveInstalledFolder = st.installedSaveFolder() != null
                            ? st.installedSaveFolder()
                            : item.effectiveWorldFolderName();
                    init();
                    return;
                }
            }
            OptionalItemResolver.ItemSelectionChange change =
                    OptionalItemResolver.disableItem(item.id(), workingSelection, allItems, legacyGroups);
            workingSelection.clear();
            workingSelection.addAll(change.enabledItemIds());
            if (!change.autoDisabledDependents().isEmpty()) {
                showBanner(
                        Component.translatable(
                                "chiffon_updater.optional_groups.auto_disabled_dependent",
                                String.join(", ", change.autoDisabledDependents())
                        ).getString(),
                        COLOR_WARN
                );
            }
            init();
        } else {
            try {
                OptionalItemResolver.ItemSelectionChange change =
                        OptionalItemResolver.enableItem(item.id(), workingSelection, allItems, legacyGroups);
                workingSelection.clear();
                workingSelection.addAll(change.enabledItemIds());
                if (!change.autoEnabledDependencies().isEmpty()) {
                    showBanner(
                            Component.translatable(
                                    "chiffon_updater.optional_groups.auto_enabled",
                                    String.join(", ", change.autoEnabledDependencies())
                            ).getString(),
                            COLOR_OK
                    );
                } else if (!change.autoDisabledConflicts().isEmpty()) {
                    showBanner(
                            Component.translatable(
                                    "chiffon_updater.optional_groups.auto_disabled_conflict",
                                    String.join(", ", change.autoDisabledConflicts())
                            ).getString(),
                            COLOR_WARN
                    );
                }
                init();
            } catch (IllegalStateException conflict) {
                showBanner(
                        Component.translatable("chiffon_updater.optional_groups.error.constraint_conflict").getString(),
                        COLOR_WARN
                );
            }
        }
    }

    private void finishSaveUncheck(boolean deleteLocalWorld) {
        OptionalItemSpec item = pendingSaveUncheckItem;
        pendingSaveUncheckItem = null;
        pendingSaveInstalledFolder = null;
        if (item == null) {
            init();
            return;
        }
        OptionalItemResolver.ItemSelectionChange change =
                OptionalItemResolver.disableItem(item.id(), workingSelection, allItems, legacyGroups);
        workingSelection.clear();
        workingSelection.addAll(change.enabledItemIds());
        if (deleteLocalWorld) {
            try {
                controller.deleteInstalledOptionalSaveIfConfirmed(item.id());
                localInstallStates.put(item.id(), OptionalItemInstallStatusChecker.ItemInstallState.NOT_INSTALLED_STATE);
                showBanner(
                        Component.translatable(
                                "chiffon_updater.optional_items.save_uncheck.deleted_toast",
                                item.name()
                        ).getString(),
                        COLOR_WARN
                );
            } catch (IOException e) {
                showBanner(e.getMessage(), COLOR_WARN);
            }
        } else {
            showBanner(
                    Component.translatable(
                            "chiffon_updater.optional_items.save_uncheck.kept_toast",
                            item.name()
                    ).getString(),
                    COLOR_OK
            );
        }
        init();
    }

    private Map<String, Boolean> buildSelectionMap() {
        Map<String, Boolean> map = new LinkedHashMap<>();
        for (OptionalItemSpec item : allItems) {
            map.put(item.id(), workingSelection.contains(item.id()));
        }
        return map;
    }

    private void confirmGateAndContinue() {
        controller.confirmOptionalGroupsGate(buildSelectionMap());
        Minecraft mc = Minecraft.getInstance();
        if (mc != null) {
            mc.setScreen(parentScreen);
        }
    }

    private void saveOnly() {
        try {
            controller.saveOptionalItemSelections(buildSelectionMap());
            String msgKey = controller.isManagedByLauncher()
                    ? "chiffon_updater.optional_groups.saved_launcher_managed"
                    : "chiffon_updater.optional_groups.saved_next_launch";
            showBanner(
                    Component.translatable(msgKey).getString(),
                    controller.isManagedByLauncher() ? COLOR_WARN : COLOR_OK
            );
        } catch (IOException e) {
            showBanner(Component.translatable("chiffon_updater.error.save_preferences_failed").getString(), COLOR_WARN);
        }
    }

    private void applyAndSyncNow() {
        if (controller.isManagedByLauncher()) {
            saveOnly();
            return;
        }
        try {
            controller.applyOptionalItemSelectionsAndSync(buildSelectionMap());
            Minecraft mc = Minecraft.getInstance();
            if (mc != null) {
                TitleScreen targetTitle = returnTitleScreen != null ? returnTitleScreen : new TitleScreen();
                mc.setScreen(new UpdaterLoadingScreen(controller, targetTitle));
            }
        } catch (IOException e) {
            showBanner(Component.translatable("chiffon_updater.error.save_preferences_failed").getString(), COLOR_WARN);
        }
    }

    private void showBanner(String msg, int color) {
        this.statusBanner = msg;
        this.statusBannerColor = color;
        this.statusBannerExpireMs = System.currentTimeMillis() + 3600L;
    }

    private void clampScroll() {
        int maxOffset = Math.max(0, displayRows.size() - visibleRows);
        scrollOffsetRows = Math.max(0, Math.min(maxOffset, scrollOffsetRows));
    }

    @Override
    public boolean shouldCloseOnEsc() {
        return pendingSaveUncheckItem == null && mode == Mode.CONFIG_MANAGE;
    }

    @Override
    public void onClose() {
        if (pendingSaveUncheckItem != null) {
            pendingSaveUncheckItem = null;
            pendingSaveInstalledFolder = null;
            init();
            return;
        }
        if (mode == Mode.CONFIG_MANAGE) {
            Minecraft mc = Minecraft.getInstance();
            if (mc != null) {
                mc.setScreen(parentScreen);
            }
        }
    }

    @Override
    public boolean keyPressed(int keyCode, int scanCode, int modifiers) {
        if (pendingSaveUncheckItem != null) {
            if (keyCode == GLFW.GLFW_KEY_ESCAPE) {
                pendingSaveUncheckItem = null;
                pendingSaveInstalledFolder = null;
                init();
                return true;
            }
            return super.keyPressed(keyCode, scanCode, modifiers);
        }
        if (mode == Mode.STARTUP_GATE && (keyCode == GLFW.GLFW_KEY_ENTER || keyCode == GLFW.GLFW_KEY_KP_ENTER)) {
            confirmGateAndContinue();
            return true;
        }
        return super.keyPressed(keyCode, scanCode, modifiers);
    }

    @Override
    public boolean mouseScrolled(double mouseX, double mouseY, double scrollX, double scrollY) {
        if (pendingSaveUncheckItem != null) {
            return true;
        }
        if (mouseX >= listX && mouseX <= listX + listW && mouseY >= listY && mouseY <= listY + listH) {
            int delta = scrollY > 0 ? -1 : (scrollY < 0 ? 1 : 0);
            if (delta != 0) {
                int prev = scrollOffsetRows;
                scrollOffsetRows += delta;
                clampScroll();
                if (scrollOffsetRows != prev) {
                    init();
                }
                return true;
            }
        }
        return super.mouseScrolled(mouseX, mouseY, scrollX, scrollY);
    }

    @Override
    public boolean mouseClicked(double mouseX, double mouseY, int button) {
        if (pendingSaveUncheckItem != null) {
            for (FlatButton b : listRowButtons) {
                b.visible = false;
            }
            try {
                return super.mouseClicked(mouseX, mouseY, button);
            } finally {
                for (FlatButton b : listRowButtons) {
                    b.visible = true;
                }
            }
        }
        boolean insideList = mouseX >= listX && mouseX <= listX + listW && mouseY >= listY && mouseY <= listY + listH;
        if (!insideList) {
            for (FlatButton b : listRowButtons) {
                b.visible = false;
            }
            try {
                return super.mouseClicked(mouseX, mouseY, button);
            } finally {
                for (FlatButton b : listRowButtons) {
                    b.visible = true;
                }
            }
        }
        return super.mouseClicked(mouseX, mouseY, button);
    }

    @Override
    public void renderBackground(GuiGraphics graphics, int mouseX, int mouseY, float partialTick) {
        if (backgroundRenderer != null) {
            backgroundRenderer.render(graphics, this.width, this.height, partialTick);
            graphics.fill(0, 0, this.width, this.height, 0x8C000000);
        } else {
            super.renderBackground(graphics, mouseX, mouseY, partialTick);
        }
    }

    @Override
    public void render(GuiGraphics graphics, int mouseX, int mouseY, float partialTick) {
        renderBackground(graphics, mouseX, mouseY, partialTick);

        String locale = currentLocaleCode();
        graphics.fill(panelX, panelY, panelX + panelW, panelY + panelH, 0xCC0D1117);
        graphics.renderOutline(panelX, panelY, panelW, panelH, 0x40FFFFFF);

        int pad = (this.width <= 460 || this.height <= 260) ? 8 : 12;
        Component titleComp = Component.translatable("chiffon_updater.optional_items.title")
                .withStyle(Style.EMPTY.withBold(true));
        graphics.drawString(this.font, titleComp, panelX + pad, panelY + 8, COLOR_WHITE, true);

        if (mode == Mode.STARTUP_GATE) {
            String hintKey = controller.startupGateHintKey(UpdateSessionController.GateStatus.OPTIONAL_GROUPS_PROMPT);
            if (hintKey != null) {
                String hint = Component.translatable(hintKey).getString();
                int hw = this.font.width(hint);
                graphics.drawString(this.font, hint, panelX + panelW - pad - hw, panelY + 8, COLOR_OK, true);
            }
        }

        boolean managedByLauncher = controller.isManagedByLauncher();
        String subKey = managedByLauncher
                ? "chiffon_updater.launcher_managed.banner"
                : (mode == Mode.STARTUP_GATE
                        ? "chiffon_updater.optional_items.gate_subtitle"
                        : "chiffon_updater.optional_items.manage_subtitle");
        String sub = this.font.plainSubstrByWidth(Component.translatable(subKey).getString(), panelW - pad * 2);
        graphics.drawString(this.font, sub, panelX + pad, panelY + 21,
                managedByLauncher ? COLOR_WARN : COLOR_SECONDARY, true);

        // Scissored list viewport
        graphics.fill(listX, listY, listX + listW, listY + listH, 0x66000000);
        graphics.renderOutline(listX, listY, listW, listH, 0x26FFFFFF);

        graphics.enableScissor(listX, listY, listX + listW, listY + listH);
        try {
            int maxVisible = Math.min(displayRows.size(), scrollOffsetRows + visibleRows);
            for (int i = scrollOffsetRows; i < maxVisible; i++) {
                DisplayRow row = displayRows.get(i);
                int rowY = listY + (i - scrollOffsetRows) * ROW_HEIGHT;

                if (row.isFolderHeader()) {
                    graphics.fill(listX + 1, rowY + 1, listX + listW - 1, rowY + ROW_HEIGHT - 1, 0x55222C3C);
                    boolean collapsed = Boolean.TRUE.equals(collapsedFolders.get(row.category()));
                    String chev = collapsed ? "\u25B8 " : "\u25BE ";
                    OptionalCategorySpec catSpec = categorySpecs.get(row.category());
                    String catName = catSpec != null
                            ? catSpec.nameFor(locale)
                            : row.category().defaultNameFor(locale);
                    String sizeStr = row.categoryHasUnknownBytes()
                            ? Component.translatable("chiffon_updater.optional_groups.size_unknown").getString()
                            : DiskSpaceChecker.formatBytes(row.categoryKnownBytes());
                    String headerText = chev + catName + " (" + row.categoryItemCount() + " · " + sizeStr + ")";
                    int textMaxW = Math.max(60, listW - 108);
                    graphics.drawString(
                            this.font,
                            this.font.plainSubstrByWidth(headerText, textMaxW),
                            listX + 8,
                            rowY + 8,
                            COLOR_WHITE,
                            true
                    );
                } else {
                    OptionalItemSpec item = row.item();
                    boolean isNew = newlyDiscoveredIds.contains(item.id());
                    OptionalItemInstallStatusChecker.ItemInstallState inst =
                            localInstallStates.getOrDefault(item.id(), OptionalItemInstallStatusChecker.ItemInstallState.NOT_INSTALLED_STATE);
                    String badgeText = "[" + Component.translatable(
                            inst.isInstalled()
                                    ? "chiffon_updater.optional_items.badge.installed"
                                    : "chiffon_updater.optional_items.badge.not_installed"
                    ).getString() + "]";
                    int badgeColor = inst.isInstalled() ? COLOR_OK : COLOR_NOT_INSTALLED;
                    int badgeW = this.font.width(badgeText);
                    int badgeX = listX + listW - badgeW - 8;
                    graphics.drawString(this.font, badgeText, badgeX, rowY + 8, badgeColor, true);

                    int textX = listX + 42;
                    if (isNew) {
                        String newTag = "[" + Component.translatable("chiffon_updater.optional_groups.new_badge").getString() + "] ";
                        graphics.drawString(this.font, newTag, textX, rowY + 8, COLOR_NEW_TAG, true);
                        textX += this.font.width(newTag);
                    }
                    String sizePart = item.sizeBytes() >= 0L
                            ? " · " + DiskSpaceChecker.formatBytes(item.sizeBytes())
                            : "";
                    String label = item.name() + sizePart;
                    int availW = Math.max(40, badgeX - textX - 6);
                    graphics.drawString(
                            this.font,
                            this.font.plainSubstrByWidth(label, availW),
                            textX,
                            rowY + 8,
                            COLOR_SECONDARY,
                            true
                    );
                }
            }

            // Render row interactive widgets inside scissor
            for (FlatButton b : listRowButtons) {
                if (b.getMessage().getString().isEmpty()) {
                    // Invisible full-row collapse hit area: skip drawing box so header text stays clean
                    continue;
                }
                b.render(graphics, mouseX, mouseY, partialTick);
            }
        } finally {
            graphics.disableScissor();
        }

        // Transient status banner
        if (statusBanner != null && System.currentTimeMillis() < statusBannerExpireMs) {
            String trimmed = this.font.plainSubstrByWidth(statusBanner, panelW - pad * 2);
            graphics.drawString(this.font, trimmed, panelX + pad, panelY + panelH - 40, statusBannerColor, true);
        }

        // Render footer & modal widgets
        super.render(graphics, mouseX, mouseY, partialTick);

        // Render save-uncheck secondary confirmation dialog on top
        if (pendingSaveUncheckItem != null) {
            graphics.flush();
            graphics.fill(0, 0, this.width, this.height, 0xB8000000);
            int modalW = Math.min(340, this.width - 32);
            int modalH = 114;
            int modalX = (this.width - modalW) / 2;
            int modalY = (this.height - modalH) / 2;
            int mPad = 10;

            graphics.fill(modalX, modalY, modalX + modalW, modalY + modalH, 0xF0141A24);
            graphics.renderOutline(modalX, modalY, modalW, modalH, 0x66FFBA42);

            Component mTitle = Component.translatable("chiffon_updater.optional_items.save_uncheck.title")
                    .withStyle(Style.EMPTY.withBold(true));
            graphics.drawString(this.font, mTitle, modalX + mPad, modalY + 10, COLOR_WARN, true);

            String folder = pendingSaveInstalledFolder != null ? pendingSaveInstalledFolder : pendingSaveUncheckItem.effectiveWorldFolderName();
            Component mDesc = Component.translatable("chiffon_updater.optional_items.save_uncheck.desc", folder);
            List<net.minecraft.util.FormattedCharSequence> lines = this.font.split(mDesc, modalW - mPad * 2);
            int ly = modalY + 24;
            for (int i = 0; i < Math.min(3, lines.size()); i++) {
                graphics.drawString(this.font, lines.get(i), modalX + mPad, ly, COLOR_SECONDARY, true);
                ly += 10;
            }
            if (saveKeepButton != null) saveKeepButton.render(graphics, mouseX, mouseY, partialTick);
            if (saveDeleteButton != null) saveDeleteButton.render(graphics, mouseX, mouseY, partialTick);
            if (saveCancelButton != null) saveCancelButton.render(graphics, mouseX, mouseY, partialTick);
        }
    }

    private static String currentLocaleCode() {
        Minecraft mc = Minecraft.getInstance();
        if (mc != null && mc.getLanguageManager() != null) {
            String code = mc.getLanguageManager().getSelected();
            if (code != null && !code.isBlank()) {
                return code.toLowerCase(Locale.ROOT);
            }
        }
        return "en_us";
    }
}
