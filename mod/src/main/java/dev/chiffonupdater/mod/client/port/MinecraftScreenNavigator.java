package dev.chiffonupdater.mod.client.port;

import dev.chiffonupdater.client.port.ScreenNavigator;
import dev.chiffonupdater.client.runtime.UpdateSessionController;
import dev.chiffonupdater.mod.client.ui.AdvancedSourceScreen;
import dev.chiffonupdater.mod.client.ui.ChangelogModalScreen;
import dev.chiffonupdater.mod.client.ui.ChiffonAgreementScreen;
import dev.chiffonupdater.mod.client.ui.ChiffonSetupWizardScreen;
import dev.chiffonupdater.mod.client.ui.ChiffonUpdaterMenuScreen;
import dev.chiffonupdater.mod.client.ui.ConfigWarningScreen;
import dev.chiffonupdater.mod.client.ui.DownloadSettingsScreen;
import dev.chiffonupdater.mod.client.ui.EnvironmentMismatchScreen;
import dev.chiffonupdater.mod.client.ui.LegacyModMigrationScreen;
import dev.chiffonupdater.mod.client.ui.MaintenanceModeScreen;
import dev.chiffonupdater.mod.client.ui.OptionalGroupsScreen;
import dev.chiffonupdater.mod.client.ui.OptionalItemsScreen;
import dev.chiffonupdater.mod.client.ui.SourceTrustConfirmScreen;
import dev.chiffonupdater.mod.client.ui.UpdaterErrorScreen;
import dev.chiffonupdater.mod.client.ui.UpdaterLoadingScreen;
import dev.chiffonupdater.mod.client.ui.compat.MinecraftScreenCompat;
import dev.chiffonupdater.mod.client.ui.compat.UiLinkCompat;
import net.minecraft.client.Minecraft;
import net.minecraft.client.gui.screens.Screen;
import net.minecraft.client.gui.screens.TitleScreen;

import java.util.Objects;

/**
 * Loader-agnostic Minecraft {@link ScreenNavigator} routing logical destinations to concrete {@link Screen} instances.
 */
public final class MinecraftScreenNavigator implements ScreenNavigator {
    private final UpdateSessionController controller;
    private TitleScreen titleScreenRef;

    public MinecraftScreenNavigator(UpdateSessionController controller) {
        this.controller = Objects.requireNonNull(controller, "controller");
    }

    public void bindTitleScreen(TitleScreen titleScreen) {
        if (titleScreen != null) {
            this.titleScreenRef = titleScreen;
        }
    }

    private TitleScreen resolveTitleScreen() {
        return titleScreenRef != null ? titleScreenRef : new TitleScreen();
    }

    @Override
    public void navigateTo(Destination destination) {
        Objects.requireNonNull(destination, "destination");
        Minecraft mc = Minecraft.getInstance();
        if (mc == null) {
            return;
        }
        Screen parent = MinecraftScreenCompat.currentScreen(mc);
        if (parent == null) {
            parent = resolveTitleScreen();
        }
        TitleScreen title = resolveTitleScreen();
        Screen target = switch (destination) {
            case TITLE_SCREEN -> title;
            case LOADING -> new UpdaterLoadingScreen(controller, title);
            case SETUP_WIZARD -> new ChiffonSetupWizardScreen(parent, title, controller, false);
            case UPDATER_MENU -> new ChiffonUpdaterMenuScreen(title, controller);
            case SOURCE_TRUST_CONFIRM -> controller.pendingSourceTrustPrompt() != null
                    ? new SourceTrustConfirmScreen(parent, controller, null, controller.pendingSourceTrustPrompt())
                    : new UpdaterLoadingScreen(controller, title);
            case AGREEMENT -> controller.hasAgreement()
                    ? new ChiffonAgreementScreen(parent, controller, null, controller.currentAgreement(), controller.currentAgreementMarkdown(), false)
                    : new UpdaterLoadingScreen(controller, title);
            case OPTIONAL_ITEMS -> OptionalItemsScreen.forConfigManage(parent, title, controller);
            case OPTIONAL_GROUPS -> OptionalGroupsScreen.forConfigManage(parent, title, controller);
            case CONFIG_WARNING -> ConfigWarningScreen.create(parent, controller);
            case ADVANCED_SOURCE -> new AdvancedSourceScreen(parent, controller);
            case DOWNLOAD_SETTINGS -> parent instanceof UpdaterLoadingScreen loading
                    ? new DownloadSettingsScreen(loading, controller)
                    : new UpdaterLoadingScreen(controller, title);
            case CHANGELOG_MODAL -> new ChangelogModalScreen(parent, controller);
            case ERROR -> new UpdaterErrorScreen(controller, title, null);
            case ENVIRONMENT_MISMATCH -> new EnvironmentMismatchScreen(controller, title, null);
            case MAINTENANCE_MODE -> new MaintenanceModeScreen(controller, title, null);
            case LEGACY_MIGRATION -> new LegacyModMigrationScreen(parent, controller, null, controller.pendingLegacyDetection());
        };
        mc.execute(() -> MinecraftScreenCompat.setScreen(mc, target));
    }

    @Override
    public void returnToTitleScreen() {
        Minecraft mc = Minecraft.getInstance();
        if (mc != null) {
            TitleScreen title = resolveTitleScreen();
            mc.execute(() -> MinecraftScreenCompat.setScreen(mc, title));
        }
    }

    @Override
    public void openExternalUrlWithConfirm(String url) {
        if (url == null || url.isBlank()) {
            return;
        }
        Minecraft mc = Minecraft.getInstance();
        if (mc != null) {
            Screen active = MinecraftScreenCompat.currentScreen(mc);
        Screen current = active != null ? active : resolveTitleScreen();
            mc.execute(() -> UiLinkCompat.confirmLinkNow(current, url));
        }
    }
}
