package dev.chiffonupdater.client.port;

/**
 * Pure-Java screen navigation port abstracting platform-specific screen transitions.
 */
public interface ScreenNavigator {
    enum Destination {
        TITLE_SCREEN,
        LOADING,
        SETUP_WIZARD,
        UPDATER_MENU,
        SOURCE_TRUST_CONFIRM,
        AGREEMENT,
        OPTIONAL_ITEMS,
        OPTIONAL_GROUPS,
        CONFIG_WARNING,
        ADVANCED_SOURCE,
        DOWNLOAD_SETTINGS,
        CHANGELOG_MODAL,
        ERROR,
        ENVIRONMENT_MISMATCH,
        MAINTENANCE_MODE,
        LEGACY_MIGRATION
    }

    void navigateTo(Destination destination);

    void returnToTitleScreen();

    void openExternalUrlWithConfirm(String url);
}
