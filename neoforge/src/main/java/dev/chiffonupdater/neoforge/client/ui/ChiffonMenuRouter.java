package dev.chiffonupdater.neoforge.client.ui;

import java.util.Objects;

/**
 * Pure-Java routing and configuration-warning state logic for {@link ChiffonUpdaterMenuScreen}
 * and {@link ConfigWarningScreen} (zero Minecraft/NeoForge dependencies, directly unit-testable).
 */
public final class ChiffonMenuRouter {
    public static final String GITHUB_URL = "https://github.com/MimaGlows/chiffon-updater";
    public static final String COPYRIGHT_TEXT = "\u00A9 2026 MimaGlows";

    public enum MenuAction {
        CHANGELOG,
        REPAIR,
        OPTIONAL_CONTENT,
        SETTINGS,
        GITHUB
    }

    public enum RouteTarget {
        CHANGELOG_MODAL,
        SETUP_WIZARD,
        START_REPAIR_AND_LOADING,
        OPTIONAL_ITEMS_SCREEN,
        OPTIONAL_GROUPS_SCREEN,
        OPTIONAL_UNAVAILABLE,
        CONFIG_WARNING_GATE,
        OPEN_GITHUB_CONFIRM
    }

    public enum ConfigWarningDecision {
        CANCEL,
        CONFIRM_CONTINUE
    }

    public enum ConfigGateOutcome {
        RETURN_TO_PARENT,
        OPEN_CONFIG_SCREEN
    }

    private ChiffonMenuRouter() {
    }

    /**
     * Resolves the exact destination for any action triggered from {@link ChiffonUpdaterMenuScreen}.
     *
     * <p>Security/UX invariant: {@link MenuAction#SETTINGS} ALWAYS routes to
     * {@link RouteTarget#CONFIG_WARNING_GATE} and never opens {@link ChiffonConfigScreen} directly.
     */
    public static RouteTarget resolveAction(
            MenuAction action,
            boolean hasConfiguredSource,
            boolean hasOptionalItems,
            boolean hasOptionalGroups
    ) {
        Objects.requireNonNull(action, "action");
        return switch (action) {
            case CHANGELOG -> RouteTarget.CHANGELOG_MODAL;
            case REPAIR -> hasConfiguredSource
                    ? RouteTarget.START_REPAIR_AND_LOADING
                    : RouteTarget.SETUP_WIZARD;
            case OPTIONAL_CONTENT -> {
                if (hasOptionalItems) {
                    yield RouteTarget.OPTIONAL_ITEMS_SCREEN;
                }
                if (hasOptionalGroups) {
                    yield RouteTarget.OPTIONAL_GROUPS_SCREEN;
                }
                yield RouteTarget.OPTIONAL_UNAVAILABLE;
            }
            case SETTINGS -> RouteTarget.CONFIG_WARNING_GATE;
            case GITHUB -> RouteTarget.OPEN_GITHUB_CONFIRM;
        };
    }

    /**
     * Evaluates the user's choice on {@link ConfigWarningScreen}.
     * Only explicit {@link ConfigWarningDecision#CONFIRM_CONTINUE} unlocks {@link ChiffonConfigScreen}.
     */
    public static ConfigGateOutcome resolveConfigWarning(ConfigWarningDecision decision) {
        if (decision == ConfigWarningDecision.CONFIRM_CONTINUE) {
            return ConfigGateOutcome.OPEN_CONFIG_SCREEN;
        }
        return ConfigGateOutcome.RETURN_TO_PARENT;
    }

    /**
     * Computes a safe top-right square icon anchor on {@code TitleScreen} that avoids edges across
     * 854x480, 1280x720, 1920x1080, and common FancyMenu layouts.
     */
    public static int[] computeTitleIconBounds(int screenWidth, int screenHeight, int iconSizePx) {
        int size = Math.max(18, Math.min(24, iconSizePx));
        int x = Math.max(6, screenWidth - size - 8);
        int y = 8;
        return new int[]{x, y, size, size};
    }
}
