package dev.chiffonupdater.core.config;

import java.util.Objects;

/**
 * UI branding theme settings from {@code config/chiffon-updater.json} (FR-2.5, §12.1).
 */
public record ThemeConfig(String accent) {
    public static final String DEFAULT_ACCENT = "#2E70D8";
    public static final ThemeConfig DEFAULT = new ThemeConfig(DEFAULT_ACCENT);

    public ThemeConfig {
        Objects.requireNonNull(accent, "accent");
    }
}
