package dev.chiffonupdater.core.config;

import java.util.Objects;
import java.util.Optional;

/**
 * Optional top-left loading-screen branding assets bundled under {@code config/chiffon-updater/}:
 * <ul>
 *   <li>{@code branding.icon}: square icon rendered at 24x24 / 28x28 beside the pack title</li>
 *   <li>{@code branding.logo}: wide logo rendered with max height 24 and max width <= 80% of left zone</li>
 * </ul>
 * Missing or corrupt assets gracefully fall back to the plain pack name without purple/black missing textures.
 */
public record BrandingConfig(
        Optional<String> icon,
        Optional<String> logo
) {
    public static final BrandingConfig EMPTY = new BrandingConfig(Optional.empty(), Optional.empty());

    public BrandingConfig {
        Objects.requireNonNull(icon, "icon");
        Objects.requireNonNull(logo, "logo");
    }
}
