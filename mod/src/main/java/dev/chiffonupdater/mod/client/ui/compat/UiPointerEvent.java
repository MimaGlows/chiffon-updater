package dev.chiffonupdater.mod.client.ui.compat;

/**
 * Version-stable pointer event value object insulating business screens from Minecraft 26.x
 * {@code MouseButtonEvent} signature changes.
 */
public record UiPointerEvent(
        double x,
        double y,
        int button,
        boolean doubleClick
) {
    public UiPointerEvent(double x, double y, int button) {
        this(x, y, button, false);
    }
}
