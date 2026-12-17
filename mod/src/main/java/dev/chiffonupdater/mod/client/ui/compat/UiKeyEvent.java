package dev.chiffonupdater.mod.client.ui.compat;

/**
 * Version-stable keyboard event value object insulating business screens from Minecraft 26.x
 * {@code KeyEvent} signature changes.
 */
public record UiKeyEvent(
        int keyCode,
        int scanCode,
        int modifiers
) {
}
