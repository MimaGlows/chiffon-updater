package dev.chiffonupdater.mod.fabric.client;

import net.minecraft.client.gui.components.AbstractWidget;

/**
 * Fabric 1.21.1 era bridge forwarding left-clicks via legacy {@code mouseClicked(double, double, int)}.
 */
public final class FabricUiEventBridge {
    private FabricUiEventBridge() {
    }

    public static boolean dispatchLeftClick(AbstractWidget widget, double mouseX, double mouseY) {
        return widget.mouseClicked(mouseX, mouseY, 0);
    }
}
