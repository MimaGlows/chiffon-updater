package dev.chiffonupdater.mod.fabric.client;

import net.minecraft.client.gui.components.AbstractWidget;
import net.minecraft.client.input.MouseButtonEvent;
import net.minecraft.client.input.MouseButtonInfo;

/**
 * Fabric 26.x era bridge forwarding left-clicks via {@code MouseButtonEvent}.
 */
public final class FabricUiEventBridge {
    private FabricUiEventBridge() {
    }

    public static boolean dispatchLeftClick(AbstractWidget widget, double mouseX, double mouseY) {
        return widget.mouseClicked(new MouseButtonEvent(mouseX, mouseY, new MouseButtonInfo(0, 0)), false);
    }
}
