package dev.chiffonupdater.mod.client.ui.compat;

import net.minecraft.client.gui.GuiGraphics;
import net.minecraft.client.gui.screens.Screen;
import net.minecraft.network.chat.Component;

import java.util.function.BooleanSupplier;

/**
 * Unified base {@link Screen} insulating all 16 Chiffon Updater business screens from Minecraft 26.x
 * rendering ({@code GuiGraphics} -> {@code GuiGraphicsExtractor}) and input signature changes
 * ({@code MouseButtonEvent} / {@code KeyEvent}).
 */
public abstract class ChiffonBaseScreen extends Screen {
    protected ChiffonBaseScreen(Component title) {
        super(title);
    }

    /**
     * Suppresses vanilla's translucent blur backdrop by default (preserving existing Chiffon full-dark UI).
     */
    @Override
    public void renderBackground(GuiGraphics graphics, int mouseX, int mouseY, float partialTick) {
        // Rendered explicitly by renderScreenContent() via UiCanvasAdapter
    }

    @Override
    public final void render(GuiGraphics graphics, int mouseX, int mouseY, float partialTick) {
        UiCanvasAdapter canvas = UiCanvasAdapter.wrap(graphics, this.font);
        renderScreenContent(canvas, mouseX, mouseY, partialTick);
        super.render(graphics, mouseX, mouseY, partialTick);
        renderScreenOverlay(canvas, mouseX, mouseY, partialTick);
    }

    /**
     * Renders vanilla's title panorama when no world level is loaded (used as fallback when custom background is absent).
     */
    protected final void renderPanoramaIfNoLevel(UiCanvasAdapter canvas, float partialTick) {
        if (this.minecraft != null && this.minecraft.level == null) {
            this.renderPanorama(canvas.raw(), partialTick);
        }
    }

    /**
     * Draws background, panels, cards, text, and custom list rows underneath child widgets.
     */
    protected abstract void renderScreenContent(UiCanvasAdapter canvas, int mouseX, int mouseY, float partialTick);

    /**
     * Optional hook for overlays, tooltips, or HUD elements drawn on top of child widgets.
     */
    protected void renderScreenOverlay(UiCanvasAdapter canvas, int mouseX, int mouseY, float partialTick) {
    }

    @Override
    public final boolean mouseClicked(double mouseX, double mouseY, int button) {
        UiPointerEvent event = new UiPointerEvent(mouseX, mouseY, button, false);
        if (onPointerDown(event)) {
            return true;
        }
        if (dispatchWidgetPointerDown(event, () -> super.mouseClicked(mouseX, mouseY, button))) {
            return true;
        }
        return onPointerDownAfterWidgets(event);
    }

    protected boolean dispatchWidgetPointerDown(UiPointerEvent event, BooleanSupplier superDispatch) {
        return superDispatch.getAsBoolean();
    }

    protected boolean onPointerDown(UiPointerEvent event) {
        return false;
    }

    protected boolean onPointerDownAfterWidgets(UiPointerEvent event) {
        return false;
    }

    @Override
    public final boolean mouseReleased(double mouseX, double mouseY, int button) {
        UiPointerEvent event = new UiPointerEvent(mouseX, mouseY, button, false);
        if (onPointerUp(event)) {
            return true;
        }
        if (super.mouseReleased(mouseX, mouseY, button)) {
            return true;
        }
        return onPointerUpAfterWidgets(event);
    }

    protected boolean onPointerUp(UiPointerEvent event) {
        return false;
    }

    protected boolean onPointerUpAfterWidgets(UiPointerEvent event) {
        return false;
    }

    @Override
    public final boolean mouseDragged(double mouseX, double mouseY, int button, double dragX, double dragY) {
        UiPointerEvent event = new UiPointerEvent(mouseX, mouseY, button, false);
        if (onPointerDrag(event, dragX, dragY)) {
            return true;
        }
        if (super.mouseDragged(mouseX, mouseY, button, dragX, dragY)) {
            return true;
        }
        return onPointerDragAfterWidgets(event, dragX, dragY);
    }

    protected boolean onPointerDrag(UiPointerEvent event, double dragX, double dragY) {
        return false;
    }

    protected boolean onPointerDragAfterWidgets(UiPointerEvent event, double dragX, double dragY) {
        return false;
    }

    @Override
    public final boolean mouseScrolled(double mouseX, double mouseY, double scrollX, double scrollY) {
        if (onPointerScroll(mouseX, mouseY, scrollX, scrollY)) {
            return true;
        }
        return super.mouseScrolled(mouseX, mouseY, scrollX, scrollY);
    }

    protected boolean onPointerScroll(double mouseX, double mouseY, double scrollX, double scrollY) {
        return false;
    }

    @Override
    public final boolean keyPressed(int keyCode, int scanCode, int modifiers) {
        UiKeyEvent event = new UiKeyEvent(keyCode, scanCode, modifiers);
        if (onKeyPressed(event)) {
            return true;
        }
        if (super.keyPressed(keyCode, scanCode, modifiers)) {
            return true;
        }
        return onKeyPressedAfterWidgets(event);
    }

    protected boolean onKeyPressed(UiKeyEvent event) {
        return false;
    }

    protected boolean onKeyPressedAfterWidgets(UiKeyEvent event) {
        return false;
    }

    @Override
    public final boolean charTyped(char codePoint, int modifiers) {
        if (onCharTyped(codePoint, modifiers)) {
            return true;
        }
        return super.charTyped(codePoint, modifiers);
    }

    protected boolean onCharTyped(char codePoint, int modifiers) {
        return false;
    }

    /**
     * Package-visible helper for unit tests to exercise semantic event translation without a full GL context.
     */
    public static UiPointerEvent translatePointerEvent(double x, double y, int button) {
        return new UiPointerEvent(x, y, button, false);
    }

    public static UiKeyEvent translateKeyEvent(int keyCode, int scanCode, int modifiers) {
        return new UiKeyEvent(keyCode, scanCode, modifiers);
    }
}
