package dev.chiffonupdater.mod.client.ui;

import dev.chiffonupdater.mod.client.ui.compat.UiCanvasAdapter;
import net.minecraft.client.Minecraft;
//? if >=26.1 {
/*import net.minecraft.client.gui.GuiGraphicsExtractor;
*///?} else {
import net.minecraft.client.gui.GuiGraphics;
//?}
import net.minecraft.client.gui.components.Button;
import net.minecraft.network.chat.Component;

/**
 * Native Minecraft dark flat rectangular button ({@code Dist.CLIENT}):
 * zero rounded corners, zero left accent bars, uniform 1x font, dark flat fill,
 * subtle 1px outline at rest and crisp 1px white border on hover/focus.
 */
public final class FlatButton extends Button {
    private static final int FILL_NORMAL = 0xCC18181E;
    private static final int FILL_HOVER = 0xE6282832;
    private static final int FILL_DISABLED = 0x80121216;
    private static final int FILL_PRIMARY_NORMAL = 0xD9222C3D;
    private static final int FILL_PRIMARY_HOVER = 0xEB2F3F58;

    private static final int BORDER_NORMAL = 0x45FFFFFF;
    private static final int BORDER_HOVER = 0xFFFFFFFF;
    private static final int BORDER_DISABLED = 0x24FFFFFF;

    private static final int TEXT_NORMAL = 0xFFFFFFFF;
    private static final int TEXT_DISABLED = 0xFF787880;

    private final boolean primaryAccent;

    public FlatButton(int x, int y, int width, int height, Component message, OnPress onPress) {
        this(x, y, width, height, message, onPress, false);
    }

    public FlatButton(int x, int y, int width, int height, Component message, OnPress onPress, boolean primaryAccent) {
        super(x, y, width, height, message, onPress, DEFAULT_NARRATION);
        this.primaryAccent = primaryAccent;
    }

    //? if >=26.1 {
    /*@Override
    protected void extractContents(GuiGraphicsExtractor graphics, int mouseX, int mouseY, float partialTick) {
        renderButtonContent(UiCanvasAdapter.wrap(graphics, Minecraft.getInstance().font));
    }
    *///?} else {
    @Override
    protected void renderWidget(GuiGraphics graphics, int mouseX, int mouseY, float partialTick) {
        renderButtonContent(UiCanvasAdapter.wrap(graphics, Minecraft.getInstance().font));
    }
    //?}

    private void renderButtonContent(UiCanvasAdapter canvas) {
        boolean hoveredOrFocused = this.active && (this.isHovered() || this.isFocused());
        int fill;
        int border;
        if (!this.active) {
            fill = FILL_DISABLED;
            border = BORDER_DISABLED;
        } else if (hoveredOrFocused) {
            fill = primaryAccent ? FILL_PRIMARY_HOVER : FILL_HOVER;
            border = BORDER_HOVER;
        } else {
            fill = primaryAccent ? FILL_PRIMARY_NORMAL : FILL_NORMAL;
            border = BORDER_NORMAL;
        }

        int x = this.getX();
        int y = this.getY();
        int w = this.getWidth();
        int h = this.getHeight();

        canvas.fill(x, y, x + w, y + h, fill);
        canvas.outline(x, y, w, h, border);

        String raw = this.getMessage().getString();
        String clipped = canvas.trimToWidth(raw, Math.max(8, w - 8));
        int textColor = this.active ? TEXT_NORMAL : TEXT_DISABLED;
        int textY = y + (h - 8) / 2;
        canvas.drawCenteredString(clipped, x + w / 2, textY, textColor);
    }
}
