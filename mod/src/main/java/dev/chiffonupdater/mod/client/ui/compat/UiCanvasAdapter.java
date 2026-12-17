package dev.chiffonupdater.mod.client.ui.compat;

import net.minecraft.client.gui.Font;
//? if >=26.1 {
/*import net.minecraft.client.gui.GuiGraphicsExtractor;
import net.minecraft.client.renderer.RenderPipelines;
*///?} else {
import com.mojang.blaze3d.systems.RenderSystem;
import net.minecraft.client.gui.GuiGraphics;
//?}
import net.minecraft.client.gui.components.AbstractWidget;
import net.minecraft.network.chat.Component;
import net.minecraft.util.FormattedCharSequence;

import java.util.List;
import java.util.Objects;

/**
 * Version-adaptation canvas wrapping Minecraft {@code GuiGraphics} (1.21.1) or
 * {@code GuiGraphicsExtractor} (26.x) alongside {@link Font}.
 *
 * <p>All 16 business screens, widgets, and renderers draw exclusively through this adapter.
 */
public final class UiCanvasAdapter {
    //? if >=26.1 {
    /*private final GuiGraphicsExtractor graphics;
    private final Font font;

    private UiCanvasAdapter(GuiGraphicsExtractor graphics, Font font) {
        this.graphics = Objects.requireNonNull(graphics, "graphics");
        this.font = Objects.requireNonNull(font, "font");
    }

    public static UiCanvasAdapter wrap(GuiGraphicsExtractor graphics, Font font) {
        return new UiCanvasAdapter(graphics, font);
    }

    public GuiGraphicsExtractor raw() {
        return graphics;
    }
    *///?} else {
    private final GuiGraphics graphics;
    private final Font font;

    private UiCanvasAdapter(GuiGraphics graphics, Font font) {
        this.graphics = Objects.requireNonNull(graphics, "graphics");
        this.font = Objects.requireNonNull(font, "font");
    }

    public static UiCanvasAdapter wrap(GuiGraphics graphics, Font font) {
        return new UiCanvasAdapter(graphics, font);
    }

    public GuiGraphics raw() {
        return graphics;
    }
    //?}

    public Font font() {
        return font;
    }

    public void fill(int x1, int y1, int x2, int y2, int argb) {
        graphics.fill(x1, y1, x2, y2, argb);
    }

    public void fillGradient(int x1, int y1, int x2, int y2, int colorFrom, int colorTo) {
        graphics.fillGradient(x1, y1, x2, y2, colorFrom, colorTo);
    }

    public void outline(int x, int y, int width, int height, int argb) {
        //? if >=26.1 {
        /*graphics.outline(x, y, width, height, argb);
        *///?} else {
        graphics.renderOutline(x, y, width, height, argb);
        //?}
    }

    public void blit(
            ResourceIdCompat.Id id,
            int x,
            int y,
            int width,
            int height,
            float uOffset,
            float vOffset,
            int uWidth,
            int vHeight,
            int textureWidth,
            int textureHeight
    ) {
        //? if >=26.1 {
        /*graphics.blit(
                RenderPipelines.GUI_TEXTURED,
                id.nativeId(),
                x, y,
                uOffset, vOffset,
                width, height,
                uWidth, vHeight,
                textureWidth, textureHeight
        );
        *///?} else {
        graphics.blit(id.nativeId(), x, y, width, height, uOffset, vOffset, uWidth, vHeight, textureWidth, textureHeight);
        //?}
    }

    public void blitTinted(
            ResourceIdCompat.Id id,
            int x,
            int y,
            int width,
            int height,
            float uOffset,
            float vOffset,
            int uWidth,
            int vHeight,
            int textureWidth,
            int textureHeight,
            float alpha
    ) {
        float clampedAlpha = Math.max(0.0f, Math.min(1.0f, alpha));
        //? if >=26.1 {
        /*int alphaByte = Math.max(0, Math.min(255, Math.round(clampedAlpha * 255.0f)));
        int tintArgb = (alphaByte << 24) | 0x00FFFFFF;
        graphics.blit(
                RenderPipelines.GUI_TEXTURED,
                id.nativeId(),
                x, y,
                uOffset, vOffset,
                width, height,
                uWidth, vHeight,
                textureWidth, textureHeight,
                tintArgb
        );
        *///?} else {
        RenderSystem.enableBlend();
        RenderSystem.setShaderColor(1.0f, 1.0f, 1.0f, clampedAlpha);
        graphics.blit(id.nativeId(), x, y, width, height, uOffset, vOffset, uWidth, vHeight, textureWidth, textureHeight);
        RenderSystem.setShaderColor(1.0f, 1.0f, 1.0f, 1.0f);
        //?}
    }

    public void enableScissor(int x1, int y1, int x2, int y2) {
        graphics.enableScissor(x1, y1, x2, y2);
    }

    public void disableScissor() {
        graphics.disableScissor();
    }

    public void drawString(String text, int x, int y, int argb, boolean shadow) {
        //? if >=26.1 {
        /*graphics.text(font, text, x, y, argb, shadow);
        *///?} else {
        graphics.drawString(font, text, x, y, argb, shadow);
        //?}
    }

    public void drawString(String text, int x, int y, int argb) {
        drawString(text, x, y, argb, true);
    }

    public void drawString(Component text, int x, int y, int argb, boolean shadow) {
        //? if >=26.1 {
        /*graphics.text(font, text, x, y, argb, shadow);
        *///?} else {
        graphics.drawString(font, text, x, y, argb, shadow);
        //?}
    }

    public void drawString(Component text, int x, int y, int argb) {
        drawString(text, x, y, argb, true);
    }

    public void drawString(FormattedCharSequence text, int x, int y, int argb, boolean shadow) {
        //? if >=26.1 {
        /*graphics.text(font, text, x, y, argb, shadow);
        *///?} else {
        graphics.drawString(font, text, x, y, argb, shadow);
        //?}
    }

    public void drawString(FormattedCharSequence text, int x, int y, int argb) {
        drawString(text, x, y, argb, true);
    }

    public void drawCenteredString(String text, int centerX, int y, int argb) {
        //? if >=26.1 {
        /*int x = centerX - font.width(text) / 2;
        graphics.text(font, text, x, y, argb, true);
        *///?} else {
        graphics.drawCenteredString(font, text, centerX, y, argb);
        //?}
    }

    public void drawCenteredString(Component text, int centerX, int y, int argb) {
        //? if >=26.1 {
        /*int x = centerX - font.width(text) / 2;
        graphics.text(font, text, x, y, argb, true);
        *///?} else {
        graphics.drawCenteredString(font, text, centerX, y, argb);
        //?}
    }

    public void drawCenteredString(FormattedCharSequence text, int centerX, int y, int argb) {
        //? if >=26.1 {
        /*int x = centerX - font.width(text) / 2;
        graphics.text(font, text, x, y, argb, true);
        *///?} else {
        graphics.drawCenteredString(font, text, centerX, y, argb);
        //?}
    }

    public int textWidth(String text) {
        return text == null ? 0 : font.width(text);
    }

    public int textWidth(Component text) {
        return text == null ? 0 : font.width(text);
    }

    public int textWidth(FormattedCharSequence text) {
        return text == null ? 0 : font.width(text);
    }

    public String trimToWidth(String text, int maxWidth) {
        if (text == null || maxWidth <= 0) {
            return "";
        }
        return font.plainSubstrByWidth(text, maxWidth);
    }

    public List<FormattedCharSequence> splitLines(Component text, int maxWidth) {
        return font.split(text, Math.max(1, maxWidth));
    }

    public void flush() {
        //? if <26.1 {
        graphics.flush();
        //?}
    }

    public void renderWidget(AbstractWidget widget, int mouseX, int mouseY, float partialTick) {
        if (widget != null) {
            //? if >=26.1 {
            /*widget.extractRenderState(graphics, mouseX, mouseY, partialTick);
            *///?} else {
            widget.render(graphics, mouseX, mouseY, partialTick);
            //?}
        }
    }
}
