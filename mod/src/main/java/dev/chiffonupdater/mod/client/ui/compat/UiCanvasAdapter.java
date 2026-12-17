package dev.chiffonupdater.mod.client.ui.compat;

import com.mojang.blaze3d.systems.RenderSystem;
import net.minecraft.client.gui.Font;
import net.minecraft.client.gui.GuiGraphics;
import net.minecraft.client.gui.components.AbstractWidget;
import net.minecraft.network.chat.Component;
import net.minecraft.util.FormattedCharSequence;

import java.util.List;
import java.util.Objects;

/**
 * Version-adaptation canvas wrapping Minecraft 1.21.1 {@link GuiGraphics} and {@link Font}.
 *
 * <p>All business screens, widgets, and renderers draw through this adapter so upgrading to Minecraft 26.x
 * ({@code GuiGraphicsExtractor}, renamed {@code outline}/{@code blit} APIs) only modifies this single class.
 */
public final class UiCanvasAdapter {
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
        graphics.renderOutline(x, y, width, height, argb);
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
        graphics.blit(id.nativeId(), x, y, width, height, uOffset, vOffset, uWidth, vHeight, textureWidth, textureHeight);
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
        RenderSystem.enableBlend();
        RenderSystem.setShaderColor(1.0f, 1.0f, 1.0f, clampedAlpha);
        graphics.blit(id.nativeId(), x, y, width, height, uOffset, vOffset, uWidth, vHeight, textureWidth, textureHeight);
        RenderSystem.setShaderColor(1.0f, 1.0f, 1.0f, 1.0f);
    }

    public void enableScissor(int x1, int y1, int x2, int y2) {
        graphics.enableScissor(x1, y1, x2, y2);
    }

    public void disableScissor() {
        graphics.disableScissor();
    }

    public void drawString(String text, int x, int y, int argb, boolean shadow) {
        graphics.drawString(font, text, x, y, argb, shadow);
    }

    public void drawString(String text, int x, int y, int argb) {
        graphics.drawString(font, text, x, y, argb);
    }

    public void drawString(Component text, int x, int y, int argb, boolean shadow) {
        graphics.drawString(font, text, x, y, argb, shadow);
    }

    public void drawString(Component text, int x, int y, int argb) {
        graphics.drawString(font, text, x, y, argb);
    }

    public void drawString(FormattedCharSequence text, int x, int y, int argb, boolean shadow) {
        graphics.drawString(font, text, x, y, argb, shadow);
    }

    public void drawString(FormattedCharSequence text, int x, int y, int argb) {
        graphics.drawString(font, text, x, y, argb);
    }

    public void drawCenteredString(String text, int centerX, int y, int argb) {
        graphics.drawCenteredString(font, text, centerX, y, argb);
    }

    public void drawCenteredString(Component text, int centerX, int y, int argb) {
        graphics.drawCenteredString(font, text, centerX, y, argb);
    }

    public void drawCenteredString(FormattedCharSequence text, int centerX, int y, int argb) {
        graphics.drawCenteredString(font, text, centerX, y, argb);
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
        graphics.flush();
    }

    public void renderWidget(AbstractWidget widget, int mouseX, int mouseY, float partialTick) {
        if (widget != null) {
            widget.render(graphics, mouseX, mouseY, partialTick);
        }
    }
}
