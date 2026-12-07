package dev.chiffonupdater.neoforge.client.ui;

import com.mojang.blaze3d.systems.RenderSystem;
import dev.chiffonupdater.core.ChiffonCore;
import net.minecraft.client.Minecraft;
import net.minecraft.client.gui.GuiGraphics;
import net.minecraft.client.gui.components.AbstractButton;
import net.minecraft.client.gui.components.Tooltip;
import net.minecraft.client.gui.narration.NarrationElementOutput;
import net.minecraft.network.chat.Component;
import net.minecraft.resources.ResourceLocation;

/**
 * Compact square brand icon button injected on {@code TitleScreen} (REQ-MENU-001).
 *
 * <p>Renders {@code assets/chiffon_updater/textures/gui/chiffon_icon.png} with zero text label,
 * keyboard/gamepad focus ring, hover tooltip, and a crash-safe geometric vector fallback if the
 * texture resource is absent.
 */
public final class ChiffonIconButton extends AbstractButton {
    public static final int DEFAULT_SIZE = 20;
    public static final ResourceLocation ICON_TEXTURE = ResourceLocation.fromNamespaceAndPath(
            ChiffonCore.MOD_ID,
            "textures/gui/chiffon_icon.png"
    );

    private static final int FILL_NORMAL = 0xCC131B2A;
    private static final int FILL_HOVER = 0xE61F2D45;
    private static final int BORDER_NORMAL = 0x55FFFFFF;
    private static final int BORDER_HOVER = 0xFFFFFFFF;
    private static final int FALLBACK_RING = 0xFF3376D8;
    private static final int FALLBACK_GLYPH = 0xFFFFFFFF;

    private final Runnable onPressAction;
    private Boolean textureAvailableCache;

    public ChiffonIconButton(int x, int y, int size, Runnable onPressAction) {
        super(x, y, size, size, Component.translatable("chiffon_updater.menu.icon_tooltip"));
        this.onPressAction = onPressAction;
        this.setTooltip(Tooltip.create(Component.translatable("chiffon_updater.menu.icon_tooltip")));
    }

    @Override
    public void onPress() {
        if (onPressAction != null) {
            onPressAction.run();
        }
    }

    @Override
    protected void renderWidget(GuiGraphics graphics, int mouseX, int mouseY, float partialTick) {
        int x = this.getX();
        int y = this.getY();
        int w = this.getWidth();
        int h = this.getHeight();
        boolean highlight = this.active && (this.isHovered() || this.isFocused());

        graphics.fill(x, y, x + w, y + h, highlight ? FILL_HOVER : FILL_NORMAL);

        int pad = 2;
        int iconW = Math.max(8, w - pad * 2);
        int iconH = Math.max(8, h - pad * 2);
        int iconX = x + (w - iconW) / 2;
        int iconY = y + (h - iconH) / 2;

        if (isTextureAvailable()) {
            RenderSystem.enableBlend();
            RenderSystem.setShaderColor(1.0F, 1.0F, 1.0F, this.active ? 1.0F : 0.5F);
            graphics.blit(ICON_TEXTURE, iconX, iconY, iconW, iconH, 0.0F, 0.0F, 128, 128, 128, 128);
            RenderSystem.setShaderColor(1.0F, 1.0F, 1.0F, 1.0F);
        } else {
            // Safe geometric vector fallback if texture asset is ever missing
            graphics.fill(iconX + 1, iconY + 1, iconX + iconW - 1, iconY + iconH - 1, FALLBACK_RING);
            graphics.fill(iconX + 4, iconY + 3, iconX + iconW - 3, iconY + 5, FALLBACK_GLYPH);
            graphics.fill(iconX + 3, iconY + 4, iconX + 5, iconY + iconH - 4, FALLBACK_GLYPH);
            graphics.fill(iconX + 4, iconY + iconH - 5, iconX + iconW - 3, iconY + iconH - 3, FALLBACK_GLYPH);
        }

        graphics.renderOutline(x, y, w, h, highlight ? BORDER_HOVER : BORDER_NORMAL);
    }

    private boolean isTextureAvailable() {
        if (textureAvailableCache != null) {
            return textureAvailableCache;
        }
        try {
            Minecraft mc = Minecraft.getInstance();
            boolean present = mc != null
                    && mc.getResourceManager() != null
                    && mc.getResourceManager().getResource(ICON_TEXTURE).isPresent();
            textureAvailableCache = present;
            return present;
        } catch (Throwable t) {
            textureAvailableCache = Boolean.FALSE;
            return false;
        }
    }

    @Override
    protected void updateWidgetNarration(NarrationElementOutput narrationElementOutput) {
        this.defaultButtonNarrationText(narrationElementOutput);
    }
}
