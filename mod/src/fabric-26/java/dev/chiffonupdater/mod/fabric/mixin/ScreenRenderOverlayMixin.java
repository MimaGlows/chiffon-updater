package dev.chiffonupdater.mod.fabric.mixin;

import dev.chiffonupdater.mod.client.ui.compat.UiCanvasAdapter;
import dev.chiffonupdater.mod.fabric.client.FabricClientBootstrap;
import net.minecraft.client.Minecraft;
import net.minecraft.client.gui.GuiGraphicsExtractor;
import net.minecraft.client.gui.screens.Screen;
import net.minecraft.client.gui.screens.TitleScreen;
import org.spongepowered.asm.mixin.Mixin;
import org.spongepowered.asm.mixin.injection.At;
import org.spongepowered.asm.mixin.injection.Inject;
import org.spongepowered.asm.mixin.injection.callback.CallbackInfo;

/**
 * Renders Chiffon's post-update {@code TitleScreen} toast banner on top of all screen widgets on MC 26.x
 * (priority {@code 1500}, matching NeoForge {@code ScreenEvent.Render.Post}).
 */
@Mixin(value = Screen.class, priority = 1500)
public abstract class ScreenRenderOverlayMixin {
    @Inject(method = "extractRenderState", at = @At("TAIL"))
    private void chiffon$onScreenRenderPost(GuiGraphicsExtractor guiGraphics, int mouseX, int mouseY, float partialTick, CallbackInfo ci) {
        if ((Object) this instanceof TitleScreen titleScreen && guiGraphics != null) {
            Minecraft mc = Minecraft.getInstance();
            if (mc != null && mc.font != null) {
                FabricClientBootstrap.onTitleScreenRenderPost(titleScreen, UiCanvasAdapter.wrap(guiGraphics, mc.font));
            }
        }
    }
}
