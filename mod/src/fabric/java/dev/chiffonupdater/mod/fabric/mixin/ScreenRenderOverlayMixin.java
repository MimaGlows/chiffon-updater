package dev.chiffonupdater.mod.fabric.mixin;

import dev.chiffonupdater.mod.fabric.client.FabricClientBootstrap;
import net.minecraft.client.gui.GuiGraphics;
import net.minecraft.client.gui.screens.Screen;
import net.minecraft.client.gui.screens.TitleScreen;
import org.spongepowered.asm.mixin.Mixin;
import org.spongepowered.asm.mixin.injection.At;
import org.spongepowered.asm.mixin.injection.Inject;
import org.spongepowered.asm.mixin.injection.callback.CallbackInfo;

/**
 * Renders Chiffon's post-update {@code TitleScreen} toast banner on top of all screen widgets
 * (priority {@code 1500}, matching NeoForge {@code ScreenEvent.Render.Post}).
 */
@Mixin(value = Screen.class, priority = 1500)
public abstract class ScreenRenderOverlayMixin {
    @Inject(method = "renderWithTooltip", at = @At("TAIL"))
    private void chiffon$onScreenRenderPost(GuiGraphics guiGraphics, int mouseX, int mouseY, float partialTick, CallbackInfo ci) {
        if ((Object) this instanceof TitleScreen titleScreen) {
            FabricClientBootstrap.onTitleScreenRenderPost(titleScreen, guiGraphics);
        }
    }
}
