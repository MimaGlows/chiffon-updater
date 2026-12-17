package dev.chiffonupdater.mod.fabric.mixin;

import dev.chiffonupdater.mod.fabric.client.FabricClientBootstrap;
import net.minecraft.client.gui.screens.TitleScreen;
import org.spongepowered.asm.mixin.Mixin;
import org.spongepowered.asm.mixin.injection.At;
import org.spongepowered.asm.mixin.injection.Inject;
import org.spongepowered.asm.mixin.injection.callback.CallbackInfo;

/**
 * Injects Chiffon's single top-right icon button and overlap diagnostics after {@link TitleScreen#init()}
 * completes (priority {@code 1500} runs after default-priority layout mods such as FancyMenu).
 */
@Mixin(value = TitleScreen.class, priority = 1500)
public abstract class TitleScreenInitMixin {
    @Inject(method = "init()V", at = @At("TAIL"))
    private void chiffon$onTitleScreenInitPost(CallbackInfo ci) {
        FabricClientBootstrap.onTitleScreenInitPost((TitleScreen) (Object) this);
    }
}
