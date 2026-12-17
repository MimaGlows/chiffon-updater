package dev.chiffonupdater.mod.fabric.mixin;

import dev.chiffonupdater.mod.fabric.client.FabricClientBootstrap;
import net.minecraft.client.Minecraft;
import net.minecraft.client.gui.screens.Screen;
import net.minecraft.client.gui.screens.TitleScreen;
import org.spongepowered.asm.mixin.Mixin;
import org.spongepowered.asm.mixin.injection.At;
import org.spongepowered.asm.mixin.injection.ModifyVariable;

/**
 * Intercepts {@link Minecraft#setScreen(Screen)} on Minecraft 1.21.1 before {@code Screen.init()}
 * to enforce Chiffon's startup update gate equivalently to NeoForge {@code ScreenEvent.Opening}.
 */
@Mixin(Minecraft.class)
public abstract class MinecraftScreenGateMixin {
    @ModifyVariable(method = "setScreen", at = @At("HEAD"), argsOnly = true)
    private Screen chiffon$interceptScreenOpening(Screen screen) {
        if (screen instanceof TitleScreen) {
            return FabricClientBootstrap.interceptScreenOpening(screen);
        }
        if (screen == null && ((Minecraft) (Object) this).level == null && !FabricClientBootstrap.isGateCleared()) {
            return FabricClientBootstrap.interceptScreenOpening(new TitleScreen());
        }
        return screen;
    }
}
