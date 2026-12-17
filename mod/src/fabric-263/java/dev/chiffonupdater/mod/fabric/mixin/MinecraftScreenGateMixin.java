package dev.chiffonupdater.mod.fabric.mixin;

import dev.chiffonupdater.mod.fabric.client.FabricClientBootstrap;
import net.minecraft.client.Minecraft;
import net.minecraft.client.gui.Gui;
import net.minecraft.client.gui.screens.Screen;
import net.minecraft.client.gui.screens.TitleScreen;
import org.spongepowered.asm.mixin.Final;
import org.spongepowered.asm.mixin.Mixin;
import org.spongepowered.asm.mixin.Shadow;
import org.spongepowered.asm.mixin.injection.At;
import org.spongepowered.asm.mixin.injection.ModifyVariable;

/**
 * Intercepts {@link Gui#setScreen(Screen)} on Minecraft 26.3+ (where screen management moved from
 * {@code Minecraft} onto {@code Minecraft#gui}) before {@code Screen.init()} to enforce Chiffon's
 * startup update gate equivalently to NeoForge {@code ScreenEvent.Opening}.
 */
@Mixin(Gui.class)
public abstract class MinecraftScreenGateMixin {
    @Shadow
    @Final
    private Minecraft minecraft;

    @ModifyVariable(method = "setScreen", at = @At("HEAD"), argsOnly = true)
    private Screen chiffon$interceptScreenOpening(Screen screen) {
        if (screen instanceof TitleScreen) {
            return FabricClientBootstrap.interceptScreenOpening(screen);
        }
        if (screen == null && this.minecraft != null && this.minecraft.level == null && !FabricClientBootstrap.isGateCleared()) {
            return FabricClientBootstrap.interceptScreenOpening(new TitleScreen());
        }
        return screen;
    }
}
