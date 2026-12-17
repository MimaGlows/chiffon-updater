package dev.chiffonupdater.mod.fabric.mixin;

import dev.chiffonupdater.mod.fabric.client.FabricClientBootstrap;
import net.minecraft.client.Minecraft;
import net.minecraft.client.MouseHandler;
import net.minecraft.client.gui.screens.Screen;
import org.spongepowered.asm.mixin.Final;
import org.spongepowered.asm.mixin.Mixin;
import org.spongepowered.asm.mixin.Shadow;
import org.spongepowered.asm.mixin.injection.At;
import org.spongepowered.asm.mixin.injection.Inject;
import org.spongepowered.asm.mixin.injection.callback.CallbackInfo;

/**
 * High-priority ({@code priority = 500}) mouse press interceptor for Minecraft 1.21.1 ensuring Chiffon's
 * top-right {@code TitleScreen} icon button receives left-clicks before FancyMenu or other default-priority
 * overlay handlers consume the event (UI-002 / REQ-MENU-001).
 */
@Mixin(value = MouseHandler.class, priority = 500)
public abstract class ScreenClickInterceptMixin {
    @Shadow
    @Final
    private Minecraft minecraft;

    @Shadow
    private double xpos;

    @Shadow
    private double ypos;

    @Inject(method = "onPress", at = @At("HEAD"), cancellable = true)
    private void chiffon$onMousePressPre(long windowPointer, int button, int action, int modifiers, CallbackInfo ci) {
        // GLFW_PRESS == 1, GLFW_MOUSE_BUTTON_LEFT == 0
        if (action != 1 || button != 0 || this.minecraft == null) {
            return;
        }
        if (windowPointer != this.minecraft.getWindow().getWindow() || this.minecraft.getOverlay() != null) {
            return;
        }
        Screen screen = this.minecraft.screen;
        if (screen == null) {
            return;
        }
        int screenWidth = this.minecraft.getWindow().getScreenWidth();
        int screenHeight = this.minecraft.getWindow().getScreenHeight();
        if (screenWidth <= 0 || screenHeight <= 0) {
            return;
        }
        double mouseX = this.xpos * (double) this.minecraft.getWindow().getGuiScaledWidth() / (double) screenWidth;
        double mouseY = this.ypos * (double) this.minecraft.getWindow().getGuiScaledHeight() / (double) screenHeight;
        if (FabricClientBootstrap.onMouseButtonPressedPre(screen, mouseX, mouseY, button)) {
            ci.cancel();
        }
    }
}
