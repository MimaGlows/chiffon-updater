package dev.chiffonupdater.neoforge.mixin;

import dev.chiffonupdater.neoforge.client.runtime.McefStartupPreflight;
import org.spongepowered.asm.mixin.Mixin;
import org.spongepowered.asm.mixin.Pseudo;
import org.spongepowered.asm.mixin.injection.At;
import org.spongepowered.asm.mixin.injection.Inject;
import org.spongepowered.asm.mixin.injection.callback.CallbackInfo;
import org.spongepowered.asm.mixin.injection.callback.CallbackInfoReturnable;

/**
 * Dynamically activated ONLY during a Chiffon-managed MCEF runtime recovery session (when MCEF is installed
 * and its native libraries are missing/corrupt). Safely skips {@code MCEF.initialize()} for the current launch
 * so the client enters Chiffon's update screen cleanly without crashing on missing native DLLs.
 */
@Pseudo
@Mixin(targets = "com.cinemamod.mcef.MCEF", remap = false)
public abstract class WebRuntimeInitGuardMixin {
    @Inject(method = "initialize()Z", at = @At("HEAD"), cancellable = true, require = 0, remap = false)
    private static void chiffon$skipInitializeBool(CallbackInfoReturnable<Boolean> cir) {
        if (McefStartupPreflight.isManagedRecoveryActive()) {
            cir.setReturnValue(false);
        }
    }

    @Inject(method = "initialize()V", at = @At("HEAD"), cancellable = true, require = 0, remap = false)
    private static void chiffon$skipInitializeVoid(CallbackInfo ci) {
        if (McefStartupPreflight.isManagedRecoveryActive()) {
            ci.cancel();
        }
    }
}
