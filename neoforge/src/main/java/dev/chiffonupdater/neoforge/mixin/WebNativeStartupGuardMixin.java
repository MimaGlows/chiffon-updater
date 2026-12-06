package dev.chiffonupdater.neoforge.mixin;

import dev.chiffonupdater.neoforge.client.runtime.McefStartupPreflight;
import org.spongepowered.asm.mixin.Mixin;
import org.spongepowered.asm.mixin.Pseudo;
import org.spongepowered.asm.mixin.injection.At;
import org.spongepowered.asm.mixin.injection.Inject;
import org.spongepowered.asm.mixin.injection.callback.CallbackInfoReturnable;

/**
 * Secondary defense-in-depth guard activated ONLY during a Chiffon-managed MCEF runtime recovery session.
 * Prevents native {@code CefApp.startup(String[])} from attempting to load missing/quarantined native
 * libraries during the recovery launch.
 */
@Pseudo
@Mixin(targets = "org.cef.CefApp", remap = false)
public abstract class WebNativeStartupGuardMixin {
    @Inject(method = "startup([Ljava/lang/String;)Z", at = @At("HEAD"), cancellable = true, require = 0, remap = false)
    private static void chiffon$skipNativeStartup(String[] args, CallbackInfoReturnable<Boolean> cir) {
        if (McefStartupPreflight.isManagedRecoveryActive()) {
            cir.setReturnValue(false);
        }
    }
}
