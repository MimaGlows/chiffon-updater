package dev.chiffonupdater.client.runtime;

import java.util.List;

/**
 * Pure-Java decision policy governing early Mixin native-runtime recovery guards when MCEF
 * is under Chiffon managed recovery.
 *
 * <p>Never includes any download-short-circuit mixin so MCEF's own {@code MCEFDownloadListener.setDone(true)}
 * always runs cleanly when {@code skip-download=true} is set.
 */
public final class McefMixinGuardPolicy {
    public static final List<String> RECOVERY_GUARD_MIXINS = List.of(
            "WebRuntimeInitGuardMixin",
            "WebNativeStartupGuardMixin"
    );

    private McefMixinGuardPolicy() {
    }

    public static boolean shouldActivateRecoveryGuards(
            boolean isClient,
            boolean mcefInstalled,
            boolean managedRecoveryActive
    ) {
        return isClient && mcefInstalled && managedRecoveryActive;
    }

    public static List<String> resolveDynamicMixins(
            boolean isClient,
            boolean mcefInstalled,
            boolean managedRecoveryActive
    ) {
        return shouldActivateRecoveryGuards(isClient, mcefInstalled, managedRecoveryActive)
                ? RECOVERY_GUARD_MIXINS
                : List.of();
    }
}
