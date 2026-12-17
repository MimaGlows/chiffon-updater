package dev.chiffonupdater.mod.fabric.mixin;

import dev.chiffonupdater.client.runtime.McefMixinGuardPolicy;
import dev.chiffonupdater.client.runtime.McefStartupPreflight;
import net.fabricmc.api.EnvType;
import net.fabricmc.loader.api.FabricLoader;
import org.objectweb.asm.tree.ClassNode;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.spongepowered.asm.mixin.extensibility.IMixinConfigPlugin;
import org.spongepowered.asm.mixin.extensibility.IMixinInfo;

import java.nio.file.Path;
import java.util.List;
import java.util.Set;

/**
 * Thin Fabric Mixin configuration plugin dedicated exclusively to the dynamic MCEF recovery mixin config.
 *
 * <p>Strictly isolated from permanent client UI/resource mixins (which live in a separate ungated
 * client mixin config) and strictly free of any {@code net.minecraft.*}, {@code com.mojang.*},
 * or {@code com.cinemamod.*} references.
 */
public final class FabricChiffonMixinConfigPlugin implements IMixinConfigPlugin {
    private static final Logger LOGGER = LoggerFactory.getLogger(FabricChiffonMixinConfigPlugin.class);

    static final List<String> RECOVERY_GUARD_MIXINS = McefMixinGuardPolicy.RECOVERY_GUARD_MIXINS;

    private boolean applyRecoveryGuards;

    @Override
    public void onLoad(String mixinPackage) {
        this.applyRecoveryGuards = false;
        try {
            FabricLoader loader = FabricLoader.getInstance();
            boolean isClient = loader.getEnvironmentType() == EnvType.CLIENT;
            if (!isClient) {
                return;
            }
            boolean mcefInstalled = loader.isModLoaded("mcef");
            if (!mcefInstalled) {
                return;
            }
            Path gameDir = loader.getGameDir();
            if (gameDir == null) {
                return;
            }
            McefStartupPreflight.PreflightReport report = McefStartupPreflight.ensureExecuted(gameDir, () -> true);
            this.applyRecoveryGuards = shouldActivateRecoveryGuards(true, true, report.managedRecoveryActive());
            if (this.applyRecoveryGuards) {
                LOGGER.info("[Chiffon Updater] Early Fabric Mixin preflight entered managed recovery mode; "
                        + "activating native runtime init guards for this session.");
            }
        } catch (Throwable t) {
            this.applyRecoveryGuards = false;
            try {
                LOGGER.warn("[Chiffon Updater] Early Fabric Mixin preflight encountered a non-fatal error: {}", t.getMessage());
            } catch (Throwable ignored) {
            }
        }
    }

    static boolean shouldActivateRecoveryGuards(
            boolean isClient,
            boolean mcefInstalled,
            boolean managedRecoveryActive
    ) {
        return McefMixinGuardPolicy.shouldActivateRecoveryGuards(isClient, mcefInstalled, managedRecoveryActive);
    }

    public static List<String> resolveDynamicMixins(
            boolean isClient,
            boolean mcefInstalled,
            boolean managedRecoveryActive
    ) {
        return McefMixinGuardPolicy.resolveDynamicMixins(isClient, mcefInstalled, managedRecoveryActive);
    }

    @Override
    public String getRefMapperConfig() {
        return null;
    }

    @Override
    public boolean shouldApplyMixin(String targetClassName, String mixinClassName) {
        return this.applyRecoveryGuards;
    }

    @Override
    public void acceptTargets(Set<String> myTargets, Set<String> otherTargets) {
    }

    @Override
    public List<String> getMixins() {
        return this.applyRecoveryGuards ? RECOVERY_GUARD_MIXINS : List.of();
    }

    @Override
    public void preApply(String targetClassName, ClassNode targetClass, String mixinClassName, IMixinInfo mixinInfo) {
    }

    @Override
    public void postApply(String targetClassName, ClassNode targetClass, String mixinClassName, IMixinInfo mixinInfo) {
    }
}
