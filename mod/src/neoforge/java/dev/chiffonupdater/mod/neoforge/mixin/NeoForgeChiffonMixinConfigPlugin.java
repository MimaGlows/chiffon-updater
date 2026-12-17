package dev.chiffonupdater.mod.neoforge.mixin;

import dev.chiffonupdater.client.runtime.McefMixinGuardPolicy;
import dev.chiffonupdater.client.runtime.McefStartupPreflight;
import net.neoforged.api.distmarker.Dist;
import net.neoforged.fml.loading.FMLLoader;
import net.neoforged.fml.loading.FMLPaths;
import net.neoforged.fml.loading.LoadingModList;
import org.objectweb.asm.tree.ClassNode;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.spongepowered.asm.mixin.extensibility.IMixinConfigPlugin;
import org.spongepowered.asm.mixin.extensibility.IMixinInfo;

import java.nio.file.Path;
import java.util.List;
import java.util.Set;

/**
 * Thin NeoForge Mixin configuration plugin delegating early MCEF preflight &amp; guard activation policy
 * to {@link McefStartupPreflight} and {@link McefMixinGuardPolicy} in {@code :client-common}.
 */
public final class NeoForgeChiffonMixinConfigPlugin implements IMixinConfigPlugin {
    private static final Logger LOGGER = LoggerFactory.getLogger(NeoForgeChiffonMixinConfigPlugin.class);

    static final List<String> RECOVERY_GUARD_MIXINS = McefMixinGuardPolicy.RECOVERY_GUARD_MIXINS;

    private boolean applyRecoveryGuards;

    @Override
    public void onLoad(String mixinPackage) {
        this.applyRecoveryGuards = false;
        try {
            boolean isClient = FMLLoader.getDist() == Dist.CLIENT;
            if (!isClient) {
                return;
            }
            LoadingModList modList = LoadingModList.get();
            boolean mcefInstalled = modList != null && modList.getModFileById("mcef") != null;
            if (!mcefInstalled) {
                return;
            }
            Path gameDir = FMLPaths.GAMEDIR.get();
            if (gameDir == null) {
                return;
            }
            McefStartupPreflight.PreflightReport report = McefStartupPreflight.ensureExecuted(gameDir, () -> true);
            this.applyRecoveryGuards = shouldActivateRecoveryGuards(true, true, report.managedRecoveryActive());
            if (this.applyRecoveryGuards) {
                LOGGER.info("[Chiffon Updater] Early Mixin preflight entered managed recovery mode; "
                        + "activating native runtime init guards for this session.");
            }
        } catch (Throwable t) {
            this.applyRecoveryGuards = false;
            try {
                LOGGER.warn("[Chiffon Updater] Early Mixin preflight encountered a non-fatal error: {}", t.getMessage());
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

    static List<String> resolveDynamicMixins(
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
