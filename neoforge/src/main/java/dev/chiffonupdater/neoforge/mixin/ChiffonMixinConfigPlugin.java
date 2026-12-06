package dev.chiffonupdater.neoforge.mixin;

import dev.chiffonupdater.neoforge.client.runtime.McefStartupPreflight;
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
 * Earliest-stage NeoForge Mixin configuration plugin for Chiffon Updater.
 *
 * <p>Runs during Mixin bootstrap strictly BEFORE {@code net.minecraft.client.main.Main},
 * {@code Minecraft.<init>}, and any third-party native web runtime download/init hooks.
 *
 * <p>Strict safety invariants:
 * <ul>
 *   <li>ZERO references to {@code net.minecraft.*} or {@code com.mojang.*} classes</li>
 *   <li>All preflight I/O is wrapped in defensive exception handling so it can never block boot</li>
 *   <li>When MCEF is not installed, or native libraries are healthy, or running on a dedicated server,
 *       returns an empty mixin list so zero optional classes are ever targeted</li>
 *   <li>Never short-circuits {@code MCEFDownloadManager.downloadJavaCef()} (relies on
 *       {@code skip-download=true} so {@code MCEFDownloadListener.INSTANCE.setDone(true)} always runs)</li>
 * </ul>
 */
public final class ChiffonMixinConfigPlugin implements IMixinConfigPlugin {
    private static final Logger LOGGER = LoggerFactory.getLogger(ChiffonMixinConfigPlugin.class);

    static final List<String> RECOVERY_GUARD_MIXINS = List.of(
            "WebRuntimeInitGuardMixin",
            "WebNativeStartupGuardMixin"
    );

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
            McefStartupPreflight.PreflightReport report = McefStartupPreflight.ensureExecuted(gameDir);
            this.applyRecoveryGuards = shouldActivateRecoveryGuards(true, true, report.managedRecoveryActive());
            if (this.applyRecoveryGuards) {
                LOGGER.info("[Chiffon Updater] Early Mixin preflight entered managed recovery mode; "
                        + "activating native runtime init guards for this session.");
            }
        } catch (Throwable t) {
            // Defensive: never allow preflight I/O or loader anomalies to disrupt Mixin initialization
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
        return isClient && mcefInstalled && managedRecoveryActive;
    }

    static List<String> resolveDynamicMixins(
            boolean isClient,
            boolean mcefInstalled,
            boolean managedRecoveryActive
    ) {
        return shouldActivateRecoveryGuards(isClient, mcefInstalled, managedRecoveryActive)
                ? RECOVERY_GUARD_MIXINS
                : List.of();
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
