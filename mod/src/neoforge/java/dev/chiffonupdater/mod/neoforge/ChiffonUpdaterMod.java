package dev.chiffonupdater.mod.neoforge;

import dev.chiffonupdater.client.runtime.EarlyCommitLockGuard;
import dev.chiffonupdater.client.runtime.McefStartupPreflight;
import dev.chiffonupdater.client.runtime.UpdaterFileLogger;
import dev.chiffonupdater.core.ChiffonCore;
import dev.chiffonupdater.core.launcher.LauncherBypassPolicy;
import dev.chiffonupdater.mod.client.port.Slf4jClientLogger;
import dev.chiffonupdater.mod.neoforge.client.ClientBootstrap;
import net.neoforged.api.distmarker.Dist;
import net.neoforged.bus.api.IEventBus;
import net.neoforged.fml.ModContainer;
import net.neoforged.fml.common.Mod;
import net.neoforged.fml.loading.FMLPaths;
import net.neoforged.fml.loading.LoadingModList;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.nio.file.Path;
import java.util.function.BooleanSupplier;

/**
 * NeoForge client-only mod entry point ({@code dist = Dist.CLIENT}).
 *
 * <p>Dedicated-Server Safe: NeoForge ignores this entry point on dedicated servers, and all
 * Minecraft client UI/rendering classes remain strictly isolated under client packages.
 */
@Mod(value = ChiffonUpdaterMod.MOD_ID, dist = Dist.CLIENT)
public final class ChiffonUpdaterMod {
    public static final String MOD_ID = ChiffonCore.MOD_ID;
    private static final Logger LOGGER = LoggerFactory.getLogger(ChiffonUpdaterMod.class);

    public ChiffonUpdaterMod(IEventBus modEventBus, ModContainer modContainer) {
        UpdaterFileLogger.installPlatformLogger(new Slf4jClientLogger("ChiffonUpdater"));
        executeStartupSequence(
                FMLPaths.GAMEDIR.get(),
                () -> EarlyCommitLockGuard.guardClientStartup(FMLPaths.GAMEDIR.get()),
                LauncherBypassPolicy::isManagedByLauncher,
                () -> McefStartupPreflight.ensureExecuted(FMLPaths.GAMEDIR.get(), ChiffonUpdaterMod::isMcefInstalledInLoadingModList),
                () -> ClientBootstrap.init(modContainer)
        );
    }

    /**
     * Ordered startup sequence verifiable in unit tests:
     * <ol>
     *   <li>Always run read-only active helper commit lock check FIRST (even under launcher bypass)</li>
     *   <li>Check {@code -Dchiffon.managedByLauncher=true} silent bypass</li>
     *   <li>Run idempotent MCEF startup preflight fallback when not bypassed</li>
     *   <li>Initialize client UI hooks</li>
     * </ol>
     */
    static void executeStartupSequence(
            Path gameDir,
            Runnable earlyLockGuard,
            BooleanSupplier managedByLauncherProbe,
            Runnable mcefPreflight,
            Runnable clientBootstrapInit
    ) {
        earlyLockGuard.run();
        if (managedByLauncherProbe.getAsBoolean()) {
            LOGGER.info(LauncherBypassPolicy.bypassLogMessage());
            clientBootstrapInit.run();
            return;
        }
        mcefPreflight.run();
        clientBootstrapInit.run();
    }

    private static boolean isMcefInstalledInLoadingModList() {
        try {
            LoadingModList list = LoadingModList.get();
            return list != null && list.getModFileById("mcef") != null;
        } catch (Throwable ignored) {
            return false;
        }
    }
}
