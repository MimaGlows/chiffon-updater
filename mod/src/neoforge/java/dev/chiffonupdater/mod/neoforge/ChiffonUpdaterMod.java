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
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.nio.file.Path;
import java.util.function.BooleanSupplier;

/**
 * NeoForge client-only mod entry point ({@code dist = Dist.CLIENT}), shared across 1.21.1 and 26.x.
 */
@Mod(value = ChiffonUpdaterMod.MOD_ID, dist = Dist.CLIENT)
public final class ChiffonUpdaterMod {
    public static final String MOD_ID = ChiffonCore.MOD_ID;
    private static final Logger LOGGER = LoggerFactory.getLogger(ChiffonUpdaterMod.class);

    public ChiffonUpdaterMod(IEventBus modEventBus, ModContainer modContainer) {
        UpdaterFileLogger.installPlatformLogger(new Slf4jClientLogger("ChiffonUpdater"));
        Path gameDir = NeoForgeLoaderCompat.gameDir();
        executeStartupSequence(
                gameDir,
                () -> EarlyCommitLockGuard.guardClientStartup(gameDir),
                LauncherBypassPolicy::isManagedByLauncher,
                () -> McefStartupPreflight.ensureExecuted(gameDir, () -> NeoForgeLoaderCompat.isModLoadedInLoadingList("mcef")),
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
}
