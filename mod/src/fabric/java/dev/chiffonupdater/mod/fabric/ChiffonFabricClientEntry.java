package dev.chiffonupdater.mod.fabric;

import dev.chiffonupdater.client.runtime.EarlyCommitLockGuard;
import dev.chiffonupdater.client.runtime.McefStartupPreflight;
import dev.chiffonupdater.client.runtime.UpdaterFileLogger;
import dev.chiffonupdater.core.ChiffonCore;
import dev.chiffonupdater.core.launcher.LauncherBypassPolicy;
import dev.chiffonupdater.mod.client.port.Slf4jClientLogger;
import dev.chiffonupdater.mod.fabric.client.FabricClientBootstrap;
import net.fabricmc.api.ClientModInitializer;
import net.fabricmc.loader.api.FabricLoader;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.nio.file.Path;
import java.util.function.BooleanSupplier;

/**
 * Fabric client-only entry point ({@code entrypoints.client}).
 *
 * <p>Route A (100% pure Mixin, zero Fabric API dependency): enforces identical startup ordering
 * to NeoForge, running {@link EarlyCommitLockGuard} strictly before {@link LauncherBypassPolicy}.
 */
public final class ChiffonFabricClientEntry implements ClientModInitializer {
    public static final String MOD_ID = ChiffonCore.MOD_ID;
    private static final Logger LOGGER = LoggerFactory.getLogger(ChiffonFabricClientEntry.class);

    @Override
    public void onInitializeClient() {
        UpdaterFileLogger.installPlatformLogger(new Slf4jClientLogger("ChiffonUpdater"));
        Path gameDir = FabricLoader.getInstance().getGameDir().toAbsolutePath().normalize();
        executeStartupSequence(
                gameDir,
                () -> EarlyCommitLockGuard.guardClientStartup(gameDir),
                LauncherBypassPolicy::isManagedByLauncher,
                () -> McefStartupPreflight.ensureExecuted(gameDir, ChiffonFabricClientEntry::isMcefLoaded),
                FabricClientBootstrap::init
        );
    }

    /**
     * Ordered startup sequence verifiable in unit tests:
     * <ol>
     *   <li>Always run read-only active helper commit lock check FIRST (even under launcher bypass)</li>
     *   <li>Check {@code -Dchiffon.managedByLauncher=true} silent bypass</li>
     *   <li>Run idempotent MCEF startup preflight fallback when not bypassed</li>
     *   <li>Initialize Fabric client UI bootstrap</li>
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

    private static boolean isMcefLoaded() {
        try {
            return FabricLoader.getInstance().isModLoaded("mcef");
        } catch (Throwable ignored) {
            return false;
        }
    }
}
