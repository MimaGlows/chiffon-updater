package dev.chiffonupdater.neoforge;

import dev.chiffonupdater.core.ChiffonCore;
import dev.chiffonupdater.core.launcher.LauncherBypassPolicy;
import dev.chiffonupdater.neoforge.client.ClientBootstrap;
import dev.chiffonupdater.neoforge.client.runtime.EarlyCommitLockGuard;
import dev.chiffonupdater.neoforge.client.runtime.McefStartupPreflight;
import net.neoforged.api.distmarker.Dist;
import net.neoforged.bus.api.IEventBus;
import net.neoforged.fml.ModContainer;
import net.neoforged.fml.common.Mod;
import net.neoforged.fml.loading.FMLPaths;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

/**
 * NeoForge client-only mod entry point ({@code dist = Dist.CLIENT}).
 *
 * <p>Dedicated-Server Safe: NeoForge ignores this entry point on dedicated servers, and all
 * Minecraft client UI/rendering classes remain strictly isolated under {@code dev.chiffonupdater.neoforge.client.*}.
 */
@Mod(value = ChiffonUpdaterMod.MOD_ID, dist = Dist.CLIENT)
public final class ChiffonUpdaterMod {
    public static final String MOD_ID = ChiffonCore.MOD_ID;
    private static final Logger LOGGER = LoggerFactory.getLogger(ChiffonUpdaterMod.class);

    public ChiffonUpdaterMod(IEventBus modEventBus, ModContainer modContainer) {
        if (LauncherBypassPolicy.isManagedByLauncher()) {
            LOGGER.info(LauncherBypassPolicy.bypassLogMessage());
            ClientBootstrap.init(modContainer);
            return;
        }
        // P1-4: Detect active helper commit lock at earliest mod construction time before FMLClientSetup/TitleScreen
        EarlyCommitLockGuard.guardClientStartup(FMLPaths.GAMEDIR.get());
        // Idempotent fallback: McefStartupPreflight normally runs much earlier inside ChiffonMixinConfigPlugin.onLoad()
        McefStartupPreflight.ensureExecuted(FMLPaths.GAMEDIR.get());
        ClientBootstrap.init(modContainer);
    }
}
