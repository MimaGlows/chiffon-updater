package dev.chiffonupdater.mod.neoforge.server;

import dev.chiffonupdater.client.runtime.DedicatedServerSleepGuard;
import dev.chiffonupdater.core.ChiffonCore;
import dev.chiffonupdater.mod.neoforge.NeoForgeLoaderCompat;
import net.neoforged.api.distmarker.Dist;
import net.neoforged.fml.common.Mod;
import org.slf4j.LoggerFactory;

import java.nio.file.Path;
import java.util.function.Consumer;

/**
 * Dedicated-server-only entry point ({@code dist = Dist.DEDICATED_SERVER}), shared across 1.21.1 and 26.x.
 *
 * <p>Strictly isolated from all Minecraft client UI/Screen classes.
 */
@Mod(value = ChiffonCore.MOD_ID, dist = Dist.DEDICATED_SERVER)
public final class ChiffonDedicatedServerEntry {
    public static final String CONFIG_RELATIVE_PATH = DedicatedServerSleepGuard.CONFIG_RELATIVE_PATH;

    public ChiffonDedicatedServerEntry() {
        var logger = LoggerFactory.getLogger(ChiffonCore.MOD_ID);
        checkConfigAndSleepSafely(NeoForgeLoaderCompat.gameDir(), logger::info);
    }

    public static boolean checkConfigAndSleepSafely(Path gameDir, Consumer<String> logSink) {
        return DedicatedServerSleepGuard.checkConfigAndSleepSafely(gameDir, logSink);
    }
}
