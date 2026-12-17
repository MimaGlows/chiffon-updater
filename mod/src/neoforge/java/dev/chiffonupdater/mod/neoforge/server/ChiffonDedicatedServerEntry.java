package dev.chiffonupdater.mod.neoforge.server;

import dev.chiffonupdater.client.runtime.DedicatedServerSleepGuard;
import dev.chiffonupdater.core.ChiffonCore;
import net.neoforged.api.distmarker.Dist;
import net.neoforged.fml.common.Mod;
import net.neoforged.fml.loading.FMLPaths;
import org.slf4j.LoggerFactory;

import java.nio.file.Path;
import java.util.function.Consumer;

/**
 * Dedicated-server-only entry point ({@code dist = Dist.DEDICATED_SERVER}).
 *
 * <p>Strictly isolated from all Minecraft client UI/Screen classes. Delegates safe-sleep logic to
 * {@link DedicatedServerSleepGuard} in {@code :client-common}.
 */
@Mod(value = ChiffonCore.MOD_ID, dist = Dist.DEDICATED_SERVER)
public final class ChiffonDedicatedServerEntry {
    public static final String CONFIG_RELATIVE_PATH = DedicatedServerSleepGuard.CONFIG_RELATIVE_PATH;

    public ChiffonDedicatedServerEntry() {
        var logger = LoggerFactory.getLogger(ChiffonCore.MOD_ID);
        checkConfigAndSleepSafely(FMLPaths.GAMEDIR.get(), logger::info);
    }

    public static boolean checkConfigAndSleepSafely(Path gameDir, Consumer<String> logSink) {
        return DedicatedServerSleepGuard.checkConfigAndSleepSafely(gameDir, logSink);
    }
}
