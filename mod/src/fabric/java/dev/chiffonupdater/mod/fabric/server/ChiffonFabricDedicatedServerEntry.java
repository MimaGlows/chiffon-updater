package dev.chiffonupdater.mod.fabric.server;

import dev.chiffonupdater.client.runtime.DedicatedServerSleepGuard;
import dev.chiffonupdater.core.ChiffonCore;
import net.fabricmc.api.DedicatedServerModInitializer;
import net.fabricmc.loader.api.FabricLoader;
import org.slf4j.LoggerFactory;

import java.nio.file.Path;
import java.util.function.Consumer;

/**
 * Dedicated-server-only Fabric entry point (Scheme 5-2 safe sleep).
 *
 * <p>HARD INVARIANT: Must NEVER import or statically reference any {@code net.minecraft.client.*}
 * class or client UI/Screen type. Delegates safe-sleep logging to {@link DedicatedServerSleepGuard}.
 */
public final class ChiffonFabricDedicatedServerEntry implements DedicatedServerModInitializer {
    public static final String CONFIG_RELATIVE_PATH = DedicatedServerSleepGuard.CONFIG_RELATIVE_PATH;

    @Override
    public void onInitializeServer() {
        var logger = LoggerFactory.getLogger(ChiffonCore.MOD_ID);
        checkConfigAndSleepSafely(FabricLoader.getInstance().getGameDir(), logger::info);
    }

    public static boolean checkConfigAndSleepSafely(Path gameDir, Consumer<String> logSink) {
        return DedicatedServerSleepGuard.checkConfigAndSleepSafely(gameDir, logSink);
    }
}
