package dev.chiffonupdater.neoforge.server;

import dev.chiffonupdater.core.ChiffonCore;
import net.neoforged.api.distmarker.Dist;
import net.neoforged.fml.common.Mod;
import net.neoforged.fml.loading.FMLPaths;
import org.slf4j.LoggerFactory;

import java.nio.file.Files;
import java.nio.file.Path;
import java.util.function.Consumer;

/**
 * Dedicated-server-only entry point ({@code dist = Dist.DEDICATED_SERVER}).
 *
 * <p>Strictly isolated from all Minecraft client UI/Screen classes. When {@code config/chiffon-updater.json}
 * is absent on a dedicated server, logs a clear notice and sleeps safely without blocking server startup.
 */
@Mod(value = ChiffonCore.MOD_ID, dist = Dist.DEDICATED_SERVER)
public final class ChiffonDedicatedServerEntry {
    public static final String CONFIG_RELATIVE_PATH = "config/chiffon-updater.json";

    public ChiffonDedicatedServerEntry() {
        var logger = LoggerFactory.getLogger(ChiffonCore.MOD_ID);
        checkConfigAndSleepSafely(FMLPaths.GAMEDIR.get(), logger::info);
    }

    /**
     * Pure helper testable without launching a dedicated server JVM or SLF4J runtime.
     */
    public static boolean checkConfigAndSleepSafely(Path gameDir, Consumer<String> logSink) {
        Path configPath = gameDir.toAbsolutePath().normalize().resolve(CONFIG_RELATIVE_PATH);
        if (Files.notExists(configPath)) {
            if (logSink != null) {
                logSink.accept("[Chiffon Updater] Dedicated server detected and '" + CONFIG_RELATIVE_PATH
                        + "' was not found. Sleeping safely without touching any client UI or blocking server startup. "
                        + "Use 'chiffon-updater-tools sync-server' to synchronize dedicated servers.");
            }
            return false;
        }
        if (logSink != null) {
            logSink.accept("[Chiffon Updater] Dedicated server detected; in-game updater UI is client-only and remains inactive on servers.");
        }
        return true;
    }
}
