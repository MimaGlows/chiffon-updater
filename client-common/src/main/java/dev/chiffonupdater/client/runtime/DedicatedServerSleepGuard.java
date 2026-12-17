package dev.chiffonupdater.client.runtime;

import java.nio.file.Files;
import java.nio.file.Path;
import java.util.function.Consumer;

/**
 * Pure-Java dedicated server safe-sleep guard shared across NeoForge and future Fabric server entries.
 * Never touches client UI classes and never blocks dedicated server startup.
 */
public final class DedicatedServerSleepGuard {
    public static final String CONFIG_RELATIVE_PATH = "config/chiffon-updater.json";

    private DedicatedServerSleepGuard() {
    }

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
