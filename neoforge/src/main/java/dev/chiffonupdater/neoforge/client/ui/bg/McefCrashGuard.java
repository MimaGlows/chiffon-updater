package dev.chiffonupdater.neoforge.client.ui.bg;

import dev.chiffonupdater.core.config.UserPreferences;
import dev.chiffonupdater.core.config.UserPreferencesStore;
import dev.chiffonupdater.core.download.AtomicFileOps;
import dev.chiffonupdater.core.json.JsonParseException;
import dev.chiffonupdater.core.json.JsonValue;
import dev.chiffonupdater.core.json.JsonWriter;
import dev.chiffonupdater.core.json.StrictJsonParser;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.Objects;

/**
 * Pure-Java crash-loop circuit breaker for optional MCEF native background rendering (F-09 / C16).
 *
 * <p>Records a lightweight sentinel at {@code <instance>/.chiffon-mcef-guard.json} (protected in
 * {@code PathSafetyPolicy} so staging cleanup never wipes it) before MCEF browser creation and clears
 * it as soon as the first frame renders (or on clean close). If {@value #MAX_CONSECUTIVE_CRASHES}
 * consecutive unclean native crashes occur during MCEF initialization, automatically persists
 * {@code disable_web_background = true} into {@code config/chiffon-updater-user.json} so subsequent
 * launches fall back cleanly to the image slideshow.
 */
public final class McefCrashGuard {
    public static final int MAX_CONSECUTIVE_CRASHES = 2;
    public static final String GUARD_FILENAME = ".chiffon-mcef-guard.json";

    private McefCrashGuard() {
    }

    public static Path guardFilePath(Path instanceRoot) {
        Objects.requireNonNull(instanceRoot, "instanceRoot");
        return instanceRoot.toAbsolutePath().normalize()
                .resolve(GUARD_FILENAME);
    }

    /**
     * Records a new MCEF startup attempt before initializing the native browser.
     *
     * @return {@code true} if the crash threshold has been reached and web background has been auto-disabled
     *         (caller MUST skip MCEF and use the slideshow fallback); {@code false} if MCEF startup may proceed.
     */
    public static boolean recordAttemptAndCheckAutoDisable(Path instanceRoot) {
        Path guardFile = guardFilePath(instanceRoot);
        int priorUnclean = readUncleanCount(guardFile);
        if (priorUnclean >= MAX_CONSECUTIVE_CRASHES) {
            autoDisableWebBackgroundQuietly(instanceRoot);
            AtomicFileOps.deleteQuietly(guardFile);
            return true;
        }
        writeUncleanCountQuietly(guardFile, priorUnclean + 1);
        return false;
    }

    /**
     * Clears the unclean-start sentinel once MCEF successfully renders its first frame or closes cleanly.
     */
    public static void markHealthy(Path instanceRoot) {
        if (instanceRoot == null) {
            return;
        }
        AtomicFileOps.deleteQuietly(guardFilePath(instanceRoot));
    }

    public static int readUncleanCount(Path guardFile) {
        if (guardFile == null || !Files.isRegularFile(guardFile)) {
            return 0;
        }
        try {
            JsonValue.JsonObject obj = StrictJsonParser.parseObject(Files.readAllBytes(guardFile));
            JsonValue val = obj.get("unclean_starts");
            if (val instanceof JsonValue.JsonNumber n && n.isInteger()) {
                return Math.max(0, n.asIntExact());
            }
        } catch (IOException | JsonParseException | IllegalArgumentException ignored) {
        }
        return 0;
    }

    private static void writeUncleanCountQuietly(Path guardFile, int count) {
        try {
            Map<String, JsonValue> obj = new LinkedHashMap<>();
            obj.put("unclean_starts", JsonValue.JsonNumber.of(count));
            AtomicFileOps.writeAtomically(guardFile, JsonWriter.writeCompact(new JsonValue.JsonObject(obj))
                    .getBytes(java.nio.charset.StandardCharsets.UTF_8));
        } catch (IOException ignored) {
        }
    }

    private static void autoDisableWebBackgroundQuietly(Path instanceRoot) {
        try {
            UserPreferences current = UserPreferencesStore.load(instanceRoot).preferences();
            if (!current.disableWebBackground()) {
                UserPreferencesStore.save(instanceRoot, current.withDisableWebBackground(true));
            }
        } catch (IOException ignored) {
        }
    }
}
