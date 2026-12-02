package dev.chiffonupdater.neoforge;

import dev.chiffonupdater.core.config.UserPreferences;
import dev.chiffonupdater.core.config.UserPreferencesStore;
import dev.chiffonupdater.neoforge.client.ui.bg.McefCrashGuard;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.nio.file.Files;
import java.nio.file.Path;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

class McefCrashGuardTest {

    @Test
    void f09_autoDisablesWebBackgroundAfterTwoConsecutiveUncleanStarts(@TempDir Path instanceRoot) throws Exception {
        // Attempt 1 (unclean crash — markHealthy never called)
        assertFalse(McefCrashGuard.recordAttemptAndCheckAutoDisable(instanceRoot));
        assertEquals(1, McefCrashGuard.readUncleanCount(McefCrashGuard.guardFilePath(instanceRoot)));

        // Attempt 2 (unclean crash — markHealthy never called)
        assertFalse(McefCrashGuard.recordAttemptAndCheckAutoDisable(instanceRoot));
        assertEquals(2, McefCrashGuard.readUncleanCount(McefCrashGuard.guardFilePath(instanceRoot)));

        // Attempt 3 -> threshold reached -> auto-disables web background in chiffon-updater-user.json
        assertTrue(McefCrashGuard.recordAttemptAndCheckAutoDisable(instanceRoot));
        assertFalse(Files.exists(McefCrashGuard.guardFilePath(instanceRoot)));
        UserPreferences prefs = UserPreferencesStore.load(instanceRoot).preferences();
        assertTrue(prefs.disableWebBackground(), "disable_web_background must be persisted as true after repeated MCEF crashes");
    }

    @Test
    void f09_markHealthyClearsCrashCounter(@TempDir Path instanceRoot) {
        assertFalse(McefCrashGuard.recordAttemptAndCheckAutoDisable(instanceRoot));
        assertEquals(1, McefCrashGuard.readUncleanCount(McefCrashGuard.guardFilePath(instanceRoot)));

        McefCrashGuard.markHealthy(instanceRoot);
        assertEquals(0, McefCrashGuard.readUncleanCount(McefCrashGuard.guardFilePath(instanceRoot)));
    }
}
