package dev.chiffonupdater.mod.neoforge;

import dev.chiffonupdater.mod.neoforge.server.ChiffonDedicatedServerEntry;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * NeoForge startup ordering and dedicated-server safe sleep tests.
 */
class NeoForgeStartupAndServerTest {

    @Test
    void modStartupSequenceAlwaysRunsEarlyCommitLockGuardBeforeLauncherBypass(@TempDir Path tempDir) {
        List<String> orderWhenBypassed = new ArrayList<>();
        ChiffonUpdaterMod.executeStartupSequence(
                tempDir,
                () -> orderWhenBypassed.add("early_lock_guard"),
                () -> {
                    orderWhenBypassed.add("launcher_bypass_check");
                    return true;
                },
                () -> orderWhenBypassed.add("mcef_preflight"),
                () -> orderWhenBypassed.add("client_bootstrap")
        );
        assertEquals(
                List.of("early_lock_guard", "launcher_bypass_check", "client_bootstrap"),
                orderWhenBypassed,
                "EarlyCommitLockGuard MUST execute before LauncherBypassPolicy and skip MCEF preflight when bypassed"
        );

        List<String> orderNormal = new ArrayList<>();
        ChiffonUpdaterMod.executeStartupSequence(
                tempDir,
                () -> orderNormal.add("early_lock_guard"),
                () -> {
                    orderNormal.add("launcher_bypass_check");
                    return false;
                },
                () -> orderNormal.add("mcef_preflight"),
                () -> orderNormal.add("client_bootstrap")
        );
        assertEquals(
                List.of("early_lock_guard", "launcher_bypass_check", "mcef_preflight", "client_bootstrap"),
                orderNormal
        );
    }

    @Test
    void dedicatedServerEntrySleepsSafelyWithoutConfigOrClientClasses(@TempDir Path tempDir) {
        List<String> logs = new ArrayList<>();
        assertFalse(ChiffonDedicatedServerEntry.checkConfigAndSleepSafely(tempDir, logs::add));
        assertEquals(1, logs.size());
        assertTrue(logs.get(0).contains("config/chiffon-updater.json"));
        assertTrue(logs.get(0).contains("sync-server"));
    }
}
