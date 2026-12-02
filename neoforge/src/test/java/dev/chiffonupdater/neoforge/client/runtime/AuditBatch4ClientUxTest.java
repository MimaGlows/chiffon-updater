package dev.chiffonupdater.neoforge.client.runtime;

import dev.chiffonupdater.core.crypto.Ed25519Keys;
import dev.chiffonupdater.core.tx.TransactionStager;
import dev.chiffonupdater.neoforge.client.ui.bg.McefCrashGuard;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.nio.channels.FileChannel;
import java.nio.channels.FileLock;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardOpenOption;
import java.security.KeyPair;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * Batch 4 client UX regressions:
 * - {@link McefCrashGuard} stores its sentinel at {@code <instance>/.chiffon-mcef-guard.json} (outside staging cleanup)
 * - {@link UpdateSessionController} detects an active helper {@code update.lock} and pauses on a clear
 *   non-crashing Retry state instead of spawning a duplicate helper or closing abruptly.
 */
class AuditBatch4ClientUxTest {

    @Test
    void mcefCrashGuardLivesAtInstanceRootOutsideStaging(@TempDir Path tempDir) {
        Path guard = McefCrashGuard.guardFilePath(tempDir);
        assertEquals(tempDir.toAbsolutePath().normalize().resolve(".chiffon-mcef-guard.json"), guard);
        assertFalse(guard.startsWith(tempDir.toAbsolutePath().normalize().resolve(TransactionStager.STAGING_ROOT_DIR)));
    }

    @Test
    void controllerDetectsHeldUpdateLockAndPausesCleanly(@TempDir Path tempDir) throws Exception {
        KeyPair keyA = Ed25519Keys.generateKeyPair();
        Path configFile = tempDir.resolve("config/chiffon-updater.json");
        Files.createDirectories(configFile.getParent());
        Files.writeString(configFile, """
                {
                  "config_version": 1,
                  "pack_name": "Lock Test Pack",
                  "release_url": "https://cdn.example.com/release.json",
                  "trusted_keys": [
                    { "key_id": "k1", "public_key": "%s" }
                  ],
                  "allowed_hosts": ["cdn.example.com"]
                }
                """.formatted(Ed25519Keys.encodePublicKeyBase64(keyA.getPublic())), StandardCharsets.UTF_8);

        Path lockFile = tempDir.resolve(TransactionStager.STAGING_ROOT_DIR)
                .resolve(UpdateSessionController.HELPER_LOCK_FILENAME);
        Files.createDirectories(lockFile.getParent());

        assertFalse(UpdateSessionController.isHelperLockHeld(tempDir));

        try (FileChannel ch = FileChannel.open(lockFile, StandardOpenOption.CREATE, StandardOpenOption.WRITE);
             FileLock ignored = ch.lock()) {
            assertTrue(UpdateSessionController.isHelperLockHeld(tempDir));

            UpdateSessionController controller = new UpdateSessionController(tempDir, "1.0.0-test");
            controller.setHelperLockWaitTimingForTesting(150L, 25L);
            controller.startIfNeeded();

            long deadline = System.currentTimeMillis() + 5_000L;
            while (controller.uiState().gateStatus() != UpdateSessionController.GateStatus.ERROR
                    && System.currentTimeMillis() < deadline) {
                Thread.sleep(20L);
            }

            UpdateSessionController.UiState finalState = controller.uiState();
            assertEquals(UpdateSessionController.GateStatus.ERROR, finalState.gateStatus());
            assertNotNull(finalState.errorReport());
            assertEquals("HELPER_BUSY", finalState.errorReport().errorCode());
            assertEquals("chiffon_updater.error.helper_busy.title", finalState.errorReport().titleKey());
        }

        // Once helper releases lock, probe immediately reports false (file remains as 0-byte persistent lockfile)
        assertFalse(UpdateSessionController.isHelperLockHeld(tempDir));
        assertTrue(Files.isRegularFile(lockFile));
    }
}
