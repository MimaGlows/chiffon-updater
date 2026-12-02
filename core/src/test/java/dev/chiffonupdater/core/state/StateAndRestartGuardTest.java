package dev.chiffonupdater.core.state;

import dev.chiffonupdater.core.crypto.HashAlgorithm;
import dev.chiffonupdater.core.crypto.HashUtil;
import dev.chiffonupdater.core.tx.CommitErrorClassifier;
import dev.chiffonupdater.core.tx.CommitFailure;
import dev.chiffonupdater.core.tx.CommitFailureCategory;
import dev.chiffonupdater.core.tx.RestartLoopGuard;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.nio.charset.StandardCharsets;
import java.nio.file.AccessDeniedException;
import java.nio.file.Files;
import java.nio.file.NoSuchFileException;
import java.nio.file.Path;
import java.time.Instant;
import java.util.Map;
import java.util.Optional;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

class StateAndRestartGuardTest {
    @Test
    void roundTripsStateStoreCleanly(@TempDir Path tempDir) throws Exception {
        String hash = HashUtil.sha256Hex("hello".getBytes(StandardCharsets.UTF_8));
        LocalState state = new LocalState(
                LocalState.CURRENT_SCHEMA_VERSION,
                "5.4.0",
                "linux-x64",
                hash,
                "maintainer-2026-01",
                Map.of("mods/a.jar", new ManagedFileRecord(5L, 1700000000L, 123456789, HashAlgorithm.SHA256, hash)),
                Optional.of(new InstalledFfmpegRecord("linux-x64", "4.1.0", "ffmpeg/bin/ffmpeg", 100L, 1700000000L, 0, hash)),
                Optional.of(new RestartAttemptRecord("5.5.0", 1, Instant.parse("2026-11-30T12:00:00Z"),
                        CommitFailureCategory.FILE_LOCKED_OR_ACCESS_DENIED.name(), "mods/a.jar", "locked"))
        );

        StateStore.save(tempDir, state);
        StateLoadResult loaded = StateStore.load(tempDir);

        assertEquals(StateLoadResult.Status.LOADED, loaded.status());
        assertTrue(loaded.canTrustForCleanup());
        assertEquals("5.4.0", loaded.state().installedVersion());
        assertEquals(Optional.of("5.4.0"), loaded.state().installedVersionOptional());
        assertEquals(Optional.of("5.4.0"), StateStore.readInstalledVersion(tempDir));
        assertEquals("maintainer-2026-01", loaded.state().lastKeyId());
        assertEquals(123456789, loaded.state().managedFiles().get("mods/a.jar").mtimeNano());
        assertTrue(loaded.state().ffmpeg().isPresent());
        assertTrue(loaded.state().restartAttempts().isPresent());
        assertEquals(1, loaded.state().restartAttempts().get().attempts());
    }

    @Test
    void readInstalledVersionIsReadOnlyAndHandlesMissingOrCorruptState(@TempDir Path tempDir) throws Exception {
        assertEquals(Optional.empty(), StateStore.readInstalledVersion(tempDir));
        assertFalse(Files.exists(StateStore.stateFilePath(tempDir)));

        Files.writeString(StateStore.stateFilePath(tempDir), "{broken json", StandardCharsets.UTF_8);
        assertEquals(Optional.empty(), StateStore.readInstalledVersion(tempDir));

        StateStore.save(tempDir, LocalState.empty());
        assertEquals(Optional.empty(), StateStore.readInstalledVersion(tempDir));
    }

    @Test
    void corruptStateDegradesToFirstInstallAndDisablesCleanup(@TempDir Path tempDir) throws Exception {
        Files.writeString(StateStore.stateFilePath(tempDir), "{not valid json!!!", StandardCharsets.UTF_8);

        StateLoadResult loaded = StateStore.load(tempDir);
        assertEquals(StateLoadResult.Status.CORRUPT, loaded.status());
        assertFalse(loaded.canTrustForCleanup());
        assertTrue(loaded.state().managedFiles().isEmpty());
        assertNull(loaded.state().installedVersion());
    }

    @Test
    void restartLoopGuardTripsAfterTwoAttemptsAndResetsOnlyOnManualRetry(@TempDir Path tempDir) throws Exception {
        CommitFailure lockFailure = CommitErrorClassifier.classify(
                new AccessDeniedException("mods/locked.jar"),
                "mods/locked.jar"
        );
        assertEquals(CommitFailureCategory.FILE_LOCKED_OR_ACCESS_DENIED, lockFailure.category());
        assertTrue(lockFailure.messageZhCn().contains("文件被占用"));
        assertTrue(lockFailure.messageZhCn().contains("mods/locked.jar"));

        CommitFailure missingFailure = CommitErrorClassifier.classify(
                new NoSuchFileException("staging/missing.jar"),
                "mods/missing.jar"
        );
        assertEquals(CommitFailureCategory.STAGING_FILE_MISSING, missingFailure.category());
        assertTrue(missingFailure.messageZhCn().contains("暂存文件丢失"));

        // Attempt 1 -> not tripped yet; first-install failure must not write null install fields (R3-09 / F-14)
        RestartLoopGuard.RestartDecision d1 = RestartLoopGuard.recordFailure(
                tempDir, "5.5.0", lockFailure, Instant.parse("2026-11-30T12:00:00Z")
        );
        assertFalse(d1.circuitBroken());
        assertEquals(1, d1.attempts());
        assertEquals(1, d1.remainingAttempts());
        String firstFailJson = Files.readString(StateStore.stateFilePath(tempDir), StandardCharsets.UTF_8);
        assertTrue(firstFailJson.contains("\"restart_attempts\""), firstFailJson);
        assertFalse(firstFailJson.contains("\"installed_version\""), "First-install failure must omit null installed_version: " + firstFailJson);
        assertFalse(firstFailJson.contains("\"managed_files\""), "First-install failure must omit empty managed_files: " + firstFailJson);

        // Attempt 2 -> trips circuit breaker (FR-5.9, A36)
        RestartLoopGuard.RestartDecision d2 = RestartLoopGuard.recordFailure(
                tempDir, "5.5.0", lockFailure, Instant.parse("2026-11-30T12:01:00Z")
        );
        assertTrue(d2.circuitBroken());
        assertEquals(2, d2.attempts());
        assertEquals(0, d2.remainingAttempts());

        // Closing error screen without manual retry preserves count (FR-5.10)
        LocalState reloaded = StateStore.load(tempDir).state();
        RestartLoopGuard.RestartDecision rechecked = RestartLoopGuard.evaluate(reloaded, "5.5.0");
        assertTrue(rechecked.circuitBroken());
        assertEquals(2, rechecked.attempts());

        // Different target version starts fresh
        RestartLoopGuard.RestartDecision otherVersion = RestartLoopGuard.evaluate(reloaded, "5.6.0");
        assertFalse(otherVersion.circuitBroken());
        assertEquals(0, otherVersion.attempts());

        // Manual retry clears counter and removes empty state file when nothing is installed (FR-5.10, F-14)
        RestartLoopGuard.resetOnManualRetry(tempDir);
        assertFalse(Files.exists(StateStore.stateFilePath(tempDir)), "Empty state file should be removed after manual retry reset");
        LocalState afterReset = StateStore.load(tempDir).state();
        assertFalse(RestartLoopGuard.evaluate(afterReset, "5.5.0").circuitBroken());
    }

    @Test
    void p3_3_stateStoreOmitsMtimeMsOnWriteAndRemainsBackwardCompatibleOnRead(@TempDir Path tempDir) throws Exception {
        String hash = HashUtil.sha256Hex("payload".getBytes(StandardCharsets.UTF_8));
        LocalState state = new LocalState(
                LocalState.CURRENT_SCHEMA_VERSION,
                "1.2.3",
                "win32-x64",
                hash,
                "key-1",
                Map.of("mods/test.jar", new ManagedFileRecord(7L, 1733000000L, 456789000, HashAlgorithm.SHA256, hash)),
                Optional.empty(),
                Optional.empty()
        );
        StateStore.save(tempDir, state);

        String writtenJson = Files.readString(StateStore.stateFilePath(tempDir), StandardCharsets.UTF_8);
        assertFalse(writtenJson.contains("\"mtime_ms\""), "StateStore must no longer emit legacy write-only mtime_ms: " + writtenJson);
        assertTrue(writtenJson.contains("\"mtime_epoch_sec\""));
        assertTrue(writtenJson.contains("\"mtime_nano\""));

        // Legacy state file containing mtime_ms must still load cleanly
        String legacyJson = """
                {
                  "schema_version": 1,
                  "installed_version": "1.2.2",
                  "platform": "win32-x64",
                  "index_hash": "%s",
                  "last_key_id": "key-1",
                  "managed_files": {
                    "mods/legacy.jar": {
                      "size": 7,
                      "mtime_epoch_sec": 1733000000,
                      "mtime_nano": 456789000,
                      "mtime_ms": 1733000000456,
                      "hash_format": "sha256",
                      "hash": "%s"
                    }
                  },
                  "ffmpeg": null,
                  "restart_attempts": null,
                  "same_version_loop": null
                }
                """.formatted(hash, hash);
        Files.writeString(StateStore.stateFilePath(tempDir), legacyJson, StandardCharsets.UTF_8);

        StateLoadResult loaded = StateStore.load(tempDir);
        assertEquals(StateLoadResult.Status.LOADED, loaded.status());
        assertEquals("1.2.2", loaded.state().installedVersion());
        ManagedFileRecord rec = loaded.state().managedFiles().get("mods/legacy.jar");
        assertEquals(7L, rec.size());
        assertEquals(1733000000L, rec.mtimeEpochSecond());
        assertEquals(456789000, rec.mtimeNano());
    }
}
