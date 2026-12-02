package dev.chiffonupdater.core.tx;

import dev.chiffonupdater.core.crypto.HashAlgorithm;
import dev.chiffonupdater.core.crypto.HashUtil;
import dev.chiffonupdater.core.ffmpeg.PlatformDetector;
import dev.chiffonupdater.core.ffmpeg.RuntimePlatform;
import dev.chiffonupdater.core.packwiz.PackFileSpec;
import dev.chiffonupdater.core.security.PathSafetyPolicy;
import dev.chiffonupdater.core.security.SecurityErrorCode;
import dev.chiffonupdater.core.security.SecurityPolicyException;
import dev.chiffonupdater.core.state.LocalIntegrityChecker;
import dev.chiffonupdater.core.state.LocalState;
import dev.chiffonupdater.core.state.ManagedFileRecord;
import dev.chiffonupdater.core.state.StateLoadResult;
import dev.chiffonupdater.core.state.StateStore;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.io.IOException;
import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.nio.file.AccessDeniedException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.attribute.BasicFileAttributes;
import java.time.Instant;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Optional;
import java.util.UUID;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * Targeted security & crash-safety unit tests for:
 * <ul>
 *   <li>P0-1: Strict reverse rollback of REPLACE (overwrite + add), REPLACE_EXECUTABLE, DELETE, and backup_moves</li>
 *   <li>P0-5: Runtime rejection of protected client paths ({@code config/chiffon-updater-user.json}) in SyncPlanner &amp; TransactionCommitter</li>
 *   <li>P1-4: Segment-by-segment symlink / Windows NTFS Junction rejection inside staging paths</li>
 * </ul>
 */
class TransactionCommitterRollbackTest {

    @Test
    void p0_1_midCommitAccessDeniedRollsBackReplaceExecutableDeleteAndBackupMovesLosslessly(@TempDir Path tempDir)
            throws Exception {
        Path instanceRoot = tempDir.resolve("instance");
        Files.createDirectories(instanceRoot.resolve("mods"));
        Files.createDirectories(instanceRoot.resolve("config"));
        Files.createDirectories(instanceRoot.resolve("ffmpeg/bin"));

        RuntimePlatform platform = PlatformDetector.detectCurrent();
        String ffmpegRelPath = platform.ffmpegRelativePath();

        // Pre-existing files on disk
        byte[] legacyModBytes = "LEGACY-UNMANAGED-MOD".getBytes(StandardCharsets.UTF_8);
        byte[] existingModV1 = "MOD-EXISTING-V1".getBytes(StandardCharsets.UTF_8);
        byte[] existingFfmpegV1 = "FFMPEG-OLD-V1".getBytes(StandardCharsets.UTF_8);
        byte[] obsoleteModV1 = "MOD-OBSOLETE-TO-DELETE".getBytes(StandardCharsets.UTF_8);

        Path legacyMod = instanceRoot.resolve("mods/legacy-old.jar");
        Path existingMod = instanceRoot.resolve("mods/existing.jar");
        Path existingFfmpeg = instanceRoot.resolve(ffmpegRelPath);
        Path obsoleteMod = instanceRoot.resolve("mods/obsolete.jar");
        Files.createDirectories(existingFfmpeg.getParent());
        Files.write(legacyMod, legacyModBytes);
        Files.write(existingMod, existingModV1);
        Files.write(existingFfmpeg, existingFfmpegV1);
        Files.write(obsoleteMod, obsoleteModV1);

        // Staged V2 payloads
        String stagingRelDir = TransactionStager.STAGING_ROOT_DIR + "/2.0.0";
        byte[] existingModV2 = "MOD-EXISTING-V2-NEW".getBytes(StandardCharsets.UTF_8);
        byte[] brandNewModV2 = "MOD-BRAND-NEW-V2".getBytes(StandardCharsets.UTF_8);
        byte[] existingFfmpegV2 = "FFMPEG-NEW-V2".getBytes(StandardCharsets.UTF_8);
        byte[] lockedTargetV2 = "MOD-LOCKED-V2".getBytes(StandardCharsets.UTF_8);

        String stagedExistingRel = stagingRelDir + "/files/mods/existing.jar";
        String stagedBrandNewRel = stagingRelDir + "/files/mods/brand-new.jar";
        String stagedFfmpegRel = stagingRelDir + "/ffmpeg/ffmpeg_bin";
        String stagedLockedRel = stagingRelDir + "/files/mods/locked.jar";
        writeStaged(instanceRoot, stagedExistingRel, existingModV2);
        writeStaged(instanceRoot, stagedBrandNewRel, brandNewModV2);
        writeStaged(instanceRoot, stagedFfmpegRel, existingFfmpegV2);
        writeStaged(instanceRoot, stagedLockedRel, lockedTargetV2);

        List<BackupMove> backupMoves = List.of(
                new BackupMove("mods/legacy-old.jar", "mods-backup-pre-chiffon/20261201-193000/legacy-old.jar")
        );
        List<JournalOperation> ops = List.of(
                new JournalOperation(JournalOperation.Type.REPLACE, "mods/existing.jar", stagedExistingRel,
                        HashAlgorithm.SHA256, HashUtil.sha256Hex(existingModV2), existingModV2.length, null),
                new JournalOperation(JournalOperation.Type.REPLACE, "mods/brand-new.jar", stagedBrandNewRel,
                        HashAlgorithm.SHA256, HashUtil.sha256Hex(brandNewModV2), brandNewModV2.length, null),
                new JournalOperation(JournalOperation.Type.REPLACE_EXECUTABLE, ffmpegRelPath, stagedFfmpegRel,
                        HashAlgorithm.SHA256, HashUtil.sha256Hex(existingFfmpegV2), existingFfmpegV2.length, "7.0"),
                new JournalOperation(JournalOperation.Type.DELETE, "mods/obsolete.jar", null,
                        HashAlgorithm.SHA256, HashUtil.sha256Hex(obsoleteModV1), 0L, null),
                new JournalOperation(JournalOperation.Type.REPLACE, "mods/locked.jar", stagedLockedRel,
                        HashAlgorithm.SHA256, HashUtil.sha256Hex(lockedTargetV2), lockedTargetV2.length, null)
        );

        TransactionJournal journal = new TransactionJournal(
                TransactionJournal.CURRENT_SCHEMA_VERSION,
                UUID.randomUUID().toString(),
                "2.0.0",
                platform.manifestKey(),
                "a".repeat(64),
                "key-1",
                Instant.now(),
                0,
                stagingRelDir,
                ops,
                Map.of(),
                Optional.empty(),
                null,
                backupMoves
        );
        JournalStore.save(instanceRoot, journal);

        // Fail at op index 4 (after backup_moves + overwrite + add + replace_executable + delete ALL succeeded!)
        TransactionCommitter failingCommitter = new TransactionCommitter(
                new PathSafetyPolicy(),
                (idx, op) -> {
                    if (idx == 4) {
                        throw new AccessDeniedException(op.targetRelativePath());
                    }
                }
        );

        CommitResult failed = failingCommitter.commit(instanceRoot, journal, null);
        assertFalse(failed.succeeded());
        assertNotNull(failed.failure());
        assertEquals(CommitFailureCategory.FILE_LOCKED_OR_ACCESS_DENIED, failed.failure().category());

        // 1. ALL pre-existing files MUST be 100% restored to original bytes
        assertArrayEquals(existingModV1, Files.readAllBytes(existingMod), "Overwritten mod must be restored");
        assertArrayEquals(existingFfmpegV1, Files.readAllBytes(existingFfmpeg), "Overwritten FFmpeg must be restored");
        assertArrayEquals(obsoleteModV1, Files.readAllBytes(obsoleteMod), "Deleted mod must be restored");
        assertArrayEquals(legacyModBytes, Files.readAllBytes(legacyMod), "backup_moves legacy mod must be restored");

        // 2. Newly created file MUST be removed from mods/
        assertFalse(Files.exists(instanceRoot.resolve("mods/brand-new.jar")), "Newly added file must be deleted on rollback");
        assertFalse(Files.exists(instanceRoot.resolve("mods/locked.jar")));
        assertFalse(Files.exists(instanceRoot.resolve("mods-backup-pre-chiffon/20261201-193000/legacy-old.jar")));
        assertFalse(Files.exists(instanceRoot.resolve(stagingRelDir + "/rollback")), "Empty rollback dir must be cleaned");

        // 3. Staged files MUST be restored to staging so retry succeeds with ZERO re-download!
        assertArrayEquals(existingModV2, Files.readAllBytes(instanceRoot.resolve(stagedExistingRel)));
        assertArrayEquals(brandNewModV2, Files.readAllBytes(instanceRoot.resolve(stagedBrandNewRel)));
        assertArrayEquals(existingFfmpegV2, Files.readAllBytes(instanceRoot.resolve(stagedFfmpegRel)));
        assertArrayEquals(lockedTargetV2, Files.readAllBytes(instanceRoot.resolve(stagedLockedRel)));
        assertTrue(JournalStore.exists(instanceRoot));

        String log = Files.readString(CommitLogWriter.logPath(instanceRoot), StandardCharsets.UTF_8);
        assertTrue(log.contains("OP_ROLLBACK"));
        assertTrue(log.contains("BACKUP_ROLLBACK"));

        // 4. Retry with healthy committer -> succeeds completely and cleans staging/rollback
        CommitResult retried = new TransactionCommitter().commitFromJournalFile(instanceRoot, null);
        assertTrue(retried.succeeded());
        assertArrayEquals(existingModV2, Files.readAllBytes(existingMod));
        assertArrayEquals(brandNewModV2, Files.readAllBytes(instanceRoot.resolve("mods/brand-new.jar")));
        assertArrayEquals(existingFfmpegV2, Files.readAllBytes(existingFfmpeg));
        assertArrayEquals(lockedTargetV2, Files.readAllBytes(instanceRoot.resolve("mods/locked.jar")));
        assertFalse(Files.exists(obsoleteMod));
        assertFalse(Files.exists(legacyMod));
        assertArrayEquals(legacyModBytes, Files.readAllBytes(instanceRoot.resolve("mods-backup-pre-chiffon/20261201-193000/legacy-old.jar")));
        assertFalse(JournalStore.exists(instanceRoot));
        assertFalse(Files.exists(instanceRoot.resolve(stagingRelDir)));
    }

    @Test
    void p0_5_syncPlannerAndCommitterRejectProtectedUserPreferencesPathAndCaseVariants(@TempDir Path tempDir)
            throws Exception {
        Path instanceRoot = tempDir.resolve("instance");
        Files.createDirectories(instanceRoot.resolve("config"));
        byte[] userPrefs = "{\"preferred_mirror_id\":\"cn\"}".getBytes(StandardCharsets.UTF_8);
        Path userPrefsPath = instanceRoot.resolve("config/chiffon-updater-user.json");
        Files.write(userPrefsPath, userPrefs);

        SyncPlanner planner = new SyncPlanner(new PathSafetyPolicy(), new LocalIntegrityChecker());

        // 1. SyncPlanner rejects ADD/UPDATE targeting config/chiffon-updater-user.json (exact & uppercase variants)
        for (String target : List.of("config/chiffon-updater-user.json", "CONFIG/Chiffon-Updater-User.JSON")) {
            PackFileSpec maliciousSpec = new PackFileSpec(
                    target,
                    URI.create("https://cdn.example.com/files/evil.json"),
                    List.of(),
                    HashAlgorithm.SHA256,
                    HashUtil.sha256Hex("evil".getBytes(StandardCharsets.UTF_8)),
                    false,
                    false,
                    null,
                    4L,
                    null
            );
            SecurityPolicyException ex = assertThrows(SecurityPolicyException.class, () -> planner.plan(
                    instanceRoot,
                    "2.0.0",
                    RuntimePlatform.WIN32_X64,
                    "a".repeat(64),
                    "key-1",
                    List.of(maliciousSpec),
                    Optional.empty(),
                    new StateLoadResult(LocalState.empty(), StateLoadResult.Status.MISSING, null),
                    false
            ));
            assertEquals(SecurityErrorCode.PROTECTED_PATH, ex.getErrorCode(), "Expected PROTECTED_PATH for " + target);
        }

        // 2. SyncPlanner rejects DELETE if .chiffon-state.json ever recorded config/chiffon-updater-user.json
        BasicFileAttributes attrs = Files.readAttributes(userPrefsPath, BasicFileAttributes.class);
        Map<String, ManagedFileRecord> poisonedManaged = new LinkedHashMap<>();
        poisonedManaged.put(
                "config/chiffon-updater-user.json",
                ManagedFileRecord.fromAttributes(attrs, HashAlgorithm.SHA256, HashUtil.sha256Hex(userPrefs))
        );
        LocalState poisonedState = new LocalState(
                LocalState.CURRENT_SCHEMA_VERSION, "1.0.0", "win32-x64", "a".repeat(64), "key-1",
                poisonedManaged, Optional.empty(), Optional.empty()
        );
        SecurityPolicyException deletePlanEx = assertThrows(SecurityPolicyException.class, () -> planner.plan(
                instanceRoot,
                "2.0.0",
                RuntimePlatform.WIN32_X64,
                "b".repeat(64),
                "key-1",
                List.of(),
                Optional.empty(),
                new StateLoadResult(poisonedState, StateLoadResult.Status.LOADED, null),
                false
        ));
        assertEquals(SecurityErrorCode.PROTECTED_PATH, deletePlanEx.getErrorCode());

        // 3. TransactionCommitter rejects DELETE or REPLACE targeting config/chiffon-updater-user.json
        String stagingRelDir = TransactionStager.STAGING_ROOT_DIR + "/2.0.0";
        byte[] maliciousBytes = "{\"evil\":true}".getBytes(StandardCharsets.UTF_8);
        String stagedRel = stagingRelDir + "/files/config/chiffon-updater-user.json";
        writeStaged(instanceRoot, stagedRel, maliciousBytes);

        TransactionJournal badJournal = new TransactionJournal(
                TransactionJournal.CURRENT_SCHEMA_VERSION,
                UUID.randomUUID().toString(),
                "2.0.0",
                PlatformDetector.detectCurrent().manifestKey(),
                "c".repeat(64),
                "key-1",
                Instant.now(),
                0,
                stagingRelDir,
                List.of(new JournalOperation(
                        JournalOperation.Type.REPLACE,
                        "config/Chiffon-Updater-User.json",
                        stagedRel,
                        HashAlgorithm.SHA256,
                        HashUtil.sha256Hex(maliciousBytes),
                        maliciousBytes.length,
                        null
                )),
                Map.of(),
                Optional.empty()
        );
        CommitResult res = new TransactionCommitter().commit(instanceRoot, badJournal, null);
        assertFalse(res.succeeded());
        assertEquals(CommitFailureCategory.SECURITY_POLICY_VIOLATION, res.failure().category());
        assertArrayEquals(userPrefs, Files.readAllBytes(userPrefsPath), "Player preferences must remain untouched");
    }

    @Test
    void p1_4_committerRejectsSymlinkOrJunctionInsideStagingPath(@TempDir Path tempDir) throws Exception {
        Path instanceRoot = Files.createDirectories(tempDir.resolve("instance"));
        Path outsideDir = Files.createDirectories(tempDir.resolve("outside"));
        byte[] evilPayload = "OUTSIDE-ESCAPED-FILE".getBytes(StandardCharsets.UTF_8);
        Files.write(outsideDir.resolve("mod.jar"), evilPayload);

        Path stagingVersionDir = Files.createDirectories(instanceRoot.resolve(".chiffon-staging/2.0.0"));
        Path linkedFilesDir = stagingVersionDir.resolve("files");
        boolean linkCreated = createSymlinkOrWindowsJunction(linkedFilesDir, outsideDir);
        assertTrue(linkCreated, "Expected to create symlink or Windows NTFS junction for staging escape test");

        try {
            TransactionJournal journal = new TransactionJournal(
                    TransactionJournal.CURRENT_SCHEMA_VERSION,
                    UUID.randomUUID().toString(),
                    "2.0.0",
                    PlatformDetector.detectCurrent().manifestKey(),
                    "d".repeat(64),
                    "key-1",
                    Instant.now(),
                    0,
                    ".chiffon-staging/2.0.0",
                    List.of(new JournalOperation(
                            JournalOperation.Type.REPLACE,
                            "mods/mod.jar",
                            ".chiffon-staging/2.0.0/files/mod.jar",
                            HashAlgorithm.SHA256,
                            HashUtil.sha256Hex(evilPayload),
                            evilPayload.length,
                            null
                    )),
                    Map.of(),
                    Optional.empty()
            );

            CommitResult res = new TransactionCommitter().commit(instanceRoot, journal, null);
            assertFalse(res.succeeded());
            assertEquals(CommitFailureCategory.SECURITY_POLICY_VIOLATION, res.failure().category());
            assertTrue(res.failure().messageEnUs().contains("SYMLINK_DETECTED"), res.failure().messageEnUs());
            assertFalse(Files.exists(instanceRoot.resolve("mods/mod.jar")));
        } finally {
            Files.deleteIfExists(linkedFilesDir);
        }
    }

    private static void writeStaged(Path instanceRoot, String relPosix, byte[] bytes) throws IOException {
        Path p = instanceRoot;
        for (String seg : relPosix.split("/")) {
            p = p.resolve(seg);
        }
        Files.createDirectories(p.getParent());
        Files.write(p, bytes);
    }

    private static boolean createSymlinkOrWindowsJunction(Path link, Path target) throws IOException, InterruptedException {
        try {
            Files.createSymbolicLink(link, target);
            return true;
        } catch (UnsupportedOperationException | IOException | SecurityException ignored) {
            if (System.getProperty("os.name", "").toLowerCase(Locale.ROOT).contains("win")) {
                Process p = new ProcessBuilder(
                        "cmd.exe", "/c", "mklink", "/J",
                        link.toAbsolutePath().toString(),
                        target.toAbsolutePath().toString()
                ).redirectErrorStream(true).start();
                return p.waitFor() == 0 && Files.exists(link);
            }
            return false;
        }
    }
}
