package dev.chiffonupdater.core.tx;

import dev.chiffonupdater.core.bundle.BundleExtractor;
import dev.chiffonupdater.core.bundle.BundleSpec;
import dev.chiffonupdater.core.crypto.HashAlgorithm;
import dev.chiffonupdater.core.crypto.HashUtil;
import dev.chiffonupdater.core.security.PathSafetyPolicy;
import dev.chiffonupdater.core.security.SecurityErrorCode;
import dev.chiffonupdater.core.security.SecurityPolicyException;
import dev.chiffonupdater.core.security.VersionGuard;
import dev.chiffonupdater.core.state.LocalState;
import dev.chiffonupdater.core.state.ManagedFileRecord;
import dev.chiffonupdater.core.state.StateLoadResult;
import dev.chiffonupdater.core.state.StateStore;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.io.IOException;
import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Instant;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.zip.ZipEntry;
import java.util.zip.ZipOutputStream;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * v0.3.5 release-freeze regression tests for crash recovery rollback preservation,
 * two-phase REPLACE_DIR resumption, BundleExtractor fail-closed validation, and StateStore .bak recovery.
 */
class ReleaseFreezeRegressionTest {

    @Test
    void crashRecoveryPreservesRollbackBackupInsteadOfDiscardingWhenStagingMissing(@TempDir Path root) throws Exception {
        Path liveMod = root.resolve("mods/example.jar");
        Files.createDirectories(liveMod.getParent());
        byte[] oldBytes = "original-user-mod-content".getBytes(StandardCharsets.UTF_8);
        byte[] newBytes = "new-mod-content".getBytes(StandardCharsets.UTF_8);
        String newSha = HashUtil.sha256Hex(newBytes);

        // Simulate a crash mid-commit: rollback/0 holds the original file, staged file is missing,
        // and journal already recorded COMMITTING phase.
        String stagingRel = ".chiffon-staging/1.1.0-tx-rollback-test";
        Path rollbackBackup = root.resolve(stagingRel + "/rollback/0");
        Files.createDirectories(rollbackBackup.getParent());
        Files.write(rollbackBackup, oldBytes);

        JournalOperation op = new JournalOperation(
                JournalOperation.Type.REPLACE,
                "mods/example.jar",
                stagingRel + "/files/mods/example.jar",
                HashAlgorithm.SHA256,
                newSha,
                newBytes.length,
                null
        );
        TransactionJournal journal = new TransactionJournal(
                TransactionJournal.CURRENT_SCHEMA_VERSION,
                "tx-rollback-test",
                "1.1.0",
                "win32-x64",
                "a".repeat(64),
                "key-1",
                Instant.now(),
                1,
                stagingRel,
                List.of(op),
                Map.of(),
                Optional.empty(),
                null,
                List.of(),
                Optional.empty(),
                TransactionJournal.CommitPhase.COMMITTING,
                null,
                java.util.Set.of()
        );
        JournalStore.save(root, journal);

        TransactionCommitter committer = new TransactionCommitter();
        assertTrue(committer.hasCommittedOrRollbackState(root, journal));
        assertFalse(committer.verifyStagingIntegrity(root, journal).valid());

        TransactionCommitter.InterruptedRecoveryResult recovery = committer.recoverOrPreserveInterruptedCommit(
                root, journal, committer.verifyStagingIntegrity(root, journal).firstFailure()
        );
        assertTrue(recovery.backupsRestored(), "Original file should be restored from rollback/0");
        assertTrue(Files.isRegularFile(liveMod), "Restored live mod must exist");
        assertEquals("original-user-mod-content", Files.readString(liveMod, StandardCharsets.UTF_8));
    }

    @Test
    void crashRecoveryPreservesJournalAndRollbackWhenUnmappedRollbackFilesExist(@TempDir Path root) throws Exception {
        String stagingRel = ".chiffon-staging/1.1.0-tx-unmapped";
        Path unmappedBackup = root.resolve(stagingRel + "/rollback/unmapped-extra.dat");
        Files.createDirectories(unmappedBackup.getParent());
        Files.writeString(unmappedBackup, "precious-unmapped-backup", StandardCharsets.UTF_8);

        JournalOperation op = new JournalOperation(
                JournalOperation.Type.REPLACE,
                "mods/missing.jar",
                stagingRel + "/files/mods/missing.jar",
                HashAlgorithm.SHA256,
                "b".repeat(64),
                12L,
                null
        );
        TransactionJournal journal = new TransactionJournal(
                TransactionJournal.CURRENT_SCHEMA_VERSION,
                "tx-unmapped",
                "1.1.0",
                "win32-x64",
                "a".repeat(64),
                "key-1",
                Instant.now(),
                1,
                stagingRel,
                List.of(op),
                Map.of(),
                Optional.empty(),
                null,
                List.of(),
                Optional.empty(),
                TransactionJournal.CommitPhase.COMMITTING,
                null,
                java.util.Set.of()
        );
        JournalStore.save(root, journal);

        TransactionCommitter committer = new TransactionCommitter();
        TransactionCommitter.InterruptedRecoveryResult recovery = committer.recoverOrPreserveInterruptedCommit(
                root, journal, committer.verifyStagingIntegrity(root, journal).firstFailure()
        );
        assertFalse(recovery.backupsRestored());
        assertTrue(recovery.journalPreservedForRetry());
        assertTrue(Files.isRegularFile(unmappedBackup), "Unmapped rollback backup MUST NOT be deleted");
        TransactionJournal reloaded = JournalStore.load(root).orElseThrow();
        assertEquals(TransactionJournal.CommitPhase.ROLLBACK_FAILED, reloaded.commitPhase());
        assertNotNull(reloaded.rollbackFailureDetail());
    }

    @Test
    void replaceDirTwoPhaseResumeMergesUserFilesFromBackupBeforeCleanup(@TempDir Path root) throws Exception {
        String stagingRel = ".chiffon-staging/2.0.0-tx-dir-resume";
        String dirRel = "config/mybundle";
        Path targetDir = root.resolve(dirRel);
        Path rollbackDir = root.resolve(stagingRel + "/rollback/dir-0");
        Path manifestPath = root.resolve(stagingRel + "/extract-manifests/op-0.json");

        // Simulate crash AFTER Phase 1 (new release dir moved into targetDir, stagedDir gone)
        // and BEFORE Phase 2 (user-added local file in rollback/dir-0 has NOT been merged yet).
        Files.createDirectories(targetDir);
        byte[] releaseFileBytes = "new-release-config".getBytes(StandardCharsets.UTF_8);
        String releaseFileSha = HashUtil.sha256Hex(releaseFileBytes);
        Files.write(targetDir.resolve("managed.json"), releaseFileBytes);

        Files.createDirectories(rollbackDir);
        Files.writeString(rollbackDir.resolve("user-custom.txt"), "keep-my-local-file", StandardCharsets.UTF_8);

        ExtractDirManifest manifest = new ExtractDirManifest(
                dirRel,
                true,
                List.of(new ExtractDirManifest.FileEntry(dirRel + "/managed.json", releaseFileSha, releaseFileBytes.length)),
                Map.of()
        );
        byte[] manifestBytes = manifest.toJsonBytes();
        String manifestSha = HashUtil.sha256Hex(manifestBytes);
        Files.createDirectories(manifestPath.getParent());
        Files.write(manifestPath, manifestBytes);

        JournalOperation op = new JournalOperation(
                JournalOperation.Type.REPLACE_DIR,
                dirRel,
                stagingRel + "/dirs/op-0",
                HashAlgorithm.SHA256,
                manifestSha,
                releaseFileBytes.length,
                null,
                stagingRel + "/extract-manifests/op-0.json"
        );
        TransactionJournal journal = new TransactionJournal(
                TransactionJournal.CURRENT_SCHEMA_VERSION,
                "tx-dir-resume",
                "2.0.0",
                "win32-x64",
                "c".repeat(64),
                "key-1",
                Instant.now(),
                1,
                stagingRel,
                List.of(op),
                Map.of(),
                Optional.empty(),
                null,
                List.of(),
                Optional.empty(),
                TransactionJournal.CommitPhase.COMMITTING,
                null,
                java.util.Set.of()
        );
        JournalStore.save(root, journal);

        TransactionCommitter committer = new TransactionCommitter();
        CommitResult result = committer.commit(root, journal, null);
        assertTrue(result.succeeded(), "Resumed commit should succeed: " + result.failure());
        assertTrue(Files.isRegularFile(targetDir.resolve("user-custom.txt")),
                "User file from rollback backup MUST be merged on resume before backup cleanup");
        assertEquals("keep-my-local-file", Files.readString(targetDir.resolve("user-custom.txt"), StandardCharsets.UTF_8));
        assertFalse(Files.exists(rollbackDir), "Rollback backup should be cleaned only after merge + state save");
    }

    @Test
    void bundleExtractorFailsClosedOnCorruptZipAndUsesCanonicalManifestPath(@TempDir Path root) throws Exception {
        Path corruptZip = root.resolve("corrupt.zip");
        Files.writeString(corruptZip, "not-a-valid-zip-at-all", StandardCharsets.UTF_8);
        BundleExtractor extractor = new BundleExtractor(new PathSafetyPolicy());

        BundleSpec dummySpec = new BundleSpec(
                "b1",
                "bundles/b1.zip",
                URI.create("https://example.com/bundles/b1.zip"),
                HashUtil.sha256Hex(corruptZip),
                Files.size(corruptZip),
                Files.size(corruptZip),
                null,
                null,
                List.of(new BundleSpec.Entry("config/a.txt", "d".repeat(64), 5L))
        );
        assertThrows(IOException.class, () -> extractor.verifyAndExtractSelected(
                corruptZip, dummySpec, root, root.resolve("staging"),
                List.of(new BundleExtractor.RequestedEntry("config/a.txt", HashAlgorithm.SHA256, "d".repeat(64), false))
        ));

        // Verify canonical manifest target path is used even when ZIP entry casing differs
        byte[] content = "hello-canonical".getBytes(StandardCharsets.UTF_8);
        String contentSha = HashUtil.sha256Hex(content);
        Path goodZip = root.resolve("good.zip");
        try (ZipOutputStream zos = new ZipOutputStream(Files.newOutputStream(goodZip))) {
            zos.putNextEntry(new ZipEntry("config/MIXED_Case.json"));
            zos.write(content);
            zos.closeEntry();
        }
        BundleSpec goodSpec = new BundleSpec(
                "b2",
                "bundles/b2.zip",
                URI.create("https://example.com/bundles/b2.zip"),
                HashUtil.sha256Hex(goodZip),
                Files.size(goodZip),
                content.length,
                null,
                null,
                List.of(new BundleSpec.Entry("config/mixed_case.json", contentSha, content.length))
        );
        BundleExtractor.ExtractionResult extracted = extractor.verifyAndExtractSelected(
                goodZip, goodSpec, root, root.resolve("staging-ok"),
                List.of(new BundleExtractor.RequestedEntry("config/mixed_case.json", HashAlgorithm.SHA256, contentSha, false))
        );
        assertEquals(1, extracted.extractedFiles().size());
        assertEquals("config/mixed_case.json", extracted.extractedFiles().get(0).targetRelativePath());
    }

    @Test
    void stateStoreRecoversAntiDowngradeBaselineFromBakWhenPrimaryMissing(@TempDir Path root) throws Exception {
        LocalState v2 = new LocalState(
                LocalState.CURRENT_SCHEMA_VERSION,
                "2.0.0",
                "win32-x64",
                "a".repeat(64),
                "key-1",
                Map.of("mods/a.jar", new ManagedFileRecord(10L, 100L, 0, HashAlgorithm.SHA256, "b".repeat(64))),
                Optional.empty(),
                Optional.empty(),
                Optional.empty(),
                "source-1",
                null,
                Optional.empty()
        );
        StateStore.save(root, v2);
        Files.delete(StateStore.stateFilePath(root));
        assertTrue(Files.isRegularFile(StateStore.stateBackupFilePath(root)));

        StateLoadResult loaded = StateStore.load(root);
        assertEquals(StateLoadResult.Status.RECOVERED_FROM_BACKUP, loaded.status());
        assertEquals("2.0.0", loaded.state().installedVersion());

        SecurityPolicyException downgradeEx = assertThrows(
                SecurityPolicyException.class,
                () -> VersionGuard.check(loaded.state().installedVersion(), "1.0.0")
        );
        assertEquals(SecurityErrorCode.DOWNGRADE_BLOCKED, downgradeEx.getErrorCode());
    }
}
