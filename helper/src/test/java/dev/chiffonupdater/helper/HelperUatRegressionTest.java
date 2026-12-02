package dev.chiffonupdater.helper;

import dev.chiffonupdater.core.tx.CommitFailureCategory;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

class HelperUatRegressionTest {

    @Test
    void invalidPlatformInJournalReturnsJournalErrorWithoutUncaughtException(@TempDir Path tempDir) throws Exception {
        Path journal = tempDir.resolve(".chiffon-journal.json");
        String json = """
                {
                  "schema_version": 1,
                  "transaction_id": "tx-1",
                  "target_version": "5.4.0",
                  "platform": "windows",
                  "index_hash": "0000000000000000000000000000000000000000000000000000000000000000",
                  "key_id": "k1",
                  "created_at": "2026-11-30T12:00:00Z",
                  "attempts": 0,
                  "staging_dir": ".chiffon-staging/5.4.0",
                  "operations": []
                }
                """;
        Files.writeString(journal, json, StandardCharsets.UTF_8);

        HelperArgs args = HelperArgs.parse(new String[]{"--journal", journal.toString()});
        HelperExecutionResult result = new HelperRunner().execute(args);

        assertEquals(HelperExecutionResult.EXIT_JOURNAL_ERROR, result.exitCode());
        assertEquals(HelperExecutionResult.Status.JOURNAL_ERROR, result.status());
        assertTrue(result.message().contains("win32-x64"), "Expected valid platform hint in: " + result.message());
    }

    @Test
    void missingStagedPathReportsJsonFieldName(@TempDir Path tempDir) throws Exception {
        Path journal = tempDir.resolve(".chiffon-journal.json");
        String json = """
                {
                  "schema_version": 1,
                  "transaction_id": "tx-2",
                  "target_version": "5.4.0",
                  "platform": "win32-x64",
                  "index_hash": "0000000000000000000000000000000000000000000000000000000000000000",
                  "key_id": "k1",
                  "created_at": "2026-11-30T12:00:00Z",
                  "attempts": 0,
                  "staging_dir": ".chiffon-staging/5.4.0",
                  "operations": [
                    {
                      "type": "REPLACE",
                      "target_path": "mods/demo.jar",
                      "hash_format": "sha256",
                      "expected_hash": "0000000000000000000000000000000000000000000000000000000000000000",
                      "size_bytes": 10
                    }
                  ]
                }
                """;
        Files.writeString(journal, json, StandardCharsets.UTF_8);

        HelperArgs args = HelperArgs.parse(new String[]{"--journal", journal.toString()});
        HelperExecutionResult result = new HelperRunner().execute(args);

        assertEquals(HelperExecutionResult.EXIT_JOURNAL_ERROR, result.exitCode());
        assertTrue(result.message().contains("staged_path"), "Expected JSON key 'staged_path' in: " + result.message());
        assertFalse(result.message().contains("stagedRelativePath"), "Should not expose Java field name: " + result.message());
    }

    @Test
    void stagingPathTraversalClassifiedAsSecurityPolicyViolation(@TempDir Path tempDir) throws Exception {
        Path journal = tempDir.resolve(".chiffon-journal.json");
        String json = """
                {
                  "schema_version": 1,
                  "transaction_id": "tx-3",
                  "target_version": "5.4.0",
                  "platform": "win32-x64",
                  "index_hash": "0000000000000000000000000000000000000000000000000000000000000000",
                  "key_id": "k1",
                  "created_at": "2026-11-30T12:00:00Z",
                  "attempts": 0,
                  "staging_dir": ".chiffon-staging/5.4.0",
                  "operations": [
                    {
                      "type": "REPLACE",
                      "target_path": "mods/demo.jar",
                      "staged_path": ".chiffon-staging/5.4.0/../../outside.jar",
                      "hash_format": "sha256",
                      "expected_hash": "0000000000000000000000000000000000000000000000000000000000000000",
                      "size_bytes": 10
                    }
                  ]
                }
                """;
        Files.writeString(journal, json, StandardCharsets.UTF_8);

        HelperArgs args = HelperArgs.parse(new String[]{"--journal", journal.toString()});
        HelperExecutionResult result = new HelperRunner().execute(args);

        assertNotNull(result.commitResult());
        assertNotNull(result.commitResult().failure());
        assertEquals(CommitFailureCategory.SECURITY_POLICY_VIOLATION, result.commitResult().failure().category());
    }

    @Test
    void absoluteStagingDirRejectedBeforeCommitAsJournalError(@TempDir Path tempDir) throws Exception {
        Path stagingFile = tempDir.resolve(".chiffon-staging/6.1.0/demo.jar");
        Files.createDirectories(stagingFile.getParent());
        Files.writeString(stagingFile, "new-data", StandardCharsets.UTF_8);
        String sha = dev.chiffonupdater.core.crypto.HashUtil.sha256Hex(stagingFile);

        Path journal = tempDir.resolve(".chiffon-journal.json");
        String absStaging = tempDir.resolve(".chiffon-staging/6.1.0").toAbsolutePath().toString().replace("\\", "\\\\");
        String json = """
                {
                  "schema_version": 1,
                  "transaction_id": "tx-abs-staging",
                  "target_version": "6.1.0",
                  "platform": "win32-x64",
                  "index_hash": "0000000000000000000000000000000000000000000000000000000000000000",
                  "key_id": "k1",
                  "created_at": "2026-11-30T12:00:00Z",
                  "attempts": 0,
                  "staging_dir": "%s",
                  "operations": [
                    {
                      "type": "REPLACE",
                      "target_path": "mods/demo.jar",
                      "staged_path": ".chiffon-staging/6.1.0/demo.jar",
                      "hash_format": "sha256",
                      "expected_hash": "%s",
                      "size_bytes": 8
                    }
                  ]
                }
                """.formatted(absStaging, sha);
        Files.writeString(journal, json, StandardCharsets.UTF_8);

        HelperArgs args = HelperArgs.parse(new String[]{"--journal", journal.toString()});
        HelperExecutionResult result = new HelperRunner().execute(args);

        assertEquals(HelperExecutionResult.EXIT_JOURNAL_ERROR, result.exitCode());
        assertEquals(HelperExecutionResult.Status.JOURNAL_ERROR, result.status());
        assertFalse(Files.exists(tempDir.resolve("mods/demo.jar")), "Must reject invalid staging_dir before modifying target files");
        assertTrue(Files.exists(journal), "Journal must remain untouched on validation failure");
    }

    @Test
    void helperUsageShowsJavaJarInvocation() {
        assertTrue(HelperArgs.usage().contains("java -jar chiffon-helper.jar"));
    }
}
