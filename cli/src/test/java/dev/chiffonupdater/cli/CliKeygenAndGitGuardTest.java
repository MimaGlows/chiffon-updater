package dev.chiffonupdater.cli;

import dev.chiffonupdater.core.crypto.Ed25519Keys;
import dev.chiffonupdater.core.crypto.Ed25519Signer;
import dev.chiffonupdater.core.crypto.Ed25519Verifier;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.io.ByteArrayOutputStream;
import java.io.PrintStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.PrivateKey;
import java.security.PublicKey;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

class CliKeygenAndGitGuardTest {

    @Test
    void keygenCreatesValidEd25519KeyPairAndPrintsFingerprint(@TempDir Path tempDir) throws Exception {
        Path keyDir = tempDir.resolve("offline-keys");
        InvocationResult res = runCli("keygen", "--key-id", "maintainer-2026-11", "--out-dir", keyDir.toString());

        assertEquals(0, res.exitCode(), "stderr: " + res.stderr());

        Path privFile = keyDir.resolve("maintainer-2026-11.priv");
        Path pubFile = keyDir.resolve("maintainer-2026-11.pub");
        assertTrue(Files.isRegularFile(privFile));
        assertTrue(Files.isRegularFile(pubFile));

        String pubBase64 = Files.readString(pubFile, StandardCharsets.UTF_8).trim();
        String privBase64 = Files.readString(privFile, StandardCharsets.UTF_8).trim();
        PublicKey pub = Ed25519Keys.decodePublicKeyBase64(pubBase64);
        PrivateKey priv = Ed25519Keys.decodePrivateKeyBase64(privBase64);
        String shortFp = Ed25519Keys.shortFingerprint(pub);

        assertTrue(res.stdout().contains("maintainer-2026-11"));
        assertTrue(res.stdout().contains(pubBase64));
        assertTrue(res.stdout().contains(shortFp));

        byte[] payload = "raw-bytes-测试\n".getBytes(StandardCharsets.UTF_8);
        String sig = Ed25519Signer.signBase64(payload, priv);
        assertTrue(Ed25519Verifier.verifyBase64(payload, sig, pub));
    }

    @Test
    void keygenRefusesOverwriteWithoutForceAndAllowsWithForce(@TempDir Path tempDir) throws Exception {
        Path keyDir = tempDir.resolve("keys");
        InvocationResult first = runCli("keygen", "--key-id", "release-key", "--out-dir", keyDir.toString());
        assertEquals(0, first.exitCode());
        String originalPub = Files.readString(keyDir.resolve("release-key.pub"), StandardCharsets.UTF_8);

        InvocationResult second = runCli("keygen", "--key-id", "release-key", "--out-dir", keyDir.toString());
        assertNotEquals(0, second.exitCode());
        assertTrue(second.stderr().contains("Refusing to overwrite"));
        assertEquals(originalPub, Files.readString(keyDir.resolve("release-key.pub"), StandardCharsets.UTF_8));

        InvocationResult forced = runCli("keygen", "--key-id", "release-key", "--out-dir", keyDir.toString(), "--force");
        assertEquals(0, forced.exitCode());
        assertNotEquals(originalPub, Files.readString(keyDir.resolve("release-key.pub"), StandardCharsets.UTF_8));
    }

    @Test
    void keygenRefusesTargetInsideGitRepoDirectory(@TempDir Path tempDir) throws Exception {
        Path gitRepo = tempDir.resolve("my-modpack-repo");
        Files.createDirectories(gitRepo.resolve(".git"));
        Path nestedOut = gitRepo.resolve("secrets/keys");

        InvocationResult res = runCli("keygen", "--key-id", "bad-key", "--out-dir", nestedOut.toString());

        assertNotEquals(0, res.exitCode());
        assertTrue(res.stderr().contains("Git repository"), "stderr: " + res.stderr());
        assertFalse(Files.exists(nestedOut.resolve("bad-key.priv")));
        assertFalse(Files.exists(nestedOut.resolve("bad-key.pub")));
    }

    @Test
    void keygenRefusesTargetInsideGitWorktreeFile(@TempDir Path tempDir) throws Exception {
        Path worktree = tempDir.resolve("worktree-repo");
        Files.createDirectories(worktree);
        Files.writeString(worktree.resolve(".git"), "gitdir: /some/other/repo/.git/worktrees/wt\n", StandardCharsets.UTF_8);

        InvocationResult res = runCli("keygen", "--key-id", "wt-key", "--out-dir", worktree.resolve("sub").toString());

        assertNotEquals(0, res.exitCode());
        assertTrue(res.stderr().contains("Git repository"), "stderr: " + res.stderr());
        assertFalse(Files.exists(worktree.resolve("sub/wt-key.priv")));
    }

    @Test
    void signRefusesPrivateKeyLocatedInsideGitRepo(@TempDir Path tempDir) throws Exception {
        // Generate valid key outside git first
        Path safeKeys = tempDir.resolve("safe-keys");
        assertEquals(0, runCli("keygen", "--key-id", "k1", "--out-dir", safeKeys.toString()).exitCode());

        // Copy private key into a git repo
        Path gitRepo = tempDir.resolve("repo");
        Files.createDirectories(gitRepo.resolve(".git"));
        Path leakedPriv = gitRepo.resolve("k1.priv");
        Files.copy(safeKeys.resolve("k1.priv"), leakedPriv);

        Path releaseJson = tempDir.resolve("release.json");
        Files.writeString(releaseJson, "{\"key_id\": \"k1\"}\n", StandardCharsets.UTF_8);

        InvocationResult res = runCli("sign", "--release", releaseJson.toString(), "--private-key", leakedPriv.toString());

        assertNotEquals(0, res.exitCode());
        assertTrue(res.stderr().contains("Git repository"), "stderr: " + res.stderr());
        assertFalse(Files.exists(tempDir.resolve("release.json.sig")));
    }

    @Test
    void p2_4_pushRefusesPrivateKeysInsideGitRepository(@TempDir Path tempDir) throws Exception {
        Path safeKeys = tempDir.resolve("safe-keys");
        assertEquals(0, runCli("keygen", "--key-id", "k1", "--out-dir", safeKeys.toString()).exitCode());

        Path gitRepo = tempDir.resolve("repo-push");
        Files.createDirectories(gitRepo.resolve(".git"));
        Path leakedKey = gitRepo.resolve("leaked.priv");
        Files.copy(safeKeys.resolve("k1.priv"), leakedKey);

        Path releaseJson = tempDir.resolve("release.json");
        Files.writeString(releaseJson, """
                {"schema_version":1,"version":"1.0.0","channel":"stable","published":"2026-12-01T00:00:00Z","key_id":"k1"}
                """, StandardCharsets.UTF_8);

        // 1. push --mode notice --key <inside git>
        InvocationResult r1 = runCli(
                "push", "--url", "http://127.0.0.1:9", "--mode", "notice",
                "--clear-notice", "--key", leakedKey.toString(), "--key-id", "k1", "--admin-token", "tok"
        );
        assertNotEquals(0, r1.exitCode());
        assertTrue(r1.stderr().contains("Git repository"), "notice stderr: " + r1.stderr());

        // 2. push --mode auth-config --key <inside git>
        InvocationResult r2 = runCli(
                "push", "--url", "http://127.0.0.1:9", "--mode", "auth-config",
                "--auth-required", "false", "--key", leakedKey.toString(), "--key-id", "k1", "--admin-token", "tok"
        );
        assertNotEquals(0, r2.exitCode());
        assertTrue(r2.stderr().contains("Git repository"), "auth-config stderr: " + r2.stderr());

        // 3. push --export-static --key-b <inside git>
        Path staticOut = tempDir.resolve("handshake.json");
        InvocationResult r3 = runCli(
                "push", "--export-static", staticOut.toString(),
                "--release", releaseJson.toString(), "--key-b", leakedKey.toString()
        );
        assertNotEquals(0, r3.exitCode());
        assertTrue(r3.stderr().contains("Git repository"), "export-static stderr: " + r3.stderr());
        assertFalse(Files.exists(staticOut));
    }

    private static InvocationResult runCli(String... args) {
        ByteArrayOutputStream outBuf = new ByteArrayOutputStream();
        ByteArrayOutputStream errBuf = new ByteArrayOutputStream();
        int code = CliApp.run(
                args,
                new PrintStream(outBuf, true, StandardCharsets.UTF_8),
                new PrintStream(errBuf, true, StandardCharsets.UTF_8)
        );
        return new InvocationResult(code, outBuf.toString(StandardCharsets.UTF_8), errBuf.toString(StandardCharsets.UTF_8));
    }

    private record InvocationResult(int exitCode, String stdout, String stderr) {
    }
}
