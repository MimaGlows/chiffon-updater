package dev.chiffonupdater.core;

import com.sun.net.httpserver.HttpServer;
import dev.chiffonupdater.core.auth.DownloadAuthException;
import dev.chiffonupdater.core.auth.HandshakeDownloadAuthorizer;
import dev.chiffonupdater.core.auth.PasscodePromptCallback;
import dev.chiffonupdater.core.config.VerifyConfig;
import dev.chiffonupdater.core.crypto.Ed25519Keys;
import dev.chiffonupdater.core.crypto.Ed25519Signer;
import dev.chiffonupdater.core.crypto.HashAlgorithm;
import dev.chiffonupdater.core.crypto.HashUtil;
import dev.chiffonupdater.core.crypto.TrustedKey;
import dev.chiffonupdater.core.crypto.TrustedKeyRing;
import dev.chiffonupdater.core.download.DownloadConfig;
import dev.chiffonupdater.core.download.DownloadEngine;
import dev.chiffonupdater.core.download.DownloadRequest;
import dev.chiffonupdater.core.download.DownloadResult;
import dev.chiffonupdater.core.handshake.DownloadAuthDescriptor;
import dev.chiffonupdater.core.handshake.HandshakeClient;
import dev.chiffonupdater.core.handshake.HandshakeEnvelope;
import dev.chiffonupdater.core.handshake.HandshakePayload;
import dev.chiffonupdater.core.handshake.HandshakeVerificationException;
import dev.chiffonupdater.core.handshake.HandshakeVerificationResult;
import dev.chiffonupdater.core.manifest.SignatureChainVerifier;
import dev.chiffonupdater.core.manifest.VerifiedRelease;
import dev.chiffonupdater.core.security.PathSafetyPolicy;
import dev.chiffonupdater.core.state.LocalState;
import dev.chiffonupdater.core.state.ManagedFileRecord;
import dev.chiffonupdater.core.state.StateLoadResult;
import dev.chiffonupdater.core.state.StateStore;
import dev.chiffonupdater.core.tx.CommitResult;
import dev.chiffonupdater.core.tx.JournalOperation;
import dev.chiffonupdater.core.tx.TransactionCommitter;
import dev.chiffonupdater.core.tx.TransactionJournal;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.net.InetSocketAddress;
import java.net.URI;
import java.nio.channels.FileChannel;
import java.nio.channels.FileLock;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardOpenOption;
import java.security.KeyPair;
import java.time.Duration;
import java.time.Instant;
import java.time.OffsetDateTime;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Optional;
import java.util.concurrent.Executors;
import java.util.concurrent.atomic.AtomicInteger;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

class AuditBatch1HardeningTest {
    private HttpServer server;
    private URI baseUri;

    @BeforeEach
    void setUp() throws Exception {
        server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        server.setExecutor(Executors.newCachedThreadPool());
        server.start();
        baseUri = URI.create("http://127.0.0.1:" + server.getAddress().getPort());
    }

    @AfterEach
    void tearDown() {
        if (server != null) {
            server.stop(0);
        }
    }

    @Test
    void f05_onlineHandshakeRejectsStaticPayloadWithoutFreshnessWhenRequired() throws Exception {
        KeyPair keyA = Ed25519Keys.generateKeyPair();
        KeyPair keyB = Ed25519Keys.generateKeyPair();
        VerifiedRelease release = buildSignedRelease(keyA, "5.5.0", "stable");

        // Static payload omitting issued_at, expires_at, and nonce
        HandshakePayload staticPayload = new HandshakePayload(
                1,
                "5.5.0",
                "stable",
                release.releaseSha256(),
                "2026-11-30T12:00:00+08:00",
                OffsetDateTime.parse("2026-11-30T12:00:00+08:00"),
                Optional.empty(),
                Optional.empty()
        );
        byte[] staticEnvelopeBytes = HandshakeEnvelope.sign(staticPayload, keyB.getPrivate()).toPrettyUtf8Bytes();
        server.createContext("/pack/handshake", ex -> {
            ex.sendResponseHeaders(200, staticEnvelopeBytes.length);
            ex.getResponseBody().write(staticEnvelopeBytes);
            ex.close();
        });
        server.createContext("/pack/handshake.json", ex -> {
            ex.sendResponseHeaders(200, staticEnvelopeBytes.length);
            ex.getResponseBody().write(staticEnvelopeBytes);
            ex.close();
        });

        HandshakeClient client = new HandshakeClient(URI::create, Duration.ofSeconds(3));

        // Online endpoint (/pack/handshake) with verify_required=true MUST reject static replay
        VerifyConfig onlineCfg = VerifyConfig.of(baseUri.resolve("/pack/handshake"), keyB.getPublic(), true);
        HandshakeVerificationException ex = assertThrows(
                HandshakeVerificationException.class,
                () -> client.verify(onlineCfg, release)
        );
        assertEquals(HandshakeVerificationException.ErrorCode.HANDSHAKE_EXPIRED, ex.errorCode());

        // Static file endpoint (/pack/handshake.json) remains backward-compatible
        VerifyConfig staticCfg = VerifyConfig.of(baseUri.resolve("/pack/handshake.json"), keyB.getPublic(), true);
        HandshakeVerificationResult staticRes = client.verify(staticCfg, release);
        assertTrue(staticRes.isVerified());
    }

    @Test
    void c3_stateStoreHotBackupPreservesBaselineWhenPrimaryIsCorruptedWithoutEnablingDeletes(@TempDir Path tempDir) throws Exception {
        String hash = HashUtil.sha256Hex("mod-bytes".getBytes(StandardCharsets.UTF_8));
        LocalState v2 = new LocalState(
                LocalState.CURRENT_SCHEMA_VERSION,
                "2.0.0",
                "win32-x64",
                hash,
                "key-2026",
                Map.of("mods/example.jar", new ManagedFileRecord(9L, 1733000000L, 0, HashAlgorithm.SHA256, hash)),
                Optional.empty(),
                Optional.empty()
        );
        StateStore.save(tempDir, v2);
        assertTrue(Files.isRegularFile(StateStore.stateBackupFilePath(tempDir)));

        // Corrupt primary .chiffon-state.json
        Files.writeString(StateStore.stateFilePath(tempDir), "{corrupted-json", StandardCharsets.UTF_8);

        StateLoadResult loaded = StateStore.load(tempDir);
        assertEquals(StateLoadResult.Status.RECOVERED_FROM_BACKUP, loaded.status());
        assertFalse(loaded.canTrustForCleanup(), "FR-9.6: recovered backup state must NOT trigger file deletions");
        assertEquals("2.0.0", loaded.state().installedVersion(), "Anti-downgrade version baseline must be preserved");
        assertEquals("key-2026", loaded.state().lastKeyId(), "TOFU key_id baseline must be preserved");
        assertEquals(Optional.of("2.0.0"), StateStore.readInstalledVersion(tempDir));

        // PathSafetyPolicy must also protect .chiffon-state.json.bak from remote manifests
        assertTrue(new PathSafetyPolicy().isProtectedPath(".chiffon-state.json.bak"));
    }

    @Test
    void s173_globalRateLimit429DoesNotTriggerPasscodePromptAndRetriesSilently(@TempDir Path tempDir) throws Exception {
        byte[] fileBytes = "SIGNED-MOD-DATA".getBytes(StandardCharsets.UTF_8);
        String fileHash = HashUtil.sha256Hex(fileBytes);
        AtomicInteger authCalls = new AtomicInteger(0);

        server.createContext("/pack/auth", ex -> {
            int call = authCalls.incrementAndGet();
            if (call == 1) {
                byte[] err = "{\"error\":\"rate_limited\",\"reason\":\"rate_limited\",\"retry_after_seconds\":1}"
                        .getBytes(StandardCharsets.UTF_8);
                ex.getResponseHeaders().set("Retry-After", "1");
                ex.sendResponseHeaders(429, err.length);
                ex.getResponseBody().write(err);
                ex.close();
                return;
            }
            byte[] ok = ("{\"expires_at\":\"2099-01-01T00:00:00Z\",\"redact_keys\":[\"sig\"],"
                    + "\"grants\":{\"/files/mods/a.jar\":{\"query_params\":{\"sig\":\"ok\"},\"headers\":{}}}}")
                    .getBytes(StandardCharsets.UTF_8);
            ex.sendResponseHeaders(200, ok.length);
            ex.getResponseBody().write(ok);
            ex.close();
        });
        server.createContext("/files/mods/a.jar", ex -> {
            ex.sendResponseHeaders(200, fileBytes.length);
            ex.getResponseBody().write(fileBytes);
            ex.close();
        });

        HandshakeDownloadAuthorizer authorizer = new HandshakeDownloadAuthorizer(
                baseUri.resolve("/pack/auth"),
                DownloadAuthDescriptor.NOT_REQUIRED,
                URI::create,
                Duration.ofSeconds(5)
        );
        AtomicInteger promptCalls = new AtomicInteger(0);
        PasscodePromptCallback failIfPrompted = ctx -> {
            promptCalls.incrementAndGet();
            return Optional.of("should-never-be-called");
        };

        try (DownloadEngine engine = new DownloadEngine(
                DownloadConfig.defaults(2),
                URI::create,
                authorizer,
                failIfPrompted
        )) {
            Path dest = tempDir.resolve("a.jar");
            DownloadResult res = engine.download(new DownloadRequest(
                    "mods/a.jar",
                    baseUri.resolve("/files/mods/a.jar"),
                    List.of(),
                    dest,
                    HashAlgorithm.SHA256,
                    fileHash,
                    1024 * 1024,
                    "/files/mods/a.jar",
                    fileBytes.length
            ), null);
            assertEquals(fileHash, res.verifiedHash());
            assertEquals(2, authCalls.get(), "Should have retried once after Retry-After=1s");
            assertEquals(0, promptCalls.get(), "Global 429 must NEVER open passcode prompt when download_auth.required=false");
        }
    }

    @Test
    void s173_passcodeLocked429MapsToPasscodeLockoutErrorCode() {
        server.createContext("/pack/auth-locked", ex -> {
            byte[] err = "{\"error\":\"rate_limited\",\"reason\":\"passcode_locked\",\"retry_after_seconds\":45}"
                    .getBytes(StandardCharsets.UTF_8);
            ex.getResponseHeaders().set("Retry-After", "45");
            ex.sendResponseHeaders(429, err.length);
            ex.getResponseBody().write(err);
            ex.close();
        });
        HandshakeDownloadAuthorizer authorizer = new HandshakeDownloadAuthorizer(
                baseUri.resolve("/pack/auth-locked"),
                new DownloadAuthDescriptor(true, Map.of("en_us", "Ask admin")),
                URI::create,
                Duration.ofSeconds(5)
        );
        DownloadAuthException ex = assertThrows(
                DownloadAuthException.class,
                () -> authorizer.authorize(List.of("/files/mods/a.jar"), "wrong")
        );
        assertEquals(DownloadAuthException.ErrorCode.RATE_LIMITED_429, ex.errorCode());
        assertEquals(45, ex.retryAfterSeconds());
    }

    @Test
    void c2_transientWindowsFileLockIsAbsorbedByRetryBackoff(@TempDir Path tempDir) throws Exception {
        if (!System.getProperty("os.name", "").toLowerCase(Locale.ROOT).contains("win")) {
            return;
        }
        Path modsDir = tempDir.resolve("mods");
        Files.createDirectories(modsDir);
        Path target = modsDir.resolve("locked.jar");
        Files.writeString(target, "OLD-VERSION", StandardCharsets.UTF_8);

        Path stagedFile = tempDir.resolve(".chiffon-staging/2.0.0/files/mods/locked.jar");
        Files.createDirectories(stagedFile.getParent());
        byte[] newBytes = "NEW-VERSION".getBytes(StandardCharsets.UTF_8);
        Files.write(stagedFile, newBytes);
        String newHash = HashUtil.sha256Hex(newBytes);

        TransactionJournal journal = new TransactionJournal(
                TransactionJournal.CURRENT_SCHEMA_VERSION,
                "tx-lock-retry",
                "2.0.0",
                "win32-x64",
                newHash,
                "key-1",
                Instant.now(),
                0,
                ".chiffon-staging/2.0.0",
                List.of(new JournalOperation(
                        JournalOperation.Type.REPLACE,
                        "mods/locked.jar",
                        ".chiffon-staging/2.0.0/files/mods/locked.jar",
                        HashAlgorithm.SHA256,
                        newHash,
                        newBytes.length,
                        null
                )),
                Map.of(),
                Optional.empty()
        );

        // Hold an exclusive lock on target and release it after 150ms from a background thread
        FileChannel ch = FileChannel.open(target, StandardOpenOption.READ, StandardOpenOption.WRITE);
        FileLock lock = ch.lock();
        Thread releaser = new Thread(() -> {
            try {
                Thread.sleep(150L);
            } catch (InterruptedException ignored) {
                Thread.currentThread().interrupt();
            } finally {
                try {
                    lock.release();
                } catch (Exception ignored) {
                }
                try {
                    ch.close();
                } catch (Exception ignored) {
                }
            }
        });
        releaser.start();
        try {
            TransactionCommitter committer = new TransactionCommitter(
                    new PathSafetyPolicy(),
                    TransactionCommitter.OperationHook.NO_OP,
                    new long[]{60L, 120L, 250L}
            );
            CommitResult result = committer.commit(tempDir, journal, null);
            assertTrue(result.succeeded(), "Transient lock released within retry window must succeed: " + result.failure());
            assertEquals("NEW-VERSION", Files.readString(target, StandardCharsets.UTF_8));
        } finally {
            releaser.join(2000L);
        }
    }

    private static VerifiedRelease buildSignedRelease(KeyPair keyA, String version, String channel) {
        String keyId = "key-2026-test";
        String json = """
                {
                  "schema_version": 1,
                  "version": "%s",
                  "channel": "%s",
                  "published": "2026-11-30T12:00:00+08:00",
                  "key_id": "%s",
                  "pack": {
                    "url": "https://cdn.example.com/pack/pack.toml",
                    "sha256": "%s"
                  }
                }
                """.formatted(version, channel, keyId, "a".repeat(64));
        byte[] raw = json.getBytes(StandardCharsets.UTF_8);
        String sig = Ed25519Signer.signBase64(raw, keyA.getPrivate());
        TrustedKeyRing ring = new TrustedKeyRing(List.of(TrustedKey.of(keyId, keyA.getPublic())));
        SignatureChainVerifier verifier = new SignatureChainVerifier(new PathSafetyPolicy());
        return verifier.verifyRelease(raw, sig, ring, URI::create, channel);
    }
}
