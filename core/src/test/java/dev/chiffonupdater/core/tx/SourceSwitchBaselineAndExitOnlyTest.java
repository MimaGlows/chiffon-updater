package dev.chiffonupdater.core.tx;

import com.sun.net.httpserver.HttpServer;
import dev.chiffonupdater.core.config.EffectiveConfigResolver;
import dev.chiffonupdater.core.config.ThemeConfig;
import dev.chiffonupdater.core.config.UpdaterConfig;
import dev.chiffonupdater.core.config.VerifyConfig;
import dev.chiffonupdater.core.crypto.Ed25519Keys;
import dev.chiffonupdater.core.crypto.Ed25519Signer;
import dev.chiffonupdater.core.crypto.HashUtil;
import dev.chiffonupdater.core.crypto.TrustedKey;
import dev.chiffonupdater.core.download.DownloadConfig;
import dev.chiffonupdater.core.download.DownloadEngine;
import dev.chiffonupdater.core.download.UrlValidator;
import dev.chiffonupdater.core.ffmpeg.RuntimePlatform;
import dev.chiffonupdater.core.manifest.SignatureChainVerifier;
import dev.chiffonupdater.core.manifest.VerifiedIndexToml;
import dev.chiffonupdater.core.manifest.VerifiedPackToml;
import dev.chiffonupdater.core.manifest.VerifiedRelease;
import dev.chiffonupdater.core.manifest.VerifiedSignatureChain;
import dev.chiffonupdater.core.security.PathSafetyPolicy;
import dev.chiffonupdater.core.security.SecurityErrorCode;
import dev.chiffonupdater.core.security.SecurityPolicyException;
import dev.chiffonupdater.core.state.LocalIntegrityChecker;
import dev.chiffonupdater.core.state.LocalState;
import dev.chiffonupdater.core.state.StateStore;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.io.IOException;
import java.io.OutputStream;
import java.net.InetSocketAddress;
import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.nio.file.Path;
import java.security.KeyPair;
import java.util.List;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.Executors;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * Part C core tests verifying:
 * <ul>
 *   <li>Confirmed custom source switch resets anti-downgrade baseline (e.g. 5.4.0 -> third-party 1.0.0)</li>
 *   <li>Subsequent downgrade within the SAME source_id (1.0.0 -> 0.9.0) is still strictly blocked</li>
 *   <li>{@code auto_restart_after_update = false} builds commit-and-exit helper args without {@code --relaunch}</li>
 * </ul>
 */
class SourceSwitchBaselineAndExitOnlyTest {
    private HttpServer server;

    @AfterEach
    void tearDown() {
        if (server != null) {
            server.stop(0);
            server = null;
        }
    }

    @Test
    void confirmedSourceSwitchResetsAntiDowngradeBaselineWhileSameSourceDowngradeRemainsBlocked(@TempDir Path tempDir) throws Exception {
        KeyPair origKey = Ed25519Keys.generateKeyPair();
        KeyPair thirdPartyKey = Ed25519Keys.generateKeyPair();

        Map<String, byte[]> files = new ConcurrentHashMap<>();
        server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        server.setExecutor(Executors.newCachedThreadPool());
        server.createContext("/", exchange -> {
            String path = exchange.getRequestURI().getRawPath();
            byte[] data = files.get(path);
            if (data == null) {
                exchange.sendResponseHeaders(404, -1);
                exchange.close();
                return;
            }
            exchange.sendResponseHeaders(200, data.length);
            try (OutputStream os = exchange.getResponseBody()) {
                os.write(data);
            }
            exchange.close();
        });
        server.start();
        int port = server.getAddress().getPort();

        Path instanceRoot = tempDir.resolve("instance");
        UrlValidator loopbackValidator = raw -> URI.create(raw);

        // 1. Install 5.4.0 from Original Source A
        UpdaterConfig cfgA = buildConfig(port, "/repoA/release.json", "orig-a", origKey);
        String sourceIdA = EffectiveConfigResolver.computeSourceId(cfgA.releaseUrl(), cfgA.trustedKeys());
        VerifiedSignatureChain chainA = publishMockRelease(files, port, "/repoA", "5.4.0", "orig-a", origKey, "cfg-a=5.4", loopbackValidator);

        try (DownloadEngine engine = new DownloadEngine(DownloadConfig.defaults(), loopbackValidator)) {
            SyncEngine syncEngine = new SyncEngine(
                    engine,
                    new PathSafetyPolicy(),
                    new LocalIntegrityChecker(),
                    new TransactionCommitter(),
                    RuntimePlatform.LINUX_X64
            );
            SyncResult resA = syncEngine.sync(
                    instanceRoot,
                    cfgA,
                    chainA,
                    new SyncEngine.SyncOptions(false, false, true, sourceIdA, false),
                    null
            );
            assertEquals(SyncResult.Status.COMMITTED_IN_PROCESS, resA.status());
            LocalState stateAfterA = StateStore.load(instanceRoot).state();
            assertEquals("5.4.0", stateAfterA.installedVersion());
            assertEquals(sourceIdA, stateAfterA.sourceId());

            // 2. Switch to Third-Party Source B at LOWER version 1.0.0:
            //    2a) WITHOUT sourceSwitchConfirmed -> VersionGuard MUST block 5.4.0 -> 1.0.0!
            UpdaterConfig cfgB = buildConfig(port, "/repoB/release.json", "tp-b", thirdPartyKey);
            String sourceIdB = EffectiveConfigResolver.computeSourceId(cfgB.releaseUrl(), cfgB.trustedKeys());
            VerifiedSignatureChain chainB10 = publishMockRelease(files, port, "/repoB", "1.0.0", "tp-b", thirdPartyKey, "cfg-b=1.0", loopbackValidator);

            SecurityPolicyException unconfirmedDowngrade = assertThrows(SecurityPolicyException.class, () ->
                    syncEngine.sync(
                            instanceRoot,
                            cfgB,
                            chainB10,
                            new SyncEngine.SyncOptions(false, false, true, sourceIdB, false),
                            null
                    )
            );
            assertEquals(SecurityErrorCode.DOWNGRADE_BLOCKED, unconfirmedDowngrade.getErrorCode());

            //    2b) WITH sourceSwitchConfirmed=true for new sourceIdB -> baseline resets cleanly & commits 1.0.0!
            SyncResult resB10 = syncEngine.sync(
                    instanceRoot,
                    cfgB,
                    chainB10,
                    new SyncEngine.SyncOptions(false, false, true, sourceIdB, true),
                    null
            );
            assertEquals(SyncResult.Status.COMMITTED_IN_PROCESS, resB10.status());
            LocalState stateAfterB10 = StateStore.load(instanceRoot).state();
            assertEquals("1.0.0", stateAfterB10.installedVersion());
            assertEquals(sourceIdB, stateAfterB10.sourceId());

            // 3. Subsequent downgrade INSIDE Source B (1.0.0 -> 0.9.0) MUST be blocked even if sourceSwitchConfirmed=true,
            //    because currentState.sourceId() already equals sourceIdB!
            VerifiedSignatureChain chainB09 = publishMockRelease(files, port, "/repoB", "0.9.0", "tp-b", thirdPartyKey, "cfg-b=0.9", loopbackValidator);
            SecurityPolicyException sameSourceDowngrade = assertThrows(SecurityPolicyException.class, () ->
                    syncEngine.sync(
                            instanceRoot,
                            cfgB,
                            chainB09,
                            new SyncEngine.SyncOptions(false, false, true, sourceIdB, true),
                            null
                    )
            );
            assertEquals(SecurityErrorCode.DOWNGRADE_BLOCKED, sameSourceDowngrade.getErrorCode());
        }
    }

    @Test
    void helperLaunchSpecOmitsRelaunchWhenAutoRestartIsFalse(@TempDir Path tempDir) {
        Path javaBin = tempDir.resolve("javaw.exe");
        Path helperJar = tempDir.resolve("chiffon-helper.jar");
        Path journal = tempDir.resolve(".chiffon-journal.json");
        Path relaunchFile = tempDir.resolve(".chiffon-relaunch.json");

        List<String> autoRestartArgs = HelperLaunchSpec.buildArgv(javaBin, helperJar, journal, 12345L, relaunchFile, true);
        assertTrue(autoRestartArgs.contains("--relaunch"), "auto_restart=true must pass --relaunch");
        assertTrue(autoRestartArgs.contains(relaunchFile.toAbsolutePath().normalize().toString()));

        List<String> exitOnlyArgs = HelperLaunchSpec.buildArgv(javaBin, helperJar, journal, 12345L, relaunchFile, false);
        assertFalse(exitOnlyArgs.contains("--relaunch"), "auto_restart=false must omit --relaunch so helper commits and exits");
        assertTrue(exitOnlyArgs.contains("--journal"));
        assertTrue(exitOnlyArgs.contains("--pid"));
    }

    private static UpdaterConfig buildConfig(int port, String relPath, String keyId, KeyPair kp) {
        return new UpdaterConfig(
                1,
                "Test Pack",
                URI.create("http://127.0.0.1:" + port + relPath),
                List.of(TrustedKey.of(keyId, kp.getPublic())),
                List.of("127.0.0.1"),
                List.of(),
                4,
                false,
                ThemeConfig.DEFAULT,
                true,
                "stable",
                VerifyConfig.DISABLED
        );
    }

    private static VerifiedSignatureChain publishMockRelease(
            Map<String, byte[]> files,
            int port,
            String prefix,
            String version,
            String keyId,
            KeyPair kp,
            String cfgContent,
            UrlValidator validator
    ) {
        byte[] cfgBytes = cfgContent.getBytes(StandardCharsets.UTF_8);
        String cfgSha = HashUtil.sha256Hex(cfgBytes);
        String fileRel = "files/" + cfgSha.substring(0, 16) + "/test.toml";
        files.put(prefix + "/" + fileRel, cfgBytes);

        byte[] indexBytes = """
                hash-format = "sha256"

                [[files]]
                file = "%s"
                alias = "config/test.toml"
                hash = "%s"
                """.formatted(fileRel, cfgSha).getBytes(StandardCharsets.UTF_8);
        String idxSha = HashUtil.sha256Hex(indexBytes);
        String idxName = "index-client-" + idxSha.substring(0, 8) + ".toml";
        files.put(prefix + "/" + idxName, indexBytes);

        byte[] packBytes = """
                name = "Test"
                version = "%s"
                pack-format = "packwiz:1.1.0"

                [index]
                file = "%s"
                hash-format = "sha256"
                hash = "%s"
                """.formatted(version, idxName, idxSha).getBytes(StandardCharsets.UTF_8);
        String packSha = HashUtil.sha256Hex(packBytes);
        files.put(prefix + "/pack.toml", packBytes);

        byte[] releaseBytes = """
                {
                  "schema_version": 1,
                  "version": "%s",
                  "channel": "stable",
                  "published": "2026-12-01T00:00:00Z",
                  "key_id": "%s",
                  "pack": {
                    "url": "http://127.0.0.1:%d%s/pack.toml",
                    "sha256": "%s"
                  }
                }
                """.formatted(version, keyId, port, prefix, packSha).getBytes(StandardCharsets.UTF_8);
        String sig = Ed25519Signer.signBase64(releaseBytes, kp.getPrivate());

        SignatureChainVerifier verifier = new SignatureChainVerifier();
        VerifiedRelease vr = verifier.verifyRelease(
                releaseBytes,
                sig,
                new dev.chiffonupdater.core.crypto.TrustedKeyRing(List.of(TrustedKey.of(keyId, kp.getPublic()))),
                validator,
                "stable"
        );
        VerifiedPackToml vp = verifier.verifyPackToml(vr, packBytes);
        VerifiedIndexToml vi = verifier.verifyIndexToml(vp, indexBytes);
        return new VerifiedSignatureChain(vr, vp, vi);
    }
}
