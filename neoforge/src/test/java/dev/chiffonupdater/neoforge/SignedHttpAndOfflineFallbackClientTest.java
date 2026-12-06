package dev.chiffonupdater.neoforge;

import dev.chiffonupdater.core.crypto.Ed25519Keys;
import dev.chiffonupdater.core.crypto.Ed25519Signer;
import dev.chiffonupdater.core.json.JsonValue;
import dev.chiffonupdater.core.json.StrictJsonParser;
import dev.chiffonupdater.core.state.LocalState;
import dev.chiffonupdater.core.state.StateStore;
import dev.chiffonupdater.neoforge.client.runtime.UpdateSessionController;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.net.ConnectException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.KeyPair;
import java.util.Map;
import java.util.Optional;
import java.util.Set;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * Client-side tests for v0.2.0 M1 signed-HTTP UI indicator, i18n alignment,
 * and offline fallback gate behavior in {@link UpdateSessionController}.
 */
class SignedHttpAndOfflineFallbackClientTest {
    @TempDir
    Path tempDir;

    @Test
    void signedHttpStatusKeysAndZhEnLangAlignmentAreExact() throws Exception {
        assertEquals(
                "chiffon_updater.signature.verified_signed_http",
                UpdateSessionController.verifiedSignatureTranslationKey(true)
        );
        assertEquals(
                "chiffon_updater.signature.verified",
                UpdateSessionController.verifiedSignatureTranslationKey(false)
        );

        var zh = StrictJsonParser.parseObject(
                SignedHttpAndOfflineFallbackClientTest.class
                        .getResourceAsStream("/assets/chiffon_updater/lang/zh_cn.json")
                        .readAllBytes()
        );
        var en = StrictJsonParser.parseObject(
                SignedHttpAndOfflineFallbackClientTest.class
                        .getResourceAsStream("/assets/chiffon_updater/lang/en_us.json")
                        .readAllBytes()
        );
        Set<String> zhKeys = zh.members().keySet();
        Set<String> enKeys = en.members().keySet();
        assertEquals(zhKeys, enKeys, "zh_cn.json and en_us.json must stay 100% key-aligned");

        assertEquals(
                "未加密直连 · 内容已验签 · %s",
                ((JsonValue.JsonString) zh.get("chiffon_updater.signature.verified_signed_http")).value()
        );
        assertEquals(
                "Signed HTTP · Verified · %s",
                ((JsonValue.JsonString) en.get("chiffon_updater.signature.verified_signed_http")).value()
        );
        assertTrue(zhKeys.contains("chiffon_updater.button.enter_offline"));
        assertTrue(zhKeys.contains("chiffon_updater.error.offline_fallback_hint"));
        assertTrue(zhKeys.contains("chiffon_updater.toast.offline_mode_entered"));
        assertTrue(zhKeys.contains("chiffon_updater.wizard.confirm.signed_http_warning"));
    }

    @Test
    void offlineFallbackPermitsLocalPlayWhenOriginUnreachableAndLocalStateIsValid() throws Exception {
        KeyPair keyA = Ed25519Keys.generateKeyPair();
        Path instanceRoot = tempDir.resolve("inst-offline-ok");
        writeClientConfig(instanceRoot, keyA, true, true);
        StateStore.save(instanceRoot, new LocalState(
                LocalState.CURRENT_SCHEMA_VERSION,
                "1.4.2",
                "windows-x64",
                "a".repeat(64),
                "k1",
                Map.of(),
                Optional.empty(),
                Optional.empty(),
                Optional.empty()
        ));

        UpdateSessionController controller = new UpdateSessionController(instanceRoot, "0.2.0-alpha.1");
        controller.setManifestFetcherFactory(policy -> (uri, noCache, maxBytes) -> {
            throw new ConnectException("Connection refused: host powered off");
        });

        controller.startIfNeeded();
        UpdateSessionController.UiState state = awaitTerminalState(controller);

        assertEquals(UpdateSessionController.GateStatus.ERROR, state.gateStatus());
        assertTrue(state.signedHttpMode(), "signedHttpMode flag must be propagated to UiState");
        assertTrue(state.offlineFallbackAvailable(), "Offline fallback must be offered when unreachable with valid state");
        assertEquals("1.4.2", state.offlineFallbackVersion());
        assertFalse(controller.isGateCleared());

        assertTrue(controller.proceedOfflineWithLocalVersion());
        assertTrue(controller.isGateCleared());
        assertEquals(UpdateSessionController.GateStatus.UP_TO_DATE, controller.uiState().gateStatus());
        assertEquals("chiffon_updater.toast.offline_mode_entered", controller.consumePendingTitleToastKey());
    }

    @Test
    void offlineFallbackDeniedWhenNoLocalStateOrWhenSignatureFails() throws Exception {
        KeyPair keyA = Ed25519Keys.generateKeyPair();
        KeyPair attackerKey = Ed25519Keys.generateKeyPair();

        // Case A: No local .chiffon-state.json -> MUST NOT offer offline fallback
        Path noStateRoot = tempDir.resolve("inst-no-state");
        writeClientConfig(noStateRoot, keyA, true, true);
        UpdateSessionController noStateCtrl = new UpdateSessionController(noStateRoot, "0.2.0-alpha.1");
        noStateCtrl.setManifestFetcherFactory(policy -> (uri, noCache, maxBytes) -> {
            throw new ConnectException("Connection refused");
        });
        noStateCtrl.startIfNeeded();
        UpdateSessionController.UiState noStateUi = awaitTerminalState(noStateCtrl);
        assertEquals(UpdateSessionController.GateStatus.ERROR, noStateUi.gateStatus());
        assertFalse(noStateUi.offlineFallbackAvailable(), "Offline fallback forbidden without valid local install");
        assertFalse(noStateCtrl.proceedOfflineWithLocalVersion());
        assertFalse(noStateCtrl.isGateCleared());

        // Case B: Valid local state, but release.json signature is forged -> MUST NEVER allow offline fallback!
        Path badSigRoot = tempDir.resolve("inst-bad-sig");
        writeClientConfig(badSigRoot, keyA, true, true);
        StateStore.save(badSigRoot, new LocalState(
                LocalState.CURRENT_SCHEMA_VERSION,
                "1.4.2",
                "windows-x64",
                "a".repeat(64),
                "k1",
                Map.of(),
                Optional.empty(),
                Optional.empty(),
                Optional.empty()
        ));
        byte[] releaseBytes = """
                {
                  "schema_version": 1,
                  "pack_name": "OfflineTestPack",
                  "channel": "stable",
                  "version": "1.5.0",
                  "published": "2026-12-06T00:00:00Z",
                  "key_id": "k1",
                  "pack": {
                    "url": "http://127.0.0.1:8765/pack/pack.toml",
                    "sha256": "%s"
                  }
                }
                """.formatted("b".repeat(64)).getBytes(StandardCharsets.UTF_8);
        byte[] forgedSigBytes = Ed25519Signer.signBase64(releaseBytes, attackerKey.getPrivate())
                .getBytes(StandardCharsets.UTF_8);

        UpdateSessionController badSigCtrl = new UpdateSessionController(badSigRoot, "0.2.0-alpha.1");
        badSigCtrl.setManifestFetcherFactory(policy -> (uri, noCache, maxBytes) -> {
            if (uri.toASCIIString().endsWith(".sig")) {
                return forgedSigBytes;
            }
            return releaseBytes;
        });
        badSigCtrl.startIfNeeded();
        UpdateSessionController.UiState badSigUi = awaitTerminalState(badSigCtrl);
        assertEquals(UpdateSessionController.GateStatus.ERROR, badSigUi.gateStatus());
        assertFalse(badSigUi.offlineFallbackAvailable(), "Signature verification failure MUST strictly forbid offline fallback");
        assertFalse(badSigCtrl.proceedOfflineWithLocalVersion());
        assertFalse(badSigCtrl.isGateCleared());
    }

    private static void writeClientConfig(
            Path instanceRoot,
            KeyPair keyA,
            boolean allowSignedHttp,
            boolean allowOfflineFallback
    ) throws Exception {
        Path cfgPath = instanceRoot.resolve("config/chiffon-updater.json");
        Files.createDirectories(cfgPath.getParent());
        Files.writeString(cfgPath, """
                {
                  "config_version": 1,
                  "pack_name": "OfflineTestPack",
                  "release_url": "http://127.0.0.1:8765/pack/release.json",
                  "allow_signed_http": %s,
                  "allow_offline_fallback": %s,
                  "trusted_keys": [{ "key_id": "k1", "public_key": "%s" }],
                  "allowed_hosts": ["127.0.0.1"]
                }
                """.formatted(
                allowSignedHttp,
                allowOfflineFallback,
                Ed25519Keys.encodePublicKeyBase64(keyA.getPublic())
        ), StandardCharsets.UTF_8);
    }

    private static UpdateSessionController.UiState awaitTerminalState(UpdateSessionController controller)
            throws InterruptedException {
        long deadline = System.nanoTime() + 5_000_000_000L;
        while (System.nanoTime() < deadline) {
            UpdateSessionController.UiState st = controller.uiState();
            if (st.gateStatus() == UpdateSessionController.GateStatus.ERROR
                    || st.gateStatus() == UpdateSessionController.GateStatus.UP_TO_DATE) {
                return st;
            }
            Thread.sleep(20L);
        }
        return controller.uiState();
    }
}
