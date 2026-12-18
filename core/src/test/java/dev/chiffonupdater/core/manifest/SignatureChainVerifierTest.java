package dev.chiffonupdater.core.manifest;

import dev.chiffonupdater.core.TestKeyFixtures;
import dev.chiffonupdater.core.config.UpdaterConfig;
import dev.chiffonupdater.core.config.UpdaterConfigLoader;
import dev.chiffonupdater.core.crypto.Ed25519Signer;
import dev.chiffonupdater.core.crypto.HashUtil;
import dev.chiffonupdater.core.download.UrlValidator;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Path;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

class SignatureChainVerifierTest {

    private final SignatureChainVerifier verifier = new SignatureChainVerifier();

    @Test
    void verifiesCompleteOfflineSignatureChain(@TempDir Path tempDir) throws IOException {
        TestKeyFixtures.EphemeralKey keyA = TestKeyFixtures.generateIn(tempDir, "maintainer-2026-01");
        UpdaterConfig config = createConfig(keyA);

        byte[] indexBytes = """
                hash-format = "sha256"

                [[files]]
                file = "mods/example.pw.toml"
                hash = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
                metafile = true
                """.getBytes(StandardCharsets.UTF_8);
        String indexSha256 = HashUtil.sha256Hex(indexBytes);

        byte[] packTomlBytes = """
                name = "Example Modpack"
                version = "5.4.0"
                pack-format = "packwiz:1.1.0"

                [index]
                file = "index.toml"
                hash-format = "sha256"
                hash = "%s"

                [versions]
                minecraft = "1.21.1"
                neoforge = "21.1.264"
                """.formatted(indexSha256).getBytes(StandardCharsets.UTF_8);
        String packSha256 = HashUtil.sha256Hex(packTomlBytes);

        byte[] releaseBytes = createReleaseJson(keyA.keyId(), "https://cdn.example.com/pack/pack.toml", packSha256);
        String sigBase64 = Ed25519Signer.signBase64(releaseBytes, keyA.privateKey());

        VerifiedSignatureChain chain = verifier.verifyChain(releaseBytes, sigBase64, packTomlBytes, indexBytes, config, testValidator(config));
        assertEquals("5.4.0", chain.release().manifest().version());
        assertTrue(chain.release().verificationResult().valid());
        assertEquals(packSha256, chain.packToml().packSha256());
        assertEquals("index.toml", chain.packToml().indexInfo().file());
        assertEquals(indexSha256, chain.indexToml().indexSha256());
    }

    @Test
    void a21_tamperedReleaseJsonFailsAtSignatureStageBeforeReadingPack(@TempDir Path tempDir) throws IOException {
        TestKeyFixtures.EphemeralKey keyA = TestKeyFixtures.generateIn(tempDir, "maintainer-2026-01");
        UpdaterConfig config = createConfig(keyA);

        String dummySha = "a".repeat(64);
        byte[] releaseBytes = createReleaseJson(keyA.keyId(), "https://cdn.example.com/pack/pack.toml", dummySha);
        String sigBase64 = Ed25519Signer.signBase64(releaseBytes, keyA.privateKey());

        // Tamper 1 byte in release.json ("5.4.0" -> "5.4.1")
        String tamperedStr = new String(releaseBytes, StandardCharsets.UTF_8).replace("5.4.0", "5.4.1");
        byte[] tamperedBytes = tamperedStr.getBytes(StandardCharsets.UTF_8);

        SignatureChainException ex = assertThrows(SignatureChainException.class, () ->
                verifier.verifyRelease(tamperedBytes, sigBase64, config, testValidator(config))
        );
        assertEquals(SignatureChainException.ChainStage.RELEASE_SIGNATURE, ex.getStage());
        assertEquals(SignatureChainException.ErrorCode.SIGNATURE_VERIFICATION_FAILED, ex.getErrorCode());
    }

    @Test
    void detectsTamperedPackTomlAndTamperedIndexToml(@TempDir Path tempDir) throws IOException {
        TestKeyFixtures.EphemeralKey keyA = TestKeyFixtures.generateIn(tempDir, "maintainer-2026-01");
        UpdaterConfig config = createConfig(keyA);

        byte[] indexBytes = "hash-format = \"sha256\"\n".getBytes(StandardCharsets.UTF_8);
        String indexSha256 = HashUtil.sha256Hex(indexBytes);
        byte[] packTomlBytes = """
                name = "Pack"
                [index]
                file = "index.toml"
                hash-format = "sha256"
                hash = "%s"
                """.formatted(indexSha256).getBytes(StandardCharsets.UTF_8);
        String packSha256 = HashUtil.sha256Hex(packTomlBytes);

        byte[] releaseBytes = createReleaseJson(keyA.keyId(), "https://cdn.example.com/pack/pack.toml", packSha256);
        String sigBase64 = Ed25519Signer.signBase64(releaseBytes, keyA.privateKey());
        VerifiedRelease verifiedRelease = verifier.verifyRelease(releaseBytes, sigBase64, config, testValidator(config));

        // Tamper 1 byte in pack.toml
        byte[] tamperedPack = packTomlBytes.clone();
        tamperedPack[0] ^= 0x01;
        SignatureChainException packEx = assertThrows(SignatureChainException.class, () ->
                verifier.verifyPackToml(verifiedRelease, tamperedPack)
        );
        assertEquals(SignatureChainException.ChainStage.PACK_TOML, packEx.getStage());
        assertEquals(SignatureChainException.ErrorCode.PACK_HASH_MISMATCH, packEx.getErrorCode());

        // Valid pack.toml, tamper 1 byte in index.toml
        VerifiedPackToml verifiedPack = verifier.verifyPackToml(verifiedRelease, packTomlBytes);
        byte[] tamperedIndex = indexBytes.clone();
        tamperedIndex[tamperedIndex.length - 1] ^= 0x01;
        SignatureChainException indexEx = assertThrows(SignatureChainException.class, () ->
                verifier.verifyIndexToml(verifiedPack, tamperedIndex)
        );
        assertEquals(SignatureChainException.ChainStage.INDEX_TOML, indexEx.getStage());
        assertEquals(SignatureChainException.ErrorCode.INDEX_HASH_MISMATCH, indexEx.getErrorCode());
    }

    @Test
    void rejectsWeakIndexHashFormatMaliciousIndexPathAndDisallowedPackHost(@TempDir Path tempDir) throws IOException {
        TestKeyFixtures.EphemeralKey keyA = TestKeyFixtures.generateIn(tempDir, "maintainer-2026-01");
        UpdaterConfig config = createConfig(keyA);

        // 1. Disallowed host in release.json pack.url (A22)
        byte[] badHostRelease = createReleaseJson(keyA.keyId(), "https://evil.example.net/pack.toml", "b".repeat(64));
        String badHostSig = Ed25519Signer.signBase64(badHostRelease, keyA.privateKey());
        SignatureChainException hostEx = assertThrows(SignatureChainException.class, () ->
                verifier.verifyRelease(badHostRelease, badHostSig, config, testValidator(config))
        );
        assertEquals(SignatureChainException.ErrorCode.URL_POLICY_VIOLATION, hostEx.getErrorCode());

        // 2. Weak hash-format in pack.toml
        byte[] weakPack = """
                [index]
                file = "index.toml"
                hash-format = "sha1"
                hash = "0123456789abcdef0123456789abcdef01234567"
                """.getBytes(StandardCharsets.UTF_8);
        byte[] relWeak = createReleaseJson(keyA.keyId(), "https://cdn.example.com/pack.toml", HashUtil.sha256Hex(weakPack));
        VerifiedRelease verifiedRelWeak = verifier.verifyRelease(relWeak, Ed25519Signer.signBase64(relWeak, keyA.privateKey()), config, testValidator(config));
        SignatureChainException weakEx = assertThrows(SignatureChainException.class, () ->
                verifier.verifyPackToml(verifiedRelWeak, weakPack)
        );
        assertEquals(SignatureChainException.ErrorCode.UNSUPPORTED_INDEX_HASH_FORMAT, weakEx.getErrorCode());

        // 3. Traversal in pack.toml index.file
        byte[] traversalPack = """
                [index]
                file = "../evil-index.toml"
                hash-format = "sha256"
                hash = "%s"
                """.formatted("c".repeat(64)).getBytes(StandardCharsets.UTF_8);
        byte[] relTrav = createReleaseJson(keyA.keyId(), "https://cdn.example.com/pack.toml", HashUtil.sha256Hex(traversalPack));
        VerifiedRelease verifiedRelTrav = verifier.verifyRelease(relTrav, Ed25519Signer.signBase64(relTrav, keyA.privateKey()), config, testValidator(config));
        SignatureChainException travEx = assertThrows(SignatureChainException.class, () ->
                verifier.verifyPackToml(verifiedRelTrav, traversalPack)
        );
        assertEquals(SignatureChainException.ErrorCode.INVALID_INDEX_PATH, travEx.getErrorCode());
    }

    private static UrlValidator testValidator(UpdaterConfig config) {
        return UrlValidator.fromHostPolicy(config.hostPolicy(), true, null);
    }

    private static UpdaterConfig createConfig(TestKeyFixtures.EphemeralKey keyA) {
        String configJson = """
                {
                  "config_version": 1,
                  "pack_name": "Test Pack",
                  "release_url": "https://cdn.example.com/pack/release.json",
                  "trusted_keys": [{ "key_id": "%s", "public_key": "%s" }],
                  "allowed_hosts": ["cdn.example.com", "registry.npmmirror.com"],
                  "channel": "stable"
                }
                """.formatted(keyA.keyId(), keyA.publicKeySpkiBase64());
        return UpdaterConfigLoader.parse(configJson);
    }

    private static byte[] createReleaseJson(String keyId, String packUrl, String packSha256) {
        String json = """
                {
                  "schema_version": 1,
                  "version": "5.4.0",
                  "channel": "stable",
                  "published": "2026-11-30T12:00:00+08:00",
                  "key_id": "%s",
                  "pack": {
                    "url": "%s",
                    "sha256": "%s"
                  },
                  "announcement": {
                    "title": { "zh_cn": "5.4.0 更新公告" },
                    "body": { "zh_cn": "## 更新内容\\n- 修复冲突" }
                  }
                }
                """.formatted(keyId, packUrl, packSha256);
        return json.getBytes(StandardCharsets.UTF_8);
    }
}
