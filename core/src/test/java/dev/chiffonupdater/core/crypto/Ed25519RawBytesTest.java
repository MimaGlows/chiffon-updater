package dev.chiffonupdater.core.crypto;

import dev.chiffonupdater.core.TestKeyFixtures;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Path;
import java.util.List;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

class Ed25519RawBytesTest {

    /**
     * Fixed release.json test vector containing Chinese characters, explicit newlines (\n),
     * and JSON escape sequences (\", \\, \n, \t, \u4e2d) per FR-3.11a & A33.
     */
    private static final String FIXED_VECTOR_RAW_JSON =
            "{\n"
            + "  \"schema_version\": 1,\n"
            + "  \"version\": \"5.4.0\",\n"
            + "  \"channel\": \"stable\",\n"
            + "  \"published\": \"2026-11-30T12:00:00+08:00\",\n"
            + "  \"key_id\": \"maintainer-2026-01\",\n"
            + "  \"announcement\": {\n"
            + "    \"title\": { \"zh_cn\": \"5.4.0 更新公告：\\u4e2d文测试\" },\n"
            + "    \"body\": { \"zh_cn\": \"## 更新内容\\n- 修复\\\"模组\\\"路径 C:\\\\pack\\\\mods\\n- \\t制表符与中文！\" }\n"
            + "  }\n"
            + "}\n";

    @Test
    void a33_rawBytesFixedVectorVerifiesAndRejectsJsonReorderingOrNewlineChanges(@TempDir Path tempDir) throws IOException {
        TestKeyFixtures.EphemeralKey keyA = TestKeyFixtures.generateIn(tempDir, "maintainer-2026-01");
        TrustedKeyRing ring = new TrustedKeyRing(List.of(TrustedKey.of(keyA.keyId(), keyA.publicKey())));

        byte[] rawBytes = FIXED_VECTOR_RAW_JSON.getBytes(StandardCharsets.UTF_8);
        String sigBase64 = Ed25519Signer.signBase64(rawBytes, keyA.privateKey());

        // Exact raw bytes MUST verify (also tolerate trailing newline in .sig text file)
        SignatureVerificationResult exactResult = ring.verifyWithKeyId(keyA.keyId(), rawBytes, sigBase64 + "\n");
        assertTrue(exactResult.valid());
        assertEquals(keyA.keyId(), exactResult.keyId());
        assertEquals(64, exactResult.fingerprint().length());
        assertEquals(16, exactResult.shortFingerprint().length());
        assertTrue(exactResult.fingerprint().startsWith(exactResult.shortFingerprint()));

        // A33-1: Semantically identical JSON with reordered keys ("version" swapped before "schema_version") MUST FAIL
        String reorderedJson = FIXED_VECTOR_RAW_JSON.replace(
                "  \"schema_version\": 1,\n  \"version\": \"5.4.0\",",
                "  \"version\": \"5.4.0\",\n  \"schema_version\": 1,"
        );
        assertNotEquals(FIXED_VECTOR_RAW_JSON, reorderedJson);
        SignatureVerificationResult reorderedResult = ring.verifyWithKeyId(
                keyA.keyId(),
                reorderedJson.getBytes(StandardCharsets.UTF_8),
                sigBase64
        );
        assertFalse(reorderedResult.valid());
        assertEquals(SignatureVerificationResult.FailureReason.INVALID_SIGNATURE, reorderedResult.failureReason());

        // A33-2: Changing LF (\n) to CRLF (\r\n) MUST FAIL
        String crlfJson = FIXED_VECTOR_RAW_JSON.replace("\n", "\r\n");
        assertFalse(Ed25519Verifier.verifyBase64(crlfJson.getBytes(StandardCharsets.UTF_8), sigBase64, keyA.publicKey()));

        // A33-3: Removing trailing newline MUST FAIL
        String trimmedJson = FIXED_VECTOR_RAW_JSON.stripTrailing();
        assertFalse(Ed25519Verifier.verifyBase64(trimmedJson.getBytes(StandardCharsets.UTF_8), sigBase64, keyA.publicKey()));

        // A33-4: Unescaping \u4e2d to literal '中' (semantically identical JSON string) MUST FAIL
        String unescapedJson = FIXED_VECTOR_RAW_JSON.replace("\\u4e2d", "中");
        assertNotEquals(FIXED_VECTOR_RAW_JSON, unescapedJson);
        assertFalse(Ed25519Verifier.verifyBase64(unescapedJson.getBytes(StandardCharsets.UTF_8), sigBase64, keyA.publicKey()));
    }

    @Test
    void a21_rejectsSingleByteTampering(@TempDir Path tempDir) throws IOException {
        TestKeyFixtures.EphemeralKey keyA = TestKeyFixtures.generateIn(tempDir, "maintainer-2026-01");
        byte[] rawBytes = FIXED_VECTOR_RAW_JSON.getBytes(StandardCharsets.UTF_8);
        String sigBase64 = Ed25519Signer.signBase64(rawBytes, keyA.privateKey());

        assertTrue(Ed25519Verifier.verifyBase64(rawBytes, sigBase64, keyA.publicKey()));

        // Flip 1 bit in 1 byte of the payload
        byte[] tampered = rawBytes.clone();
        tampered[tampered.length / 2] ^= 0x01;
        assertFalse(Ed25519Verifier.verifyBase64(tampered, sigBase64, keyA.publicKey()));
    }

    @Test
    void supportsMultiKeyRingLookupAndFingerprintConsistency(@TempDir Path tempDir) throws IOException {
        TestKeyFixtures.EphemeralKey oldKey = TestKeyFixtures.generateIn(tempDir, "key-2026-01");
        TestKeyFixtures.EphemeralKey newKey = TestKeyFixtures.generateIn(tempDir, "key-2026-06");

        TrustedKey tOld = TrustedKey.fromBase64(oldKey.keyId(), oldKey.publicKeySpkiBase64());
        TrustedKey tNew = TrustedKey.fromBase64(newKey.keyId(), newKey.publicKeyRawBase64());
        TrustedKeyRing ring = new TrustedKeyRing(List.of(tOld, tNew));

        // Raw 32B decode and SPKI 44B decode produce the exact same fingerprint and canonical key
        assertEquals(Ed25519Keys.fingerprint(newKey.publicKey()), tNew.fingerprint());
        assertTrue(Ed25519Keys.samePublicKey(newKey.publicKey(), tNew.publicKey()));

        byte[] payload = "chiffon-payload-中文\n".getBytes(StandardCharsets.UTF_8);
        String sigByNew = Ed25519Signer.signBase64(payload, newKey.privateKey());

        assertTrue(ring.verifyWithKeyId("key-2026-06", payload, sigByNew).valid());
        assertEquals(
                SignatureVerificationResult.FailureReason.INVALID_SIGNATURE,
                ring.verifyWithKeyId("key-2026-01", payload, sigByNew).failureReason()
        );
        assertEquals(
                SignatureVerificationResult.FailureReason.UNKNOWN_KEY_ID,
                ring.verifyWithKeyId("unknown-key", payload, sigByNew).failureReason()
        );
    }
}
