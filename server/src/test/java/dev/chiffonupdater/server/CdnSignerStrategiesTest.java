package dev.chiffonupdater.server;

import dev.chiffonupdater.core.auth.PathAuthMaterial;
import dev.chiffonupdater.core.crypto.HashUtil;
import dev.chiffonupdater.server.cdn.CdnSigner;
import dev.chiffonupdater.server.cdn.CdnSignerConfig;
import dev.chiffonupdater.server.cdn.CdnSignerFactory;
import dev.chiffonupdater.server.cdn.UrlTypeACdnSigner;
import org.junit.jupiter.api.Test;

import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.time.Instant;
import java.util.Map;
import java.util.Set;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * Deterministic test vectors for all 5 vendor-neutral pluggable {@link CdnSigner} strategies:
 * {@code none}, {@code generic-hmac}, {@code url-type-a}, {@code url-type-d}, and {@code header-token}.
 */
class CdnSignerStrategiesTest {
    private static final Instant FIXED_NOW = Instant.ofEpochSecond(1_760_000_000L);
    private static final String TEST_PATH = "/files/0123456789abcdef/example-mod.jar";
    private static final String TEST_SECRET = "super-secret-cdn-key-2026";

    @Test
    void noneStrategyReturnsEmptyMaterialAndNoRedactKeys() {
        CdnSigner signer = CdnSignerFactory.create(CdnSignerConfig.none());
        assertEquals("none", signer.type());
        PathAuthMaterial mat = signer.sign(TEST_PATH, FIXED_NOW);
        assertTrue(mat.isEmpty());
        assertTrue(signer.redactKeys().isEmpty());
    }

    @Test
    void genericHmacStrategyMatchesExactTestVectorAndReadsSecretFromEnv() throws Exception {
        CdnSignerConfig cfg = new CdnSignerConfig(
                "generic-hmac", "MY_CDN_HMAC_SECRET", null, "/pack",
                "sig", "exp", null, 300L, "unix", "{path}:{time}", "hex",
                true, "0", 16, null, null, null, null
        );
        Map<String, String> env = Map.of("MY_CDN_HMAC_SECRET", TEST_SECRET);
        CdnSigner signer = CdnSignerFactory.create(cfg, env::get);
        assertEquals("generic-hmac", signer.type());

        PathAuthMaterial mat = signer.sign(TEST_PATH, FIXED_NOW);
        long expectedExp = FIXED_NOW.getEpochSecond() + 300L;
        String expectedSig = hmacSha256Hex(TEST_SECRET, "/pack" + TEST_PATH + ":" + expectedExp);

        assertEquals(Map.of("sig", expectedSig, "exp", Long.toString(expectedExp)), mat.queryParams());
        assertTrue(mat.headers().isEmpty());
        assertEquals(Set.of("sig", "exp"), signer.redactKeys());

        // Missing env var must fail fast
        assertThrows(IllegalArgumentException.class, () -> CdnSignerFactory.create(cfg, k -> null));
    }

    @Test
    void urlTypeAStrategyMatchesExactTestVectorWithConfigurableParamAndHash() throws Exception {
        CdnSignerConfig cfg = new CdnSignerConfig(
                "url-type-a", null, TEST_SECRET, "",
                "auth_token", null, "SHA-256", 600L, "unix", null, null,
                true, "42", 12, null, null, null, null
        );
        UrlTypeACdnSigner signer = new UrlTypeACdnSigner(TEST_SECRET, cfg, () -> "fixedrand123");
        assertEquals("url-type-a", signer.type());

        PathAuthMaterial mat = signer.sign(TEST_PATH, FIXED_NOW);
        long exp = FIXED_NOW.getEpochSecond() + 600L;
        String expectedHash = digestHex("SHA-256", TEST_PATH + "-" + exp + "-fixedrand123-42-" + TEST_SECRET);
        String expectedValue = exp + "-fixedrand123-42-" + expectedHash;

        assertEquals(Map.of("auth_token", expectedValue), mat.queryParams());
        assertTrue(mat.headers().isEmpty());
        assertEquals(Set.of("auth_token"), signer.redactKeys());
    }

    @Test
    void urlTypeDStrategyMatchesExactTestVectorWithHexTimeAndMd5() throws Exception {
        CdnSignerConfig cfg = new CdnSignerConfig(
                "url-type-d", "CDN_TYPE_D_KEY", null, "",
                "sign", "t", "MD5", 300L, "unix_hex", null, null,
                true, "0", 16, "key_path_time", null, null, null
        );
        CdnSigner signer = CdnSignerFactory.create(cfg, k -> "CDN_TYPE_D_KEY".equals(k) ? TEST_SECRET : null);
        assertEquals("url-type-d", signer.type());

        PathAuthMaterial mat = signer.sign(TEST_PATH, FIXED_NOW);
        String hexTime = Long.toHexString(FIXED_NOW.getEpochSecond() + 300L);
        String expectedMd5 = digestHex("MD5", TEST_SECRET + TEST_PATH + hexTime);

        assertEquals(Map.of("sign", expectedMd5, "t", hexTime), mat.queryParams());
        assertTrue(mat.headers().isEmpty());
        assertEquals(Set.of("sign", "t"), signer.redactKeys());
    }

    @Test
    void headerTokenStrategyMatchesExactTestVectorWithCustomHeaders() throws Exception {
        CdnSignerConfig cfg = new CdnSignerConfig(
                "header-token", "WAF_HEADER_SECRET", null, "",
                null, null, null, 180L, "unix", null, null,
                true, "0", 16, null, "X-Edge-Token", "X-Edge-Exp", "hmac_v1"
        );
        CdnSigner signer = CdnSignerFactory.create(cfg, k -> "WAF_HEADER_SECRET".equals(k) ? TEST_SECRET : null);
        assertEquals("header-token", signer.type());

        PathAuthMaterial mat = signer.sign(TEST_PATH, FIXED_NOW);
        long exp = FIXED_NOW.getEpochSecond() + 180L;
        String macHex = hmacSha256Hex(TEST_SECRET, TEST_PATH + ":" + exp);

        assertTrue(mat.queryParams().isEmpty());
        assertEquals(Map.of(
                "X-Edge-Token", exp + "." + macHex,
                "X-Edge-Exp", Long.toString(exp)
        ), mat.headers());
        assertEquals(Set.of("x-edge-token", "x-edge-exp"), signer.redactKeys());
    }

    @Test
    void s3SigV4MatchesOfficialAwsSignatureV4PresignedUrlTestVector() {
        // Standard AWS Signature Version 4 Query Presigning test vector:
        // bucket=examplebucket, key=/test.txt, region=us-east-1, date=20130524T000000Z, expires=86400
        CdnSignerConfig cfg = CdnSignerConfig.s3SigV4(
                "https://s3.amazonaws.com",
                "us-east-1",
                "examplebucket",
                false, // virtual-hosted style per reference vector
                "AKIAIOSFODNN7EXAMPLE",
                "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY",
                86400L
        );
        CdnSigner signer = CdnSignerFactory.create(cfg);
        assertEquals("s3_sigv4", signer.type());

        Instant vectorTime = Instant.parse("2013-05-24T00:00:00Z");
        PathAuthMaterial mat = signer.sign("/test.txt", vectorTime);

        assertEquals("AWS4-HMAC-SHA256", mat.queryParams().get("X-Amz-Algorithm"));
        assertEquals("AKIAIOSFODNN7EXAMPLE/20130524/us-east-1/s3/aws4_request", mat.queryParams().get("X-Amz-Credential"));
        assertEquals("20130524T000000Z", mat.queryParams().get("X-Amz-Date"));
        assertEquals("86400", mat.queryParams().get("X-Amz-Expires"));
        assertEquals("host", mat.queryParams().get("X-Amz-SignedHeaders"));
        assertEquals(
                "aeeed9bbccd4d02ee5c0109b86d86835f995330da4c265957d157751f604d404",
                mat.queryParams().get("X-Amz-Signature")
        );
        assertTrue(signer.redactKeys().contains("x-amz-signature"));
        assertTrue(signer.redactKeys().contains("x-amz-credential"));
        // Verify zero secret leakage in toString()
        assertTrue(!signer.toString().contains("wJalrXUtnFEMI"));
        assertTrue(!cfg.toString().contains("wJalrXUtnFEMI"));
    }

    @Test
    void timestampHmacSupportsConfigurableMd5AndSha256ParamNamesAndConcatOrder() throws Exception {
        // Case 1: MD5 digest with explicit secret+path+time concat_order and custom param names
        CdnSignerConfig md5Cfg = CdnSignerConfig.timestampHmac(
                "md5", TEST_SECRET, "token", "ts", "key_path_time", "unix_hex", "hex", 300L
        );
        CdnSigner md5Signer = CdnSignerFactory.create(md5Cfg);
        assertEquals("timestamp_hmac", md5Signer.type());
        PathAuthMaterial md5Mat = md5Signer.sign(TEST_PATH, FIXED_NOW);
        String hexExp = Long.toHexString(FIXED_NOW.getEpochSecond() + 300L);
        assertEquals(digestHex("MD5", TEST_SECRET + TEST_PATH + hexExp), md5Mat.queryParams().get("token"));
        assertEquals(hexExp, md5Mat.queryParams().get("ts"));
        assertEquals(Set.of("token", "ts"), md5Signer.redactKeys());

        // Case 2: SHA256 HMAC when concat_order omits key/secret (binds secret via HmacSHA256)
        CdnSignerConfig shaCfg = CdnSignerConfig.timestampHmac(
                "sha256", TEST_SECRET, "sig", "exp", "path,time", "unix", "hex", 600L
        );
        CdnSigner shaSigner = CdnSignerFactory.create(shaCfg);
        PathAuthMaterial shaMat = shaSigner.sign(TEST_PATH, FIXED_NOW);
        String unixExp = Long.toString(FIXED_NOW.getEpochSecond() + 600L);
        assertEquals(hmacSha256Hex(TEST_SECRET, TEST_PATH + unixExp), shaMat.queryParams().get("sig"));
        assertEquals(unixExp, shaMat.queryParams().get("exp"));
        assertTrue(!shaSigner.toString().contains(TEST_SECRET));
    }

    private static String hmacSha256Hex(String secret, String message) throws Exception {
        Mac mac = Mac.getInstance("HmacSHA256");
        mac.init(new SecretKeySpec(secret.getBytes(StandardCharsets.UTF_8), "HmacSHA256"));
        return HashUtil.formatHex(mac.doFinal(message.getBytes(StandardCharsets.UTF_8)));
    }

    private static String digestHex(String alg, String text) throws Exception {
        MessageDigest md = MessageDigest.getInstance(alg);
        return HashUtil.formatHex(md.digest(text.getBytes(StandardCharsets.UTF_8)));
    }
}
