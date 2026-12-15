package dev.chiffonupdater.core.launcher;

import dev.chiffonupdater.core.crypto.Ed25519Keys;
import dev.chiffonupdater.core.crypto.Ed25519Signer;
import dev.chiffonupdater.core.crypto.HashUtil;
import dev.chiffonupdater.core.crypto.TrustedKey;
import dev.chiffonupdater.core.crypto.TrustedKeyRing;
import dev.chiffonupdater.core.download.UrlValidator;
import dev.chiffonupdater.core.json.JsonValue;
import dev.chiffonupdater.core.json.StrictJsonParser;
import dev.chiffonupdater.core.manifest.SignatureChainException;
import dev.chiffonupdater.core.manifest.SignatureChainVerifier;
import dev.chiffonupdater.core.manifest.VerifiedRelease;
import dev.chiffonupdater.core.security.HostPolicy;
import org.junit.jupiter.api.Test;

import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.util.ArrayList;
import java.util.Base64;
import java.util.List;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * Pure JUnit 5 verification of the frozen Ed25519 raw-byte Golden Test Vectors in
 * {@code docs/protocol/golden-vectors.json} against real {@link Ed25519Signer} and
 * {@link SignatureChainVerifier}, guaranteeing zero cross-language protocol drift.
 */
class ProtocolGoldenVectorTest {

    @Test
    void goldenVectorsMatchEd25519SignerAndSignatureChainVerifierBitForBit() throws Exception {
        Path repoRoot = locateRepoRoot();
        Path vectorsFile = repoRoot.resolve("docs/protocol/golden-vectors.json");
        assertTrue(Files.isRegularFile(vectorsFile), "Missing docs/protocol/golden-vectors.json at " + vectorsFile);

        // Also assert all protocol specification & schema files are present and valid JSON
        assertTrue(Files.isRegularFile(repoRoot.resolve("docs/protocol/README.md")));
        StrictJsonParser.parseObject(Files.readAllBytes(repoRoot.resolve("docs/protocol/chiffon-bootstrap-v1.schema.json")));
        StrictJsonParser.parseObject(Files.readAllBytes(repoRoot.resolve("docs/protocol/chiffon-launcher-v1.schema.json")));
        StrictJsonParser.parseObject(Files.readAllBytes(repoRoot.resolve("docs/protocol/server-status-v1.schema.json")));

        JsonValue.JsonObject doc = StrictJsonParser.parseObject(Files.readAllBytes(vectorsFile));
        JsonValue.JsonObject kp = (JsonValue.JsonObject) doc.get("key_pair");
        String keyId = ((JsonValue.JsonString) kp.get("key_id")).value();
        String pkcs8B64 = ((JsonValue.JsonString) kp.get("pkcs8_private_key_base64")).value();
        String spkiB64 = ((JsonValue.JsonString) kp.get("spki_public_key_base64")).value();
        String expectedFp = ((JsonValue.JsonString) kp.get("spki_sha256_fingerprint")).value();

        PrivateKey privKey = Ed25519Keys.decodePrivateKeyBase64(pkcs8B64);
        PublicKey pubKey = Ed25519Keys.decodePublicKeyBase64(spkiB64);
        TrustedKey trustedKey = TrustedKey.of(keyId, pubKey);
        assertEquals(expectedFp, trustedKey.fingerprint());

        TrustedKeyRing ring = new TrustedKeyRing(List.of(trustedKey));
        SignatureChainVerifier verifier = new SignatureChainVerifier();

        JsonValue.JsonArray vectors = (JsonValue.JsonArray) doc.get("vectors");
        assertEquals(2, vectors.size());

        for (int i = 0; i < vectors.size(); i++) {
            JsonValue.JsonObject vec = (JsonValue.JsonObject) vectors.get(i);
            String kind = ((JsonValue.JsonString) vec.get("kind")).value();
            String rawPayloadB64 = ((JsonValue.JsonString) vec.get("raw_payload_base64")).value();
            String expectedSha256 = ((JsonValue.JsonString) vec.get("payload_sha256")).value();
            String expectedSigB64 = ((JsonValue.JsonString) vec.get("signature_base64")).value();

            List<String> hosts = new ArrayList<>();
            JsonValue.JsonArray hostArr = (JsonValue.JsonArray) vec.get("allowed_hosts");
            for (int h = 0; h < hostArr.size(); h++) {
                hosts.add(((JsonValue.JsonString) hostArr.get(h)).value());
            }
            UrlValidator urlValidator = UrlValidator.fromHostPolicy(new HostPolicy(hosts), true, null);

            byte[] rawPayload = Base64.getDecoder().decode(rawPayloadB64);
            assertEquals(expectedSha256, HashUtil.sha256Hex(rawPayload), "SHA-256 drift for " + kind);
            assertEquals(expectedSigB64, Ed25519Signer.signBase64(rawPayload, privKey),
                    "Deterministic Ed25519 signature drift for " + kind);

            // Tampered payload (single whitespace/byte mutation) MUST fail raw-byte verification
            byte[] tampered = (new String(rawPayload, StandardCharsets.UTF_8) + " ").getBytes(StandardCharsets.UTF_8);

            if ("chiffon-launcher.json".equals(kind)) {
                VerifiedLauncherManifest verified = verifier.verifyLauncherManifest(rawPayload, expectedSigB64, ring, urlValidator);
                assertEquals("chiffon-demo", verified.manifest().serverId());
                assertEquals(expectedSha256, verified.payloadSha256());

                SignatureChainException ex = assertThrows(
                        SignatureChainException.class,
                        () -> verifier.verifyLauncherManifest(tampered, expectedSigB64, ring, urlValidator)
                );
                assertEquals(SignatureChainException.ErrorCode.SIGNATURE_VERIFICATION_FAILED, ex.getErrorCode());
            } else if ("release.json".equals(kind)) {
                VerifiedRelease verified = verifier.verifyRelease(rawPayload, expectedSigB64, ring, urlValidator, "stable", "chiffon-demo");
                assertEquals("1.0.0", verified.manifest().version());
                assertEquals(expectedSha256, verified.releaseSha256());

                SignatureChainException ex = assertThrows(
                        SignatureChainException.class,
                        () -> verifier.verifyRelease(tampered, expectedSigB64, ring, urlValidator, "stable", "chiffon-demo")
                );
                assertEquals(SignatureChainException.ErrorCode.SIGNATURE_VERIFICATION_FAILED, ex.getErrorCode());
            } else {
                throw new AssertionError("Unexpected golden vector kind: " + kind);
            }
        }
    }

    @Test
    void launcherSchemaAlignsWithCoreWriterAndEnvironmentSpecFields() throws Exception {
        Path repoRoot = locateRepoRoot();
        Path schemaFile = repoRoot.resolve("docs/protocol/chiffon-launcher-v1.schema.json");
        assertTrue(Files.isRegularFile(schemaFile), "Missing launcher schema: " + schemaFile);
        JsonValue.JsonObject schema = StrictJsonParser.parseObject(Files.readAllBytes(schemaFile));

        // P2-01: profiles is optional in LauncherManifestParser (defaults to empty list)
        JsonValue.JsonArray reqArr = (JsonValue.JsonArray) schema.get("required");
        List<String> requiredFields = new ArrayList<>();
        for (int i = 0; i < reqArr.size(); i++) {
            requiredFields.add(((JsonValue.JsonString) reqArr.get(i)).value());
        }
        assertTrue(requiredFields.contains("schema_version"));
        assertTrue(requiredFields.contains("server_id"));
        assertTrue(!requiredFields.contains("profiles"), "profiles must be optional in chiffon-launcher-v1.schema.json");

        // Every key emitted by EnvironmentSpec.toJsonObject() must exist in profiles.items.properties.environment.properties
        JsonValue.JsonObject props = (JsonValue.JsonObject) schema.get("properties");
        JsonValue.JsonObject profilesProp = (JsonValue.JsonObject) props.get("profiles");
        JsonValue.JsonObject profileItemProps = (JsonValue.JsonObject) ((JsonValue.JsonObject) profilesProp.get("items")).get("properties");
        JsonValue.JsonObject envSchemaProps = (JsonValue.JsonObject) ((JsonValue.JsonObject) profileItemProps.get("environment")).get("properties");

        dev.chiffonupdater.core.env.EnvironmentSpec neoEnv = dev.chiffonupdater.core.env.EnvironmentSpec.standardized(
                "1.21.1",
                dev.chiffonupdater.core.env.LoaderSpec.neoforge("21.1.264"),
                java.util.OptionalInt.of(21),
                java.util.Optional.empty()
        );
        JsonValue.JsonObject emittedEnv = neoEnv.toJsonObject();
        for (String emittedKey : emittedEnv.keySet()) {
            assertTrue(envSchemaProps.containsKey(emittedKey),
                    "Schema profiles[].environment.properties is missing emitted EnvironmentSpec key: " + emittedKey);
        }
        assertTrue(envSchemaProps.containsKey("neoforge_min"));
        assertTrue(envSchemaProps.containsKey("neoforge_max"));
        assertTrue(envSchemaProps.containsKey("java_min"));
    }

    private static Path locateRepoRoot() {
        Path cwd = Path.of("").toAbsolutePath().normalize();
        if (Files.isDirectory(cwd.resolve("docs/protocol"))) {
            return cwd;
        }
        if (cwd.getParent() != null && Files.isDirectory(cwd.getParent().resolve("docs/protocol"))) {
            return cwd.getParent();
        }
        throw new IllegalStateException("Cannot locate docs/protocol relative to " + cwd);
    }
}
