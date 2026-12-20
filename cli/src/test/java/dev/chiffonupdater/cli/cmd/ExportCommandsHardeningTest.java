package dev.chiffonupdater.cli.cmd;

import dev.chiffonupdater.cli.CliException;
import dev.chiffonupdater.cli.util.KeyFiles;
import dev.chiffonupdater.core.bootstrap.BootstrapManifest;
import dev.chiffonupdater.core.bootstrap.BootstrapManifestParser;
import dev.chiffonupdater.core.crypto.Ed25519Keys;
import dev.chiffonupdater.core.json.JsonValue;
import dev.chiffonupdater.core.json.StrictJsonParser;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.io.ByteArrayOutputStream;
import java.io.PrintStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.KeyPair;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * v0.3.5 release-freeze regression tests for ExportBootstrapCommand (pack_id inheritance,
 * verify_required inheritance, [::1] preservation) and ExportMrpackCommand override path handling.
 */
class ExportCommandsHardeningTest {

    @Test
    void exportBootstrapPreservesPackIdVerifyRequiredAndIpv6LoopbackVerbatim(@TempDir Path tmp) throws Exception {
        KeyPair keyA = Ed25519Keys.generateKeyPair();
        KeyPair keyB1 = Ed25519Keys.generateKeyPair();
        KeyPair keyB2 = Ed25519Keys.generateKeyPair();

        Path privKey = tmp.resolve("keyA.priv");
        Path pubKey = tmp.resolve("keyA.pub");
        KeyFiles.writePrivateKey(privKey, keyA.getPrivate(), true);
        KeyFiles.writePublicKey(pubKey, keyA.getPublic(), true);

        String keyAB64 = Ed25519Keys.encodePublicKeyBase64(keyA.getPublic());
        String keyB1B64 = Ed25519Keys.encodePublicKeyBase64(keyB1.getPublic());
        String keyB2B64 = Ed25519Keys.encodePublicKeyBase64(keyB2.getPublic());

        Path configPath = tmp.resolve("chiffon-updater.json");
        String cfgJson = """
                {
                  "config_version": 1,
                  "pack_name": "Demo Pack",
                  "pack_id": "demo-pack-42",
                  "release_url": "http://[::1]:8765/pack/release.json",
                  "trusted_keys": [
                    { "key_id": "main-key", "public_key": "%s" }
                  ],
                  "allowed_hosts": ["[::1]"],
                  "verify_url": "http://[::1]:8765/api/v1/handshake",
                  "verify_public_key": "%s",
                  "verify_required": true
                }
                """.formatted(keyAB64, keyB1B64);
        Files.writeString(configPath, cfgJson, StandardCharsets.UTF_8);

        Path outFile = tmp.resolve("chiffon.json");
        ByteArrayOutputStream outBuf = new ByteArrayOutputStream();
        ExportBootstrapCommand.execute(new String[]{
                "--private-key", privKey.toString(),
                "--config", configPath.toString(),
                "--verify-url", "http://[::1]:8765/api/v1/handshake2",
                "--verify-public-key", keyB2B64,
                "--allow-loopback-http",
                "--out", outFile.toString()
        }, new PrintStream(outBuf, true, StandardCharsets.UTF_8));

        byte[] raw = Files.readAllBytes(outFile);
        JsonValue.JsonObject obj = StrictJsonParser.parseObject(raw);
        assertEquals("demo-pack-42", ((JsonValue.JsonString) obj.get("pack_id")).value(),
                "export-bootstrap MUST inherit pack_id from --config");
        assertEquals("http://[::1]:8765/pack/release.json", ((JsonValue.JsonString) obj.get("release_url")).value(),
                "export-bootstrap MUST preserve [::1] verbatim without rewriting to localhost");
        assertTrue(((JsonValue.JsonBoolean) obj.get("verify_required")).value(),
                "Overriding --verify-url/--verify-public-key MUST preserve verify_required=true unless explicitly downgraded");

        BootstrapManifest parsed = BootstrapManifestParser.parseAndValidate(raw, keyA.getPublic(), true);
        assertEquals("demo-pack-42", parsed.packId().orElseThrow());
        assertEquals("[::1]", parsed.releaseUrl().getHost());
        assertTrue(parsed.verify().verifyRequired());

        // Explicit --no-verify-required allows opt-out downgrade
        Path outOptOut = tmp.resolve("chiffon-optional.json");
        ExportBootstrapCommand.execute(new String[]{
                "--private-key", privKey.toString(),
                "--config", configPath.toString(),
                "--verify-url", "http://[::1]:8765/api/v1/handshake2",
                "--verify-public-key", keyB2B64,
                "--no-verify-required",
                "--allow-loopback-http",
                "--out", outOptOut.toString()
        }, new PrintStream(new ByteArrayOutputStream(), true, StandardCharsets.UTF_8));
        BootstrapManifest parsedOptOut = BootstrapManifestParser.parseAndValidate(
                Files.readAllBytes(outOptOut), keyA.getPublic(), true);
        assertFalse(parsedOptOut.verify().verifyRequired());
    }

    @Test
    void exportMrpackRejectsOverrideTargetPathWithLeadingOrTrailingSpaces(@TempDir Path tmp) throws Exception {
        KeyPair keyA = Ed25519Keys.generateKeyPair();
        Path localJar = tmp.resolve("chiffon-updater.jar");
        try (var zos = new java.util.zip.ZipOutputStream(Files.newOutputStream(localJar))) {
            zos.putNextEntry(new java.util.zip.ZipEntry("fabric.mod.json"));
            zos.write("{\"schemaVersion\":1,\"id\":\"chiffon_updater\",\"version\":\"0.3.5\",\"depends\":{\"minecraft\":\"1.21.1\"}}"
                    .getBytes(StandardCharsets.UTF_8));
            zos.closeEntry();
        }
        Path dummyFile = tmp.resolve("a.txt");
        Files.writeString(dummyFile, "hello", StandardCharsets.UTF_8);

        assertThrows(CliException.class, () -> ExportMrpackCommand.execute(new String[]{
                "--pack-name", "Demo",
                "--pack-version", "1.0.0",
                "--mc-version", "1.21.1",
                "--loader", "fabric",
                "--loader-version", "0.16.10",
                "--release-url", "https://example.com/release.json",
                "--public-key", Ed25519Keys.encodePublicKeyBase64(keyA.getPublic()),
                "--allow-local-updater-jar", localJar.toString(),
                "--override", " config/a.txt =" + dummyFile,
                "--out", tmp.resolve("out.mrpack").toString()
        }, new PrintStream(new ByteArrayOutputStream(), true, StandardCharsets.UTF_8),
                new PrintStream(new ByteArrayOutputStream(), true, StandardCharsets.UTF_8)));
    }
}
