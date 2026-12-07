package dev.chiffonupdater.core;

import dev.chiffonupdater.core.config.ConfigValidationException;
import dev.chiffonupdater.core.config.UpdaterConfig;
import dev.chiffonupdater.core.config.UpdaterConfigLoader;
import dev.chiffonupdater.core.crypto.Ed25519Keys;
import dev.chiffonupdater.core.download.DownloadEngine;
import dev.chiffonupdater.core.modrinth.ModrinthClientConfig;
import dev.chiffonupdater.core.packwiz.PackUrlEncoder;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.KeyPair;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * Regression tests for v0.2.0 pre-release real-device findings (P0-02, P1-01, P1-03).
 */
class V020PreReleaseRegressionTest {

    @Test
    void p0_02_packUrlEncoderPreservesRawUtf8InIso88591RedirectLocationWithoutDoubleEncoding() {
        // Java HttpClient decodes HTTP header bytes as ISO-8859-1.
        // Raw UTF-8 bytes of "春" (0xE6 0x98 0xA5) arrive as "\u00E6\u0098\u00A5".
        String rawUtf8AsLatin1 = new String("春".getBytes(StandardCharsets.UTF_8), StandardCharsets.ISO_8859_1);
        String brokenMirrorLocation = "https://cdn.modrinth.com/data/68DAChCV/versions/EI9rIghf/"
                + rawUtf8AsLatin1 + " v2 260321.zip";

        URI base = URI.create("https://mod.mcimirror.top/data/68DAChCV/versions/EI9rIghf/%E6%98%A5%20v2%20260321.zip");
        URI resolved = PackUrlEncoder.resolveRedirectLocation(base, brokenMirrorLocation);

        assertEquals(
                "https://cdn.modrinth.com/data/68DAChCV/versions/EI9rIghf/%E6%98%A5%20v2%20260321.zip",
                resolved.toASCIIString(),
                "Raw UTF-8 bytes in HTTP Location must NOT be double-encoded into %C3%A6%C2%98%C2%A5"
        );

        // True Unicode string must still encode identically
        URI fromUnicode = PackUrlEncoder.resolveRedirectLocation(
                base, "https://cdn.modrinth.com/data/68DAChCV/versions/EI9rIghf/春 v2 260321.zip"
        );
        assertEquals(resolved.toASCIIString(), fromUnicode.toASCIIString());
    }

    @Test
    void p0_02_and_p1_01_modrinthConfigSkipsMirrorForNonAsciiAndRevertsMirrorUrlsWhenDisabled() {
        ModrinthClientConfig enabledMirror = ModrinthClientConfig.withMirror("mod.mcimirror.top", true);
        ModrinthClientConfig disabledRewrite = ModrinthClientConfig.withMirror("mod.mcimirror.top", false);

        // 1. Pure ASCII path -> rewritten to mirror when enabled
        assertEquals(
                "https://mod.mcimirror.top/data/EsAfCjCV/versions/oy4bhPTN/appleskin-neoforge-mc1.21-3.0.5.jar",
                enabledMirror.rewriteDownloadUrl("https://cdn.modrinth.com/data/EsAfCjCV/versions/oy4bhPTN/appleskin-neoforge-mc1.21-3.0.5.jar")
        );

        // 2. P0-02: Non-ASCII filename (Chinese UTF-8 %E6%98%A5) -> stays on canonical cdn.modrinth.com
        String chineseCanonical = "https://cdn.modrinth.com/data/68DAChCV/versions/EI9rIghf/%E6%98%A5%20v2%20260321.zip";
        assertEquals(chineseCanonical, enabledMirror.rewriteDownloadUrl(chineseCanonical));

        // 3. P0-02 + P1-01: Previously stored mirror URL with non-ASCII path -> automatically reverted to cdn.modrinth.com
        String chineseMirror = "https://mod.mcimirror.top/data/68DAChCV/versions/EI9rIghf/%E6%98%A5%20v2%20260321.zip";
        assertEquals(chineseCanonical, enabledMirror.rewriteDownloadUrl(chineseMirror));

        // 4. P1-01: Disabling rewriteDownloadUrls reverts previously stored ASCII mirror URL back to canonical CDN
        String asciiMirror = "https://mod.mcimirror.top/data/EsAfCjCV/versions/oy4bhPTN/appleskin-neoforge-mc1.21-3.0.5.jar";
        assertEquals(
                "https://cdn.modrinth.com/data/EsAfCjCV/versions/oy4bhPTN/appleskin-neoforge-mc1.21-3.0.5.jar",
                disabledRewrite.rewriteDownloadUrl(asciiMirror)
        );
    }

    @Test
    void p0_02_downloadEngineResolvesCanonicalModrinthFallbackForMirrorUrlsOnly() {
        URI mirrorUri = URI.create("https://mod.mcimirror.top/data/68DAChCV/versions/EI9rIghf/%E6%98%A5%20v2%20260321.zip");
        URI fallback = DownloadEngine.resolveCanonicalModrinthFallbackUri(mirrorUri);
        assertEquals(
                URI.create("https://cdn.modrinth.com/data/68DAChCV/versions/EI9rIghf/%E6%98%A5%20v2%20260321.zip"),
                fallback
        );

        // Already canonical -> no fallback needed
        assertNull(DownloadEngine.resolveCanonicalModrinthFallbackUri(fallback));
        // Non-Modrinth path -> no fallback
        assertNull(DownloadEngine.resolveCanonicalModrinthFallbackUri(URI.create("https://example.com/files/mod.jar")));
        // Plain HTTP -> never fallback
        assertNull(DownloadEngine.resolveCanonicalModrinthFallbackUri(URI.create("http://mod.mcimirror.top/data/a/versions/b/c.jar")));
    }

    @Test
    void p1_03_cliAllowLoopbackHttpLoaderAcceptsBoundSignedHttpLanOriginAndRejectsUnboundHttp(@TempDir Path tempDir) throws Exception {
        KeyPair keyA = Ed25519Keys.generateKeyPair();
        KeyPair keyB = Ed25519Keys.generateKeyPair();
        String keyAPub = Ed25519Keys.encodePublicKeyBase64(keyA.getPublic());
        String keyBPub = Ed25519Keys.encodePublicKeyBase64(keyB.getPublic());

        String signedHttpLanJson = """
                {
                  "config_version": 1,
                  "pack_name": "LAN Pack",
                  "release_url": "http://192.168.3.25:8765/pack/release.json",
                  "allow_signed_http": true,
                  "allow_offline_fallback": true,
                  "trusted_keys": [
                    { "key_id": "standalone-1", "public_key": "%s" }
                  ],
                  "allowed_hosts": ["192.168.3.25", "cdn.modrinth.com"],
                  "verify_url": "http://192.168.3.25:8765/pack/handshake",
                  "verify_public_key": "%s",
                  "verify_required": false
                }
                """.formatted(keyAPub, keyBPub);

        Path cfgFile = tempDir.resolve("chiffon-updater.json");
        Files.writeString(cfgFile, signedHttpLanJson, StandardCharsets.UTF_8);

        // Both game client loader AND CLI loadAllowingLoopbackHttp MUST accept the exact same .mrpack config
        UpdaterConfig clientCfg = UpdaterConfigLoader.load(cfgFile);
        UpdaterConfig cliCfg = UpdaterConfigLoader.loadAllowingLoopbackHttp(cfgFile);

        assertTrue(clientCfg.allowSignedHttp());
        assertTrue(cliCfg.allowSignedHttp());
        assertEquals(URI.create("http://192.168.3.25:8765/pack/release.json"), cliCfg.releaseUrl());
        assertEquals(URI.create("http://192.168.3.25:8765/pack/handshake"), cliCfg.verify().verifyUrl().orElseThrow());

        // Unbound third-party HTTP verify_url on a DIFFERENT host MUST still be strictly rejected!
        Path evilFile = tempDir.resolve("evil-chiffon-updater.json");
        Files.writeString(evilFile, signedHttpLanJson.replace(
                "http://192.168.3.25:8765/pack/handshake",
                "http://192.168.3.99:8765/pack/handshake"
        ), StandardCharsets.UTF_8);
        assertThrows(
                ConfigValidationException.class,
                () -> UpdaterConfigLoader.loadAllowingLoopbackHttp(evilFile)
        );
    }
}
