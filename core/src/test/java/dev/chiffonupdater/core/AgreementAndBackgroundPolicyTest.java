package dev.chiffonupdater.core;

import dev.chiffonupdater.core.config.BackgroundConfig;
import dev.chiffonupdater.core.config.ConfigValidationException;
import dev.chiffonupdater.core.config.UpdaterConfig;
import dev.chiffonupdater.core.config.UpdaterConfigLoader;
import dev.chiffonupdater.core.config.UserPreferences;
import dev.chiffonupdater.core.config.UserPreferencesStore;
import dev.chiffonupdater.core.crypto.Ed25519Keys;
import dev.chiffonupdater.core.crypto.HashUtil;
import dev.chiffonupdater.core.download.UrlValidator;
import dev.chiffonupdater.core.json.StrictJsonParser;
import dev.chiffonupdater.core.manifest.AgreementManifest;
import dev.chiffonupdater.core.manifest.ReleaseManifest;
import dev.chiffonupdater.core.manifest.ReleaseManifestParser;
import dev.chiffonupdater.core.manifest.SignatureChainException;
import dev.chiffonupdater.core.security.HostPolicy;
import dev.chiffonupdater.core.state.LocalState;
import dev.chiffonupdater.core.state.StateStore;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.KeyPair;
import java.util.List;
import java.util.Map;
import java.util.Optional;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * Unit tests for pre-download Terms/Privacy agreement gate, source_id binding, non-HTTPS external link rejection,
 * disable_web_background power-saving switch, and MCEF remote_url agreement/HTTPS/host policy gates.
 */
class AgreementAndBackgroundPolicyTest {

    @Test
    void agreementGateSkipsWhenAbsentAndRePromptsOnHashOrSourceChange(@TempDir Path tempDir) throws Exception {
        String shaV1 = HashUtil.sha256Hex("Agreement v1".getBytes(StandardCharsets.UTF_8));
        String shaV2 = HashUtil.sha256Hex("Agreement v2".getBytes(StandardCharsets.UTF_8));
        AgreementManifest agV1 = new AgreementManifest(
                "1.0.0",
                Map.of("zh_cn", "使用政策与隐私条款", "en_us", "Terms & Privacy"),
                "agreements/agreement.md",
                shaV1,
                List.of(new AgreementManifest.ExternalLink(Map.of("zh_cn", "Minecraft EULA"), URI.create("https://www.minecraft.net/en-us/eula")))
        );
        AgreementManifest agV2 = new AgreementManifest(
                "2.0.0",
                Map.of("zh_cn", "使用政策与隐私条款"),
                "agreements/agreement-v2.md",
                shaV2,
                List.of()
        );

        // 1. Missing agreement -> always skip
        assertFalse(AgreementManifest.requiresUserAcceptance(Optional.empty(), LocalState.empty(), "src-a"));

        // 2. First time with agreement -> requires acceptance; declining writes ZERO local state file
        assertTrue(AgreementManifest.requiresUserAcceptance(Optional.of(agV1), LocalState.empty(), "src-a"));
        assertFalse(Files.exists(StateStore.stateFilePath(tempDir)), "Declining must not create .chiffon-state.json");

        // 3. Accept under src-a -> persisted to .chiffon-state.json; same hash + same source_id skips prompt
        LocalState acceptedState = LocalState.empty().withAcceptedAgreement("src-a", shaV1);
        StateStore.save(tempDir, acceptedState);
        LocalState reloaded = StateStore.load(tempDir).state();
        assertEquals(shaV1, reloaded.acceptedAgreementSha256());
        assertEquals("src-a", reloaded.sourceId());
        assertFalse(AgreementManifest.requiresUserAcceptance(Optional.of(agV1), reloaded, "src-a"));

        // 4. Agreement hash changed -> re-prompt required
        assertTrue(AgreementManifest.requiresUserAcceptance(Optional.of(agV2), reloaded, "src-a"));

        // 5. Source changed (even if agreement hash happens to match) -> re-prompt required
        assertTrue(AgreementManifest.requiresUserAcceptance(Optional.of(agV1), reloaded, "src-b"));
    }

    @Test
    void agreementRejectsNonHttpsExternalLinksInModelAndParser() {
        String sha = "a".repeat(64);
        assertThrows(IllegalArgumentException.class, () ->
                new AgreementManifest.ExternalLink(Map.of("en_us", "Insecure"), URI.create("http://example.com/terms")));
        assertThrows(IllegalArgumentException.class, () ->
                new AgreementManifest.ExternalLink(Map.of("en_us", "Script"), URI.create("javascript:alert(1)")));

        String badReleaseJson = """
                {
                  "schema_version": 1,
                  "version": "1.0.0",
                  "channel": "stable",
                  "published": "2026-12-01T00:00:00Z",
                  "key_id": "k1",
                  "pack": {
                    "url": "https://cdn.example.com/pack/pack.toml",
                    "sha256": "%s"
                  },
                  "agreement": {
                    "version": "1.0.0",
                    "title": { "zh_cn": "条款" },
                    "content_file": "agreements/terms.md",
                    "sha256": "%s",
                    "external_links": [
                      { "label": "Bad Link", "url": "http://evil.example.com/eula" }
                    ]
                  }
                }
                """.formatted(sha, sha);

        HostPolicy hostPolicy = new HostPolicy(List.of("cdn.example.com"));
        // Hermetic validator: fixture hostnames do not exist in CI DNS, and this test is about
        // manifest field validation rather than network resolution.
        UrlValidator validator = UrlValidator.fromHostPolicy(hostPolicy, true, null);
        assertThrows(SignatureChainException.class, () ->
                ReleaseManifestParser.parse(StrictJsonParser.parseObject(badReleaseJson), validator));

        // Valid HTTPS external link parses cleanly
        String goodReleaseJson = badReleaseJson.replace("http://evil.example.com/eula", "https://www.minecraft.net/en-us/eula");
        ReleaseManifest parsed = ReleaseManifestParser.parse(StrictJsonParser.parseObject(goodReleaseJson), validator);
        assertTrue(parsed.agreement().isPresent());
        assertEquals("1.0.0", parsed.agreement().get().version());
        assertEquals(1, parsed.agreement().get().externalLinks().size());
    }

    @Test
    void disableWebBackgroundAndRemoteUrlAgreementAndHostPoliciesEnforced(@TempDir Path tempDir) throws Exception {
        // UserPreferences round-trip for disable_web_background
        UserPreferences prefs = UserPreferences.defaults().withDisableWebBackground(true);
        UserPreferencesStore.save(tempDir, prefs);
        UserPreferences loadedPrefs = UserPreferencesStore.load(tempDir).preferences();
        assertTrue(loadedPrefs.disableWebBackground());

        HostPolicy hostPolicy = new HostPolicy(List.of("cdn.example.com", "bg.example.com"));
        BackgroundConfig remoteBg = new BackgroundConfig(
                Optional.of(new BackgroundConfig.PrimaryMcefConfig(
                        "mcef",
                        BackgroundConfig.McefMode.REMOTE_URL,
                        null,
                        URI.create("https://bg.example.com/intro.html"),
                        true,
                        30
                )),
                Optional.of(new BackgroundConfig.FallbackSlideshowConfig(
                        "slideshow",
                        List.of("slides/1.png", "slides/2.png"),
                        8,
                        600
                ))
        );

        // 1. disable_web_background=true forces slideshow fallback
        var dDisabled = BackgroundConfig.evaluatePrimaryActivation(remoteBg, true, true, true, true, true, hostPolicy);
        assertFalse(dDisabled.allowMcef());
        assertEquals("disabled_by_user_preference", dDisabled.fallbackReason());

        // 2. MCEF not loaded -> safe fallback
        var dNoMcef = BackgroundConfig.evaluatePrimaryActivation(remoteBg, false, false, false, true, true, hostPolicy);
        assertFalse(dNoMcef.allowMcef());
        assertEquals("mcef_not_loaded", dNoMcef.fallbackReason());

        // 3. remote_url MUST NOT activate while agreement is not yet accepted
        var dBeforeAgree = BackgroundConfig.evaluatePrimaryActivation(remoteBg, false, true, true, true, false, hostPolicy);
        assertFalse(dBeforeAgree.allowMcef());
        assertEquals("agreement_not_accepted_yet", dBeforeAgree.fallbackReason());

        // 3b. P1-3: local_html MUST ALSO NOT activate before agreement is accepted (prevents external script/font/image fetches)
        BackgroundConfig localBg = new BackgroundConfig(
                Optional.of(new BackgroundConfig.PrimaryMcefConfig(
                        "mcef",
                        BackgroundConfig.McefMode.LOCAL_HTML,
                        "bg/index.html",
                        null,
                        true,
                        30
                )),
                Optional.empty()
        );
        var dLocalBeforeAgree = BackgroundConfig.evaluatePrimaryActivation(localBg, false, true, true, true, false, hostPolicy);
        assertFalse(dLocalBeforeAgree.allowMcef());
        assertEquals("agreement_not_accepted_yet", dLocalBeforeAgree.fallbackReason());
        var dLocalAfterAgree = BackgroundConfig.evaluatePrimaryActivation(localBg, false, true, true, true, true, hostPolicy);
        assertTrue(dLocalAfterAgree.allowMcef());

        // 4. remote_url activates once agreement is accepted & host is allowlisted HTTPS
        var dAfterAgree = BackgroundConfig.evaluatePrimaryActivation(remoteBg, false, true, true, true, true, hostPolicy);
        assertTrue(dAfterAgree.allowMcef());

        // 5. remote_url on non-allowlisted host is rejected
        HostPolicy narrowPolicy = new HostPolicy(List.of("cdn.example.com"));
        var dBadHost = BackgroundConfig.evaluatePrimaryActivation(remoteBg, false, true, true, true, true, narrowPolicy);
        assertFalse(dBadHost.allowMcef());
        assertEquals("remote_url_host_not_allowed", dBadHost.fallbackReason());

        // 6. Config loader validates background + branding and rejects non-HTTPS remote_url
        KeyPair pair = Ed25519Keys.generateKeyPair();
        String pub = Ed25519Keys.encodePublicKeyBase64(pair.getPublic());
        String validCfgJson = """
                {
                  "config_version": 1,
                  "pack_name": "Test Pack",
                  "release_url": "https://cdn.example.com/pack/release.json",
                  "trusted_keys": [{ "key_id": "k1", "public_key": "%s" }],
                  "allowed_hosts": ["cdn.example.com", "bg.example.com"],
                  "branding": {
                    "icon": "icon.png",
                    "logo": "logo.png"
                  },
                  "background": {
                    "primary": {
                      "type": "mcef",
                      "mode": "remote_url",
                      "remote_url": "https://bg.example.com/bg.html",
                      "muted": true,
                      "fps_limit": 30
                    },
                    "fallback": {
                      "type": "slideshow",
                      "images": ["slides/01.png", "slides/02.jpg"],
                      "interval_seconds": 6,
                      "fade_ms": 500
                    }
                  }
                }
                """.formatted(pub);
        UpdaterConfig cfg = UpdaterConfigLoader.parse(validCfgJson.getBytes(StandardCharsets.UTF_8));
        assertTrue(cfg.background().primary().isPresent());
        assertEquals(BackgroundConfig.McefMode.REMOTE_URL, cfg.background().primary().get().mode());
        assertTrue(cfg.background().fallback().isPresent());
        assertEquals(2, cfg.background().fallback().get().images().size());
        assertEquals(Optional.of("icon.png"), cfg.branding().icon());
        assertEquals(Optional.of("logo.png"), cfg.branding().logo());

        String insecureRemoteBgJson = validCfgJson.replace("https://bg.example.com/bg.html", "http://bg.example.com/bg.html");
        assertThrows(ConfigValidationException.class, () ->
                UpdaterConfigLoader.parse(insecureRemoteBgJson.getBytes(StandardCharsets.UTF_8)));
    }
}
