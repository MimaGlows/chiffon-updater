package dev.chiffonupdater.core.env;

import dev.chiffonupdater.core.download.UrlValidator;
import dev.chiffonupdater.core.json.StrictJsonParser;
import dev.chiffonupdater.core.manifest.ReleaseManifest;
import dev.chiffonupdater.core.manifest.ReleaseManifestParser;
import dev.chiffonupdater.core.manifest.SignatureChainException;
import dev.chiffonupdater.core.security.HostPolicy;
import org.junit.jupiter.api.Test;

import java.net.URI;
import java.util.List;
import java.util.Optional;
import java.util.OptionalInt;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

class EnvironmentCheckerTest {

    @Test
    void versionComparatorHandlesMultiSegmentNumericAndPreReleaseSuffixes() {
        assertTrue(EnvironmentVersion.parse("21.1.9").compareTo(EnvironmentVersion.parse("21.1.100")) < 0);
        assertTrue(EnvironmentVersion.parse("21.1.65").compareTo(EnvironmentVersion.parse("21.1.148")) < 0);
        assertEquals(0, EnvironmentVersion.parse("21.1.0").compareTo(EnvironmentVersion.parse("21.1")));
        assertTrue(EnvironmentVersion.parse("21.1.148-beta").compareTo(EnvironmentVersion.parse("21.1.148-rc")) < 0);
        assertTrue(EnvironmentVersion.parse("21.1.148-rc1").compareTo(EnvironmentVersion.parse("21.1.148-rc2")) < 0);
        assertTrue(EnvironmentVersion.parse("21.1.148-rc2").compareTo(EnvironmentVersion.parse("21.1.148-rc10")) < 0);
        assertTrue(EnvironmentVersion.parse("21.1.148-rc10").compareTo(EnvironmentVersion.parse("21.1.148")) < 0);
    }

    @Test
    void missingEnvironmentPassesAutomatically() {
        RuntimeEnvironment actual = new RuntimeEnvironment("1.21.1", "21.1.65", 21);
        EnvironmentChecker.CheckResult res = EnvironmentChecker.check(Optional.empty(), actual);
        assertTrue(res.compatible());
        assertTrue(res.items().isEmpty());
    }

    @Test
    void detectsMinecraftNeoForgeMinMaxAndJavaMismatchesAccurately() {
        EnvironmentSpec spec = new EnvironmentSpec(
                Optional.of("1.21.1"),
                Optional.of("21.1.148"),
                Optional.of("21.1.200"),
                OptionalInt.of(21),
                Optional.of(URI.create("https://docs.example.com/upgrade"))
        );

        // Fully compatible
        EnvironmentChecker.CheckResult ok = EnvironmentChecker.check(spec, new RuntimeEnvironment("1.21.1", "21.1.148", 21));
        assertTrue(ok.compatible());
        assertEquals(3, ok.items().size());
        assertTrue(ok.mismatches().isEmpty());

        // Minecraft mismatch
        EnvironmentChecker.CheckResult mcFail = EnvironmentChecker.check(spec, new RuntimeEnvironment("1.20.4", "21.1.160", 21));
        assertFalse(mcFail.compatible());
        assertEquals(1, mcFail.mismatches().size());
        assertEquals(EnvironmentChecker.MismatchCode.MINECRAFT_MISMATCH, mcFail.mismatches().get(0).code());

        // NeoForge below min (21.1.65 < 21.1.148)
        EnvironmentChecker.CheckResult nfLow = EnvironmentChecker.check(spec, new RuntimeEnvironment("1.21.1", "21.1.65", 21));
        assertFalse(nfLow.compatible());
        assertEquals(EnvironmentChecker.MismatchCode.NEOFORGE_BELOW_MIN, nfLow.mismatches().get(0).code());

        // NeoForge above max (21.1.201 > 21.1.200)
        EnvironmentChecker.CheckResult nfHigh = EnvironmentChecker.check(spec, new RuntimeEnvironment("1.21.1", "21.1.201", 21));
        assertFalse(nfHigh.compatible());
        assertEquals(EnvironmentChecker.MismatchCode.NEOFORGE_ABOVE_MAX, nfHigh.mismatches().get(0).code());

        // Java below min (17 < 21)
        EnvironmentChecker.CheckResult javaLow = EnvironmentChecker.check(spec, new RuntimeEnvironment("1.21.1", "21.1.160", 17));
        assertFalse(javaLow.compatible());
        assertEquals(EnvironmentChecker.MismatchCode.JAVA_BELOW_MIN, javaLow.mismatches().get(0).code());

        String clip = nfLow.toClipboardReport("Sample Pack", "2.0.0");
        assertTrue(clip.contains("NeoForge: current=21.1.65, required=21.1.148 ~ 21.1.200 [NEOFORGE_BELOW_MIN]"));
        assertTrue(clip.contains("https://docs.example.com/upgrade"));
    }

    @Test
    void releaseManifestParserValidatesEnvironmentAndRejectsHttpUpgradeGuide() {
        HostPolicy policy = new HostPolicy(List.of("cdn.example.com"));
        UrlValidator validator = UrlValidator.fromHostPolicy(policy, true, null);
        String sha = "a".repeat(64);

        String validJson = """
                {
                  "schema_version": 1,
                  "version": "1.2.0",
                  "channel": "stable",
                  "published": "2026-12-01T10:00:00Z",
                  "key_id": "maintainer-1",
                  "pack": {
                    "url": "https://cdn.example.com/pack.toml",
                    "sha256": "%s"
                  },
                  "environment": {
                    "minecraft": "1.21.1",
                    "neoforge_min": "21.1.148",
                    "neoforge_max": "",
                    "java_min": 21,
                    "upgrade_guide_url": "https://docs.example.com/upgrade"
                  }
                }
                """.formatted(sha);

        ReleaseManifest manifest = ReleaseManifestParser.parse(StrictJsonParser.parseObject(validJson), validator);
        assertTrue(manifest.environment().isPresent());
        EnvironmentSpec env = manifest.environment().get();
        assertEquals(Optional.of("1.21.1"), env.minecraft());
        assertEquals(Optional.of("21.1.148"), env.neoforgeMin());
        assertTrue(env.neoforgeMax().isEmpty());
        assertEquals(OptionalInt.of(21), env.javaMin());
        assertEquals(Optional.of(URI.create("https://docs.example.com/upgrade")), env.upgradeGuideUrl());

        // Non-HTTPS upgrade_guide_url must be rejected
        String httpGuideJson = validJson.replace("https://docs.example.com/upgrade", "http://docs.example.com/upgrade");
        assertThrows(SignatureChainException.class,
                () -> ReleaseManifestParser.parse(StrictJsonParser.parseObject(httpGuideJson), validator));

        // neoforge_min > neoforge_max must be rejected
        String badRangeJson = validJson.replace("\"neoforge_max\": \"\"", "\"neoforge_max\": \"21.1.100\"");
        assertThrows(SignatureChainException.class,
                () -> ReleaseManifestParser.parse(StrictJsonParser.parseObject(badRangeJson), validator));
    }
}
