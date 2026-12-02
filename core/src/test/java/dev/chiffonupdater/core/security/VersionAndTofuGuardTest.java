package dev.chiffonupdater.core.security;

import dev.chiffonupdater.core.TestKeyFixtures;
import dev.chiffonupdater.core.crypto.TrustedKey;
import dev.chiffonupdater.core.crypto.TrustedKeyRing;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.io.IOException;
import java.nio.file.Path;
import java.util.List;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

class VersionAndTofuGuardTest {

    @Test
    void comparesPackVersionsAccurately() {
        assertTrue(PackVersion.parse("5.4.0").compareTo(PackVersion.parse("5.10.0")) < 0);
        assertTrue(PackVersion.parse("5.4.0-rc.1").compareTo(PackVersion.parse("5.4.0")) < 0);
        assertTrue(PackVersion.parse("5.4.0-alpha.1").compareTo(PackVersion.parse("5.4.0-beta.1")) < 0);
        assertEquals(0, PackVersion.parse("5.4").compareTo(PackVersion.parse("5.4.0")));
        assertEquals(0, PackVersion.parse("5.4.0+build.1").compareTo(PackVersion.parse("5.4.0+build.2")));
    }

    @Test
    void a24_blocksVersionDowngradeAndAllowsFirstInstallSameOrUpgrade() {
        assertEquals(VersionGuard.Outcome.FIRST_INSTALL, VersionGuard.check(null, "5.4.0").outcome());
        assertEquals(VersionGuard.Outcome.SAME_VERSION, VersionGuard.check("5.4.0", "5.4.0").outcome());
        assertEquals(VersionGuard.Outcome.UPGRADE, VersionGuard.check("5.4.0", "5.5.0").outcome());

        SecurityPolicyException olderRelease = assertThrows(SecurityPolicyException.class, () ->
                VersionGuard.check("5.4.0", "5.3.9")
        );
        assertEquals(SecurityErrorCode.DOWNGRADE_BLOCKED, olderRelease.getErrorCode());

        SecurityPolicyException preReleaseDowngrade = assertThrows(SecurityPolicyException.class, () ->
                VersionGuard.check("5.4.0", "5.4.0-rc.2")
        );
        assertEquals(SecurityErrorCode.DOWNGRADE_BLOCKED, preReleaseDowngrade.getErrorCode());
    }

    @Test
    void tracksTofuKeyIdAndGuardsAgainstUnexpectedKeySwitch(@TempDir Path tempDir) throws IOException {
        TestKeyFixtures.EphemeralKey key1 = TestKeyFixtures.generateIn(tempDir, "key-2026-01");
        TestKeyFixtures.EphemeralKey key2 = TestKeyFixtures.generateIn(tempDir, "key-2026-06");
        TrustedKeyRing ring = new TrustedKeyRing(List.of(
                TrustedKey.of(key1.keyId(), key1.publicKey()),
                TrustedKey.of(key2.keyId(), key2.publicKey())
        ));

        // First use -> trusted
        TofuDecision firstUse = TofuKeyGuard.enforce(null, "key-2026-01", ring, false);
        assertEquals(TofuDecision.Status.TRUSTED_FIRST_USE, firstUse.status());
        assertFalse(firstUse.requiresConfirmation());

        // Same key -> trusted
        TofuDecision match = TofuKeyGuard.enforce("key-2026-01", "key-2026-01", ring, false);
        assertEquals(TofuDecision.Status.TRUSTED_MATCH, match.status());

        // Rotation to another configured key -> requires confirmation; blocked when unconfirmed
        TofuDecision rotation = TofuKeyGuard.evaluate("key-2026-01", "key-2026-06", ring);
        assertEquals(TofuDecision.Status.KEY_ROTATION_CONFIRMATION_REQUIRED, rotation.status());
        assertTrue(rotation.requiresConfirmation());
        SecurityPolicyException unconfirmed = assertThrows(SecurityPolicyException.class, () ->
                TofuKeyGuard.enforce("key-2026-01", "key-2026-06", ring, false)
        );
        assertEquals(SecurityErrorCode.TOFU_KEY_CHANGED, unconfirmed.getErrorCode());
        assertEquals(
                TofuDecision.Status.KEY_ROTATION_CONFIRMATION_REQUIRED,
                TofuKeyGuard.enforce("key-2026-01", "key-2026-06", ring, true).status()
        );

        // Old key removed from config -> replaced confirmation required
        TrustedKeyRing rotatedRing = new TrustedKeyRing(List.of(TrustedKey.of(key2.keyId(), key2.publicKey())));
        TofuDecision replaced = TofuKeyGuard.evaluate("key-2026-01", "key-2026-06", rotatedRing);
        assertEquals(TofuDecision.Status.KEY_REPLACED_CONFIRMATION_REQUIRED, replaced.status());
        assertTrue(replaced.requiresConfirmation());

        // Untrusted key -> hard rejected even if confirmation flag is true
        SecurityPolicyException untrusted = assertThrows(SecurityPolicyException.class, () ->
                TofuKeyGuard.enforce("key-2026-01", "rogue-key", ring, true)
        );
        assertEquals(SecurityErrorCode.TOFU_UNTRUSTED_KEY, untrusted.getErrorCode());
    }
}
