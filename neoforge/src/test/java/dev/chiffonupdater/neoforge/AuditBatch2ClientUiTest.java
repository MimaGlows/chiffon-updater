package dev.chiffonupdater.neoforge;

import dev.chiffonupdater.core.handshake.HandshakeVerificationException;
import dev.chiffonupdater.neoforge.client.runtime.UpdaterDiagnosticFormatter;
import dev.chiffonupdater.neoforge.client.ui.UiFlowHelpers;
import org.junit.jupiter.api.Test;

import java.nio.file.Path;
import java.util.Set;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

class AuditBatch2ClientUiTest {

    @Test
    void f01_invalidSignatureOffersReconfigureSourceEscapeHatch() {
        UpdaterDiagnosticFormatter.ErrorReport report = UpdaterDiagnosticFormatter.fromThrowable(
                new HandshakeVerificationException(
                        HandshakeVerificationException.ErrorCode.INVALID_SIGNATURE,
                        "Handshake Ed25519 signature verification failed for Key B"
                ),
                Path.of("."),
                "abcd1234",
                Set.of()
        );
        assertEquals("INVALID_SIGNATURE", report.errorCode());
        assertTrue(UiFlowHelpers.shouldShowReconfigureSourceButton(report, false));
        assertFalse(UiFlowHelpers.shouldShowReconfigureSourceButton(report, true));
    }

    @Test
    void c10_clockSkewFormatsDedicatedClockSyncGuidance() {
        UpdaterDiagnosticFormatter.ErrorReport report = UpdaterDiagnosticFormatter.fromThrowable(
                new HandshakeVerificationException(
                        HandshakeVerificationException.ErrorCode.CLOCK_SKEW,
                        "Local system clock differs from server time by 3600s"
                ),
                Path.of("."),
                "abcd1234",
                Set.of()
        );
        assertEquals("CLOCK_SKEW", report.errorCode());
        assertEquals("chiffon_updater.error.clock_skew.title", report.titleKey());
        assertEquals("chiffon_updater.error.clock_skew.summary", report.summaryKey());
        assertTrue(report.adviceKeys().contains("chiffon_updater.advice.sync_system_clock"));
    }
}
