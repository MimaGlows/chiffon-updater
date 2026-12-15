package dev.chiffonupdater.neoforge.client.ui;

import dev.chiffonupdater.core.config.TrustedSourceRecord;
import dev.chiffonupdater.core.manifest.AgreementManifest;
import dev.chiffonupdater.core.trust.SourceTrustEvaluator;

import java.util.Objects;

/**
 * Pure-Java decision and formatting helper for the mandatory first-use source trust confirmation
 * screen ({@link SourceTrustConfirmScreen}), kept free of Minecraft/NeoForge GUI classes so every
 * gate rule is directly unit-testable in headless JUnit 5.
 */
public final class SourceTrustGateLogic {
    public enum CombinedGateDecision {
        /** Source is already trusted with matching Key A and no unaccepted server agreement exists. */
        PASS_DIRECT,
        /** Source is already trusted with matching Key A, but server updated/enabled an agreement. */
        SHOW_AGREEMENT_ONLY,
        /** Source is new or Key A changed; shows mandatory trust screen (embedding agreement if pending). */
        SHOW_TRUST_CONFIRM
    }

    public record SourceTrustPrompt(
            SourceTrustEvaluator.TrustEvaluationResult evaluation,
            AgreementManifest embeddedAgreement,
            String embeddedAgreementMarkdown
    ) {
        public SourceTrustPrompt {
            Objects.requireNonNull(evaluation, "evaluation");
            embeddedAgreementMarkdown = embeddedAgreementMarkdown != null ? embeddedAgreementMarkdown : "";
        }

        public boolean hasEmbeddedAgreement() {
            return embeddedAgreement != null;
        }

        public boolean isKeyChanged() {
            return evaluation.status() == SourceTrustEvaluator.TrustStatus.NEEDS_RECONFIRMATION_KEY_CHANGED;
        }
    }

    private SourceTrustGateLogic() {
    }

    /**
     * Resolves the single pre-download confirmation gate to prevent double popups when both
     * first-time source trust and an unaccepted server agreement trigger on the same launch.
     */
    public static CombinedGateDecision resolveGate(
            SourceTrustEvaluator.TrustEvaluationResult evaluation,
            boolean agreementNeedsAcceptance
    ) {
        Objects.requireNonNull(evaluation, "evaluation");
        if (evaluation.requiresConfirmation()) {
            return CombinedGateDecision.SHOW_TRUST_CONFIRM;
        }
        if (agreementNeedsAcceptance) {
            return CombinedGateDecision.SHOW_AGREEMENT_ONLY;
        }
        return CombinedGateDecision.PASS_DIRECT;
    }

    /**
     * Enforces explicit human checkbox confirmation before enabling "Trust & Continue".
     */
    public static boolean canConfirm(boolean userCheckedConfirmationBox) {
        return userCheckedConfirmationBox;
    }

    public static String shortFingerprint(String sha256Hex) {
        if (sha256Hex == null || sha256Hex.isBlank()) {
            return "-";
        }
        String trimmed = sha256Hex.trim();
        return trimmed.length() > 16 ? trimmed.substring(0, 16) : trimmed;
    }

    public static String transportModeTranslationKey(TrustedSourceRecord.TransportMode mode) {
        if (mode == TrustedSourceRecord.TransportMode.SIGNED_HTTP) {
            return "chiffon_updater.screen.trust.transport_signed_http";
        }
        return "chiffon_updater.screen.trust.transport_https";
    }
}
