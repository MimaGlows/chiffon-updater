package dev.chiffonupdater.core.security;

import dev.chiffonupdater.core.crypto.TrustedKeyRing;

import java.util.Objects;

/**
 * Trust-On-First-Use (TOFU) guard tracking the last accepted {@code key_id} and flagging or blocking
 * unexpected signing key switches (FR-3.5).
 */
public final class TofuKeyGuard {
    private TofuKeyGuard() {
    }

    public static TofuDecision evaluate(String lastKnownKeyId, String currentKeyId, TrustedKeyRing trustedKeys) {
        Objects.requireNonNull(trustedKeys, "trustedKeys");

        if (currentKeyId == null || currentKeyId.isBlank() || !trustedKeys.containsKeyId(currentKeyId)) {
            return new TofuDecision(
                    TofuDecision.Status.REJECTED_UNTRUSTED,
                    lastKnownKeyId,
                    currentKeyId,
                    false,
                    true,
                    "Signing key_id '" + currentKeyId + "' is not in trusted_keys"
            );
        }

        if (lastKnownKeyId == null || lastKnownKeyId.isBlank()) {
            return new TofuDecision(
                    TofuDecision.Status.TRUSTED_FIRST_USE,
                    null,
                    currentKeyId,
                    false,
                    false,
                    "First trusted use recorded for key_id '" + currentKeyId + "'"
            );
        }

        if (lastKnownKeyId.equals(currentKeyId)) {
            return new TofuDecision(
                    TofuDecision.Status.TRUSTED_MATCH,
                    lastKnownKeyId,
                    currentKeyId,
                    false,
                    false,
                    "Signing key_id matches previously recorded TOFU key '" + currentKeyId + "'"
            );
        }

        if (trustedKeys.containsKeyId(lastKnownKeyId)) {
            return new TofuDecision(
                    TofuDecision.Status.KEY_ROTATION_CONFIRMATION_REQUIRED,
                    lastKnownKeyId,
                    currentKeyId,
                    true,
                    false,
                    "Signing key_id rotated from '" + lastKnownKeyId + "' to '" + currentKeyId
                            + "' (both keys configured in trusted_keys; confirmation required)"
            );
        }

        return new TofuDecision(
                TofuDecision.Status.KEY_REPLACED_CONFIRMATION_REQUIRED,
                lastKnownKeyId,
                currentKeyId,
                true,
                false,
                "Signing key_id switched from '" + lastKnownKeyId + "' (no longer in trusted_keys) to '"
                        + currentKeyId + "'; explicit confirmation required"
        );
    }

    /**
     * Enforces TOFU policy: throws on untrusted key or unconfirmed key switch.
     */
    public static TofuDecision enforce(
            String lastKnownKeyId,
            String currentKeyId,
            TrustedKeyRing trustedKeys,
            boolean keyChangeConfirmed
    ) {
        TofuDecision decision = evaluate(lastKnownKeyId, currentKeyId, trustedKeys);
        if (decision.blocked()) {
            throw new SecurityPolicyException(
                    SecurityErrorCode.TOFU_UNTRUSTED_KEY,
                    currentKeyId,
                    decision.reason()
            );
        }
        if (decision.requiresConfirmation() && !keyChangeConfirmed) {
            throw new SecurityPolicyException(
                    SecurityErrorCode.TOFU_KEY_CHANGED,
                    currentKeyId,
                    decision.reason()
            );
        }
        return decision;
    }
}
