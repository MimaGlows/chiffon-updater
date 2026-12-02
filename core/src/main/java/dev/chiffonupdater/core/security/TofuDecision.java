package dev.chiffonupdater.core.security;

import java.util.Objects;

/**
 * Result of a Trust-On-First-Use (TOFU) {@code key_id} check (FR-3.5).
 */
public record TofuDecision(
        Status status,
        String previousKeyId,
        String currentKeyId,
        boolean requiresConfirmation,
        boolean blocked,
        String reason
) {
    public enum Status {
        TRUSTED_FIRST_USE,
        TRUSTED_MATCH,
        KEY_ROTATION_CONFIRMATION_REQUIRED,
        KEY_REPLACED_CONFIRMATION_REQUIRED,
        REJECTED_UNTRUSTED
    }

    public TofuDecision {
        Objects.requireNonNull(status, "status");
        Objects.requireNonNull(reason, "reason");
    }
}
