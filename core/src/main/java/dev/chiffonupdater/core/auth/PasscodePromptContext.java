package dev.chiffonupdater.core.auth;

import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.Objects;

/**
 * Context passed to {@link PasscodePromptCallback} when requesting a download passcode from the UI.
 */
public record PasscodePromptContext(
        Map<String, String> hints,
        int remainingAttempts,
        int cooldownSeconds,
        DownloadAuthException.ErrorCode errorCode,
        String lastErrorMessage
) {
    public PasscodePromptContext {
        hints = hints == null || hints.isEmpty()
                ? Map.of()
                : Collections.unmodifiableMap(new LinkedHashMap<>(hints));
    }

    public static PasscodePromptContext initial(Map<String, String> hints) {
        return new PasscodePromptContext(hints, -1, 0, null, null);
    }

    public static PasscodePromptContext fromAuthException(DownloadAuthException e, Map<String, String> fallbackHints) {
        Objects.requireNonNull(e, "e");
        Map<String, String> effectiveHints = !e.passcodeHints().isEmpty() ? e.passcodeHints() : fallbackHints;
        return new PasscodePromptContext(
                effectiveHints,
                e.remainingAttempts(),
                Math.max(0, e.retryAfterSeconds()),
                e.errorCode(),
                e.getMessage()
        );
    }

    public String hintForLocale(String locale) {
        if (hints.isEmpty()) {
            return "";
        }
        if (locale != null && hints.containsKey(locale)) {
            return hints.get(locale);
        }
        if (hints.containsKey("en_us")) {
            return hints.get("en_us");
        }
        return hints.values().iterator().next();
    }
}
