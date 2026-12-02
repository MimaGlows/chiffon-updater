package dev.chiffonupdater.core.auth;

import java.util.Optional;

/**
 * UI callback contract invoked ONLY when there are files to download AND the active
 * {@link DownloadAuthorizer} declares that a user passcode is required.
 *
 * <p>Up-to-date launches with zero downloads MUST NEVER invoke this callback.
 */
@FunctionalInterface
public interface PasscodePromptCallback {
    PasscodePromptCallback NO_PROMPT = context -> Optional.empty();

    /**
     * Prompts the user for a download passcode.
     *
     * @return the entered passcode (kept strictly in memory, never logged or persisted),
     *         or {@link Optional#empty()} if the user cancelled/exited.
     */
    Optional<String> requestPasscode(PasscodePromptContext context) throws InterruptedException;
}
