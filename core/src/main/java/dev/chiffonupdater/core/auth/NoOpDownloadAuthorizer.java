package dev.chiffonupdater.core.auth;

import java.util.List;

/**
 * Default {@link DownloadAuthorizer} that attaches no query parameters or headers and never prompts for a passcode.
 */
public final class NoOpDownloadAuthorizer implements DownloadAuthorizer {
    public static final NoOpDownloadAuthorizer INSTANCE = new NoOpDownloadAuthorizer();

    private NoOpDownloadAuthorizer() {
    }

    @Override
    public AuthorizationGrant authorize(List<String> normalizedRelativePaths, String optionalPasscode) {
        return AuthorizationGrant.EMPTY;
    }
}
