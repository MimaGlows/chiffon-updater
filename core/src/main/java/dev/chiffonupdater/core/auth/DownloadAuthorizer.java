package dev.chiffonupdater.core.auth;

import java.util.List;
import java.util.Map;

/**
 * Generic, CDN-vendor-agnostic download authorizer hook.
 *
 * <p>Clients remain 100% agnostic of any cloud/CDN vendor or signing algorithm: implementations
 * return opaque per-path query parameters and headers to attach onto URLs already authorized by
 * Key A's signed manifest and {@code allowed_hosts}.
 */
public interface DownloadAuthorizer {
    /**
     * Returns {@code true} if the remote authorization endpoint requires a user-supplied passcode
     * before issuing download grants.
     */
    default boolean requiresPasscode() {
        return false;
    }

    /**
     * Optional localized plain-text hint map (e.g. {@code zh_cn} / {@code en_us}) displayed inside
     * the passcode prompt modal.
     */
    default Map<String, String> passcodeHint() {
        return Map.of();
    }

    /**
     * Requests opaque authorization material for the given batch of normalized relative paths.
     *
     * @param normalizedRelativePaths non-empty list of normalized relative paths slated for download
     * @param optionalPasscode        optional in-memory user passcode, or {@code null}
     * @return opaque {@link AuthorizationGrant} (never modifies target host or path)
     */
    AuthorizationGrant authorize(List<String> normalizedRelativePaths, String optionalPasscode)
            throws DownloadAuthException;
}
