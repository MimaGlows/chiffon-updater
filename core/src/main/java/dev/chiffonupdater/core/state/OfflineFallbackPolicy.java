package dev.chiffonupdater.core.state;

import dev.chiffonupdater.core.auth.DownloadAuthException;
import dev.chiffonupdater.core.bootstrap.BootstrapException;
import dev.chiffonupdater.core.config.ConfigValidationException;
import dev.chiffonupdater.core.download.DownloadException;
import dev.chiffonupdater.core.download.DownloadFailureReason;
import dev.chiffonupdater.core.handshake.HandshakeVerificationException;
import dev.chiffonupdater.core.manifest.SignatureChainException;
import dev.chiffonupdater.core.security.SecurityPolicyException;

import java.net.ConnectException;
import java.net.NoRouteToHostException;
import java.net.PortUnreachableException;
import java.net.SocketTimeoutException;
import java.net.UnknownHostException;
import java.net.http.HttpConnectTimeoutException;
import java.net.http.HttpTimeoutException;
import java.nio.channels.UnresolvedAddressException;
import java.util.Objects;

/**
 * Evaluates whether a startup manifest/handshake failure may offer the offline fallback path
 * ("Enter game with local installed version") when {@code allow_offline_fallback = true}.
 *
 * <p>Hard security red lines (NEVER allowed to enter offline fallback):
 * <ul>
 *   <li>Signature verification failures ({@link SignatureChainException}, Key B signature/fingerprint/version mismatch)</li>
 *   <li>File hash mismatches or staging corruption</li>
 *   <li>Security policy violations (SSRF, host allowlist, downgrade blocked, insecure scheme)</li>
 *   <li>Explicit server-side rejections (HTTP 4xx/5xx, maintenance mode, auth failures)</li>
 *   <li>Missing, corrupt, or uninitialized local {@code .chiffon-state.json}</li>
 * </ul>
 */
public final class OfflineFallbackPolicy {
    public record Decision(
            boolean allowed,
            String installedVersion,
            String reason
    ) {
        public static Decision allow(String installedVersion, String reason) {
            return new Decision(true, installedVersion, reason);
        }

        public static Decision deny(String reason) {
            return new Decision(false, null, reason);
        }
    }

    private OfflineFallbackPolicy() {
    }

    /**
     * Evaluates offline fallback eligibility for a failure occurring during manifest fetch or handshake.
     *
     * @param allowOfflineFallback configured {@code allow_offline_fallback} flag
     * @param localStateLoad       loaded {@code .chiffon-state.json} result
     * @param expectedSourceId     active effective {@code source_id} (optional; if both state and expected are non-blank they must match)
     * @param failure              thrown exception during manifest/handshake stage
     * @param httpStatus           HTTP status code if a server response was received ({@code <= 0} if none)
     */
    public static Decision evaluate(
            boolean allowOfflineFallback,
            StateLoadResult localStateLoad,
            String expectedSourceId,
            Throwable failure,
            int httpStatus
    ) {
        if (!allowOfflineFallback) {
            return Decision.deny("allow_offline_fallback is disabled");
        }
        if (localStateLoad == null) {
            return Decision.deny("local state not loaded");
        }
        if (localStateLoad.status() != StateLoadResult.Status.LOADED
                && localStateLoad.status() != StateLoadResult.Status.RECOVERED_FROM_BACKUP) {
            return Decision.deny("no valid local installation record (status=" + localStateLoad.status() + ")");
        }
        LocalState state = localStateLoad.state();
        if (state == null || state.installedVersionOptional().isEmpty()) {
            return Decision.deny("local state has no installed_version");
        }
        if (expectedSourceId != null && !expectedSourceId.isBlank()
                && state.sourceId() != null && !state.sourceId().isBlank()
                && !expectedSourceId.equalsIgnoreCase(state.sourceId())) {
            return Decision.deny("local installation source_id does not match active source");
        }
        if (httpStatus > 0) {
            return Decision.deny("server returned explicit HTTP " + httpStatus);
        }
        if (failure == null) {
            return Decision.deny("no failure provided");
        }

        // Explicitly block all cryptographic, integrity, security, config, and auth failures
        if (containsForbiddenCause(failure)) {
            return Decision.deny("security/signature/integrity/policy failure forbids offline fallback");
        }

        if (!isReachabilityFailure(failure)) {
            return Decision.deny("failure is not a connection refused, timeout, or DNS unreachable error");
        }

        return Decision.allow(
                state.installedVersionOptional().get(),
                "origin unreachable (" + summarizeCause(failure) + ") with valid local installation "
                        + state.installedVersionOptional().get()
        );
    }

    private static boolean containsForbiddenCause(Throwable failure) {
        Throwable cursor = failure;
        int depth = 0;
        while (cursor != null && depth++ < 16) {
            if (cursor instanceof SignatureChainException
                    || cursor instanceof SecurityPolicyException
                    || cursor instanceof ConfigValidationException
                    || cursor instanceof DownloadAuthException
                    || cursor instanceof BootstrapException) {
                return true;
            }
            if (cursor instanceof HandshakeVerificationException hve) {
                if (hve.errorCode() != HandshakeVerificationException.ErrorCode.TIMEOUT_OR_UNREACHABLE) {
                    return true;
                }
            }
            if (cursor instanceof DownloadException de) {
                if (de.reason() != DownloadFailureReason.NETWORK_ERROR || de.lastHttpStatus() > 0) {
                    return true;
                }
            }
            cursor = cursor.getCause();
        }
        return false;
    }

    private static boolean isReachabilityFailure(Throwable failure) {
        Throwable cursor = failure;
        int depth = 0;
        while (cursor != null && depth++ < 16) {
            if (cursor instanceof ConnectException
                    || cursor instanceof SocketTimeoutException
                    || cursor instanceof HttpConnectTimeoutException
                    || cursor instanceof HttpTimeoutException
                    || cursor instanceof UnknownHostException
                    || cursor instanceof UnresolvedAddressException
                    || cursor instanceof NoRouteToHostException
                    || cursor instanceof PortUnreachableException) {
                return true;
            }
            if (cursor instanceof HandshakeVerificationException hve
                    && hve.errorCode() == HandshakeVerificationException.ErrorCode.TIMEOUT_OR_UNREACHABLE) {
                // Only allow if not wrapping a SecurityPolicyException (already checked above)
                return true;
            }
            cursor = cursor.getCause();
        }
        return false;
    }

    private static String summarizeCause(Throwable failure) {
        Objects.requireNonNull(failure, "failure");
        Throwable root = failure;
        int depth = 0;
        while (root.getCause() != null && depth++ < 16) {
            root = root.getCause();
        }
        return root.getClass().getSimpleName();
    }
}
