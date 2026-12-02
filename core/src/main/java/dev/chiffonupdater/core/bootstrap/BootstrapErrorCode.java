package dev.chiffonupdater.core.bootstrap;

/**
 * Structured error codes for {@code chiffon://} bootstrap URI parsing, SSRF protection,
 * raw-byte Ed25519 signature verification, and bootstrap manifest consistency validation.
 */
public enum BootstrapErrorCode {
    INVALID_URI,
    MISSING_OR_INVALID_PUBLIC_KEY,
    INSECURE_SCHEME,
    SSRF_BLOCKED,
    REDIRECT_BLOCKED,
    NETWORK_ERROR,
    HTTP_ERROR,
    RESPONSE_TOO_LARGE,
    INVALID_SIGNATURE,
    INVALID_MANIFEST,
    HOST_POLICY_VIOLATION,
    KEY_SEPARATION_VIOLATION
}
