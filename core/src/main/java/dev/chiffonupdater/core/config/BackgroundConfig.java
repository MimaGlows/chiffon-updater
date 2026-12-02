package dev.chiffonupdater.core.config;

import dev.chiffonupdater.core.security.HostPolicy;
import dev.chiffonupdater.core.security.SecurityPolicyException;

import java.net.URI;
import java.util.List;
import java.util.Locale;
import java.util.Objects;
import java.util.Optional;

/**
 * Optional two-tier loading-screen background configuration inside {@code config/chiffon-updater.json}:
 * <ul>
 *   <li>{@code background.primary}: optional MCEF soft-bridge layer ({@code type="mcef"}, {@code mode="local_html"|"remote_url"})</li>
 *   <li>{@code background.fallback}: optional multi-image slideshow ({@code type="slideshow"}, {@code images}, {@code interval_seconds}, {@code fade_ms})</li>
 * </ul>
 * When omitted or empty, clients seamlessly fall back to legacy single {@code config/chiffon-updater/background.png}
 * and finally the built-in dark backdrop.
 */
public record BackgroundConfig(
        Optional<PrimaryMcefConfig> primary,
        Optional<FallbackSlideshowConfig> fallback
) {
    public static final BackgroundConfig EMPTY = new BackgroundConfig(Optional.empty(), Optional.empty());

    public enum McefMode {
        LOCAL_HTML("local_html"),
        REMOTE_URL("remote_url");

        private final String jsonValue;

        McefMode(String jsonValue) {
            this.jsonValue = jsonValue;
        }

        public String jsonValue() {
            return jsonValue;
        }

        public static McefMode fromJson(String raw) {
            if (raw == null || raw.isBlank()) {
                throw new IllegalArgumentException("background.primary.mode is required");
            }
            return switch (raw.trim().toLowerCase(Locale.ROOT)) {
                case "local_html" -> LOCAL_HTML;
                case "remote_url" -> REMOTE_URL;
                default -> throw new IllegalArgumentException(
                        "Unsupported background.primary.mode '" + raw + "' (expected 'local_html' or 'remote_url')");
            };
        }
    }

    public record PrimaryMcefConfig(
            String type,
            McefMode mode,
            String entry,
            URI remoteUrl,
            boolean muted,
            int fpsLimit
    ) {
        public static final String TYPE_MCEF = "mcef";
        public static final boolean DEFAULT_MUTED = true;
        public static final int DEFAULT_FPS_LIMIT = 30;
        public static final int MIN_FPS_LIMIT = 5;
        public static final int MAX_FPS_LIMIT = 60;

        public PrimaryMcefConfig {
            type = Objects.requireNonNull(type, "type").trim().toLowerCase(Locale.ROOT);
            if (!TYPE_MCEF.equals(type)) {
                throw new IllegalArgumentException("Unsupported background.primary.type '" + type + "' (expected 'mcef')");
            }
            Objects.requireNonNull(mode, "mode");
            if (fpsLimit < MIN_FPS_LIMIT || fpsLimit > MAX_FPS_LIMIT) {
                throw new IllegalArgumentException(
                        "background.primary.fps_limit must be in [" + MIN_FPS_LIMIT + ", " + MAX_FPS_LIMIT + "], got " + fpsLimit);
            }
            if (mode == McefMode.LOCAL_HTML && (entry == null || entry.isBlank())) {
                throw new IllegalArgumentException("background.primary.entry is required when mode='local_html'");
            }
            if (mode == McefMode.REMOTE_URL && remoteUrl == null) {
                throw new IllegalArgumentException("background.primary.remote_url is required when mode='remote_url'");
            }
        }
    }

    public record FallbackSlideshowConfig(
            String type,
            List<String> images,
            int intervalSeconds,
            int fadeMs
    ) {
        public static final String TYPE_SLIDESHOW = "slideshow";
        public static final int DEFAULT_INTERVAL_SECONDS = 8;
        public static final int DEFAULT_FADE_MS = 600;
        public static final int MIN_INTERVAL_SECONDS = 2;
        public static final int MAX_INTERVAL_SECONDS = 300;
        public static final int MIN_FADE_MS = 0;
        public static final int MAX_FADE_MS = 5000;

        public FallbackSlideshowConfig {
            type = Objects.requireNonNull(type, "type").trim().toLowerCase(Locale.ROOT);
            if (!TYPE_SLIDESHOW.equals(type)) {
                throw new IllegalArgumentException(
                        "Unsupported background.fallback.type '" + type + "' (expected 'slideshow')");
            }
            images = List.copyOf(Objects.requireNonNull(images, "images"));
            if (intervalSeconds < MIN_INTERVAL_SECONDS || intervalSeconds > MAX_INTERVAL_SECONDS) {
                throw new IllegalArgumentException("background.fallback.interval_seconds out of range [2, 300]: " + intervalSeconds);
            }
            if (fadeMs < MIN_FADE_MS || fadeMs > MAX_FADE_MS) {
                throw new IllegalArgumentException("background.fallback.fade_ms out of range [0, 5000]: " + fadeMs);
            }
        }
    }

    public record PrimaryActivationDecision(boolean allowMcef, String fallbackReason) {
        public static PrimaryActivationDecision allowed() {
            return new PrimaryActivationDecision(true, null);
        }

        public static PrimaryActivationDecision fallback(String reason) {
            return new PrimaryActivationDecision(false, reason);
        }
    }

    public BackgroundConfig {
        Objects.requireNonNull(primary, "primary");
        Objects.requireNonNull(fallback, "fallback");
    }

    /**
     * Pure-Java security &amp; runtime guard deciding whether MCEF primary background may activate.
     * Enforces:
     * <ul>
     *   <li>{@code disable_web_background == true} -&gt; immediate fallback to slideshow</li>
     *   <li>MCEF mod not loaded or not initialized -&gt; immediate fallback</li>
     *   <li>{@code mode == local_html} requires existing local entry file</li>
     *   <li>{@code mode == remote_url} strictly requires agreement already accepted (when an agreement exists),
     *       {@code https://} scheme, and host inside {@code allowed_hosts}</li>
     * </ul>
     */
    public static PrimaryActivationDecision evaluatePrimaryActivation(
            BackgroundConfig bgConfig,
            boolean disableWebBackground,
            boolean mcefLoaded,
            boolean mcefInitialized,
            boolean localEntryExists,
            boolean agreementAcceptedOrNotRequired,
            HostPolicy hostPolicy
    ) {
        if (bgConfig == null || bgConfig.primary().isEmpty()) {
            return PrimaryActivationDecision.fallback("no_primary_configured");
        }
        if (disableWebBackground) {
            return PrimaryActivationDecision.fallback("disabled_by_user_preference");
        }
        if (!mcefLoaded) {
            return PrimaryActivationDecision.fallback("mcef_not_loaded");
        }
        if (!mcefInitialized) {
            return PrimaryActivationDecision.fallback("mcef_not_initialized");
        }
        // P1-3: Block ALL MCEF modes (both REMOTE_URL and LOCAL_HTML) until agreement is accepted,
        // preventing any local HTML from fetching external scripts, fonts, or images pre-consent.
        if (!agreementAcceptedOrNotRequired) {
            return PrimaryActivationDecision.fallback("agreement_not_accepted_yet");
        }
        PrimaryMcefConfig primary = bgConfig.primary().get();
        if (primary.mode() == McefMode.LOCAL_HTML) {
            if (!localEntryExists) {
                return PrimaryActivationDecision.fallback("local_html_missing");
            }
            return PrimaryActivationDecision.allowed();
        }
        // mode == REMOTE_URL
        URI remote = primary.remoteUrl();
        if (remote == null || remote.getScheme() == null || !"https".equalsIgnoreCase(remote.getScheme())) {
            return PrimaryActivationDecision.fallback("remote_url_not_https");
        }
        if (hostPolicy == null) {
            return PrimaryActivationDecision.fallback("host_policy_missing");
        }
        try {
            hostPolicy.validateAllowedUrl(remote.toASCIIString());
        } catch (SecurityPolicyException e) {
            return PrimaryActivationDecision.fallback("remote_url_host_not_allowed");
        }
        return PrimaryActivationDecision.allowed();
    }

    /**
     * Validates a relative asset path under {@code config/chiffon-updater/} (rejects {@code ..}, absolute paths,
     * backslashes/colon drive prefixes, and control chars).
     */
    public static String validateLocalAssetRelativePath(String raw, String fieldPath) {
        if (raw == null || raw.isBlank()) {
            throw new IllegalArgumentException("'" + fieldPath + "' must not be blank");
        }
        String norm = raw.trim().replace('\\', '/');
        if (norm.startsWith("/") || norm.contains(":") || norm.contains("..")) {
            throw new IllegalArgumentException("'" + fieldPath + "' must be a safe relative path without '..' or drive/root prefix: " + raw);
        }
        for (int i = 0; i < norm.length(); i++) {
            char c = norm.charAt(i);
            if (c < 0x20 || c == 0x7F) {
                throw new IllegalArgumentException("'" + fieldPath + "' contains illegal control character");
            }
        }
        if (norm.startsWith("config/chiffon-updater/")) {
            norm = norm.substring("config/chiffon-updater/".length());
        }
        if (norm.isBlank() || norm.endsWith("/")) {
            throw new IllegalArgumentException("'" + fieldPath + "' must point to a file: " + raw);
        }
        return norm;
    }
}
