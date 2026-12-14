package dev.chiffonupdater.core.status;

/**
 * Configuration parameters for {@link MinecraftSlpClient} Server List Ping (SLP) probes.
 *
 * <p>Privacy and anti-DoS defaults:
 * <ul>
 *   <li>{@code includePlayerSamples = false}: player name lists are stripped by default to protect
 *       player privacy and avoid displaying spoofed/reordered proxy samples.</li>
 *   <li>{@code maxResponseBytes = 1 MiB}: hard cap enforced on raw VarInt packet &amp; JSON lengths
 *       before allocating buffers to prevent memory exhaustion from malicious ports.</li>
 * </ul>
 */
public record SlpProbeConfig(
        int connectTimeoutMs,
        int readTimeoutMs,
        int protocolVersion,
        boolean measurePingLatency,
        boolean includePlayerSamples,
        int maxPlayerSamples,
        int maxResponseBytes,
        int maxFaviconChars
) {
    public static final int DEFAULT_CONNECT_TIMEOUT_MS = 3_000;
    public static final int DEFAULT_READ_TIMEOUT_MS = 4_000;
    public static final int MIN_TIMEOUT_MS = 100;
    public static final int MAX_TIMEOUT_MS = 30_000;

    /**
     * Generic modern protocol number (1.21.1 = 767) accepted by 1.7.10+ through modern servers during
     * status handshakes; operators targeting strict legacy proxies can override (e.g. {@code 5} for 1.7.10).
     */
    public static final int DEFAULT_PROTOCOL_VERSION = 767;
    public static final int DEFAULT_MAX_PLAYER_SAMPLES = 12;
    public static final int HARD_MAX_PLAYER_SAMPLES = 32;
    public static final int DEFAULT_MAX_RESPONSE_BYTES = 1024 * 1024;
    public static final int HARD_MAX_RESPONSE_BYTES = 1024 * 1024;
    public static final int DEFAULT_MAX_FAVICON_CHARS = 128 * 1024;

    public SlpProbeConfig {
        if (connectTimeoutMs < MIN_TIMEOUT_MS || connectTimeoutMs > MAX_TIMEOUT_MS) {
            throw new IllegalArgumentException(
                    "connectTimeoutMs must be in [" + MIN_TIMEOUT_MS + ", " + MAX_TIMEOUT_MS + "], got " + connectTimeoutMs);
        }
        if (readTimeoutMs < MIN_TIMEOUT_MS || readTimeoutMs > MAX_TIMEOUT_MS) {
            throw new IllegalArgumentException(
                    "readTimeoutMs must be in [" + MIN_TIMEOUT_MS + ", " + MAX_TIMEOUT_MS + "], got " + readTimeoutMs);
        }
        if (maxPlayerSamples < 0 || maxPlayerSamples > HARD_MAX_PLAYER_SAMPLES) {
            throw new IllegalArgumentException(
                    "maxPlayerSamples must be in [0, " + HARD_MAX_PLAYER_SAMPLES + "], got " + maxPlayerSamples);
        }
        if (maxResponseBytes < 1024 || maxResponseBytes > HARD_MAX_RESPONSE_BYTES) {
            throw new IllegalArgumentException(
                    "maxResponseBytes must be in [1024, " + HARD_MAX_RESPONSE_BYTES + "], got " + maxResponseBytes);
        }
        if (maxFaviconChars < 0 || maxFaviconChars > HARD_MAX_RESPONSE_BYTES) {
            throw new IllegalArgumentException(
                    "maxFaviconChars must be in [0, " + HARD_MAX_RESPONSE_BYTES + "], got " + maxFaviconChars);
        }
    }

    public static SlpProbeConfig defaults() {
        return new SlpProbeConfig(
                DEFAULT_CONNECT_TIMEOUT_MS,
                DEFAULT_READ_TIMEOUT_MS,
                DEFAULT_PROTOCOL_VERSION,
                true,
                false,
                DEFAULT_MAX_PLAYER_SAMPLES,
                DEFAULT_MAX_RESPONSE_BYTES,
                DEFAULT_MAX_FAVICON_CHARS
        );
    }

    public SlpProbeConfig withTimeouts(int nextConnectTimeoutMs, int nextReadTimeoutMs) {
        return new SlpProbeConfig(
                nextConnectTimeoutMs,
                nextReadTimeoutMs,
                protocolVersion,
                measurePingLatency,
                includePlayerSamples,
                maxPlayerSamples,
                maxResponseBytes,
                maxFaviconChars
        );
    }

    public SlpProbeConfig withProtocolVersion(int nextProtocolVersion) {
        return new SlpProbeConfig(
                connectTimeoutMs,
                readTimeoutMs,
                nextProtocolVersion,
                measurePingLatency,
                includePlayerSamples,
                maxPlayerSamples,
                maxResponseBytes,
                maxFaviconChars
        );
    }

    public SlpProbeConfig withIncludePlayerSamples(boolean nextIncludePlayerSamples, int nextMaxSamples) {
        return new SlpProbeConfig(
                connectTimeoutMs,
                readTimeoutMs,
                protocolVersion,
                measurePingLatency,
                nextIncludePlayerSamples,
                nextMaxSamples,
                maxResponseBytes,
                maxFaviconChars
        );
    }

    public SlpProbeConfig withMaxResponseBytes(int nextMaxResponseBytes) {
        return new SlpProbeConfig(
                connectTimeoutMs,
                readTimeoutMs,
                protocolVersion,
                measurePingLatency,
                includePlayerSamples,
                maxPlayerSamples,
                nextMaxResponseBytes,
                maxFaviconChars
        );
    }
}
