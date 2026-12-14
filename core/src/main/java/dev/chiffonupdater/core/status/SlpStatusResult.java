package dev.chiffonupdater.core.status;

import java.time.Instant;
import java.util.List;
import java.util.Objects;
import java.util.Optional;

/**
 * Immutable result of a single Minecraft Server List Ping (SLP) TCP status probe.
 *
 * <p>All fields are strictly advisory display metadata; SLP responses are unauthenticated and MUST
 * NEVER participate in update or version enforcement decisions.
 */
public record SlpStatusResult(
        boolean reachable,
        int onlinePlayers,
        int maxPlayers,
        String motdPlain,
        String versionName,
        int protocolVersion,
        long latencyMs,
        Optional<String> faviconBase64,
        List<PlayerSample> playerSamples,
        Instant probedAt,
        ErrorCode errorCode
) {
    public enum ErrorCode {
        NONE,
        CONNECT_TIMEOUT,
        READ_TIMEOUT,
        CONNECTION_REFUSED,
        UNRESOLVED_HOST,
        PROTOCOL_ERROR,
        RESPONSE_TOO_LARGE,
        INVALID_JSON,
        IO_ERROR
    }

    /**
     * Unverified player sample entry (populated ONLY when {@link SlpProbeConfig#includePlayerSamples()}
     * is explicitly enabled). Always carries {@code unverified = true} because servers/proxies may
     * spoof or rewrite sample entries freely.
     */
    public record PlayerSample(
            String name,
            String id,
            boolean unverified
    ) {
        public PlayerSample {
            name = name != null ? name.trim() : "";
            id = id != null ? id.trim() : "";
            unverified = true;
        }
    }

    public SlpStatusResult {
        onlinePlayers = Math.max(0, onlinePlayers);
        maxPlayers = Math.max(0, maxPlayers);
        motdPlain = motdPlain != null ? motdPlain : "";
        versionName = versionName != null ? versionName : "";
        faviconBase64 = Objects.requireNonNullElse(faviconBase64, Optional.empty());
        playerSamples = List.copyOf(Objects.requireNonNullElse(playerSamples, List.of()));
        probedAt = Objects.requireNonNullElseGet(probedAt, Instant::now);
        errorCode = Objects.requireNonNullElse(errorCode, reachable ? ErrorCode.NONE : ErrorCode.IO_ERROR);
    }

    public static SlpStatusResult unreachable(ErrorCode errorCode, Instant probedAt) {
        return new SlpStatusResult(
                false,
                0,
                0,
                "",
                "",
                -1,
                -1L,
                Optional.empty(),
                List.of(),
                probedAt != null ? probedAt : Instant.now(),
                errorCode != null && errorCode != ErrorCode.NONE ? errorCode : ErrorCode.IO_ERROR
        );
    }
}
