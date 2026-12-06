package dev.chiffonupdater.server;

import java.util.Locale;

/**
 * Runtime deployment mode for {@link HandshakeServer}.
 *
 * <ul>
 *   <li>{@link #PRODUCTION}: Default VPS + reverse proxy (Caddy/Nginx) + CDN architecture; 100% identical to v0.1.2.
 *       Key A private keys MUST NEVER exist on the server.</li>
 *   <li>{@link #STANDALONE}: Single-process, single-business-port mode for local/LAN/FRP tunnel hosts serving
 *       {@code /pack/handshake}, {@code /pack/status}, and read-only static pack files {@code /pack/*}, with admin
 *       WebUI/APIs physically locked to {@code 127.0.0.1} and optional password-encrypted Key A keystore.</li>
 * </ul>
 */
public enum ServerMode {
    PRODUCTION("production"),
    STANDALONE("standalone");

    private final String jsonValue;

    ServerMode(String jsonValue) {
        this.jsonValue = jsonValue;
    }

    public String jsonValue() {
        return jsonValue;
    }

    public static ServerMode parse(String raw) {
        if (raw == null || raw.isBlank()) {
            return PRODUCTION;
        }
        String normalized = raw.trim().toLowerCase(Locale.ROOT);
        return switch (normalized) {
            case "production" -> PRODUCTION;
            case "standalone" -> STANDALONE;
            default -> throw new IllegalArgumentException(
                    "Invalid server mode '" + raw + "' (expected 'production' or 'standalone')"
            );
        };
    }
}
