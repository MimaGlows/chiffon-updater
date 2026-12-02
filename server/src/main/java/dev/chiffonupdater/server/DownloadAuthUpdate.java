package dev.chiffonupdater.server;

import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.Map;

/**
 * Hot-update command for {@link HandshakeServer#updateDownloadAuth(DownloadAuthUpdate)}.
 *
 * <p>Allows toggling download passcode enforcement, rotating the passcode (hashed with a fresh random salt),
 * and updating localized plain-text hints without re-signing {@code release.json}.
 */
public record DownloadAuthUpdate(
        boolean required,
        String newPlaintextPasscode,
        Map<String, String> hint
) {
    public DownloadAuthUpdate {
        hint = hint == null || hint.isEmpty()
                ? Map.of()
                : Collections.unmodifiableMap(new LinkedHashMap<>(hint));
    }

    public static DownloadAuthUpdate disabled() {
        return new DownloadAuthUpdate(false, null, Map.of());
    }

    public static DownloadAuthUpdate enabled(String passcode, Map<String, String> hint) {
        return new DownloadAuthUpdate(true, passcode, hint);
    }
}
