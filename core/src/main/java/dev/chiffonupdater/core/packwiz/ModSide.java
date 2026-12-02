package dev.chiffonupdater.core.packwiz;

import java.util.Locale;

/**
 * Target execution side declared in a Packwiz {@code .pw.toml} file (FR-9.3).
 */
public enum ModSide {
    CLIENT,
    SERVER,
    BOTH;

    public boolean appliesToClient() {
        return this == CLIENT || this == BOTH;
    }

    public boolean appliesToServer() {
        return this == SERVER || this == BOTH;
    }

    public boolean appliesTo(ModSide targetSide) {
        return switch (targetSide) {
            case CLIENT -> appliesToClient();
            case SERVER -> appliesToServer();
            case BOTH -> true;
        };
    }

    public static ModSide parse(String raw) {
        if (raw == null || raw.isBlank()) {
            return BOTH;
        }
        return switch (raw.trim().toLowerCase(Locale.ROOT)) {
            case "client" -> CLIENT;
            case "server" -> SERVER;
            case "both" -> BOTH;
            default -> throw new PackwizParseException("Unsupported Packwiz side value: '" + raw + "'");
        };
    }
}
