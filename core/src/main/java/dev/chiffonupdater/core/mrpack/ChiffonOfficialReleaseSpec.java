package dev.chiffonupdater.core.mrpack;

import dev.chiffonupdater.core.env.EnvironmentSpec;
import dev.chiffonupdater.core.mod.ModLoaderType;

import java.util.List;
import java.util.Locale;
import java.util.Objects;
import java.util.regex.Pattern;

/**
 * Hardcoded, non-configurable official Modrinth release anchor and in-game Mod target matrix
 * for Chiffon Updater.
 *
 * <p><strong>Security Invariant:</strong> {@link #MODRINTH_PROJECT_ID} is intentionally a compile-time
 * constant in {@code :core}. It MUST NEVER be read from {@code workspace.json}, {@code release.json},
 * environment variables, JVM system properties, HTTP parameters, or CLI flags.
 */
public final class ChiffonOfficialReleaseSpec {
    public static final String PLACEHOLDER_MODRINTH_PROJECT_ID = "PENDING_MODRINTH_PROJECT_ID";

    /**
     * Official Modrinth project ID for Chiffon Updater.
     * Replace this single constant once Modrinth review completes and assigns the permanent ID.
     */
    public static final String MODRINTH_PROJECT_ID = PLACEHOLDER_MODRINTH_PROJECT_ID;

    public static final String OFFICIAL_CDN_HOST = "cdn.modrinth.com";

    private static final Pattern MODRINTH_ID_PATTERN = Pattern.compile("^[A-Za-z0-9]{4,32}$");

    public record SupportedTarget(String mcVersion, ModLoaderType loaderType) {
        public SupportedTarget {
            Objects.requireNonNull(mcVersion, "mcVersion");
            Objects.requireNonNull(loaderType, "loaderType");
        }

        public String label() {
            return "MC " + mcVersion + " (" + loaderType.displayName() + ")";
        }
    }

    private static final List<SupportedTarget> SUPPORTED_TARGETS = List.of(
            new SupportedTarget("1.21.1", ModLoaderType.NEOFORGE),
            new SupportedTarget("1.21.1", ModLoaderType.FABRIC),
            new SupportedTarget("26.1.2", ModLoaderType.NEOFORGE),
            new SupportedTarget("26.1.2", ModLoaderType.FABRIC),
            new SupportedTarget("26.3", ModLoaderType.NEOFORGE),
            new SupportedTarget("26.3", ModLoaderType.FABRIC)
    );

    private ChiffonOfficialReleaseSpec() {
    }

    /**
     * Returns {@code true} only when {@link #MODRINTH_PROJECT_ID} has been replaced with a real,
     * well-formed Modrinth project ID (and is no longer {@link #PLACEHOLDER_MODRINTH_PROJECT_ID}).
     */
    public static boolean isOfficialProjectIdConfigured() {
        return isValidConfiguredProjectId(MODRINTH_PROJECT_ID);
    }

    static boolean isValidConfiguredProjectId(String candidate) {
        if (candidate == null || candidate.isBlank()) {
            return false;
        }
        String trimmed = candidate.trim();
        if (PLACEHOLDER_MODRINTH_PROJECT_ID.equals(trimmed)) {
            return false;
        }
        return MODRINTH_ID_PATTERN.matcher(trimmed).matches();
    }

    public static List<SupportedTarget> supportedTargets() {
        return SUPPORTED_TARGETS;
    }

    public static String supportedTargetsSummary() {
        StringBuilder sb = new StringBuilder();
        for (int i = 0; i < SUPPORTED_TARGETS.size(); i++) {
            if (i > 0) {
                sb.append(", ");
            }
            sb.append(SUPPORTED_TARGETS.get(i).label());
        }
        return sb.toString();
    }

    public static boolean isInGameModSupported(String mcVersion, ModLoaderType loaderType) {
        if (mcVersion == null || mcVersion.isBlank() || loaderType == null) {
            return false;
        }
        String normalizedMc = mcVersion.trim().toLowerCase(Locale.ROOT);
        for (SupportedTarget target : SUPPORTED_TARGETS) {
            if (target.loaderType() == loaderType && target.mcVersion().toLowerCase(Locale.ROOT).equals(normalizedMc)) {
                return true;
            }
        }
        return false;
    }

    public static boolean isInGameModSupported(EnvironmentSpec env) {
        if (env == null || env.minecraft().isEmpty() || env.loader().isEmpty()) {
            return false;
        }
        return isInGameModSupported(env.minecraft().get(), env.loader().get().type());
    }

    /**
     * Zero-dependency CLI entry point used by CI/Release workflows to verify that a stable release
     * build has replaced {@link #PLACEHOLDER_MODRINTH_PROJECT_ID} with a real Modrinth project ID.
     */
    public static void main(String[] args) {
        if (args != null && args.length > 0 && "--verify-release-ready".equals(args[0])) {
            if (!isOfficialProjectIdConfigured()) {
                System.err.println("RELEASE GATE BLOCKED: ChiffonOfficialReleaseSpec.MODRINTH_PROJECT_ID is still placeholder/unconfigured ("
                        + MODRINTH_PROJECT_ID + ").");
                System.exit(1);
            }
            System.out.println("RELEASE GATE PASSED: official Modrinth project ID configured (" + MODRINTH_PROJECT_ID + ").");
            return;
        }
        System.out.println("configured=" + isOfficialProjectIdConfigured() + " project_id=" + MODRINTH_PROJECT_ID);
    }
}
