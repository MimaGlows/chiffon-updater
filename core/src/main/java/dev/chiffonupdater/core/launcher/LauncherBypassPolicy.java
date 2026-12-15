package dev.chiffonupdater.core.launcher;

/**
 * Shared client bypass contract for the "One Core, Two Ends" architecture ({@code chiffon-updater}
 * in-game mod + standalone {@code chiffon-launcher}).
 *
 * <p>When a modern modpack containing {@code chiffon-updater.jar} is launched by Chiffon Launcher,
 * the launcher passes {@code -Dchiffon.managedByLauncher=true} on the JVM command line so the
 * in-game updater mod silently bypasses startup update checks, loading-screen takeover, trust
 * prompts, file sync, and helper relaunch handoff.
 */
public final class LauncherBypassPolicy {
    public static final String SYSTEM_PROPERTY = "chiffon.managedByLauncher";

    private LauncherBypassPolicy() {
    }

    /**
     * Returns {@code true} if and only if JVM system property {@value #SYSTEM_PROPERTY} is set to
     * {@code "true"} (case-insensitive, surrounding whitespace ignored).
     */
    public static boolean isManagedByLauncher() {
        return isManagedByLauncher(System.getProperty(SYSTEM_PROPERTY));
    }

    /**
     * Pure deterministic overload for unit testing.
     */
    public static boolean isManagedByLauncher(String rawPropertyValue) {
        return rawPropertyValue != null && "true".equalsIgnoreCase(rawPropertyValue.trim());
    }

    /**
     * Standard diagnostic log line emitted when the in-game updater bypasses startup update flow.
     */
    public static String bypassLogMessage() {
        return "[ChiffonUpdater] Managed by Chiffon Launcher (-D" + SYSTEM_PROPERTY
                + "=true); bypassing in-game startup update flow.";
    }
}
