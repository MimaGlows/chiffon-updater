package dev.chiffonupdater.core.security;

/**
 * Anti-downgrade guard rejecting remote versions lower than the locally installed version (FR-3.6, A24).
 */
public final class VersionGuard {
    public enum Outcome {
        FIRST_INSTALL,
        SAME_VERSION,
        UPGRADE
    }

    public record CheckResult(Outcome outcome, PackVersion installedVersion, PackVersion remoteVersion) {
    }

    private VersionGuard() {
    }

    /**
     * Checks whether transitioning from {@code installedVersion} (nullable/blank on first install)
     * to {@code remoteVersion} is allowed.
     *
     * @throws SecurityPolicyException with {@link SecurityErrorCode#DOWNGRADE_BLOCKED} if remote &lt; installed
     */
    public static CheckResult check(String installedVersion, String remoteVersion) {
        PackVersion remote = PackVersion.parse(remoteVersion);
        if (installedVersion == null || installedVersion.isBlank()) {
            return new CheckResult(Outcome.FIRST_INSTALL, null, remote);
        }
        PackVersion installed = PackVersion.parse(installedVersion);
        int cmp = remote.compareTo(installed);
        if (cmp < 0) {
            throw new SecurityPolicyException(
                    SecurityErrorCode.DOWNGRADE_BLOCKED,
                    remoteVersion,
                    "Refusing downgrade from installed version '" + installed.raw()
                            + "' to remote version '" + remote.raw() + "'"
            );
        }
        return new CheckResult(cmp == 0 ? Outcome.SAME_VERSION : Outcome.UPGRADE, installed, remote);
    }
}
