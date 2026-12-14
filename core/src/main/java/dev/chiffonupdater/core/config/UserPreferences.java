package dev.chiffonupdater.core.config;

import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.Objects;

/**
 * Pure local player preferences stored in {@code config/chiffon-updater-user.json}.
 * Strictly separated from the modpack-bundled {@code config/chiffon-updater.json} and excluded from pack builds.
 */
public record UserPreferences(
        String preferredMirrorId,
        Integer maxConcurrency,
        long bandwidthLimitKbps,
        boolean autoRestartAfterUpdate,
        SourceOverrideConfig sourceOverride,
        boolean disableWebBackground,
        boolean dismissSetupWizard,
        Map<String, Boolean> optionalGroupSelections,
        Map<String, Boolean> optionalItemSelections,
        Map<String, TrustedSourceRecord> trustedSources
) {
    public static final boolean DEFAULT_AUTO_RESTART = false;
    public static final long DEFAULT_BANDWIDTH_LIMIT_KBPS = 0L;
    public static final boolean DEFAULT_DISABLE_WEB_BACKGROUND = false;
    public static final boolean DEFAULT_DISMISS_SETUP_WIZARD = false;

    public UserPreferences(
            String preferredMirrorId,
            Integer maxConcurrency,
            long bandwidthLimitKbps,
            boolean autoRestartAfterUpdate,
            SourceOverrideConfig sourceOverride,
            boolean disableWebBackground,
            boolean dismissSetupWizard,
            Map<String, Boolean> optionalGroupSelections,
            Map<String, Boolean> optionalItemSelections
    ) {
        this(
                preferredMirrorId,
                maxConcurrency,
                bandwidthLimitKbps,
                autoRestartAfterUpdate,
                sourceOverride,
                disableWebBackground,
                dismissSetupWizard,
                optionalGroupSelections,
                optionalItemSelections,
                Map.of()
        );
    }

    public UserPreferences(
            String preferredMirrorId,
            Integer maxConcurrency,
            long bandwidthLimitKbps,
            boolean autoRestartAfterUpdate,
            SourceOverrideConfig sourceOverride,
            boolean disableWebBackground,
            boolean dismissSetupWizard,
            Map<String, Boolean> optionalGroupSelections
    ) {
        this(
                preferredMirrorId,
                maxConcurrency,
                bandwidthLimitKbps,
                autoRestartAfterUpdate,
                sourceOverride,
                disableWebBackground,
                dismissSetupWizard,
                optionalGroupSelections,
                Map.of(),
                Map.of()
        );
    }

    public UserPreferences(
            String preferredMirrorId,
            Integer maxConcurrency,
            long bandwidthLimitKbps,
            boolean autoRestartAfterUpdate,
            SourceOverrideConfig sourceOverride,
            boolean disableWebBackground,
            boolean dismissSetupWizard
    ) {
        this(
                preferredMirrorId,
                maxConcurrency,
                bandwidthLimitKbps,
                autoRestartAfterUpdate,
                sourceOverride,
                disableWebBackground,
                dismissSetupWizard,
                Map.of(),
                Map.of(),
                Map.of()
        );
    }

    public UserPreferences(
            String preferredMirrorId,
            Integer maxConcurrency,
            long bandwidthLimitKbps,
            boolean autoRestartAfterUpdate,
            SourceOverrideConfig sourceOverride,
            boolean disableWebBackground
    ) {
        this(
                preferredMirrorId,
                maxConcurrency,
                bandwidthLimitKbps,
                autoRestartAfterUpdate,
                sourceOverride,
                disableWebBackground,
                DEFAULT_DISMISS_SETUP_WIZARD,
                Map.of(),
                Map.of(),
                Map.of()
        );
    }

    public UserPreferences(
            String preferredMirrorId,
            Integer maxConcurrency,
            long bandwidthLimitKbps,
            boolean autoRestartAfterUpdate,
            SourceOverrideConfig sourceOverride
    ) {
        this(
                preferredMirrorId,
                maxConcurrency,
                bandwidthLimitKbps,
                autoRestartAfterUpdate,
                sourceOverride,
                DEFAULT_DISABLE_WEB_BACKGROUND,
                DEFAULT_DISMISS_SETUP_WIZARD,
                Map.of(),
                Map.of(),
                Map.of()
        );
    }

    public UserPreferences {
        preferredMirrorId = (preferredMirrorId == null || preferredMirrorId.isBlank()) ? "" : preferredMirrorId.trim();
        if (maxConcurrency != null) {
            maxConcurrency = Math.max(UpdaterConfig.MIN_CONCURRENCY, Math.min(UpdaterConfig.MAX_CONCURRENCY, maxConcurrency));
        }
        if (bandwidthLimitKbps < 0L) {
            bandwidthLimitKbps = 0L;
        }
        sourceOverride = Objects.requireNonNullElse(sourceOverride, SourceOverrideConfig.DISABLED);
        if (optionalGroupSelections == null || optionalGroupSelections.isEmpty()) {
            optionalGroupSelections = Map.of();
        } else {
            Map<String, Boolean> copy = new LinkedHashMap<>();
            for (Map.Entry<String, Boolean> entry : optionalGroupSelections.entrySet()) {
                if (entry.getKey() != null && !entry.getKey().isBlank() && entry.getValue() != null) {
                    copy.put(entry.getKey().trim(), entry.getValue());
                }
            }
            optionalGroupSelections = Collections.unmodifiableMap(copy);
        }
        if (optionalItemSelections == null || optionalItemSelections.isEmpty()) {
            optionalItemSelections = Map.of();
        } else {
            Map<String, Boolean> copy = new LinkedHashMap<>();
            for (Map.Entry<String, Boolean> entry : optionalItemSelections.entrySet()) {
                if (entry.getKey() != null && !entry.getKey().isBlank() && entry.getValue() != null) {
                    copy.put(entry.getKey().trim(), entry.getValue());
                }
            }
            optionalItemSelections = Collections.unmodifiableMap(copy);
        }
        if (trustedSources == null || trustedSources.isEmpty()) {
            trustedSources = Map.of();
        } else {
            Map<String, TrustedSourceRecord> copy = new LinkedHashMap<>();
            for (Map.Entry<String, TrustedSourceRecord> entry : trustedSources.entrySet()) {
                if (entry.getKey() != null && !entry.getKey().isBlank() && entry.getValue() != null) {
                    copy.put(entry.getKey().trim(), entry.getValue());
                }
            }
            trustedSources = Collections.unmodifiableMap(copy);
        }
    }

    public static UserPreferences defaults() {
        return new UserPreferences(
                "",
                null,
                DEFAULT_BANDWIDTH_LIMIT_KBPS,
                DEFAULT_AUTO_RESTART,
                SourceOverrideConfig.DISABLED,
                DEFAULT_DISABLE_WEB_BACKGROUND,
                DEFAULT_DISMISS_SETUP_WIZARD,
                Map.of(),
                Map.of(),
                Map.of()
        );
    }

    public int effectiveConcurrency(int bundledDefault) {
        int base = maxConcurrency != null ? maxConcurrency : bundledDefault;
        return Math.max(UpdaterConfig.MIN_CONCURRENCY, Math.min(UpdaterConfig.MAX_CONCURRENCY, base));
    }

    public UserPreferences withDownloadSettings(
            String nextMirrorId,
            int nextConcurrency,
            long nextBandwidthLimitKbps,
            boolean nextAutoRestart
    ) {
        return new UserPreferences(
                nextMirrorId,
                nextConcurrency,
                nextBandwidthLimitKbps,
                nextAutoRestart,
                sourceOverride,
                disableWebBackground,
                dismissSetupWizard,
                optionalGroupSelections,
                optionalItemSelections,
                trustedSources
        );
    }

    public UserPreferences withDownloadSettings(
            String nextMirrorId,
            int nextConcurrency,
            long nextBandwidthLimitKbps,
            boolean nextAutoRestart,
            boolean nextDisableWebBackground
    ) {
        return new UserPreferences(
                nextMirrorId,
                nextConcurrency,
                nextBandwidthLimitKbps,
                nextAutoRestart,
                sourceOverride,
                nextDisableWebBackground,
                dismissSetupWizard,
                optionalGroupSelections,
                optionalItemSelections,
                trustedSources
        );
    }

    public UserPreferences withDisableWebBackground(boolean nextDisableWebBackground) {
        return new UserPreferences(
                preferredMirrorId,
                maxConcurrency,
                bandwidthLimitKbps,
                autoRestartAfterUpdate,
                sourceOverride,
                nextDisableWebBackground,
                dismissSetupWizard,
                optionalGroupSelections,
                optionalItemSelections,
                trustedSources
        );
    }

    public UserPreferences withSourceOverride(SourceOverrideConfig nextOverride) {
        return new UserPreferences(
                preferredMirrorId,
                maxConcurrency,
                bandwidthLimitKbps,
                autoRestartAfterUpdate,
                nextOverride,
                disableWebBackground,
                dismissSetupWizard,
                optionalGroupSelections,
                optionalItemSelections,
                trustedSources
        );
    }

    public UserPreferences withDismissSetupWizard(boolean nextDismissSetupWizard) {
        return new UserPreferences(
                preferredMirrorId,
                maxConcurrency,
                bandwidthLimitKbps,
                autoRestartAfterUpdate,
                sourceOverride,
                disableWebBackground,
                nextDismissSetupWizard,
                optionalGroupSelections,
                optionalItemSelections,
                trustedSources
        );
    }

    public UserPreferences withOptionalGroupSelections(Map<String, Boolean> nextSelections) {
        return new UserPreferences(
                preferredMirrorId,
                maxConcurrency,
                bandwidthLimitKbps,
                autoRestartAfterUpdate,
                sourceOverride,
                disableWebBackground,
                dismissSetupWizard,
                nextSelections,
                optionalItemSelections,
                trustedSources
        );
    }

    public UserPreferences withOptionalItemSelections(Map<String, Boolean> nextItemSelections) {
        return new UserPreferences(
                preferredMirrorId,
                maxConcurrency,
                bandwidthLimitKbps,
                autoRestartAfterUpdate,
                sourceOverride,
                disableWebBackground,
                dismissSetupWizard,
                optionalGroupSelections,
                nextItemSelections,
                trustedSources
        );
    }

    public UserPreferences withTrustedSources(Map<String, TrustedSourceRecord> nextTrustedSources) {
        return new UserPreferences(
                preferredMirrorId,
                maxConcurrency,
                bandwidthLimitKbps,
                autoRestartAfterUpdate,
                sourceOverride,
                disableWebBackground,
                dismissSetupWizard,
                optionalGroupSelections,
                optionalItemSelections,
                nextTrustedSources
        );
    }

    public UserPreferences withTrustedSource(String sourceId, TrustedSourceRecord record) {
        Objects.requireNonNull(sourceId, "sourceId");
        Objects.requireNonNull(record, "record");
        Map<String, TrustedSourceRecord> merged = new LinkedHashMap<>(trustedSources);
        merged.put(sourceId.trim(), record);
        return withTrustedSources(merged);
    }
}
