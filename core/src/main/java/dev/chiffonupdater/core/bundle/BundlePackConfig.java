package dev.chiffonupdater.core.bundle;

/**
 * Configuration parameters controlling {@link BundlePacker} sharding behavior.
 */
public record BundlePackConfig(
        boolean enabled,
        long maxSingleFileBytes,
        long targetShardBytes,
        int minFilesPerBundle,
        int maxEntriesPerBundle
) {
    public static final long ONE_MIB = 1024L * 1024L;
    public static final long DEFAULT_MAX_SINGLE_FILE_BYTES = 2L * ONE_MIB;
    public static final long DEFAULT_TARGET_SHARD_BYTES = 12L * ONE_MIB;
    public static final long MIN_USER_SHARD_BYTES = 4L * ONE_MIB;
    public static final long MAX_USER_SHARD_BYTES = 32L * ONE_MIB;
    public static final int DEFAULT_MIN_FILES_PER_BUNDLE = 2;
    public static final int DEFAULT_MAX_ENTRIES_PER_BUNDLE = 4096;

    public BundlePackConfig {
        if (maxSingleFileBytes <= 0L) {
            throw new IllegalArgumentException("maxSingleFileBytes must be positive, got " + maxSingleFileBytes);
        }
        if (targetShardBytes <= 0L) {
            throw new IllegalArgumentException("targetShardBytes must be positive, got " + targetShardBytes);
        }
        if (minFilesPerBundle < 2) {
            throw new IllegalArgumentException("minFilesPerBundle must be >= 2, got " + minFilesPerBundle);
        }
        if (maxEntriesPerBundle < minFilesPerBundle || maxEntriesPerBundle > BundleExtractor.DEFAULT_MAX_ENTRIES) {
            throw new IllegalArgumentException(
                    "maxEntriesPerBundle must be in [" + minFilesPerBundle + ", "
                            + BundleExtractor.DEFAULT_MAX_ENTRIES + "], got " + maxEntriesPerBundle);
        }
    }

    public static BundlePackConfig defaults() {
        return new BundlePackConfig(
                true,
                DEFAULT_MAX_SINGLE_FILE_BYTES,
                DEFAULT_TARGET_SHARD_BYTES,
                DEFAULT_MIN_FILES_PER_BUNDLE,
                DEFAULT_MAX_ENTRIES_PER_BUNDLE
        );
    }

    public static BundlePackConfig disabled() {
        return new BundlePackConfig(
                false,
                DEFAULT_MAX_SINGLE_FILE_BYTES,
                DEFAULT_TARGET_SHARD_BYTES,
                DEFAULT_MIN_FILES_PER_BUNDLE,
                DEFAULT_MAX_ENTRIES_PER_BUNDLE
        );
    }

    /**
     * Validates user-supplied CLI/server shard bounds ({@code 4 MiB .. 32 MiB}).
     */
    public static BundlePackConfig validatedUserConfig(
            boolean enabled,
            long maxSingleFileBytes,
            long targetShardBytes
    ) {
        if (targetShardBytes < MIN_USER_SHARD_BYTES || targetShardBytes > MAX_USER_SHARD_BYTES) {
            throw new IllegalArgumentException(
                    "Bundle shard target must be between 4 MiB and 32 MiB, got " + targetShardBytes + " bytes");
        }
        return new BundlePackConfig(
                enabled,
                maxSingleFileBytes,
                targetShardBytes,
                DEFAULT_MIN_FILES_PER_BUNDLE,
                DEFAULT_MAX_ENTRIES_PER_BUNDLE
        );
    }
}
