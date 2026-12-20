package dev.chiffonupdater.core.bundle;

import dev.chiffonupdater.core.crypto.HashAlgorithm;
import dev.chiffonupdater.core.tx.PlannedOperation;

import java.text.Normalizer;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Objects;
import java.util.Set;

/**
 * Client-side bundle benefit planner: selects which signed {@link BundleSpec} archives should be
 * downloaded instead of individual files, ensuring single missing/changed files still use direct
 * single-file downloads without wasting bandwidth.
 */
public final class BundleSelectionPlanner {
    public static final int DEFAULT_MIN_MATCHED_FILES = 2;
    public static final double DEFAULT_MIN_MATCHED_RATIO = 0.35d;
    public static final long DEFAULT_MAX_WASTE_PER_MATCHED_FILE_BYTES = 128L * 1024L;

    public record SelectionPolicy(
            int minMatchedFiles,
            double minMatchedRatio,
            long maxWastePerMatchedFileBytes
    ) {
        public static final SelectionPolicy DEFAULT = new SelectionPolicy(
                DEFAULT_MIN_MATCHED_FILES,
                DEFAULT_MIN_MATCHED_RATIO,
                DEFAULT_MAX_WASTE_PER_MATCHED_FILE_BYTES
        );

        public SelectionPolicy {
            if (minMatchedFiles < 2) {
                throw new IllegalArgumentException("minMatchedFiles must be >= 2");
            }
            if (minMatchedRatio < 0.0d || minMatchedRatio > 1.0d) {
                throw new IllegalArgumentException("minMatchedRatio must be in [0.0, 1.0]");
            }
            if (maxWastePerMatchedFileBytes < 0L) {
                throw new IllegalArgumentException("maxWastePerMatchedFileBytes must not be negative");
            }
        }
    }

    public record SelectedBundle(
            BundleSpec bundle,
            List<PlannedOperation> matchedOperations
    ) {
        public SelectedBundle {
            Objects.requireNonNull(bundle, "bundle");
            matchedOperations = List.copyOf(Objects.requireNonNull(matchedOperations, "matchedOperations"));
        }
    }

    public record BundleDownloadPlan(
            List<SelectedBundle> selectedBundles,
            List<PlannedOperation> individualOperations
    ) {
        public BundleDownloadPlan {
            selectedBundles = List.copyOf(Objects.requireNonNull(selectedBundles, "selectedBundles"));
            individualOperations = List.copyOf(Objects.requireNonNull(individualOperations, "individualOperations"));
        }

        public boolean usesAnyBundle() {
            return !selectedBundles.isEmpty();
        }
    }

    private BundleSelectionPlanner() {
    }

    public static BundleDownloadPlan plan(
            List<PlannedOperation> directDownloads,
            List<BundleSpec> availableBundles
    ) {
        return plan(directDownloads, availableBundles, SelectionPolicy.DEFAULT);
    }

    /**
     * Partitions {@code directDownloads} into {@link SelectedBundle} downloads and remaining
     * {@code individualOperations}.
     *
     * <p>A bundle is selected only when at least {@code policy.minMatchedFiles()} (default 2)
     * needed operations match its entries with identical SHA-256 digests AND the bundle transfer
     * has net benefit (either smaller than or equal to matched individual bytes, covers at least
     * {@code minMatchedRatio} of the bundle entries, or wastes at most {@code maxWastePerMatchedFileBytes}
     * per matched file).
     */
    public static BundleDownloadPlan plan(
            List<PlannedOperation> directDownloads,
            List<BundleSpec> availableBundles,
            SelectionPolicy policy
    ) {
        Objects.requireNonNull(directDownloads, "directDownloads");
        SelectionPolicy effPolicy = policy != null ? policy : SelectionPolicy.DEFAULT;
        if (directDownloads.isEmpty() || availableBundles == null || availableBundles.isEmpty()) {
            return new BundleDownloadPlan(List.of(), directDownloads);
        }

        Map<String, PlannedOperation> pendingByLowerPath = new LinkedHashMap<>();
        for (PlannedOperation op : directDownloads) {
            if (op.packFileSpec() != null && !op.packFileSpec().extractZip()) {
                String key = Normalizer.normalize(op.targetRelativePath(), Normalizer.Form.NFC).toLowerCase(Locale.ROOT);
                PlannedOperation prev = pendingByLowerPath.putIfAbsent(key, op);
                if (prev != null) {
                    throw new IllegalArgumentException(
                            "Conflicting direct download targets map to the same disk path: '"
                                    + prev.targetRelativePath() + "' and '" + op.targetRelativePath() + "'");
                }
            }
        }

        List<SelectedBundle> selected = new ArrayList<>();
        Set<String> coveredLowerPaths = new LinkedHashSet<>();

        for (BundleSpec bundle : availableBundles) {
            List<PlannedOperation> matched = new ArrayList<>();
            long matchedIndividualBytes = 0L;

            for (BundleSpec.Entry entry : bundle.entries()) {
                String lower = entry.path().toLowerCase(Locale.ROOT);
                if (coveredLowerPaths.contains(lower)) {
                    continue;
                }
                PlannedOperation op = pendingByLowerPath.get(lower);
                if (op == null) {
                    continue;
                }
                // Verify hash compatibility: bundle entries are SHA-256; if op uses SHA-256 it must match exactly
                if (op.hashAlgorithm() == HashAlgorithm.SHA256
                        && !entry.sha256().equalsIgnoreCase(op.expectedHash())) {
                    continue;
                }
                matched.add(op);
                long opSize = op.packFileSpec().sizeBytes() >= 0L ? op.packFileSpec().sizeBytes() : entry.sizeBytes();
                matchedIndividualBytes += Math.max(0L, opSize);
            }

            if (!isWorthDownloading(bundle, matched.size(), matchedIndividualBytes, effPolicy)) {
                continue;
            }

            selected.add(new SelectedBundle(bundle, matched));
            for (PlannedOperation m : matched) {
                coveredLowerPaths.add(m.targetRelativePath().toLowerCase(Locale.ROOT));
            }
        }

        List<PlannedOperation> remaining = new ArrayList<>();
        for (PlannedOperation op : directDownloads) {
            if (!coveredLowerPaths.contains(op.targetRelativePath().toLowerCase(Locale.ROOT))) {
                remaining.add(op);
            }
        }

        return new BundleDownloadPlan(selected, remaining);
    }

    private static boolean isWorthDownloading(
            BundleSpec bundle,
            int matchedCount,
            long matchedIndividualBytes,
            SelectionPolicy policy
    ) {
        if (matchedCount < policy.minMatchedFiles()) {
            return false;
        }
        if (bundle.sizeBytes() <= matchedIndividualBytes) {
            return true;
        }
        double ratio = (double) matchedCount / (double) Math.max(1, bundle.entries().size());
        if (ratio >= policy.minMatchedRatio()) {
            return true;
        }
        long wastedBytes = bundle.sizeBytes() - matchedIndividualBytes;
        return wastedBytes <= (long) matchedCount * policy.maxWastePerMatchedFileBytes();
    }
}
