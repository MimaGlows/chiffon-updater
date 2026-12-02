package dev.chiffonupdater.core.download;

import java.util.ArrayList;
import java.util.Comparator;
import java.util.List;
import java.util.Objects;

/**
 * Interleaves large and small download requests (FR-9.12) so large archives/shaders start early across
 * concurrent workers alongside small files instead of creating a long single-threaded tail.
 */
public final class DownloadScheduler {
    public record ScheduledItem(int originalIndex, DownloadRequest request) {
    }

    private DownloadScheduler() {
    }

    /**
     * Orders requests by alternating largest and smallest items ({@code [L0, S0, L1, S1, ...]}),
     * preserving original indices so callers can reassemble results in deterministic input order.
     */
    public static List<ScheduledItem> interleave(List<DownloadRequest> requests) {
        Objects.requireNonNull(requests, "requests");
        int n = requests.size();
        if (n <= 2) {
            List<ScheduledItem> direct = new ArrayList<>(n);
            for (int i = 0; i < n; i++) {
                direct.add(new ScheduledItem(i, requests.get(i)));
            }
            return List.copyOf(direct);
        }

        List<ScheduledItem> indexed = new ArrayList<>(n);
        for (int i = 0; i < n; i++) {
            indexed.add(new ScheduledItem(i, requests.get(i)));
        }

        // Sort descending by expected size (unknown sizes -1 placed last), tie-break by original index
        indexed.sort(Comparator
                .comparingLong((ScheduledItem item) -> item.request().expectedSizeBytes()).reversed()
                .thenComparingInt(ScheduledItem::originalIndex));

        List<ScheduledItem> interleaved = new ArrayList<>(n);
        int left = 0;
        int right = n - 1;
        while (left <= right) {
            interleaved.add(indexed.get(left++));
            if (left <= right) {
                interleaved.add(indexed.get(right--));
            }
        }
        return List.copyOf(interleaved);
    }
}
