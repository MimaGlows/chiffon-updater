package dev.chiffonupdater.client.ui;

import java.util.LinkedHashMap;
import java.util.Map;

/**
 * Pure-Java coordinator for folder/item optional content selection diffs and Launcher-managed bypass rules
 * (UX-OPT-001), shared across client UI implementations.
 */
public final class OptionalContentCoordinator {
    private OptionalContentCoordinator() {
    }

    /**
     * Computes whether in-game immediate sync is allowed from the Optional Content screen.
     * Under Launcher bypass mode ({@code -Dchiffon.managedByLauncher=true}), in-game sync is strictly disabled
     * while preferences can still be viewed/saved.
     */
    public static boolean canTriggerInGameSync(boolean managedByLauncher, boolean hasUnsavedOrDirtyChanges) {
        return !managedByLauncher && hasUnsavedOrDirtyChanges;
    }

    /**
     * Returns {@code true} if the working selection map differs from the persisted baseline map.
     */
    public static boolean hasSelectionChanges(Map<String, Boolean> baseline, Map<String, Boolean> current) {
        Map<String, Boolean> base = baseline == null ? Map.of() : baseline;
        Map<String, Boolean> cur = current == null ? Map.of() : current;
        if (base.size() != cur.size()) {
            return true;
        }
        for (Map.Entry<String, Boolean> entry : cur.entrySet()) {
            if (!Boolean.valueOf(Boolean.TRUE.equals(base.get(entry.getKey())))
                    .equals(Boolean.valueOf(Boolean.TRUE.equals(entry.getValue())))) {
                return true;
            }
        }
        return false;
    }

    /**
     * Produces a defensive copy of boolean toggle selections.
     */
    public static Map<String, Boolean> copySelections(Map<String, Boolean> source) {
        Map<String, Boolean> out = new LinkedHashMap<>();
        if (source != null) {
            for (Map.Entry<String, Boolean> entry : source.entrySet()) {
                if (entry.getKey() != null && !entry.getKey().isBlank()) {
                    out.put(entry.getKey(), Boolean.TRUE.equals(entry.getValue()));
                }
            }
        }
        return out;
    }
}
