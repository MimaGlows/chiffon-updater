package dev.chiffonupdater.core.options;

import java.util.Collections;
import java.util.LinkedHashSet;
import java.util.Objects;
import java.util.Set;

/**
 * Persisted optional content group selection stored in {@code <instance>/.chiffon-options.json} (§4.4, §12.4, A13).
 * Defaults to empty (all optional groups unchecked).
 */
public record OptionalGroupSelection(
        int schemaVersion,
        Set<String> enabledGroups
) {
    public static final int CURRENT_SCHEMA_VERSION = 1;
    public static final OptionalGroupSelection EMPTY = new OptionalGroupSelection(CURRENT_SCHEMA_VERSION, Set.of());

    public OptionalGroupSelection {
        if (schemaVersion != CURRENT_SCHEMA_VERSION) {
            throw new IllegalArgumentException("Unsupported options schema_version: " + schemaVersion);
        }
        Objects.requireNonNull(enabledGroups, "enabledGroups");
        Set<String> copy = new LinkedHashSet<>();
        for (String id : enabledGroups) {
            if (id != null && !id.isBlank()) {
                copy.add(id.trim());
            }
        }
        enabledGroups = Collections.unmodifiableSet(copy);
    }

    public static OptionalGroupSelection of(Set<String> enabledGroups) {
        return new OptionalGroupSelection(CURRENT_SCHEMA_VERSION, enabledGroups);
    }

    public boolean isEnabled(String groupId) {
        return groupId != null && enabledGroups.contains(groupId);
    }
}
