package dev.chiffonupdater.core.options;

import dev.chiffonupdater.core.manifest.OptionalGroupSpec;
import dev.chiffonupdater.core.packwiz.PackFileSpec;

import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.Collections;
import java.util.Deque;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Set;

/**
 * Resolves {@code optional_groups[]} dependencies ({@code requires}), mutual exclusions ({@code conflicts}),
 * file filtering, and group size summaries (§4.4, §12.4, A13).
 */
public final class OptionalGroupResolver {
    public record SelectionChange(
            Set<String> enabledGroups,
            Set<String> autoEnabledDependencies,
            Set<String> autoDisabledConflicts,
            Set<String> autoDisabledDependents
    ) {
        public SelectionChange {
            enabledGroups = Collections.unmodifiableSet(new LinkedHashSet<>(enabledGroups));
            autoEnabledDependencies = Collections.unmodifiableSet(new LinkedHashSet<>(autoEnabledDependencies));
            autoDisabledConflicts = Collections.unmodifiableSet(new LinkedHashSet<>(autoDisabledConflicts));
            autoDisabledDependents = Collections.unmodifiableSet(new LinkedHashSet<>(autoDisabledDependents));
        }
    }

    public record GroupSummary(
            OptionalGroupSpec spec,
            int fileCount,
            long knownTotalBytes
    ) {
    }

    private OptionalGroupResolver() {
    }

    /**
     * Enables {@code groupId} along with all transitive {@code requires} dependencies, while automatically
     * disabling any group that conflicts with {@code groupId} or its newly required dependencies (and any
     * dependents of disabled groups).
     */
    public static SelectionChange enableGroup(
            String groupId,
            Set<String> currentEnabled,
            List<OptionalGroupSpec> specs
    ) {
        Objects.requireNonNull(groupId, "groupId");
        Map<String, OptionalGroupSpec> byId = indexById(specs);
        if (!byId.containsKey(groupId)) {
            throw new IllegalArgumentException("Unknown optional group: " + groupId);
        }

        // Collect transitive closure of requires starting at groupId
        Set<String> closure = collectTransitiveRequires(groupId, byId);

        // Reject self-conflicting dependency closure
        for (String a : closure) {
            OptionalGroupSpec specA = byId.get(a);
            for (String b : closure) {
                if (!a.equals(b) && conflictsBetween(specA, byId.get(b))) {
                    throw new IllegalStateException("Optional group '" + groupId
                            + "' has contradictory requires/conflicts between '" + a + "' and '" + b + "'");
                }
            }
        }

        Set<String> next = new LinkedHashSet<>();
        for (String id : currentEnabled) {
            if (byId.containsKey(id)) {
                next.add(id);
            }
        }

        Set<String> autoEnabled = new LinkedHashSet<>();
        for (String req : closure) {
            if (next.add(req) && !req.equals(groupId)) {
                autoEnabled.add(req);
            }
        }

        // Remove any currently enabled group that conflicts with anything in closure
        Set<String> autoDisabledConflicts = new LinkedHashSet<>();
        for (String existing : new ArrayList<>(next)) {
            if (closure.contains(existing)) {
                continue;
            }
            OptionalGroupSpec existingSpec = byId.get(existing);
            for (String requiredId : closure) {
                if (conflictsBetween(existingSpec, byId.get(requiredId))) {
                    next.remove(existing);
                    autoDisabledConflicts.add(existing);
                    break;
                }
            }
        }

        // Cascade-disable any remaining group whose dependency was disabled
        Set<String> autoDisabledDependents = removeBrokenDependents(next, byId);

        return new SelectionChange(next, autoEnabled, autoDisabledConflicts, autoDisabledDependents);
    }

    /**
     * Disables {@code groupId} and cascade-disables any currently enabled group that transitively requires it.
     */
    public static SelectionChange disableGroup(
            String groupId,
            Set<String> currentEnabled,
            List<OptionalGroupSpec> specs
    ) {
        Objects.requireNonNull(groupId, "groupId");
        Map<String, OptionalGroupSpec> byId = indexById(specs);
        Set<String> next = new LinkedHashSet<>();
        for (String id : currentEnabled) {
            if (byId.containsKey(id)) {
                next.add(id);
            }
        }
        next.remove(groupId);
        Set<String> autoDisabledDependents = removeBrokenDependents(next, byId);
        return new SelectionChange(next, Set.of(), Set.of(), autoDisabledDependents);
    }

    /**
     * Sanitizes a persisted selection against the current manifest's {@code optional_groups[]}:
     * drops unknown IDs, fills transitive {@code requires}, and resolves conflicts deterministically.
     */
    public static Set<String> normalizeSelection(Set<String> rawSelected, List<OptionalGroupSpec> specs) {
        if (rawSelected == null || rawSelected.isEmpty() || specs == null || specs.isEmpty()) {
            return Set.of();
        }
        Map<String, OptionalGroupSpec> byId = indexById(specs);
        Set<String> resolved = new LinkedHashSet<>();
        for (String id : rawSelected) {
            if (!byId.containsKey(id)) {
                continue;
            }
            if (resolved.contains(id)) {
                continue;
            }
            Set<String> closure = collectTransitiveRequires(id, byId);
            boolean hasConflictWithAlreadyAccepted = false;
            for (String c : closure) {
                OptionalGroupSpec cSpec = byId.get(c);
                for (String existing : resolved) {
                    if (conflictsBetween(cSpec, byId.get(existing))) {
                        hasConflictWithAlreadyAccepted = true;
                        break;
                    }
                }
                if (hasConflictWithAlreadyAccepted) {
                    break;
                }
            }
            if (!hasConflictWithAlreadyAccepted) {
                resolved.addAll(closure);
            }
        }
        return Collections.unmodifiableSet(resolved);
    }

    /**
     * Returns optional groups declared in {@code specs} for which the player has not yet recorded an
     * explicit decision in {@code userSelections} ({@code config/chiffon-updater-user.json}).
     */
    public static List<OptionalGroupSpec> findUndecidedGroups(
            List<OptionalGroupSpec> specs,
            Map<String, Boolean> userSelections
    ) {
        if (specs == null || specs.isEmpty()) {
            return List.of();
        }
        Map<String, Boolean> map = userSelections != null ? userSelections : Map.of();
        List<OptionalGroupSpec> undecided = new ArrayList<>();
        for (OptionalGroupSpec spec : specs) {
            if (!map.containsKey(spec.id())) {
                undecided.add(spec);
            }
        }
        return List.copyOf(undecided);
    }

    public static boolean hasUndecidedGroups(
            List<OptionalGroupSpec> specs,
            Map<String, Boolean> userSelections
    ) {
        return !findUndecidedGroups(specs, userSelections).isEmpty();
    }

    /**
     * Computes initial UI checkbox states: preserves explicit player decisions from {@code userSelections}
     * and pre-populates newly declared groups using {@link OptionalGroupSpec#defaultEnabled()}.
     */
    public static Map<String, Boolean> resolveInitialSelections(
            List<OptionalGroupSpec> specs,
            Map<String, Boolean> userSelections
    ) {
        if (specs == null || specs.isEmpty()) {
            return Map.of();
        }
        Map<String, Boolean> existing = userSelections != null ? userSelections : Map.of();
        Map<String, Boolean> initial = new LinkedHashMap<>();
        for (OptionalGroupSpec spec : specs) {
            Boolean decided = existing.get(spec.id());
            initial.put(spec.id(), decided != null ? decided : spec.defaultEnabled());
        }
        return Collections.unmodifiableMap(initial);
    }

    /**
     * Resolves the effective set of enabled optional group IDs using priority:
     * <ol>
     *   <li>Explicit entry in {@code userSelections} ({@code config/chiffon-updater-user.json})</li>
     *   <li>Legacy {@code .chiffon-options.json} (if present on disk, for backward compatibility)</li>
     *   <li>Group's {@link OptionalGroupSpec#defaultEnabled()}</li>
     * </ol>
     * Then normalizes transitive {@code requires} and {@code conflicts}.
     */
    public static Set<String> resolveEnabledGroupIds(
            List<OptionalGroupSpec> specs,
            Map<String, Boolean> userSelections,
            java.util.Optional<OptionalGroupSelection> legacyOptions
    ) {
        if (specs == null || specs.isEmpty()) {
            return Set.of();
        }
        Map<String, Boolean> userMap = userSelections != null ? userSelections : Map.of();
        Set<String> rawEnabled = new LinkedHashSet<>();
        for (OptionalGroupSpec spec : specs) {
            boolean enabled;
            if (userMap.containsKey(spec.id())) {
                enabled = Boolean.TRUE.equals(userMap.get(spec.id()));
            } else if (legacyOptions != null && legacyOptions.isPresent()) {
                enabled = legacyOptions.get().isEnabled(spec.id());
            } else {
                enabled = spec.defaultEnabled();
            }
            if (enabled) {
                rawEnabled.add(spec.id());
            }
        }
        return normalizeSelection(rawEnabled, specs);
    }

    /**
     * Filters {@code allFiles} so that required files (belonging to no optional group) are always kept,
     * and optional files are kept ONLY if their owning optional group is enabled.
     * Supports both Stage 11 explicit {@code file.group()} tags and legacy {@code pathPrefixes} rules.
     * Unchecked optional group files are excluded, allowing {@code SyncPlanner} to safely remove them (A13).
     */
    public static List<PackFileSpec> filterDesiredFiles(
            List<PackFileSpec> allFiles,
            List<OptionalGroupSpec> specs,
            Set<String> enabledGroupIds
    ) {
        Objects.requireNonNull(allFiles, "allFiles");
        if (specs == null || specs.isEmpty()) {
            return List.copyOf(allFiles);
        }
        Map<String, OptionalGroupSpec> byId = indexById(specs);
        Set<String> effectiveEnabled = normalizeSelection(enabledGroupIds, specs);
        List<PackFileSpec> result = new ArrayList<>(allFiles.size());
        for (PackFileSpec file : allFiles) {
            if (file.group() != null && !file.group().isBlank()) {
                // Stage 11 explicit index-client.toml group="<id>" tagging
                if (byId.containsKey(file.group())) {
                    if (effectiveEnabled.contains(file.group())) {
                        result.add(file);
                    }
                } else {
                    // Unknown group tag falls back to required for safety
                    result.add(file);
                }
                continue;
            }
            List<OptionalGroupSpec> owningGroups = matchingGroups(file.relativePath(), specs);
            if (owningGroups.isEmpty()) {
                result.add(file);
                continue;
            }
            boolean enabled = false;
            for (OptionalGroupSpec g : owningGroups) {
                if (effectiveEnabled.contains(g.id())) {
                    enabled = true;
                    break;
                }
            }
            if (enabled) {
                result.add(file);
            }
        }
        return List.copyOf(result);
    }

    /**
     * Computes file counts and known total bytes per declared optional group for the UI.
     * Uses manifest-declared {@code file_count}/{@code total_bytes} when available, or aggregates from
     * explicit {@code group} tags and legacy {@code pathPrefixes}.
     */
    public static List<GroupSummary> summarizeGroups(
            List<PackFileSpec> allFiles,
            List<OptionalGroupSpec> specs
    ) {
        if (specs == null || specs.isEmpty()) {
            return List.of();
        }
        List<GroupSummary> summaries = new ArrayList<>(specs.size());
        for (OptionalGroupSpec spec : specs) {
            if (spec.fileCount() >= 0 && spec.totalBytes() >= 0L) {
                summaries.add(new GroupSummary(spec, spec.fileCount(), spec.totalBytes()));
                continue;
            }
            int count = 0;
            long bytes = 0L;
            boolean hasAnySize = false;
            for (PackFileSpec file : allFiles) {
                boolean matched = (file.group() != null && spec.id().equals(file.group()))
                        || (file.group() == null && matchesAnyPrefix(file.relativePath(), spec.pathPrefixes()));
                if (matched) {
                    count++;
                    if (file.sizeBytes() >= 0) {
                        bytes += file.sizeBytes();
                        hasAnySize = true;
                    }
                }
            }
            summaries.add(new GroupSummary(spec, count, hasAnySize ? bytes : -1L));
        }
        return List.copyOf(summaries);
    }

    public static boolean matchesAnyPrefix(String relativePath, List<String> pathPrefixes) {
        String normalizedPath = normalizeRelPath(relativePath);
        for (String rawPrefix : pathPrefixes) {
            String prefix = normalizeRelPath(rawPrefix);
            if (prefix.isEmpty()) {
                continue;
            }
            if (prefix.endsWith("/")) {
                if (normalizedPath.startsWith(prefix)) {
                    return true;
                }
            } else {
                if (normalizedPath.equals(prefix) || normalizedPath.startsWith(prefix + "/")) {
                    return true;
                }
            }
        }
        return false;
    }

    private static List<OptionalGroupSpec> matchingGroups(String relativePath, List<OptionalGroupSpec> specs) {
        List<OptionalGroupSpec> matches = new ArrayList<>();
        for (OptionalGroupSpec spec : specs) {
            if (matchesAnyPrefix(relativePath, spec.pathPrefixes())) {
                matches.add(spec);
            }
        }
        return matches;
    }

    private static Map<String, OptionalGroupSpec> indexById(List<OptionalGroupSpec> specs) {
        Map<String, OptionalGroupSpec> map = new LinkedHashMap<>();
        if (specs != null) {
            for (OptionalGroupSpec s : specs) {
                map.put(s.id(), s);
            }
        }
        return map;
    }

    private static Set<String> collectTransitiveRequires(String rootId, Map<String, OptionalGroupSpec> byId) {
        Set<String> visited = new LinkedHashSet<>();
        Deque<String> queue = new ArrayDeque<>();
        queue.add(rootId);
        while (!queue.isEmpty()) {
            String id = queue.poll();
            if (!visited.add(id)) {
                continue;
            }
            OptionalGroupSpec spec = byId.get(id);
            if (spec == null) {
                continue;
            }
            for (String req : spec.requires()) {
                if (byId.containsKey(req) && !visited.contains(req)) {
                    queue.add(req);
                }
            }
        }
        return visited;
    }

    private static Set<String> removeBrokenDependents(Set<String> enabled, Map<String, OptionalGroupSpec> byId) {
        Set<String> removed = new LinkedHashSet<>();
        boolean changed;
        do {
            changed = false;
            for (String id : new ArrayList<>(enabled)) {
                OptionalGroupSpec spec = byId.get(id);
                if (spec == null) {
                    continue;
                }
                for (String req : spec.requires()) {
                    if (byId.containsKey(req) && !enabled.contains(req)) {
                        enabled.remove(id);
                        removed.add(id);
                        changed = true;
                        break;
                    }
                }
            }
        } while (changed);
        return removed;
    }

    private static boolean conflictsBetween(OptionalGroupSpec a, OptionalGroupSpec b) {
        if (a == null || b == null) {
            return false;
        }
        return a.conflicts().contains(b.id()) || b.conflicts().contains(a.id());
    }

    private static String normalizeRelPath(String raw) {
        String s = raw.replace('\\', '/').trim();
        while (s.startsWith("/")) {
            s = s.substring(1);
        }
        return s;
    }
}
