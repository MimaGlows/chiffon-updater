package dev.chiffonupdater.core.options;

import dev.chiffonupdater.core.manifest.OptionalArchiveFormat;
import dev.chiffonupdater.core.manifest.OptionalCategory;
import dev.chiffonupdater.core.manifest.OptionalGroupSpec;
import dev.chiffonupdater.core.manifest.OptionalItemSpec;
import dev.chiffonupdater.core.packwiz.PackFileSpec;

import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.Collections;
import java.util.Deque;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;
import java.util.Set;

/**
 * Item-level optional content resolver, lossless legacy migration engine, and compatibility rules evaluator
 * (v0.2.1 UX-OPT-001).
 */
public final class OptionalItemResolver {
    public record MigrationResult(
            Map<String, Boolean> mergedItemSelections,
            boolean migratedAny
    ) {
    }

    public record ItemSelectionChange(
            Set<String> enabledItemIds,
            Set<String> autoEnabledDependencies,
            Set<String> autoDisabledConflicts,
            Set<String> autoDisabledDependents,
            Set<String> skippedConflictItems
    ) {
        public ItemSelectionChange(
                Set<String> enabledItemIds,
                Set<String> autoEnabledDependencies,
                Set<String> autoDisabledConflicts,
                Set<String> autoDisabledDependents
        ) {
            this(enabledItemIds, autoEnabledDependencies, autoDisabledConflicts, autoDisabledDependents, Set.of());
        }

        public ItemSelectionChange {
            enabledItemIds = Collections.unmodifiableSet(new LinkedHashSet<>(Objects.requireNonNull(enabledItemIds)));
            autoEnabledDependencies = Collections.unmodifiableSet(new LinkedHashSet<>(Objects.requireNonNull(autoEnabledDependencies)));
            autoDisabledConflicts = Collections.unmodifiableSet(new LinkedHashSet<>(Objects.requireNonNull(autoDisabledConflicts)));
            autoDisabledDependents = Collections.unmodifiableSet(new LinkedHashSet<>(Objects.requireNonNull(autoDisabledDependents)));
            skippedConflictItems = Collections.unmodifiableSet(new LinkedHashSet<>(Objects.requireNonNull(skippedConflictItems)));
        }
    }

    private OptionalItemResolver() {
    }

    /**
     * Losslessly migrates legacy {@code optional_group_selections} (and optional {@code .chiffon-options.json})
     * into per-item {@code optional_item_selections}:
     * <ul>
     *   <li>Existing entries in {@code existingItemSelections} are always preserved untouched.</li>
     *   <li>For each item without an explicit item selection whose {@code legacyGroupId} has a legacy group
     *       decision: group enabled -> item enabled; group disabled -> item disabled.</li>
     * </ul>
     */
    public static MigrationResult migrateGroupSelectionsToItems(
            List<OptionalItemSpec> items,
            Map<String, Boolean> existingItemSelections,
            Map<String, Boolean> legacyGroupSelections,
            Optional<OptionalGroupSelection> legacyDotOptions
    ) {
        Map<String, Boolean> merged = new LinkedHashMap<>();
        if (existingItemSelections != null) {
            merged.putAll(existingItemSelections);
        }
        if (items == null || items.isEmpty()) {
            return new MigrationResult(Collections.unmodifiableMap(merged), false);
        }

        boolean migrated = false;
        Map<String, Boolean> groupMap = legacyGroupSelections != null ? legacyGroupSelections : Map.of();
        for (OptionalItemSpec item : items) {
            if (merged.containsKey(item.id())) {
                continue;
            }
            String lg = item.legacyGroupId();
            if (lg == null || lg.isBlank()) {
                continue;
            }
            if (groupMap.containsKey(lg)) {
                merged.put(item.id(), Boolean.TRUE.equals(groupMap.get(lg)));
                migrated = true;
            } else if (legacyDotOptions != null && legacyDotOptions.isPresent()) {
                merged.put(item.id(), legacyDotOptions.get().isEnabled(lg));
                migrated = true;
            }
        }
        return new MigrationResult(Collections.unmodifiableMap(merged), migrated);
    }

    /**
     * Synthesizes {@link OptionalItemSpec} entries from a legacy v0.2.0 release that declares only
     * {@code optional_groups[]} without {@code optional_items[]}, so the v0.2.1 client displays both
     * old and new releases in the unified folder UI.
     */
    public static List<OptionalItemSpec> synthesizeItemsFromLegacyRelease(
            List<OptionalGroupSpec> legacyGroups,
            List<PackFileSpec> allFiles
    ) {
        if (legacyGroups == null || legacyGroups.isEmpty() || allFiles == null || allFiles.isEmpty()) {
            return List.of();
        }
        Map<String, OptionalGroupSpec> byGroupId = new LinkedHashMap<>();
        for (OptionalGroupSpec g : legacyGroups) {
            byGroupId.put(g.id(), g);
        }
        List<OptionalItemSpec> result = new ArrayList<>();
        Set<String> seenIds = new LinkedHashSet<>();
        for (PackFileSpec file : allFiles) {
            OptionalGroupSpec owner = findOwningLegacyGroup(file, legacyGroups, byGroupId);
            if (owner == null) {
                continue;
            }
            String rel = file.relativePath();
            String id = "legacy:" + owner.id() + ":" + rel.toLowerCase(Locale.ROOT);
            if (!seenIds.add(id)) {
                continue;
            }
            OptionalCategory category = OptionalCategory.inferFromTargetPath(rel);
            int slash = rel.lastIndexOf('/');
            String filename = slash >= 0 ? rel.substring(slash + 1) : rel;
            String sha256 = file.hashFormat() == dev.chiffonupdater.core.crypto.HashAlgorithm.SHA256
                    ? file.expectedHash() : null;
            String sha512 = file.hashFormat() == dev.chiffonupdater.core.crypto.HashAlgorithm.SHA512
                    ? file.expectedHash() : null;
            result.add(new OptionalItemSpec(
                    id,
                    category,
                    filename,
                    filename,
                    rel,
                    file.sizeBytes(),
                    sha256,
                    sha512,
                    owner.defaultEnabled(),
                    owner.applyMode(),
                    OptionalArchiveFormat.RAW,
                    owner.id(),
                    null,
                    null,
                    owner.requires(),
                    owner.conflicts()
            ));
        }
        return List.copyOf(result);
    }

    /**
     * Returns newly discovered item IDs that have no explicit decision yet in {@code itemSelections}
     * (after legacy group migration has been applied).
     */
    public static Set<String> findNewlyDiscoveredItemIds(
            List<OptionalItemSpec> items,
            Map<String, Boolean> itemSelections,
            Map<String, Boolean> legacyGroupSelections,
            Optional<OptionalGroupSelection> legacyDotOptions
    ) {
        if (items == null || items.isEmpty()) {
            return Set.of();
        }
        MigrationResult migrated = migrateGroupSelectionsToItems(
                items,
                itemSelections,
                legacyGroupSelections,
                legacyDotOptions
        );
        Set<String> undecided = new LinkedHashSet<>();
        for (OptionalItemSpec item : items) {
            if (!migrated.mergedItemSelections().containsKey(item.id())) {
                undecided.add(item.id());
            }
        }
        return Collections.unmodifiableSet(undecided);
    }

    /**
     * Resolves initial per-item enabled flags before normalization:
     * explicit item selection > migrated legacy group selection > {@link OptionalItemSpec#defaultEnabled()}.
     */
    public static Map<String, Boolean> resolveInitialItemSelections(
            List<OptionalItemSpec> items,
            Map<String, Boolean> itemSelections,
            Map<String, Boolean> legacyGroupSelections,
            Optional<OptionalGroupSelection> legacyDotOptions
    ) {
        if (items == null || items.isEmpty()) {
            return Map.of();
        }
        MigrationResult migrated = migrateGroupSelectionsToItems(
                items,
                itemSelections,
                legacyGroupSelections,
                legacyDotOptions
        );
        Map<String, Boolean> resolved = new LinkedHashMap<>();
        for (OptionalItemSpec item : items) {
            Boolean decided = migrated.mergedItemSelections().get(item.id());
            resolved.put(item.id(), decided != null ? decided : item.defaultEnabled());
        }
        return Collections.unmodifiableMap(resolved);
    }

    /**
     * Resolves the normalized set of enabled optional item IDs, applying item-level AND legacy-group
     * {@code requires}/{@code conflicts} compatibility rules.
     */
    public static Set<String> resolveEnabledItemIds(
            List<OptionalItemSpec> items,
            List<OptionalGroupSpec> legacyGroups,
            Map<String, Boolean> itemSelections,
            Map<String, Boolean> legacyGroupSelections,
            Optional<OptionalGroupSelection> legacyDotOptions
    ) {
        if (items == null || items.isEmpty()) {
            return Set.of();
        }
        Map<String, Boolean> initial = resolveInitialItemSelections(
                items,
                itemSelections,
                legacyGroupSelections,
                legacyDotOptions
        );
        Set<String> rawSelected = new LinkedHashSet<>();
        for (OptionalItemSpec item : items) {
            if (Boolean.TRUE.equals(initial.get(item.id()))) {
                rawSelected.add(item.id());
            }
        }
        return normalizeEnabledItems(rawSelected, items, legacyGroups);
    }

    public static ItemSelectionChange enableItem(
            String itemId,
            Set<String> currentEnabled,
            List<OptionalItemSpec> items,
            List<OptionalGroupSpec> legacyGroups
    ) {
        Objects.requireNonNull(itemId, "itemId");
        Map<String, OptionalItemSpec> byId = indexItems(items);
        if (!byId.containsKey(itemId)) {
            throw new IllegalArgumentException("Unknown optional item: " + itemId);
        }
        RuleGraph graph = buildRuleGraph(items, legacyGroups);
        Set<String> working = new LinkedHashSet<>(currentEnabled == null ? Set.of() : currentEnabled);
        working.retainAll(byId.keySet());

        Set<String> closure = collectTransitiveRequires(itemId, graph);
        for (String a : closure) {
            for (String b : closure) {
                if (!a.equals(b) && graph.conflicts(a, b)) {
                    throw new IllegalStateException("Optional item '" + itemId
                            + "' has a self-conflicting dependency closure between '" + a + "' and '" + b + "'");
                }
            }
        }

        Set<String> autoEnabledDeps = new LinkedHashSet<>();
        for (String reqId : closure) {
            if (!reqId.equals(itemId) && !working.contains(reqId)) {
                autoEnabledDeps.add(reqId);
            }
        }
        working.addAll(closure);

        Set<String> autoDisabledConflicts = new LinkedHashSet<>();
        for (String existing : List.copyOf(working)) {
            if (closure.contains(existing)) {
                continue;
            }
            for (String added : closure) {
                if (graph.conflicts(added, existing)) {
                    working.remove(existing);
                    autoDisabledConflicts.add(existing);
                    break;
                }
            }
        }

        Set<String> autoDisabledDependents = cascadeDisableBrokenDependents(working, graph);
        autoDisabledDependents.removeAll(autoDisabledConflicts);
        return new ItemSelectionChange(working, autoEnabledDeps, autoDisabledConflicts, autoDisabledDependents);
    }

    public static ItemSelectionChange disableItem(
            String itemId,
            Set<String> currentEnabled,
            List<OptionalItemSpec> items,
            List<OptionalGroupSpec> legacyGroups
    ) {
        Objects.requireNonNull(itemId, "itemId");
        Map<String, OptionalItemSpec> byId = indexItems(items);
        RuleGraph graph = buildRuleGraph(items, legacyGroups);
        Set<String> working = new LinkedHashSet<>(currentEnabled == null ? Set.of() : currentEnabled);
        working.retainAll(byId.keySet());
        working.remove(itemId);
        Set<String> autoDisabledDependents = cascadeDisableBrokenDependents(working, graph);
        return new ItemSelectionChange(working, Set.of(), Set.of(), autoDisabledDependents);
    }

    /**
     * Applies folder-level [Select All / Deselect All] for a given {@link OptionalCategory}.
     *
     * <p>When {@code enable} is {@code true}, deterministically checks the rule graph before activating
     * each item so mutually conflicting items within the batch are NOT silently flip-flopped; any
     * skipped conflicting item IDs are explicitly reported in {@link ItemSelectionChange#skippedConflictItems()}.
     */
    public static ItemSelectionChange toggleCategory(
            OptionalCategory category,
            boolean enable,
            Set<String> currentEnabled,
            List<OptionalItemSpec> items,
            List<OptionalGroupSpec> legacyGroups
    ) {
        Objects.requireNonNull(category, "category");
        Set<String> working = new LinkedHashSet<>(currentEnabled == null ? Set.of() : currentEnabled);
        Set<String> autoEnabled = new LinkedHashSet<>();
        Set<String> autoDisabledConflicts = new LinkedHashSet<>();
        Set<String> autoDisabledDeps = new LinkedHashSet<>();
        Set<String> skippedConflicts = new LinkedHashSet<>();

        if (items != null) {
            RuleGraph graph = enable ? buildRuleGraph(items, legacyGroups) : null;
            Set<String> batchProtected = new LinkedHashSet<>();
            for (OptionalItemSpec item : items) {
                if (item.category() != category) {
                    continue;
                }
                if (enable) {
                    if (working.contains(item.id())) {
                        batchProtected.add(item.id());
                        continue;
                    }
                    // Pre-check whether enabling this item would conflict with an already-accepted item in this category
                    Set<String> closure = collectTransitiveRequires(item.id(), graph);
                    boolean conflictsWithBatch = false;
                    for (String a : closure) {
                        Set<String> confs = graph.conflictsByItem.getOrDefault(a, Set.of());
                        for (String b : closure) {
                            if (confs.contains(b)) {
                                conflictsWithBatch = true;
                                break;
                            }
                        }
                        if (conflictsWithBatch) {
                            break;
                        }
                        for (String acceptedInBatch : batchProtected) {
                            if (confs.contains(acceptedInBatch)) {
                                conflictsWithBatch = true;
                                break;
                            }
                        }
                        if (conflictsWithBatch) {
                            break;
                        }
                    }
                    if (conflictsWithBatch) {
                        skippedConflicts.add(item.id());
                        continue;
                    }
                    try {
                        ItemSelectionChange step = enableItem(item.id(), working, items, legacyGroups);
                        working = new LinkedHashSet<>(step.enabledItemIds());
                        batchProtected.add(item.id());
                        autoEnabled.addAll(step.autoEnabledDependencies());
                        autoDisabledConflicts.addAll(step.autoDisabledConflicts());
                        autoDisabledDeps.addAll(step.autoDisabledDependents());
                    } catch (IllegalStateException ex) {
                        skippedConflicts.add(item.id());
                    }
                } else {
                    if (working.contains(item.id())) {
                        ItemSelectionChange step = disableItem(item.id(), working, items, legacyGroups);
                        working = new LinkedHashSet<>(step.enabledItemIds());
                        autoDisabledDeps.addAll(step.autoDisabledDependents());
                    }
                }
            }
        }
        return new ItemSelectionChange(working, autoEnabled, autoDisabledConflicts, autoDisabledDeps, skippedConflicts);
    }

    public static Set<String> normalizeEnabledItems(
            Set<String> rawSelected,
            List<OptionalItemSpec> items,
            List<OptionalGroupSpec> legacyGroups
    ) {
        if (rawSelected == null || rawSelected.isEmpty() || items == null || items.isEmpty()) {
            return Set.of();
        }
        Map<String, OptionalItemSpec> byId = indexItems(items);
        RuleGraph graph = buildRuleGraph(items, legacyGroups);
        Set<String> accepted = new LinkedHashSet<>();
        for (String id : rawSelected) {
            if (!byId.containsKey(id)) {
                continue;
            }
            Set<String> closure = collectTransitiveRequires(id, graph);
            boolean conflict = false;
            for (String a : closure) {
                for (String b : closure) {
                    if (!a.equals(b) && graph.conflicts(a, b)) {
                        conflict = true;
                        break;
                    }
                }
                if (conflict) {
                    break;
                }
                for (String existing : accepted) {
                    if (!a.equals(existing) && graph.conflicts(a, existing)) {
                        conflict = true;
                        break;
                    }
                }
                if (conflict) {
                    break;
                }
            }
            if (!conflict) {
                accepted.addAll(closure);
            }
        }
        return Collections.unmodifiableSet(accepted);
    }

    /**
     * Filters Packwiz-resolved {@link PackFileSpec} entries by per-item selection, falling back to
     * {@link OptionalGroupResolver} for entries belonging only to legacy groups.
     */
    public static List<PackFileSpec> filterDesiredFiles(
            List<PackFileSpec> allFiles,
            List<OptionalItemSpec> items,
            List<OptionalGroupSpec> legacyGroups,
            Set<String> enabledItemIds,
            Set<String> enabledLegacyGroupIds
    ) {
        Objects.requireNonNull(allFiles, "allFiles");
        if (items == null || items.isEmpty()) {
            return OptionalGroupResolver.filterDesiredFiles(
                    allFiles,
                    legacyGroups != null ? legacyGroups : List.of(),
                    enabledLegacyGroupIds != null ? enabledLegacyGroupIds : Set.of()
            );
        }

        Map<String, OptionalItemSpec> byId = indexItems(items);
        Map<String, OptionalItemSpec> byLowerTargetPath = new LinkedHashMap<>();
        for (OptionalItemSpec item : items) {
            if (!item.isSaveArchive()) {
                byLowerTargetPath.put(item.targetRelPath().toLowerCase(Locale.ROOT), item);
            }
        }
        Set<String> enabledItems = enabledItemIds != null ? enabledItemIds : Set.of();
        Map<String, OptionalGroupSpec> byGroupId = new LinkedHashMap<>();
        if (legacyGroups != null) {
            for (OptionalGroupSpec g : legacyGroups) {
                byGroupId.put(g.id(), g);
            }
        }
        Set<String> enabledGroups = enabledLegacyGroupIds != null ? enabledLegacyGroupIds : Set.of();

        List<PackFileSpec> filtered = new ArrayList<>(allFiles.size());
        for (PackFileSpec file : allFiles) {
            OptionalItemSpec matchedItem = null;
            if (file.optionalItemId() != null) {
                matchedItem = byId.get(file.optionalItemId());
            }
            if (matchedItem == null) {
                matchedItem = byLowerTargetPath.get(file.relativePath().toLowerCase(Locale.ROOT));
            }
            if (matchedItem != null) {
                if (enabledItems.contains(matchedItem.id())) {
                    filtered.add(file);
                }
                continue;
            }

            // Fallback to legacy group filtering for any entry tagged only with group
            if (file.group() != null && byGroupId.containsKey(file.group())) {
                if (enabledGroups.contains(file.group())) {
                    filtered.add(file);
                }
                continue;
            }

            // Required file (not owned by any optional item or known optional group)
            filtered.add(file);
        }
        return List.copyOf(filtered);
    }

    /**
     * Selects enabled {@link OptionalCategory#SAVES} items for the dedicated {@code OptionalSaveInstaller}.
     */
    public static List<OptionalItemSpec> selectDesiredSaveItems(
            List<OptionalItemSpec> items,
            Set<String> enabledItemIds
    ) {
        if (items == null || items.isEmpty() || enabledItemIds == null || enabledItemIds.isEmpty()) {
            return List.of();
        }
        List<OptionalItemSpec> saves = new ArrayList<>();
        for (OptionalItemSpec item : items) {
            if (item.isSaveArchive() && enabledItemIds.contains(item.id())) {
                saves.add(item);
            }
        }
        return List.copyOf(saves);
    }

    /**
     * Evaluates whether an {@code mcef_runtime.<platform>.group} binding ID is satisfied by the active
     * optional item/group selections (compatible with both {@code optional_items[].id} and legacy group IDs).
     */
    public static boolean isMcefBindingEnabled(
            String bindingId,
            List<OptionalItemSpec> items,
            Set<String> enabledItemIds,
            Set<String> enabledLegacyGroupIds
    ) {
        if (bindingId == null || bindingId.isBlank()) {
            return true;
        }
        String trimmed = bindingId.trim();
        if (enabledItemIds != null && enabledItemIds.contains(trimmed)) {
            return true;
        }
        if (items != null && !items.isEmpty()) {
            boolean anyItemUnderLegacyGroup = false;
            for (OptionalItemSpec item : items) {
                if (trimmed.equals(item.legacyGroupId())) {
                    anyItemUnderLegacyGroup = true;
                    if (enabledItemIds != null && enabledItemIds.contains(item.id())) {
                        return true;
                    }
                }
            }
            if (anyItemUnderLegacyGroup) {
                return false;
            }
        }
        return enabledLegacyGroupIds != null && enabledLegacyGroupIds.contains(trimmed);
    }

    private static OptionalGroupSpec findOwningLegacyGroup(
            PackFileSpec file,
            List<OptionalGroupSpec> legacyGroups,
            Map<String, OptionalGroupSpec> byGroupId
    ) {
        if (file.group() != null) {
            OptionalGroupSpec g = byGroupId.get(file.group());
            if (g != null) {
                return g;
            }
        }
        for (OptionalGroupSpec g : legacyGroups) {
            if (!g.pathPrefixes().isEmpty() && OptionalGroupResolver.matchesAnyPrefix(file.relativePath(), g.pathPrefixes())) {
                return g;
            }
        }
        return null;
    }

    private static Map<String, OptionalItemSpec> indexItems(List<OptionalItemSpec> items) {
        Map<String, OptionalItemSpec> map = new LinkedHashMap<>();
        if (items != null) {
            for (OptionalItemSpec item : items) {
                map.put(item.id(), item);
            }
        }
        return map;
    }

    private static final class RuleGraph {
        final Map<String, Set<String>> requiresByItem = new LinkedHashMap<>();
        final Map<String, Set<String>> conflictsByItem = new LinkedHashMap<>();

        void addRequire(String from, String to) {
            if (!from.equals(to)) {
                requiresByItem.computeIfAbsent(from, k -> new LinkedHashSet<>()).add(to);
            }
        }

        void addConflict(String a, String b) {
            if (!a.equals(b)) {
                conflictsByItem.computeIfAbsent(a, k -> new LinkedHashSet<>()).add(b);
                conflictsByItem.computeIfAbsent(b, k -> new LinkedHashSet<>()).add(a);
            }
        }

        Set<String> requires(String id) {
            return requiresByItem.getOrDefault(id, Set.of());
        }

        boolean conflicts(String a, String b) {
            return conflictsByItem.getOrDefault(a, Set.of()).contains(b);
        }
    }

    private static RuleGraph buildRuleGraph(
            List<OptionalItemSpec> items,
            List<OptionalGroupSpec> legacyGroups
    ) {
        RuleGraph graph = new RuleGraph();
        if (items == null || items.isEmpty()) {
            return graph;
        }
        Map<String, OptionalItemSpec> byId = indexItems(items);
        Map<String, List<String>> itemsByLegacyGroup = new LinkedHashMap<>();
        for (OptionalItemSpec item : items) {
            if (item.legacyGroupId() != null) {
                itemsByLegacyGroup.computeIfAbsent(item.legacyGroupId(), k -> new ArrayList<>()).add(item.id());
            }
        }

        // 1. Item-level requires & conflicts (target may be an item ID or a legacy group ID)
        for (OptionalItemSpec item : items) {
            for (String reqTarget : item.requires()) {
                for (String resolved : expandTargetIds(reqTarget, byId, itemsByLegacyGroup)) {
                    graph.addRequire(item.id(), resolved);
                }
            }
            for (String confTarget : item.conflicts()) {
                for (String resolved : expandTargetIds(confTarget, byId, itemsByLegacyGroup)) {
                    graph.addConflict(item.id(), resolved);
                }
            }
        }

        // 2. Legacy optional_groups[] compatibility rules layer
        if (legacyGroups != null) {
            for (OptionalGroupSpec g : legacyGroups) {
                List<String> sourceItems = itemsByLegacyGroup.getOrDefault(g.id(), List.of());
                if (sourceItems.isEmpty()) {
                    continue;
                }
                for (String reqGroup : g.requires()) {
                    List<String> targetItems = expandTargetIds(reqGroup, byId, itemsByLegacyGroup);
                    for (String src : sourceItems) {
                        for (String dst : targetItems) {
                            graph.addRequire(src, dst);
                        }
                    }
                }
                for (String confGroup : g.conflicts()) {
                    List<String> targetItems = expandTargetIds(confGroup, byId, itemsByLegacyGroup);
                    for (String src : sourceItems) {
                        for (String dst : targetItems) {
                            graph.addConflict(src, dst);
                        }
                    }
                }
            }
        }
        return graph;
    }

    private static List<String> expandTargetIds(
            String targetId,
            Map<String, OptionalItemSpec> byId,
            Map<String, List<String>> itemsByLegacyGroup
    ) {
        if (targetId == null || targetId.isBlank()) {
            return List.of();
        }
        String trimmed = targetId.trim();
        if (byId.containsKey(trimmed)) {
            return List.of(trimmed);
        }
        return itemsByLegacyGroup.getOrDefault(trimmed, List.of());
    }

    private static Set<String> collectTransitiveRequires(String rootId, RuleGraph graph) {
        Set<String> visited = new LinkedHashSet<>();
        Deque<String> queue = new ArrayDeque<>();
        visited.add(rootId);
        queue.add(rootId);
        while (!queue.isEmpty()) {
            String cur = queue.poll();
            for (String req : graph.requires(cur)) {
                if (visited.add(req)) {
                    queue.add(req);
                }
            }
        }
        return visited;
    }

    private static Set<String> cascadeDisableBrokenDependents(Set<String> working, RuleGraph graph) {
        Set<String> disabled = new LinkedHashSet<>();
        boolean changed;
        do {
            changed = false;
            for (String id : List.copyOf(working)) {
                for (String req : graph.requires(id)) {
                    if (!working.contains(req)) {
                        working.remove(id);
                        disabled.add(id);
                        changed = true;
                        break;
                    }
                }
            }
        } while (changed);
        return disabled;
    }
}
