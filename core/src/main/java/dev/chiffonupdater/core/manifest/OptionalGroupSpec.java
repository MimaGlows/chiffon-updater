package dev.chiffonupdater.core.manifest;

import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Objects;

/**
 * Optional content group metadata in {@code release.json} (§12.4, P1, OPT-001, Stage 11).
 *
 * <p>Supports both the Stage 11 localized format ({@code name}, {@code description}, {@code default_enabled},
 * {@code file_count}, {@code total_bytes}, with entries tagged via {@code group = "<id>"} in
 * {@code index-client.toml}) and the legacy {@code label}/{@code path_prefixes} format.
 */
public record OptionalGroupSpec(
        String id,
        String label,
        Map<String, String> name,
        Map<String, String> description,
        boolean defaultEnabled,
        int fileCount,
        long totalBytes,
        List<String> pathPrefixes,
        List<String> requires,
        List<String> conflicts,
        ApplyMode applyMode
) {
    /**
     * Backward-compatible 6-arg constructor (legacy format).
     */
    public OptionalGroupSpec(
            String id,
            String label,
            List<String> pathPrefixes,
            List<String> requires,
            List<String> conflicts,
            ApplyMode applyMode
    ) {
        this(
                id,
                label,
                defaultNameMap(label),
                Map.of(),
                false,
                -1,
                -1L,
                pathPrefixes,
                requires,
                conflicts,
                applyMode
        );
    }

    /**
     * Backward-compatible 5-arg constructor (legacy format).
     */
    public OptionalGroupSpec(
            String id,
            String label,
            List<String> pathPrefixes,
            List<String> requires,
            List<String> conflicts
    ) {
        this(id, label, pathPrefixes, requires, conflicts, ApplyMode.inferFromPrefixes(pathPrefixes));
    }

    /**
     * Stage 11 localized optional group constructor.
     */
    public OptionalGroupSpec(
            String id,
            Map<String, String> name,
            Map<String, String> description,
            boolean defaultEnabled,
            int fileCount,
            long totalBytes,
            ApplyMode applyMode
    ) {
        this(
                id,
                deriveFallbackLabel(name, id),
                name,
                description,
                defaultEnabled,
                fileCount,
                totalBytes,
                List.of(),
                List.of(),
                List.of(),
                applyMode
        );
    }

    public OptionalGroupSpec {
        Objects.requireNonNull(id, "id");
        Map<String, String> normalizedName = normalizeLocalizedMap(name);
        if (normalizedName.isEmpty() && label != null && !label.isBlank()) {
            normalizedName = defaultNameMap(label.trim());
        }
        name = Collections.unmodifiableMap(normalizedName);
        if (label == null || label.isBlank()) {
            label = deriveFallbackLabel(name, id);
        }
        description = Collections.unmodifiableMap(normalizeLocalizedMap(description));
        if (fileCount < -1) {
            fileCount = -1;
        }
        if (totalBytes < -1L) {
            totalBytes = -1L;
        }
        pathPrefixes = List.copyOf(Objects.requireNonNullElse(pathPrefixes, List.of()));
        requires = List.copyOf(Objects.requireNonNullElse(requires, List.of()));
        conflicts = List.copyOf(Objects.requireNonNullElse(conflicts, List.of()));
        if (applyMode == null) {
            applyMode = pathPrefixes.isEmpty()
                    ? ApplyMode.RELOAD_RESOURCES
                    : ApplyMode.inferFromPrefixes(pathPrefixes);
        }
    }

    /**
     * Resolves the best display name for the requested Minecraft locale (e.g. {@code "zh_cn"} or {@code "en_us"}).
     */
    public String nameFor(String locale) {
        String match = lookupLocalized(name, locale);
        if (match != null && !match.isBlank()) {
            return match;
        }
        return label != null && !label.isBlank() ? label : id;
    }

    /**
     * Resolves the best description for the requested Minecraft locale, or empty string if absent.
     */
    public String descriptionFor(String locale) {
        String match = lookupLocalized(description, locale);
        return match != null ? match : "";
    }

    private static String lookupLocalized(Map<String, String> map, String locale) {
        if (map == null || map.isEmpty()) {
            return null;
        }
        if (locale != null && !locale.isBlank()) {
            String lower = locale.toLowerCase(Locale.ROOT);
            String exact = map.get(lower);
            if (exact != null && !exact.isBlank()) {
                return exact;
            }
            if (lower.startsWith("zh")) {
                String zh = map.get("zh_cn");
                if (zh != null && !zh.isBlank()) {
                    return zh;
                }
            }
        }
        String en = map.get("en_us");
        if (en != null && !en.isBlank()) {
            return en;
        }
        String zh = map.get("zh_cn");
        if (zh != null && !zh.isBlank()) {
            return zh;
        }
        for (String v : map.values()) {
            if (v != null && !v.isBlank()) {
                return v;
            }
        }
        return null;
    }

    private static Map<String, String> defaultNameMap(String label) {
        if (label == null || label.isBlank()) {
            return Map.of();
        }
        Map<String, String> m = new LinkedHashMap<>();
        m.put("en_us", label.trim());
        return m;
    }

    private static String deriveFallbackLabel(Map<String, String> name, String id) {
        String looked = lookupLocalized(name, "en_us");
        return (looked != null && !looked.isBlank()) ? looked : id;
    }

    private static Map<String, String> normalizeLocalizedMap(Map<String, String> raw) {
        if (raw == null || raw.isEmpty()) {
            return new LinkedHashMap<>();
        }
        Map<String, String> out = new LinkedHashMap<>();
        for (Map.Entry<String, String> e : raw.entrySet()) {
            if (e.getKey() != null && !e.getKey().isBlank() && e.getValue() != null) {
                out.put(e.getKey().trim().toLowerCase(Locale.ROOT), e.getValue());
            }
        }
        return out;
    }
}
