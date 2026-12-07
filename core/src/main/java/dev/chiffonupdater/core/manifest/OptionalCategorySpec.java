package dev.chiffonupdater.core.manifest;

import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.Locale;
import java.util.Map;
import java.util.Objects;

/**
 * Category-level summary declared in {@code release.json} {@code optional_categories[]} (v0.2.1 UX-OPT-001).
 */
public record OptionalCategorySpec(
        OptionalCategory id,
        Map<String, String> name,
        Map<String, String> description,
        int itemCount,
        long totalBytes
) {
    public OptionalCategorySpec {
        Objects.requireNonNull(id, "id");
        Map<String, String> normName = new LinkedHashMap<>();
        if (name != null) {
            for (Map.Entry<String, String> e : name.entrySet()) {
                if (e.getKey() != null && e.getValue() != null && !e.getValue().isBlank()) {
                    normName.put(e.getKey().trim().toLowerCase(Locale.ROOT), e.getValue().trim());
                }
            }
        }
        if (normName.isEmpty()) {
            normName.putAll(id.defaultLocalizedName());
        }
        name = Collections.unmodifiableMap(normName);

        Map<String, String> normDesc = new LinkedHashMap<>();
        if (description != null) {
            for (Map.Entry<String, String> e : description.entrySet()) {
                if (e.getKey() != null && e.getValue() != null && !e.getValue().isBlank()) {
                    normDesc.put(e.getKey().trim().toLowerCase(Locale.ROOT), e.getValue().trim());
                }
            }
        }
        description = Collections.unmodifiableMap(normDesc);
        if (itemCount < 0) {
            itemCount = 0;
        }
        if (totalBytes < -1L) {
            totalBytes = -1L;
        }
    }

    public String nameFor(String locale) {
        if (locale != null && !locale.isBlank()) {
            String key = locale.trim().toLowerCase(Locale.ROOT);
            String exact = name.get(key);
            if (exact != null && !exact.isBlank()) {
                return exact;
            }
            if (key.startsWith("zh")) {
                String zh = name.get("zh_cn");
                if (zh != null && !zh.isBlank()) {
                    return zh;
                }
            }
        }
        String en = name.get("en_us");
        if (en != null && !en.isBlank()) {
            return en;
        }
        String zh = name.get("zh_cn");
        if (zh != null && !zh.isBlank()) {
            return zh;
        }
        return id.defaultNameFor(locale);
    }
}
