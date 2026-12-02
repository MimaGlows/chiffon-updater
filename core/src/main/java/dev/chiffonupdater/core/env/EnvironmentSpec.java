package dev.chiffonupdater.core.env;

import dev.chiffonupdater.core.json.JsonValue;

import java.net.URI;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;
import java.util.OptionalInt;

/**
 * Optional runtime environment constraints declared in {@code release.json}'s {@code environment} object.
 * All subfields are strictly optional; blank strings are normalized to absent.
 */
public record EnvironmentSpec(
        Optional<String> minecraft,
        Optional<String> neoforgeMin,
        Optional<String> neoforgeMax,
        OptionalInt javaMin,
        Optional<URI> upgradeGuideUrl
) {
    public static final EnvironmentSpec EMPTY = new EnvironmentSpec(
            Optional.empty(),
            Optional.empty(),
            Optional.empty(),
            OptionalInt.empty(),
            Optional.empty()
    );

    public EnvironmentSpec {
        minecraft = normalizeOptString(minecraft);
        neoforgeMin = normalizeOptString(neoforgeMin);
        neoforgeMax = normalizeOptString(neoforgeMax);
        javaMin = Objects.requireNonNullElse(javaMin, OptionalInt.empty());
        upgradeGuideUrl = Objects.requireNonNullElse(upgradeGuideUrl, Optional.empty());
    }

    public boolean hasAnyVersionConstraint() {
        return minecraft.isPresent()
                || neoforgeMin.isPresent()
                || neoforgeMax.isPresent()
                || javaMin.isPresent();
    }

    public boolean isEmpty() {
        return !hasAnyVersionConstraint() && upgradeGuideUrl.isEmpty();
    }

    public JsonValue.JsonObject toJsonObject() {
        Map<String, JsonValue> obj = new LinkedHashMap<>();
        minecraft.ifPresent(v -> obj.put("minecraft", new JsonValue.JsonString(v)));
        neoforgeMin.ifPresent(v -> obj.put("neoforge_min", new JsonValue.JsonString(v)));
        neoforgeMax.ifPresent(v -> obj.put("neoforge_max", new JsonValue.JsonString(v)));
        if (javaMin.isPresent()) {
            obj.put("java_min", JsonValue.JsonNumber.of(javaMin.getAsInt()));
        }
        upgradeGuideUrl.ifPresent(u -> obj.put("upgrade_guide_url", new JsonValue.JsonString(u.toASCIIString())));
        return new JsonValue.JsonObject(obj);
    }

    private static Optional<String> normalizeOptString(Optional<String> opt) {
        if (opt == null || opt.isEmpty()) {
            return Optional.empty();
        }
        String trimmed = opt.get().trim();
        return trimmed.isEmpty() ? Optional.empty() : Optional.of(trimmed);
    }
}
