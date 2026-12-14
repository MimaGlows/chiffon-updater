package dev.chiffonupdater.core.env;

import dev.chiffonupdater.core.json.JsonValue;
import dev.chiffonupdater.core.mod.ModLoaderType;

import java.net.URI;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;
import java.util.OptionalInt;

/**
 * Standardized runtime environment specification declared in {@code release.json}'s {@code environment}
 * object and shared across {@code :core}, {@code :server}, {@code :cli}, and future Chiffon Launcher.
 *
 * <p>Supports arbitrary Minecraft versions ({@code minecraft_version} / legacy {@code minecraft}),
 * loader-agnostic {@code loader: { type, version }} ({@code forge} | {@code neoforge} | {@code fabric} | {@code vanilla}),
 * and {@code java_major} (with automatic Minecraft-based default derivation), while preserving 100%
 * backward compatibility with legacy {@code 0.1.x} / {@code 0.2.x} NeoForge manifests.
 */
public record EnvironmentSpec(
        Optional<String> minecraft,
        Optional<LoaderSpec> loader,
        Optional<String> neoforgeMin,
        Optional<String> neoforgeMax,
        OptionalInt javaMin,
        OptionalInt javaMajor,
        Optional<URI> upgradeGuideUrl
) {
    public static final EnvironmentSpec EMPTY = new EnvironmentSpec(
            Optional.empty(),
            Optional.empty(),
            Optional.empty(),
            Optional.empty(),
            OptionalInt.empty(),
            OptionalInt.empty(),
            Optional.empty()
    );

    /**
     * Backward-compatible 5-argument constructor preserved for existing {@code 0.1.x}/{@code 0.2.x} callers.
     */
    public EnvironmentSpec(
            Optional<String> minecraft,
            Optional<String> neoforgeMin,
            Optional<String> neoforgeMax,
            OptionalInt javaMin,
            Optional<URI> upgradeGuideUrl
    ) {
        this(
                minecraft,
                Optional.empty(),
                neoforgeMin,
                neoforgeMax,
                javaMin,
                OptionalInt.empty(),
                upgradeGuideUrl
        );
    }

    public EnvironmentSpec {
        minecraft = normalizeOptString(minecraft);
        loader = Objects.requireNonNullElse(loader, Optional.empty());
        neoforgeMin = normalizeOptString(neoforgeMin);
        neoforgeMax = normalizeOptString(neoforgeMax);
        javaMin = Objects.requireNonNullElse(javaMin, OptionalInt.empty());
        javaMajor = Objects.requireNonNullElse(javaMajor, OptionalInt.empty());
        upgradeGuideUrl = Objects.requireNonNullElse(upgradeGuideUrl, Optional.empty());

        // Bidirectional NeoForge mapping:
        // 1. Legacy neoforge_min without loader block -> lossless LoaderSpec(NEOFORGE, neoforgeMin)
        if (loader.isEmpty() && neoforgeMin.isPresent()) {
            loader = Optional.of(LoaderSpec.neoforge(neoforgeMin.get()));
        }
        // 2. Standardized NEOFORGE loader without neoforgeMin -> populate neoforgeMin for legacy checks/serialization
        if (loader.isPresent()
                && loader.get().type() == ModLoaderType.NEOFORGE
                && neoforgeMin.isEmpty()
                && !loader.get().version().isEmpty()) {
            neoforgeMin = Optional.of(loader.get().version());
        }
    }

    public static EnvironmentSpec standardized(
            String minecraftVersion,
            LoaderSpec loader,
            OptionalInt javaMajor,
            Optional<URI> upgradeGuideUrl
    ) {
        Optional<String> nfMin = (loader != null && loader.type() == ModLoaderType.NEOFORGE && !loader.version().isEmpty())
                ? Optional.of(loader.version())
                : Optional.empty();
        OptionalInt effJavaMajor = Objects.requireNonNullElse(javaMajor, OptionalInt.empty());
        return new EnvironmentSpec(
                Optional.ofNullable(minecraftVersion),
                Optional.ofNullable(loader),
                nfMin,
                Optional.empty(),
                effJavaMajor,
                effJavaMajor,
                Objects.requireNonNullElse(upgradeGuideUrl, Optional.empty())
        );
    }

    /**
     * Alias for {@link #minecraft()} matching the standardized {@code minecraft_version} schema field.
     */
    public Optional<String> minecraftVersion() {
        return minecraft;
    }

    /**
     * Returns explicit {@code java_major}, falling back to {@code java_min}, or deriving a sensible
     * LTS Java major version from {@link #minecraft()} (e.g. {@code 1.7.10 -> 8}, {@code 1.20.1 -> 17},
     * {@code 1.21.1 -> 21}, {@code 26.1.2 -> 25}).
     */
    public int effectiveJavaMajor() {
        if (javaMajor.isPresent()) {
            return javaMajor.getAsInt();
        }
        if (javaMin.isPresent()) {
            return javaMin.getAsInt();
        }
        return inferDefaultJavaMajor(minecraft.orElse(null));
    }

    /**
     * Returns explicit {@code java_min} or {@code java_major} if either constraint was declared.
     */
    public OptionalInt effectiveJavaConstraint() {
        if (javaMin.isPresent()) {
            return javaMin;
        }
        return javaMajor;
    }

    /**
     * Derives the standard Java major runtime required for a given Minecraft version string.
     */
    public static int inferDefaultJavaMajor(String mcVersion) {
        if (mcVersion == null || mcVersion.isBlank()) {
            return 21;
        }
        String trimmed = mcVersion.trim();
        // Extract leading numeric segments (e.g., "1.7.10", "1.20.1", "1.21.4-rc1", "26.1.2")
        String core = trimmed;
        int dash = core.indexOf('-');
        if (dash > 0) {
            core = core.substring(0, dash);
        }
        String[] parts = core.split("\\.");
        if (parts.length == 0) {
            return 21;
        }
        try {
            int first = Integer.parseInt(parts[0]);
            // Year-based Mojang versioning (26.x+) -> Java 25
            if (first >= 26) {
                return 25;
            }
            if (first == 1 && parts.length >= 2) {
                int minor = Integer.parseInt(parts[1]);
                int patch = parts.length >= 3 ? parseLeadingInt(parts[2], 0) : 0;
                if (minor <= 16) {
                    return 8;
                }
                if (minor < 20 || (minor == 20 && patch <= 4)) {
                    return 17;
                }
                return 21;
            }
        } catch (NumberFormatException ignored) {
        }
        return 21;
    }

    public boolean hasAnyVersionConstraint() {
        return minecraft.isPresent()
                || loader.isPresent()
                || neoforgeMin.isPresent()
                || neoforgeMax.isPresent()
                || javaMin.isPresent()
                || javaMajor.isPresent();
    }

    public boolean isEmpty() {
        return !hasAnyVersionConstraint() && upgradeGuideUrl.isEmpty();
    }

    /**
     * Serializes to JSON emitting both standardized fields ({@code minecraft_version}, {@code loader},
     * {@code java_major}) and backward-compatible {@code 0.1.x}/{@code 0.2.x} fields ({@code minecraft},
     * {@code neoforge_min}/{@code neoforge_max} for NeoForge, {@code java_min}).
     */
    public JsonValue.JsonObject toJsonObject() {
        Map<String, JsonValue> obj = new LinkedHashMap<>();
        minecraft.ifPresent(v -> {
            obj.put("minecraft", new JsonValue.JsonString(v));
            obj.put("minecraft_version", new JsonValue.JsonString(v));
        });
        loader.ifPresent(l -> obj.put("loader", l.toJsonObject()));

        boolean isNeoForge = loader.isEmpty() || loader.get().type() == ModLoaderType.NEOFORGE;
        if (isNeoForge) {
            neoforgeMin.ifPresent(v -> obj.put("neoforge_min", new JsonValue.JsonString(v)));
            neoforgeMax.ifPresent(v -> obj.put("neoforge_max", new JsonValue.JsonString(v)));
        }

        if (javaMajor.isPresent()) {
            obj.put("java_major", JsonValue.JsonNumber.of(javaMajor.getAsInt()));
            obj.put("java_min", JsonValue.JsonNumber.of(javaMin.isPresent() ? javaMin.getAsInt() : javaMajor.getAsInt()));
        } else if (javaMin.isPresent()) {
            obj.put("java_min", JsonValue.JsonNumber.of(javaMin.getAsInt()));
            obj.put("java_major", JsonValue.JsonNumber.of(javaMin.getAsInt()));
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

    private static int parseLeadingInt(String token, int fallback) {
        int end = 0;
        while (end < token.length() && Character.isDigit(token.charAt(end))) {
            end++;
        }
        if (end == 0) {
            return fallback;
        }
        try {
            return Integer.parseInt(token.substring(0, end));
        } catch (NumberFormatException e) {
            return fallback;
        }
    }
}
