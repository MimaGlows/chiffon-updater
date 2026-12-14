package dev.chiffonupdater.core.mod;

import dev.chiffonupdater.core.packwiz.ModSide;

import java.util.List;
import java.util.Locale;
import java.util.Objects;

/**
 * Era-agnostic mod JAR metadata extracted purely via JDK {@code ZipFile} from:
 * <ul>
 *   <li>{@code META-INF/neoforge.mods.toml} ({@link ModLoaderType#NEOFORGE})</li>
 *   <li>{@code META-INF/mods.toml} ({@link ModLoaderType#FORGE} 1.13–1.20.1)</li>
 *   <li>{@code fabric.mod.json} ({@link ModLoaderType#FABRIC})</li>
 *   <li>{@code mcmod.info} ({@link ModLoaderType#FORGE} 1.7.10–1.12.2, lenient JSON)</li>
 * </ul>
 * with safe filename-based degradation when descriptors are missing or malformed.
 */
public record UniversalModMetadata(
        ModLoaderType loaderType,
        String modId,
        String displayName,
        String version,
        String description,
        Side inferredSide,
        boolean serverOnlyHint,
        List<Dependency> dependencies,
        String sourceDescriptorPath,
        List<ModSummary> allMods,
        List<ModSummary> embeddedMods,
        boolean degradedFallback
) {
    /**
     * Inferred runtime side of a mod JAR, including {@link #UNKNOWN} for legacy formats
     * (such as 1.7.10 {@code mcmod.info}) or degraded fallback metadata.
     */
    public enum Side {
        CLIENT,
        SERVER,
        BOTH,
        UNKNOWN;

        public ModSide toModSide() {
            return switch (this) {
                case CLIENT -> ModSide.CLIENT;
                case SERVER -> ModSide.SERVER;
                case BOTH, UNKNOWN -> ModSide.BOTH;
            };
        }

        public static Side fromModSide(ModSide modSide) {
            if (modSide == null) {
                return UNKNOWN;
            }
            return switch (modSide) {
                case CLIENT -> CLIENT;
                case SERVER -> SERVER;
                case BOTH -> BOTH;
            };
        }
    }

    public record ModSummary(
            String modId,
            String displayName,
            String version,
            String description,
            String sourceLabel
    ) {
        public ModSummary {
            Objects.requireNonNull(modId, "modId");
            modId = modId.trim().toLowerCase(Locale.ROOT);
            displayName = (displayName == null || displayName.isBlank()) ? modId : displayName.trim();
            version = version != null ? version.trim() : "";
            description = description != null ? description.trim() : "";
            sourceLabel = sourceLabel != null ? sourceLabel : "";
        }
    }

    public record Dependency(
            String ownerModId,
            String targetModId,
            String type,
            String versionRange,
            String side
    ) {
        public Dependency {
            Objects.requireNonNull(targetModId, "targetModId");
            ownerModId = ownerModId != null ? ownerModId.trim().toLowerCase(Locale.ROOT) : "";
            targetModId = targetModId.trim().toLowerCase(Locale.ROOT);
            type = (type == null || type.isBlank()) ? "required" : type.trim().toLowerCase(Locale.ROOT);
            versionRange = (versionRange == null || versionRange.isBlank()) ? "*" : versionRange.trim();
            side = (side == null || side.isBlank()) ? "BOTH" : side.trim().toUpperCase(Locale.ROOT);
        }
    }

    public UniversalModMetadata {
        loaderType = loaderType != null ? loaderType : ModLoaderType.UNKNOWN;
        Objects.requireNonNull(modId, "modId");
        modId = modId.trim().toLowerCase(Locale.ROOT);
        displayName = (displayName == null || displayName.isBlank()) ? modId : displayName.trim();
        version = version != null ? version.trim() : "";
        description = description != null ? description.trim() : "";
        inferredSide = inferredSide != null ? inferredSide : Side.UNKNOWN;
        dependencies = List.copyOf(Objects.requireNonNullElse(dependencies, List.of()));
        sourceDescriptorPath = sourceDescriptorPath != null ? sourceDescriptorPath.trim() : "";
        allMods = List.copyOf(Objects.requireNonNullElse(allMods, List.of()));
        embeddedMods = List.copyOf(Objects.requireNonNullElse(embeddedMods, List.of()));
    }

    /**
     * Converts {@link #inferredSide()} to Packwiz's 3-valued {@link ModSide} ({@code UNKNOWN -> BOTH}).
     */
    public ModSide toPackwizSide() {
        return inferredSide.toModSide();
    }
}
