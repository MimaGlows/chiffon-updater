package dev.chiffonupdater.core.mod;

import dev.chiffonupdater.core.packwiz.ModSide;

import java.util.List;
import java.util.Objects;

/**
 * Lightweight NeoForge / Forge mod metadata extracted purely via JDK {@code ZipFile} from
 * {@code META-INF/neoforge.mods.toml} (with fallback to {@code META-INF/mods.toml}) and {@code MANIFEST.MF}.
 */
public record NeoForgeModMetadata(
        String sourceLabel,
        boolean fromNeoForgeToml,
        List<ModEntry> mods,
        List<DependencyEntry> dependencies,
        List<ModEntry> embeddedJarInJarMods,
        ModSide inferredSide,
        boolean serverOnlyHint
) {
    public record ModEntry(
            String modId,
            String displayName,
            String version,
            String description,
            String displayTest,
            boolean clientSideOnly,
            String sourceLabel
    ) {
        public ModEntry {
            Objects.requireNonNull(modId, "modId");
            displayName = (displayName == null || displayName.isBlank()) ? modId : displayName.trim();
            version = version != null ? version.trim() : "";
            description = description != null ? description.trim() : "";
            displayTest = displayTest != null ? displayTest.trim() : "";
            sourceLabel = sourceLabel != null ? sourceLabel : "";
        }
    }

    public record DependencyEntry(
            String ownerModId,
            String targetModId,
            String type,
            String versionRange,
            String side,
            String sourceLabel,
            boolean fromLegacyModsToml
    ) {
        public DependencyEntry {
            Objects.requireNonNull(targetModId, "targetModId");
            ownerModId = ownerModId != null ? ownerModId : "";
            type = type != null ? type : "required";
            versionRange = (versionRange == null || versionRange.isBlank()) ? "*" : versionRange.trim();
            side = (side == null || side.isBlank()) ? "BOTH" : side.trim().toUpperCase(java.util.Locale.ROOT);
            sourceLabel = sourceLabel != null ? sourceLabel : "";
        }
    }

    public NeoForgeModMetadata {
        sourceLabel = sourceLabel != null ? sourceLabel : "";
        mods = List.copyOf(Objects.requireNonNull(mods, "mods"));
        dependencies = List.copyOf(Objects.requireNonNull(dependencies, "dependencies"));
        embeddedJarInJarMods = List.copyOf(Objects.requireNonNull(embeddedJarInJarMods, "embeddedJarInJarMods"));
        inferredSide = inferredSide != null ? inferredSide : ModSide.BOTH;
    }

    public ModEntry primaryMod() {
        return mods.isEmpty() ? null : mods.get(0);
    }
}
