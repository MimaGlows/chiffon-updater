package dev.chiffonupdater.mod.neoforge.client.port;

import dev.chiffonupdater.client.port.PlatformEnvironment;
import dev.chiffonupdater.core.ChiffonCore;
import dev.chiffonupdater.core.mod.ModLoaderType;
import dev.chiffonupdater.mod.client.ui.compat.MinecraftVersionCompat;
import dev.chiffonupdater.mod.neoforge.ChiffonUpdaterMod;
import dev.chiffonupdater.mod.neoforge.NeoForgeLoaderCompat;
import net.minecraft.client.Minecraft;
import net.neoforged.fml.ModContainer;
import net.neoforged.fml.ModList;

import java.io.ByteArrayInputStream;
import java.io.IOException;
import java.io.InputStream;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Locale;
import java.util.Optional;
import java.util.zip.ZipEntry;
import java.util.zip.ZipFile;

/**
 * NeoForge {@link PlatformEnvironment} implementation shared across 1.21.1 and 26.x.
 * Delegates version-sensitive {@code WorldVersion} lookup to Stonecutter-preprocessed {@link MinecraftVersionCompat}
 * and FML path lookup to {@link NeoForgeLoaderCompat}.
 */
public final class NeoForgePlatformEnvironment implements PlatformEnvironment {
    private final Path gameDir;
    private final String modVersion;

    public NeoForgePlatformEnvironment(ModContainer modContainer) {
        this.gameDir = NeoForgeLoaderCompat.gameDir().toAbsolutePath().normalize();
        String ver = (modContainer != null && modContainer.getModInfo() != null && modContainer.getModInfo().getVersion() != null)
                ? modContainer.getModInfo().getVersion().toString()
                : resolveModVersionFromModList();
        this.modVersion = (ver == null || ver.isBlank()) ? "dev" : ver.trim();
    }

    public NeoForgePlatformEnvironment(Path gameDir, String modVersion) {
        this.gameDir = gameDir.toAbsolutePath().normalize();
        this.modVersion = (modVersion == null || modVersion.isBlank()) ? "dev" : modVersion.trim();
    }

    private static String resolveModVersionFromModList() {
        try {
            return ModList.get()
                    .getModContainerById(ChiffonCore.MOD_ID)
                    .map(c -> c.getModInfo().getVersion().toString())
                    .orElse("dev");
        } catch (Throwable t) {
            return "dev";
        }
    }

    @Override
    public Path gameDirectory() {
        return gameDir;
    }

    @Override
    public String minecraftVersion() {
        return MinecraftVersionCompat.currentVersionName();
    }

    @Override
    public ModLoaderType loaderType() {
        return ModLoaderType.NEOFORGE;
    }

    @Override
    public String loaderVersion() {
        try {
            return ModList.get()
                    .getModContainerById("neoforge")
                    .map(c -> c.getModInfo().getVersion().toString())
                    .orElse("");
        } catch (Throwable ignored) {
            return "";
        }
    }

    @Override
    public String modVersion() {
        return modVersion;
    }

    @Override
    public boolean isModLoaded(String modId) {
        if (modId == null || modId.isBlank()) {
            return false;
        }
        try {
            ModList list = ModList.get();
            return list != null && list.isLoaded(modId);
        } catch (Throwable ignored) {
            return false;
        }
    }

    @Override
    public Optional<Path> locateSelfModJar() {
        try {
            Optional<Path> modFile = ModList.get()
                    .getModContainerById(ChiffonCore.MOD_ID)
                    .map(c -> c.getModInfo().getOwningFile().getFile().getFilePath());
            if (modFile.isPresent()) {
                return Optional.of(modFile.get().toAbsolutePath().normalize());
            }
        } catch (Throwable ignored) {
        }
        try {
            var cs = ChiffonUpdaterMod.class.getProtectionDomain().getCodeSource();
            if (cs != null && cs.getLocation() != null) {
                return Optional.of(Path.of(cs.getLocation().toURI()).toAbsolutePath().normalize());
            }
        } catch (Throwable ignored) {
        }
        return Optional.empty();
    }

    @Override
    public Optional<InputStream> openEmbeddedModResource(String resourcePath) throws IOException {
        if (resourcePath == null || resourcePath.isBlank()) {
            return Optional.empty();
        }
        String normalized = resourcePath.startsWith("/") ? resourcePath.substring(1) : resourcePath;
        if (normalized.isEmpty()) {
            return Optional.empty();
        }
        InputStream clStream = ChiffonUpdaterMod.class.getClassLoader().getResourceAsStream(normalized);
        if (clStream != null) {
            return Optional.of(clStream);
        }
        Optional<Path> selfPathOpt = locateSelfModJar();
        if (selfPathOpt.isPresent()) {
            Path selfPath = selfPathOpt.get();
            if (Files.isDirectory(selfPath)) {
                Path candidate = selfPath.resolve(normalized).normalize();
                if (candidate.startsWith(selfPath) && Files.isRegularFile(candidate)) {
                    return Optional.of(Files.newInputStream(candidate));
                }
            } else if (Files.isRegularFile(selfPath)) {
                try (ZipFile zf = new ZipFile(selfPath.toFile())) {
                    ZipEntry entry = zf.getEntry(normalized);
                    if (entry != null && !entry.isDirectory()) {
                        try (InputStream in = zf.getInputStream(entry)) {
                            return Optional.of(new ByteArrayInputStream(in.readAllBytes()));
                        }
                    }
                }
            }
        }
        return Optional.empty();
    }

    @Override
    public String currentLocale() {
        try {
            Minecraft mc = Minecraft.getInstance();
            if (mc != null && mc.getLanguageManager() != null && mc.getLanguageManager().getSelected() != null) {
                return mc.getLanguageManager().getSelected().toLowerCase(Locale.ROOT);
            }
        } catch (Throwable ignored) {
        }
        return "en_us";
    }

    @Override
    public void requestClientShutdown() {
        try {
            Minecraft mc = Minecraft.getInstance();
            if (mc != null) {
                mc.stop();
            }
        } catch (Throwable ignored) {
        }
    }

    @Override
    public void requestResourcePackReload() {
        try {
            Minecraft mc = Minecraft.getInstance();
            if (mc != null) {
                mc.reloadResourcePacks();
            }
        } catch (Throwable ignored) {
        }
    }
}
