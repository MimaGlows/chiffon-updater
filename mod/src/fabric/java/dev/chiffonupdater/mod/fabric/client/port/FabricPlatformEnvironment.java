package dev.chiffonupdater.mod.fabric.client.port;

import dev.chiffonupdater.client.port.PlatformEnvironment;
import dev.chiffonupdater.core.ChiffonCore;
import dev.chiffonupdater.core.mod.ModLoaderType;
import dev.chiffonupdater.mod.fabric.ChiffonFabricClientEntry;
import net.fabricmc.loader.api.FabricLoader;
import net.fabricmc.loader.api.ModContainer;
import net.fabricmc.loader.api.metadata.ModOrigin;
import net.minecraft.client.Minecraft;

import java.io.ByteArrayInputStream;
import java.io.IOException;
import java.io.InputStream;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;
import java.util.Locale;
import java.util.Optional;
import java.util.zip.ZipEntry;
import java.util.zip.ZipFile;

/**
 * Fabric {@link PlatformEnvironment} implementation backed solely by {@link FabricLoader}
 * (zero Fabric API dependency).
 */
public final class FabricPlatformEnvironment implements PlatformEnvironment {
    private final Path gameDir;
    private final String modVersion;

    public FabricPlatformEnvironment() {
        this.gameDir = FabricLoader.getInstance().getGameDir().toAbsolutePath().normalize();
        String ver = resolveModVersion();
        this.modVersion = (ver == null || ver.isBlank()) ? "dev" : ver.trim();
    }

    public FabricPlatformEnvironment(Path gameDir, String modVersion) {
        this.gameDir = gameDir.toAbsolutePath().normalize();
        this.modVersion = (modVersion == null || modVersion.isBlank()) ? "dev" : modVersion.trim();
    }

    private static String resolveModVersion() {
        try {
            return FabricLoader.getInstance()
                    .getModContainer(ChiffonCore.MOD_ID)
                    .map(c -> c.getMetadata().getVersion().getFriendlyString())
                    .orElse("dev");
        } catch (Throwable ignored) {
            return "dev";
        }
    }

    @Override
    public Path gameDirectory() {
        return gameDir;
    }

    @Override
    public String minecraftVersion() {
        try {
            return FabricLoader.getInstance()
                    .getModContainer("minecraft")
                    .map(c -> c.getMetadata().getVersion().getFriendlyString())
                    .orElse("");
        } catch (Throwable ignored) {
            return "";
        }
    }

    @Override
    public ModLoaderType loaderType() {
        return ModLoaderType.FABRIC;
    }

    @Override
    public String loaderVersion() {
        try {
            return FabricLoader.getInstance()
                    .getModContainer("fabricloader")
                    .map(c -> c.getMetadata().getVersion().getFriendlyString())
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
            return FabricLoader.getInstance().isModLoaded(modId);
        } catch (Throwable ignored) {
            return false;
        }
    }

    @Override
    public Optional<Path> locateSelfModJar() {
        try {
            Optional<ModContainer> containerOpt = FabricLoader.getInstance().getModContainer(ChiffonCore.MOD_ID);
            if (containerOpt.isPresent()) {
                ModOrigin origin = containerOpt.get().getOrigin();
                if (origin != null && origin.getKind() == ModOrigin.Kind.PATH) {
                    List<Path> paths = origin.getPaths();
                    if (paths != null && !paths.isEmpty() && paths.get(0) != null) {
                        return Optional.of(paths.get(0).toAbsolutePath().normalize());
                    }
                }
            }
        } catch (Throwable ignored) {
        }
        try {
            var cs = ChiffonFabricClientEntry.class.getProtectionDomain().getCodeSource();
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
        try {
            Optional<ModContainer> containerOpt = FabricLoader.getInstance().getModContainer(ChiffonCore.MOD_ID);
            if (containerOpt.isPresent()) {
                Optional<Path> found = containerOpt.get().findPath(normalized);
                if (found.isPresent() && Files.isRegularFile(found.get())) {
                    return Optional.of(Files.newInputStream(found.get()));
                }
            }
        } catch (IOException e) {
            throw e;
        } catch (RuntimeException ignored) {
        }
        Optional<Path> selfJar = locateSelfModJar();
        if (selfJar.isPresent() && Files.isRegularFile(selfJar.get())) {
            try (ZipFile zf = new ZipFile(selfJar.get().toFile())) {
                ZipEntry entry = zf.getEntry(normalized);
                if (entry != null && !entry.isDirectory()) {
                    try (InputStream in = zf.getInputStream(entry)) {
                        return Optional.of(new ByteArrayInputStream(in.readAllBytes()));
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
