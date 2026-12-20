package dev.chiffonupdater.mod.fabric.client.resource;

import dev.chiffonupdater.core.ChiffonCore;
import net.fabricmc.loader.api.FabricLoader;
import net.fabricmc.loader.api.ModContainer;
import net.minecraft.network.chat.Component;
import net.minecraft.server.packs.PackLocationInfo;
import net.minecraft.server.packs.PackSelectionConfig;
import net.minecraft.server.packs.PackType;
import net.minecraft.server.packs.PathPackResources;
import net.minecraft.server.packs.repository.Pack;
import net.minecraft.server.packs.repository.PackSource;
import net.minecraft.server.packs.repository.RepositorySource;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.io.UncheckedIOException;
import java.nio.file.FileSystemNotFoundException;
import java.nio.file.Files;
import java.nio.file.InvalidPathException;
import java.nio.file.Path;
import java.util.List;
import java.util.Optional;
import java.util.function.Consumer;

/**
 * Minimal read-only {@link RepositorySource} exposing ONLY {@code chiffon_updater}'s own bundled
 * {@code assets/chiffon_updater/} and {@code pack.mcmeta} when running on bare Fabric Loader
 * without {@code fabric-resource-loader-v0} or {@code fabric-resource-loader-v1}.
 */
public final class SelfBuiltinResourcePackSource implements RepositorySource {
    public static final String PACK_ID = ChiffonCore.MOD_ID + ":builtin_resources";
    private static final Logger LOGGER = LoggerFactory.getLogger(SelfBuiltinResourcePackSource.class);

    private SelfBuiltinResourcePackSource() {
    }

    public static RepositorySource create() {
        return new SelfBuiltinResourcePackSource();
    }

    @Override
    public void loadPacks(Consumer<Pack> consumer) {
        if (consumer == null) {
            return;
        }
        Optional<Path> rootOpt = locateSelfResourceRoot();
        if (rootOpt.isEmpty()) {
            LOGGER.warn("[Chiffon Updater] Unable to locate bundled pack.mcmeta + assets/{} root in ModContainer; "
                    + "skipping self-mounted built-in resource pack.", ChiffonCore.MOD_ID);
            return;
        }
        Path rootPath = rootOpt.get();
        PackLocationInfo info = new PackLocationInfo(
                PACK_ID,
                Component.literal(ChiffonCore.DISPLAY_NAME),
                PackSource.BUILT_IN,
                Optional.empty()
        );
        Pack.ResourcesSupplier resourcesSupplier = new PathPackResources.PathResourcesSupplier(rootPath);
        // required=true ensures PackRepository.rebuildSelected always selects it even when options.txt omits it;
        // BOTTOM keeps it below user/modpack override resource packs; fixedPosition=true prevents accidental removal.
        PackSelectionConfig selectionConfig = new PackSelectionConfig(true, Pack.Position.BOTTOM, true);

        Pack pack = Pack.readMetaAndCreate(info, resourcesSupplier, PackType.CLIENT_RESOURCES, selectionConfig);
        if (pack == null) {
            LOGGER.warn("[Chiffon Updater] Pack.readMetaAndCreate returned null for self-mounted resource root '{}'; "
                    + "skipping registration to avoid null pack entry.", rootPath);
            return;
        }
        consumer.accept(pack);
    }

    /**
     * Locates the root {@link Path} containing BOTH {@code pack.mcmeta} AND {@code assets/chiffon_updater}
     * across single-root production JARs ({@code ZipPath}) and multi-root Loom dev {@code runClient} environments.
     */
    public static Optional<Path> locateResourceRoot(List<Path> rootPaths) {
        if (rootPaths == null || rootPaths.isEmpty()) {
            return Optional.empty();
        }
        for (Path root : rootPaths) {
            if (root == null) {
                continue;
            }
            try {
                Path mcmeta = root.resolve("pack.mcmeta");
                Path assetsNs = root.resolve("assets").resolve(ChiffonCore.MOD_ID);
                if (Files.isRegularFile(mcmeta) && Files.isDirectory(assetsNs)) {
                    return Optional.of(root);
                }
            } catch (InvalidPathException | FileSystemNotFoundException | SecurityException | UncheckedIOException e) {
                LOGGER.warn("[Chiffon Updater] Skipping unreadable resource root '{}': {}", root, e.getMessage());
            }
        }
        return Optional.empty();
    }

    private static Optional<Path> locateSelfResourceRoot() {
        try {
            Optional<ModContainer> containerOpt = FabricLoader.getInstance().getModContainer(ChiffonCore.MOD_ID);
            if (containerOpt.isEmpty()) {
                return Optional.empty();
            }
            return locateResourceRoot(containerOpt.get().getRootPaths());
        } catch (IllegalStateException | FileSystemNotFoundException | SecurityException | UncheckedIOException e) {
            LOGGER.warn("[Chiffon Updater] Failed querying FabricLoader for self resource root: {}", e.getMessage());
            return Optional.empty();
        }
    }
}
