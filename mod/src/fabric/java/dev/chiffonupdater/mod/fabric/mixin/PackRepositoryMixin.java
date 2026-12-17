package dev.chiffonupdater.mod.fabric.mixin;

import com.google.common.collect.ImmutableSet;
import dev.chiffonupdater.mod.fabric.client.resource.SelfBuiltinPackPolicy;
import dev.chiffonupdater.mod.fabric.client.resource.SelfBuiltinResourcePackSource;
import net.fabricmc.loader.api.FabricLoader;
import net.minecraft.client.resources.ClientPackSource;
import net.minecraft.server.packs.repository.PackRepository;
import net.minecraft.server.packs.repository.RepositorySource;
import org.spongepowered.asm.mixin.Final;
import org.spongepowered.asm.mixin.Mixin;
import org.spongepowered.asm.mixin.Mutable;
import org.spongepowered.asm.mixin.Shadow;
import org.spongepowered.asm.mixin.injection.At;
import org.spongepowered.asm.mixin.injection.Inject;
import org.spongepowered.asm.mixin.injection.callback.CallbackInfo;

import java.util.Set;

/**
 * Conditionally appends Chiffon's self-only built-in resource pack source to client {@link PackRepository}
 * instances ONLY when neither {@code fabric-resource-loader-v0} nor {@code fabric-resource-loader-v1}
 * is installed.
 *
 * <p>Dual guard:
 * <ol>
 *   <li>Immediately returns if Fabric API's resource loader (v0 or v1) is present, yielding 100% to Fabric API.</li>
 *   <li>Only activates on repositories containing {@link ClientPackSource}, never touching server data packs.</li>
 * </ol>
 */
@Mixin(PackRepository.class)
public abstract class PackRepositoryMixin {
    @Shadow
    @Final
    @Mutable
    private Set<RepositorySource> sources;

    @Inject(method = "<init>", at = @At("RETURN"))
    private void chiffon$appendSelfResourcePackIfBareFabric(RepositorySource[] initialSources, CallbackInfo ci) {
        FabricLoader loader = FabricLoader.getInstance();
        if (!SelfBuiltinPackPolicy.shouldActivateSelfPack(
                loader.isModLoaded(SelfBuiltinPackPolicy.FABRIC_RESOURCE_LOADER_V0),
                loader.isModLoaded(SelfBuiltinPackPolicy.FABRIC_RESOURCE_LOADER_V1))) {
            return;
        }
        if (this.sources == null) {
            return;
        }
        boolean isClientResourceRepo = false;
        for (RepositorySource source : this.sources) {
            if (source instanceof ClientPackSource) {
                isClientResourceRepo = true;
                break;
            }
        }
        if (!isClientResourceRepo) {
            return;
        }
        this.sources = ImmutableSet.<RepositorySource>builder()
                .addAll(this.sources)
                .add(SelfBuiltinResourcePackSource.create())
                .build();
    }
}
