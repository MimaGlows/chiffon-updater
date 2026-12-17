package dev.chiffonupdater.mod.fabric.client.resource;

/**
 * Pure decision policy for conditional self-mounted built-in resources under Route A (zero Fabric API).
 *
 * <p>Whenever either {@code fabric-resource-loader-v0} or {@code fabric-resource-loader-v1} is present,
 * Chiffon yields 100% to Fabric API's native {@code ModResourcePackCreator} to avoid duplicate packs.
 * Only in a bare Fabric Loader environment (neither resource loader installed) does Chiffon register
 * its own minimal read-only built-in resource pack so {@code assets/chiffon_updater/lang/*.json} and
 * {@code textures/gui/chiffon_icon.png} load natively.
 */
public final class SelfBuiltinPackPolicy {
    public static final String FABRIC_RESOURCE_LOADER_V0 = "fabric-resource-loader-v0";
    public static final String FABRIC_RESOURCE_LOADER_V1 = "fabric-resource-loader-v1";

    private SelfBuiltinPackPolicy() {
    }

    public static boolean shouldActivateSelfPack(boolean hasResourceLoaderV0, boolean hasResourceLoaderV1) {
        return !hasResourceLoaderV0 && !hasResourceLoaderV1;
    }
}
