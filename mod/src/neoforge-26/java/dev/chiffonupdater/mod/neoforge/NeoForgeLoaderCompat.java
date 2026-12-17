package dev.chiffonupdater.mod.neoforge;

import net.neoforged.api.distmarker.Dist;
import net.neoforged.fml.loading.FMLLoader;
import net.neoforged.fml.loading.LoadingModList;

import java.nio.file.Path;

/**
 * NeoForge 26.x FML lookup adapter using {@code FMLLoader.getCurrent()}
 * (strictly ZERO {@code net.minecraft.*} / {@code com.mojang.*} references).
 */
public final class NeoForgeLoaderCompat {
    private NeoForgeLoaderCompat() {
    }

    public static Path gameDir() {
        return FMLLoader.getCurrent().getGameDir();
    }

    public static boolean isClientDist() {
        return FMLLoader.getCurrent().getDist() == Dist.CLIENT;
    }

    public static boolean isModLoadedInLoadingList(String modId) {
        try {
            LoadingModList list = FMLLoader.getCurrent().getLoadingModList();
            return list != null && list.getModFileById(modId) != null;
        } catch (Throwable ignored) {
            return false;
        }
    }
}
