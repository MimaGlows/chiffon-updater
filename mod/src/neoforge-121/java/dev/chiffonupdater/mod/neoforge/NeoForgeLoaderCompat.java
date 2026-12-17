package dev.chiffonupdater.mod.neoforge;

import net.neoforged.api.distmarker.Dist;
import net.neoforged.fml.loading.FMLLoader;
import net.neoforged.fml.loading.FMLPaths;
import net.neoforged.fml.loading.LoadingModList;

import java.nio.file.Path;

/**
 * NeoForge 1.21.1 FML lookup adapter (strictly ZERO {@code net.minecraft.*} / {@code com.mojang.*} references).
 */
public final class NeoForgeLoaderCompat {
    private NeoForgeLoaderCompat() {
    }

    public static Path gameDir() {
        return FMLPaths.GAMEDIR.get();
    }

    public static boolean isClientDist() {
        return FMLLoader.getDist() == Dist.CLIENT;
    }

    public static boolean isModLoadedInLoadingList(String modId) {
        try {
            LoadingModList list = LoadingModList.get();
            return list != null && list.getModFileById(modId) != null;
        } catch (Throwable ignored) {
            return false;
        }
    }
}
