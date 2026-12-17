package dev.chiffonupdater.mod.client.port;

import dev.chiffonupdater.client.port.TranslationProvider;
import net.minecraft.locale.Language;
import net.minecraft.network.chat.Component;

/**
 * Loader-agnostic Minecraft {@link Component#translatable} backed {@link TranslationProvider}.
 */
public final class MinecraftTranslationProvider implements TranslationProvider {
    public static final MinecraftTranslationProvider INSTANCE = new MinecraftTranslationProvider();

    private MinecraftTranslationProvider() {
    }

    @Override
    public String translate(String key, Object... args) {
        if (key == null) {
            return "";
        }
        return (args == null || args.length == 0)
                ? Component.translatable(key).getString()
                : Component.translatable(key, args).getString();
    }

    @Override
    public boolean hasKey(String key) {
        return key != null && Language.getInstance().has(key);
    }
}
