package dev.chiffonupdater.mod.fabric.compat;

import com.terraformersmc.modmenu.api.ConfigScreenFactory;
import com.terraformersmc.modmenu.api.ModMenuApi;
import dev.chiffonupdater.mod.client.ui.ConfigWarningScreen;
import dev.chiffonupdater.mod.fabric.client.FabricClientBootstrap;

/**
 * Strictly isolated lazy-loaded Mod Menu integration ({@code entrypoints.modmenu}).
 *
 * <p>HARD INVARIANT: This class must NEVER be imported or statically referenced by any other class
 * in the codebase so that running without Mod Menu installed never triggers {@link ClassNotFoundException}.
 * All entries into {@code ChiffonConfigScreen} are routed through {@link ConfigWarningScreen} (REQ-MENU-001).
 */
public final class ChiffonModMenuIntegration implements ModMenuApi {
    @Override
    public ConfigScreenFactory<?> getModConfigScreenFactory() {
        return parent -> ConfigWarningScreen.create(parent, FabricClientBootstrap.requireController());
    }
}
