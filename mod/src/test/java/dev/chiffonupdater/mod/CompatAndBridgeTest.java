package dev.chiffonupdater.mod;

import dev.chiffonupdater.client.port.ClientLogger;
import dev.chiffonupdater.client.port.WebBackgroundBridge;
import dev.chiffonupdater.core.ChiffonCore;
import dev.chiffonupdater.core.config.BackgroundConfig;
import dev.chiffonupdater.core.security.HostPolicy;
import dev.chiffonupdater.mod.client.ui.bg.BackgroundRenderer;
import dev.chiffonupdater.mod.client.ui.bg.LayeredBackgroundController;
import dev.chiffonupdater.mod.client.ui.compat.ChiffonBaseScreen;
import dev.chiffonupdater.mod.client.ui.compat.ResourceIdCompat;
import dev.chiffonupdater.mod.client.ui.compat.UiCanvasAdapter;
import dev.chiffonupdater.mod.client.ui.compat.UiKeyEvent;
import dev.chiffonupdater.mod.client.ui.compat.UiPointerEvent;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.net.URI;
import java.nio.file.Path;
import java.util.List;
import java.util.Optional;
import java.util.concurrent.atomic.AtomicInteger;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;

/**
 * Shared compatibility tests for {@link ChiffonBaseScreen}, {@link ResourceIdCompat},
 * and pluggable {@link WebBackgroundBridge} graceful fallback when MCEF is absent.
 */
class CompatAndBridgeTest {

    @Test
    void chiffonBaseScreenTranslatesPointerAndKeyEventsCleanly() {
        UiPointerEvent pe = ChiffonBaseScreen.translatePointerEvent(120.5, 88.25, 0);
        assertEquals(120.5, pe.x());
        assertEquals(88.25, pe.y());
        assertEquals(0, pe.button());
        assertFalse(pe.doubleClick());

        UiKeyEvent ke = ChiffonBaseScreen.translateKeyEvent(257, 28, 2);
        assertEquals(257, ke.keyCode());
        assertEquals(28, ke.scanCode());
        assertEquals(2, ke.modifiers());
    }

    @Test
    void resourceIdCompatBuildsExpectedNamespaceAndPath() {
        ResourceIdCompat.Id id = ResourceIdCompat.of(ChiffonCore.MOD_ID, "textures/gui/chiffon_icon.png");
        assertEquals("chiffon_updater", id.namespace());
        assertEquals("textures/gui/chiffon_icon.png", id.path());
        assertEquals("chiffon_updater:textures/gui/chiffon_icon.png", id.nativeId().toString());
    }

    @Test
    void layeredBackgroundControllerFallsBackToSlideshowWhenWebBridgeUnavailable(@TempDir Path tempDir) {
        AtomicInteger fallbackDraws = new AtomicInteger(0);
        BackgroundRenderer stubFallback = new BackgroundRenderer() {
            @Override
            public void render(UiCanvasAdapter canvas, int screenWidth, int screenHeight, float partialTick) {
                fallbackDraws.incrementAndGet();
            }

            @Override
            public void close() {
            }
        };

        BackgroundConfig cfg = new BackgroundConfig(
                Optional.of(new BackgroundConfig.PrimaryMcefConfig(
                        BackgroundConfig.PrimaryMcefConfig.TYPE_MCEF,
                        BackgroundConfig.McefMode.REMOTE_URL,
                        null,
                        URI.create("https://cdn.example.com/bg.html"),
                        true,
                        30
                )),
                Optional.empty()
        );

        try (LayeredBackgroundController ctrl = new LayeredBackgroundController(
                tempDir,
                cfg,
                new HostPolicy(List.of("cdn.example.com")),
                false,
                true,
                ClientLogger.noop(),
                WebBackgroundBridge.unavailable(),
                stubFallback
        )) {
            ctrl.render(null, 854, 480, 0.0f);
            assertFalse(ctrl.isWebActive(), "Web layer must stay inactive when WebBackgroundBridge is unavailable");
            assertEquals(1, fallbackDraws.get(), "Fallback slideshow must render cleanly with zero errors");
        }
    }
}
