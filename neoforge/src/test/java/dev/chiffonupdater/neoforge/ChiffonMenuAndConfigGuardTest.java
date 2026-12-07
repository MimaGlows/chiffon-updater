package dev.chiffonupdater.neoforge;

import dev.chiffonupdater.neoforge.client.ui.ChiffonConfigScreen;
import dev.chiffonupdater.neoforge.client.ui.ChiffonIconButton;
import dev.chiffonupdater.neoforge.client.ui.ChiffonMenuRouter;
import org.junit.jupiter.api.Test;

import java.io.InputStream;
import java.lang.reflect.Constructor;
import java.lang.reflect.Modifier;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * Pure-Java unit tests for REQ-MENU-001 (v0.2.2):
 * single TitleScreen icon geometry &amp; bundled icon texture, {@link ChiffonMenuRouter} action routing,
 * mandatory {@link dev.chiffonupdater.neoforge.client.ui.ConfigWarningScreen} enforcement, GitHub URL,
 * and fixed {@code © 2026 MimaGlows} copyright branding.
 */
class ChiffonMenuAndConfigGuardTest {

    @Test
    void menuRoutingHandlesRepairFallbackOptionalStatesAndMandatoryConfigWarning() {
        // 1. Changelog always opens ChangelogModal
        assertEquals(
                ChiffonMenuRouter.RouteTarget.CHANGELOG_MODAL,
                ChiffonMenuRouter.resolveAction(ChiffonMenuRouter.MenuAction.CHANGELOG, false, false, false)
        );

        // 2. Repair without config -> Setup Wizard; with config -> Start Repair & Loading screen
        assertEquals(
                ChiffonMenuRouter.RouteTarget.SETUP_WIZARD,
                ChiffonMenuRouter.resolveAction(ChiffonMenuRouter.MenuAction.REPAIR, false, false, false)
        );
        assertEquals(
                ChiffonMenuRouter.RouteTarget.START_REPAIR_AND_LOADING,
                ChiffonMenuRouter.resolveAction(ChiffonMenuRouter.MenuAction.REPAIR, true, false, false)
        );

        // 3. Optional Content routing: items > legacy groups > unavailable
        assertEquals(
                ChiffonMenuRouter.RouteTarget.OPTIONAL_ITEMS_SCREEN,
                ChiffonMenuRouter.resolveAction(ChiffonMenuRouter.MenuAction.OPTIONAL_CONTENT, true, true, true)
        );
        assertEquals(
                ChiffonMenuRouter.RouteTarget.OPTIONAL_GROUPS_SCREEN,
                ChiffonMenuRouter.resolveAction(ChiffonMenuRouter.MenuAction.OPTIONAL_CONTENT, true, false, true)
        );
        assertEquals(
                ChiffonMenuRouter.RouteTarget.OPTIONAL_UNAVAILABLE,
                ChiffonMenuRouter.resolveAction(ChiffonMenuRouter.MenuAction.OPTIONAL_CONTENT, true, false, false)
        );

        // 4. Settings ALWAYS routes through ConfigWarningScreen, never directly to ChiffonConfigScreen
        assertEquals(
                ChiffonMenuRouter.RouteTarget.CONFIG_WARNING_GATE,
                ChiffonMenuRouter.resolveAction(ChiffonMenuRouter.MenuAction.SETTINGS, true, true, true)
        );
        assertEquals(
                ChiffonMenuRouter.RouteTarget.CONFIG_WARNING_GATE,
                ChiffonMenuRouter.resolveAction(ChiffonMenuRouter.MenuAction.SETTINGS, false, false, false)
        );

        // 5. GitHub opens ConfirmLinkScreen with exact URL & copyright constants
        assertEquals(
                ChiffonMenuRouter.RouteTarget.OPEN_GITHUB_CONFIRM,
                ChiffonMenuRouter.resolveAction(ChiffonMenuRouter.MenuAction.GITHUB, true, false, false)
        );
        assertEquals("https://github.com/MimaGlows/chiffon-updater", ChiffonMenuRouter.GITHUB_URL);
        assertEquals("\u00A9 2026 MimaGlows", ChiffonMenuRouter.COPYRIGHT_TEXT);
    }

    @Test
    void configWarningGateRequiresExplicitContinueAndConstructorIsNotPublic() {
        assertEquals(
                ChiffonMenuRouter.ConfigGateOutcome.RETURN_TO_PARENT,
                ChiffonMenuRouter.resolveConfigWarning(ChiffonMenuRouter.ConfigWarningDecision.CANCEL)
        );
        assertEquals(
                ChiffonMenuRouter.ConfigGateOutcome.RETURN_TO_PARENT,
                ChiffonMenuRouter.resolveConfigWarning(null)
        );
        assertEquals(
                ChiffonMenuRouter.ConfigGateOutcome.OPEN_CONFIG_SCREEN,
                ChiffonMenuRouter.resolveConfigWarning(ChiffonMenuRouter.ConfigWarningDecision.CONFIRM_CONTINUE)
        );

        // Compile-time encapsulation check: no public constructor on ChiffonConfigScreen so external packages cannot bypass ConfigWarningScreen
        for (Constructor<?> ctor : ChiffonConfigScreen.class.getDeclaredConstructors()) {
            assertFalse(Modifier.isPublic(ctor.getModifiers()),
                    "ChiffonConfigScreen constructor must NOT be public (all entries must pass through ConfigWarningScreen)");
        }
    }

    @Test
    void titleIconBoundsStaySquareAndInsideSafeTopRightAcrossResolutionsAndTextureExists() throws Exception {
        for (int[] res : new int[][]{{427, 240}, {854, 480}, {1280, 720}, {1920, 1080}}) {
            int[] b = ChiffonMenuRouter.computeTitleIconBounds(res[0], res[1], ChiffonIconButton.DEFAULT_SIZE);
            assertEquals(b[2], b[3], "Title icon button must remain square");
            assertTrue(b[0] >= 6 && b[0] + b[2] <= res[0], "Icon X out of bounds at " + res[0] + "x" + res[1]);
            assertTrue(b[1] >= 4 && b[1] + b[3] <= res[1], "Icon Y out of bounds at " + res[0] + "x" + res[1]);
        }

        // Bundled GUI texture exists and has valid PNG magic header
        try (InputStream in = ChiffonIconButton.class.getClassLoader()
                .getResourceAsStream("assets/chiffon_updater/textures/gui/chiffon_icon.png")) {
            assertNotNull(in, "Missing bundled textures/gui/chiffon_icon.png");
            byte[] header = in.readNBytes(8);
            assertEquals(8, header.length);
            assertEquals((byte) 0x89, header[0]);
            assertEquals((byte) 0x50, header[1]);
            assertEquals((byte) 0x4E, header[2]);
            assertEquals((byte) 0x47, header[3]);
        }
    }
}
