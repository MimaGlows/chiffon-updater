package dev.chiffonupdater.client;

import dev.chiffonupdater.client.ui.ChiffonMenuRouter;
import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * Pure-Java unit tests for REQ-MENU-001 routing, mandatory config warning decision logic,
 * and TitleScreen brand icon geometry.
 */
class ChiffonMenuRouterTest {

    @Test
    void menuRoutingHandlesRepairFallbackOptionalStatesAndMandatoryConfigWarning() {
        assertEquals(
                ChiffonMenuRouter.RouteTarget.CHANGELOG_MODAL,
                ChiffonMenuRouter.resolveAction(ChiffonMenuRouter.MenuAction.CHANGELOG, false, false, false)
        );
        assertEquals(
                ChiffonMenuRouter.RouteTarget.SETUP_WIZARD,
                ChiffonMenuRouter.resolveAction(ChiffonMenuRouter.MenuAction.REPAIR, false, false, false)
        );
        assertEquals(
                ChiffonMenuRouter.RouteTarget.START_REPAIR_AND_LOADING,
                ChiffonMenuRouter.resolveAction(ChiffonMenuRouter.MenuAction.REPAIR, true, false, false)
        );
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
        assertEquals(
                ChiffonMenuRouter.RouteTarget.CONFIG_WARNING_GATE,
                ChiffonMenuRouter.resolveAction(ChiffonMenuRouter.MenuAction.SETTINGS, true, true, true)
        );
        assertEquals(
                ChiffonMenuRouter.RouteTarget.CONFIG_WARNING_GATE,
                ChiffonMenuRouter.resolveAction(ChiffonMenuRouter.MenuAction.SETTINGS, false, false, false)
        );
        assertEquals(
                ChiffonMenuRouter.RouteTarget.OPEN_GITHUB_CONFIRM,
                ChiffonMenuRouter.resolveAction(ChiffonMenuRouter.MenuAction.GITHUB, true, false, false)
        );
        assertEquals("https://github.com/MimaGlows/chiffon-updater", ChiffonMenuRouter.GITHUB_URL);
        assertEquals("\u00A9 2026 MimaGlows", ChiffonMenuRouter.COPYRIGHT_TEXT);
    }

    @Test
    void configWarningGateRequiresExplicitContinue() {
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
    }

    @Test
    void titleIconBoundsStaySquareAndInsideSafeTopRightAcrossResolutions() {
        for (int[] res : new int[][]{{427, 240}, {854, 480}, {1280, 720}, {1920, 1080}}) {
            int[] b = ChiffonMenuRouter.computeTitleIconBounds(res[0], res[1], 20);
            assertEquals(b[2], b[3], "Title icon button must remain square");
            assertTrue(b[0] >= 6 && b[0] + b[2] <= res[0], "Icon X out of bounds at " + res[0] + "x" + res[1]);
            assertTrue(b[1] >= 4 && b[1] + b[3] <= res[1], "Icon Y out of bounds at " + res[0] + "x" + res[1]);
        }
    }
}
