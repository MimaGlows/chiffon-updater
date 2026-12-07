package dev.chiffonupdater.neoforge;

import dev.chiffonupdater.neoforge.client.ui.CollapsibleAnnouncementController;
import dev.chiffonupdater.neoforge.client.ui.bg.SlideshowMotionController;
import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * Pure-Java unit tests for v0.2.1 NeoForge UI motion &amp; interaction state machines:
 * <ul>
 *   <li>{@link SlideshowMotionController}: {@code easeOutExpo}, dual-slot displacement/alpha choreography,
 *       inner UV parallax, infinite same-direction loop, mouse drag {@code 15%} / Flick commit &amp; snap-back,
 *       auto-timer reset, and seamless mid-animation interruption continuity</li>
 *   <li>{@link CollapsibleAnnouncementController}: {@code 0.28s easeOutExpo}, default collapsed + version-change
 *       auto-expand + session-remembered collapse, bottom HUD clearance, and click/scroll hit-test isolation</li>
 * </ul>
 */
class SlideshowAndAnnouncementUiLogicTest {

    @Test
    void easeOutExpoBoundaryAndStrictMonotonicity() {
        assertEquals(0.0, SlideshowMotionController.easeOutExpo(-0.5), 1e-9);
        assertEquals(0.0, SlideshowMotionController.easeOutExpo(0.0), 1e-9);
        assertEquals(1.0, SlideshowMotionController.easeOutExpo(1.0), 1e-9);
        assertEquals(1.0, SlideshowMotionController.easeOutExpo(1.5), 1e-9);

        double prev = 0.0;
        for (int i = 1; i <= 20; i++) {
            double t = i / 20.0;
            double v = SlideshowMotionController.easeOutExpo(t);
            assertTrue(v > prev, "easeOutExpo must be strictly increasing at t=" + t);
            prev = v;
        }
        // Fast attack characteristic: at t=0.2, easeOutExpo(0.2) = 1 - 2^-2 = 0.75
        assertEquals(0.75, SlideshowMotionController.easeOutExpo(0.2), 1e-6);
    }

    @Test
    void dualSlotChoreographyParallaxAndInfiniteSameDirectionWrap() {
        long t0 = 1_000_000_000L;
        SlideshowMotionController ctrl = new SlideshowMotionController(3, 6000L, 520L);
        assertEquals(SlideshowMotionController.DEFAULT_DURATION_NANOS, ctrl.transitionDurationNanos());
        ctrl.sample(t0);

        // Next: 0 -> 1
        assertTrue(ctrl.triggerNext(t0));
        var start = ctrl.sample(t0);
        assertEquals(SlideshowMotionController.Mode.TRANSITIONING, start.mode());
        assertEquals(1, start.primarySlideIndex());
        assertEquals(0, start.secondarySlideIndex());
        assertEquals(0.35, start.primaryOffsetRatio(), 1e-6);
        assertEquals(0.0, start.primaryAlpha(), 1e-6);
        assertEquals(0.0, start.secondaryOffsetRatio(), 1e-6);
        assertEquals(1.0, start.secondaryAlpha(), 1e-6);

        // Mid-flight: outgoing moves toward -20% & fades faster (0.35s); incoming moves +35%->0 & parallax opposes displacement
        var mid = ctrl.sample(t0 + 200_000_000L);
        assertTrue(mid.secondaryOffsetRatio() < 0.0 && mid.secondaryOffsetRatio() >= -0.20);
        assertTrue(mid.primaryOffsetRatio() > 0.0 && mid.primaryOffsetRatio() < 0.35);
        assertTrue(mid.primaryAlpha() > 0.5);
        assertTrue(mid.secondaryAlpha() < 0.15);
        // Parallax must be opposite sign to displacement
        assertEquals(-mid.primaryOffsetRatio() * SlideshowMotionController.INNER_PARALLAX_FACTOR, mid.primaryUvParallaxRatio(), 1e-9);
        assertEquals(-mid.secondaryOffsetRatio() * SlideshowMotionController.INNER_PARALLAX_FACTOR, mid.secondaryUvParallaxRatio(), 1e-9);

        // At 0.36s (> 0.35s), outgoing alpha is already fully 0 while incoming is still settling
        var afterOutFade = ctrl.sample(t0 + 360_000_000L);
        assertEquals(0.0, afterOutFade.secondaryAlpha(), 1e-6);
        assertTrue(afterOutFade.primaryAlpha() > 0.99);

        // Completion at 0.52s
        var done = ctrl.sample(t0 + 520_000_000L);
        assertEquals(SlideshowMotionController.Mode.IDLE, done.mode());
        assertEquals(1, done.primarySlideIndex());
        assertEquals(0.0, done.primaryOffsetRatio(), 1e-9);
        assertFalse(done.hasSecondary());

        // Advance to slide 2, then wrap 2 -> 0 in SAME forward direction (+1: enters from right +0.35!)
        long t1 = t0 + 1_000_000_000L;
        ctrl.triggerNext(t1);
        ctrl.sample(t1 + 600_000_000L);
        assertEquals(2, ctrl.currentIndex());

        long t2 = t1 + 1_000_000_000L;
        ctrl.triggerNext(t2);
        var wrapForward = ctrl.sample(t2);
        assertEquals(0, wrapForward.primarySlideIndex(), "2 -> 0 must wrap to 0");
        assertEquals(2, wrapForward.secondarySlideIndex());
        assertEquals(0.35, wrapForward.primaryOffsetRatio(), 1e-6, "2 -> 0 must enter from right (+0.35), never rewind!");

        // Settle at 0, then Prev: 0 -> 2 in SAME reverse direction (-1: enters from left -0.35!)
        long t3 = t2 + 600_000_000L;
        ctrl.sample(t3);
        ctrl.triggerPrev(t3);
        var wrapBackward = ctrl.sample(t3);
        assertEquals(2, wrapBackward.primarySlideIndex(), "0 -> 2 must wrap to N-1");
        assertEquals(0, wrapBackward.secondarySlideIndex());
        assertEquals(-0.35, wrapBackward.primaryOffsetRatio(), 1e-6, "0 -> 2 must enter from left (-0.35)");
    }

    @Test
    void mouseDragDistanceThresholdFlickVelocityElasticSnapBackAndMidAnimationInterruption() {
        long t0 = 5_000_000_000L;
        SlideshowMotionController ctrl = new SlideshowMotionController(4, 6000L, 520L);
        ctrl.sample(t0);

        // 1. Sub-threshold slow drag (10% < 15%) -> elastic snap-back to slide 0
        assertTrue(ctrl.beginDrag(500.0, 1000, t0));
        ctrl.updateDrag(400.0, 1000, t0 + 400_000_000L); // -10%, slow velocity
        boolean committedSlow = ctrl.endDrag(400.0, 1000, t0 + 500_000_000L);
        assertFalse(committedSlow, "Slow 10% drag must snap back");
        assertEquals(SlideshowMotionController.Mode.SNAP_BACK, ctrl.mode());
        assertEquals(0, ctrl.currentIndex());
        var snapped = ctrl.sample(t0 + 900_000_000L);
        assertEquals(SlideshowMotionController.Mode.IDLE, snapped.mode());
        assertEquals(0, snapped.primarySlideIndex());

        // 2. Distance threshold drag (-18% >= 15%) -> commits to slide 1
        long t1 = t0 + 1_000_000_000L;
        ctrl.beginDrag(500.0, 1000, t1);
        ctrl.updateDrag(320.0, 1000, t1 + 300_000_000L);
        assertTrue(ctrl.endDrag(320.0, 1000, t1 + 320_000_000L), ">= 15% drag must commit");
        assertEquals(1, ctrl.currentIndex());
        ctrl.sample(t1 + 900_000_000L);

        // 3. Fast Flick (only 5% distance over 40ms -> 1.25 viewport/sec >= 0.65) -> commits to slide 2
        long t2 = t1 + 1_000_000_000L;
        ctrl.beginDrag(500.0, 1000, t2);
        ctrl.updateDrag(450.0, 1000, t2 + 40_000_000L);
        assertTrue(ctrl.endDrag(450.0, 1000, t2 + 40_000_000L), "High-velocity Flick must commit even below 15% distance");
        assertEquals(2, ctrl.currentIndex());

        // 4. Mid-animation seamless interruption: interrupt at +120ms and verify zero position/alpha jump
        long tInterrupt = t2 + 160_000_000L;
        var beforeInterrupt = ctrl.sample(tInterrupt);
        assertEquals(SlideshowMotionController.Mode.TRANSITIONING, beforeInterrupt.mode());
        assertEquals(2, beforeInterrupt.primarySlideIndex());

        assertTrue(ctrl.triggerNext(tInterrupt)); // 2 -> 3 while 1 -> 2 is mid-flight
        var atInterrupt = ctrl.sample(tInterrupt);
        assertEquals(3, atInterrupt.primarySlideIndex());
        assertEquals(2, atInterrupt.secondarySlideIndex(), "Previous entering slide must become outgoing");
        assertEquals(beforeInterrupt.primaryOffsetRatio(), atInterrupt.secondaryOffsetRatio(), 1e-6,
                "Interrupted slide must continue smoothly from its exact live offset");
        assertEquals(beforeInterrupt.primaryAlpha(), atInterrupt.secondaryAlpha(), 1e-6,
                "Interrupted slide must continue smoothly from its exact live alpha");
    }

    @Test
    void collapsibleAnnouncementAnimationVersionAutoExpandSessionMemoryAndBoundsIsolation() {
        long t0 = 1_000_000_000L;
        CollapsibleAnnouncementController ann = new CollapsibleAnnouncementController();
        assertFalse(ann.isExpanded(), "Collapsed by default");
        assertEquals(0.0, ann.currentOpenProgress(t0), 1e-9);

        // Same version -> stays collapsed
        ann.syncVersionContext("0.2.1", "0.2.1", true, t0);
        assertFalse(ann.isExpanded());

        // New version detected -> auto-expands once over 0.28s easeOutExpo
        ann.syncVersionContext("0.2.0", "0.2.1", true, t0);
        assertTrue(ann.isExpanded());
        double midProgress = ann.currentOpenProgress(t0 + 100_000_000L);
        assertTrue(midProgress > 0.5 && midProgress < 1.0);
        assertEquals(1.0, ann.currentOpenProgress(t0 + 280_000_000L), 1e-9);

        // Layout bounds must stay strictly above bottom progress HUD (BOTTOM_SAFE_RESERVE_PX = 76)
        for (int[] res : new int[][]{{427, 240}, {640, 360}, {1280, 720}}) {
            int w = res[0], h = res[1];
            var layout = ann.computeLayout(w, h, 14, 14, 180, t0 + 280_000_000L);
            assertTrue(layout.pill().x() >= 0 && layout.pill().x() + layout.pill().width() <= w);
            assertTrue(layout.cardMaxBounds().y() + layout.cardMaxBounds().height() <= h - CollapsibleAnnouncementController.BOTTOM_SAFE_RESERVE_PX,
                    "Expanded card must never overlap bottom progress/settings HUD at " + w + "x" + h);

            // Click inside expanded card is consumed (does NOT toggle pill and blocks background slideshow)
            double cardCenterX = layout.activeCardBounds().x() + layout.activeCardBounds().width() / 2.0;
            double cardCenterY = layout.activeCardBounds().y() + layout.activeCardBounds().height() / 2.0;
            assertTrue(ann.shouldConsumeScroll(cardCenterX, cardCenterY, layout));
            assertTrue(ann.handleMouseClick(cardCenterX, cardCenterY, layout, t0 + 300_000_000L));
            assertTrue(ann.isExpanded(), "Clicking card body must not collapse announcement");

            // Click outside pill & card is NOT consumed (passes through to background slideshow)
            assertFalse(ann.shouldConsumeScroll(20.0, h / 2.0, layout));
            assertFalse(ann.handleMouseClick(20.0, h / 2.0, layout, t0 + 300_000_000L));
        }

        // User manually clicks pill -> collapses and remembers decision across subsequent syncVersionContext calls
        var layoutExpanded = ann.computeLayout(640, 360, 14, 14, 180, t0 + 400_000_000L);
        double pillX = layoutExpanded.pill().x() + 10.0;
        double pillY = layoutExpanded.pill().y() + 10.0;
        assertTrue(ann.handleMouseClick(pillX, pillY, layoutExpanded, t0 + 500_000_000L));
        assertFalse(ann.isExpanded());
        assertTrue(ann.userToggledInSession());

        // Re-syncing version context in the same session must NOT override user's manual collapse
        ann.syncVersionContext("0.2.0", "0.2.2", true, t0 + 600_000_000L);
        assertFalse(ann.isExpanded(), "User manual collapse must be remembered for the session");
        assertEquals(0.0, ann.currentOpenProgress(t0 + 900_000_000L), 1e-9);
    }
}
