package dev.chiffonupdater.neoforge.client.ui;

import dev.chiffonupdater.neoforge.client.ui.bg.SlideshowMotionController;

/**
 * Pure-Java state machine and layout/hit-test geometry for the collapsible update announcement pill and
 * expandable card on {@code UpdaterLoadingScreen} (zero Minecraft dependencies).
 *
 * <p>Guarantees:
 * <ul>
 *   <li>Uses {@link SlideshowMotionController#easeOutExpo(double)} over {@code 0.28s} for smooth expand/collapse</li>
 *   <li>Strictly constrains expanded card height above the bottom progress HUD and settings button</li>
 *   <li>Defaults to collapsed pill; automatically expands once when target version differs from installed version,
 *       and remembers manual collapse/expand state for the entire session</li>
 *   <li>Provides deterministic hit-test helpers so announcement clicks and scrolls are consumed strictly BEFORE
 *       background slideshow drag/navigation</li>
 * </ul>
 */
public final class CollapsibleAnnouncementController {
    public static final long ANIMATION_DURATION_NANOS = 280_000_000L; // 0.28s
    public static final int PILL_HEIGHT_PX = 20;
    public static final int PILL_TO_CARD_GAP_PX = 4;
    public static final int BOTTOM_SAFE_RESERVE_PX = 76;

    public record Rect(int x, int y, int width, int height) {
        public boolean contains(double px, double py) {
            return width > 0 && height > 0
                    && px >= x && px <= (x + width)
                    && py >= y && py <= (y + height);
        }
    }

    public record Layout(
            Rect pill,
            Rect cardMaxBounds,
            int animatedCardHeight,
            double openProgress
    ) {
        public Rect activeCardBounds() {
            return new Rect(cardMaxBounds.x(), cardMaxBounds.y(), cardMaxBounds.width(), animatedCardHeight);
        }
    }

    private boolean expanded = false;
    private boolean userToggledInSession = false;
    private String autoExpandedForVersion = null;

    private double animStartProgress = 0.0;
    private double animTargetProgress = 0.0;
    private long animStartNanos = 0L;
    private boolean animating = false;

    public boolean isExpanded() {
        return expanded;
    }

    public boolean userToggledInSession() {
        return userToggledInSession;
    }

    /**
     * Applies the default session expansion policy:
     * collapsed by default; auto-expands once when {@code targetVersion} differs from {@code installedVersion}
     * unless the user has already manually toggled it in this session.
     */
    public void syncVersionContext(
            String installedVersion,
            String targetVersion,
            boolean hasAnnouncement,
            long nowNanos
    ) {
        if (!hasAnnouncement || userToggledInSession) {
            return;
        }
        if (targetVersion == null || targetVersion.isBlank()) {
            return;
        }
        boolean versionChanged = installedVersion == null
                || installedVersion.isBlank()
                || !installedVersion.trim().equals(targetVersion.trim());
        if (versionChanged && !targetVersion.equals(autoExpandedForVersion)) {
            this.autoExpandedForVersion = targetVersion;
            setExpandedInternal(true, nowNanos);
        }
    }

    public void toggle(long nowNanos) {
        this.userToggledInSession = true;
        setExpandedInternal(!expanded, nowNanos);
    }

    public void setExpandedByUser(boolean nextExpanded, long nowNanos) {
        this.userToggledInSession = true;
        setExpandedInternal(nextExpanded, nowNanos);
    }

    private void setExpandedInternal(boolean nextExpanded, long nowNanos) {
        double live = currentOpenProgress(nowNanos);
        this.expanded = nextExpanded;
        this.animStartProgress = live;
        this.animTargetProgress = nextExpanded ? 1.0 : 0.0;
        this.animStartNanos = nowNanos;
        this.animating = Math.abs(animTargetProgress - animStartProgress) > 0.0001;
    }

    public double currentOpenProgress(long nowNanos) {
        if (!animating) {
            return expanded ? 1.0 : 0.0;
        }
        long elapsed = Math.max(0L, nowNanos - animStartNanos);
        double t = (double) elapsed / (double) ANIMATION_DURATION_NANOS;
        if (t >= 1.0) {
            animating = false;
            return animTargetProgress;
        }
        double eased = SlideshowMotionController.easeOutExpo(t);
        return animStartProgress + (animTargetProgress - animStartProgress) * eased;
    }

    /**
     * Computes top-right compact pill and safely-bounded expandable announcement card geometry.
     */
    public Layout computeLayout(int screenW, int screenH, int mx, int my, int desiredPillW, long nowNanos) {
        int maxCardW = Math.min(340, Math.max(180, (int) Math.round(screenW * 0.42)));
        maxCardW = Math.min(maxCardW, Math.max(120, screenW - mx * 2));
        int pillW = Math.max(120, Math.min(maxCardW, desiredPillW));
        int pillX = screenW - mx - pillW;
        int pillY = my;

        int cardX = screenW - mx - maxCardW;
        int cardY = pillY + PILL_HEIGHT_PX + PILL_TO_CARD_GAP_PX;
        int bottomSafeLimit = Math.max(cardY + 48, screenH - BOTTOM_SAFE_RESERVE_PX);
        int maxCardH = Math.max(48, bottomSafeLimit - cardY);

        double progress = currentOpenProgress(nowNanos);
        int animatedH = (int) Math.round(maxCardH * progress);

        return new Layout(
                new Rect(pillX, pillY, pillW, PILL_HEIGHT_PX),
                new Rect(cardX, cardY, maxCardW, maxCardH),
                animatedH,
                progress
        );
    }

    public boolean hitTestPill(double mouseX, double mouseY, Layout layout) {
        return layout != null && layout.pill().contains(mouseX, mouseY);
    }

    public boolean hitTestExpandedCard(double mouseX, double mouseY, Layout layout) {
        return layout != null
                && layout.openProgress() > 0.02
                && layout.activeCardBounds().contains(mouseX, mouseY);
    }

    /**
     * Returns {@code true} if a mouse click at {@code (mouseX, mouseY)} MUST be consumed by the announcement
     * widget (toggling if on the pill, or blocking pass-through to the background slideshow if on the card).
     */
    public boolean handleMouseClick(double mouseX, double mouseY, Layout layout, long nowNanos) {
        if (hitTestPill(mouseX, mouseY, layout)) {
            toggle(nowNanos);
            return true;
        }
        return hitTestExpandedCard(mouseX, mouseY, layout);
    }

    /**
     * Returns {@code true} if a mouse scroll at {@code (mouseX, mouseY)} belongs to the expanded announcement card
     * and must NOT pass through to the background.
     */
    public boolean shouldConsumeScroll(double mouseX, double mouseY, Layout layout) {
        return hitTestExpandedCard(mouseX, mouseY, layout);
    }
}
