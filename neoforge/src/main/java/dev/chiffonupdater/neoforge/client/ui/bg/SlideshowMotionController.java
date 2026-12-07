package dev.chiffonupdater.neoforge.client.ui.bg;

/**
 * Pure-Java Arknights-style slideshow motion state machine and math engine (zero Minecraft dependencies).
 *
 * <p>Features:
 * <ul>
 *   <li>Strictly driven by {@code System.nanoTime()} (completely decoupled from 20 TPS game ticks)</li>
 *   <li>Standard {@link #easeOutExpo(double)} curve with configurable duration clamped to {@code 0.4s ~ 0.6s}
 *       (default {@code 0.52s}; {@code 0ms} disables animation for instant cut)</li>
 *   <li>Dual-slot displacement + alpha choreography: outgoing {@code -20%} / {@code 0.35s} fade {@code 1 -> 0},
 *       incoming {@code +35% -> 0} / {@code 0.40s} fade {@code 0 -> 1}</li>
 *   <li>Zero-asset inner parallax: {@code 1.06x} cover overscan with {@code 12%} opposite UV counter-shift</li>
 *   <li>Infinite same-direction wrap ({@code N-1 -> 0} enters from right, {@code 0 -> N-1} enters from left)</li>
 *   <li>Interactive mouse drag with {@code 15%} distance threshold, instantaneous Flick velocity threshold,
 *       elastic {@code easeOutExpo} snap-back, auto-timer reset, and seamless mid-animation interruption</li>
 * </ul>
 */
public final class SlideshowMotionController {
    public static final long MIN_DURATION_NANOS = 400_000_000L;
    public static final long MAX_DURATION_NANOS = 600_000_000L;
    public static final long DEFAULT_DURATION_NANOS = 520_000_000L;
    public static final long SNAP_BACK_DURATION_NANOS = 320_000_000L;

    public static final double OUTGOING_ALPHA_RATIO = 0.35 / 0.52;
    public static final double INCOMING_ALPHA_RATIO = 0.40 / 0.52;
    public static final double OUTGOING_EXIT_OFFSET_RATIO = 0.20;
    public static final double INCOMING_ENTER_OFFSET_RATIO = 0.35;
    public static final double OVERSCAN_SCALE = 1.06;
    public static final double INNER_PARALLAX_FACTOR = 0.12; // 12% (within 10%~15% spec)
    public static final double DRAG_COMMIT_THRESHOLD_RATIO = 0.15;
    public static final double FLICK_VELOCITY_RATIO_PER_SEC = 0.65;

    private static final long VELOCITY_WINDOW_NANOS = 85_000_000L;

    public enum Mode {
        IDLE,
        TRANSITIONING,
        DRAGGING,
        SNAP_BACK
    }

    public record RenderFrame(
            Mode mode,
            int slideCount,
            int primarySlideIndex,
            double primaryOffsetRatio,
            double primaryAlpha,
            double primaryUvParallaxRatio,
            int secondarySlideIndex,
            double secondaryOffsetRatio,
            double secondaryAlpha,
            double secondaryUvParallaxRatio,
            int activeIndicatorIndex,
            int outgoingIndicatorIndex,
            double indicatorProgress
    ) {
        public boolean hasSecondary() {
            return secondarySlideIndex >= 0 && secondaryAlpha > 0.001;
        }
    }

    private int slideCount;
    private final long intervalNanos;
    private final long transitionDurationNanos;

    private Mode mode = Mode.IDLE;
    private int currentIndex = 0;

    // Transition / snap-back state
    private int outgoingIndex = -1;
    private int incomingIndex = -1;
    private int direction = 1; // +1 = next (right -> left), -1 = prev (left -> right)
    private long animStartNanos = 0L;
    private long activeAnimDurationNanos = DEFAULT_DURATION_NANOS;

    private double outStartOffset = 0.0;
    private double outStartAlpha = 1.0;
    private double inStartOffset = 0.0;
    private double inStartAlpha = 0.0;

    // Drag gesture state
    private double dragStartX = 0.0;
    private double dragLastX = 0.0;
    private double dragRatio = 0.0;
    private double dragVelocityRatioPerSec = 0.0;
    private long dragLastSampleNanos = 0L;
    private double dragSampleAnchorX = 0.0;
    private long dragSampleAnchorNanos = 0L;

    private long lastAutoResetNanos = 0L;
    private boolean timerInitialized = false;

    public SlideshowMotionController(int slideCount, long intervalMs, long configuredFadeMs) {
        this.slideCount = Math.max(0, slideCount);
        this.intervalNanos = Math.max(2_000L, intervalMs) * 1_000_000L;
        if (configuredFadeMs <= 0L) {
            this.transitionDurationNanos = 0L;
        } else {
            long nanos = configuredFadeMs * 1_000_000L;
            this.transitionDurationNanos = Math.max(MIN_DURATION_NANOS, Math.min(MAX_DURATION_NANOS, nanos));
        }
    }

    /**
     * Standard exponential ease-out: {@code t >= 1 ? 1 : 1 - 2^(-10 * t)}.
     */
    public static double easeOutExpo(double t) {
        if (t <= 0.0) {
            return 0.0;
        }
        if (t >= 1.0) {
            return 1.0;
        }
        return 1.0 - Math.pow(2.0, -10.0 * t);
    }

    public int slideCount() {
        return slideCount;
    }

    public void setSlideCount(int count, long nowNanos) {
        this.slideCount = Math.max(0, count);
        if (this.slideCount == 0) {
            this.currentIndex = 0;
            this.mode = Mode.IDLE;
            this.outgoingIndex = -1;
            this.incomingIndex = -1;
        } else if (this.currentIndex >= this.slideCount) {
            this.currentIndex = 0;
        }
        resetAutoTimer(nowNanos);
    }

    public int currentIndex() {
        return currentIndex;
    }

    public Mode mode() {
        return mode;
    }

    public long transitionDurationNanos() {
        return transitionDurationNanos;
    }

    public void resetAutoTimer(long nowNanos) {
        this.lastAutoResetNanos = nowNanos;
        this.timerInitialized = true;
    }

    /**
     * Advances next slide in infinite same-direction loop (+1).
     * Interrupts any in-flight animation seamlessly from its exact live offset/alpha.
     */
    public boolean triggerNext(long nowNanos) {
        if (slideCount <= 1) {
            return false;
        }
        int baseIdx = (mode == Mode.TRANSITIONING && incomingIndex >= 0) ? incomingIndex : currentIndex;
        int targetIdx = (baseIdx + 1) % slideCount;
        return startTransition(targetIdx, 1, nowNanos);
    }

    /**
     * Advances previous slide in infinite same-direction loop (-1).
     * Interrupts any in-flight animation seamlessly from its exact live offset/alpha.
     */
    public boolean triggerPrev(long nowNanos) {
        if (slideCount <= 1) {
            return false;
        }
        int baseIdx = (mode == Mode.TRANSITIONING && incomingIndex >= 0) ? incomingIndex : currentIndex;
        int targetIdx = (baseIdx - 1 + slideCount) % slideCount;
        return startTransition(targetIdx, -1, nowNanos);
    }

    /**
     * Jumps directly to {@code targetIndex}, choosing the natural directional travel.
     */
    public boolean jumpTo(int targetIndex, long nowNanos) {
        if (slideCount <= 1) {
            return false;
        }
        int wrapped = ((targetIndex % slideCount) + slideCount) % slideCount;
        int baseIdx = (mode == Mode.TRANSITIONING && incomingIndex >= 0) ? incomingIndex : currentIndex;
        if (wrapped == baseIdx && mode == Mode.IDLE) {
            resetAutoTimer(nowNanos);
            return false;
        }
        int dir = wrapped >= baseIdx ? 1 : -1;
        if (baseIdx == slideCount - 1 && wrapped == 0) {
            dir = 1;
        } else if (baseIdx == 0 && wrapped == slideCount - 1) {
            dir = -1;
        }
        return startTransition(wrapped, dir, nowNanos);
    }

    private boolean startTransition(int targetIdx, int dir, long nowNanos) {
        resetAutoTimer(nowNanos);
        if (transitionDurationNanos <= 0L) {
            this.currentIndex = targetIdx;
            this.outgoingIndex = -1;
            this.incomingIndex = -1;
            this.mode = Mode.IDLE;
            return true;
        }

        if (mode == Mode.TRANSITIONING && incomingIndex >= 0) {
            // Seamless mid-animation interruption: promote currently entering slide to outgoing
            // starting from its exact live offset and alpha (zero jump/teleport)
            RenderFrame live = sample(nowNanos);
            this.outgoingIndex = incomingIndex;
            this.outStartOffset = live.primaryOffsetRatio();
            this.outStartAlpha = live.primaryAlpha();
            this.incomingIndex = targetIdx;
            this.direction = dir;
            this.inStartOffset = dir * INCOMING_ENTER_OFFSET_RATIO;
            this.inStartAlpha = 0.0;
            this.animStartNanos = nowNanos;
            this.activeAnimDurationNanos = transitionDurationNanos;
            this.currentIndex = targetIdx;
            return true;
        }

        if (mode == Mode.SNAP_BACK) {
            RenderFrame live = sample(nowNanos);
            this.outgoingIndex = currentIndex;
            this.outStartOffset = live.primaryOffsetRatio();
            this.outStartAlpha = Math.max(0.25, live.primaryAlpha());
            this.incomingIndex = targetIdx;
            this.direction = dir;
            this.inStartOffset = dir * INCOMING_ENTER_OFFSET_RATIO;
            this.inStartAlpha = 0.0;
            this.animStartNanos = nowNanos;
            this.activeAnimDurationNanos = transitionDurationNanos;
            this.currentIndex = targetIdx;
            this.mode = Mode.TRANSITIONING;
            return true;
        }

        this.outgoingIndex = currentIndex;
        this.outStartOffset = 0.0;
        this.outStartAlpha = 1.0;
        this.incomingIndex = targetIdx;
        this.direction = dir;
        this.inStartOffset = dir * INCOMING_ENTER_OFFSET_RATIO;
        this.inStartAlpha = 0.0;
        this.animStartNanos = nowNanos;
        this.activeAnimDurationNanos = transitionDurationNanos;
        this.currentIndex = targetIdx;
        this.mode = Mode.TRANSITIONING;
        return true;
    }

    public boolean beginDrag(double pointerX, int viewportWidth, long nowNanos) {
        if (slideCount <= 1 || viewportWidth <= 0) {
            return false;
        }
        // If interrupting an in-flight transition, lock onto the active entering slide first
        if (mode == Mode.TRANSITIONING && incomingIndex >= 0) {
            this.currentIndex = incomingIndex;
            this.outgoingIndex = -1;
            this.incomingIndex = -1;
        }
        this.mode = Mode.DRAGGING;
        this.dragStartX = pointerX;
        this.dragLastX = pointerX;
        this.dragRatio = 0.0;
        this.dragVelocityRatioPerSec = 0.0;
        this.dragLastSampleNanos = nowNanos;
        this.dragSampleAnchorX = pointerX;
        this.dragSampleAnchorNanos = nowNanos;
        resetAutoTimer(nowNanos);
        return true;
    }

    public void updateDrag(double pointerX, int viewportWidth, long nowNanos) {
        if (mode != Mode.DRAGGING || viewportWidth <= 0) {
            return;
        }
        double rawRatio = (pointerX - dragStartX) / (double) viewportWidth;
        this.dragRatio = clamp(rawRatio, -0.85, 0.85);

        long windowDt = nowNanos - dragSampleAnchorNanos;
        if (windowDt > 0L) {
            double velRatio = ((pointerX - dragSampleAnchorX) / (double) viewportWidth) / (windowDt / 1_000_000_000.0);
            this.dragVelocityRatioPerSec = velRatio;
            if (windowDt >= VELOCITY_WINDOW_NANOS) {
                this.dragSampleAnchorX = dragLastX;
                this.dragSampleAnchorNanos = dragLastSampleNanos;
            }
        }
        this.dragLastX = pointerX;
        this.dragLastSampleNanos = nowNanos;
        resetAutoTimer(nowNanos);
    }

    /**
     * Finishes drag gesture: commits page switch if {@code |dragRatio| >= 0.15} OR flick velocity meets
     * {@link #FLICK_VELOCITY_RATIO_PER_SEC}; otherwise initiates smooth elastic snap-back.
     *
     * @return {@code true} if the drag committed a slide change, {@code false} if it snapped back
     */
    public boolean endDrag(double pointerX, int viewportWidth, long nowNanos) {
        if (mode != Mode.DRAGGING) {
            return false;
        }
        updateDrag(pointerX, viewportWidth, nowNanos);
        resetAutoTimer(nowNanos);

        double absDrag = Math.abs(dragRatio);
        double absVel = Math.abs(dragVelocityRatioPerSec);
        boolean distanceCommit = absDrag >= DRAG_COMMIT_THRESHOLD_RATIO;
        // Flick must have non-trivial directional movement (> 1% viewport) aligned with flick velocity
        boolean flickCommit = absDrag >= 0.01
                && absVel >= FLICK_VELOCITY_RATIO_PER_SEC
                && Math.signum(dragVelocityRatioPerSec) == Math.signum(dragRatio);

        if ((distanceCommit || flickCommit) && dragRatio != 0.0) {
            int dir = dragRatio < 0.0 ? 1 : -1;
            int targetIdx = dir > 0
                    ? (currentIndex + 1) % slideCount
                    : (currentIndex - 1 + slideCount) % slideCount;

            RenderFrame liveDrag = buildDragFrame();
            this.outgoingIndex = currentIndex;
            this.outStartOffset = liveDrag.secondarySlideIndex() == currentIndex
                    ? liveDrag.secondaryOffsetRatio()
                    : liveDrag.primaryOffsetRatio();
            this.outStartAlpha = liveDrag.secondarySlideIndex() == currentIndex
                    ? liveDrag.secondaryAlpha()
                    : liveDrag.primaryAlpha();

            this.incomingIndex = targetIdx;
            this.direction = dir;
            this.inStartOffset = liveDrag.primarySlideIndex() == targetIdx
                    ? liveDrag.primaryOffsetRatio()
                    : dir * INCOMING_ENTER_OFFSET_RATIO;
            this.inStartAlpha = liveDrag.primarySlideIndex() == targetIdx
                    ? liveDrag.primaryAlpha()
                    : 0.0;
            this.currentIndex = targetIdx;
            this.animStartNanos = nowNanos;
            this.activeAnimDurationNanos = transitionDurationNanos > 0L ? transitionDurationNanos : 1L;
            this.mode = transitionDurationNanos > 0L ? Mode.TRANSITIONING : Mode.IDLE;
            if (this.mode == Mode.IDLE) {
                this.outgoingIndex = -1;
                this.incomingIndex = -1;
            }
            return true;
        }

        // Elastic snap-back
        if (absDrag < 0.002) {
            this.mode = Mode.IDLE;
            this.outgoingIndex = -1;
            this.incomingIndex = -1;
            return false;
        }

        int previewDir = dragRatio < 0.0 ? 1 : -1;
        int previewNeighbor = previewDir > 0
                ? (currentIndex + 1) % slideCount
                : (currentIndex - 1 + slideCount) % slideCount;
        RenderFrame liveDrag = buildDragFrame();
        this.direction = previewDir;
        this.outgoingIndex = previewNeighbor; // neighbor retracts back out
        this.outStartOffset = liveDrag.primarySlideIndex() == previewNeighbor
                ? liveDrag.primaryOffsetRatio()
                : previewDir * INCOMING_ENTER_OFFSET_RATIO;
        this.outStartAlpha = liveDrag.primarySlideIndex() == previewNeighbor
                ? liveDrag.primaryAlpha()
                : 0.0;

        this.incomingIndex = currentIndex; // current slide springs back to 0
        this.inStartOffset = liveDrag.secondarySlideIndex() == currentIndex
                ? liveDrag.secondaryOffsetRatio()
                : liveDrag.primaryOffsetRatio();
        this.inStartAlpha = liveDrag.secondarySlideIndex() == currentIndex
                ? liveDrag.secondaryAlpha()
                : liveDrag.primaryAlpha();

        this.animStartNanos = nowNanos;
        this.activeAnimDurationNanos = SNAP_BACK_DURATION_NANOS;
        this.mode = Mode.SNAP_BACK;
        return false;
    }

    /**
     * Advances auto-rotation if idle and returns the exact render frame for {@code nowNanos}.
     */
    public RenderFrame sample(long nowNanos) {
        if (!timerInitialized) {
            resetAutoTimer(nowNanos);
        }
        if (slideCount <= 0) {
            return new RenderFrame(Mode.IDLE, 0, -1, 0, 1, 0, -1, 0, 0, 0, -1, -1, 1.0);
        }
        if (slideCount == 1) {
            return new RenderFrame(Mode.IDLE, 1, 0, 0, 1, 0, -1, 0, 0, 0, 0, -1, 1.0);
        }

        if (mode == Mode.IDLE && (nowNanos - lastAutoResetNanos) >= intervalNanos) {
            triggerNext(nowNanos);
        }

        if (mode == Mode.DRAGGING) {
            return buildDragFrame();
        }

        if (mode == Mode.TRANSITIONING) {
            long elapsed = Math.max(0L, nowNanos - animStartNanos);
            double rawT = activeAnimDurationNanos <= 0L ? 1.0 : (double) elapsed / (double) activeAnimDurationNanos;
            if (rawT >= 1.0) {
                this.mode = Mode.IDLE;
                this.outgoingIndex = -1;
                this.incomingIndex = -1;
                return new RenderFrame(Mode.IDLE, slideCount, currentIndex, 0.0, 1.0, 0.0,
                        -1, 0.0, 0.0, 0.0, currentIndex, -1, 1.0);
            }
            double moveP = easeOutExpo(rawT);
            double outAlphaP = easeOutExpo(rawT / OUTGOING_ALPHA_RATIO);
            double inAlphaP = easeOutExpo(rawT / INCOMING_ALPHA_RATIO);

            double outOffset = lerp(outStartOffset, -direction * OUTGOING_EXIT_OFFSET_RATIO, moveP);
            double outAlpha = clamp(lerp(outStartAlpha, 0.0, outAlphaP), 0.0, 1.0);
            double outParallax = -outOffset * INNER_PARALLAX_FACTOR;

            double inOffset = lerp(inStartOffset, 0.0, moveP);
            double inAlpha = clamp(lerp(inStartAlpha, 1.0, inAlphaP), 0.0, 1.0);
            double inParallax = -inOffset * INNER_PARALLAX_FACTOR;

            return new RenderFrame(
                    Mode.TRANSITIONING,
                    slideCount,
                    incomingIndex,
                    inOffset,
                    inAlpha,
                    inParallax,
                    outgoingIndex,
                    outOffset,
                    outAlpha,
                    outParallax,
                    incomingIndex,
                    outgoingIndex,
                    moveP
            );
        }

        if (mode == Mode.SNAP_BACK) {
            long elapsed = Math.max(0L, nowNanos - animStartNanos);
            double rawT = (double) elapsed / (double) SNAP_BACK_DURATION_NANOS;
            if (rawT >= 1.0) {
                this.mode = Mode.IDLE;
                this.outgoingIndex = -1;
                this.incomingIndex = -1;
                return new RenderFrame(Mode.IDLE, slideCount, currentIndex, 0.0, 1.0, 0.0,
                        -1, 0.0, 0.0, 0.0, currentIndex, -1, 1.0);
            }
            double p = easeOutExpo(rawT);
            double curOffset = lerp(inStartOffset, 0.0, p);
            double curAlpha = clamp(lerp(inStartAlpha, 1.0, p), 0.0, 1.0);
            double curParallax = -curOffset * INNER_PARALLAX_FACTOR;

            double neighborTargetOffset = direction * INCOMING_ENTER_OFFSET_RATIO;
            double neighborOffset = lerp(outStartOffset, neighborTargetOffset, p);
            double neighborAlpha = clamp(lerp(outStartAlpha, 0.0, p), 0.0, 1.0);
            double neighborParallax = -neighborOffset * INNER_PARALLAX_FACTOR;

            return new RenderFrame(
                    Mode.SNAP_BACK,
                    slideCount,
                    currentIndex,
                    curOffset,
                    curAlpha,
                    curParallax,
                    outgoingIndex,
                    neighborOffset,
                    neighborAlpha,
                    neighborParallax,
                    currentIndex,
                    outgoingIndex,
                    1.0 - (1.0 - p) * clamp(Math.abs(dragRatio) / 0.5, 0.0, 1.0)
            );
        }

        return new RenderFrame(Mode.IDLE, slideCount, currentIndex, 0.0, 1.0, 0.0,
                -1, 0.0, 0.0, 0.0, currentIndex, -1, 1.0);
    }

    private RenderFrame buildDragFrame() {
        double absDrag = Math.abs(dragRatio);
        if (absDrag < 0.0001) {
            return new RenderFrame(Mode.DRAGGING, slideCount, currentIndex, 0.0, 1.0, 0.0,
                    -1, 0.0, 0.0, 0.0, currentIndex, -1, 1.0);
        }
        int dir = dragRatio < 0.0 ? 1 : -1;
        int neighborIdx = dir > 0
                ? (currentIndex + 1) % slideCount
                : (currentIndex - 1 + slideCount) % slideCount;
        double progress = clamp(absDrag / 0.50, 0.0, 1.0);

        double curOffset = -dir * OUTGOING_EXIT_OFFSET_RATIO * progress;
        double curAlpha = clamp(1.0 - progress * 0.75, 0.25, 1.0);
        double curParallax = -curOffset * INNER_PARALLAX_FACTOR;

        double inOffset = dir * INCOMING_ENTER_OFFSET_RATIO * (1.0 - progress);
        double inAlpha = clamp(progress, 0.0, 1.0);
        double inParallax = -inOffset * INNER_PARALLAX_FACTOR;

        return new RenderFrame(
                Mode.DRAGGING,
                slideCount,
                neighborIdx,
                inOffset,
                inAlpha,
                inParallax,
                currentIndex,
                curOffset,
                curAlpha,
                curParallax,
                neighborIdx,
                currentIndex,
                progress
        );
    }

    private static double lerp(double a, double b, double t) {
        return a + (b - a) * t;
    }

    private static double clamp(double v, double lo, double hi) {
        return Math.max(lo, Math.min(hi, v));
    }
}
