package dev.chiffonupdater.neoforge.client.ui;

import java.util.ArrayList;
import java.util.List;
import java.util.function.BiFunction;
import java.util.function.ToIntFunction;

/**
 * Pure-Java layout calculator for the top-left 4-line vertical information block below the bold
 * modpack title on {@link UpdaterLoadingScreen}.
 *
 * <p>Guarantees:
 * <ul>
 *   <li>Up to 4 distinct single-line rows (version status, change counts, estimated size, verified signature)</li>
 *   <li>Each line is clipped with ellipsis to {@code leftMaxWidth} so it never invades the right announcement card</li>
 *   <li>Vertical stack maintains at least {@link #MIN_BUTTON_GAP_PX} clearance above the bottom-left
 *       "Download Settings" button at both {@code 427x240} and {@code 640x360} viewports</li>
 * </ul>
 */
public final class LoadingHeaderLayoutHelper {
    public static final int LINE_STEP_PX = 11;
    public static final int LINE_HEIGHT_PX = 9;
    public static final int TITLE_TO_LINES_GAP_PX = 4;
    public static final int MIN_BUTTON_GAP_PX = 8;

    public enum LineRole {
        VERSION_STATUS,
        CHANGE_COUNTS,
        ESTIMATED_SIZE,
        VERIFIED_SIGNATURE
    }

    public record HeaderLine(LineRole role, String text, int y) {
    }

    public record HeaderLayout(List<HeaderLine> lines, int bottomY, int clearanceAboveButtonPx) {
    }

    private LoadingHeaderLayoutHelper() {
    }

    /**
     * Computes the exact Y coordinates and ellipsis-trimmed texts for the 4-line top-left stack.
     * Blank/null optional lines (e.g., change counts or estimated size before diff completes) are omitted
     * so no awkward empty gaps appear.
     */
    public static HeaderLayout resolve(
            int headerTopY,
            int titleHeightPx,
            int leftMaxWidthPx,
            int downloadSettingsButtonTopY,
            String versionLine,
            String changeCountsLine,
            String estimatedSizeLine,
            String verifiedSignatureLine,
            ToIntFunction<String> widthMeasurer,
            BiFunction<String, Integer, String> trimWithEllipsis
    ) {
        int safeWidth = Math.max(24, leftMaxWidthPx);
        int startY = headerTopY + Math.max(12, titleHeightPx) + TITLE_TO_LINES_GAP_PX;
        int maxAllowedBottomY = downloadSettingsButtonTopY - MIN_BUTTON_GAP_PX;

        record Candidate(LineRole role, String raw) {
        }

        List<Candidate> candidates = List.of(
                new Candidate(LineRole.VERSION_STATUS, versionLine),
                new Candidate(LineRole.CHANGE_COUNTS, changeCountsLine),
                new Candidate(LineRole.ESTIMATED_SIZE, estimatedSizeLine),
                new Candidate(LineRole.VERIFIED_SIGNATURE, verifiedSignatureLine)
        );

        List<HeaderLine> placed = new ArrayList<>(4);
        int cursorY = startY;
        int lastBottomY = headerTopY + Math.max(12, titleHeightPx);

        for (Candidate c : candidates) {
            if (c.raw() == null || c.raw().isBlank()) {
                continue;
            }
            if (cursorY + LINE_HEIGHT_PX > maxAllowedBottomY) {
                break;
            }
            String trimmed = widthMeasurer.applyAsInt(c.raw()) <= safeWidth
                    ? c.raw()
                    : trimWithEllipsis.apply(c.raw(), safeWidth);
            placed.add(new HeaderLine(c.role(), trimmed, cursorY));
            lastBottomY = cursorY + LINE_HEIGHT_PX;
            cursorY += LINE_STEP_PX;
        }

        return new HeaderLayout(
                List.copyOf(placed),
                lastBottomY,
                downloadSettingsButtonTopY - lastBottomY
        );
    }
}
