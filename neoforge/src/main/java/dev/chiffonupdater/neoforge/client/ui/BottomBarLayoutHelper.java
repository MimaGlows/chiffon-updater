package dev.chiffonupdater.neoforge.client.ui;

import java.util.function.BiFunction;
import java.util.function.Function;
import java.util.function.ToIntFunction;

/**
 * Pure-Java layout calculator for the bottom bar below the progress bar:
 * bottom-left dynamic brand version ({@code Chiffon Updater Ver <version>}) and
 * bottom-right fixed copyright notice ({@code © 2026 MimaGlows}), guaranteeing at least
 * {@link #MIN_GAP_PX} logical pixels between left and right texts even on narrow {@code 427x240} viewports.
 */
public final class BottomBarLayoutHelper {
    public static final int MIN_GAP_PX = 12;
    public static final int SHORT_FINGERPRINT_LEN = 8;
    public static final String COPYRIGHT_TEXT = "\u00A9 2026 MimaGlows";

    public record BottomBarTexts(String leftText, String rightText) {
    }

    private BottomBarLayoutHelper() {
    }

    public static String formatBrandVersion(String modVersion) {
        String ver = (modVersion == null || modVersion.isBlank()) ? "dev" : modVersion.trim();
        return "Chiffon Updater Ver " + ver;
    }

    /**
     * Resolves the standard v0.1.1 bottom bar: {@code Chiffon Updater Ver <version>} on the left
     * and {@value #COPYRIGHT_TEXT} on the right, with narrow-screen anti-overlap protection.
     */
    public static BottomBarTexts resolveWithCopyright(
            String modVersion,
            int barWidth,
            ToIntFunction<String> widthMeasurer,
            BiFunction<String, Integer, String> trimWithEllipsis
    ) {
        return resolveFixedRight(modVersion, COPYRIGHT_TEXT, barWidth, widthMeasurer, trimWithEllipsis);
    }

    /**
     * Resolves non-overlapping left brand version and fixed right text:
     * <ol>
     *   <li>Keep full left + full right if {@code leftW + 12 + rightW <= barWidth}</li>
     *   <li>Otherwise trim left with ellipsis to {@code barWidth - rightW - 12} so right remains intact</li>
     *   <li>If {@code barWidth} is narrower than {@code rightW}, drop left and trim right as last resort</li>
     * </ol>
     */
    public static BottomBarTexts resolveFixedRight(
            String modVersion,
            String rightText,
            int barWidth,
            ToIntFunction<String> widthMeasurer,
            BiFunction<String, Integer, String> trimWithEllipsis
    ) {
        String fullLeft = formatBrandVersion(modVersion);
        if (rightText == null || rightText.isBlank()) {
            String left = widthMeasurer.applyAsInt(fullLeft) <= barWidth
                    ? fullLeft
                    : trimWithEllipsis.apply(fullLeft, Math.max(0, barWidth));
            return new BottomBarTexts(left, "");
        }

        int leftW = widthMeasurer.applyAsInt(fullLeft);
        int rightW = widthMeasurer.applyAsInt(rightText);
        if (leftW + MIN_GAP_PX + rightW <= barWidth) {
            return new BottomBarTexts(fullLeft, rightText);
        }

        if (rightW > barWidth) {
            return new BottomBarTexts("", trimWithEllipsis.apply(rightText, Math.max(0, barWidth)));
        }

        int maxLeftW = Math.max(0, barWidth - rightW - MIN_GAP_PX);
        String trimmedLeft = maxLeftW > 0 ? trimWithEllipsis.apply(fullLeft, maxLeftW) : "";
        return new BottomBarTexts(trimmedLeft, rightText);
    }

    /**
     * Legacy overload preserved for callers formatting a dynamic fingerprint on the right.
     */
    public static BottomBarTexts resolve(
            String modVersion,
            String verifiedFingerprint,
            Function<String, String> rightTextFormatter,
            int barWidth,
            ToIntFunction<String> widthMeasurer,
            BiFunction<String, Integer, String> trimWithEllipsis
    ) {
        String fullLeft = formatBrandVersion(modVersion);
        if (verifiedFingerprint == null || verifiedFingerprint.isBlank()) {
            String left = widthMeasurer.applyAsInt(fullLeft) <= barWidth
                    ? fullLeft
                    : trimWithEllipsis.apply(fullLeft, Math.max(0, barWidth));
            return new BottomBarTexts(left, "");
        }

        String fullRight = rightTextFormatter.apply(verifiedFingerprint);
        int leftW = widthMeasurer.applyAsInt(fullLeft);
        int rightFullW = widthMeasurer.applyAsInt(fullRight);
        if (leftW + MIN_GAP_PX + rightFullW <= barWidth) {
            return new BottomBarTexts(fullLeft, fullRight);
        }

        String shortFp = verifiedFingerprint.length() > SHORT_FINGERPRINT_LEN
                ? verifiedFingerprint.substring(0, SHORT_FINGERPRINT_LEN)
                : verifiedFingerprint;
        String shortRight = rightTextFormatter.apply(shortFp);
        int rightShortW = widthMeasurer.applyAsInt(shortRight);
        if (leftW + MIN_GAP_PX + rightShortW <= barWidth) {
            return new BottomBarTexts(fullLeft, shortRight);
        }

        int maxLeftW = Math.max(0, barWidth - rightShortW - MIN_GAP_PX);
        String trimmedLeft = maxLeftW > 0 ? trimWithEllipsis.apply(fullLeft, maxLeftW) : "";
        return new BottomBarTexts(trimmedLeft, shortRight);
    }
}
