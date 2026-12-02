package dev.chiffonupdater.neoforge.client.ui;

import java.util.function.Function;
import java.util.function.ToIntFunction;

/**
 * Pure-Java layout calculator for the bottom-left brand version label ({@code Chiffon Updater Ver.<version>})
 * and bottom-right verified key fingerprint, guaranteeing at least {@link #MIN_GAP_PX} logical pixels
 * between left and right texts even on narrow {@code 427x240} viewports.
 */
public final class BottomBarLayoutHelper {
    public static final int MIN_GAP_PX = 12;
    public static final int SHORT_FINGERPRINT_LEN = 8;

    public record BottomBarTexts(String leftText, String rightText) {
    }

    private BottomBarLayoutHelper() {
    }

    public static String formatBrandVersion(String modVersion) {
        String ver = (modVersion == null || modVersion.isBlank()) ? "dev" : modVersion.trim();
        return "Chiffon Updater Ver." + ver;
    }

    /**
     * Resolves non-overlapping left/right bottom-bar texts:
     * <ol>
     *   <li>Keep full left brand version + full right fingerprint if {@code leftW + 12 + rightFullW <= barWidth}</li>
     *   <li>Otherwise shorten the right fingerprint to its first 8 hex characters first to preserve the full
     *       {@code Chiffon Updater Ver.<version>} label</li>
     *   <li>If still too tight, trim the left label with ellipsis so left and right NEVER overlap</li>
     * </ol>
     */
    public static BottomBarTexts resolve(
            String modVersion,
            String verifiedFingerprint,
            Function<String, String> rightTextFormatter,
            int barWidth,
            ToIntFunction<String> widthMeasurer,
            java.util.function.BiFunction<String, Integer, String> trimWithEllipsis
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
