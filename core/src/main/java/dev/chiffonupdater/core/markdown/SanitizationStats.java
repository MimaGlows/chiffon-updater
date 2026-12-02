package dev.chiffonupdater.core.markdown;

/**
 * Counters tracking forbidden constructs neutralized during announcement sanitization (FR-4.2, A25).
 */
public record SanitizationStats(
        int strippedImages,
        int strippedLinks,
        int strippedHtmlTags
) {
    public static final SanitizationStats CLEAN = new SanitizationStats(0, 0, 0);

    public boolean hadForbiddenContent() {
        return strippedImages > 0 || strippedLinks > 0 || strippedHtmlTags > 0;
    }
}
