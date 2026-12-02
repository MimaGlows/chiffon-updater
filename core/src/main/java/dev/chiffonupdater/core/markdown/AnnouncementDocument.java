package dev.chiffonupdater.core.markdown;

import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.Objects;

/**
 * Parsed, sanitized, size-bounded announcement document ready for safe UI rendering (FR-4.2, FR-4.4, A25).
 */
public record AnnouncementDocument(
        List<MarkdownBlock> blocks,
        boolean truncated,
        int originalUtf8Bytes,
        int retainedUtf8Bytes,
        SanitizationStats sanitizationStats
) {
    public AnnouncementDocument {
        blocks = List.copyOf(Objects.requireNonNull(blocks, "blocks"));
        Objects.requireNonNull(sanitizationStats, "sanitizationStats");
    }

    /**
     * Returns a display-only view of this document with the first non-blank block omitted if it is an
     * H1 heading whose plain text duplicates the already-rendered panel {@code headerTitle}
     * (either an exact match or a bilingual title separated by {@code ·}, {@code |}, {@code /}, or {@code -}).
     * Never alters the original markdown bytes or SHA-256 verification digest.
     */
    public AnnouncementDocument withoutDuplicateLeadingH1(String headerTitle) {
        if (headerTitle == null || headerTitle.isBlank() || blocks.isEmpty()) {
            return this;
        }
        int firstNonBlank = -1;
        for (int i = 0; i < blocks.size(); i++) {
            if (!(blocks.get(i) instanceof MarkdownBlock.BlankLine)) {
                firstNonBlank = i;
                break;
            }
        }
        if (firstNonBlank < 0 || !(blocks.get(firstNonBlank) instanceof MarkdownBlock.HeadingBlock heading)) {
            return this;
        }
        if (heading.level() != 1) {
            return this;
        }
        StringBuilder headingPlain = new StringBuilder();
        appendSpans(headingPlain, heading.spans());
        if (!matchesHeaderTitle(headingPlain.toString(), headerTitle)) {
            return this;
        }

        int nextStart = firstNonBlank + 1;
        while (nextStart < blocks.size() && blocks.get(nextStart) instanceof MarkdownBlock.BlankLine) {
            nextStart++;
        }
        List<MarkdownBlock> filtered = new ArrayList<>(blocks.subList(nextStart, blocks.size()));
        return new AnnouncementDocument(filtered, truncated, originalUtf8Bytes, retainedUtf8Bytes, sanitizationStats);
    }

    private static boolean matchesHeaderTitle(String headingPlain, String headerTitle) {
        String h = normalizeTitle(headingPlain);
        String t = normalizeTitle(headerTitle);
        if (h.isEmpty() || t.isEmpty()) {
            return false;
        }
        if (h.equals(t)) {
            return true;
        }
        if (h.startsWith(t) && isTitleSeparator(h, t.length())) {
            return true;
        }
        if (h.endsWith(t) && isTitleSeparator(h, h.length() - t.length() - 1)) {
            return true;
        }
        return false;
    }

    private static String normalizeTitle(String value) {
        return value.trim().replaceAll("\\s+", " ").toLowerCase(Locale.ROOT);
    }

    private static boolean isTitleSeparator(String text, int index) {
        if (index < 0 || index >= text.length()) {
            return false;
        }
        char ch = text.charAt(index);
        if (ch == ' ' || ch == '·' || ch == '|' || ch == '/' || ch == '-' || ch == '—' || ch == ':' || ch == '：') {
            return true;
        }
        return false;
    }

    /**
     * Renders the parsed document to plain text without formatting markers (useful for logs and diagnostics).
     */
    public String toPlainText() {
        StringBuilder sb = new StringBuilder();
        for (int i = 0; i < blocks.size(); i++) {
            if (i > 0) {
                sb.append('\n');
            }
            MarkdownBlock block = blocks.get(i);
            if (block instanceof MarkdownBlock.HeadingBlock h) {
                appendSpans(sb, h.spans());
            } else if (block instanceof MarkdownBlock.BulletListItem b) {
                sb.append("- ");
                appendSpans(sb, b.spans());
            } else if (block instanceof MarkdownBlock.OrderedListItem o) {
                sb.append(o.number()).append(". ");
                appendSpans(sb, o.spans());
            } else if (block instanceof MarkdownBlock.ParagraphBlock p) {
                appendSpans(sb, p.spans());
            }
        }
        return sb.toString();
    }

    private static void appendSpans(StringBuilder sb, List<InlineSpan> spans) {
        for (InlineSpan span : spans) {
            sb.append(span.text());
        }
    }
}
