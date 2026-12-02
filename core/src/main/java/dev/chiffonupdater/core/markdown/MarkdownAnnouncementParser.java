package dev.chiffonupdater.core.markdown;

import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.List;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Plain-text Markdown subset parser and sanitizer for announcements (FR-4.2, FR-4.4, A25).
 *
 * <p>Supported subset ONLY:
 * <ul>
 *   <li>Headings ({@code #} .. {@code ######})</li>
 *   <li>Line breaks / paragraphs</li>
 *   <li>Unordered ({@code -} / {@code *}) and ordered ({@code 1.}) lists</li>
 *   <li>Bold ({@code **text**}) and inline code ({@code `code`})</li>
 * </ul>
 *
 * <p>Strictly enforces:
 * <ul>
 *   <li>Maximum 8 KB ({@value #MAX_UTF8_BYTES} UTF-8 bytes), truncated cleanly on Unicode code-point boundaries</li>
 *   <li>Zero external links, zero embedded images ({@code ![](http...)} ignored safely with zero network I/O)</li>
 *   <li>Zero HTML tags, comments, scripts, or styles</li>
 * </ul>
 */
public final class MarkdownAnnouncementParser {
    public static final int MAX_UTF8_BYTES = 8 * 1024;

    private static final Pattern SCRIPT_OR_STYLE_BLOCK = Pattern.compile(
            "(?is)<(script|style)\\b[^>]*>.*?</\\1\\s*>"
    );
    private static final Pattern HTML_COMMENT = Pattern.compile("(?s)<!--.*?-->");
    private static final Pattern AUTOLINK = Pattern.compile(
            "(?i)<(?:https?|ftp|mailto|javascript|data):[^<>\\s]+>"
    );
    private static final Pattern HTML_TAG = Pattern.compile(
            "</?[A-Za-z][A-Za-z0-9:-]*(?:\\s+[^<>]*)?/?>"
    );
    private static final Pattern REFERENCE_DEF_LINE = Pattern.compile(
            "^\\s{0,3}\\[[^\\]]+]:\\s*\\S.*$"
    );
    private static final Pattern INLINE_IMAGE = Pattern.compile(
            "!\\[([^\\]]*)\\]\\(([^)]*)\\)"
    );
    private static final Pattern REFERENCE_IMAGE = Pattern.compile(
            "!\\[([^\\]]*)\\]\\[[^\\]]*\\]"
    );
    private static final Pattern INLINE_LINK = Pattern.compile(
            "(?<!!)\\[([^\\]]*)\\]\\(([^)]*)\\)"
    );
    private static final Pattern REFERENCE_LINK = Pattern.compile(
            "(?<!!)\\[([^\\]]+)\\]\\[[^\\]]*\\]"
    );

    private static final Pattern HEADING_LINE = Pattern.compile("^\\s{0,3}(#{1,6})\\s+(.+?)\\s*$");
    private static final Pattern BULLET_LINE = Pattern.compile("^\\s{0,3}[-*]\\s+(.+?)\\s*$");
    private static final Pattern ORDERED_LINE = Pattern.compile("^\\s{0,3}(\\d{1,6})\\.\\s+(.+?)\\s*$");

    private MarkdownAnnouncementParser() {
    }

    public static AnnouncementDocument parse(String rawMarkdown) {
        if (rawMarkdown == null || rawMarkdown.isEmpty()) {
            return new AnnouncementDocument(List.of(), false, 0, 0, SanitizationStats.CLEAN);
        }

        byte[] originalBytes = rawMarkdown.getBytes(StandardCharsets.UTF_8);
        int originalLength = originalBytes.length;
        boolean truncated = originalLength > MAX_UTF8_BYTES;
        String bounded = truncated ? truncateUtf8Safely(rawMarkdown, MAX_UTF8_BYTES) : rawMarkdown;
        int retainedLength = bounded.getBytes(StandardCharsets.UTF_8).length;

        String normalized = normalizeLineEndingsAndControls(bounded);
        SanitizeCounters counters = new SanitizeCounters();

        // 1. Strip script/style blocks, HTML comments, autolinks, and HTML tags
        String text = stripPattern(normalized, SCRIPT_OR_STYLE_BLOCK, counters, CounterKind.HTML);
        text = stripPattern(text, HTML_COMMENT, counters, CounterKind.HTML);
        text = stripPattern(text, AUTOLINK, counters, CounterKind.LINK);
        text = stripPattern(text, HTML_TAG, counters, CounterKind.HTML);

        // 2. Parse lines into safe blocks, stripping images and links per line
        String[] rawLines = text.split("\n", -1);
        List<MarkdownBlock> blocks = new ArrayList<>();

        for (String rawLine : rawLines) {
            if (REFERENCE_DEF_LINE.matcher(rawLine).matches()) {
                counters.links++;
                continue;
            }

            boolean originallyNonBlank = !rawLine.isBlank();
            String sanitizedLine = sanitizeImagesAndLinks(rawLine, counters);

            if (sanitizedLine.isBlank()) {
                // Ignore lines that became empty solely because an image/link/HTML construct was stripped
                if (!originallyNonBlank) {
                    blocks.add(MarkdownBlock.BlankLine.INSTANCE);
                }
                continue;
            }

            Matcher heading = HEADING_LINE.matcher(sanitizedLine);
            if (heading.matches()) {
                int level = heading.group(1).length();
                List<InlineSpan> spans = parseInlineSpans(heading.group(2));
                if (!spans.isEmpty()) {
                    blocks.add(new MarkdownBlock.HeadingBlock(level, spans));
                }
                continue;
            }

            Matcher bullet = BULLET_LINE.matcher(sanitizedLine);
            if (bullet.matches()) {
                List<InlineSpan> spans = parseInlineSpans(bullet.group(1));
                if (!spans.isEmpty()) {
                    blocks.add(new MarkdownBlock.BulletListItem(spans));
                }
                continue;
            }

            Matcher ordered = ORDERED_LINE.matcher(sanitizedLine);
            if (ordered.matches()) {
                int number = Integer.parseInt(ordered.group(1));
                List<InlineSpan> spans = parseInlineSpans(ordered.group(2));
                if (!spans.isEmpty()) {
                    blocks.add(new MarkdownBlock.OrderedListItem(number, spans));
                }
                continue;
            }

            List<InlineSpan> spans = parseInlineSpans(sanitizedLine.trim());
            if (!spans.isEmpty()) {
                blocks.add(new MarkdownBlock.ParagraphBlock(spans));
            }
        }

        return new AnnouncementDocument(
                blocks,
                truncated,
                originalLength,
                retainedLength,
                new SanitizationStats(counters.images, counters.links, counters.html)
        );
    }

    static String truncateUtf8Safely(String input, int maxBytes) {
        int byteCount = 0;
        int idx = 0;
        int len = input.length();
        while (idx < len) {
            int cp = input.codePointAt(idx);
            int cpBytes = utf8Length(cp);
            if (byteCount + cpBytes > maxBytes) {
                break;
            }
            byteCount += cpBytes;
            idx += Character.charCount(cp);
        }
        return input.substring(0, idx);
    }

    private static int utf8Length(int codePoint) {
        if (codePoint <= 0x7F) {
            return 1;
        }
        if (codePoint <= 0x7FF) {
            return 2;
        }
        if (codePoint <= 0xFFFF) {
            return 3;
        }
        return 4;
    }

    private static String normalizeLineEndingsAndControls(String input) {
        StringBuilder sb = new StringBuilder(input.length());
        int len = input.length();
        for (int i = 0; i < len; i++) {
            char ch = input.charAt(i);
            if (ch == '\r') {
                if (i + 1 < len && input.charAt(i + 1) == '\n') {
                    i++;
                }
                sb.append('\n');
            } else if (ch == '\t') {
                sb.append(' ');
            } else if (ch == '\n' || (ch >= 0x20 && ch != 0x7F)) {
                sb.append(ch);
            }
        }
        return sb.toString();
    }

    private enum CounterKind {
        IMAGE, LINK, HTML
    }

    private static final class SanitizeCounters {
        int images;
        int links;
        int html;
    }

    private static String stripPattern(String text, Pattern pattern, SanitizeCounters counters, CounterKind kind) {
        Matcher matcher = pattern.matcher(text);
        StringBuilder sb = new StringBuilder();
        while (matcher.find()) {
            switch (kind) {
                case IMAGE -> counters.images++;
                case LINK -> counters.links++;
                case HTML -> counters.html++;
            }
            matcher.appendReplacement(sb, "");
        }
        matcher.appendTail(sb);
        return sb.toString();
    }

    private static String sanitizeImagesAndLinks(String line, SanitizeCounters counters) {
        String current = line;
        current = replaceKeepGroup1(current, INLINE_IMAGE, counters, CounterKind.IMAGE);
        current = replaceKeepGroup1(current, REFERENCE_IMAGE, counters, CounterKind.IMAGE);
        current = replaceKeepGroup1(current, INLINE_LINK, counters, CounterKind.LINK);
        current = replaceKeepGroup1(current, REFERENCE_LINK, counters, CounterKind.LINK);
        return current;
    }

    private static String replaceKeepGroup1(String text, Pattern pattern, SanitizeCounters counters, CounterKind kind) {
        Matcher matcher = pattern.matcher(text);
        StringBuilder sb = new StringBuilder();
        while (matcher.find()) {
            switch (kind) {
                case IMAGE -> counters.images++;
                case LINK -> counters.links++;
                case HTML -> counters.html++;
            }
            String replacement = matcher.group(1) != null ? matcher.group(1) : "";
            matcher.appendReplacement(sb, Matcher.quoteReplacement(replacement));
        }
        matcher.appendTail(sb);
        return sb.toString();
    }

    private static List<InlineSpan> parseInlineSpans(String text) {
        List<InlineSpan> spans = new ArrayList<>();
        StringBuilder plain = new StringBuilder();
        int i = 0;
        int len = text.length();

        while (i < len) {
            char ch = text.charAt(i);
            if (ch == '`') {
                int close = text.indexOf('`', i + 1);
                if (close > i + 1) {
                    flushPlain(plain, spans);
                    spans.add(new InlineSpan.CodeSpan(text.substring(i + 1, close)));
                    i = close + 1;
                    continue;
                }
            } else if (ch == '*' && i + 1 < len && text.charAt(i + 1) == '*') {
                int close = text.indexOf("**", i + 2);
                if (close > i + 2) {
                    flushPlain(plain, spans);
                    spans.add(new InlineSpan.BoldSpan(text.substring(i + 2, close)));
                    i = close + 2;
                    continue;
                }
            }
            plain.append(ch);
            i++;
        }

        flushPlain(plain, spans);
        return spans;
    }

    private static void flushPlain(StringBuilder plain, List<InlineSpan> spans) {
        if (!plain.isEmpty()) {
            spans.add(new InlineSpan.TextSpan(plain.toString()));
            plain.setLength(0);
        }
    }
}
