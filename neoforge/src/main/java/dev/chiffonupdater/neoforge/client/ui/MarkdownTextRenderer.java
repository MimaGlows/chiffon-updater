package dev.chiffonupdater.neoforge.client.ui;

import dev.chiffonupdater.core.markdown.AnnouncementDocument;
import dev.chiffonupdater.core.markdown.InlineSpan;
import dev.chiffonupdater.core.markdown.MarkdownAnnouncementParser;
import dev.chiffonupdater.core.markdown.MarkdownBlock;
import net.minecraft.client.gui.Font;
import net.minecraft.client.gui.GuiGraphics;
import net.minecraft.network.chat.Component;
import net.minecraft.network.chat.MutableComponent;
import net.minecraft.network.chat.Style;
import net.minecraft.util.FormattedCharSequence;

import java.util.ArrayList;
import java.util.List;

/**
 * Renders {@link AnnouncementDocument} strictly using native 1x Minecraft {@link Font} with
 * scissor clipping and a 4px pixel scrollbar (FR-4.2, FR-4.4, A25).
 *
 * <p>No external images, no clickable URLs, no HTML, no inline code background boxes, and no
 * non-integer font scaling.
 */
public final class MarkdownTextRenderer {
    public static final int COLOR_PRIMARY = 0xFFFFFFFF;
    public static final int COLOR_SECONDARY = 0xFFB8B8B8;
    public static final int COLOR_CODE = 0xFFC8DEFF;
    public static final int COLOR_WARN = 0xFFFFBA42;
    public static final int LINE_STEP = 11;
    public static final int SCROLLBAR_WIDTH = 4;
    public static final int SCROLLBAR_GAP = 4;
    private static final int BULLET_INDENT_X = 8;
    private static final int ORDERED_INDENT_X = 10;

    private record WrappedLine(FormattedCharSequence text, int indentX, int extraTopGap) {
    }

    private String lastSourceKey = "";
    private int lastWrapWidth = -1;
    private List<WrappedLine> wrappedLines = List.of();
    private int totalContentHeight = 0;
    private double scrollOffset = 0.0;

    public static int textWrapWidth(int viewportWidth) {
        return Math.max(40, viewportWidth - SCROLLBAR_WIDTH - SCROLLBAR_GAP);
    }

    public void resetScroll() {
        this.scrollOffset = 0.0;
    }

    public void setContent(
            Font font,
            int wrapWidth,
            String liveNoticeText,
            int accentArgb,
            String rawMarkdown,
            Component truncationNotice
    ) {
        setContent(font, wrapWidth, liveNoticeText, accentArgb, rawMarkdown, truncationNotice, null);
    }

    public void setContent(
            Font font,
            int wrapWidth,
            String liveNoticeText,
            int accentArgb,
            String rawMarkdown,
            Component truncationNotice,
            String deduplicateLeadingH1Title
    ) {
        int effectiveWidth = Math.max(40, wrapWidth);
        String key = (liveNoticeText == null ? "" : liveNoticeText)
                + "\u0000" + accentArgb
                + "\u0000" + (deduplicateLeadingH1Title == null ? "" : deduplicateLeadingH1Title)
                + "\u0000" + (rawMarkdown == null ? "" : rawMarkdown);
        if (key.equals(lastSourceKey) && effectiveWidth == lastWrapWidth) {
            return;
        }
        lastSourceKey = key;
        lastWrapWidth = effectiveWidth;

        List<WrappedLine> lines = new ArrayList<>();
        int height = 0;

        // Optional live_notice rendered purely with colored text + blank line (no left vertical bar)
        if (liveNoticeText != null && !liveNoticeText.isBlank()) {
            MutableComponent noticeComp = Component.literal(liveNoticeText)
                    .withStyle(Style.EMPTY.withColor(accentArgb & 0x00FFFFFF));
            for (FormattedCharSequence seq : font.split(noticeComp, effectiveWidth)) {
                lines.add(new WrappedLine(seq, 0, 0));
                height += LINE_STEP;
            }
            height += 6;
            lines.add(new WrappedLine(FormattedCharSequence.EMPTY, 0, 0));
        }

        AnnouncementDocument doc = MarkdownAnnouncementParser.parse(rawMarkdown == null ? "" : rawMarkdown)
                .withoutDuplicateLeadingH1(deduplicateLeadingH1Title);
        boolean firstBlock = lines.isEmpty();

        for (MarkdownBlock block : doc.blocks()) {
            if (block instanceof MarkdownBlock.BlankLine) {
                continue;
            }
            if (block instanceof MarkdownBlock.HeadingBlock heading) {
                int topGap = firstBlock ? 0 : 5;
                MutableComponent comp = spansToComponent(heading.spans(), COLOR_PRIMARY, true);
                boolean firstLine = true;
                for (FormattedCharSequence seq : font.split(comp, effectiveWidth)) {
                    int gap = firstLine ? topGap : 0;
                    lines.add(new WrappedLine(seq, 0, gap));
                    height += gap + LINE_STEP;
                    firstLine = false;
                }
                firstBlock = false;
            } else if (block instanceof MarkdownBlock.BulletListItem bullet) {
                MutableComponent comp = Component.literal("- ")
                        .withStyle(Style.EMPTY.withColor(COLOR_SECONDARY & 0x00FFFFFF))
                        .append(spansToComponent(bullet.spans(), COLOR_SECONDARY, false));
                int listWrapWidth = Math.max(32, effectiveWidth - BULLET_INDENT_X);
                boolean firstLine = true;
                for (FormattedCharSequence seq : font.split(comp, listWrapWidth)) {
                    lines.add(new WrappedLine(seq, firstLine ? 0 : BULLET_INDENT_X, 0));
                    height += LINE_STEP;
                    firstLine = false;
                }
                firstBlock = false;
            } else if (block instanceof MarkdownBlock.OrderedListItem ordered) {
                MutableComponent comp = Component.literal(ordered.number() + ". ")
                        .withStyle(Style.EMPTY.withColor(COLOR_SECONDARY & 0x00FFFFFF))
                        .append(spansToComponent(ordered.spans(), COLOR_SECONDARY, false));
                int listWrapWidth = Math.max(32, effectiveWidth - ORDERED_INDENT_X);
                boolean firstLine = true;
                for (FormattedCharSequence seq : font.split(comp, listWrapWidth)) {
                    lines.add(new WrappedLine(seq, firstLine ? 0 : ORDERED_INDENT_X, 0));
                    height += LINE_STEP;
                    firstLine = false;
                }
                firstBlock = false;
            } else if (block instanceof MarkdownBlock.ParagraphBlock paragraph) {
                MutableComponent comp = spansToComponent(paragraph.spans(), COLOR_SECONDARY, false);
                for (FormattedCharSequence seq : font.split(comp, effectiveWidth)) {
                    lines.add(new WrappedLine(seq, 0, 0));
                    height += LINE_STEP;
                }
                height += 3;
                firstBlock = false;
            }
        }

        if (doc.truncated() && truncationNotice != null) {
            MutableComponent warnComp = truncationNotice.copy()
                    .withStyle(Style.EMPTY.withColor(COLOR_WARN & 0x00FFFFFF));
            boolean firstLine = true;
            for (FormattedCharSequence seq : font.split(warnComp, effectiveWidth)) {
                int gap = firstLine ? 4 : 0;
                lines.add(new WrappedLine(seq, 0, gap));
                height += gap + LINE_STEP;
                firstLine = false;
            }
        }

        this.wrappedLines = List.copyOf(lines);
        this.totalContentHeight = height;
        clampScroll(1);
    }

    public boolean mouseScrolled(int x, int y, int width, int height, double mouseX, double mouseY, double scrollY) {
        if (mouseX < x || mouseX > x + width || mouseY < y || mouseY > y + height) {
            return false;
        }
        int maxScroll = Math.max(0, totalContentHeight - height);
        if (maxScroll <= 0) {
            return false;
        }
        scrollOffset = Math.max(0.0, Math.min(maxScroll, scrollOffset - scrollY * (LINE_STEP * 2.0)));
        return true;
    }

    public void render(GuiGraphics graphics, Font font, int x, int y, int width, int height) {
        if (width <= 0 || height <= 0) {
            return;
        }
        clampScroll(height);

        boolean hasScrollbar = totalContentHeight > height;
        int scissorRight = hasScrollbar ? Math.max(x, x + width - SCROLLBAR_WIDTH - 1) : x + width;
        graphics.enableScissor(x, y, scissorRight, y + height);
        int cursorY = y - (int) Math.round(scrollOffset);
        for (WrappedLine line : wrappedLines) {
            cursorY += line.extraTopGap();
            if (cursorY + LINE_STEP >= y && cursorY <= y + height) {
                if (line.text() != FormattedCharSequence.EMPTY) {
                    graphics.drawString(font, line.text(), x + line.indentX(), cursorY, COLOR_SECONDARY, true);
                }
            }
            cursorY += LINE_STEP;
        }
        graphics.disableScissor();

        if (hasScrollbar) {
            int barX = x + width - SCROLLBAR_WIDTH;
            graphics.fill(barX, y, barX + SCROLLBAR_WIDTH, y + height, 0x59000000);
            int thumbH = Math.max(16, (int) ((double) height * height / totalContentHeight));
            int maxScroll = Math.max(1, totalContentHeight - height);
            int thumbY = y + (int) ((scrollOffset / maxScroll) * (height - thumbH));
            graphics.fill(barX, thumbY, barX + SCROLLBAR_WIDTH, thumbY + thumbH, 0xFF787880);
        }
    }

    private void clampScroll(int viewportHeight) {
        int maxScroll = Math.max(0, totalContentHeight - Math.max(1, viewportHeight));
        if (scrollOffset > maxScroll) {
            scrollOffset = maxScroll;
        }
        if (scrollOffset < 0.0) {
            scrollOffset = 0.0;
        }
    }

    private static MutableComponent spansToComponent(List<InlineSpan> spans, int defaultArgb, boolean forceBold) {
        MutableComponent root = Component.empty();
        int baseRgb = defaultArgb & 0x00FFFFFF;
        for (InlineSpan span : spans) {
            if (span instanceof InlineSpan.BoldSpan bold) {
                root.append(Component.literal(bold.text())
                        .withStyle(Style.EMPTY.withColor(COLOR_PRIMARY & 0x00FFFFFF).withBold(true)));
            } else if (span instanceof InlineSpan.CodeSpan code) {
                // Pure colored text without any background box
                root.append(Component.literal(code.text())
                        .withStyle(Style.EMPTY.withColor(COLOR_CODE & 0x00FFFFFF).withBold(forceBold)));
            } else if (span instanceof InlineSpan.TextSpan text) {
                root.append(Component.literal(text.text())
                        .withStyle(Style.EMPTY.withColor(baseRgb).withBold(forceBold)));
            }
        }
        return root;
    }
}
