package dev.chiffonupdater.core.markdown;

import java.util.List;
import java.util.Objects;

/**
 * Restricted block-level AST for update announcements (FR-4.2):
 * headings, line breaks/paragraphs, unordered lists, and ordered lists.
 */
public sealed interface MarkdownBlock permits
        MarkdownBlock.HeadingBlock,
        MarkdownBlock.BulletListItem,
        MarkdownBlock.OrderedListItem,
        MarkdownBlock.ParagraphBlock,
        MarkdownBlock.BlankLine {

    record HeadingBlock(int level, List<InlineSpan> spans) implements MarkdownBlock {
        public HeadingBlock {
            if (level < 1 || level > 6) {
                throw new IllegalArgumentException("Heading level must be between 1 and 6, got " + level);
            }
            spans = List.copyOf(Objects.requireNonNull(spans, "spans"));
        }
    }

    record BulletListItem(List<InlineSpan> spans) implements MarkdownBlock {
        public BulletListItem {
            spans = List.copyOf(Objects.requireNonNull(spans, "spans"));
        }
    }

    record OrderedListItem(int number, List<InlineSpan> spans) implements MarkdownBlock {
        public OrderedListItem {
            if (number < 0) {
                throw new IllegalArgumentException("Ordered list item number must be non-negative");
            }
            spans = List.copyOf(Objects.requireNonNull(spans, "spans"));
        }
    }

    record ParagraphBlock(List<InlineSpan> spans) implements MarkdownBlock {
        public ParagraphBlock {
            spans = List.copyOf(Objects.requireNonNull(spans, "spans"));
        }
    }

    final class BlankLine implements MarkdownBlock {
        public static final BlankLine INSTANCE = new BlankLine();

        private BlankLine() {
        }

        @Override
        public String toString() {
            return "BlankLine";
        }
    }
}
