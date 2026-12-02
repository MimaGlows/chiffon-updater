package dev.chiffonupdater.core.markdown;

import java.util.Objects;

/**
 * Restricted inline span AST for update announcements (FR-4.2).
 * Intentionally omits link, image, and HTML span types at the type-system level.
 */
public sealed interface InlineSpan permits
        InlineSpan.TextSpan,
        InlineSpan.BoldSpan,
        InlineSpan.CodeSpan {

    String text();

    record TextSpan(String text) implements InlineSpan {
        public TextSpan {
            Objects.requireNonNull(text, "text");
        }
    }

    record BoldSpan(String text) implements InlineSpan {
        public BoldSpan {
            Objects.requireNonNull(text, "text");
        }
    }

    record CodeSpan(String text) implements InlineSpan {
        public CodeSpan {
            Objects.requireNonNull(text, "text");
        }
    }
}
