package dev.chiffonupdater.mod;

import dev.chiffonupdater.core.markdown.AnnouncementDocument;
import dev.chiffonupdater.core.markdown.MarkdownAnnouncementParser;
import dev.chiffonupdater.core.markdown.MarkdownBlock;
import dev.chiffonupdater.mod.client.ui.MarkdownTextRenderer;
import dev.chiffonupdater.mod.client.ui.bg.McefBackgroundRenderer;
import org.junit.jupiter.api.Test;

import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.atomic.AtomicBoolean;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * Shared client UI glue tests for Markdown rendering layout and MCEF reflection bridge absence/close safety.
 */
class ClientUiGlueAndMarkdownTest {

    @Test
    void markdownBulletAndOrderedBoldItemsKeepMarkerOnSameFirstLine() {
        AnnouncementDocument doc = MarkdownAnnouncementParser.parse(
                "- **性能优化**：升级了核心渲染管线并修复了启动卡顿问题\n1. **安全加固**：新增 MCEF 运行时签名校验与自愈\n"
        );
        var contentBlocks = doc.blocks().stream()
                .filter(b -> !(b instanceof MarkdownBlock.BlankLine))
                .toList();
        assertEquals(2, contentBlocks.size(), "Expected exactly 2 list blocks, got: " + doc.blocks());
        MarkdownBlock.BulletListItem bullet = (MarkdownBlock.BulletListItem) contentBlocks.get(0);
        MarkdownBlock.OrderedListItem ordered = (MarkdownBlock.OrderedListItem) contentBlocks.get(1);

        java.util.function.ToIntFunction<String> measure = s -> s.length() * 6;
        java.util.function.BiFunction<String, Integer, List<String>> mcLikeSplitter = (text, maxW) -> {
            int maxChars = Math.max(1, maxW / 6);
            List<String> out = new ArrayList<>();
            int pos = 0;
            while (pos < text.length()) {
                int end = Math.min(text.length(), pos + maxChars);
                out.add(text.substring(pos, end));
                pos = end;
            }
            return out;
        };

        var bulletLines = MarkdownTextRenderer.layoutListItemForTest("- ", 8, bullet.spans(), 96, measure, mcLikeSplitter);
        assertTrue(bulletLines.size() >= 2, "Expected long bullet to wrap onto multiple lines");
        assertEquals("- ", bulletLines.get(0).prefixMarker());
        assertTrue(bulletLines.get(0).bodyText().startsWith("性能优化"));
        assertEquals(null, bulletLines.get(1).prefixMarker());
        assertEquals(bulletLines.get(0).bodyIndentX(), bulletLines.get(1).bodyIndentX());

        var orderedLines = MarkdownTextRenderer.layoutListItemForTest("1. ", 10, ordered.spans(), 96, measure, mcLikeSplitter);
        assertTrue(orderedLines.size() >= 2);
        assertEquals("1. ", orderedLines.get(0).prefixMarker());
        assertTrue(orderedLines.get(0).bodyText().startsWith("安全加固"));
    }

    @Test
    void mcefAbsentEnvironmentFallsBackSafelyWithoutNoClassDefFoundError() {
        assertFalse(McefBackgroundRenderer.isMcefRuntimeInitialized());
        McefBackgroundRenderer renderer = new McefBackgroundRenderer(() -> false, null);
        assertFalse(renderer.isModPresent());
        assertFalse(renderer.tryStart("https://example.com/bg.html", true, 30, 854, 480));
        assertTrue(renderer.isFailed());
        renderer.close();
    }

    public static final class FakeNoArgCloseBrowser {
        final AtomicBoolean closed = new AtomicBoolean(false);

        public void close() {
            closed.set(true);
        }
    }

    public static final class FakeForceBooleanCloseBrowser {
        final AtomicBoolean closed = new AtomicBoolean(false);
        final AtomicBoolean forceArg = new AtomicBoolean(false);

        public void close(boolean force) {
            closed.set(true);
            forceArg.set(force);
        }
    }

    @Test
    void p1_3_mcefCloseSupportsBothNoArgCloseAndCloseBooleanFallback() {
        FakeNoArgCloseBrowser noArgBrowser = new FakeNoArgCloseBrowser();
        assertTrue(McefBackgroundRenderer.closeBrowserInstance(noArgBrowser));
        assertTrue(noArgBrowser.closed.get());

        FakeForceBooleanCloseBrowser jcefBrowser = new FakeForceBooleanCloseBrowser();
        assertTrue(McefBackgroundRenderer.closeBrowserInstance(jcefBrowser));
        assertTrue(jcefBrowser.closed.get());
        assertTrue(jcefBrowser.forceArg.get(), "close(boolean) fallback must pass force=true");
    }
}
