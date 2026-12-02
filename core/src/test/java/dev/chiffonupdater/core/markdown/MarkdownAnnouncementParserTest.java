package dev.chiffonupdater.core.markdown;

import org.junit.jupiter.api.Test;

import java.nio.charset.StandardCharsets;
import java.util.List;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertTrue;

class MarkdownAnnouncementParserTest {

    @Test
    void parsesSupportedPlainTextMarkdownSubset() {
        String md = """
                ## 5.4.0 更新公告
                本次更新包含以下内容：

                - 修复 **模组冲突** 问题
                * 新增 `chiffon-updater.json` 配置校验
                1. 自动重启前会先提示玩家
                2. 支持 **双语** 公告
                """;

        AnnouncementDocument doc = MarkdownAnnouncementParser.parse(md);
        assertFalse(doc.truncated());
        assertFalse(doc.sanitizationStats().hadForbiddenContent());

        MarkdownBlock.HeadingBlock heading = assertInstanceOf(MarkdownBlock.HeadingBlock.class, doc.blocks().get(0));
        assertEquals(2, heading.level());
        assertEquals(List.of(new InlineSpan.TextSpan("5.4.0 更新公告")), heading.spans());

        MarkdownBlock.ParagraphBlock para = assertInstanceOf(MarkdownBlock.ParagraphBlock.class, doc.blocks().get(1));
        assertEquals(List.of(new InlineSpan.TextSpan("本次更新包含以下内容：")), para.spans());

        assertInstanceOf(MarkdownBlock.BlankLine.class, doc.blocks().get(2));

        MarkdownBlock.BulletListItem bullet1 = assertInstanceOf(MarkdownBlock.BulletListItem.class, doc.blocks().get(3));
        assertEquals(List.of(
                new InlineSpan.TextSpan("修复 "),
                new InlineSpan.BoldSpan("模组冲突"),
                new InlineSpan.TextSpan(" 问题")
        ), bullet1.spans());

        MarkdownBlock.BulletListItem bullet2 = assertInstanceOf(MarkdownBlock.BulletListItem.class, doc.blocks().get(4));
        assertEquals(List.of(
                new InlineSpan.TextSpan("新增 "),
                new InlineSpan.CodeSpan("chiffon-updater.json"),
                new InlineSpan.TextSpan(" 配置校验")
        ), bullet2.spans());

        MarkdownBlock.OrderedListItem ordered1 = assertInstanceOf(MarkdownBlock.OrderedListItem.class, doc.blocks().get(5));
        assertEquals(1, ordered1.number());
        assertEquals(List.of(new InlineSpan.TextSpan("自动重启前会先提示玩家")), ordered1.spans());
    }

    @Test
    void a25_ignoresEmbeddedImagesStripsExternalLinksAndHtmlWithoutNetworkCalls() {
        String malicious = """
                ## 安全测试公告
                ![](https://evil.example.com/tracker.png)
                ![横幅图](http://evil.example.com/banner.jpg)
                请点击 [钓鱼链接](https://phishing.example.com/login) 查看详情
                <img src="https://evil.example.com/pixel.gif" />
                <script>alert('xss')</script>
                <b>重要提示</b>：保留正常 **粗体** 与 `code`
                <https://autolink.example.com/track>
                """;

        AnnouncementDocument doc = MarkdownAnnouncementParser.parse(malicious);
        assertTrue(doc.sanitizationStats().strippedImages() >= 2);
        assertTrue(doc.sanitizationStats().strippedLinks() >= 2);
        assertTrue(doc.sanitizationStats().strippedHtmlTags() >= 3);

        String plain = doc.toPlainText();
        assertFalse(plain.contains("evil.example.com"));
        assertFalse(plain.contains("phishing.example.com"));
        assertFalse(plain.contains("autolink.example.com"));
        assertFalse(plain.contains("<script"));
        assertFalse(plain.contains("alert"));
        assertFalse(plain.contains("<img"));
        assertFalse(plain.contains("<b>"));
        assertTrue(plain.contains("横幅图"));
        assertTrue(plain.contains("请点击 钓鱼链接 查看详情"));
        assertTrue(plain.contains("重要提示：保留正常 粗体 与 code"));
    }

    @Test
    void enforces8KbUtf8CapWithoutSplittingMultiByteChineseCharacters() {
        // Exactly 8192 ASCII bytes -> not truncated
        String exact8Kb = "a".repeat(MarkdownAnnouncementParser.MAX_UTF8_BYTES);
        AnnouncementDocument exactDoc = MarkdownAnnouncementParser.parse(exact8Kb);
        assertFalse(exactDoc.truncated());
        assertEquals(8192, exactDoc.originalUtf8Bytes());
        assertEquals(8192, exactDoc.retainedUtf8Bytes());

        // Over 8192 bytes using 3-byte Chinese characters ('中' = 3 bytes, 3000 chars = 9000 bytes)
        String over8KbChinese = "中".repeat(3000);
        AnnouncementDocument truncatedDoc = MarkdownAnnouncementParser.parse(over8KbChinese);
        assertTrue(truncatedDoc.truncated());
        assertEquals(9000, truncatedDoc.originalUtf8Bytes());
        assertTrue(truncatedDoc.retainedUtf8Bytes() <= MarkdownAnnouncementParser.MAX_UTF8_BYTES);
        // 8192 / 3 = 2730 full characters = 8190 bytes
        assertEquals(8190, truncatedDoc.retainedUtf8Bytes());
        String plain = truncatedDoc.toPlainText();
        assertEquals(2730, plain.length());
        assertEquals(8190, plain.getBytes(StandardCharsets.UTF_8).length);
        assertFalse(plain.contains("\uFFFD"));
    }

    @Test
    void preservesMultipleInlineCodeSpansSeparatedByCjkPunctuation() {
        String md = "- 更新器只管理清单内文件，不删除玩家自行放入 `mods/`、`resourcepacks/` 的个人文件。";
        AnnouncementDocument doc = MarkdownAnnouncementParser.parse(md);
        assertEquals(1, doc.blocks().size());
        MarkdownBlock.BulletListItem bullet = assertInstanceOf(MarkdownBlock.BulletListItem.class, doc.blocks().get(0));
        assertEquals(List.of(
                new InlineSpan.TextSpan("更新器只管理清单内文件，不删除玩家自行放入 "),
                new InlineSpan.CodeSpan("mods/"),
                new InlineSpan.TextSpan("、"),
                new InlineSpan.CodeSpan("resourcepacks/"),
                new InlineSpan.TextSpan(" 的个人文件。")
        ), bullet.spans());
    }

    @Test
    void deduplicatesLeadingH1MatchingAgreementHeaderTitle() {
        String md = """
                # 使用政策与隐私条款 · Terms of Use & Privacy Policy

                ## 中文
                条款正文。
                """;
        AnnouncementDocument parsed = MarkdownAnnouncementParser.parse(md);

        // Matches Chinese panel title
        AnnouncementDocument zhDeduped = parsed.withoutDuplicateLeadingH1("使用政策与隐私条款");
        MarkdownBlock.HeadingBlock firstZh = assertInstanceOf(MarkdownBlock.HeadingBlock.class, zhDeduped.blocks().get(0));
        assertEquals(2, firstZh.level());
        assertEquals(List.of(new InlineSpan.TextSpan("中文")), firstZh.spans());

        // Matches English panel title
        AnnouncementDocument enDeduped = parsed.withoutDuplicateLeadingH1("Terms of Use & Privacy Policy");
        MarkdownBlock.HeadingBlock firstEn = assertInstanceOf(MarkdownBlock.HeadingBlock.class, enDeduped.blocks().get(0));
        assertEquals(2, firstEn.level());

        // Non-matching leading H1 is preserved
        AnnouncementDocument nonMatching = MarkdownAnnouncementParser.parse("# 1. 适用范围\n正文")
                .withoutDuplicateLeadingH1("使用政策与隐私条款");
        MarkdownBlock.HeadingBlock keptH1 = assertInstanceOf(MarkdownBlock.HeadingBlock.class, nonMatching.blocks().get(0));
        assertEquals(1, keptH1.level());
        assertEquals(List.of(new InlineSpan.TextSpan("1. 适用范围")), keptH1.spans());

        // H2 matching title is not stripped
        AnnouncementDocument keptH2 = MarkdownAnnouncementParser.parse("## 使用政策与隐私条款\n正文")
                .withoutDuplicateLeadingH1("使用政策与隐私条款");
        assertEquals(2, assertInstanceOf(MarkdownBlock.HeadingBlock.class, keptH2.blocks().get(0)).level());
    }
}
