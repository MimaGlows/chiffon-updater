package dev.chiffonupdater.server.workbench;

import dev.chiffonupdater.core.packwiz.GlobPathMatcher;

import java.util.List;
import java.util.Locale;
import java.util.Optional;

/**
 * Advises admins when a {@code config/*} file belongs to a mod known to rewrite its config at runtime
 * (DistantHorizons, Quark, SophisticatedCore, TACZ, FancyMenu, Drippy, Sodium, Iris, etc.), so the UI
 * can warn before switching from {@code PRESERVE} to {@code OVERWRITE}.
 */
public final class RewrittenConfigAdvisor {
    public record RewriteRiskHint(
            String modFamily,
            String reasonZh,
            String reasonEn
    ) {
    }

    private record Rule(String keyword, String modFamily, String reasonZh, String reasonEn) {
    }

    private static final List<Rule> RULES = List.of(
            new Rule("distanthorizons", "DistantHorizons",
                    "DistantHorizons 会根据玩家显卡与视距动态回写配置，建议保持 PRESERVE 避免循环更新",
                    "DistantHorizons dynamically rewrites GPU/LOD settings; keep PRESERVE to avoid update loops"),
            new Rule("quark", "Quark",
                    "Quark 会在启动时重新格式化并补全配置注释，强制覆盖易导致每次启动重复更新",
                    "Quark reformats and rewrites config comments on startup; keep PRESERVE"),
            new Rule("sophisticatedcore", "SophisticatedCore",
                    "SophisticatedCore 会按模组环境动态回写默认项，建议保持 PRESERVE",
                    "SophisticatedCore rewrites runtime defaults; keep PRESERVE"),
            new Rule("sophisticatedbackpacks", "SophisticatedBackpacks",
                    "SophisticatedBackpacks 配置易在启动时自动回写，建议保持 PRESERVE",
                    "SophisticatedBackpacks config is frequently rewritten on startup; keep PRESERVE"),
            new Rule("tacz", "TACZ",
                    "TACZ 枪械配置包含客户端键位与音频偏好且可能回写，建议保持 PRESERVE",
                    "TACZ config stores client preferences and may be rewritten; keep PRESERVE"),
            new Rule("fancymenu", "FancyMenu",
                    "FancyMenu 会回写缓存时间戳与本地窗口参数，强烈建议保持 PRESERVE",
                    "FancyMenu rewrites timestamps and window state; strongly recommend PRESERVE"),
            new Rule("drippyloadingscreen", "DrippyLoadingScreen",
                    "DrippyLoadingScreen 会动态回写界面布局状态，强烈建议保持 PRESERVE",
                    "DrippyLoadingScreen rewrites layout state at startup; strongly recommend PRESERVE"),
            new Rule("sodium", "Sodium",
                    "Sodium 画质选项因玩家显卡性能差异极大且游戏内修改会立即回写，建议保持 PRESERVE",
                    "Sodium graphics options are per-player GPU settings rewritten in-game; keep PRESERVE"),
            new Rule("embeddium", "Embeddium",
                    "Embeddium 画质选项因玩家显卡差异会实时回写，建议保持 PRESERVE",
                    "Embeddium graphics options are per-player settings; keep PRESERVE"),
            new Rule("iris", "Iris / Oculus",
                    "Iris/Oculus 光影开关配置由玩家本地切换回写，建议保持 PRESERVE",
                    "Iris/Oculus shader selection is rewritten by players locally; keep PRESERVE"),
            new Rule("oculus", "Iris / Oculus",
                    "Oculus 光影配置由玩家本地切换回写，建议保持 PRESERVE",
                    "Oculus shader selection is rewritten locally; keep PRESERVE"),
            new Rule("jei", "JEI",
                    "JEI 书签与客户端界面配置常被玩家修改，建议保持 PRESERVE",
                    "JEI client config and bookmarks are frequently modified by players; keep PRESERVE"),
            new Rule("xaero", "Xaero's Map",
                    "Xaero 地图配置包含玩家个人小地图偏好，建议保持 PRESERVE",
                    "Xaero map configs hold personal minimap preferences; keep PRESERVE"),
            new Rule("journeymap", "JourneyMap",
                    "JourneyMap 配置包含玩家个人小地图偏好并会回写，建议保持 PRESERVE",
                    "JourneyMap rewrites client map settings; keep PRESERVE"),
            new Rule("fml.toml", "NeoForge FML",
                    "NeoForge FML 启动时会回写版本号与引导参数，强烈建议保持 PRESERVE",
                    "NeoForge FML rewrites boot parameters on launch; strongly recommend PRESERVE"),
            new Rule("neoforge-common", "NeoForge",
                    "NeoForge 核心配置在启动时可能回写默认字段，建议保持 PRESERVE",
                    "NeoForge common config may rewrite defaults on startup; keep PRESERVE")
    );

    private RewrittenConfigAdvisor() {
    }

    public static Optional<RewriteRiskHint> check(String relativePath) {
        if (relativePath == null || relativePath.isBlank()) {
            return Optional.empty();
        }
        String lower = GlobPathMatcher.normalizePath(relativePath).toLowerCase(Locale.ROOT);
        for (Rule r : RULES) {
            if (lower.contains(r.keyword())) {
                return Optional.of(new RewriteRiskHint(r.modFamily(), r.reasonZh(), r.reasonEn()));
            }
        }
        return Optional.empty();
    }
}
