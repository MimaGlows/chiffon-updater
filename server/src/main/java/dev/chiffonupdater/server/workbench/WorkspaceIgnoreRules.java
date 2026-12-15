package dev.chiffonupdater.server.workbench;

import dev.chiffonupdater.core.packwiz.GlobPathMatcher;
import dev.chiffonupdater.core.security.PathSafetyPolicy;
import dev.chiffonupdater.core.security.SensitiveFilePolicy;

import java.util.ArrayList;
import java.util.Collection;
import java.util.List;
import java.util.Locale;
import java.util.Objects;
import java.util.Optional;

/**
 * Built-in system auto-ignore rules, hard-blocked sensitive red-line enforcement,
 * and manual un-ignore override evaluation for the local workbench.
 */
public final class WorkspaceIgnoreRules {
    public record SystemIgnoreRule(
            String id,
            String pattern,
            boolean hardSecurityBlock,
            String reasonZh,
            String reasonEn,
            GlobPathMatcher matcher
    ) {
        public SystemIgnoreRule(String id, String pattern, boolean hardSecurityBlock, String reasonZh, String reasonEn) {
            this(id, pattern, hardSecurityBlock, reasonZh, reasonEn, new GlobPathMatcher(pattern));
        }
    }

    public record IgnoreEvaluation(
            boolean ignored,
            boolean hardSecurityBlock,
            boolean manuallyUnignored,
            String matchedRuleId,
            String matchedPattern,
            String reasonZh,
            String reasonEn
    ) {
        public static final IgnoreEvaluation NOT_IGNORED =
                new IgnoreEvaluation(false, false, false, null, null, null, null);
    }

    public static final class ForbiddenUnignoreException extends SecurityException {
        public ForbiddenUnignoreException(String message) {
            super(message);
        }
    }

    private static final List<SystemIgnoreRule> SYSTEM_RULES = List.of(
            // Hard security red-line items (NEVER un-ignorable)
            new SystemIgnoreRule("sec-priv-keys", "**/*.priv", true,
                    "安全红线：私钥文件严禁同步或取消忽略",
                    "Security red-line: private key files (*.priv) can never be synced or un-ignored"),
            new SystemIgnoreRule("sec-enc-keystore", "**/*.enc.json", true,
                    "安全红线：加密密钥库文件严禁同步或取消忽略",
                    "Security red-line: encrypted keystores (*.enc.json) can never be synced or un-ignored"),
            new SystemIgnoreRule("sec-server-config", "**/chiffon-updater-server.json", true,
                    "安全红线：服务端配置文件含密钥与管理令牌，严禁同步",
                    "Security red-line: server config file must never be distributed"),
            new SystemIgnoreRule("sec-server-dir", "**/chiffon-server/**", true,
                    "安全红线：服务端运行目录严禁同步",
                    "Security red-line: server runtime directory must never be distributed"),
            new SystemIgnoreRule("sec-user-prefs", "config/chiffon-updater-user.json", true,
                    "安全红线：玩家个人本地偏好文件，不可由服主覆盖",
                    "Security red-line: player-local updater preferences file"),
            new SystemIgnoreRule("sec-pem-key", "**/*.pem", true,
                    "安全红线：证书/私钥文件严禁同步",
                    "Security red-line: PEM certificate/key files must never be synced"),

            // Non-security foolproof defaults (CAN be manually un-ignored -> defaults to PRESERVE)
            new SystemIgnoreRule("sys-fml-toml", "config/fml.toml", false,
                    "NeoForge 启动器会在每次启动时自动回写，强制同步易引发同版本循环更新",
                    "NeoForge FML rewrites this file on launch; forcing sync often causes update loops"),
            new SystemIgnoreRule("sys-neoforge-common", "config/neoforge-common.toml", false,
                    "NeoForge 核心通用配置，启动时可能自动补全或改写字段",
                    "NeoForge common config that may be auto-rewritten at startup"),
            new SystemIgnoreRule("sys-mcef-props", "config/mcef/mcef.properties", false,
                    "MCEF 浏览器运行库路径配置因玩家系统环境而异，由更新器自动维护",
                    "MCEF properties vary by player OS/path and are managed automatically"),
            new SystemIgnoreRule("sys-drippy-early", "config/drippyloadingscreen/early_window_reference.properties", false,
                    "Drippy 加载界面早期窗口尺寸缓存，按玩家屏幕分辨率动态写入",
                    "Drippy early window reference cache updated per player screen resolution"),
            new SystemIgnoreRule("sys-options-txt", "options.txt", false,
                    "玩家个人键位、画面、音量设置（取消忽略后将通过 .mrpack 首装覆盖下发）",
                    "Player personal keybinds, graphics & audio settings (delivered via .mrpack overrides if un-ignored)"),
            new SystemIgnoreRule("sys-logs", "logs/**", false,
                    "客户端运行日志文件，无需同步给玩家",
                    "Game log files that should not be distributed"),
            new SystemIgnoreRule("sys-crash-reports", "crash-reports/**", false,
                    "本地崩溃报告文件，无需同步给玩家",
                    "Local crash reports that should not be distributed"),
            new SystemIgnoreRule("sys-screenshots", "screenshots/**", false,
                    "本地游戏截图，无需同步给玩家",
                    "Local player screenshots that should not be distributed"),
            new SystemIgnoreRule("sys-saves", "saves/**", false,
                    "玩家本地单人存档目录，严禁覆盖同步",
                    "Local single-player world saves"),
            new SystemIgnoreRule("sys-world", "world/**", false,
                    "服务端/本地世界存档目录，不属于客户端整合包内容",
                    "World save directory"),
            new SystemIgnoreRule("sys-mcef-libs", "mods/mcef-libraries/**", false,
                    "MCEF 本地运行库目录，由条件化运行时机制自动管理",
                    "MCEF native libraries directory managed by runtime installer"),
            new SystemIgnoreRule("sys-mcef-cache", "mods/mcef-cache/**", false,
                    "MCEF 浏览器本地缓存目录",
                    "MCEF local browser cache"),
            new SystemIgnoreRule("sys-fancymenu-cache", "config/fancymenu/local_cache/**", false,
                    "FancyMenu 本地缓存目录",
                    "FancyMenu local cache directory"),
            new SystemIgnoreRule("sys-fancymenu-backups", "config/fancymenu/backups/**", false,
                    "FancyMenu 自动备份目录",
                    "FancyMenu automatic backup directory")
    );

    private WorkspaceIgnoreRules() {
    }

    public static List<SystemIgnoreRule> systemRules() {
        return SYSTEM_RULES;
    }

    /**
     * Enforces that {@code relativePath} is NOT a hard-blocked sensitive file before allowing manual un-ignore.
     *
     * @throws ForbiddenUnignoreException if {@code relativePath} hits {@link SensitiveFilePolicy} or a hard security rule
     */
    public static String assertCanUnignore(String rawRelativePath) {
        if (rawRelativePath == null || rawRelativePath.isBlank()) {
            throw new IllegalArgumentException("Path to un-ignore must not be blank");
        }
        String norm = GlobPathMatcher.normalizePath(rawRelativePath);
        if (norm.contains("..") || norm.contains(":")) {
            throw new IllegalArgumentException("Unsafe path: " + rawRelativePath);
        }
        String sensitiveHit = SensitiveFilePolicy.checkHardBlockedSensitivePath(norm);
        if (sensitiveHit != null) {
            throw new ForbiddenUnignoreException(
                    "Security red-line: cannot un-ignore sensitive file '" + norm + "' (" + sensitiveHit + ")"
            );
        }
        for (SystemIgnoreRule rule : SYSTEM_RULES) {
            if (rule.hardSecurityBlock() && rule.matcher().matches(norm)) {
                throw new ForbiddenUnignoreException(
                        "Security red-line: cannot un-ignore '" + norm + "' (" + rule.reasonEn() + ")"
                );
            }
        }
        return norm;
    }

    /**
     * Determines delivery channel for an un-ignored or config file:
     * client-protected paths like {@code options.txt} stay out of remote {@code index-client-*.toml}
     * to preserve client P0-5 {@link PathSafetyPolicy#PROTECTED_CLIENT_PATHS} and are delivered via
     * {@code .mrpack} {@code overrides/} instead.
     */
    public static String resolveDeliveryChannel(String relativePath) {
        PathSafetyPolicy policy = new PathSafetyPolicy();
        String norm = GlobPathMatcher.normalizePath(relativePath);
        if (policy.isProtectedPath(norm) || !norm.contains("/")) {
            return "mrpack_override";
        }
        return "pack_index";
    }

    public static IgnoreEvaluation evaluate(
            String relativePath,
            Collection<String> unignoredPaths,
            Collection<String> customPatterns
    ) {
        if (relativePath == null || relativePath.isBlank()) {
            return IgnoreEvaluation.NOT_IGNORED;
        }
        String norm = GlobPathMatcher.normalizePath(relativePath);

        // Tier 1: Hard security red-line (never bypassable by unignore)
        String sensitiveHit = SensitiveFilePolicy.checkHardBlockedSensitivePath(norm);
        if (sensitiveHit != null) {
            return new IgnoreEvaluation(
                    true, true, false, "sec-policy", norm,
                    "安全红线：" + sensitiveHit,
                    "Security red-line: " + sensitiveHit
            );
        }

        // Check if manually un-ignored
        boolean isUnignored = false;
        if (unignoredPaths != null) {
            String lowerNorm = norm.toLowerCase(Locale.ROOT);
            for (String u : unignoredPaths) {
                if (u != null && GlobPathMatcher.normalizePath(u).toLowerCase(Locale.ROOT).equals(lowerNorm)) {
                    isUnignored = true;
                    break;
                }
            }
        }

        // Tier 2: System rules
        for (SystemIgnoreRule rule : SYSTEM_RULES) {
            if (rule.matcher().matches(norm)) {
                if (rule.hardSecurityBlock()) {
                    return new IgnoreEvaluation(
                            true, true, false, rule.id(), rule.pattern(),
                            rule.reasonZh(), rule.reasonEn()
                    );
                }
                if (isUnignored) {
                    return new IgnoreEvaluation(
                            false, false, true, rule.id(), rule.pattern(),
                            rule.reasonZh(), rule.reasonEn()
                    );
                }
                return new IgnoreEvaluation(
                        true, false, false, rule.id(), rule.pattern(),
                        rule.reasonZh(), rule.reasonEn()
                );
            }
        }

        // Tier 2b: Suspected credential/secret config filenames (soft-ignored by default; un-ignorable if benign)
        String suspectedCred = SensitiveFilePolicy.checkSuspectedCredentialPath(norm);
        if (suspectedCred != null) {
            String zh = "疑似包含密钥或访问令牌的配置文件（默认忽略，如需下发请人工核查后手动取消忽略）：" + suspectedCred;
            String en = "Suspected credential/token config file (ignored by default; review before un-ignoring): " + suspectedCred;
            if (isUnignored) {
                return new IgnoreEvaluation(false, false, true, "sec-suspected-credential", norm, zh, en);
            }
            return new IgnoreEvaluation(true, false, false, "sec-suspected-credential", norm, zh, en);
        }

        // Tier 3: Custom glob rules (also overridable if explicitly un-ignored)
        if (customPatterns != null) {
            for (String pat : customPatterns) {
                if (pat == null || pat.isBlank()) {
                    continue;
                }
                GlobPathMatcher m = new GlobPathMatcher(pat);
                if (m.matches(norm)) {
                    if (isUnignored) {
                        return new IgnoreEvaluation(
                                false, false, true, "custom", pat,
                                "自定义忽略规则（已手动取消忽略）",
                                "Custom ignore pattern (manually un-ignored)"
                        );
                    }
                    return new IgnoreEvaluation(
                            true, false, false, "custom", pat,
                            "命中服主自定义忽略规则：" + pat,
                            "Matched custom ignore pattern: " + pat
                    );
                }
            }
        }

        return isUnignored
                ? new IgnoreEvaluation(false, false, true, null, null, null, null)
                : IgnoreEvaluation.NOT_IGNORED;
    }

    public static Optional<SystemIgnoreRule> findSystemRule(String relativePath) {
        String norm = GlobPathMatcher.normalizePath(relativePath);
        for (SystemIgnoreRule rule : SYSTEM_RULES) {
            if (rule.matcher().matches(norm)) {
                return Optional.of(rule);
            }
        }
        return Optional.empty();
    }

    public static List<String> sanitizeCustomPatterns(Collection<String> rawPatterns) {
        if (rawPatterns == null || rawPatterns.isEmpty()) {
            return List.of();
        }
        List<String> out = new ArrayList<>();
        for (String p : rawPatterns) {
            if (p == null || p.isBlank()) {
                continue;
            }
            String trimmed = p.trim();
            // Validate glob syntax
            new GlobPathMatcher(trimmed);
            if (!out.contains(trimmed)) {
                out.add(trimmed);
            }
        }
        return List.copyOf(out);
    }
}
