package dev.chiffonupdater.server.admin;

import dev.chiffonupdater.core.crypto.HashUtil;
import dev.chiffonupdater.core.download.AtomicFileOps;
import dev.chiffonupdater.core.json.JsonParseException;
import dev.chiffonupdater.core.json.JsonValue;
import dev.chiffonupdater.core.json.JsonWriter;
import dev.chiffonupdater.core.json.StrictJsonParser;

import java.io.IOException;
import java.nio.ByteBuffer;
import java.nio.charset.CharacterCodingException;
import java.nio.charset.CharsetDecoder;
import java.nio.charset.CodingErrorAction;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.text.Normalizer;
import java.time.Clock;
import java.time.Instant;
import java.time.LocalDate;
import java.time.ZoneOffset;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;
import java.util.Set;
import java.util.UUID;
import java.util.regex.Pattern;

/**
 * Isolated ops asset store under {@code <data_dir>/content/} supporting:
 * <ol>
 *   <li>Staged Mod uploads (strict allowlist {@code .jar / .zip / .pw.toml}, magic-byte &amp; size validation;
 *       NEVER touches or holds offline Key A)</li>
 *   <li>Bilingual Terms of Use &amp; Privacy Policy Markdown drafting with optional public read-only JSON exposure</li>
 * </ol>
 */
public final class AdminContentStore {
    public static final long MAX_MOD_UPLOAD_BYTES = 64L * 1024 * 1024;
    public static final long MAX_PW_TOML_UPLOAD_BYTES = 2L * 1024 * 1024;
    public static final int MAX_MODS = 500;
    public static final int MAX_CUSTOM_CLAUSE_BYTES = 8 * 1024;
    public static final int MAX_POLICY_DOCUMENT_BYTES = 32 * 1024;

    private static final Pattern SAFE_ID_PATTERN = Pattern.compile("^[a-z0-9-]{4,48}$");
    private static final Set<String> VALID_MOD_TARGETS = Set.of("both", "client", "server");
    private static final Set<String> WINDOWS_RESERVED_NAMES = Set.of(
            "CON", "PRN", "AUX", "NUL",
            "COM1", "COM2", "COM3", "COM4", "COM5", "COM6", "COM7", "COM8", "COM9",
            "LPT1", "LPT2", "LPT3", "LPT4", "LPT5", "LPT6", "LPT7", "LPT8", "LPT9"
    );

    public record StagedModRecord(
            String id,
            String filename,
            String storedName,
            String target,
            long sizeBytes,
            String sha256,
            String uploadedAt,
            String note
    ) {
        public JsonValue.JsonObject toJson() {
            Map<String, JsonValue> m = new LinkedHashMap<>();
            m.put("id", new JsonValue.JsonString(id));
            m.put("filename", new JsonValue.JsonString(filename));
            m.put("target", new JsonValue.JsonString(target));
            m.put("size_bytes", JsonValue.JsonNumber.of(sizeBytes));
            m.put("sha256", new JsonValue.JsonString(sha256));
            m.put("uploaded_at", new JsonValue.JsonString(uploadedAt));
            m.put("note", new JsonValue.JsonString(note != null ? note : ""));
            return new JsonValue.JsonObject(m);
        }
    }

    public record DownloadedAsset(String filename, String contentType, byte[] bytes) {
    }

    public record PolicyInput(
            String packName,
            String operatorName,
            String contact,
            String effectiveDate,
            boolean collectsIpRateLimit,
            boolean usesThirdPartyCdn,
            boolean collectsCrashDiagnostics,
            String customTermsZh,
            String customTermsEn,
            String customPrivacyZh,
            String customPrivacyEn,
            boolean publicEnabled
    ) {
    }

    public record PolicyDocument(
            PolicyInput input,
            Map<String, String> terms,
            Map<String, String> privacy,
            String updatedAt
    ) {
        public JsonValue.JsonObject toAdminJson() {
            Map<String, JsonValue> root = new LinkedHashMap<>();
            root.put("configured", new JsonValue.JsonBoolean(true));
            root.put("public_enabled", new JsonValue.JsonBoolean(input.publicEnabled()));
            root.put("pack_name", new JsonValue.JsonString(input.packName()));
            root.put("operator_name", new JsonValue.JsonString(input.operatorName()));
            root.put("contact", new JsonValue.JsonString(input.contact()));
            root.put("effective_date", new JsonValue.JsonString(input.effectiveDate()));
            root.put("collects_ip_rate_limit", new JsonValue.JsonBoolean(input.collectsIpRateLimit()));
            root.put("uses_third_party_cdn", new JsonValue.JsonBoolean(input.usesThirdPartyCdn()));
            root.put("collects_crash_diagnostics", new JsonValue.JsonBoolean(input.collectsCrashDiagnostics()));
            root.put("custom_terms_zh", new JsonValue.JsonString(nonNull(input.customTermsZh())));
            root.put("custom_terms_en", new JsonValue.JsonString(nonNull(input.customTermsEn())));
            root.put("custom_privacy_zh", new JsonValue.JsonString(nonNull(input.customPrivacyZh())));
            root.put("custom_privacy_en", new JsonValue.JsonString(nonNull(input.customPrivacyEn())));
            root.put("updated_at", new JsonValue.JsonString(updatedAt));
            root.put("terms", stringMapJson(terms));
            root.put("privacy", stringMapJson(privacy));
            return new JsonValue.JsonObject(root);
        }

        public JsonValue.JsonObject toPublicJson() {
            Map<String, JsonValue> root = new LinkedHashMap<>();
            root.put("pack_name", new JsonValue.JsonString(input.packName()));
            root.put("operator_name", new JsonValue.JsonString(input.operatorName()));
            root.put("contact", new JsonValue.JsonString(input.contact()));
            root.put("effective_date", new JsonValue.JsonString(input.effectiveDate()));
            root.put("updated_at", new JsonValue.JsonString(updatedAt));
            root.put("terms", stringMapJson(terms));
            root.put("privacy", stringMapJson(privacy));
            return new JsonValue.JsonObject(root);
        }
    }

    private final Path contentDir;
    private final Path modsDir;
    private final Path modsIndexFile;
    private final Path policyFile;
    private final Clock clock;
    private final Object lock = new Object();

    public AdminContentStore(Path dataDir, Clock clock) {
        Objects.requireNonNull(dataDir, "dataDir");
        this.contentDir = dataDir.toAbsolutePath().normalize().resolve("content");
        this.modsDir = contentDir.resolve("mods");
        this.modsIndexFile = contentDir.resolve("mods-index.json");
        this.policyFile = contentDir.resolve("policy.json");
        this.clock = Objects.requireNonNull(clock, "clock");
    }

    // ==================== 1. Staged Mods ====================

    public List<StagedModRecord> listMods() throws IOException {
        synchronized (lock) {
            return List.copyOf(loadModsLocked());
        }
    }

    public StagedModRecord uploadMod(String rawFilename, String rawTarget, String rawNote, byte[] content) throws IOException {
        String filename = validateSafeFilename(rawFilename);
        String lower = filename.toLowerCase(Locale.ROOT);
        boolean isZipLike = lower.endsWith(".jar") || lower.endsWith(".zip");
        boolean isPwToml = lower.endsWith(".pw.toml");
        if (!isZipLike && !isPwToml) {
            throw new IllegalArgumentException("Unsupported mod file extension for '" + filename
                    + "'; only .jar, .zip, and .pw.toml are allowed");
        }
        if (content == null || content.length == 0) {
            throw new IllegalArgumentException("Uploaded file must not be empty");
        }
        if (isPwToml) {
            if (content.length > MAX_PW_TOML_UPLOAD_BYTES) {
                throw new IllegalArgumentException(".pw.toml upload exceeds 2 MB limit");
            }
            validateUtf8TextNoNul(content, filename);
        } else {
            if (content.length > MAX_MOD_UPLOAD_BYTES) {
                throw new IllegalArgumentException("Mod archive exceeds 64 MB limit");
            }
            if (!isZipMagic(content)) {
                throw new IllegalArgumentException("File '" + filename + "' does not have a valid ZIP/JAR header");
            }
        }

        String target = (rawTarget == null || rawTarget.isBlank()) ? "both" : rawTarget.trim().toLowerCase(Locale.ROOT);
        if (!VALID_MOD_TARGETS.contains(target)) {
            throw new IllegalArgumentException("Invalid target '" + target + "'; expected one of: both, client, server");
        }
        String note = sanitizeNote(rawNote, 256);

        synchronized (lock) {
            List<StagedModRecord> mods = new ArrayList<>(loadModsLocked());
            if (mods.size() >= MAX_MODS) {
                throw new IllegalArgumentException("Maximum staged mod limit (" + MAX_MODS + ") reached");
            }
            String id = "mod-" + UUID.randomUUID().toString().replace("-", "").substring(0, 10);
            String storedName = id + "-" + filename;
            Files.createDirectories(modsDir);
            Path targetPath = resolveSafeChild(modsDir, storedName);
            AtomicFileOps.writeAtomically(targetPath, content);

            StagedModRecord rec = new StagedModRecord(
                    id,
                    filename,
                    storedName,
                    target,
                    content.length,
                    HashUtil.sha256Hex(content),
                    Instant.now(clock).toString(),
                    note
            );
            mods.add(rec);
            saveModsLocked(mods);
            return rec;
        }
    }

    public Optional<DownloadedAsset> loadModAsset(String id) throws IOException {
        validateSafeId(id);
        synchronized (lock) {
            for (StagedModRecord rec : loadModsLocked()) {
                if (rec.id().equals(id)) {
                    Path p = resolveSafeChild(modsDir, rec.storedName());
                    if (!Files.isRegularFile(p)) {
                        return Optional.empty();
                    }
                    String ct = rec.filename().toLowerCase(Locale.ROOT).endsWith(".pw.toml")
                            ? "text/plain; charset=utf-8"
                            : "application/octet-stream";
                    return Optional.of(new DownloadedAsset(rec.filename(), ct, Files.readAllBytes(p)));
                }
            }
            return Optional.empty();
        }
    }

    public Optional<StagedModRecord> deleteMod(String id) throws IOException {
        validateSafeId(id);
        synchronized (lock) {
            List<StagedModRecord> mods = new ArrayList<>(loadModsLocked());
            StagedModRecord removed = null;
            for (int i = 0; i < mods.size(); i++) {
                if (mods.get(i).id().equals(id)) {
                    removed = mods.remove(i);
                    break;
                }
            }
            if (removed == null) {
                return Optional.empty();
            }
            Path p = resolveSafeChild(modsDir, removed.storedName());
            Files.deleteIfExists(p);
            saveModsLocked(mods);
            return Optional.of(removed);
        }
    }

    private List<StagedModRecord> loadModsLocked() throws IOException {
        if (!Files.isRegularFile(modsIndexFile)) {
            return List.of();
        }
        try {
            JsonValue.JsonObject root = StrictJsonParser.parseObject(Files.readAllBytes(modsIndexFile));
            JsonValue arrVal = root.get("mods");
            if (!(arrVal instanceof JsonValue.JsonArray arr)) {
                return List.of();
            }
            List<StagedModRecord> out = new ArrayList<>(arr.size());
            for (int i = 0; i < arr.size(); i++) {
                if (arr.get(i) instanceof JsonValue.JsonObject obj) {
                    String id = reqStr(obj, "id");
                    String filename = reqStr(obj, "filename");
                    String storedName = reqStr(obj, "stored_name");
                    String target = optStr(obj, "target", "both");
                    long size = reqLong(obj, "size_bytes");
                    String sha256 = reqStr(obj, "sha256");
                    String uploadedAt = reqStr(obj, "uploaded_at");
                    String note = optStr(obj, "note", "");
                    out.add(new StagedModRecord(id, filename, storedName, target, size, sha256, uploadedAt, note));
                }
            }
            return out;
        } catch (JsonParseException | IllegalArgumentException e) {
            throw new IOException("Corrupt mods-index.json: " + e.getMessage(), e);
        }
    }

    private void saveModsLocked(List<StagedModRecord> mods) throws IOException {
        Files.createDirectories(contentDir);
        List<JsonValue> arr = new ArrayList<>(mods.size());
        for (StagedModRecord rec : mods) {
            Map<String, JsonValue> m = new LinkedHashMap<>();
            m.put("id", new JsonValue.JsonString(rec.id()));
            m.put("filename", new JsonValue.JsonString(rec.filename()));
            m.put("stored_name", new JsonValue.JsonString(rec.storedName()));
            m.put("target", new JsonValue.JsonString(rec.target()));
            m.put("size_bytes", JsonValue.JsonNumber.of(rec.sizeBytes()));
            m.put("sha256", new JsonValue.JsonString(rec.sha256()));
            m.put("uploaded_at", new JsonValue.JsonString(rec.uploadedAt()));
            m.put("note", new JsonValue.JsonString(nonNull(rec.note())));
            arr.add(new JsonValue.JsonObject(m));
        }
        Map<String, JsonValue> root = new LinkedHashMap<>();
        root.put("schema_version", JsonValue.JsonNumber.of(1));
        root.put("mods", new JsonValue.JsonArray(arr));
        AtomicFileOps.writeAtomically(modsIndexFile, JsonWriter.writePrettyBytes(new JsonValue.JsonObject(root)));
    }

    // ==================== 2. Terms of Use & Privacy Policy Generator ====================

    public Optional<PolicyDocument> getPolicy() throws IOException {
        synchronized (lock) {
            return loadPolicyLocked();
        }
    }

    public PolicyDocument generateAndSavePolicy(PolicyInput rawInput) throws IOException {
        return generateAndSavePolicy(rawInput, Map.of(), Map.of());
    }

    public PolicyDocument generateAndSavePolicy(
            PolicyInput rawInput,
            Map<String, String> termsOverrides,
            Map<String, String> privacyOverrides
    ) throws IOException {
        Objects.requireNonNull(rawInput, "rawInput");
        String packName = requireBoundedText(rawInput.packName(), "pack_name", 128);
        String operatorName = requireBoundedText(rawInput.operatorName(), "operator_name", 128);
        String contact = requireBoundedText(rawInput.contact(), "contact", 256);
        String effectiveDate = (rawInput.effectiveDate() == null || rawInput.effectiveDate().isBlank())
                ? LocalDate.ofInstant(Instant.now(clock), ZoneOffset.UTC).toString()
                : requireBoundedText(rawInput.effectiveDate(), "effective_date", 32);

        String customTermsZh = sanitizeClause(rawInput.customTermsZh(), "custom_terms_zh");
        String customTermsEn = sanitizeClause(rawInput.customTermsEn(), "custom_terms_en");
        String customPrivacyZh = sanitizeClause(rawInput.customPrivacyZh(), "custom_privacy_zh");
        String customPrivacyEn = sanitizeClause(rawInput.customPrivacyEn(), "custom_privacy_en");

        PolicyInput clean = new PolicyInput(
                packName,
                operatorName,
                contact,
                effectiveDate,
                rawInput.collectsIpRateLimit(),
                rawInput.usesThirdPartyCdn(),
                rawInput.collectsCrashDiagnostics(),
                customTermsZh,
                customTermsEn,
                customPrivacyZh,
                customPrivacyEn,
                rawInput.publicEnabled()
        );

        Map<String, String> terms = new LinkedHashMap<>();
        terms.put("zh_cn", renderTermsZh(clean));
        terms.put("en_us", renderTermsEn(clean));
        applyPolicyTextOverrides(terms, termsOverrides, "terms");

        Map<String, String> privacy = new LinkedHashMap<>();
        privacy.put("zh_cn", renderPrivacyZh(clean));
        privacy.put("en_us", renderPrivacyEn(clean));
        applyPolicyTextOverrides(privacy, privacyOverrides, "privacy");

        PolicyDocument doc = new PolicyDocument(clean, terms, privacy, Instant.now(clock).toString());
        synchronized (lock) {
            Files.createDirectories(contentDir);
            AtomicFileOps.writeAtomically(policyFile, JsonWriter.writePrettyBytes(doc.toAdminJson()));
        }
        return doc;
    }

    private static void applyPolicyTextOverrides(
            Map<String, String> target,
            Map<String, String> overrides,
            String fieldName
    ) {
        if (overrides == null || overrides.isEmpty()) {
            return;
        }
        for (Map.Entry<String, String> e : overrides.entrySet()) {
            String locale = e.getKey();
            String text = e.getValue();
            if (locale == null || locale.isBlank() || text == null || text.isBlank()) {
                continue;
            }
            String cleanLocale = locale.trim().toLowerCase(Locale.ROOT);
            if (!cleanLocale.matches("^[a-z0-9_-]{2,16}$")) {
                throw new IllegalArgumentException("Invalid locale key in " + fieldName + ": " + locale);
            }
            String normalized = text.replace("\r\n", "\n").trim();
            if (normalized.getBytes(StandardCharsets.UTF_8).length > MAX_POLICY_DOCUMENT_BYTES) {
                throw new IllegalArgumentException(fieldName + "." + cleanLocale + " exceeds 32 KB limit");
            }
            target.put(cleanLocale, normalized);
        }
    }

    public void clearPolicy() throws IOException {
        synchronized (lock) {
            Files.deleteIfExists(policyFile);
        }
    }

    private Optional<PolicyDocument> loadPolicyLocked() throws IOException {
        if (!Files.isRegularFile(policyFile)) {
            return Optional.empty();
        }
        try {
            JsonValue.JsonObject root = StrictJsonParser.parseObject(Files.readAllBytes(policyFile));
            PolicyInput input = new PolicyInput(
                    reqStr(root, "pack_name"),
                    reqStr(root, "operator_name"),
                    reqStr(root, "contact"),
                    reqStr(root, "effective_date"),
                    optBool(root, "collects_ip_rate_limit", true),
                    optBool(root, "uses_third_party_cdn", true),
                    optBool(root, "collects_crash_diagnostics", false),
                    optStr(root, "custom_terms_zh", ""),
                    optStr(root, "custom_terms_en", ""),
                    optStr(root, "custom_privacy_zh", ""),
                    optStr(root, "custom_privacy_en", ""),
                    optBool(root, "public_enabled", false)
            );
            Map<String, String> terms = readLocaleMap(root.get("terms"));
            Map<String, String> privacy = readLocaleMap(root.get("privacy"));
            String updatedAt = reqStr(root, "updated_at");
            return Optional.of(new PolicyDocument(input, terms, privacy, updatedAt));
        } catch (JsonParseException | IllegalArgumentException e) {
            throw new IOException("Corrupt policy.json: " + e.getMessage(), e);
        }
    }

    private static String renderTermsZh(PolicyInput in) {
        StringBuilder sb = new StringBuilder();
        sb.append("# ").append(in.packName()).append(" 使用政策（Terms of Use）\n\n");
        sb.append("- **运营方**：").append(in.operatorName()).append("\n");
        sb.append("- **生效日期**：").append(in.effectiveDate()).append("\n");
        sb.append("- **联系方式**：").append(in.contact()).append("\n\n");
        sb.append("## 1. 适用范围\n");
        sb.append("使用 ").append(in.packName()).append(" 整合包及其内置 Chiffon Updater 自动更新服务，即表示您同意遵守本使用政策。\n\n");
        sb.append("## 2. 自动更新与本地文件边界\n");
        sb.append("- 所有清单与文件均通过 Ed25519 数字签名与哈希校验后方会写入当前游戏实例目录。\n");
        sb.append("- 更新器仅管理整合包清单内且由其安装的文件，不会删除玩家自行放入 `mods/` 或 `resourcepacks/` 的个人文件。\n");
        sb.append("- 玩家可在设置页自主调整镜像、并发与限速，亦可随时停止使用自动更新服务。\n\n");
        sb.append("## 3. 合理使用规范\n");
        sb.append("- 禁止对更新服务、握手接口或下载口令接口发起暴力破解、恶意刷量或分发未授权口令。\n");
        sb.append("- 禁止篡改、重打包或冒充官方发布源误导其他玩家。\n\n");
        sb.append("## 4. 免责与第三方声明\n");
        sb.append("- 本整合包与更新服务为社区运营项目，非 Mojang AB 或 Microsoft 官方产品（NOT AN OFFICIAL MINECRAFT PRODUCT）。\n");
        sb.append("- 整合包内各模组、材质与光影的版权归原作者所有，遵循各自开源或分发许可协议。\n");
        if (!in.customTermsZh().isEmpty()) {
            sb.append("\n## 5. 补充条款\n").append(in.customTermsZh()).append("\n");
        }
        return sb.toString();
    }

    private static String renderTermsEn(PolicyInput in) {
        StringBuilder sb = new StringBuilder();
        sb.append("# ").append(in.packName()).append(" Terms of Use\n\n");
        sb.append("- **Operator**: ").append(in.operatorName()).append("\n");
        sb.append("- **Effective Date**: ").append(in.effectiveDate()).append("\n");
        sb.append("- **Contact**: ").append(in.contact()).append("\n\n");
        sb.append("## 1. Scope & Acceptance\n");
        sb.append("By installing or updating ").append(in.packName()).append(" via Chiffon Updater, you agree to these Terms of Use.\n\n");
        sb.append("## 2. Automated Updates & Local File Boundaries\n");
        sb.append("- All release manifests and files are cryptographically verified with Ed25519 signatures and hashes before writing into the current game instance.\n");
        sb.append("- The updater only manages files tracked by the modpack manifest and never deletes player-installed personal mods or resource packs.\n");
        sb.append("- Players may configure mirrors, concurrency, and bandwidth limits at any time.\n\n");
        sb.append("## 3. Acceptable Use\n");
        sb.append("- Do not abuse, brute-force, scrape, or bypass rate limits on update, handshake, or passcode endpoints.\n");
        sb.append("- Do not redistribute unauthorized passcodes or impersonate official release mirrors.\n\n");
        sb.append("## 4. Disclaimer & Third-Party Rights\n");
        sb.append("- This modpack service is community-operated and is NOT AN OFFICIAL MINECRAFT PRODUCT, not approved by or associated with Mojang AB or Microsoft.\n");
        sb.append("- All bundled or referenced mods, resource packs, and shaders remain the property of their respective authors.\n");
        if (!in.customTermsEn().isEmpty()) {
            sb.append("\n## 5. Additional Terms\n").append(in.customTermsEn()).append("\n");
        }
        return sb.toString();
    }

    private static String renderPrivacyZh(PolicyInput in) {
        StringBuilder sb = new StringBuilder();
        sb.append("# ").append(in.packName()).append(" 隐私条款（Privacy Policy）\n\n");
        sb.append("- **运营方**：").append(in.operatorName()).append("\n");
        sb.append("- **生效日期**：").append(in.effectiveDate()).append("\n");
        sb.append("- **联系方式**：").append(in.contact()).append("\n\n");
        sb.append("## 1. 零静默追踪承诺\n");
        sb.append("Chiffon Updater 不收集玩家硬件指纹、Minecraft 账号凭据、聊天记录或个人存档，也不包含任何广告或第三方追踪 SDK。\n\n");
        sb.append("## 2. 网络请求与最小必要技术数据\n");
        if (in.collectsIpRateLimit()) {
            sb.append("- **防滥用与限流**：握手与下载口令服务会在内存中短期记录请求来源 IP 及失败次数，仅用于触发 429 限流与防爆破保护，不用于跨站画像。\n");
        } else {
            sb.append("- **无额外服务端访问日志**：本更新源不主动收集玩家 IP 画像信息。\n");
        }
        if (in.usesThirdPartyCdn()) {
            sb.append("- **第三方内容分发网络（CDN / Modrinth 等）**：下载模组或资源文件时，您的客户端将直接向配置的白名单域名发起 HTTPS 请求，该过程受对应托管方隐私政策约束。\n");
        }
        if (in.collectsCrashDiagnostics()) {
            sb.append("- **手动排障诊断**：仅在您主动点击报错页「复制诊断信息」并发送给服主时才会提供排障文本，且更新器会自动脱敏口令、令牌与签名参数。\n");
        }
        sb.append("\n## 3. 本地存储\n");
        sb.append("更新状态（`.chiffon-state.json`）、事务日志、偏好设置（`config/chiffon-updater-user.json`）及日志仅保存在您的本地游戏实例目录中。\n\n");
        sb.append("## 4. 联系与反馈\n");
        sb.append("如对本隐私条款有任何疑问，请联系：").append(in.contact()).append("。\n");
        if (!in.customPrivacyZh().isEmpty()) {
            sb.append("\n## 5. 补充隐私说明\n").append(in.customPrivacyZh()).append("\n");
        }
        return sb.toString();
    }

    private static String renderPrivacyEn(PolicyInput in) {
        StringBuilder sb = new StringBuilder();
        sb.append("# ").append(in.packName()).append(" Privacy Policy\n\n");
        sb.append("- **Operator**: ").append(in.operatorName()).append("\n");
        sb.append("- **Effective Date**: ").append(in.effectiveDate()).append("\n");
        sb.append("- **Contact**: ").append(in.contact()).append("\n\n");
        sb.append("## 1. Zero Silent Telemetry\n");
        sb.append("Chiffon Updater does not collect hardware IDs, Minecraft account credentials, chat messages, or world saves, and embeds zero advertising or analytics SDKs.\n\n");
        sb.append("## 2. Network Requests & Minimal Operational Data\n");
        if (in.collectsIpRateLimit()) {
            sb.append("- **Abuse & Rate-Limit Protection**: The handshake and passcode endpoints temporarily process client IP addresses in memory solely to enforce 429 rate limiting and brute-force lockouts.\n");
        } else {
            sb.append("- **Minimal Logging**: No additional player IP profiling is performed by the update service.\n");
        }
        if (in.usesThirdPartyCdn()) {
            sb.append("- **Third-Party CDNs & Mod Hosts (e.g. Modrinth)**: File downloads connect over HTTPS directly to configured allowlisted hosts, subject to each host's privacy policy.\n");
        }
        if (in.collectsCrashDiagnostics()) {
            sb.append("- **Voluntary Diagnostics**: Diagnostic reports are shared only when you explicitly click 'Copy Diagnostics' and send them to the operator; passcodes and tokens are automatically redacted.\n");
        }
        sb.append("\n## 3. Local Storage\n");
        sb.append("Updater state (`.chiffon-state.json`), transaction journals, user preferences (`config/chiffon-updater-user.json`), and logs are stored strictly inside your local game instance directory.\n\n");
        sb.append("## 4. Contact\n");
        sb.append("For privacy inquiries, contact: ").append(in.contact()).append(".\n");
        if (!in.customPrivacyEn().isEmpty()) {
            sb.append("\n## 5. Additional Privacy Notes\n").append(in.customPrivacyEn()).append("\n");
        }
        return sb.toString();
    }

    // ==================== Validation & Helpers ====================

    private static void validateSafeId(String id) {
        if (id == null || !SAFE_ID_PATTERN.matcher(id).matches()) {
            throw new IllegalArgumentException("Invalid asset id");
        }
    }

    static String validateSafeFilename(String raw) {
        if (raw == null || raw.isBlank()) {
            throw new IllegalArgumentException("Filename is required");
        }
        String name = Normalizer.normalize(raw.trim(), Normalizer.Form.NFC);
        if (name.length() > 128) {
            throw new IllegalArgumentException("Filename exceeds 128 characters");
        }
        if (name.contains("/") || name.contains("\\") || name.contains("..") || name.equals(".")
                || name.endsWith(".") || name.endsWith(" ")) {
            throw new IllegalArgumentException("Illegal filename: " + name);
        }
        for (int i = 0; i < name.length(); i++) {
            char c = name.charAt(i);
            if (c < 0x20 || c == 0x7F || c == '<' || c == '>' || c == ':' || c == '"'
                    || c == '|' || c == '?' || c == '*') {
                throw new IllegalArgumentException("Filename contains illegal character");
            }
        }
        int dot = name.indexOf('.');
        String stem = (dot >= 0 ? name.substring(0, dot) : name).toUpperCase(Locale.ROOT);
        if (WINDOWS_RESERVED_NAMES.contains(stem)) {
            throw new IllegalArgumentException("Filename uses reserved Windows device name: " + name);
        }
        return name;
    }

    private static Path resolveSafeChild(Path dir, String childName) {
        Path normalizedDir = dir.toAbsolutePath().normalize();
        Path resolved = normalizedDir.resolve(childName).normalize();
        if (!resolved.startsWith(normalizedDir) || resolved.equals(normalizedDir)) {
            throw new IllegalArgumentException("Resolved path escapes storage directory");
        }
        return resolved;
    }

    private static boolean isZipMagic(byte[] bytes) {
        return bytes.length >= 4
                && bytes[0] == 0x50 && bytes[1] == 0x4B
                && ((bytes[2] == 0x03 && bytes[3] == 0x04) || (bytes[2] == 0x05 && bytes[3] == 0x06));
    }

    private static void validateUtf8TextNoNul(byte[] bytes, String filename) {
        for (byte b : bytes) {
            if (b == 0) {
                throw new IllegalArgumentException("Text file '" + filename + "' contains NUL byte");
            }
        }
        CharsetDecoder decoder = StandardCharsets.UTF_8.newDecoder()
                .onMalformedInput(CodingErrorAction.REPORT)
                .onUnmappableCharacter(CodingErrorAction.REPORT);
        try {
            decoder.decode(ByteBuffer.wrap(bytes));
        } catch (CharacterCodingException e) {
            throw new IllegalArgumentException("File '" + filename + "' is not valid UTF-8 text");
        }
    }

    private static String sanitizeNote(String raw, int maxLen) {
        if (raw == null) {
            return "";
        }
        String trimmed = raw.trim();
        if (trimmed.length() > maxLen) {
            throw new IllegalArgumentException("Text exceeds maximum length of " + maxLen + " characters");
        }
        for (int i = 0; i < trimmed.length(); i++) {
            char c = trimmed.charAt(i);
            if (c < 0x20 && c != '\n' && c != '\r' && c != '\t') {
                throw new IllegalArgumentException("Text contains illegal control character");
            }
        }
        return trimmed;
    }

    private static String requireBoundedText(String raw, String field, int maxLen) {
        if (raw == null || raw.isBlank()) {
            throw new IllegalArgumentException("'" + field + "' is required");
        }
        String clean = sanitizeNote(raw, maxLen);
        if (clean.isEmpty()) {
            throw new IllegalArgumentException("'" + field + "' is required");
        }
        return clean;
    }

    private static String sanitizeClause(String raw, String field) {
        if (raw == null || raw.isBlank()) {
            return "";
        }
        String trimmed = raw.trim();
        if (trimmed.getBytes(StandardCharsets.UTF_8).length > MAX_CUSTOM_CLAUSE_BYTES) {
            throw new IllegalArgumentException("'" + field + "' exceeds 8 KB limit");
        }
        for (int i = 0; i < trimmed.length(); i++) {
            char c = trimmed.charAt(i);
            if (c == 0) {
                throw new IllegalArgumentException("'" + field + "' contains illegal NUL character");
            }
        }
        return trimmed;
    }

    private static JsonValue.JsonObject stringMapJson(Map<String, String> map) {
        Map<String, JsonValue> obj = new LinkedHashMap<>();
        for (Map.Entry<String, String> e : map.entrySet()) {
            obj.put(e.getKey(), new JsonValue.JsonString(nonNull(e.getValue())));
        }
        return new JsonValue.JsonObject(obj);
    }

    private static Map<String, String> readLocaleMap(JsonValue val) {
        Map<String, String> out = new LinkedHashMap<>();
        if (val instanceof JsonValue.JsonObject obj) {
            for (Map.Entry<String, JsonValue> e : obj.members().entrySet()) {
                if (e.getValue() instanceof JsonValue.JsonString s) {
                    out.put(e.getKey(), s.value());
                }
            }
        }
        return out;
    }

    private static String nonNull(String s) {
        return s != null ? s : "";
    }

    private static String reqStr(JsonValue.JsonObject obj, String key) {
        JsonValue v = obj.get(key);
        if (v instanceof JsonValue.JsonString s) {
            return s.value();
        }
        throw new IllegalArgumentException("Missing string '" + key + "'");
    }

    private static String optStr(JsonValue.JsonObject obj, String key, String def) {
        JsonValue v = obj.get(key);
        return (v instanceof JsonValue.JsonString s) ? s.value() : def;
    }

    private static long reqLong(JsonValue.JsonObject obj, String key) {
        JsonValue v = obj.get(key);
        if (v instanceof JsonValue.JsonNumber n) {
            return n.asLongExact();
        }
        throw new IllegalArgumentException("Missing number '" + key + "'");
    }

    private static boolean optBool(JsonValue.JsonObject obj, String key, boolean def) {
        JsonValue v = obj.get(key);
        return (v instanceof JsonValue.JsonBoolean b) ? b.value() : def;
    }
}
