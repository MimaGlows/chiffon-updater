# Security Policy / 安全策略

## 支持的版本（Supported Versions）

当前仅对以下版本提供安全维护与漏洞修复：

| 版本分支 | 目标平台 | 安全维护状态 |
|---|---|---|
| `v0.3.5-rc.2`（`v0.3.5` 预发候选） | 纯 Java 21+ 共享基座 / 全时代工作台 + `1.21.1`（Java 21+）与 `26.1.2` / `26.3`（Java 25）× NeoForge & Fabric 6 目标客户端 | ✅ 积极维护（待封板与 Modrinth 过审后发布 `v0.3.5`） |
| `v0.3.0` – `v0.3.1` | 纯 Java 21 共享基座 / 全时代工作台 + NeoForge `1.21.1` 客户端 | ⚠️ 过渡维护，建议升级至 `v0.3.5` |
| `v0.2.x` (`v0.2.2`) | Minecraft `1.21.1` + NeoForge `21.1.0+` / Java `21` | ⚠️ 仅向下兼容清单与高危安全修复 |
| `v0.1.x` 及其他历史分支 | — | ❌ 不受支持 |

---

## 如何报告安全漏洞（Reporting a Vulnerability）

如果你发现了安全漏洞（包括但不限于签名校验绕过、SSRF/路径穿越、权限提升、管理端 CSRF/越权、密钥或凭据泄露等），**请勿在公开 GitHub Issue、Pull Request 或公共讨论区中直接披露未修复的漏洞细节**。

请通过以下私密渠道提交：

1. 在本仓库页面点击 **Security → Advisories → Report a vulnerability**（GitHub Security Advisories 私密漏洞报告）。
2. 提交时请尽可能附上：
   - 受影响的模块与版本号（例如 `chiffon-updater`、`chiffon-server`、`chiffon-updater-tools`）；
   - 复现步骤、最小化 PoC 或脱敏日志；
   - 潜在安全影响评估与修复建议（如有）。

我们会在收到私密报告后尽快确认并协同安排修复与致谢披露。

---

## 服主部署安全红线（Operator Security Guardrails）

部署与维护本系统时，请务必严格遵守以下安全边界：

1. **Key A 必须严格离线保存**：发布签名私钥（`*.priv`）仅应在服主受控的离线/本地环境中保存，**切勿上传至公网对象存储、CDN、MC 游戏服务器或任何 Git 仓库**。
2. **严禁将密钥与服务端配置纳入版本控制或玩家包**：切勿将 `*.priv`、`*.pem`、`*.key`、`chiffon-updater-server.json` 或 `chiffon-server/` 数据目录提交至 Git 仓库，也严禁放入玩家整合包目录。
3. **`chiffon-server` 必须单副本运行并持久化保护数据卷**：`chiffon-server` 会在数据目录中持久化 Key B 私钥（`key-b.priv`）、管理员口令哈希（`admin-token.json`）及握手状态（`handshake-state.json` / `runtime-state.json`）。请始终以**单副本**挂载持久化加密/受限权限数据卷（文件权限建议 `0600`），避免多副本竞争导致 Key B 分裂或状态损坏，并仅在 `127.0.0.1` 回环监听后通过 Nginx/Caddy 等反代对外暴露 HTTPS。
4. **客户端存档包专属通道与隐私边界**：可选「存档」仅限客户端下载单人存档包，严禁将服务器运行存档目录混入分发；通用 `index.toml` 永久禁止写入 `saves/`，所有存档 ZIP 均经独立安全通道校验（校验 `level.dat`、拦截 Zip Slip / POSIX 符号链接 / 可执行文件），且发布前请服主自行确认存档内建筑与玩家数据的隐私及内容授权。

---

## `.mrpack` Modrinth 官方引用防投毒模型

自 `v0.3.5` 起，无论是单机工作台还是 `:cli export-mrpack`，导出 `.mrpack` 玩家引导包默认强制采用 **`modrinth_official`（Modrinth 官方引用模式）**：

1. **不可配置官方锚点**：`ChiffonOfficialReleaseSpec.MODRINTH_PROJECT_ID` 硬编码于 `:core` 源码中，不接受任何配置文件、环境变量、HTTP 参数或 CLI 参数覆盖。
2. **防镜像投毒校验**：直连 `api.modrinth.com` 失败时可回退至内置白名单公共镜像（如 `mod.mcimirror.top`）拉取版本元数据，但所有响应在写入 `modrinth.index.json` 前均须通过强校验：
   - 必须同时具备合法 128 位 `SHA-512` 与 40 位 `SHA-1` 哈希；
   - `downloads[0]` 强制规范化并锁定为 `https://cdn.modrinth.com/data/<MODRINTH_PROJECT_ID>/versions/<versionId>/...`（拒绝任意第三方域名、非 HTTPS、路径穿越及编码分隔符）；
   - 默认模式下 `overrides/mods/` 严禁包含任何本地 `chiffon-updater*.jar` / `chiffon_updater*.jar`。
3. **显式本地降级边界（`local_override` / `--allow-local-updater-jar`）**：仅用于离线环境或 Modrinth 审核前的本地预发自测。在 `v0.3.5-rc.2` 预发阶段，因尚未上架 Modrinth（`MODRINTH_PROJECT_ID` 仍为占位符），默认 `modrinth_official` 导出会主动阻断（工作台返回 `409 project_id_not_configured`，CLI 直接报错中止）而绝不静默降级；本地预发自测须显式开启 `local_override` 或传入 `--allow-local-updater-jar`。该模式下本地 JAR 会写入 `overrides/mods/`，玩家启动器**无法**通过 Modrinth 官方源校验更新器本体完整性，切勿在公网正式发包中常规启用。

---

## 核验官方构建来源证明与哈希清单（SHA-256 & GitHub Artifact Attestations）

自 `v0.3.5-rc.2` 起，官方 GitHub Release 发布的全部扁平发行产物（9 个实体文件 + 扁平 `SHA256SUMS.txt`，共 10 个文件，包括 6 份 Mod JAR、`chiffon-server.jar`、`chiffon-updater-tools.jar`、`chiffon-updater-<ver>.zip` 完整发行压缩包及无子目录前缀的 `SHA256SUMS.txt`）均通过 GitHub Actions OIDC 与 Sigstore 签发 **GitHub Artifact Attestations**。玩家与服主可按以下方式核验下载文件完整性与官方构建来源：

```bash
# 1. 在存放下载文件与 Release 版 SHA256SUMS.txt 的同一目录校验 SHA-256（全量严格模式）
sha256sum --check --strict SHA256SUMS.txt
# （若仅下载了部分文件，可改用 sha256sum -c --ignore-missing SHA256SUMS.txt）

# 2. 使用 GitHub CLI (gh) 核验任意客户端 Mod JAR 的构建来源证明
gh attestation verify chiffon-updater-1.21.1-neoforge-0.3.5-rc.2.jar -R MimaGlows/chiffon-updater

# 3. 核验服务端、CLI 工具 JAR、完整发行压缩包与 SHA256SUMS.txt
gh attestation verify chiffon-server.jar -R MimaGlows/chiffon-updater
gh attestation verify chiffon-updater-tools.jar -R MimaGlows/chiffon-updater
gh attestation verify chiffon-updater-0.3.5-rc.2.zip -R MimaGlows/chiffon-updater
gh attestation verify SHA256SUMS.txt -R MimaGlows/chiffon-updater
```

> 注：解压 `chiffon-updater-<ver>.zip` 后，目录根部还附带一份带 `player/` 与 `admin/` 子目录路径的 `SHA256SUMS.txt`，可在解压后的 `chiffon-updater-<ver>/` 目录内执行 `sha256sum -c SHA256SUMS.txt` 校验全部文档、示例配置、许可证文件与 JAR。
