# Chiffon Ecosystem Roadmap（「一核两端」演进路线图）

本文档正式记录 **Chiffon Updater** 与未来独立 **Chiffon Launcher** 的「一核两端」架构分工、协议分层安全边界以及 `v0.3.0` 之后的演进路线。

---

## 1. 「一核两端」独立双仓架构

为同时兼顾**现代主流版本玩家的极简游戏内体验**与**跨时代（1.7.10 / 1.20.1 / 1.21.1 / 26.x+）服主的一站式启动分发需求**，Chiffon 生态采用共享纯 Java 21 核心库的独立双仓形态：

```text
                      ┌─────────────────────────────────────────┐
                      │  dev.chiffonupdater:chiffon-core (JDK21) │
                      │  零第三方依赖 · 零 MC/Loader/Server 依赖 │
                      │  Ed25519 / Packwiz / Bundle / SLP /     │
                      │  L0-L1-L2 Protocol / SourceTrust / Sync │
                      └──────────────┬──────────────┬───────────┘
                                     │              │
                 同仓内嵌（Shadow）   │              │  Maven 坐标跨仓消费
                                     ▼              ▼
           ┌─────────────────────────────────┐  ┌──────────────────────────────────┐
           │ 仓库 A：chiffon-updater（本仓）   │  │ 仓库 B：chiffon-launcher（独立仓） │
           │                                 │  │                                  │
           │ • 6 目标 NeoForge & Fabric Mod  │  │ • 独立跨平台桌面启动器            │
           │   （聚焦现代主流 MC 版本）        │  │ • 通吃 1.7.10 / 1.20.1 / 全新版本 │
           │ • :server 可视化工作台 + 握手服   │  │ • Riot / 鹰角式服务器首页（L0+L2） │
           │ • :cli 离线签名与运维工具        │  │ • 自动 Java 匹配 + 多频道 Profile │
           │ • :helper Windows 安全提交接力   │  │ • 启动时传 -Dchiffon.managedByLauncher=true │
           └─────────────────────────────────┘  └──────────────────────────────────┘
```

### 双端共存静默旁路协议
当服主为现代整合包内嵌了 `chiffon-updater.jar`，而玩家通过 **Chiffon Launcher** 启动该整合包时：
- Launcher 在启动游戏 JVM 时传入系统属性 `-Dchiffon.managedByLauncher=true`；
- 游戏内 Mod 通过 `:core` 的 `LauncherBypassPolicy.isManagedByLauncher()` 识别托管态，自动跳过启动期更新检查、加载屏接管、信任弹窗、文件同步与 helper 重启接力，输出一条清晰日志，并在游戏内设置菜单展示「当前实例更新由 Chiffon Launcher 统一管理」；
- 由此确保同一份整合包既能让 HMCL / PCL2 / Prism 玩家开箱享受游戏内自动更新，又能被 Chiffon Launcher 零冲突接管。

---

## 2. 协议分层（L0 / L1 / L2）与不可退让的安全边界

完整字节级协议规范、JSON Schema v1 与 RFC 8032 Ed25519 黄金测试向量冻结在 [docs/protocol/README.md](protocol/README.md)。

| 分层 | 协议实体 | 签名锚点 | 核心职责 | 安全边界 |
| :--- | :--- | :--- | :--- | :--- |
| **Bootstrap** | `/.well-known/chiffon.json` (+ `.sig`) | **Key A**（离线/受保护发布密钥） | `chiffon://` 与 `chiffon-http://` 入口发现与可选 `launcher` 指针 | `schema_version` 冻结为 `1`，对 `0.1.x`/`0.2.x` 客户端 100% 向下兼容 |
| **L0 展示层** | `/pack/chiffon-launcher.json` (+ `.sig`) | **Key A** | 服务器品牌、外链、轮播、多 Profile 频道与可选 `status_url` | 原始字节强制 Ed25519 验签；第三方外链强制 `https://` + SSRF 拦截 |
| **L1 控制面** | `/pack/handshake` | **Key B**（在线握手密钥，严禁与 Key A 相同） | 线上版本权威指针、`release_sha256`、紧急公告、口令策略与维护模式 | 唯一在线更新裁决源，短 TTL + Nonce 防重放 |
| **L2 状态层** | `/api/v1/status` | **无签名**（显式 `"advisory_only": true`） | 纯 Java SLP 聚合实时人数、MOTD、延迟与节点健康态 | **永不参与版本或更新决策**；静态目标白名单防 SSRF；绝不泄露内网 `host`/`port` |

### 核心安全不变量
1. **「被唤醒 ≠ 被信任」**：导入 `.mrpack` 或点击 `chiffon://` 仅锚定用于验签的公钥，绝不自动授予写入模组的权限。首次接入新源或 Key A 指纹变更时，客户端在验签后、下载首文件前强制展示「Chiffon 安全确认」屏（含公钥短指纹与自托管 `.jar` 清单），且任何服务端可控文件均无权跳过该确认。
2. **「零第三方运行时依赖」**：`:core`、`:server`、`:cli`、`:helper` 均维持 100% 纯 Java 21 标准库实现，WebUI 100% 离线原生资源且严禁 `unsafe-inline` / `innerHTML`，将供应链攻击面压至最低。
3. **「Key A 生产零上云」**：专业生产模式下服务端严禁接触 Key A 私钥，所有 `release.json`、`chiffon.json`、`chiffon-launcher.json` 均在维护者本机离线签名。

---

## 3. 版本演进路线

### `v0.3.0` – `v0.3.1`（已发布里程碑 — 共享基座与协议冻结）
- **M1（纯 Java 基座去版本/加载器绑定）**：四时代 `UniversalModMetadataParser`、去绑定 `EnvironmentSpec`（含推荐 `java_major`）、确定性通用分片压缩包 `BundlePacker` / `BundleExtractor`、以及 `:core` 首次信任裁决模型 `SourceTrustEvaluator`。
- **M2（服务器身份协议与 `:core` 跨仓发布）**：纯 Java `MinecraftSlpClient`、`chiffon.json` v1 `launcher` 指针、Key A 签名 L0 `chiffon-launcher.json`、L2 `/api/v1/status`（TTL + Single-Flight + Velocity `primary` + 维护联动）、`:core` `maven-publish`（`dev.chiffonupdater:chiffon-core`）与 `docs/protocol/` 黄金测试向量。
- **M3（工作台与客户端收官）**：工作台全时代环境与分片包可视控制、新增「服务器首页与状态（L0 / L2）」编辑页与本机 SLP 诊断、NeoForge 客户端「首次使用强制信任确认屏」（与服主条款单屏分区防连弹）、以及 `-Dchiffon.managedByLauncher=true` 静默旁路。

### `v0.3.5`（当前预发候选版 `v0.3.5-rc.1` — M1/M2/M3 与 6 目标双加载器矩阵已完成）
> **当前状态**：`v0.3.5-rc.1` 已完成 M1、M2A/M2B、M3 全部核心交付与公开仓供应链加固，目前处于封板验收与 Modrinth 审核前预发阶段；待封板验收通过且 Modrinth 项目过审并锁定正式 `MODRINTH_PROJECT_ID` 后发布正式版 `v0.3.5`。
- **M1（纯 Java 21 `:client-common` 抽离与统一画板）**：抽离零 MC/加载器依赖的 `:client-common`（控制器、端口接口、共享布局与 331 条中英双语唯一真相源），客户端 16 个业务界面统一收束至 `ChiffonBaseScreen` + `UiCanvasAdapter`。
- **M2A / M2B（Gradle 9.7.1 + Stonecutter 0.10.1 六目标全矩阵）**：一次性交付 **`1.21.1` / `26.1.2` / `26.3` × NeoForge & Fabric** 共 6 份零外部前置玩家 Mod JAR；Fabric 全线落地路线 A（100% 纯 Mixin + 条件化自挂载资源包，零 Fabric API 外部依赖与零 JiJ 内嵌）及方案 5-2 专用服务端安全休眠。
- **M3（`.mrpack` Modrinth 官方引用 + `:cli export-mrpack` + CI/Attestations/CodeQL）**：将 `.mrpack` 装配器下沉至 `:core`，默认写入硬编码官方 `project_id` 的规范 `cdn.modrinth.com` URL 与 `SHA-512`/`SHA-1` 双哈希（含防镜像投毒校验与显式 `local_override` 降级流）；单机工作台与 `:cli export-mrpack` 共享同一装配器；公开仓落地 GitHub Actions CI、Tag 自动发版 + Artifact Attestations 构建来源证明与免费 CodeQL 扫描。

### `v0.4.0+`（独立仓库 `chiffon-launcher` 启航）
- 在独立仓库启动 **Chiffon Launcher**，直接消费 `dev.chiffonupdater:chiffon-core` 与 `docs/protocol/` 冻结契约（零逻辑分叉）。
- 完整支持 **1.7.10 Forge / 1.12.2 Forge / 1.20.1 Forge / NeoForge / Fabric / Vanilla** 全时代一键安装、按 `java_major` 自动匹配 Java 运行时（Java 8 / 17 / 21 / 25）与多频道实例管理。
- 落地 Riot / 鹰角式服务器首页体验（消费 Key A 签名 L0 `chiffon-launcher.json` + L2 `/api/v1/status` 实时在线胶囊与活动轮播），并在启动现代整合包时自动注入 `-Dchiffon.managedByLauncher=true` 与 `chiffon-updater` 无缝协作。
