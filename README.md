# Chiffon Updater (`v0.3.5-rc.1`)

> [!NOTE]
> **`v0.3.5-rc.1` 6 目标双加载器全矩阵 + Modrinth 官方引用引导包 + 公开仓供应链加固**
>
> - **M1（纯 Java `:client-common` 抽离与统一画板）**：抽离零 MC/加载器依赖的纯 Java 21 `:client-common`（控制器、端口、布局、331 条中英双语真相源），客户端 16 个业务界面收敛于 `ChiffonBaseScreen` + `UiCanvasAdapter`。
> - **M2（Gradle 9.7.1 + Stonecutter 0.10.1 六目标双加载器矩阵）**：一次交付 **`1.21.1` / `26.1.2` / `26.3` × NeoForge & Fabric** 共 6 份零外部前置 Mod JAR（Fabric 采用路线 A 100% 纯 Mixin + 条件化自挂载资源包，零 Fabric API 外部依赖与零 JiJ 内嵌，专用服务端安全休眠零崩溃）。
> - **M3（`.mrpack` 官方引用防投毒 + `:cli export-mrpack` + CI/Attestations/CodeQL）**：`.mrpack` 装配器下沉 `:core`，默认通过硬编码官方锚点写入 `cdn.modrinth.com` 规范链接与 `SHA-512`/`SHA-1` 双哈希（`overrides/mods/` 零内置更新器 JAR），仅显式开启 `local_override` / `--allow-local-updater-jar` 时才允许本地降级打包；补齐 GitHub Actions CI、Tag 自动发版 + Artifact Attestations 与免费 CodeQL 扫描。
>
> **当前客户端 Mod 范围与后续演进（详见 [路线图](docs/roadmap.md)）**：
> - **工作台 / 服务端 / CLI / `:core`**：支持全时代 Minecraft 版本与 `NeoForge` / `Forge` / `Fabric` / `Vanilla` 整合包管理与分发；
> - **游戏内客户端 Mod**：`v0.3.5` 交付 **Minecraft `1.21.1` / `26.1.2` / `26.3` × NeoForge & Fabric**（6 目标全矩阵，玩家零外部前置模组）；独立仓库 **`Chiffon Launcher`**（`v0.4.0+`）将直接消费 `dev.chiffonupdater:chiffon-core` 覆盖 1.7.10 / 1.20.1 / 全新版本。

一个通用、配置驱动、具备密码学签名校验的整合包自动更新器与可视化分发工作台（纯 Java `21+` 零第三方运行时依赖）。

- **亲友服 / 小白服主**：运行一条 `chiffon-server.jar standalone --open-browser` 命令，在浏览器里按向导填入内网穿透（如 SakuraFRP）或局域网地址、导入客户端目录并点击一键发布，把导出的 `.mrpack` 引导包或 `chiffon-http://` 链接发群即可。
- **专业服主 / 大服团队**：支持 `chiffon-server.jar init` 一键生成生产 `Caddyfile` + `docker-compose.yml`、离线 Key A 私钥签名（`release.json` 与 `chiffon-launcher.json`）、双目标 `client` + `server_index` 构建、`sync-server` 服务端自动同步、Velocity 群组状态代理、维护模式、紧急热更公告与下载口令/CDN 防盗链鉴权。

---

## 文档导航

| 面向角色 | 文档 | 用途 |
|---|---|---|
| **服主 / 整合包维护者** | [服主接入指南](docs/server-admin-guide.md) | **路径 A**（单机 + 内网穿透 5 分钟可视化上手）、**路径 B**（VPS + Caddy + CDN 生产部署与离线 Key A 签名）、多时代工作台、分片压缩包与 L0/L2 状态代理指引 |
| **普通玩家** | [玩家使用与排障指南](docs/player-guide.md) | `.mrpack` 引导包导入、首次安全信任确认、条款与可选组件选择、旧模组安全备份、下载设置与常见报错排障 |
| **协议与跨仓集成** | [协议规范与黄金向量](docs/protocol/README.md) | L0/L1/L2 分层契约、`chiffon://` 与 `chiffon-http://` 规范、JSON Schema v1、`-Dchiffon.managedByLauncher=true` 与 RFC 8032 Ed25519 黄金测试向量 |
| **架构演进** | [一核两端路线图](docs/roadmap.md) | `chiffon-updater` + 未来独立 `chiffon-launcher` 共享 `:core` 的演进规划与安全边界 |
| **配置模板（玩家包内）** | [chiffon-updater.example.json](docs/chiffon-updater.example.json) | 放到游戏实例 `config/chiffon-updater.json` 的配置模板（含对象式 `mirrors` 示例） |
| **配置模板（服务端）** | [chiffon-updater-server.example.json](docs/chiffon-updater-server.example.json) | 生产模式 `HandshakeServer` 握手服务、状态代理与运维工作台配置模板（严禁放进整合包） |

---

## 快速体验（单机零门槛启动）

需要 Java 21 及以上运行时环境：

```bash
# 1. 启动单机可视化工作台（首次自动在 ./chiffon-standalone 下创建隔离的 data/ 与 pack/ 目录）
java -jar server/build/libs/chiffon-server.jar standalone --open-browser

# 2. 校验 CLI 工具可用性（专业离线签名、L0 验签、SLP 诊断与服务端同步用）
java -jar cli/build/libs/chiffon-updater-tools.jar --help

# 3. （可选）将共享纯 Java 基座发布至本地 Maven 仓库供独立项目消费
./gradlew :core:publishToMavenLocal
```

---

## 构建与交付产物说明（请勿混用）

推荐使用 `./gradlew testPureJava dist`（需 JDK 25 运行 Gradle Daemon 并配置 JDK 21 Toolchain）生成干净的发布目录 `build/dist/chiffon-updater-0.3.5-rc.1/`，并附带 `SHA256SUMS.txt` 校验和清单：

```text
build/dist/chiffon-updater-0.3.5-rc.1/
├── README.md
├── SHA256SUMS.txt
├── player/                                                   ← 发给玩家 / 放进整合包（零外部前置模组）
│   ├── chiffon-updater-1.21.1-neoforge-0.3.5-rc.1.jar        ← MC 1.21.1 NeoForge (Java 21)
│   ├── chiffon-updater-1.21.1-fabric-0.3.5-rc.1.jar          ← MC 1.21.1 Fabric 路线 A 纯 Mixin (Java 21)
│   ├── chiffon-updater-26.1.2-neoforge-0.3.5-rc.1.jar        ← MC 26.1.2 NeoForge (Java 25)
│   ├── chiffon-updater-26.1.2-fabric-0.3.5-rc.1.jar          ← MC 26.1.2 Fabric 路线 A 纯 Mixin (Java 25)
│   ├── chiffon-updater-26.3-neoforge-0.3.5-rc.1.jar          ← MC 26.3 NeoForge (Java 25)
│   ├── chiffon-updater-26.3-fabric-0.3.5-rc.1.jar            ← MC 26.3 Fabric 路线 A 纯 Mixin (Java 25)
│   ├── player-guide.md                                       ← 玩家使用与排障指南
│   └── chiffon-updater.example.json                          ← config/chiffon-updater.json 配置模板
└── admin/                                                    ← 服主自留（严禁放进玩家整合包）
    ├── chiffon-server.jar                                    ← 独立服务端与可视化工作台 JAR（支持 standalone / --config / init）
    ├── chiffon-updater-tools.jar                             ← 服主离线 CLI + export-mrpack + 服务端同步 + 握手服务合一 JAR
    ├── server-admin-guide.md                                 ← 服主双路径上手与生产运维指南
    └── chiffon-updater-server.example.json                   ← 生产模式服务端配置模板
```

如果直接查看各子模块 `build/libs/` 目录，请注意区分：

| 交付对象 | 文件路径 | 说明 |
|---|---|---|
| **发给玩家（6 目标矩阵）** | `mod/versions/<target>/build/libs/chiffon-updater-<mc>-<loader>-0.3.5-rc.1.jar` | 客户端 NeoForge / Fabric Mod JAR（零 Fabric API / 零外部前置依赖），已自动内嵌 `:core`、`:client-common` 与 `META-INF/chiffon/chiffon-helper.jar`，**不含**任何 CLI、服务端或工作台代码。 |
| **服主自留（服务端与可视化工作台）** | `server/build/libs/chiffon-server.jar` | 独立可执行服务端与可视化工作台 JAR（仅含 `:server` + `:core`、**零 `:cli`/MC 依赖**），提供 `standalone`（单机一键启动）、`--config`（生产运行）与 `init`（生成生产 `Caddyfile` + `docker-compose.yml`）。 |
| **服主自留（离线 CLI 工具）** | `cli/build/libs/chiffon-updater-tools.jar` | 独立可执行的服主 CLI 与握手服务合一 JAR（`java -jar` 直接运行，零 MC/NeoForge 依赖），提供 `keygen / build / sign / export-bootstrap / export-mrpack / verify / verify-launcher / status-probe / sync-server / prune / push / serve` **十二个子命令**。 |
| **跨仓共享纯 Java 核心库** | Maven 坐标 `dev.chiffonupdater:chiffon-core:0.3.5-rc.1` | 通过 `:core:publishToMavenLocal` 或远端 Maven 发布，Java 21 零外部运行时依赖，供未来独立 `Chiffon Launcher` 仓库零漂移消费。 |
| 内部子模块（**无需单独分发**） | `helper/build/libs/chiffon-helper.jar`<br>`core/build/libs/core-0.3.5-rc.1.jar`<br>`client-common/build/libs/client-common-0.3.5-rc.1.jar`<br>`server/build/libs/server-0.3.5-rc.1.jar`<br>`cli/build/libs/cli-0.3.5-rc.1.jar` | 构建中间库或已打包进上述主产物中的组件，**不可**替代 `chiffon-server.jar` 或 `chiffon-updater-tools.jar`。 |

---

## 开源协议与品牌声明 (License & Branding)

Copyright (c) 2026 **MimaGlows**

- **开源协议（AGPL-3.0）**：本项目依据 **GNU Affero General Public License v3.0 (AGPL-3.0)** 开源，完整协议全文见仓库根目录 [`LICENSE`](LICENSE) 及附加声明 [`NOTICE`](NOTICE)。任何基于本项目代码修改并对外提供网络服务（包括修改版 `chiffon-server`）的部署均须遵守 AGPL-3.0 的源码开源义务。
- **商业双许可说明**：未经原作者（MimaGlows）明确书面授权，禁止将本项目（含客户端模组、`chiffon-server`、`chiffon-updater-tools` 及未来规划的 `Chiffon Launcher`）用于闭源商业分发或闭源商业网络服务（SaaS）；如需闭源商业授权，请另行联系原作者。
- **品牌与署名保留（AGPL-3.0 第 7 条）**：
  - `Chiffon Updater`、`Chiffon Launcher` 名称及官方视觉标识归 **MimaGlows** 所有。
  - 公开分发的修改版本或 Fork 必须使用独立的项目名称以免与官方版本混淆，且须在显著位置保留署名：`Based on Chiffon Updater by MimaGlows`。
- **第三方与格式兼容说明**：本项目三大分发产物均零打包第三方运行时依赖，详见 [`THIRD-PARTY-NOTICES.md`](THIRD-PARTY-NOTICES.md)。本项目独立实现了 Packwiz 格式（`pack.toml` / `index.toml` / `.pw.toml`）读写与解析器，仅在数据格式层面保持兼容，与 Packwiz 官方项目无任何官方隶属关系。
- **安全漏洞反馈**：请查阅 [`SECURITY.md`](SECURITY.md) 并通过 GitHub Security Advisories 私密上报。

---

## 免责声明 (Disclaimer)

> **NOT AN OFFICIAL MINECRAFT PRODUCT. NOT APPROVED BY OR ASSOCIATED WITH MOJANG OR MICROSOFT.**
>
> 本项目为独立开源的 Minecraft 社区工具，并非 Minecraft 官方产品，未获得 Mojang 或 Microsoft 的批准，亦与 Mojang 或 Microsoft 无任何隶属或关联关系。
