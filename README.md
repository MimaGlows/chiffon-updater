# Chiffon Updater

> [!WARNING]
> **Early Preview (`v0.1.1`) 现状与局限声明**
>
> 当前版本为早期公开预览版，在正式用于生产环境前请注意以下局限：
> 1. **平台与版本限定**：目前仅支持 **Minecraft `1.21.1` + NeoForge (`21.1.0+`)**，暂不支持 Fabric、旧版 Forge 或其他 Minecraft 版本。
> 2. **发版工具依赖**：维护者构建与发版流程当前强依赖本地**预安装 Packwiz** 工作流。
> 3. **部署门槛较高**：服主侧部署要求严格、步骤较繁琐（需要独立 HTTPS 域名与证书、离线私钥管理及反向代理配置），暂未针对单机开服 + 内网穿透（如 SakuraFRP 等）提供开箱即用方案。
> 4. **稳定性与性能提示**：虽已完成生产级全链路跑通，但尚未经过大规模多机型长期验证，客户端仍可能存在未检出的 Bug；且面对数千个散文件整合包时，首次全量构建耗时较长，请务必做好备份后再试用。
>
> **后续路线图（Roadmap）**：
> - **`v0.2`**：拓展 Fabric 加载器支持及更新的 Minecraft 主版本；
> - **`v0.3`**：引入按版本分片的压缩包下载与校验链路，显著优化海量小文件整合包的首次安装与更新速度；
> - **远期规划**：探索将 Packwiz 工作流原生融合进 `chiffon-server`，并推出独立的 **`Chiffon Launcher`**。

一个通用、配置驱动、具备密码学签名校验的 **NeoForge** 整合包自动更新器（Minecraft `1.21.1` / NeoForge `21.1.0+` / Java `21`）。

服主只需维护一份 `packwiz` 整合包并用离线私钥（Key A）签名发布，即可**一次构建同时产出客户端索引与服务端 `server_index`**；玩家安装 Mod JAR 与配置文件后，每次启动游戏都会自动校验签名、增量同步并支持游戏内图形化设置与镜像热切换；服务端可使用 `sync-server` 自动同步服务端模组与配置，并可选启用内嵌的 **Key B 运维 WebUI**。

---

## 文档导航

| 面向角色 | 文档 | 用途 |
|---|---|---|
| **服主 / 整合包维护者** | [服主接入指南](docs/server-admin-guide.md) | 首次初始化、双目标构建（`.chiffon-build.json` / `--dry-run` / `--agreement`）、`export-bootstrap` 去中心化引导链接、客户端两级背景与品牌标识、离线签名、公网校验、`sync-server` 服务端同步、独立 `chiffon-server.jar` 握手服务（含维护模式、通用上游同步与纯运维 WebUI） |
| **普通玩家** | [玩家使用与排障指南](docs/player-guide.md) | 首次引导向导（粘贴 `chiffon://` / 拖放配置文件）、安装启动、下载前条款与可选组件确认、旧版残留模组安全备份、主菜单功能、Mod 列表图形化设置、加载屏下载设置、高级自定义源防变砖回退、常见报错处理 |
| **配置模板（玩家包内）** | [chiffon-updater.example.json](docs/chiffon-updater.example.json) | 放到游戏实例 `config/chiffon-updater.json` 的配置模板（含对象式 `mirrors` 示例） |
| **配置模板（服务端）** | [chiffon-updater-server.example.json](docs/chiffon-updater-server.example.json) | 可选 `HandshakeServer` 握手服务与运维 WebUI 配置模板（严禁放进整合包） |

---

## 构建与交付产物说明（请勿混用）

推荐使用 `./gradlew clean test dist` 生成干净的发布目录 `build/dist/chiffon-updater-0.1.1/`，并附带 `SHA256SUMS.txt` 校验和清单：

```text
build/dist/chiffon-updater-0.1.1/
├── README.md
├── SHA256SUMS.txt
├── player/                                    ← 发给玩家 / 放进整合包
│   ├── chiffon-updater-1.21.1-0.1.1.jar       ← 放入游戏实例 mods/（内嵌 core + chiffon-helper.jar，无 CLI/服务端）
│   ├── player-guide.md                        ← 玩家使用与排障指南
│   └── chiffon-updater.example.json           ← config/chiffon-updater.json 配置模板
└── admin/                                     ← 服主自留（严禁放进玩家整合包）
    ├── chiffon-updater-tools.jar              ← 服主 CLI + 服务端同步 + 握手服务与运维 WebUI 合一 JAR（零 MC/NeoForge 依赖）
    ├── server-admin-guide.md                  ← 服主接入、双目标构建、服务端同步与运维 WebUI 指南
    └── chiffon-updater-server.example.json    ← 可选握手服务与运维 WebUI 配置模板
```

如果直接查看各子模块 `build/libs/` 目录，请注意区分：

| 交付对象 | 文件路径 | 说明 |
|---|---|---|
| **发给玩家** | `neoforge/build/libs/chiffon-updater-1.21.1-0.1.1.jar` | 客户端 NeoForge Mod JAR，放入游戏实例的 `mods/` 目录。已自动内嵌 `core` 与 `META-INF/chiffon/chiffon-helper.jar`，**不含**任何 CLI 或服务端代码。 |
| **服主自留（CLI 工具）** | `cli/build/libs/chiffon-updater-tools.jar` | 独立可执行的服主工具与握手服务合一 JAR（`java -jar` 直接运行，零 MC/NeoForge 依赖），提供 `keygen / build / sign / export-bootstrap / verify / sync-server / push / serve` **八个子命令**。 |
| **服主自留（独立精简服务端）** | `server/build/libs/chiffon-server.jar` | 独立可执行的 Key B 握手与运维服务端 JAR（`java -jar chiffon-server.jar --config <chiffon-updater-server.json>`），仅含 `:server` + `:core`、**零 `:cli`/MC 依赖**，支持维护模式、通用 HTTPS 上游同步与运维 WebUI（也可继续用 `chiffon-updater-tools.jar serve` 启动）。 |
| 内部子模块（**无需单独分发**） | `helper/build/libs/chiffon-helper.jar`<br>`core/build/libs/core-0.1.1.jar`<br>`server/build/libs/server-0.1.1.jar`<br>`cli/build/libs/cli-0.1.1.jar` | 构建中间库或已打包进上述主产物中的组件，**不可**替代 `chiffon-updater-tools.jar` 或 `chiffon-server.jar`。 |

---

## 快速校验工具可用性

```bash
java -jar cli/build/libs/chiffon-updater-tools.jar --help
```

需要 Java 21 及以上运行时环境。

---

## 开源协议与品牌声明 (License & Branding)

Copyright (c) 2026 **MimaGlows**

- **开源协议（AGPL-3.0）**：本项目依据 **GNU Affero General Public License v3.0 (AGPL-3.0)** 开源，完整协议全文见仓库根目录 [`LICENSE`](LICENSE) 及附加声明 [`NOTICE`](NOTICE)。任何基于本项目代码修改并对外提供网络服务（包括修改版 `chiffon-server`）的部署均须遵守 AGPL-3.0 的源码开源义务。
- **商业双许可说明**：未经原作者（MimaGlows）明确书面授权，禁止将本项目（含客户端模组、`chiffon-server`、`chiffon-updater-tools` 及未来规划的 `Chiffon Launcher`）用于闭源商业分发或闭源商业网络服务（SaaS）；如需闭源商业授权，请另行联系原作者。
- **品牌与署名保留（AGPL-3.0 第 7 条）**：
  - `Chiffon Updater`、`Chiffon Launcher` 名称及官方视觉标识归 **MimaGlows** 所有。
  - 公开分发的修改版本或 Fork 必须使用独立的项目名称以免与官方版本混淆，且须在显著位置保留署名：`Based on Chiffon Updater by MimaGlows`。
- **第三方与格式兼容说明**：本项目三大分发产物均零打包第三方运行时依赖，详见 [`THIRD-PARTY-NOTICES.md`](THIRD-PARTY-NOTICES.md)。本项目独立实现了 Packwiz 格式（`pack.toml` / `index.toml` / `.pw.toml`）解析器，仅在数据格式层面保持兼容，与 Packwiz 官方项目无任何官方隶属关系。
- **安全漏洞反馈**：请查阅 [`SECURITY.md`](SECURITY.md) 并通过 GitHub Security Advisories 私密上报。
