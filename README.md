# Chiffon Updater (`v0.2.2`)

> [!NOTE]
> **`v0.2.2` 正式版亮点与当前平台边界**
>
> **`v0.2.2` 新增体验重构与安全/兼容性加固**：
> 1. **主界面单图标化与专属中心菜单（`REQ-MENU-001`）**：标题屏右上角由 3 个文本按钮收敛为 **1 个 `20×20` 方形品牌图标按钮**（大幅减少与 FancyMenu 等主菜单美化模组的布局冲突，保留点击防吞兜底），点击进入 `ChiffonUpdaterMenuScreen` 集中提供「更新记录 / 完整性修复 / 可选内容 / 设置 / GitHub 仓库」与只读状态摘要；每次进入配置页均须通过强制提醒门（`ConfigWarningScreen`），防止玩家误改整合包默认源。
> 2. **发版产物与跨版本兼容加固**：`.mrpack` 导出文件名与 `modrinth.index.json` `versionId` 严格同步已发布版本；`opt-cat-*` 兼容组自动继承 `default_enabled=true` 以保持 `v0.2.0`/`v0.2.2` 混用一致。
> 3. **存档与清单全链路安全加固**：`__MACOSX` 等跳过元数据字节计入累计解压上限防炸弹绕过、支持 ZIP64 中央目录符号链接扫描、`optional_items[]` 拦截大小写冲突路径、允许含内部 `..` 的合法文件名、`cli verify` 反向校验所有可选条目可下载，以及分类全选显式提示互斥冲突项。
>
> **`v0.2.1` & `v0.2.0` 核心能力**：
> - **文件夹级可选下载与客户端存档安全通道（`[UX-OPT-001]`）**：固定四分类文件夹（光影包 / 资源包 / 模组 / 存档）+ 单项独立勾选 + 本地实时安装状态；客户端单人存档包非破坏性另存、游玩改档不重下、取消勾选默认保留本地存档，并硬隔离出服务端索引。
> - **明日方舟风格幻灯片动效 & 可折叠更新公告**：NeoForge 加载屏与 WebUI 实时预览同步 `nanoTime` + `easeOutExpo` 双槽位滑入滑出与反向视差（支持键盘/按钮/鼠标拖拽/Flick 与无缝中途打断）；更新公告改为右上角紧凑胶囊平滑折叠。
> - **原生 Java Packwiz 工作台与单机穿透零门槛**：`chiffon-server.jar` 内置纯 Java 21 原生 Packwiz 引擎、只读扫描器、Modrinth 搜索、6 步原子发布、签名 HTTP（`chiffon-http://`）与一键 `.mrpack` 引导包导出。
>
> **当前边界与后续路线图（Roadmap）**：
> - **平台与版本限定**：当前正式版仅支持 **Minecraft `1.21.1` + NeoForge (`21.1.0+`)**，暂不支持 Fabric、旧版 Forge 或其他 Minecraft 主版本；
> - **后续规划**：拓展 Fabric 加载器及更新的 Minecraft 主版本，探索按版本分片的增量归档下载以及独立的 **`Chiffon Launcher`**。

一个通用、配置驱动、具备密码学签名校验的 **NeoForge** 整合包自动更新器与可视化分发工作台（Minecraft `1.21.1` / NeoForge `21.1.0+` / Java `21`）。

- **亲友服 / 小白服主**：运行一条 `chiffon-server.jar standalone --open-browser` 命令，在浏览器里按向导填入内网穿透（如 SakuraFRP）或局域网地址、导入客户端目录并点击一键发布，把导出的 `.mrpack` 引导包或 `chiffon-http://` 链接发群即可。
- **专业服主 / 大服团队**：支持 `chiffon-server.jar init` 一键生成生产 `Caddyfile` + `docker-compose.yml`、离线 Key A 私钥签名、双目标 `client` + `server_index` 构建、`sync-server` 服务端自动同步、维护模式、紧急热更公告与下载口令/CDN 防盗链鉴权。

---

## 文档导航

| 面向角色 | 文档 | 用途 |
|---|---|---|
| **服主 / 整合包维护者** | [服主接入指南](docs/server-admin-guide.md) | 两条主线：**路径 A**（单机 + 内网穿透 5 分钟可视化上手）与 **路径 B**（VPS + Caddy + CDN 生产部署、离线 Key A 签名、双目标构建、`sync-server` 与 Key B 运维） |
| **普通玩家** | [玩家使用与排障指南](docs/player-guide.md) | `.mrpack` 引导包导入、首次向导（粘贴 `chiffon://` / `chiffon-http://` 或拖放配置）、条款与可选组件确认、旧模组安全备份、下载设置与常见报错排障 |
| **配置模板（玩家包内）** | [chiffon-updater.example.json](docs/chiffon-updater.example.json) | 放到游戏实例 `config/chiffon-updater.json` 的配置模板（含对象式 `mirrors` 示例） |
| **配置模板（服务端）** | [chiffon-updater-server.example.json](docs/chiffon-updater-server.example.json) | 生产模式 `HandshakeServer` 握手服务与运维工作台配置模板（严禁放进整合包） |

---

## 快速体验（单机零门槛启动）

需要 Java 21 及以上运行时环境：

```bash
# 1. 启动单机可视化工作台（首次自动在 ./chiffon-standalone 下创建隔离的 data/ 与 pack/ 目录）
java -jar server/build/libs/chiffon-server.jar standalone --open-browser

# 2. 校验 CLI 工具可用性（专业离线签名与服务端同步用）
java -jar cli/build/libs/chiffon-updater-tools.jar --help
```

---

## 构建与交付产物说明（请勿混用）

推荐使用 `./gradlew clean test dist`（Windows 下 `.\gradlew.bat --no-daemon --console=plain test dist`）生成干净的发布目录 `build/dist/chiffon-updater-0.2.2/`，并附带 `SHA256SUMS.txt` 校验和清单：

```text
build/dist/chiffon-updater-0.2.2/
├── README.md
├── SHA256SUMS.txt
├── player/                                    ← 发给玩家 / 放进整合包
│   ├── chiffon-updater-1.21.1-0.2.2.jar       ← 放入游戏实例 mods/（内嵌 core + chiffon-helper.jar，零 CLI/服务端/工作台代码）
│   ├── player-guide.md                        ← 玩家使用与排障指南
│   └── chiffon-updater.example.json           ← config/chiffon-updater.json 配置模板
└── admin/                                     ← 服主自留（严禁放进玩家整合包）
    ├── chiffon-server.jar                     ← 独立服务端与可视化工作台 JAR（支持 standalone / --config / init）
    ├── chiffon-updater-tools.jar              ← 服主离线 CLI + 服务端同步 + 握手服务合一 JAR（零 MC/NeoForge 依赖）
    ├── server-admin-guide.md                  ← 服主双路径上手与生产运维指南
    └── chiffon-updater-server.example.json    ← 生产模式服务端配置模板
```

如果直接查看各子模块 `build/libs/` 目录，请注意区分：

| 交付对象 | 文件路径 | 说明 |
|---|---|---|
| **发给玩家** | `neoforge/build/libs/chiffon-updater-1.21.1-0.2.2.jar` | 客户端 NeoForge Mod JAR，放入游戏实例的 `mods/` 目录。已自动内嵌 `core` 与 `META-INF/chiffon/chiffon-helper.jar`，**不含**任何 CLI、服务端或工作台代码。 |
| **服主自留（服务端与可视化工作台）** | `server/build/libs/chiffon-server.jar` | 独立可执行服务端与极简可视化工作台 JAR（仅含 `:server` + `:core`、**零 `:cli`/MC 依赖**），提供 `standalone`（单机一键启动）、`--config`（生产运行）与 `init`（生成生产 `Caddyfile` + `docker-compose.yml`）。 |
| **服主自留（离线 CLI 工具）** | `cli/build/libs/chiffon-updater-tools.jar` | 独立可执行的服主 CLI 与握手服务合一 JAR（`java -jar` 直接运行，零 MC/NeoForge 依赖），提供 `keygen / build / sign / export-bootstrap / verify / sync-server / push / serve` **八个子命令**。 |
| 内部子模块（**无需单独分发**） | `helper/build/libs/chiffon-helper.jar`<br>`core/build/libs/core-0.2.2.jar`<br>`server/build/libs/server-0.2.2.jar`<br>`cli/build/libs/cli-0.2.2.jar` | 构建中间库或已打包进上述主产物中的组件，**不可**替代 `chiffon-server.jar` 或 `chiffon-updater-tools.jar`。 |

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
