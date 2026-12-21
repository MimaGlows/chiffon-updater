# 构建与交付

本文说明如何从源码构建 Chiffon Updater，以及各交付产物的区别。当前版本为 `0.3.5-rc.2`。

> [!NOTE]
> 目前仅 Minecraft 1.21.1 NeoForge 版本已通过实际运行测试。其余 Fabric 与 26.x 目标仍处于开发与验证阶段，尚未完成实测，暂不保证可用。

## 构建

需要 JDK 25 运行 Gradle Daemon，并配置 JDK 21 Toolchain。推荐使用：

```bash
./gradlew testPureJava dist
```

生成干净的发布目录 `build/dist/chiffon-updater-0.3.5-rc.2/`，并附带 `SHA256SUMS.txt` 校验和清单：

```text
build/dist/chiffon-updater-0.3.5-rc.2/
├── README.md
├── SHA256SUMS.txt
├── player/                                                   ← 发给玩家 / 放进整合包（零外部前置模组）
│   ├── chiffon-updater-1.21.1-neoforge-0.3.5-rc.2.jar        ← MC 1.21.1 NeoForge (Java 21)
│   ├── chiffon-updater-1.21.1-fabric-0.3.5-rc.2.jar          ← MC 1.21.1 Fabric 路线 A 纯 Mixin (Java 21)
│   ├── chiffon-updater-26.1.2-neoforge-0.3.5-rc.2.jar        ← MC 26.1.2 NeoForge (Java 25)
│   ├── chiffon-updater-26.1.2-fabric-0.3.5-rc.2.jar          ← MC 26.1.2 Fabric 路线 A 纯 Mixin (Java 25)
│   ├── chiffon-updater-26.3-neoforge-0.3.5-rc.2.jar          ← MC 26.3 NeoForge (Java 25)
│   ├── chiffon-updater-26.3-fabric-0.3.5-rc.2.jar            ← MC 26.3 Fabric 路线 A 纯 Mixin (Java 25)
│   ├── player-guide.md                                       ← 玩家使用与排障指南
│   └── chiffon-updater.example.json                          ← config/chiffon-updater.json 配置模板
└── admin/                                                    ← 服主自留（严禁放进玩家整合包）
    ├── chiffon-server.jar                                    ← 独立服务端与可视化工作台 JAR（支持 standalone / --config / init）
    ├── chiffon-updater-tools.jar                             ← 服主离线 CLI + export-mrpack + 服务端同步 + 握手服务合一 JAR
    ├── server-admin-guide.md                                 ← 服主双路径上手与生产运维指南
    └── chiffon-updater-server.example.json                   ← 生产模式服务端配置模板
```

## 产物说明（请勿混用）

直接查看各子模块 `build/libs/` 时，请注意区分：

| 交付对象 | 文件路径 | 说明 |
|---|---|---|
| **发给玩家（6 目标矩阵）** | `mod/versions/<target>/build/libs/chiffon-updater-<mc>-<loader>-0.3.5-rc.2.jar` | 客户端 NeoForge / Fabric Mod JAR（零 Fabric API / 零外部前置依赖），已自动内嵌 `:core`、`:client-common` 与 `META-INF/chiffon/chiffon-helper.jar`，**不含**任何 CLI、服务端或工作台代码。 |
| **服主自留（服务端与可视化工作台）** | `server/build/libs/chiffon-server.jar` | 独立可执行服务端与可视化工作台 JAR（仅含 `:server` + `:core`、**零 `:cli`/MC 依赖**），提供 `standalone`（单机一键启动）、`--config`（生产运行）与 `init`（生成生产 `Caddyfile` + `docker-compose.yml`）。 |
| **服主自留（离线 CLI 工具）** | `cli/build/libs/chiffon-updater-tools.jar` | 独立可执行的服主 CLI 与握手服务合一 JAR（`java -jar` 直接运行，零 MC/NeoForge 依赖），提供 `keygen / build / sign / export-bootstrap / export-mrpack / verify / verify-launcher / status-probe / sync-server / prune / push / serve` **十二个子命令**。 |
| **跨仓共享纯 Java 核心库** | Maven 坐标 `dev.chiffonupdater:chiffon-core:0.3.5-rc.2` | 通过 `:core:publishToMavenLocal` 或远端 Maven 发布，Java 21 零外部运行时依赖，供未来独立 `Chiffon Launcher` 仓库零漂移消费。 |
| 内部子模块（**无需单独分发**） | `helper/build/libs/chiffon-helper.jar`<br>`core/build/libs/core-0.3.5-rc.2.jar`<br>`client-common/build/libs/client-common-0.3.5-rc.2.jar`<br>`server/build/libs/server-0.3.5-rc.2.jar`<br>`cli/build/libs/cli-0.3.5-rc.2.jar` | 构建中间库或已打包进上述主产物中的组件，**不可**替代 `chiffon-server.jar` 或 `chiffon-updater-tools.jar`。 |

## 构建后自检（可选）

```bash
# 校验 CLI 工具可用性（专业离线签名、L0 验签、SLP 诊断与服务端同步用）
java -jar cli/build/libs/chiffon-updater-tools.jar --help

# 将共享纯 Java 基座发布至本地 Maven 仓库供独立项目消费
./gradlew :core:publishToMavenLocal
```
