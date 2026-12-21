# Chiffon 套件使用文档

感谢您使用 **Chiffon 套件**。这个套件由两部分组成：**Chiffon Server** 为您提供可视化工作台与分发服务，用于整理预发布的模组、配置和其他可选文件并发布；**Chiffon Updater** 则是游戏内运行的同步工具，在玩家启动游戏时自动校验签名并增量同步变更。

> **当前版本说明（`v0.3.5-rc.1`）**：目前仅 Minecraft `1.21.1` NeoForge 已通过完整实机验证；`1.21.1` Fabric 及 `26.1.2` / `26.3`（NeoForge / Fabric）仍在验证中。在 **Chiffon Updater 本体**通过 Modrinth 审核前（您的整合包本身无需上架 Modrinth），默认官方在线引用导出暂未解锁；您可勾选工作台的「本地测试模式」，直接上传从 GitHub Releases 自行下载的 `chiffon-updater-*.jar` 加入引导包正常导出使用。

---

## 从这里开始

- **[快速上手：从启动 Chiffon Server 到生产级分发](getting-started/quickstart.md)** — 按「加载 Chiffon Server → 配置包体 → 发布包体 → 配置自有服务器、域名与 CDN」4 个阶段推进，按实际需求操作到对应阶段即可。

---

## Chiffon 套件结构一览

```mermaid
flowchart LR
    subgraph Suite["Chiffon 套件（当前可用）"]
        Server["Chiffon Server<br/>WebUI 工作台 + 分发与握手服务"]
        Updater["Chiffon Updater<br/>游戏内验签与增量同步 Mod"]
    end
    Launchers["现有第三方启动器<br/>PCL / HMCL / Prism 导入 .mrpack"]
    Future["远期规划：Chiffon Launcher<br/>构思阶段 · 共享技术基座"]

    Server -- "发布清单与增量文件" --> Updater
    Launchers -- "加载整合包并启动" --> Updater
    Server -. "远期对接" .-> Future
```

---

## 文档目录

- **上手与专题指南**
  - [快速上手](getting-started/quickstart.md)
  - [导入整合包](guides/importing-packs.md)
  - [管理模组、可选包与配置文件](guides/managing-content.md)
  - [内网穿透、局域网地址与连通测试](guides/networking-and-addresses.md)
  - [域名与 CDN 通用配置指南](guides/cdn-and-domain.md)
  - [发布新版本、更新日志、离线签名与回滚](guides/publishing-and-rollback.md)
  - [外观、加载屏背景与服务器条款](guides/appearance-and-branding.md)
- **经验与参考手册**
  - [最佳实践汇总](best-practices/index.md)
  - [常见问题总表（FAQ）](faq/index.md)
  - [安全模型与信任机制](reference/security-and-trust.md)
  - [命令行工具与离线签名参考](reference/cli-tools.md)
  - [排错手册](reference/troubleshooting.md)
  - [演进路线图](roadmap.md)

---

## 远期规划：Chiffon Launcher

> **注意：** `Chiffon Launcher` 处于构思阶段，无独立仓库，也无实际可运行文件。

`Chiffon Launcher` 是一款专为服务器和多人游戏玩家而生的启动器，与 **Chiffon 套件**共享技术基座。详情见 [演进路线图](roadmap.md)。

<!-- TODO: 待 Chiffon Launcher 可用后补入 docs/assets/launcher/launcher-01-stage.png（服务器主舞台截图），切勿由自动脚本覆盖 docs/assets/launcher/ -->
> **截图占位（`launcher-capture`）：** `launcher/launcher-01-stage.png`（已登记于 `docs/assets/manifest.json`，待后续实机补入）。

---

## 仓库内开发文档（单独列出，面向开发者）

以下文件为仓库原有的开发与协议资料，独立于上方用户使用文档：

- [构建与交付](build-and-delivery.md) · [协议规范](protocol/README.md) · 配置模板（[客户端](chiffon-updater.example.json) / [服务端](chiffon-updater-server.example.json)）
