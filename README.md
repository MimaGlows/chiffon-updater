# Chiffon Updater

一个游戏内运行的 Minecraft 整合包自动更新器
以及一个可视化分发工作台。
主要目的是解决服主分发定制化整合包的更新难题

目前仅 Minecraft 1.21.1 NeoForge 通过了实际运行测试；Fabric 支持及其他主要版本仍在开发中，尚未完成实测，暂不保证可用。

## 特性

- **直观启动**：WebUI 工作台，填好数据、一键发布，服主仅需把已约定游戏版本并包含配置好的 Chiffon Updater 的 `.mrpack` 引导包或 `chiffon://` 链接发给玩家，Chiffon Updater 会自行处理下载所有服主指定的文件。
- **玩家接入方式**：玩家既可下载服主做好的超轻量整合包并导入启动器，也可自行准备游戏本体和模组加载器，再将 Chiffon Updater 放入 `mods/`。
- **安全优先**：更新前自动备份旧模组，提供完善鉴权。

## 限制

- **服主操作略繁琐**：目前服主操作仍然不够直观，在未来版本优化
- **较面向结果编程**：目前Chiffon Updater对于一些加载顺序有明确要求的模组和组件支持力度不佳。
- **支持平台有限**：目前Chiffon Updater支持的平台较为有限，且只支持较新的整合包，未来会尝试适配更新的版本和其他模组加载器。



## 快速开始

**Java 环境要求**：服务端 / 可视化工作台 / CLI 及 Minecraft `1.21.1` 客户端需 **Java 21+**；Minecraft `26.1.2` / `26.3` 客户端 Mod 需 **Java 25**。最新发布包见 [GitHub Releases](https://github.com/MimaGlows/chiffon-updater/releases)；从源码构建：

```bash
# 需要 JDK 25 运行 Gradle，JDK 21 Toolchain
./gradlew testPureJava dist

# 启动单机工作台（首次会在 ./chiffon-standalone 下创建隔离的 data/ 与 pack/）
java -jar server/build/libs/chiffon-server.jar standalone --open-browser
```

> **预发版提示（`v0.3.5-rc.2`）**：当前尚未上架 Modrinth（仍为占位 `project_id`），工作台与 CLI 默认的 `modrinth_official` `.mrpack` 导出会主动阻断而不会静默降级；本地预发测试请显式启用 `local_override`（工作台勾选「本地测试 / 离线降级」）或 CLI 参数 `--allow-local-updater-jar`。

构建产物、CLI 子命令与 Maven 坐标见[构建与交付](docs/build-and-delivery.md)。

## 文档

| 对象 | 文档 |
|---|---|
| 服主 / 整合包维护者 | [服主接入指南](docs/server-admin-guide.md) — 单机内网穿透与 VPS 生产部署 |
| 玩家 | [玩家使用与排障指南](docs/player-guide.md) — 导入、信任确认、备份与常见问题 |
| 开发者 | [构建与交付](docs/build-and-delivery.md) · [协议规范](docs/protocol/README.md) · [路线图](docs/roadmap.md) |
| 配置模板 | [客户端](docs/chiffon-updater.example.json) · [服务端](docs/chiffon-updater-server.example.json) |

## 联络与参与

欢迎在 [GitHub Issues](https://github.com/MimaGlows/chiffon-updater/issues) 提出问题，也欢迎直接提交 [Pull Request](https://github.com/MimaGlows/chiffon-updater/pulls)。其他事宜可通过邮箱 [info@mimaglows.com](mailto:info@mimaglows.com) 与我联系。

目前没有计划开设 Discord 服务器、QQ 群等社交渠道。

欢迎各路大佬参与项目的维护和建设。

## 开源协议与品牌

Copyright (c) 2026 MimaGlows

本项目以 **AGPL-3.0** 开源，附加声明见 [`NOTICE`](NOTICE)。对外提供网络服务（包括修改版 `chiffon-server`）须遵守 AGPL-3.0 的源码公开义务；未经原作者明确书面授权，不得用于闭源商业分发或闭源商业网络服务（SaaS）。完整协议见 [`LICENSE`](LICENSE)。

`Chiffon Updater`、`Chiffon Launcher` 名称归 MimaGlows 所有；Fork 或修改版须使用独立名称，并在显著位置保留署名 `Based on Chiffon Updater by MimaGlows`。第三方与格式兼容说明见 [`THIRD-PARTY-NOTICES.md`](THIRD-PARTY-NOTICES.md)，安全漏洞请按 [`SECURITY.md`](SECURITY.md) 私密上报。

## 免责声明

> **NOT AN OFFICIAL MINECRAFT PRODUCT. NOT APPROVED BY OR ASSOCIATED WITH MOJANG OR MICROSOFT.**
>
> 本项目为独立开源的 Minecraft 社区工具，与 Mojang 、Microsoft 及其对应国家或地区代理商无任何隶属或关联关系。
