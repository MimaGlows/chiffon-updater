# Chiffon 套件演进路线图

本文档记录 **Chiffon 套件**（`Chiffon Server` 与 `Chiffon Updater`）的协议安全边界与版本演进脉络。

---

## 1. 协议分层与核心安全边界

完整字节级协议规范、JSON Schema v1 与 RFC 8032 Ed25519 黄金测试向量见 [协议规范](protocol/README.md)。

| 分层 | 协议实体 | 签名锚点 | 核心职责 | 安全边界 |
| :--- | :--- | :--- | :--- | :--- |
| **Bootstrap** | `/.well-known/chiffon.json` (+ `.sig`) | **Key A**（离线/受保护发布密钥） | `chiffon://` 与 `chiffon-http://` 入口发现 | `schema_version` 冻结为 `1`，向下兼容 `0.1.x`/`0.2.x` 客户端 |
| **L1 控制面** | `/pack/handshake` | **Key B**（在线握手密钥，严禁与 Key A 相同） | 线上版本权威指针、`release_sha256`、紧急公告、口令策略与维护模式 | 唯一在线更新裁决源，短 TTL + Nonce 防重放 |
| **L0 / L2（实验性预留）** | `chiffon-launcher.json` / `/api/v1/status` | Key A（L0） / 无签名（L2） | 服务器展示信息与 SLP 在线状态查询 | 当前工作台界面尚未开放；L2 永不参与版本或更新决策 |

### 核心安全不变量
1. **「被唤醒 ≠ 被信任」**：导入 `.mrpack` 或点击 `chiffon://` 仅锚定验签公钥，首次接入新源或 Key A 指纹变更时，客户端在下载首文件前强制展示「Chiffon 安全确认」屏，任何服务端配置无权跳过。
2. **「零第三方运行时依赖」**：`:core`、`:server`、`:cli`、`:helper` 均维持 100% 纯 Java 21 标准库实现，WebUI 为 100% 离线原生资源且禁止 `unsafe-inline` / `innerHTML`。
3. **「Key A 生产零上云」**：专业生产模式下服务端严禁接触 Key A 私钥，所有发布清单均在维护者本机离线签名。

---

## 2. 版本演进脉络

```mermaid
flowchart LR
    S1["阶段一：v0.3.0 – v0.3.1（已完成）<br/>共享纯 Java 21 基座 · 分片打包<br/>首次信任模型 · 协议规范冻结"] --> S2["阶段二：v0.3.5-rc.2（当前预发验收）<br/>6 目标 NeoForge/Fabric 矩阵<br/>工作台 5 步向导 · Modrinth 官方引用 .mrpack"]
    S2 --> S3["阶段三：v0.3.5 正式版（待 Modrinth 过审）<br/>锁定 Chiffon Updater 官方 ID<br/>解锁默认官方引导包一键导出"]
    S3 --> S4["远期规划（构思阶段）<br/>Chiffon Launcher"]
```

### `v0.3.0` – `v0.3.1`（已完成 — 共享基座与协议冻结）
- 纯 Java 21 基座去版本/加载器绑定、通用分片压缩包与首次信任裁决模型。
- 冻结 Bootstrap 与 `L0 / L1 / L2` 协议契约、黄金测试向量，并支持 `:core` 独立发布。
- 落地客户端「首次使用强制信任确认屏」与托管态静默旁路机制。

### `v0.3.5`（当前预发候选版 `v0.3.5-rc.2`）
- 抽离纯 Java 21 `:client-common` 与统一画板；交付 **`1.21.1` / `26.1.2` / `26.3` × NeoForge & Fabric** 共 6 份零外部前置客户端 Mod JAR（目前 `1.21.1` NeoForge 已完成完整实机验证，其余目标持续验证中）。
- 重构工作台 5 项一级导航、5 步配置向导、地址可达性探测与标准整合包导入。
- `.mrpack` 引导包装配器下沉至 `:core`，默认引用 Modrinth 官方源并强化防镜像投毒校验；CI 集成 Artifact Attestations 与 CodeQL。待 **Chiffon Updater 本体** 过审并锁定正式 `MODRINTH_PROJECT_ID` 后发布 `v0.3.5` 正式版。

---

## 3. 远期规划：Chiffon Launcher

> **注意：** `Chiffon Launcher` 处于构思阶段，无独立仓库，也无实际可运行文件。

`Chiffon Launcher` 是一款专为服务器和多人游戏玩家而生的启动器，与 **Chiffon 套件**共享技术基座。
