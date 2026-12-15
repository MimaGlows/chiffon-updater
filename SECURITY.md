# Security Policy / 安全策略

## 支持的版本（Supported Versions）

当前仅对以下版本提供安全维护与漏洞修复：

| 版本分支 | 目标平台 | 安全维护状态 |
|---|---|---|
| `v0.3.x` (`v0.3.0`) | 纯 Java 21 共享基座 / 全时代工作台 + NeoForge `1.21.1` 客户端 | ✅ 积极维护 |
| `v0.2.x` (`v0.2.2`) | Minecraft `1.21.1` + NeoForge `21.1.0+` / Java `21` | ⚠️ 仅向下兼容清单与安全修复 |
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
