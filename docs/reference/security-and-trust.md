# 安全模型与信任机制

本文档面向希望深入了解 Chiffon Updater 安全边界、密码学签名链、信任原则与凭证保护机制的服主、开发者与审计者。日常操作请先阅读对应身份的快速上手指南。

---

## 一、核心安全设计原则

Chiffon Updater 的所有协议与实现均围绕以下四条不可退让的不变量构建：

1. **「被唤醒 ≠ 被信任」**：导入 `.mrpack` 引导包或点击 `chiffon://` 链接仅用于发现更新源地址与锚定验签公钥，绝不自动授予写入模组的权限。首次接入新源或 Key A 指纹变更时，客户端在验签通过后、下载第一个文件前，**强制展示「Chiffon 安全确认」屏**（展示更新源地址、16 位 Key A 短指纹及本次所有自托管 `.jar` 列表），且服务端下发的任何配置均无权跳过该确认。
2. **「零第三方运行时依赖」**：`:core`、`:server`、`:cli`、`:helper` 均使用纯 Java 21 标准库实现（零外部 JAR 依赖）；管理工作台 WebUI 100% 为离线原生资源，启用严格 CSP，禁止 `unsafe-inline` 与 `innerHTML`，将供应链攻击面降至最低。
3. **「零遥测、零账号采集」**：客户端与服务端均不向作者或第三方上报任何遥测数据、统计指标、玩家 Minecraft 账号令牌、UUID 或存档内容。
4. **「生产模式 Key A 零上云」**：在 `production` 模式下，服务端代码在启动与运行期主动拦截任何 Key A 私钥挂载，确保发布签名私钥只留在维护者受控的离线电脑上。

---

## 二、Ed25519 双密钥隔离模型（Key A 与 Key B）

Chiffon 使用两套物理与职责彻底分离的 **RFC 8032 Ed25519** 密钥对（详见字节级规范 [docs/protocol/README.md](../protocol/README.md)）：

| 密钥 | 定位与存放位置 | 负责签名的对象 | 泄露后的影响边界 |
| :--- | :--- | :--- | :--- |
| **Key A**（发布签名密钥） | **专业模式**：仅离线保存在维护者本机（严禁入 Git、严禁上服务器）。<br>**单机模式**：经发版保护密码加密后存于本机 `data/key-a.enc.json`，仅在内存中解锁。 | `release.json`（原始字节 → `.sig`）<br>`/.well-known/chiffon.json`（原始字节 → `.sig`）<br>实验性 L0 `chiffon-launcher.json`（原始字节 → `.sig`） | 掌握整合包内容的最高发布权。生产模式下因离线保存，云服务器失陷不会危及 Key A。 |
| **Key B**（在线握手密钥） | 自动持久化在 `chiffon-server` 数据目录（`data/key-b.priv`），单副本受限权限保护。 | 实时 `/pack/handshake` 响应（含版本权威指针、`release_sha256`、随机 Nonce、短 TTL、维护模式与紧急公告）。 | 严禁与 Key A 相同。即使服务器被攻破导致 Key B 泄露，攻击者也**无法伪造**被 Key A 签名的整合包内容；维护者可通过 `--rotate-key-b` 轮换。 |

![单机模式向导第 4 步：发版保护密码加密保护本机 Key A](../assets/webui-wizard-04-security-standalone.png)

![专业模式向导第 4 步：私钥严格离线，服务器不保存密码](../assets/webui-wizard-04-security-pro.png)

---

## 三、完整验签链与原子更新流水线

1. **原始字节验签**：CLI `sign` 与单机工作台始终对 `release.json`、`chiffon.json` 的**未改写原始字节**计算 Ed25519 签名（绝不在签名前重排 JSON），客户端同样对收到的原始 HTTP 响应字节进行验签。
2. **级联哈希校验**：`release.json` 中锚定了 `pack.toml`、`index.toml`、分片压缩包（`bundles/`）与全部文件的密码学哈希；客户端先验签名，再逐级校验清单哈希与每个下载文件的 SHA-256 哈希，任一字节不匹配即立即中止。
3. **暂存与原子接力**：所有新文件先下载至独立暂存目录完成全量校验，再由外部安全接力器（`:helper`）在游戏退出后备份旧文件并原子替换到位。整个过程受路径安全策略约束：
   - 拦截路径穿越（`..`）、绝对路径、Windows 保留设备名、POSIX 符号链接与 Zip Slip；
   - 通用 `index.toml` **永久禁止写入 `saves/`**；可选单人存档包走独立安全通道，强校验 `level.dat` 且重名自动另存，绝不覆写玩家现有存档。

---

## 四、工作台与服务端凭证保护

- **管理工作台仅限本机回环**：`standalone` 模式强制要求 `admin_bind_host` 必须为回环地址（`127.0.0.1` / `::1` / `localhost`），拒绝绑定到 `0.0.0.0`。
- **加盐口令哈希与会话保护**：首次启动打印的一次性 `admin_token` 仅以加盐哈希持久化于 `admin-token.json`；工作台会话启用 `HttpOnly` Cookie、`SameSite=Strict` 与自定义 CSRF 请求头校验（`X-Chiffon-Admin` / `X-Chiffon-Csrf`）。
- **单机 HTTP 明文模式禁用下载口令**：当单机模式对外地址为未加密 `http://` 时，服务端与工作台自动禁止启用 `/pack/auth` 下载口令，防止口令在公网明文传输；仅在 HTTPS 生产域名下允许开启下载口令门禁。
- **防爆破限流与真实 IP 解析**：握手与鉴权接口内置单 IP 速率限制与错误口令自动锁定机制；在反向代理后部署时需显式配置 `trust_proxy_headers` 与 `trusted_proxy_cidrs`，防止伪造 `X-Forwarded-For` 绕过限流。
- **敏感路径不可取消忽略红线**：工作台内置 6 项永久锁定的敏感路径保护规则（如密钥、服务端配置、凭证文件），防止服主误操作把隐私或服务器凭据打包分发给玩家。

---

## 五、`.mrpack` 官方引用防投毒模型

工作台导出 `.mrpack` 与 CLI `export-mrpack` 共享同一装配内核，默认强制采用 **`modrinth_official` 模式**：

1. **硬编码官方锚点**：`MODRINTH_PROJECT_ID` 硬编码于核心源码中，不接受任何配置文件、环境变量或命令行参数覆盖，防止通过伪造项目 ID 替换更新器本体。
2. **防镜像投毒校验**：即使通过公共镜像拉取版本元数据，写入 `modrinth.index.json` 前也强制校验合法 128 位 `SHA-512` 与 40 位 `SHA-1` 哈希，并将下载地址锁定为规范 `https://cdn.modrinth.com/data/<MODRINTH_PROJECT_ID>/versions/<versionId>/...`；默认模式下 `overrides/mods/` 严禁混入本地 `chiffon-updater*.jar`。
3. **显式降级边界（`local_override` / `--allow-local-updater-jar`）**：仅用于离线测试或上架前预发自测，必须由操作者显式勾选/传参开启，系统绝不静默降级。

---

## 六、协议分层边界与构建来源验证

- **实验性分层说明**：完整协议分为 `Bootstrap`（Key A 签名）、`L0` 展示层（Key A 签名，实验性）、`L1` 控制面（Key B 签名，唯一在线更新裁决源）与 `L2` 状态层（无签名，显式标记 `advisory_only: true`，永不参与版本决策，带静态目标白名单防 SSRF）。其中 `L0 / L2` 为未来独立启动器准备，当前工作台界面尚未开放。
- **验证官方发行产物**：官方 GitHub Release 产物均附带 `SHA256SUMS.txt` 与基于 GitHub Actions OIDC / Sigstore 签发的 **GitHub Artifact Attestations**，完整核验命令与安全漏洞私密上报方式见仓库根目录 [SECURITY.md](../../SECURITY.md)。
