# Chiffon Updater · 服主接入指南

> 目标：在不修改任何 Mod 代码的前提下，通过单机可视化工作台（路径 A）或离线签名 CLI + VPS（路径 B），完成整合包的签名构建、托管发布与公网校验。

---

## 1. 环境与交付物准备

### 运行前提

* **Java 环境要求**：
  * 服务端 / 可视化工作台（`chiffon-server.jar`）、离线签名 CLI（`chiffon-updater-tools.jar`）及 Minecraft `1.21.1` 客户端需 **Java 21+**；
  * Minecraft `26.1.2` / `26.3` 客户端 Mod 需 **Java 25**。
* **路径 A（单机工作台）**：本地即可一键托管与发布，配合 HTTPS 反向代理或内网穿透即可对外提供访问。
* **路径 B（专业生产部署）**：使用 `packwiz` 维护整合包工作目录（包含 `pack.toml`、`index.toml` 及各资源/模组文件），并准备任意 **HTTPS 静态站点 / 对象存储 + CDN**（如腾讯云 COS、OSS、Cloudflare R2、Nginx 静态站等）。

### 产物区分（`v0.3.5` 6 目标矩阵）

* **放进玩家整合包 `mods/` 的文件**（全部零外部前置依赖，已内嵌 `core` 与 Windows 独立提交进程 `chiffon-helper.jar`，统一命名为 `chiffon-updater-<mc>-<loader>-<ver>.jar`）：
  * `1.21.1`（Java 21+）：`chiffon-updater-1.21.1-neoforge-0.3.5-rc.1.jar` / `chiffon-updater-1.21.1-fabric-0.3.5-rc.1.jar`
  * `26.1.2`（Java 25）：`chiffon-updater-26.1.2-neoforge-0.3.5-rc.1.jar` / `chiffon-updater-26.1.2-fabric-0.3.5-rc.1.jar`
  * `26.3`（Java 25）：`chiffon-updater-26.3-neoforge-0.3.5-rc.1.jar` / `chiffon-updater-26.3-fabric-0.3.5-rc.1.jar`
* **服主本机 / 服务端使用的工具**（**严禁**放进玩家整合包）：
  * `chiffon-server.jar`（独立可视化工作台 + HandshakeServer + SLP 状态代理）
  * `chiffon-updater-tools.jar`（离线签名 CLI + `export-mrpack` / `export-bootstrap` / `sync-server`）
* **严禁放入整合包或 Git 仓库的敏感文件**：任何 `*.priv` 私钥、`chiffon-updater-server.json`、`chiffon-server/` 目录（`build` 预检会自动拦截并中止构建）。

---

## 2. 路径 A：单机可视化工作台快速上手（推荐新手与内网穿透服主）

### 第 1 步：启动单机工作台

```bash
java -jar chiffon-server.jar standalone --open-browser
```

首次运行会在 `./chiffon-standalone/` 下自动初始化隔离的 `data/`（密钥与状态）和 `pack/`（发布静态目录），并自动打开浏览器登录工作台（首次登录口令打印在控制台）。

### 第 2 步：配置目标环境与整合包文件

在工作台中选择目标 Minecraft 版本、加载器（NeoForge / Fabric）、推荐 Java 主版本，并上传模组、配置或可选内容包。

### 第 3 步：一键构建并签名发布

填写对外访问的 HTTPS 根地址（或本地调试回环地址）、版本号与更新公告，点击构建与发布，工作台会自动生成内容寻址清单、`release.json` 及 `.sig` 签名。

### 第 4 步：导出玩家 `.mrpack` 引导包

在工作台「导出引导包」页面点击导出 `.mrpack`，将其发给玩家直接拖入启动器导入即可。

> **预发占位 ID（`rc.1`）阶段提示**：默认 `modrinth_official` 模式依赖硬编码的官方 Modrinth `project_id`。在 `v0.3.5-rc.1` 尚未上架 Modrinth 期间，默认导出会主动返回 `409 project_id_not_configured`（**绝不会静默降级**）；如需本地预发测试，请在导出界面显式勾选**「本地测试 / 离线降级」**（`local_override`），并上传与目标 Minecraft 版本及加载器匹配的更新器 JAR（例如 `chiffon-updater-1.21.1-neoforge-0.3.5-rc.1.jar`）。

---

## 3. 路径 B：CLI 离线签名链与 VPS 生产部署（五步走）

以下命令均以 `chiffon-updater-tools.jar` 为例，在 Windows PowerShell 或 Linux/macOS Shell 中均可执行。

### 第 1 步：生成离线发布密钥（Key A）

将私钥保存在 **Git 仓库之外** 的安全目录（`keygen` 会自动检测并拒绝写入任何 Git 仓库内部）：

```bash
java -jar chiffon-updater-tools.jar keygen \
  --key-id maintainer-2026-01 \
  --out-dir /path/outside/git/chiffon-keys
```

命令会输出：

* `maintainer-2026-01.priv`（离线私钥，请做离线双备份，严禁上传）
* `maintainer-2026-01.pub`（公钥文件）
* 可直接粘贴进 `config/chiffon-updater.json` 的 `trusted_keys` 条目与 16 位公钥指纹 `fingerprint_16`（建议在官方群/发版页公示，供玩家核验）

---

### 第 2 步：编写玩家侧配置 `config/chiffon-updater.json`

复制 [chiffon-updater.example.json](chiffon-updater.example.json) 到玩家整合包的 `config/chiffon-updater.json`，按需填写：

| 字段 | 必填 | 默认值 | 说明 |
|---|---|---|---|
| `config_version` | 是 | — | 固定填 `1` |
| `pack_name` | 是 | — | 整合包显示名称（1~128 字符，无控制字符） |
| `release_url` | 是 | — | 远端 `release.json` 的 **HTTPS** 地址（域名必须在 `allowed_hosts` 中） |
| `trusted_keys` | 是 | — | 非空数组，每项包含 `key_id` 与 Base64 Ed25519 `public_key`（支持多公钥平滑轮换） |
| `allowed_hosts` | 是 | — | 允许访问的域名白名单（**必须覆盖** `release_url`、`mirrors`、`.pw.toml` 外链如 `cdn.modrinth.com`，以及 FFmpeg 托管域名） |
| `mirrors` | 否 | `[]` | 备用 HTTPS 镜像根地址数组（同样须在 `allowed_hosts` 中） |
| `concurrency` | 否 | `4` | 并发下载数，范围 `1~8` |
| `optional_groups` | 否 | `false` | 是否启用主菜单「可选内容」入口（资源包/光影按需开关） |
| `theme.accent` | 否 | `#2E70D8` | 加载屏与按钮主色，格式 `#RRGGBB` |
| `restart_after_update` | 否 | `true` | 整合包侧的自动重启允许开关（上限）：与玩家本地 `config/chiffon-updater-user.json` 中的 `auto_restart_after_update`（默认 `false`）共同生效；设为 `true` 不会强制覆盖玩家本地默认关闭的偏好，设为 `false` 则可统一禁止自动重启（详见下方说明） |
| `channel` | 否 | `"stable"` | 发布通道（正则 `[a-z0-9._-]{1,32}`），必须与 `release.json` 一致 |
| `verify_url` / `verify_public_key` / `verify_required` | 否 | 关闭 | 第二信任锚握手配置（见第 5 节）。**注意：`verify_url` 与 `verify_public_key` 必须成对填写或同时省略，且 `verify_public_key`（Key B）严禁与 `trusted_keys` 中任意 Key A 相同。** |

> 可选自定义背景图：在整合包中放置 `config/chiffon-updater/background.png` 即可随包自动生效，无需改动 Mod。

> **自动重启双层开关与 F-06 凭证保护说明**：
> * `restart_after_update`（默认 `true`）仅是**整合包侧的允许开关（上限）**，需与玩家本地 `config/chiffon-updater-user.json` 中的 `auto_restart_after_update`（对应游戏内「设置 → 更新后自动重启」，默认 `false`）**同时开启**才会尝试自动重启；服主设为 `true` 不会强制覆盖玩家本地默认关闭的偏好，设为 `false` 则可统一禁止自动重启。
> * **F-06 会话凭证保护**：当玩家通过主流启动器（Prism Launcher / HMCL / PCL2 等）启动游戏并传入 `--accessToken`、`--uuid`、`--xuid` 或 `--clientId` 等会话凭证参数时（**正版 Microsoft 登录与离线/占位账号通常均会传入**），为避免令牌落盘并防止脱离原启动器进程追踪，即使上述两层开关均已开启，Windows 端仍会强制跳过自动重启并走**「后台提交并安全退出」**流程（仅当启动命令行不含上述会话凭证参数时才会尝试自动重启），由玩家在原启动器重新点击启动。服主在编写给玩家的更新说明时，也应以此「提交并退出」行为为准。

---

### 第 3 步：构建内容寻址发布目录与 `release.json`

```bash
java -jar chiffon-updater-tools.jar build \
  --pack-dir /path/to/your-packwiz-dir \
  --out-dir /path/to/release-output \
  --base-url https://cdn.example.com/pack \
  --key-id maintainer-2026-01 \
  --version 1.0.0 \
  --channel stable \
  --title-zh "1.0.0 发布公告" \
  --body-zh "## 更新内容\n- 首次发布整合包"
```

常用附加选项：

* `--rehash`：若 `index.toml` 中本地哈希过期，自动重算而不中止构建
* `--announcement <file.json>`：从 JSON 文件读取多语言公告（结构：`{"title":{"zh_cn":"...","en_us":"..."},"body":{"zh_cn":"...","en_us":"..."}}`）
* `--body-zh-file <md>` / `--body-en-file <md>`：从 UTF-8 Markdown 文件读取公告正文（支持纯文本 Markdown 子集，图片外链将被客户端安全忽略）
* `--optional-groups <file.json>`：声明可选内容组 JSON 数组，每项字段：`id`、`label`、`path_prefixes`、`requires`、`conflicts`
* `--ffmpeg <file.json>`：声明跨平台 FFmpeg 清单（`win32-x64` / `darwin-arm64` / `darwin-x64` / `linux-x64` 等，包含 `version`、`url`、`archive_sha256`、`binary_path_in_archive`、`binary_sha256`）
* `--max-file-bytes <bytes>`：收紧单文件流式下载字节上限
* `--assumed-instance-root <dir>`：用于预检 Windows 下实例绝对路径长度（≤220 字符）

`build` 会自动执行静态预检，以下情况将**中止构建**：

* 存在敏感文件（`chiffon-updater-server.json`、`chiffon-server/`、`*.priv`）
* 存在大小写重名路径、过长路径（相对 >160 / 总长 >220）、Windows 保留名、非法字符、符号链接或禁止的可执行文件

---

### 第 4 步：使用 Key A 对 `release.json` 原始字节签名

```bash
java -jar chiffon-updater-tools.jar sign \
  --release /path/to/release-output/release.json \
  --private-key /path/outside/git/chiffon-keys/maintainer-2026-01.priv
```

默认在同目录生成 `release.json.sig`（可用 `--out <path>` 自定义输出路径）。

> **重要警告（原始字节签名）**：签名覆盖 `release.json` 的**逐字节原始内容**。签名完成后，**严禁**使用编辑器、脚本、CDN 压缩或格式化工具重排 JSON 或修改换行符，否则客户端验签必定失败。

---

### 第 5 步：上传托管并执行端到端回读校验

1. 使用你的对象存储/静态站上传工具（如 `coscmd`、`rclone`、`aws s3 sync`、`rsync` 等），将 `/path/to/release-output/` 下的全部文件上传到 `https://cdn.example.com/pack/`。
   * **CDN 缓存建议**：内容寻址文件与 `index-<hash8>.toml` 可长期缓存；`release.json`、`release.json.sig`、`pack.toml` 建议设置短缓存或不缓存（`Cache-Control: no-cache`）。
2. 使用与客户端完全一致的签名链逻辑执行回读校验：

```bash
java -jar chiffon-updater-tools.jar verify \
  --release-url https://cdn.example.com/pack/release.json \
  --config /path/to/player-pack/config/chiffon-updater.json
```

或直接显式指定公钥（也支持本地测试用 `http://127.0.0.1:<port>/...`）：

```bash
java -jar chiffon-updater-tools.jar verify \
  --release-url https://cdn.example.com/pack/release.json \
  --key-id maintainer-2026-01 \
  --public-key /path/outside/git/chiffon-keys/maintainer-2026-01.pub \
  --allowed-host cdn.modrinth.com
```

看到 `Verification PASSED` 即表示签名链、`pack.toml`、`index-*.toml` 及所有文件哈希全部验证通过，可以向玩家分发 `.mrpack` 引导包或包含对应目标 `mods/chiffon-updater-<mc>-<loader>-<ver>.jar` 与 `config/chiffon-updater.json` 的整合包。

### 导出玩家引导包（`export-mrpack` / `export-bootstrap`）

* **`export-mrpack`**：与单机工作台共享同一 `:core` 装配器，默认强制采用 `modrinth_official` 模式。在 `v0.3.5-rc.1` 预发阶段进行本地测试时，须显式传入 `--allow-local-updater-jar` 并指定与目标匹配的本地更新器 JAR。
* **`export-bootstrap`**：用于生成 `/.well-known/chiffon.json`（及 `.sig`）与 `chiffon://` 入口链接。若 `export-bootstrap --config` 复用单机工作台生成的本地回环 HTTP 配置（如 `http://127.0.0.1:<port>/...`），**必须显式传入 `--allow-loopback-http`**；公网地址仍强制要求 HTTPS。

---

## 4. 日常发版流程

整合包后续更新**无需更换 Mod JAR**：

1. 在 `packwiz`（或单机工作台）中增删/更新模组与配置，并递增版本号（**版本号必须严格单调递增**，客户端会拦截降级或回放旧版）。
2. 执行 `build` → `sign` → 上传发布目录 → `verify`。
3. 若启用了握手服务（见下节），再执行 `push` 将新版本同步给握手服务。

---

## 5. 进阶（可选）：部署第二信任锚握手服务与 CDN 防盗链

如果你希望在“Key A 泄露防线”“不发版热更紧急公告”或“下载口令 + CDN 短期防盗链鉴权”上再加一层保护，可启用内置的 `HandshakeServer`。

### 5.1 启动握手服务（`serve`）

复制 [chiffon-updater-server.example.json](chiffon-updater-server.example.json) 为服务器上的 `chiffon-updater-server.json`（**切勿放进整合包或 Git**），填入你的 Key A 公钥并启动：

```bash
java -jar chiffon-server.jar serve --config /etc/chiffon/chiffon-updater-server.json
```

（也可使用 `java -jar chiffon-updater-tools.jar serve --config /etc/chiffon/chiffon-updater-server.json`。）

* 默认仅绑定 `127.0.0.1:8080`，**生产环境请使用 Nginx / Caddy 配置 HTTPS 反向代理**（转发 `/pack/handshake`、`/pack/auth` 及管理接口 `/api/*`）。
* **首次启动**时会在 `data_dir` 中自动生成 **Key B** 密钥对与一次性 **admin token**，并在控制台打印：
  * 将 **Key B 公钥**填入客户端 `config/chiffon-updater.json` 的 `verify_public_key`，并配置 `verify_url`（如 `https://mc.example.com/pack/handshake`）与 `verify_required`（`true` 表示握手失败即拦截，`false` 表示仅告警放行）。
  * 妥善保存控制台输出的一次性 **admin token**（服务端仅落盘加盐哈希，不会明文再次打印）。

### 5.2 推送版本、热更新公告与下载口令（`push`）

推荐使用环境变量传递敏感凭据（例如 `export CHIFFON_ADMIN_TOKEN=...`）：

1. **推送已签名的 `release.json` + `.sig`**：

```bash
java -jar chiffon-updater-tools.jar push \
  --url https://mc.example.com \
  --release /path/to/release-output/release.json \
  --admin-token-env CHIFFON_ADMIN_TOKEN
```

2. **热更新紧急公告（无需重新发版）**：

```bash
java -jar chiffon-updater-tools.jar push \
  --url https://mc.example.com \
  --mode notice \
  --notice-id maint-2026-1201 \
  --notice-title-zh "临时维护公告" \
  --notice-body-zh "今晚 23:00 维护 15 分钟。" \
  --key /path/outside/git/chiffon-keys/maintainer-2026-01.priv \
  --key-id maintainer-2026-01 \
  --admin-token-env CHIFFON_ADMIN_TOKEN
```

（清除公告：将公告参数替换为 `--clear-notice`）

3. **开启/修改下载口令鉴权**：

```bash
java -jar chiffon-updater-tools.jar push \
  --url https://mc.example.com \
  --mode auth-config \
  --auth-required true \
  --auth-passcode-env CHIFFON_DOWNLOAD_PASSCODE \
  --auth-hint-zh "请在官方群公告查看本月下载口令" \
  --key /path/outside/git/chiffon-keys/maintainer-2026-01.priv \
  --key-id maintainer-2026-01 \
  --admin-token-env CHIFFON_ADMIN_TOKEN
```

4. **无常驻进程替代方案（导出静态 `handshake.json`）**：

```bash
java -jar chiffon-updater-tools.jar push \
  --export-static /path/to/handshake.json \
  --release /path/to/release-output/release.json \
  --key-b /path/outside/git/chiffon-keys/key-b.priv
```

将导出的 `handshake.json` 上传到与主 CDN 隔离的另一 HTTPS 域名即可。

### 5.3 可插拔 CDN 防盗链签名器

在 `chiffon-updater-server.json` 的 `cdn_signer`（或 `serve` / `verify` 的 `--cdn-signer` 参数）中支持 5 种厂商中立策略：`none`、`generic-hmac`、`url-type-a`、`url-type-d`、`header-token`。签名密钥请通过 `secret_env` 指定环境变量，避免明文写死在配置文件中。

---

## 6. 安全与密钥轮换建议

* **密钥轮换**：生成新 Key A（如 `maintainer-2027-01`）后，先在一个过渡版本中将新旧两把公钥同时写入客户端 `trusted_keys` 并推送给玩家；待玩家升级完成后，再用新 Key A 签名后续版本并逐步移除旧公钥。
* **验证命令行退出码**：`verify` 成功返回 `0`；参数错误返回非 `0`，可直接接入 CI/CD 发布流水线。
