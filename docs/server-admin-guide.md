# Chiffon Updater · 服主接入与运维指南

> 目标：在不修改任何 Mod 代码的前提下，≤10 分钟完成双目标整合包的签名构建、托管发布、公网校验与服务端自动同步，并可按需启用第二信任锚握手服务与内嵌运维 WebUI。

---

## 1. 环境与交付物准备

### 运行前提
- **Java 21+**（用于运行 `chiffon-updater-tools.jar`）
- **packwiz** 维护的整合包工作目录（包含 `pack.toml`、`index.toml` 及各资源/模组文件）
- 任意 **HTTPS 静态站点 / 对象存储 + CDN**（如腾讯云 COS、OSS、Cloudflare R2、Nginx 静态站等）

### 产物区分与命令总览
- **放进玩家整合包 `mods/` 的文件**：`chiffon-updater-1.21.1-0.1.2.jar`（已内嵌 `core` 与 Windows 独立提交进程 `chiffon-helper.jar`）
- **服主本机 / 服务端使用的工具**：
  - `chiffon-updater-tools.jar`（**严禁**放进玩家整合包）
  - `chiffon-server.jar`（精简独立握手与运维服务端 JAR，零 `:cli`/MC 依赖，适合生产容器/VPS 独立部署）
- **可用子命令**（8 个）：`keygen` / `build` / `sign` / `export-bootstrap` / `verify` / `sync-server` / `push` / `serve`
- **严禁放入整合包或 Git 仓库的敏感文件**：任何 `*.priv` 私钥、`chiffon-updater-server.json`、`chiffon-server/` 目录（`build` 预检硬编码禁区会自动拦截并中止构建，无法被任何规则绕过；`keygen` / `sign` / `export-bootstrap` / `push` 亦会自动拦截位于 Git 仓库内的私钥）

---

## 2. 首次接入五步走（基础离线签名链）

以下命令均以 `chiffon-updater-tools.jar` 为例，在 Windows PowerShell 或 Linux/macOS Shell 中均可执行。

### 第 1 步：生成离线发布密钥（Key A）

将私钥保存在 **Git 仓库之外** 的安全目录（`keygen` 会自动检测并拒绝写入任何 Git 仓库内部）：

```bash
java -jar chiffon-updater-tools.jar keygen \
  --key-id maintainer-2026-01 \
  --out-dir /path/outside/git/chiffon-keys
```

命令会输出：
- `maintainer-2026-01.priv`（离线私钥，请做离线双备份，严禁上传）
- `maintainer-2026-01.pub`（公钥文件）
- 可直接粘贴进 `config/chiffon-updater.json` 的 `trusted_keys` 条目与 16 位公钥指纹 `fingerprint_16`（建议在官方群/发版页公示，供玩家核验）

---

### 第 2 步：编写玩家侧配置 `config/chiffon-updater.json`

复制 [chiffon-updater.example.json](chiffon-updater.example.json) 到玩家整合包的 `config/chiffon-updater.json`，按需填写（支持自动剥离 UTF-8 BOM）：

| 字段 | 必填 | 默认值 | 说明 |
|---|---|---|---|
| `config_version` | 是 | — | 固定填 `1` |
| `pack_name` | 是 | — | 整合包显示名称（1~128 字符，无控制字符） |
| `release_url` | 是 | — | 远端 `release.json` 的 **HTTPS** 地址（域名必须在 `allowed_hosts` 中） |
| `trusted_keys` | 是 | — | 非空数组，每项包含 `key_id` 与 Base64 Ed25519 `public_key`（支持多公钥平滑轮换） |
| `allowed_hosts` | 是 | — | 允许访问的域名白名单（**必须覆盖** `release_url`、`mirrors` 中所有镜像域名、`.pw.toml` 外链如 `cdn.modrinth.com`，以及 FFmpeg 托管域名） |
| `mirrors` | 否 | `[]` | 备用 HTTPS 镜像列表。**推荐使用对象数组格式** `[{"id":"mirror-1","label":"备用镜像节点","base_url":"https://mirror.example.com/pack"}]`（供客户端 UI 显示名称并支持下载中热切镜像）；同时向下兼容纯 URL 字符串数组 |
| `concurrency` | 否 | `4` | 默认并发下载数，范围 `1~8`（玩家可在游戏内设置页自行覆盖） |
| `optional_groups` | 否 | `false` | 是否启用主菜单「可选内容」入口（资源包/光影按需开关） |
| `theme.accent` | 否 | `#2E70D8` | 加载屏与按钮主色，格式 `#RRGGBB` |
| `restart_after_update` | 否 | `true` | 更新提交后是否默认自动重启游戏 |
| `channel` | 否 | `"stable"` | 发布通道（正则 `[a-z0-9._-]{1,32}`），必须与 `release.json` 一致 |
| `verify_url` / `verify_public_key` / `verify_required` | 否 | 关闭 | 第二信任锚握手配置（见第 5 节）。**注意：`verify_url` 与 `verify_public_key` 必须成对填写或同时省略，且 `verify_public_key`（Key B）严禁与 `trusted_keys` 中任意 Key A 相同。** |
| `background` | 否 | 单张 `background.png` | 客户端加载屏两级背景配置：`primary`（可选 MCEF 软桥接，`type: "mcef"`、`mode: "local_html" \| "remote_url"`、`entry` / `remote_url`、`muted` 默认 `true`、`fps_limit` 默认 `30`）与 `fallback`（多图幻灯片 `type: "slideshow"`、`images`、`interval_seconds`、`fade_ms`，单图 ≤4 MB、≤4096px）。未装 MCEF / 超时 >2 秒 / 玩家开启省电模式 / 条款未同意时自动无感退回幻灯片；省略时向下兼容单张 `config/chiffon-updater/background.png` |
| `branding` | 否 | 纯文字包名 | 客户端加载屏左上角品牌素材：`icon`（`24×24` / `28×28` 图标）或 `logo`（最大高度 `24`、最大宽度不超过左区 `80%`），路径相对于 `config/chiffon-updater/`；缺失或损坏自动回退纯文字包名 |

> 可选自定义背景图：未配置 `background` 时，只需在整合包中放置 `config/chiffon-updater/background.png`（≤8 MB、≤4096×4096）即可自动生效。若整合包配合可选 MCEF 模组使用，**严禁**直接将 `mods/mcef-libraries/` 打入普通整合包文件（默认构建规则已自动排除 `mods/mcef-libraries/**`、`mods/mcef-cache/**` 与 `config/mcef/mcef.properties`）；请改用下方第 3.1.1 节的签名 `mcef_runtime` 托管机制，由更新器按平台校验下载、写入 `skip-download=true` 并与 `optional_groups` 联动安全启停。

---

### 第 3 步：双目标构建内容寻址发布目录与 `release.json`

每次 `build` 会**自动同时构建客户端清单与服务端 `server_index`**，发布前可先用 `--dry-run` 预演分类结果（零磁盘写入，无需 `--out-dir`）：

```bash
# 1) 零副作用预演分类与静态预检
java -jar chiffon-updater-tools.jar build \
  --pack-dir /path/to/your-packwiz-dir \
  --base-url https://cdn.example.com/pack \
  --key-id maintainer-2026-01 \
  --dry-run

# 2) 正式构建发布目录
java -jar chiffon-updater-tools.jar build \
  --pack-dir /path/to/your-packwiz-dir \
  --out-dir /path/to/release-output \
  --base-url https://cdn.example.com/pack \
  --key-id maintainer-2026-01 \
  --version 1.0.0 \
  --channel stable \
  --clean \
  --title-zh "1.0.0 发布公告" \
  --body-zh "## 更新内容\n- 首次发布整合包"
```

常用附加选项：
- `--dry-run`：仅运行敏感文件检查、静态预检与双目标分类统计，**不写入任何文件**（此时可省略 `--out-dir`）
- `--clean`：构建前清空输出目录，防止残留旧版杂项文件（无论是否传 `--clean`，重建 `release.json` 时都会自动移除已失效的旧 `release.json.sig` 并提示重新执行 `sign`）
- `--rehash`：若 `index.toml` 中本地哈希过期，自动重算而不中止构建
- `--announcement <file.json>`：从 JSON 文件读取多语言公告（结构：`{"title":{"zh_cn":"...","en_us":"..."},"body":{"zh_cn":"...","en_us":"..."}}`）
- `--body-zh-file <md>` / `--body-en-file <md>`：从 UTF-8 Markdown 文件读取公告正文（支持纯文本 Markdown 子集，图片外链将被客户端安全忽略）
- `--optional-groups <file.json>`：声明可选内容组 JSON 数组，每项字段：`id`、`label`、`path_prefixes`、`requires`、`conflicts`，以及可选 `apply_mode`（`restart` | `reload_resources` | `immediate`；省略时自动推断：`resourcepacks/`、`shaderpacks/` 走 `reload_resources` 免重启重载，`mods/`、`config/` 等强制 `restart`）
- `--agreement <file.json>`：声明可选的下载前「使用政策与隐私条款」确认页配置 JSON（字段：`version`、双语 `title`、`content_file` 指向 UTF-8 Markdown 文件、可选 `external_links` 数组且仅允许 `https://` 链接）。构建时会自动计算 `agreement.sha256` 并将条款文件输出到 `agreements/`，写入受 Key A 原始字节签名保护的 `release.json`；未传该参数时客户端完全跳过条款确认页
- `--ffmpeg <file.json>`：声明跨平台 FFmpeg 清单（`win32-x64` / `win32-arm64` / `darwin-arm64` / `darwin-x64` / `linux-x64` 等，包含 `version`、`url`、`archive_sha256`、`binary_path_in_archive`、`binary_sha256`）
- `--mcef-runtime <file.json>`：声明跨平台 MCEF 原生运行时清单（也可直接写在 `.chiffon-build.json` 的 `mcef_runtime` 块中，支持 `.zip` 与 `.tar.gz`，强制 HTTPS、`allowed_hosts`、`mods/mcef-libraries/` 路径边界及 `required_files` 逐文件 SHA-256 校验）
- `--max-file-bytes <bytes>`：收紧单文件流式下载字节上限
- `--assumed-instance-root <dir>`：用于预检 Windows 下实例绝对路径长度（≤220 字符）

`build` 会自动执行静态预检，以下情况将**中止构建**：
- 存在敏感文件（`chiffon-updater-server.json`、`chiffon-server/`、`*.priv`）
- 同一路径同时命中 `client_only_paths` 与 `server_only_paths` 规则冲突
- 存在大小写重名路径、过长路径（相对 >160 / 总长 >220）、Windows 保留名、非法字符、符号链接或禁止的可执行文件

---

### 第 4 步：使用 Key A 对 `release.json` 原始字节签名

```bash
java -jar chiffon-updater-tools.jar sign \
  --release /path/to/release-output/release.json \
  --private-key /path/outside/git/chiffon-keys/maintainer-2026-01.priv
```

默认在同目录生成 `release.json.sig`（可用 `--out <path>` 自定义输出路径）。

> **重要警告（原始字节签名）**：签名覆盖 `release.json` 的**逐字节原始内容**。签名完成后，**严禁**使用编辑器、脚本、CDN 压缩或格式化工具重排 JSON 或修改换行符，否则客户端与 `sync-server` 验签必定失败。

### 第 4.5 步（可选）：生成去中心化引导链接（`export-bootstrap`）

如果希望新玩家只安装 `chiffon-updater` Mod 后，在首次启动向导中**粘贴一条 `chiffon://` 链接**（或直接拖入 `chiffon.json` + `.sig`）即可免手工搬运配置，可用离线 Key A 签发引导清单：

```bash
java -jar chiffon-updater-tools.jar export-bootstrap \
  --private-key /path/outside/git/chiffon-keys/maintainer-2026-01.priv \
  --config /path/to/player-pack/config/chiffon-updater.json \
  --host pack.example.com \
  --out-dir /path/to/bootstrap-output
```

- 会生成 `chiffon.json` 与 `chiffon.json.sig`（需上传至 `https://pack.example.com/.well-known/chiffon.json` 与 `.sig`，或通过 `--path` 自定义路径），并在控制台打印可直接发群分享的 `chiffon://pack.example.com?k=<KeyA>` 引导链接。
- 命令行内置严格校验：强制 HTTPS、校验 `release_url` / 镜像域名命中 `allowed_hosts`、强制 `verify_public_key != Key A`，并自动拒绝位于 Git 仓库内的私钥文件。

---

### 第 5 步：上传托管并执行端到端回读校验（含 `server_index`）

1. 使用你的对象存储/静态站上传工具（如 `coscmd`、`rclone`、`aws s3 sync`、`rsync` 等），将 `/path/to/release-output/` 下的全部文件上传到 `https://cdn.example.com/pack/`。
   - **CDN 缓存建议**：内容寻址文件与 `index-<hash8>.toml` / `server-index-<hash8>.toml` 可长期缓存；`release.json`、`release.json.sig`、`pack.toml` 建议设置短缓存或不缓存（`Cache-Control: no-cache`）。
2. 使用与客户端完全一致的签名链逻辑执行回读校验（同时校验客户端索引与 `server_index` 的隔离性及文件哈希）：

```bash
java -jar chiffon-updater-tools.jar verify \
  --release-url https://cdn.example.com/pack/release.json \
  --config /path/to/player-pack/config/chiffon-updater.json
```

若使用独立公钥校验（且整合包包含 Modrinth 外链 `.pw.toml`），请显式通过 `--allowed-host` 放行外链域名：

```bash
java -jar chiffon-updater-tools.jar verify \
  --release-url https://cdn.example.com/pack/release.json \
  --key-id maintainer-2026-01 \
  --public-key /path/outside/git/chiffon-keys/maintainer-2026-01.pub \
  --allowed-host cdn.modrinth.com
```

> **本地预校验提示**：
> - `verify --config` 允许在本地预校验时使用 `http://127.0.0.1:...` / `http://localhost:...` 回环地址（注意：正式分发给玩家的 `config/chiffon-updater.json` **必须**使用 `https://`，客户端 Mod 始终强制 HTTPS）。
> - `release.json` 中的 `pack.url` 与 `server_index.url` 来自 `build --base-url`，本地预校验时请确保本地 HTTP 服务监听地址与 `--base-url` 一致。
> - 若整合包包含外链 `.pw.toml`，请通过 `--config` 的 `allowed_hosts` 或命令行 `--allowed-host cdn.modrinth.com` 放行；离线环境可加 `--skip-external-files` 仅校验自有文件。

看到 `Verification PASSED` 即表示签名链、`pack.toml`、客户端索引、`server_index` 及全部文件哈希验证通过。

---

## 3. 双目标分类规则（`.chiffon-build.json`）与服务端同步（`sync-server`）

### 3.1 `.chiffon-build.json` 分类规则配置

在 `packwiz` 整合包根目录放置可选的 `.chiffon-build.json`（该文件与 `.packwizignore`、用户偏好 `config/chiffon-updater-user.json` 永远不会被打包或上传），可精细控制哪些文件发往客户端、服务端或直接排除。

**5 层分类优先级（命中即止）**：
1. **硬编码敏感禁区**（`*.priv`、`chiffon-updater-server.json`、`chiffon-server/**`）→ 立即中止构建，**不可被任何规则绕过**。
2. **`exclude_paths` 与 `.packwizignore`** → 标记为 `EXCLUDED`（不进入任何端）。
3. **显式 `client_only_paths` / `server_only_paths`** → 仅若同一路径同时命中两边则**直接报错中止**。
4. **`.pw.toml` 中的 `side` 字段**（`client` / `server` / `both`）。
5. **默认兜底** → `BOTH`（双端共享）。

**字段说明**：

| 字段 | 类型 | 默认值 | 说明 |
|---|---|---|---|
| `use_defaults` | boolean | `true` | 是否继承内置默认规则（默认排除 `mods/mcef-libraries/**`、`mods/mcef-cache/**`、`saves/**`、`world/**`、`logs/**`、`crash-reports/**`、`screenshots/**`、`.agents/**`、`config/fancymenu/local_cache/**`；默认仅客户端 `resourcepacks/**`、`shaderpacks/**`、`config/fancymenu/**`、`config/defaultoptions/**`、`config/chiffon-updater/**`、`config/chiffon-updater.json`、`config/**/*-client.toml`；默认仅服务端 `config/**/*-server.toml`、`server-mods/**`） |
| `exclude_paths` | string[] | `[]` | 追加排除的 Glob 路径列表 |
| `client_only_paths` | string[] | `[]` | 追加仅发往客户端的 Glob 路径列表 |
| `server_only_paths` | string[] | `[]` | 追加仅发往服务端的 Glob 路径列表 |
| `server_mods_dir` | string | `"server-mods"` | 本地服务端专属模组目录（该目录下未在 `index.toml` 登记的 `.jar` 会自动归入 `server_index` 并映射到服务端 `mods/<文件名>`；设为空字符串 `""` 可禁用自动扫描） |

**最小可用示例**（保存为 `<packwiz根目录>/.chiffon-build.json`）：

```json
{
  "use_defaults": true,
  "exclude_paths": [
    "docs-draft/**",
    "config/local-debug.toml"
  ],
  "client_only_paths": [
    "mods/iris-*.jar",
    "config/jade/**"
  ],
  "server_only_paths": [
    "config/spark/**",
    "server-mods/**"
  ],
  "server_mods_dir": "server-mods"
}
```

#### 3.1.1 原生托管 MCEF 运行时（`mcef_runtime` 与 `optional_groups` 联动）

推荐将 `mods/mcef-*.jar`（或对应的 `.pw.toml`）与 `mcef_runtime` 绑定至**同一个默认关闭的可选组**（如 `web_background`），让不需要网页背景的玩家零 234 MB 负担；启用该组时由 Chiffon 通过自有 CDN 校验下载并自动在 `config/mcef/mcef.properties` 写入 `skip-download=true`（避免每次启动联网 `cinemamod.com`），关闭该组时通过退出交权安全清理托管原生库并复位 `skip-download=false`（绝不误删非托管文件）。同时，客户端内置极早期 `McefStartupPreflight` 自愈：若杀毒软件隔离了 `d3dcompiler_47.dll` 等核心文件，会在 `CefInitMixin` 抢跑前自动清理残损缓存与 `.sha256` 标记并复位 `skip-download=false`，彻底打破启动死循环崩溃。

`.chiffon-build.json` 示例片段（请确保 `url` 与 `fallback_mirror` 的域名已加入 `config/chiffon-updater.json` 的 `allowed_hosts`）：

```json
{
  "use_defaults": true,
  "optional_groups": [
    {
      "id": "web_background",
      "name": { "zh_cn": "网页动态背景（MCEF）", "en_us": "Web Background (MCEF)" },
      "description": {
        "zh_cn": "启用后将下载 MCEF 模组与约 234 MB 原生浏览器运行时（需重启生效）",
        "en_us": "Downloads MCEF mod and ~234 MB native Chromium runtime (restart required)"
      },
      "default_enabled": false,
      "apply_mode": "restart",
      "paths": ["mods/mcef-*.pw.toml", "mods/mcef-*.jar"]
    }
  ],
  "mcef_runtime": {
    "win32-x64": {
      "version": "2.1.6",
      "url": "https://cdn.example.com/mcef/windows_amd64-2.1.6.tar.gz",
      "archive_sha256": "<64位小写十六进制 SHA-256>",
      "archive_bytes": 94371840,
      "uncompressed_bytes": 245760000,
      "target_dir": "mods/mcef-libraries/windows_amd64",
      "checksum_file": "mods/mcef-libraries/windows_amd64.tar.gz.sha256",
      "required_files": {
        "d3dcompiler_47.dll": "<64位 SHA-256>",
        "libcef.dll": "<64位 SHA-256>",
        "chrome_elf.dll": "<64位 SHA-256>",
        "jcef.dll": "<64位 SHA-256>"
      },
      "group": "web_background",
      "fallback_mirror": "https://cdn.example.com/mcef-mirror",
      "manage_mcef_properties": true
    }
  }
}
```

> `verify` 命令会自动校验 `mcef_runtime` 契约与归档哈希（离线或仅检契约时可加 `--skip-mcef`）。

### 3.2 服务端自动同步（`sync-server`）

使用 `sync-server` 将经过 Key A 签名校验的 `server_index` 原子增量同步到独立 Minecraft 服务端目录：

```bash
# 先 dry-run 预演同步计划（不改动任何文件）
java -jar chiffon-updater-tools.jar sync-server \
  --dir /srv/minecraft/main-server \
  --release-url https://cdn.example.com/pack/release.json \
  --key-id maintainer-2026-01 \
  --public-key /path/outside/git/chiffon-keys/maintainer-2026-01.pub \
  --allowed-host cdn.modrinth.com \
  --dry-run

# 正式执行原子同步
java -jar chiffon-updater-tools.jar sync-server \
  --dir /srv/minecraft/main-server \
  --release-url https://cdn.example.com/pack/release.json \
  --key-id maintainer-2026-01 \
  --public-key /path/outside/git/chiffon-keys/maintainer-2026-01.pub \
  --allowed-host cdn.modrinth.com
```

- **也支持 `--config <chiffon-updater.json>`**：直接复用其中的 `release_url`、`trusted_keys`、`allowed_hosts` 与 `verify_*` 配置。
- **常用附加选项**：
  - `--dry-run`：仅校验签名并输出 `+新增 / ~更新 / -移除` 计划，不落盘任何改动
  - `--repair`：绕过本地快检缓存，对全部服务端托管文件执行全量哈希扫描与修复
  - `--confirm-key-change`：在执行 Key A 密钥轮换时确认切换可信 `key_id`
  - `--allowed-host <host>`：可重复传参，放行 Modrinth 等外链域名（如 `--allowed-host cdn.modrinth.com`）
- **安全边界**：`sync-server` 仅拉取 `server_index` 中的文件（绝不把资源包/光影/客户端配置落入服务端），内置防降级拦截、原始字节验签与原子事务提交，且**绝对不会删除或覆盖** `world/`、`server.properties` 或服主自行放入 `mods/` 的未托管文件。

---

## 4. 日常发版流程

整合包后续更新**无需更换 Mod JAR**：
1. 在 `packwiz` 中增删/更新模组与配置，并递增版本号（**版本号必须严格单调递增**，客户端与 `sync-server` 均会拦截降级或回放旧版）。
2. 执行 `build --dry-run`（确认双目标分类）→ `build --clean` → `sign` → 上传发布目录 → `verify`。
3. 在 Minecraft 服务端执行 `sync-server` 完成服务端同步。
4. 若启用了握手服务（见下节），再执行 `push` 将新版本同步给握手服务。

> **关于会被 Mod 自动重写的配置文件（如 FancyMenu `options.txt`）**：
> 某些 Mod 在启动时会自动补全缺失字段并重写自己的配置文件。若整合包中只放了部分键值且未标记 `preserve = true`，客户端每次启动都会检测到哈希变化并触发同版本重下（连续重复 2 次后客户端会自动触发「更新循环熔断」并在报错页点名该文件）。
> 正确做法：**对需要保留玩家改动的配置在 `index.toml` 中标记 `preserve = true`；对需要服主统一同步的配置，请放入该 Mod 生成后的完整配置格式。**

---

## 5. 进阶（可选）：部署第二信任锚握手服务与内嵌运维 WebUI

如果你希望在“Key A 泄露防线”“不发版热更紧急公告”“下载口令 + CDN 短期防盗链鉴权”以及“纯运维可视化后台”上增强管控，可启用内置的 `HandshakeServer`。

### 5.1 启动握手服务（独立 `chiffon-server.jar` 或 `tools serve`）与配置说明

复制 [chiffon-updater-server.example.json](chiffon-updater-server.example.json) 为服务器上的 `chiffon-updater-server.json`（**切勿放进整合包或 Git**），填入你的 Key A 公钥并启动：

```bash
# 推荐：使用精简独立服务端 JAR 启动（仅含 :server + :core，支持 SIGTERM 优雅停机）
java -jar chiffon-server.jar --config /etc/chiffon/chiffon-updater-server.json

# 或使用合一 CLI 工具启动（功能等价）
java -jar chiffon-updater-tools.jar serve --config /etc/chiffon/chiffon-updater-server.json
```

关键配置字段说明：

| 字段 | 默认值 | 说明 |
|---|---|---|
| `bind_host` / `port` | `127.0.0.1` / `8080`（示例为 `8765`） | 玩家握手与口令端口，**生产环境请配合 Nginx / Caddy 配置 HTTPS 反向代理** |
| `data_dir` | — | 持久化目录，存放 Key B、加盐哈希、状态文件、`admin-audit.log` 及 WebUI `content/` 资产 |
| `admin_ui_enabled` | `false` | 是否启用独立端口的内嵌 Key B 运维 WebUI（默认关闭，玩家端口永不暴露 `/api/admin/*`） |
| `admin_bind_host` / `admin_bind_port` | `127.0.0.1` / `8766` | 运维 WebUI 独立监听地址与端口，与玩家端口物理隔离 |
| `trust_proxy_headers` | `false` | 是否信任来自 `trusted_proxy_cidrs` 的 `X-Forwarded-For` 与 `X-Forwarded-Proto` 请求头 |
| `trusted_proxy_cidrs` | `["127.0.0.1/32", "::1/128"]` | 受信任的反代来源网段；仅当连接来自受信任 CIDR 且 `trust_proxy_headers=true` 时，代理头才生效 |
| `global_rate_limit_per_minute` | `120` | 玩家端口单 IP 每分钟全局请求上限 |
| `auth_max_failed_attempts` / `auth_lockout_seconds` | `5` / `60` | **仅作用于玩家端口 `/pack/auth` 下载口令校验**的失败次数与锁定秒数 |
| `upstream` | 未配置 | **通用上游自动同步**（厂商中立 HTTPS 轮询，仅需只读 Key A 公钥，绝不触碰私钥）：配置 `release_url`、`key_a_public_keys`、`poll_interval_seconds`（默认 `300`，设 `0` 表示仅手工触发）及可选 `bootstrap_url`，服务端自动拉取验签并用 Key B 重签发布，亦可在 WebUI 点击「立即从上游同步」或调用 `POST /api/admin/refresh` |
| `cdn_signer` | `{"type":"none"}` | 可插拔 CDN 防盗链签名器（见 5.4） |

- **首次启动**时会在 `data_dir` 自动生成 **Key B** 密钥对与一次性 **admin token** 并在控制台打印：
  - 将 **Key B 公钥**填入客户端 `config/chiffon-updater.json` 的 `verify_public_key`，并配置 `verify_url`（如 `https://mc.example.com/pack/handshake`）与 `verify_required`。
  - 妥善保存控制台输出的一次性 **admin token**（服务端仅落盘加盐哈希，不会明文再次打印）。

### 5.2 内嵌 Key B 运维 WebUI 使用与安全机制

将 `admin_ui_enabled` 设为 `true` 启动后，可通过 SSH 端口转发（如 `ssh -L 8766:127.0.0.1:8766 user@server`）或独立的 HTTPS 反向代理访问 `http://127.0.0.1:8766/`，输入一次性 `admin_token` 登录。

**内置 3 大纯运维页签**（无任何前端视觉/背景代码，适配手机窄屏并对高危操作内置二次确认防误触）：
1. **运维控制**：
   - **一键维护模式（Maintenance Mode）**：开启后由 Key B 即时签入握手响应（支持双语维护说明与可选 ETA 预计恢复时间），客户端启动即进入维护拦截页（零下载、零改盘），玩家端口 `/pack/auth` 同步返回 `503` 暂停发放下载凭据。
   - **临时公告**：发布/设置有效期/一键撤回双语临时公告（Key B 即时重签）。
   - **下载口令与提示轮换**：免重启开关与轮换下载口令。
   - **运行状态、上游同步与 429 排障**：查看版本、指纹、上游同步状态、手工触发「立即从上游同步」及一键解封 429 限流 IP。
2. **Mod 暂存上传**：校验文件头与 SHA-256 后暂存 `.jar` / `.zip` / `.pw.toml`（单文件 ≤64 MB，支持标注 `both`/`client`/`server` 与备注，支持下载/删除）。**安全边界**：Key B 服务端绝不持有离线 Key A 私钥，上传后请下载并放入整合包工作区走离线 `build` + `sign` 流程。
3. **使用政策 & 隐私条款草拟**：按表单生成中英双语纯文本 Markdown 便于导出供 CLI `--agreement` 打包，或按需开启玩家端口只读接口 `GET /pack/policy`（默认关闭）。

**安全机制说明**：
- **独立管理防爆破锁定**：管理登录固定为**连续 5 次错误触发 15 分钟（900 秒）`429` 锁定**，独立于玩家端的 `auth_lockout_seconds` 配置；未信任代理伪造 `X-Forwarded-For` 无法绕过。
- **会话 Cookie 与动态 HTTPS 保护**：会话仅存内存（`HttpOnly; SameSite=Strict; Path=/`，2 小时空闲过期）。当 `trust_proxy_headers=true` 且来自 `trusted_proxy_cidrs` 的反代携带 `X-Forwarded-Proto: https` 时，服务端会自动为 Cookie 附加 `Secure` 并下发 `Strict-Transport-Security`（HSTS）响应头；仍建议在 Nginx/Caddy 入口层显式配置 HSTS。
- **零 CORS + 强制 CSRF 头 + 严格 CSP Nonce**：永不下发 `Access-Control-Allow-Origin`；所有管理写接口强制要求请求头 `X-Chiffon-Admin: 1`；页面每次响应生成独立随机 CSP Nonce（无 `'unsafe-inline'`）。
- **只写不回显与审计日志**：所有接口与 `<data_dir>/admin-audit.log` 永不记录或回显明文 `admin_token`、下载口令或 CDN 密钥。

#### API 摘要（供自动化脚本参考）

> WebUI 是推荐的交互入口；若需直接调用 HTTP 接口，请遵守以下 payload 约定（管理写接口均需携带 `Cookie: chiffon_admin_sid=...` 与 `X-Chiffon-Admin: 1`）：
> - `POST /api/admin/login`：`{"token":"<admin_token>"}`（同样要求 `X-Chiffon-Admin: 1`）
> - `GET /api/admin/status`：返回版本、指纹、维护状态、上游同步状态、公告、口令配置态（不含明文）、429 IP 与内容资产计数
> - `POST /api/admin/maintenance`：`{"enabled":true,"message":{"zh_cn":"...","en_us":"..."},"eta":"2026-12-01 22:00 UTC+8"}`（Key B 即时重签并控制 `/pack/auth` 503 拦截）
> - `POST /api/admin/refresh`：手工触发一次上游 HTTPS 拉取与 Key A 验签同步
> - `POST /api/admin/notice`：`{"title":{"zh_cn":"...","en_us":"..."},"body":{"zh_cn":"...","en_us":"..."},"ttl_seconds":3600}`（`title` 与 `body` 必须为多语言 JSON 对象；撤回传 `{"action":"clear"}`）
> - `POST /api/admin/auth-config`：`{"required":true,"passcode":"<可选新口令>","hint":{"zh_cn":"..."}}`
> - `POST /api/admin/rate-limit/unblock`：`{"ip":"1.2.3.4"}`
> - `GET /api/admin/mods`、`POST /api/admin/mods/upload`（二进制体 + `X-Chiffon-Filename` / `X-Chiffon-Target` / `X-Chiffon-Note`，或 JSON `{filename,target,note,content_base64}`）、`GET /api/admin/mods/download?id=...`、`POST /api/admin/mods/delete`（`{"id":"..."}`）
> - `GET /api/admin/policy`、`POST /api/admin/policy`（生成并保存；清除传 `{"action":"clear"}`）
> - **玩家端口** `POST /pack/auth`：`{"passcode":"...","paths":["/files/..."]}`（`paths` 必须为非空路径数组，禁止 `..` 与越权路径）；`GET /pack/policy`（仅当服主在 WebUI 开启公开后返回 `200`，否则 `404`）。

### 5.3 推送版本、热更新公告与下载口令（`push`）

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

### 5.4 可插拔 CDN 防盗链签名器

在 `chiffon-updater-server.json` 的 `cdn_signer`（或 `serve` / `verify` 的 `--cdn-signer` 参数）中支持 5 种厂商中立策略：`none`、`generic-hmac`、`url-type-a`、`url-type-d`、`header-token`。签名密钥请通过 `secret_env` 指定环境变量，避免明文写死在配置文件中。

---

## 6. 安全与密钥轮换建议

- **密钥轮换**：生成新 Key A（如 `maintainer-2027-01`）后，先在一个过渡版本中将新旧两把公钥同时写入客户端 `trusted_keys` 并推送给玩家；待玩家升级完成后，再用新 Key A 签名后续版本并逐步移除旧公钥。
- **验证命令行退出码**：`verify` 与 `sync-server` 成功返回 `0`；参数错误返回 `2`，运行或校验失败返回 `1`，可直接接入 CI/CD 发布流水线。
