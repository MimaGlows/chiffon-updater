# Chiffon Updater · 服主接入指南

> 目标：在不修改任何 Mod 代码的前提下，≤10 分钟完成整合包的签名构建、托管发布与公网校验。

\---

## 1\. 环境与交付物准备

### 运行前提

* **Java 21+**（用于运行 `chiffon-updater-tools.jar`）
* **packwiz** 维护的整合包工作目录（包含 `pack.toml`、`index.toml` 及各资源/模组文件）
* 任意 **HTTPS 静态站点 / 对象存储 + CDN**（如腾讯云 COS、OSS、Cloudflare R2、Nginx 静态站等）

### 产物区分

* **放进玩家整合包 `mods/` 的文件**：`chiffon-updater-1.21.1-0.1.0.jar`（已内嵌 `core` 与 Windows 独立提交进程 `chiffon-helper.jar`）
* **服主本机 / 服务端使用的工具**：`chiffon-updater-tools.jar`（**严禁**放进玩家整合包）
* **严禁放入整合包或 Git 仓库的敏感文件**：任何 `\\\*.priv` 私钥、`chiffon-updater-server.json`、`chiffon-server/` 目录（`build` 预检会自动拦截并中止构建）

\---

## 2\. 首次接入五步走（基础离线签名链）

以下命令均以 `TOOLS=chiffon-updater-tools.jar` 为例，在 Windows PowerShell 或 Linux/macOS Shell 中均可执行。

### 第 1 步：生成离线发布密钥（Key A）

将私钥保存在 **Git 仓库之外** 的安全目录（`keygen` 会自动检测并拒绝写入任何 Git 仓库内部）：

```bash
java -jar chiffon-updater-tools.jar keygen \\\\
  --key-id maintainer-2026-01 \\\\
  --out-dir /path/outside/git/chiffon-keys
```

命令会输出：

* `maintainer-2026-01.priv`（离线私钥，请做离线双备份，严禁上传）
* `maintainer-2026-01.pub`（公钥文件）
* 可直接粘贴进 `config/chiffon-updater.json` 的 `trusted\\\_keys` 条目与 16 位公钥指纹 `fingerprint\\\_16`（建议在官方群/发版页公示，供玩家核验）

\---

### 第 2 步：编写玩家侧配置 `config/chiffon-updater.json`

复制 [chiffon-updater.example.json](chiffon-updater.example.json) 到玩家整合包的 `config/chiffon-updater.json`，按需填写：

|字段|必填|默认值|说明|
|-|-|-|-|
|`config\\\_version`|是|—|固定填 `1`|
|`pack\\\_name`|是|—|整合包显示名称（1\~128 字符，无控制字符）|
|`release\\\_url`|是|—|远端 `release.json` 的 **HTTPS** 地址（域名必须在 `allowed\\\_hosts` 中）|
|`trusted\\\_keys`|是|—|非空数组，每项包含 `key\\\_id` 与 Base64 Ed25519 `public\\\_key`（支持多公钥平滑轮换）|
|`allowed\\\_hosts`|是|—|允许访问的域名白名单（**必须覆盖** `release\\\_url`、`mirrors`、`.pw.toml` 外链如 `cdn.modrinth.com`，以及 FFmpeg 托管域名）|
|`mirrors`|否|`\\\[]`|备用 HTTPS 镜像根地址数组（同样须在 `allowed\\\_hosts` 中）|
|`concurrency`|否|`4`|并发下载数，范围 `1\\\~8`|
|`optional\\\_groups`|否|`false`|是否启用主菜单「可选内容」入口（资源包/光影按需开关）|
|`theme.accent`|否|`#2E70D8`|加载屏与按钮主色，格式 `#RRGGBB`|
|`restart\\\_after\\\_update`|否|`true`|更新提交后是否自动重启游戏|
|`channel`|否|`"stable"`|发布通道（正则 `\\\[a-z0-9.\\\_-]{1,32}`），必须与 `release.json` 一致|
|`verify\\\_url` / `verify\\\_public\\\_key` / `verify\\\_required`|否|关闭|第二信任锚握手配置（见第 4 节）。**注意：`verify\\\_url` 与 `verify\\\_public\\\_key` 必须成对填写或同时省略，且 `verify\\\_public\\\_key`（Key B）严禁与 `trusted\\\_keys` 中任意 Key A 相同。**|

> 可选自定义背景图：在整合包中放置 `config/chiffon-updater/background.png` 即可随包自动生效，无需改动 Mod。

\---

### 第 3 步：构建内容寻址发布目录与 `release.json`

```bash
java -jar chiffon-updater-tools.jar build \\\\
  --pack-dir /path/to/your-packwiz-dir \\\\
  --out-dir /path/to/release-output \\\\
  --base-url https://cdn.example.com/pack \\\\
  --key-id maintainer-2026-01 \\\\
  --version 1.0.0 \\\\
  --channel stable \\\\
  --title-zh "1.0.0 发布公告" \\\\
  --body-zh "## 更新内容\\\\n- 首次发布整合包"
```

常用附加选项：

* `--rehash`：若 `index.toml` 中本地哈希过期，自动重算而不中止构建
* `--announcement <file.json>`：从 JSON 文件读取多语言公告（结构：`{"title":{"zh\\\_cn":"...","en\\\_us":"..."},"body":{"zh\\\_cn":"...","en\\\_us":"..."}}`）
* `--body-zh-file <md>` / `--body-en-file <md>`：从 UTF-8 Markdown 文件读取公告正文（支持纯文本 Markdown 子集，图片外链将被客户端安全忽略）
* `--optional-groups <file.json>`：声明可选内容组 JSON 数组，每项字段：`id`、`label`、`path\\\_prefixes`、`requires`、`conflicts`
* `--ffmpeg <file.json>`：声明跨平台 FFmpeg 清单（`win32-x64` / `darwin-arm64` / `darwin-x64` / `linux-x64` 等，包含 `version`、`url`、`archive\\\_sha256`、`binary\\\_path\\\_in\\\_archive`、`binary\\\_sha256`）
* `--max-file-bytes <bytes>`：收紧单文件流式下载字节上限
* `--assumed-instance-root <dir>`：用于预检 Windows 下实例绝对路径长度（≤220 字符）

`build` 会自动执行静态预检，以下情况将**中止构建**：

* 存在敏感文件（`chiffon-updater-server.json`、`chiffon-server/`、`\\\*.priv`）
* 存在大小写重名路径、过长路径（相对 >160 / 总长 >220）、Windows 保留名、非法字符、符号链接或禁止的可执行文件

\---

### 第 4 步：使用 Key A 对 `release.json` 原始字节签名

```bash
java -jar chiffon-updater-tools.jar sign \\\\
  --release /path/to/release-output/release.json \\\\
  --private-key /path/outside/git/chiffon-keys/maintainer-2026-01.priv
```

默认在同目录生成 `release.json.sig`（可用 `--out <path>` 自定义输出路径）。

> \\\*\\\*重要警告（原始字节签名）\\\*\\\*：签名覆盖 `release.json` 的\\\*\\\*逐字节原始内容\\\*\\\*。签名完成后，\\\*\\\*严禁\\\*\\\*使用编辑器、脚本、CDN 压缩或格式化工具重排 JSON 或修改换行符，否则客户端验签必定失败。

\---

### 第 5 步：上传托管并执行端到端回读校验

1. 使用你的对象存储/静态站上传工具（如 `coscmd`、`rclone`、`aws s3 sync`、`rsync` 等），将 `/path/to/release-output/` 下的全部文件上传到 `https://cdn.example.com/pack/`。

   * **CDN 缓存建议**：内容寻址文件与 `index-<hash8>.toml` 可长期缓存；`release.json`、`release.json.sig`、`pack.toml` 建议设置短缓存或不缓存（`Cache-Control: no-cache`）。
2. 使用与客户端完全一致的签名链逻辑执行回读校验：

```bash
java -jar chiffon-updater-tools.jar verify \\\\
  --release-url https://cdn.example.com/pack/release.json \\\\
  --config /path/to/player-pack/config/chiffon-updater.json
```

或直接显式指定公钥（也支持本地测试用 `http://127.0.0.1:<port>/...`）：

```bash
java -jar chiffon-updater-tools.jar verify \\\\
  --release-url https://cdn.example.com/pack/release.json \\\\
  --key-id maintainer-2026-01 \\\\
  --public-key /path/outside/git/chiffon-keys/maintainer-2026-01.pub \\\\
  --allowed-host cdn.modrinth.com
```

看到 `Verification PASSED` 即表示签名链、`pack.toml`、`index-\\\*.toml` 及所有文件哈希全部验证通过，可以向玩家发布整合包（包含 `mods/chiffon-updater-1.21.1-0.1.0.jar` 与 `config/chiffon-updater.json`）。

\---

## 3\. 日常发版流程

整合包后续更新**无需更换 Mod JAR**：

1. 在 `packwiz` 中增删/更新模组与配置，并递增版本号（**版本号必须严格单调递增**，客户端会拦截降级或回放旧版）。
2. 执行 `build` → `sign` → 上传发布目录 → `verify`。
3. 若启用了握手服务（见下节），再执行 `push` 将新版本同步给握手服务。

\---

## 4\. 进阶（可选）：部署第二信任锚握手服务与 CDN 防盗链

如果你希望在“Key A 泄露防线”“不发版热更紧急公告”或“下载口令 + CDN 短期防盗链鉴权”上再加一层保护，可启用内置的 `HandshakeServer`。

### 4.1 启动握手服务（`serve`）

复制 [chiffon-updater-server.example.json](chiffon-updater-server.example.json) 为服务器上的 `chiffon-updater-server.json`（**切勿放进整合包或 Git**），填入你的 Key A 公钥并启动：

```bash
java -jar chiffon-updater-tools.jar serve --config /etc/chiffon/chiffon-updater-server.json
```

* 默认仅绑定 `127.0.0.1:8080`，**生产环境请使用 Nginx / Caddy 配置 HTTPS 反向代理**（转发 `/pack/handshake`、`/pack/auth` 及管理接口 `/api/\\\*`）。
* **首次启动**时会在 `data\\\_dir` 中自动生成 **Key B** 密钥对与一次性 **admin token**，并在控制台打印：

  * 将 **Key B 公钥**填入客户端 `config/chiffon-updater.json` 的 `verify\\\_public\\\_key`，并配置 `verify\\\_url`（如 `https://mc.example.com/pack/handshake`）与 `verify\\\_required`（`true` 表示握手失败即拦截，`false` 表示仅告警放行）。
  * 妥善保存控制台输出的一次性 **admin token**（服务端仅落盘加盐哈希，不会明文再次打印）。

### 4.2 推送版本、热更新公告与下载口令（`push`）

推荐使用环境变量传递敏感凭据（例如 `export CHIFFON\\\_ADMIN\\\_TOKEN=...`）：

1. **推送已签名的 `release.json` + `.sig`**：

```bash
   java -jar chiffon-updater-tools.jar push \\\\
     --url https://mc.example.com \\\\
     --release /path/to/release-output/release.json \\\\
     --admin-token-env CHIFFON\\\_ADMIN\\\_TOKEN
   ```

2. **热更新紧急公告（无需重新发版）**：

```bash
   java -jar chiffon-updater-tools.jar push \\\\
     --url https://mc.example.com \\\\
     --mode notice \\\\
     --notice-id maint-2026-1201 \\\\
     --notice-title-zh "临时维护公告" \\\\
     --notice-body-zh "今晚 23:00 维护 15 分钟。" \\\\
     --key /path/outside/git/chiffon-keys/maintainer-2026-01.priv \\\\
     --key-id maintainer-2026-01 \\\\
     --admin-token-env CHIFFON\\\_ADMIN\\\_TOKEN
   ```

（清除公告：将公告参数替换为 `--clear-notice`）

3. **开启/修改下载口令鉴权**：

```bash
   java -jar chiffon-updater-tools.jar push \\\\
     --url https://mc.example.com \\\\
     --mode auth-config \\\\
     --auth-required true \\\\
     --auth-passcode-env CHIFFON\\\_DOWNLOAD\\\_PASSCODE \\\\
     --auth-hint-zh "请在官方群公告查看本月下载口令" \\\\
     --key /path/outside/git/chiffon-keys/maintainer-2026-01.priv \\\\
     --key-id maintainer-2026-01 \\\\
     --admin-token-env CHIFFON\\\_ADMIN\\\_TOKEN
   ```

4. **无常驻进程替代方案（导出静态 `handshake.json`）**：

```bash
   java -jar chiffon-updater-tools.jar push \\\\
     --export-static /path/to/handshake.json \\\\
     --release /path/to/release-output/release.json \\\\
     --key-b /path/outside/git/chiffon-keys/key-b.priv
   ```

   将导出的 `handshake.json` 上传到与主 CDN 隔离的另一 HTTPS 域名即可。

   ### 4.3 可插拔 CDN 防盗链签名器

   在 `chiffon-updater-server.json` 的 `cdn\\\_signer`（或 `serve` / `verify` 的 `--cdn-signer` 参数）中支持 5 种厂商中立策略：`none`、`generic-hmac`、`url-type-a`、`url-type-d`、`header-token`。签名密钥请通过 `secret\\\_env` 指定环境变量，避免明文写死在配置文件中。

   \---

   ## 5\. 安全与密钥轮换建议

* **密钥轮换**：生成新 Key A（如 `maintainer-2027-01`）后，先在一个过渡版本中将新旧两把公钥同时写入客户端 `trusted\\\_keys` 并推送给玩家；待玩家升级完成后，再用新 Key A 签名后续版本并逐步移除旧公钥。
* **验证命令行退出码**：`verify` 成功返回 `0`；参数错误返回非 `0`，可直接接入 CI/CD 发布流水线。

