# Chiffon Updater `v0.3.1` · 服主接入与运维指南

> 本指南分为两条主线，请按自己的开服方式直接跳转：
> - **[路径 A：小白 / 亲友服主（单机电脑 + 内网穿透 5 分钟可视化上手）](#路径-a小白--亲友服主单机--内网穿透-5-分钟可视化上手)** —— 无需域名、无需 HTTPS 证书、无需安装外部 `packwiz`，全程浏览器点点鼠标即可发版。
> - **[路径 B：专业服主（VPS + Caddy + CDN 生产部署与离线 Key A 签名）](#路径-b专业服主vps--caddy--cdn-生产部署与离线-key-a-签名)** —— 离线 Key A 密钥隔离、双目标客户端/服务端同步、维护模式与防盗链鉴权。

---

## 环境与交付物区分

- **运行前提**：Java `21+`（客户端与服务端均适用）
- **发给玩家的文件（放进玩家整合包 `mods/`）**：`chiffon-updater-1.21.1-0.3.1.jar`
- **服主自留的工具（严禁放进玩家整合包或公开 Git 仓库）**：
  - `chiffon-server.jar`：独立服务端与内置极简可视化工作台（支持 `standalone`、`--config`、`init`）
  - `chiffon-updater-tools.jar`：离线签名、双目标构建、发布门禁校验、旧产物清理、L0 验签、SLP 诊断与服务端同步 CLI（11 个子命令：`keygen` / `build` / `sign` / `export-bootstrap` / `verify` / `verify-launcher` / `status-probe` / `sync-server` / `prune` / `push` / `serve`）

---

## 路径 A：小白 / 亲友服主（单机 + 内网穿透 5 分钟可视化上手）

适合使用自己电脑开局域网/单机服，配合 **SakuraFRP / OpenFRP / 局域网 IP** 与亲友联机的服主。

### 第 1 步：一键启动单机可视化工作台

在任意空目录打开终端（PowerShell / CMD / Shell），执行：

```bash
java -jar chiffon-server.jar standalone --data-dir ./my-chiffon --open-browser
```

- 常用可选参数：
  - `--data-dir <dir>`：工作根目录（默认 `./chiffon-standalone`），首次运行会自动生成互不重叠的 `data/`（配置/密钥/工作区）与 `pack/`（对外下载目录），天然满足目录物理隔离。
  - `--port <int>`：群友更新下载端口（默认 `8765`，**注意：这是整合包更新下载端口，不是 Minecraft 的 25565 联机端口**）。
  - `--admin-port <int>`：本机管理工作台端口（默认 `8766`，硬性绑定 `127.0.0.1`，**群友无法访问**）。
  - `--open-browser`：尝试自动在默认浏览器打开 `http://127.0.0.1:8766/`。
- 首次启动会在控制台打印一次性 **管理口令（`admin_token`）** 与完整启动指引框，请复制保存。
  - 如日后遗忘管理口令，停止服务后执行控制台提示的重置命令即可（绝不丢失 Key B 与整合包）：
    ```bash
    java -jar chiffon-server.jar --config ./my-chiffon/chiffon-updater-server.json --reset-admin-token
    ```

### 第 2 步：登录并完成 4 步首次配置向导

1. 在浏览器打开 `http://127.0.0.1:8766/`，粘贴控制台打印的管理口令登录。
2. 在自动弹出的 **4 步首次配置向导** 中：
   - **第 1 步**：确认「单机电脑 + 内网穿透」。
   - **第 2 步**：先用你的内网穿透工具（如 SakuraFRP）创建一条 **TCP 隧道** 指向本机 `127.0.0.1:8765`（注意不是 MC 游戏端口），将穿透分配的地址（如 `http://cn-sz.natfrp.cloud:12345`）或局域网地址（如 `http://192.168.1.10:8765`）填入「群友访问的更新下载地址」。国内用户建议在下方填入已知公共 Modrinth 镜像加速（如 `mod.mcimirror.top`；注意客户端首次信任屏仅将已知公共镜像归类为 Modrinth 来源，其他自定义镜像域名会按服主自托管/第三方源统计展示）。
   - **第 3 步**：设置「发版保护密码」（至少 8 位且两次输入一致）。该密码仅用于加密保护本机签名凭证，绝不明文落盘。
   - **第 4 步**：向导会自动生成一条 `chiffon-http://...` 引导链接（支持一键复制）。

> **为什么单机明文 HTTP 依然安全？**
> Chiffon Updater 的 `chiffon-http://` 签名直连模式虽然不经过 TLS 加密通道，但客户端仍**强制校验 Ed25519 原始字节签名链与每个文件的 SHA-256/SHA-512 哈希**，中间人无法篡改任何模组或配置；同时单机明文 HTTP 模式自动硬禁用了明文下载口令提交，杜绝口令泄露风险。

### 第 3 步：在可视化工作台组装整合包

1. **整合包内容**：
   - 点击「从本机游戏目录导入」，选择你的**客户端游戏目录**（切勿选择纯专用服务端文件夹）。扫描 100% 只读，会自动识别并标灰仅服务端模组、批量反查 Modrinth 哈希（命中项由玩家直接从 Modrinth 下载，节省你的穿透带宽），并识别 `tacz/` 等密集小文件目录建议单包压缩同步。
   - 也可随时点击「+ 从 Modrinth 搜索添加」或「+ 上传本地模组 JAR」。
   - 点击列表中的任意模组，右侧会弹出**配置详情抽屉**，可逐个调整其 `/config/*` 策略（`不同步` / `首次下发保留修改` / `每次强制覆盖`），易被游戏回写的配置切为强制覆盖时会自动弹出琥珀色防循环更新提醒。
2. **可选下载内容（固定四分类文件夹）**：
   - 无需再手工建分组，直接展示 **光影包（`shaderpacks/`）/ 资源包（`resourcepacks/`）/ 模组（`mods/`）/ 存档（`saves/`）** 四个折叠文件夹，每个分类均支持直接添加内容、单项编辑/移除（互不牵连）以及分类级 `[全选 / 全不选]`（控制是否默认勾选纳入发布）。
   - **可选模组进服隔离**：默认仅允许 `client` 侧模组移入可选分类；若强制将 `both` 侧模组移入可选，界面会弹出强警告二次确认；发布构建时所有可选条目均被硬性隔离，**绝不**进入 `index-server-*.toml` 或握手进服校验。
   - **客户端单人存档包**：支持上传包含 `level.dat` 的单人世界 `.zip`（自动兼容根目录与单层世界目录，自动校验防 Zip Slip / 符号链接 / 可执行文件）；上传与发布前请注意核对存档内建筑与玩家数据的隐私与授权。
3. **配置与特殊文件**：
   - 集中查看三态配置文件（与模组抽屉双向实时同步）与密集目录打包开关。
   - 底部「系统自动忽略清单」自动屏蔽私钥、存档、日志与易循环配置文件；非红线项（如 `config/fml.toml`、`options.txt`）支持按需「取消忽略并加入同步」或一键「恢复自动忽略」，安全红线项则永久锁定。
4. **外观、条款与动态背景**：
   - 设置整合包名称、主题色、Logo/图标与首次启动服务条款，右侧实时预览同步支持**明日方舟风格双槽位幻灯片动效**与**右上角可折叠更新公告胶囊**。
   - 背景模式切换为「动态视频」时才展开 FFmpeg 托管配置，切换为「交互网页」时才展开 MCEF 托管与防崩保护配置。

### 第 4 步：一键发布并分发给群友

1. 进入「发布与引导包」页面，填写版本号（每次发版需递增，如 `1.0.0` → `1.0.1`）与中文更新公告，点击 **「一键签名并原子发布」**。
2. 页面实时展示 6 步原子流水线（校验 → 生成内容寻址文件 → 生成 `release.json` → 签名 → 全量哈希自检 → 原子切换线上指针）；任意一步失败均自动回滚，绝不影响群友正在玩的旧版本。
3. 在下方「玩家一键引导包」卡片中上传一次 `chiffon-updater-1.21.1-0.3.1.jar`，点击 **「一键导出玩家引导包 (.mrpack)」** 发给群友（导出文件名与 `modrinth.index.json` 的 `versionId` 会自动与最新已发布版本号保持一致）。
4. 群友把 `.mrpack` 拖入 HMCL / PCL2 / Prism 启动器即可完成首次安装；以后每次你发新版本，群友启动游戏就会自动增量更新！

---

## 路径 B：专业服主（VPS + Caddy + CDN 生产部署与离线 Key A 签名）

适合拥有独立域名、VPS/云主机与 CDN，追求 **Key A 离线私钥零上云**、**双目标客户端/服务端同步** 与 **第二信任锚 Key B 运维管控** 的专业服主。

### 1. 一键生成生产部署模板（`Caddyfile` + `docker-compose.yml`）

在本地或 VPS 运行（也可在工作台的「部署模板生成」页签实时生成并下载）：

```bash
java -jar chiffon-server.jar init \
  --static-domain dl.example.com \
  --handshake-domain hs.example.com \
  --use-cdn \
  --cdn-domain cdn.example.com \
  --data-dir /srv/chiffon/server \
  --pack-dir /srv/chiffon/pack \
  --out-dir ./deploy-kit
```

生成产物包含：
- `Caddyfile`：为静态源站自动配置两级缓存头（`release.json`/`.sig`/`pack.toml`/`chiffon-launcher.json`/`.sig` 及 `/.well-known/*` 严禁缓存；`files/*`/`kubejs/_files/*`/`bundles/*`/`mods/*`/`runtimes/*`/`index-*` 不可变长缓存）与可选访问日志滚动片段，并为握手域名直连反代至 `127.0.0.1:8765`（**握手域名严禁套 CDN**）。
- `docker-compose.yml`：使用 `eclipse-temurin:21-jre` + `network_mode: host` 保留真实反代来源 IP，配合非 root UID/GID、`json-file` 日志体积上限（`20m × 5`）与 `/healthz` 自动健康检查。
- `DEPLOY-README.md`：目录权限、SSH 隧道访问、备份恢复清单、`/healthz` 心跳监控、发布门禁与旧产物清理指引。

### 2. 离线 Key A 签名链（五步走）

所有离线发版操作均在维护者本机执行，**严禁将 `*.priv` 或 `key-a.enc.json` 上传至生产 VPS 或 Git 仓库**：

#### 第 1 步：生成离线发布密钥（Key A）
```bash
java -jar chiffon-updater-tools.jar keygen \
  --key-id maintainer-2026-01 \
  --out-dir /path/outside/git/chiffon-keys
```

#### 第 2 步：准备玩家配置 `config/chiffon-updater.json`
复制 [chiffon-updater.example.json](chiffon-updater.example.json) 至整合包 `config/chiffon-updater.json`，填入 `release_url`（HTTPS）、`trusted_keys`（Key A 公钥）、`allowed_hosts` 及可选的第二信任锚 `verify_url` / `verify_public_key`（Key B，**严禁与 Key A 相同**）。

#### 第 3 步：双目标构建（客户端清单 + 服务端 `server_index`）
支持使用可视化工作台在生产模式下生成待签名发布包（`READY_FOR_OFFLINE_SIGNING`），或使用 CLI 对现有 Packwiz 目录执行双目标构建：

```bash
# 零副作用预演分类与敏感文件检查
java -jar chiffon-updater-tools.jar build \
  --pack-dir /path/to/your-packwiz-dir \
  --base-url https://cdn.example.com/pack \
  --key-id maintainer-2026-01 \
  --dry-run

# 正式构建发布目录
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

常用构建增强选项：`--rehash`、`--announcement <file.json>`、`--body-zh-file <md>`、`--optional-groups <file.json>`、`--agreement <file.json>`、`--ffmpeg <file.json>`、`--mcef-runtime <file.json>`、`--emit-prefetch-urls <file>`（按体积降序导出自托管 CDN 预热 URL 清单，`--prefetch-min-bytes` 默认 `1048576`，传 `0` 包含全部自托管文件）；可在包根目录放置 `.chiffon-build.json` 定义 `exclude_paths` / `client_only_paths` / `server_only_paths` / `server_mods_dir` 与 `mcef_runtime`。

#### 第 4 步：离线签署 `release.json` 与去中心化引导链接
```bash
# 对 release.json 原始字节签名（生成 release.json.sig，严禁事后格式化 JSON！）
java -jar chiffon-updater-tools.jar sign \
  --release /path/to/release-output/release.json \
  --private-key /path/outside/git/chiffon-keys/maintainer-2026-01.priv

# （可选）签发 /.well-known/chiffon.json + .sig 与 chiffon:// 引导链接
java -jar chiffon-updater-tools.jar export-bootstrap \
  --private-key /path/outside/git/chiffon-keys/maintainer-2026-01.priv \
  --config /path/to/player-pack/config/chiffon-updater.json \
  --host dl.example.com \
  --out-dir /path/to/bootstrap-output
```

#### 第 5 步：上传静态站、发布门禁校验、CDN 预热与服务端同步
```bash
# 1a. 快速发布门禁（推荐在 push 前直连源站执行，避免批量 HEAD 触发 CDN 514，严格区分真 404 漏传与 5xx 瞬态，并导出公网 CDN 预热清单）
java -jar chiffon-updater-tools.jar verify \
  --release-url https://cdn.example.com/pack/release.json \
  --origin-url https://dl.example.com/pack \
  --head-only \
  --emit-prefetch-urls ./prefetch-urls.txt \
  --config /path/to/player-pack/config/chiffon-updater.json

# 1b. 全量回读校验签名链、双端索引与全部文件哈希（重大发版或排查损坏时使用）
java -jar chiffon-updater-tools.jar verify \
  --release-url https://cdn.example.com/pack/release.json \
  --config /path/to/player-pack/config/chiffon-updater.json

# 2. 原子增量同步服务端模组与配置（绝不触碰 world/ 与 server.properties）
java -jar chiffon-updater-tools.jar sync-server \
  --dir /srv/minecraft/main-server \
  --release-url https://cdn.example.com/pack/release.json \
  --config /path/to/player-pack/config/chiffon-updater.json

# 3. 定期安全清理旧版本孤立产物与空目录（默认 dry-run 仅预览；确认后追加 --apply 执行删除）
java -jar chiffon-updater-tools.jar prune \
  --pack-dir /srv/chiffon/pack \
  --keep-handshake-state /srv/chiffon/server/handshake-state.json
```

### 3. 启动生产模式 `HandshakeServer` 与工作台运维

复制 [chiffon-updater-server.example.json](chiffon-updater-server.example.json) 为 `/srv/chiffon/server/chiffon-updater-server.json`，填入 `trusted_keys`（Key A 公钥）、`admin_ui_enabled: true` 及可选的 `upstream`（通用 HTTPS 上游轮询）与 `cdn_signer`（`none` / `generic-hmac` / `url-type-a` / `url-type-d` / `header-token` / `s3-sigv4`）：

```bash
java -jar chiffon-server.jar --config /srv/chiffon/server/chiffon-updater-server.json
```

- **安全隔离红线**：
  - 生产模式下服务端严禁出现 `key_a_store_path` 或 `key-a.enc.json`（启动即硬拦截）。
  - 管理工作台监听 `127.0.0.1:8766`，推荐通过 SSH 隧道（`ssh -L 8766:127.0.0.1:8766 user@vps`）在本地浏览器打开 `http://127.0.0.1:8766/`，或经受信任反代并配置 `trust_proxy_headers: true` 与 `admin_allowed_hosts`。
  - 工作台与旧版 `/admin.html` 共享严格安全策略：无 CORS、强制 `X-Chiffon-Admin: 1` + 会话 `X-Chiffon-Csrf`、`HttpOnly; SameSite=Strict` 会话 Cookie、连续 5 次登录失败 15 分钟独立锁定、完整审计日志 `admin-audit.log`（永不记录明文口令/密钥）。
- **免重启日常运维能力**（工作台「发布与引导包 → 运维控制」或 CLI `push`）：
  - **一键维护模式**：Key B 即时重签握手，客户端启动进入维护拦截页，`/pack/auth` 返回 `503`。
  - **紧急热更公告**：无需重新签发 `release.json`，支持设置自动过期 TTL 或一键撤回。
  - **下载口令门禁与轮换**：仅限 HTTPS 生产模式启用，免重启轮换口令与双语提示。
  - **上游自动同步与 429 一键解封**：支持手动触发 `POST /api/admin/refresh` 与一键解封误触限流的玩家 IP。
  - **运维维护命令**：
    - 重置管理员口令（保留 Key B）：`java -jar chiffon-server.jar --config <path> --reset-admin-token`
    - 轮换 Key B（保留旧公钥于 `key-b.pub.previous`）：`java -jar chiffon-server.jar --config <path> --rotate-key-b`
- **通过 CLI 推送已签名版本与受控回滚**：
  ```bash
  export CHIFFON_ADMIN_TOKEN="<your-admin-token>"
  java -jar chiffon-updater-tools.jar push \
    --url https://hs.example.com \
    --release /path/to/release-output/release.json \
    --admin-token-env CHIFFON_ADMIN_TOKEN

  # 紧急受控回滚（仍强制校验 Key A 签名、清空宽限期 previous_release 并写入 admin-audit.log）：
  # 注意：已升级到更高版本的玩家仍受本地防降级基线保护；如需全服无感回退，推荐将旧内容以“版本号 +1”重新打包发布。
  java -jar chiffon-updater-tools.jar push \
    --url https://hs.example.com \
    --release /path/to/older-release/release.json \
    --allow-downgrade --reason "5.3.12 模组崩溃紧急回退" \
    --admin-token-env CHIFFON_ADMIN_TOKEN
  ```

---

## 多时代整合包工作台（1.7.10 / 1.20.1 Forge、Fabric、NeoForge、Vanilla）

自 `v0.3.0` 起，工作台与 `:core` 彻底解除 `1.21.1 + NeoForge` 硬绑定：

1. **运行环境声明（`EnvironmentSpec`）**：
   - 在首次配置向导或「外观、条款与动态背景」页可填写任意 `minecraft_version`（如 `1.7.10`、`1.20.1`、`1.21.1`、`26.1.2`、`26.3`）、`loader.type`（`neoforge` / `forge` / `fabric` / `vanilla`）、`loader.version` 以及可选的 `java_major`（留空时自动按 MC 版本推导建议：`<= 1.16` -> `Java 8`、`1.17–1.20.4` -> `Java 17`、`1.20.5–1.21.x` -> `Java 21`、`26.x+` -> `Java 25`）。
   - 对旧版 `0.1.x` / `0.2.x` NeoForge 客户端 100% 向下兼容：NeoForge 包发布时会在 `release.json` 的 `environment` 中同时保留旧版 `minecraft` / `neoforge_min` / `neoforge_max` / `java_min` 兼容字段，并并行输出新版标准化 `minecraft_version` / `loader: { type, version }` / `java_major` 字段。
2. **四时代本机目录只读扫描**：
   - 「从本机游戏目录导入」使用纯 JDK `ZipFile` 统一解析 `META-INF/neoforge.mods.toml`（NeoForge）、`META-INF/mods.toml`（1.13–1.20.1 Forge）、`fabric.mod.json`（Fabric）以及 1.7.10–1.12.2 常见非严格 JSON 的 `mcmod.info`（兼容 UTF-8 BOM、原始换行、尾逗号、`[...]` 数组与 `modList` 对象），损坏模组自动安全降级为文件名元数据而不中断扫描。
   - 扫描弹窗会清晰标出每个模组识别出的加载器与元数据来源，并自动识别 Fabric `environment == "server"`、Forge/NeoForge 侧端声明与 Modrinth `client_side == "unsupported"` 的纯服务端模组。
3. **Modrinth 动态加载器联动与老包直管建议**：
   - Modrinth 搜索与选版会自动按工作区当前的 `loader.type` 与 `mc_version` 过滤。
   - 对于 `1.7.10` / `1.12.2` 等 Modrinth 覆盖率较低的经典整合包或 `vanilla` 实例，优先通过「从本机游戏目录导入」或「上传本地模组 JAR」走本地直管链路，再配合下方通用分片压缩包加速下载。

---

## 通用分片压缩包（Generic Sharded Bundles）使用建议

在 SakuraFRP、局域网或高延迟公网环境下，整合包若包含大量散碎小文件（如未命中 Modrinth 的 1.7.10/1.20.1 老模组、`config/`、`kubejs/`、`defaultconfigs/`），逐个发起 HTTP 请求会产生显著建连开销。

- **配置位置**：进入工作台「配置与特殊文件 → 通用分片压缩包」，可开关自动分片并调整单分片目标上限（`4 ~ 32 MiB`，默认 `12 MiB`）。
- **确定性打包与智能拉取**：
  - 发布流水线自动将同作用域小文件按字典序打包为内容寻址的 `bundles/bundle-<sha16>.zip`，并在发布结果卡片展示生成的分片数与总体积。
  - 客户端同步规划器仅在某个分片内**缺失/变更文件数 >= 2** 时下载该分片；若仅缺 1 个小文件则直接单文件拉取，避免流量浪费。
  - 极旧客户端自动忽略 `bundles` 字段无缝降级；单分片校验失败时亦自动回退单文件拉取。
- **硬安全隔离边界**：不同 `optional_item_id` 的可选文件绝不混打入同一分片；`saves/` 存档与敏感文件永不进入分片；客户端与服务端分片严格隔离；解压侧强制整体 + 单文件双重 SHA-256 校验、防 Zip Slip / 符号链接 / Zip Bomb，并遵守 `preserve` 策略。

---

## L0 服务器首页（`chiffon-launcher.json`）与 L2 实时状态代理（`/api/v1/status`）

工作台左侧新增「服务器首页与状态（L0 / L2）」页面，用于统一配置服务器对外品牌身份、多频道 Profile 与游戏服实时在线人数探测：

1. **L0 静态展示文档（Key A 签名）**：
   - 配置 `server_id`、展示名称、标语、简介、对外进服地址（`game_endpoint`）、主题强调色、社群外链（外部链接强制 `https://`）、首页活动轮播与多频道 `profiles[]`（如正式服 / 测试服 / 活动服）。
   - **单机穿透模式**：发版时自动使用内存中已解锁的 Key A 签名 `chiffon-launcher.json(.sig)`，并在 `/.well-known/chiffon.json(.sig)`（保持 `schema_version = 1` 向下兼容）注入 `launcher` 指针。
   - **专业生产模式**：服务端绝不触碰 Key A，发版时仅将未签名的 `chiffon-launcher.json` 写入暂存包，在离线电脑执行：
     ```bash
     # 离线签署 chiffon-launcher.json（原始字节 Ed25519 签名）
     java -jar chiffon-updater-tools.jar sign \
       --launcher /path/to/release-output/chiffon-launcher.json \
       --private-key /path/outside/git/chiffon-keys/maintainer-2026-01.priv

     # 离线验签与结构检查
     java -jar chiffon-updater-tools.jar verify-launcher \
       --file /path/to/release-output/chiffon-launcher.json \
       --key-id maintainer-2026-01 \
       --public-key /path/outside/git/chiffon-keys/maintainer-2026-01.pub
     ```
     （注：`--launcher` 可作为 `--file` 的兼容别名使用。）
2. **L2 实时状态代理（`/api/v1/status`）与 Velocity 群组防重复计数**：
   - 在工作台配置静态探测白名单 `targets[]`（`id` / `name` / `host` / `port` / `enabled` / `primary`）与内存缓存 TTL（`5 ~ 120s`，默认 `20s`）。
   - **Velocity / BungeeCord 群组建议**：将总入口代理标记为 `primary = true`，后端子服保持 `primary = false`——顶层在线人数将仅汇总可达 `primary` 节点，防止“代理人数 + 子服人数”重复翻倍，同时仍保留各子服独立健康状态。
   - **本机诊断工具**：工作台每行目标均可点击「一键连通性测试」即时诊断；也可在终端运行纯 Java SLP 诊断命令：
     ```bash
     java -jar chiffon-updater-tools.jar status-probe --host 127.0.0.1 --port 25565
     ```
   - **三条不可退让的安全红线**：
     - L2 响应无签名且固定标注 `"advisory_only": true`，永不参与版本或更新裁决（在线裁决权 100% 锁死在 Key B 签名的 L1 `/pack/handshake`）；
     - 公网 `/api/v1/status` 仅接受可选白名单过滤 `?target=<id>`，拒绝任意 `host`/`port` 参数（防 SSRF），且响应体绝不暴露任何后端内网主机与端口；
     - 内置按目标隔离 TTL 缓存 + Single-Flight 并发合并防止打穿游戏服；当 L1 维护模式开启时自动覆盖响应为 `"MAINTENANCE"` 并停止对游戏服发起探测。

---

## 常见安全与发版最佳实践

- **密钥轮换**：生成新 Key A 后，先在一个过渡版本中将新旧两把公钥同时写入玩家 `trusted_keys`；待多数玩家升级后，再用新 Key A 签名后续版本并移除旧公钥。
- **易被游戏回写的配置文件**（如 FancyMenu、options.txt、fml.toml）：在工作台保持「首次下发保留修改 (`PRESERVE`)」或留在系统自动忽略清单中，避免触发玩家端更新循环熔断。
- **敏感凭据与第三方配置隔离**：Chiffon 硬拦截框架自身的私钥、密钥库与服务端运行配置（`*.priv`、`*.enc.json`、`*.pem`、`chiffon-updater-server.json`、`config/chiffon-updater-user.json` 等）；扫描与打包还会对词边界疑似凭据文件名（如 `azure-client-secret.json`、`bot_token.toml`，不误伤 `tokenizer.toml`/`secretshop.toml`）及含非空凭据值/私钥头的 `config/` 文件默认标记忽略且不打入通用分片，并在工作台导入预览弹窗中折叠列出全部被忽略项及原因（非红线项可核查后手动勾选纳入）。但 Chiffon 无法替服主审查所有任意模组的自定义凭据格式，发布前仍请人工核查自定义配置清单。
- **CI/CD 退出码**：`verify` 与 `sync-server` 成功返回 `0`，参数错误返回 `2`，运行或校验失败返回 `1`。
- **CLI 导出 `.mrpack` 引导包（`export-mrpack`）**：走 VPS / 命令行路径的服主可直接执行 `java -jar chiffon-updater-tools.jar export-mrpack --config config/chiffon-updater.json --release pack/release.json --out-dir ./out`，与单机工作台共享同一 `:core` 装配器，默认采用 Modrinth 官方引用模式（零本地 JAR 写入 `overrides/mods/`）；仅在断网或预发测试时显式附加 `--allow-local-updater-jar <path>`。

---

## 免责声明 (Disclaimer)

> **NOT AN OFFICIAL MINECRAFT PRODUCT. NOT APPROVED BY OR ASSOCIATED WITH MOJANG OR MICROSOFT.**
>
> 本项目并非 Minecraft 官方产品，未获得 Mojang 或 Microsoft 的批准，亦与 Mojang 或 Microsoft 无任何隶属或关联关系。
