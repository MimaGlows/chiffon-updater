# 命令行工具与离线签名参考

本参考手册列出 `chiffon-server.jar`（服务端与可视化工作台）与 `chiffon-updater-tools.jar`（维护者离线签名与运维 CLI）的真实子命令与常用参数。所有命令均只需 **Java 21+**，零第三方运行时依赖。

> **提示：** 任意子命令后追加 `--help` 均可查看该版本最完整的实时参数说明。

---

## 一、`chiffon-server.jar`（服务端与工作台）

`chiffon-server.jar` 支持三种运行入口：单机可视化模式、生产配置模式、以及生产部署模板生成。

### 1. 单机穿透可视化模式（`standalone`）

适合普通服主与整合包作者，首次启动自动创建隔离的配置文件、`data/` 与 `pack/` 目录：

```bash
java -jar chiffon-server.jar standalone [--data-dir <目录>] [--port 8765] [--admin-port 8766] [--open-browser]
```

| 参数 | 说明 | 默认值 |
| :--- | :--- | :--- |
| `--data-dir <目录>` | 存放配置文件、`data/` 与 `pack/` 的根目录 | `./chiffon-standalone` |
| `--port <端口>` | 玩家更新下载 TCP 端口（注意：不是 MC 游戏端口 `25565`） | `8765` |
| `--admin-port <端口>` | 仅限 `127.0.0.1` 本机访问的工作台端口 | `8766` |
| `--open-browser` | 启动后尝试自动在默认浏览器打开工作台 | 关闭 |

### 2. 指定配置文件运行（`--config`，含运维维护指令）

用于专业生产模式启动，或对已有实例执行口令重置 / Key B 轮换：

```bash
java -jar chiffon-server.jar --config <path/to/chiffon-updater-server.json> [--reset-admin-token] [--rotate-key-b]
```

| 参数 | 说明 |
| :--- | :--- |
| `--config <路径>` | 指定服务端 JSON 配置文件路径（参考 `docs/chiffon-updater-server.example.json`） |
| `--reset-admin-token` | 轮换管理口令哈希（`admin-token.json`），**严格保留 Key B 与整合包数据**，打印新口令后退出 |
| `--rotate-key-b` | 生成新的 Key B 密钥对（备份旧公钥）并打印迁移指纹，完成后退出 |

### 3. 一键生成生产部署模板（`init`）

无需启动工作台即可直接生成带 HTTPS 自动签发配置的 `Caddyfile`、`docker-compose.yml` 与 `DEPLOY-README.md`：

```bash
java -jar chiffon-server.jar init \
  --static-domain pack.example.com \
  --handshake-domain handshake.example.com \
  --cdn-domain cdn.example.com \
  --out-dir ./deploy-kit
```

| 参数 | 说明 | 默认值 |
| :--- | :--- | :--- |
| `--static-domain <域名>` | 静态源站域名（托管 `/pack/*`），**必填** | — |
| `--handshake-domain <域名>` | 握手服务域名（**严禁套 CDN**），**必填** | — |
| `--use-cdn` / `--no-cdn` | 声明静态源站是否挂载在 CDN 后方 | `--no-cdn` |
| `--cdn-domain <域名>` | 对外 CDN 加速域名（传入时自动启用 `--use-cdn`） | 无 |
| `--data-dir <路径>` | 容器挂载的服务器数据目录 | `/srv/chiffon/server` |
| `--pack-dir <路径>` | 容器挂载的静态整合包目录 | `/srv/chiffon/pack` |
| `--uid <int>` / `--gid <int>` | 容器运行用户 UID / GID | `1000` / `1000` |
| `--port <int>` / `--admin-port <int>` | 握手端口 / 回环管理端口 | `8765` / `8766` |
| `--out-dir <目录>` | 将 3 个模板文件写入指定目录（省略时直接打印到标准输出） | 标准输出 |

---

## 二、`chiffon-updater-tools.jar`（维护者离线签名与运维 CLI）

`chiffon-updater-tools.jar` 供专业服主在维护者离线本机或自动化脚本中调用，共提供 12 个子命令：

| 子命令 | 用途 |
| :--- | :--- |
| `keygen` | 在离线环境生成 Ed25519 发布签名密钥对（Key A）；自动拒绝写入任何 Git 仓库内部 |
| `build` | 运行发布前预检并构建内容寻址静态产物与 `release.json` |
| `sign` | 使用 Key A 对 `release.json`（或实验性 `chiffon-launcher.json`）的**原始字节**执行离线 Ed25519 签名，输出 `.sig` |
| `export-bootstrap`（别名 `export-uri`） | 生成并离线签名 `/.well-known/chiffon.json` + `.sig`，同时打印可分享的 `chiffon://` 引导链接 |
| `export-mrpack` | 导出 `.mrpack` 玩家引导包（默认强制 `modrinth_official` 官方引用，仅显式传 `--allow-local-updater-jar` 时打包本地 JAR） |
| `verify` | 端到端回读校验线上 HTTPS（或本机回环 HTTP）发布的签名链、CDN 鉴权与全部文件哈希 |
| `verify-launcher` | 离线校验实验性 L0 `chiffon-launcher.json` 的 Key A 签名与 Schema |
| `status-probe` | 使用纯 Java TCP SLP 探测 Minecraft 服务器状态，供运维诊断 |
| `sync-server` | 校验已签名的发布清单，并按 `server_index` 同步专用游戏服务端目录 |
| `prune` | 安全预览或清理静态发布目录 `pack/` 中已不再被引用的历史旧产物与空目录 |
| `push` | 将已签名发布指针、紧急公告或下载口令配置推送到 `HandshakeServer`（或导出静态 `handshake.json`） |
| `serve` | 直接运行内置 Java 21 `HandshakeServer` |

---

## 三、专业生产模式高频离线命令示例

以下示例均使用保留域名与中立路径占位符，请替换为您的实际域名与本机离线安全目录（**不要把 `.priv` 放进 Git 仓库内**）：

### 1. 生成离线 Key A 密钥对

```bash
java -jar chiffon-updater-tools.jar keygen \
  --key-id clover-2026 \
  --out-dir /secure/chiffon-keys
```

### 2. 离线签名工作台生成的待签名 `release.json`

```bash
java -jar chiffon-updater-tools.jar sign \
  --release ./staging-2.4.0/release.json \
  --private-key /secure/chiffon-keys/clover-2026.priv
```

> **注意：** `sign` 命令严格读取 `release.json` 的未改写原始字节并输出同名 `.sig` 文件，切勿在签名后再用编辑器格式化或修改 `release.json` 的换行符。

### 3. 生成并签名 `chiffon.json` 与 `chiffon://` 引导链接

```bash
java -jar chiffon-updater-tools.jar export-bootstrap \
  --private-key /secure/chiffon-keys/clover-2026.priv \
  --pack-name "Clover SMP" \
  --key-id clover-2026 \
  --release-url https://cdn.example.com/pack/release.json \
  --verify-url https://handshake.example.com/pack/handshake \
  --verify-public-key "<您的 Key B 公钥 Base64>" \
  --verify-required \
  --out-dir ./bootstrap-out
```

将输出的 `chiffon.json` 与 `chiffon.json.sig` 上传至静态站点的 `/.well-known/` 目录。

### 4. 导出 `.mrpack` 玩家引导包

```bash
# 标准模式（待 Chiffon Updater 本体上架 Modrinth 后默认使用；您的整合包本身无需上架 Modrinth）
java -jar chiffon-updater-tools.jar export-mrpack \
  --release ./staging-2.4.0/release.json \
  --pack-name "Clover SMP" \
  --pack-version 2.4.0 \
  --release-url https://cdn.example.com/pack/release.json \
  --public-key /secure/chiffon-keys/clover-2026.pub \
  --key-id clover-2026 \
  --out ./Clover-SMP-2.4.0-bootstrap.mrpack

# Modrinth 审核通过前（或离线环境）：显式加入自行下载的本地更新器 JAR 正常导出引导包
java -jar chiffon-updater-tools.jar export-mrpack \
  --release ./staging-2.4.0/release.json \
  --pack-name "Clover SMP" \
  --pack-version 2.4.0 \
  --release-url https://cdn.example.com/pack/release.json \
  --public-key /secure/chiffon-keys/clover-2026.pub \
  --key-id clover-2026 \
  --allow-local-updater-jar ./player/chiffon-updater-1.21.1-neoforge-0.3.5-rc.1.jar \
  --out ./Clover-SMP-2.4.0-local-test.mrpack
```

### 5. 上线后端到端验签回读

```bash
java -jar chiffon-updater-tools.jar verify \
  --url https://cdn.example.com/pack/release.json \
  --public-key /secure/chiffon-keys/clover-2026.pub
```

### 6. 定期清理历史无用旧分片

```bash
# 先预览将被清理的旧文件（默认干跑）
java -jar chiffon-updater-tools.jar prune --help
```

查看当前版本精确参数后先做预览，确认无误再执行删除。
