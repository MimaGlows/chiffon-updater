# 域名与 CDN 通用配置指南

本指南面向使用「专业生产模式」的服主，说明如何将整合包静态资源接入任意 CDN 服务商（不绑定特定云厂商），在大幅降低源站带宽成本的同时，保证更新清单实时生效、不发生旧清单缓存错乱。如果您仅使用单机内网穿透或局域网联机，可以跳过本文。

> **核心原则（务必牢记）：** **只有静态包/资源域名适合套 CDN，握手服务域名（如 `handshake.example.com`）绝对不要套 CDN。** 握手接口承担实时版本校验、维护模式、紧急公告与带 Nonce 的动态签名响应，套上 CDN 会导致响应被缓存或客户端真实 IP 丢失，从而引发验签失败和误限流。

---

## 开始前准备

开始配置前，请准备好以下资源与信息：

- **一个您拥有 DNS 管理权的主域名**（下文统一以保留域名 `example.com` 演示），规划好以下分工：
  - **静态源站域名**（如 `pack.example.com`）：指向您的 VPS（Caddy / Nginx 暴露 `/pack/*`）或对象存储桶。
  - **对外 CDN 加速域名**（如 `cdn.example.com`）：挂在静态源站前，供玩家高速下载整合包文件。
  - **握手服务域名**（如 `handshake.example.com`）：直接解析到您的 VPS（DNS-Only / 灰云 / 不走 CDN），专门承接 `/pack/handshake` 动态握手与鉴权。
- **已部署好的静态源站**：已能通过 HTTPS 正常访问 `https://pack.example.com/pack/release.json`（可通过工作台生成的 `Caddyfile` 与 `docker-compose.yml` 一键部署，见 [快速上手 · 阶段 4](../getting-started/quickstart.md)）。
- **关于 ICP 备案的中立说明**：仅当您选择使用**中国内地（大陆）加速节点**时，按当地法规域名必须完成 ICP 备案；如果您选择**海外/全球加速节点**（例如 Cloudflare 或各云厂商的海外节点），则**无需 ICP 备案**，按您的玩家地域分布自主选择即可。

先看清三域名分工与 CDN 缓存分流逻辑：

```mermaid
flowchart LR
    Player["玩家客户端（Chiffon Updater）"] -- "1. 实时版本检查 / 紧急公告 / 口令鉴权" --> HS["握手服务域名<br/>handshake.example.com<br/>【严禁套 CDN，直连 VPS】"]
    Player -- "2. 拉取清单与静态分片" --> CDN["CDN 加速域名<br/>cdn.example.com"]
    CDN -- "规则 A：不缓存 / 极短 TTL<br/>release.json / .sig / chiffon.json" --> Origin["静态源站<br/>pack.example.com<br/>（VPS 或对象存储）"]
    CDN -- "规则 B：长期缓存（30~365 天）<br/>blobs/* / bundles/* / files/*" --> Origin
    HS -. "单副本运行 chiffon-server.jar" .- VPS["您的云服务器（VPS）"]
```

---

## 分步操作（6 步通用流程）

不同服务商的后台界面布局各异，但底层逻辑完全一致，均可按以下 6 步完成：

### 第 1 步：在 CDN 控制台添加加速域名与源站

1. 在您选用的 CDN 控制台新增一条加速域名（例如 `cdn.example.com`），业务类型选择「静态文件下载 / 静态加速」。
2. **源站配置**：将回源源站指向您的静态源站域名 `pack.example.com`（或对象存储源站域名），回源协议选择 **HTTPS**（与源站保持一致，避免明文回源），回源 Host 设为源站域名。
3. 提交后，记下 CDN 平台为您分配的 **CNAME 目标地址**。

> **预期结果**：控制台显示加速域名已创建，并给出待配置的 CNAME 记录值。

---

### 第 2 步：在 DNS 解析商添加 `CNAME` 记录

1. 打开您的域名 DNS 解析控制台。
2. 为 `cdn.example.com` 添加一条 `CNAME` 记录，指向第 1 步拿到的 CDN 目标地址。
3. **再次核对握手服务域名**：确保 `handshake.example.com` 使用 `A` / `AAAA` 记录**直接指向您的 VPS 公网 IP**，如果使用兼具 DNS 与代理功能的服务商（如 Cloudflare），务必将 `handshake.example.com` 的代理状态设为 **仅 DNS（灰云）**，不要开启 CDN 代理。

> **预期结果**：在终端运行 `nslookup cdn.example.com` 或 `dig cdn.example.com` 能看到 CNAME 已指向 CDN 节点；`handshake.example.com` 直接解析为您的 VPS IP。

---

### 第 3 步：开启 HTTPS / TLS 并强制跳转

1. 在 CDN 控制台为 `cdn.example.com` 申请免费 TLS 证书或上传您自己的证书，开启 **HTTPS 访问**。
2. 开启 **HTTP 强制跳转 HTTPS**，并将最低 TLS 版本设为 `TLS 1.2` 及以上（Chiffon Updater 客户端默认要求 HTTPS 加密链路）。

> **预期结果**：浏览器访问 `https://cdn.example.com/.well-known/chiffon.json` 能正常看到证书有效，无安全警告。

---

### 第 4 步：配置缓存规则分流（最关键一步）

为什么不能对整个站点一刀切“全站缓存 30 天”？因为 Chiffon 的文件天然分成两类：**入口清单会随每次发版覆盖更新，而内容寻址分片一旦生成永不改变**。如果清单被长时间缓存，您发了新版本后玩家几小时内都刷不到，甚至拿到“新清单配旧签名”的错乱组合导致验签失败。

请按优先级添加以下两类缓存规则（顺序上让精确规则优先于通配规则）：

| 规则类别 | 匹配路径 / 后缀 | 建议缓存 TTL | 原因说明 |
| :--- | :--- | :--- | :--- |
| **入口清单与签名（不缓存或极短缓存）** | `/.well-known/chiffon.json`、`/.well-known/chiffon.json.sig`、`/pack/release.json`、`/pack/release.json.sig`、`/pack/chiffon-launcher.json`、`*.sig` | `0 秒`（不缓存）或 `≤ 60 秒` | 每次发版都会原地覆盖；不缓存可确保清单与 `.sig` 签名始终成对一致。 |
| **不可变内容文件（长期缓存）** | `/pack/blobs/*`、`/pack/bundles/*`、`/pack/files/*` | `30 天` – `365 天` | 路径含内容哈希或版本隔离，发布后永不修改，长缓存可让 CDN 命中率达到 95% 以上，大幅省回源费。 |

> **预期结果**：用 `curl -I` 检查 `release.json` 响应头，能看到未长时间缓存；检查 `bundles/` 或 `files/` 下的文件能看到边缘节点缓存命中（如 `HIT`）。

---

### 第 5 步：配置防刷与用量保护

按流量计费的国内 CDN 一旦遭遇恶意盗刷，可能在一夜之间产生高额账单。上线前务必在控制台补齐基础防护：

1. **用量封顶 / 带宽上限**：开启「带宽封顶」或「流量/账单阈值自动停服/切回源站」，把风险锁定在可承受预算内。
2. **单 IP 频率限制**：对单 IP 每分钟请求数（QPS）设置合理阈值，防止脚本高频扫目录。
3. **防盗链签名（可选）**：如果玩家规模较大且担心外泄盗刷，可在 `chiffon-updater-server.json` 中启用 `cdn_signer`（支持 `url_type_a`、`url_type_d`、`s3_sigv4`、`header_token`、`timestamp_hmac` 等通用策略，由握手服务动态签发短时效下载链接）。

> **预期结果**：控制台已启用带宽/流量封顶与单 IP 限频，异常流量可自动熔断。

---

### 第 6 步：发版后手动刷新清单缓存并回填验证

1. 每次在维护者本机签名并上传新版文件后（务必**先传 `blobs/`、`bundles/`、`files/` 等内容文件，最后再覆盖 `release.json` 与 `release.json.sig`**），如果您为清单设置了短缓存（如 60 秒），前往 CDN 控制台的「缓存刷新」对以下 URL 执行一次 **URL 刷新**：
   - `https://cdn.example.com/pack/release.json`
   - `https://cdn.example.com/pack/release.json.sig`
2. 刷新完成后，在本机执行 CLI 端到端验签回读确认：

```bash
java -jar chiffon-updater-tools.jar verify \
  --url https://cdn.example.com/pack/release.json \
  --public-key /secure/chiffon-keys/clover-2026.pub
```

3. 确认无误后，确保工作台 **设置 → 重新运行配置向导**（第 3 步）中的「玩家对外更新地址」已填写为 `https://cdn.example.com`。

> **预期结果**：`verify` 返回校验通过（退出码 `0`），玩家端重启游戏后即可通过 CDN 节点高速拉取新版本。

---

## 常见服务商菜单名对照表

不同服务商的后台术语略有差异，您可以按这张对照表快速定位上述 6 步对应的配置入口：

| 通用配置项 | Cloudflare | 阿里云 CDN | 腾讯云 CDN |
| :--- | :--- | :--- | :--- |
| **添加域名与回源** | DNS 记录（开启橙云代理） / Origin Rules | 域名管理 → 添加域名 → 回源配置 | 域名管理 → 添加域名 → 回源配置 |
| **握手域名绕过 CDN** | DNS 记录关闭代理（设为 **仅 DNS / 灰云**） | 不将握手域名加入 CDN，直接 DNS 解析到 VPS IP | 不将握手域名加入 CDN，直接 DNS 解析到 VPS IP |
| **HTTPS 与证书** | SSL/TLS → 加密模式设为 **完全（严格）** + 边缘证书 | HTTPS 配置 → 开启 HTTPS 证书 + 强制跳转 | HTTPS 配置 → 证书配置 + 强制跳转 |
| **缓存规则分流** | Caching → **Cache Rules**（按路径设置 Bypass / Edge TTL） | 缓存配置 → **缓存过期时间**（按目录/路径设置权重与 TTL） | 缓存配置 → **节点缓存过期配置**（按路径/文件类型设置规则） |
| **防刷与用量封顶** | Security → **Rate Limiting Rules**（免费版即不按流量计费） | 带宽封顶配置 + 安全防护 → 访问控制 / QPS 限频 | 访问控制 / **用量封顶配置** + 单 IP 访问限频 |
| **刷新清单缓存** | Caching → Configuration → **Purge Cache**（Custom Purge） | 刷新预热 → **刷新**（按 URL 刷新） | 缓存刷新 → **URL 刷新** |

---

## 最佳实践

- **先传内容文件，最后覆盖清单与签名**：无论您用 `rsync`、S3 客户端还是对象存储同步工具，务必把 `release.json` 和 `release.json.sig` 留在最后一步覆盖，防止CDN 在上传中途回源拉到不完整的新版清单。
- **同时给 `release.json` 和 `.sig` 配 0 秒缓存**：把这两个极小的文件设为不缓存，几乎不增加源站带宽开销，却能彻底消除发版后“清单是新的、签名还是旧的”所导致的验签报错。
- **使用 Cloudflare 时把 SSL/TLS 设为「完全（严格）」**：不要选「灵活（Flexible）」，否则会出现源站 Caddy 强制跳 HTTPS 导致的重定向循环（`ERR_TOO_MANY_REDIRECTS`）。
- **大服发版前可对大压缩分片做一次预热**：开服或大版本更新前 10 分钟，如果 CDN 支持「URL 预热」，可以提前把新生成的 `bundles/` 压缩片预热到边缘节点，避免百人同时进服瞬间把回源带宽打满。

---

## 注意事项与限制

- **握手域名误套 CDN 的典型症状**：如果玩家频繁报握手失败、维护模式关了半小时还提示维护中、或者一个人输错口令全服都被锁 IP，请第一时间检查 `handshake.example.com` 是否误套了 CDN。
- **开启 CDN 鉴权时注意时钟同步**：如果您启用了基于时间戳的 CDN 防盗链签名（如 `url_type_a` / `url_type_d` / `s3_sigv4`），请确保运行 `chiffon-server.jar` 的 VPS 已开启 NTP 自动校时，时间偏差超过几分钟会导致 CDN 拒绝签发出的链接。
- **忽略查询参数缓存设置需谨慎**：如果启用了带 URL Query 参数的防盗链鉴权，切勿在 CDN 缓存规则里忽略鉴权参数或错误地将鉴权错误页（403/404）长缓存，建议关闭 4xx/5xx 状态码缓存或将错误码缓存设为 `0 秒`。

---

## 常见问题问答（FAQ）

**Q: 发版后 `verify` 报错提示“Ed25519 signature verification failed”，但我在本机验签明明是好的，为什么？**
A: 绝大多数情况是 CDN 缓存了旧的 `release.json` 或旧的 `release.json.sig`，导致客户端拿到了“新清单 + 旧签名”（或反之）。请前往 CDN 控制台同时刷新 `release.json` 与 `release.json.sig` 的 URL 缓存，并把它们的缓存规则改为 `0 秒` 不缓存。

**Q: 我的小服只有 20 来人，但我有 VPS 和域名，必须接 CDN 吗？**
A: 不必。如果 VPS 带宽够用，完全可以让玩家直连静态源站 `https://pack.example.com`（向导第 3 步取消勾选「静态文件接入 CDN 加速」即可）。因为大部分 Modrinth 模组本身不走您的服务器，20 人小服直连静态源站通常毫无压力。

**Q: 使用 Cloudflare 免费版时，为什么上传大整合包或下载大文件偶尔被限速或中断？**
A: 免费版海外节点对中国内地部分运营商晚高峰可能存在线路抖动；此外请注意遵循对应服务商的服务条款中关于大体积非网页二进制分发的限制。如果您的玩家集中在国内且自托管内容很大（例如超过几百 MB 的自制材质/模型），建议把大文件尽量拆分为已上架 Modrinth 的公开模组，或选用带用量封顶的国内合规对象存储与 CDN。
