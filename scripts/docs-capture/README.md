# Chiffon Updater 文档 WebUI 自动截图流水线

本目录提供可一键重跑的 WebUI 截图脚本，用于在调整工作台视觉样式或界面文案后，自动刷新 `docs/assets/webui-*.png`，无需逐一修改文档正文。

## 一条命令全量重跑

前置条件：本机已安装 **Java 21+**、**Node.js 20+**，以及系统浏览器（Google Chrome 或 Microsoft Edge），并已构建 `server/build/libs/chiffon-server.jar`（如未构建，可先在仓库根目录执行 `./gradlew :server:shadowJar` 或 `./gradlew dist`）。

在仓库根目录执行：

```bash
cd scripts/docs-capture
npm install
npm run capture
```

运行完成后，脚本会自动：
1. 在 `.test/docs-sandbox/` 下构造干净的虚构整合包（`Clover SMP 2.4.0`）与模拟客户端资源，不触碰任何真实实例。
2. 分别以 `standalone` 与 `production` 模式启动临时 `chiffon-server.jar`（独立随机/隔离端口）。
3. 使用 headless 浏览器以 `1440×900`、`deviceScaleFactor: 2` 固定视口遍历工作台界面，输出全部 18 张 `docs/assets/webui-*.png`。
4. 退出前自动停止所有临时服务端与浏览器进程，并保留脱敏校验结果。

## 可选环境变量与参数

| 环境变量 | 说明 | 默认值 |
|---|---|---|
| `PLAYWRIGHT_CHROME_PATH` | 手动指定本机 Chromium / Chrome / Edge 可执行文件路径 | 自动依次尝试 `channel: 'chrome'`、`channel: 'msedge'` 与默认 Playwright Chromium |
| `CHIFFON_SERVER_JAR` | 指定 `chiffon-server.jar` 路径 | `<仓库根目录>/server/build/libs/chiffon-server.jar` |
| `CAPTURE_STANDALONE_PORT` | 单机模式临时下载端口 | `18765` |
| `CAPTURE_STANDALONE_ADMIN_PORT` | 单机模式临时工作台端口 | `18766` |
| `CAPTURE_PRO_PORT` | 生产模式临时握手端口 | `18775` |
| `CAPTURE_PRO_ADMIN_PORT` | 生产模式临时工作台端口 | `18776` |

命令行也支持覆盖 JAR 路径：

```bash
node capture.mjs --jar ../../build/dist/chiffon-updater-0.3.5-rc.1/admin/chiffon-server.jar
```

## 目录保护红线

- 本脚本**仅**写入 `docs/assets/webui-*.png`。
- 本脚本**严禁**修改、覆盖或清理以下目录中的文件：
  - `docs/assets/providers/`（人工脱敏云服务商控制台截图）
  - `docs/assets/client/`（Minecraft 游戏客户端实机截图）
  - `docs/assets/launcher/`（规划中 Chiffon Launcher 截图预留目录）
- 请勿将 `scripts/docs-capture/node_modules/` 或 `.test/` 提交至 Git（已在根目录 `.gitignore` 中忽略）。
