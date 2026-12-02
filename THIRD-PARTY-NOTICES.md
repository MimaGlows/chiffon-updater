# Third-Party Notices / 第三方组件与格式兼容声明

## 1. 零打包第三方运行时依赖声明（Zero Bundled Runtime Dependencies）

本项目产出的全部三大最终分发 JAR 均基于 **纯 Java 21 标准库** 实现，**未打包任何第三方运行时依赖**：

| 分发产物 | 内部组成 | 打包的第三方运行时依赖 |
|---|---|---|
| `chiffon-updater-1.21.1-0.1.0.jar` | `:neoforge` + 内嵌自研 `:core` 与 `chiffon-helper.jar` | **无（0 个）**（MCEF 仅在运行时按需通过反射可选对接，未打包） |
| `chiffon-server.jar` | `:server` + `:core` | **无（0 个）** |
| `chiffon-updater-tools.jar` | `:cli` + `:server` + `:core` | **无（0 个）** |

---

## 2. 仓库、构建、测试及宿主运行期外部组件

以下外部组件仅随源码仓库提供或用于编译、测试与游戏宿主运行期，**不会**被打包进本项目的分发 JAR 中：

| 组件名称 | 用途范围 | 开源许可证 |
|---|---|---|
| **Gradle Wrapper** (`gradle/wrapper/gradle-wrapper.jar`) | 源码仓库附带的构建引导工具 | Apache License 2.0 (`Apache-2.0`) |
| **NeoForge** & **ModDevGradle** (`net.neoforged.moddev`) | Minecraft 1.21.1 模组构建插件与宿主运行框架 | GNU Lesser General Public License v2.1 (`LGPL-2.1`) |
| **SLF4J** | 由 Minecraft / NeoForge 宿主提供的日志门面 | MIT License (`MIT`) |
| **JUnit 5** (`org.junit:junit-bom`) | 仅 `testImplementation` / `testRuntimeOnly` 单元测试 | Eclipse Public License 2.0 (`EPL-2.0`) |

---

## 3. Packwiz 格式兼容声明与致谢

本项目在 `:core` 与 `:cli` 模块中以纯 Java 21 独立实现了面向 **Packwiz** 格式规范（`pack.toml`、`index.toml`、`.pw.toml`）的解析器与清单生成器，未移植或包含 `packwiz` / `packwiz-installer` 项目的源代码。

感谢 Packwiz 社区提供的开放整合包清单格式设计。**Chiffon Updater** 为独立开源项目，与 Packwiz 官方项目及其维护者无任何官方隶属或背书关系。
