# 1. 系统总览与技术栈定稿

> **产品定位**：PolarArk 是一款跨平台**运维、简易无探针监控、数据管理、多 ER 关系图与安全基线检测加固（M7）**工作台，按前后端分层对齐职责：**表现层 100% TypeScript（SolidJS 1.9.20），后端核心与全部内置驱动 100% Rust**（全周期单仓 Monorepo，无 Go 工具链、无常驻产品侧车进程、无运行时按需下载加载的外部数据库驱动）。

---

## 一、设计哲学与四类安全边界

1. **统一 Rust 核心与原生例外白名单**
   - 核心协议、零知识密码库、连接调度与数据库驱动优先使用纯 Rust 实现；
   - 显式登记并白名单管理少量随 crate 自带的 C/汇编组件（`rusqlite` `bundled`、`ring`、`wasmtime` shim、`sqlparser` `psm`）及平台宿主组件（如系统 WebView / ArkWeb），原生依赖白名单按**目标平台**和**构建 Profile**生效，覆盖传递依赖与构建依赖；
   - 严禁引入 `openssl*`、`aws-lc*`、`cmake`、`bindgen`、`libdbus-sys`、`taos-sys`（`libtaos`）、`odpi*`、`oracle`、`sibyl`、`freerdp*`、`libvnc*`、`gmssl`、C ODBC/`libdodbc` 或未经登记的 `pkg-config` 系统库；
   - 桌面直装版（`desktop-direct`）用户主动启动的本地 Shell 须运行于独立受控进程且不继承数据库凭据，与“无常驻产品侧车进程”一致。
2. **四类技术与权限边界（不得混淆）**
   - **主二进制与内置驱动**：承载核心协议、会话、加密存储、审计、授权与内置 Rust 驱动；连接层严格核验 TLS 主机名/证书、SSH 主机公钥及远程桌面安全模式，前端 WebView 仅能通过窄权限 IPC 访问核心，严禁远端内容/富文本/地图瓦片继承本机命令权限。
   - **受版本控制的封闭规则包（`.pkp`）**：M7 安全基线规则、数据库方言补充模板、EPSG 坐标字典均采用封闭 Schema——**仅允许引用客户端预置检查器或动作 ID + 类型化参数 + 资源配额**，严禁任意脚本、SQL 或 Shell 注入（含间接调用路径）。
   - **WASI 0.2 插件（`wasmtime`）**：仅用于企业/用户自定义扩展（如私有 HTTP 文件连接、自定义格式转换），遵循默认拒绝权限与显式 Capability 白名单，且**严禁直接获得原始数据库凭据**；第三方签名插件下载安装仅在 `desktop-direct` 开放，商店版仅允许加载随包预置模块。
   - **平台外壳与本地 Shell 桥接**：仅 `desktop-direct` 编译并包含本地 Shell 与串口/USB 能力；桌面商店版（`desktop-store`）与移动端（`mobile-store`）在编译期通过 Cargo Feature 彻底剔除相关代码与权限声明。
3. **关于前端 `pnpm` / Node.js**：`Node.js + pnpm + Vite` **仅在开发构建期运行**，将 SolidJS/TS 编译为静态资源内嵌进 Rust 原生二进制；**最终用户运行期零 Node.js、零 pnpm 进程**，直接调用系统原生 WebView。
4. **简易无探针监控（Agentless Monitoring）**：
   - 通过独立静默 SSH `exec` 通道（不向用户交互终端注入命令或污染历史）以 2–5 秒间隔只读采集主机 CPU、内存、负载、磁盘、网络与 Top 进程；数据源复用连接执行只读状态查询（如 `SHOW GLOBAL STATUS`、`pg_stat_activity`、`INFO`、`_cluster/health`、`serverStatus`、`SHOW QUERIES`）。
   - 仅保留客户端运行期内存环形缓冲（最近 15–30 分钟实时视图），标签页切至后台自动暂停采样；不做 7×24 长期后台守护与历史时序库。
5. **安全基线检测与加固边界（M7）**：
   - 每条控制项严格分离只读 `audit`（零远端配置变更）与可选确认式 `remediation`（输出修改方案、配置 Diff、风险等级、自动备份路径、语法预检与可记录恢复路径，默认不自动执行）；
   - 仅承诺规则库明确标记且可技术验证的检查项，记录不可自动判定条件与人工复核项，**不以扫描通过率替代 CIS / ISO 27001 / NIS2 / 等保 2.0 整体合规认证**。
6. **`unsafe` 边界**：全仓强制执行 `unsafe_code = "deny"`、`unsafe_op_in_unsafe_fn = "deny"`、`clippy::undocumented_unsafe_blocks = "deny"` 与 `clippy::multiple_unsafe_ops_per_block = "deny"`；`unsafe` 只允许出现在明确列出的平台模块里——`crates/core-crypto::mem_guard` 与 `apps/tauri/src/platform/`（平台剪贴板与系统调用封装）——模块级优先使用 `#[expect(unsafe_code, reason = "...")]` 且每个独立 `unsafe {}` 块逐处附 `// SAFETY:` 注释；其余模块零容忍。
7. **Rust 2024 / 1.100.1 编码与契约基线**：
   - 库 crate（`crates/*`、`drivers/*`）公开 API 一律使用 `thiserror` 结构化错误枚举，禁止暴露 `anyhow::Error`（`anyhow` 仅限 `apps/*` 顶层入口与测试）；
   - 敏感密钥与凭据使用强类型 Newtype 包装，禁止 `#[derive(Debug)]`（必须手写脱敏 `Debug`），`#[tracing::instrument]` 默认 `skip_all` 防日志泄密；
   - `crates/plugin-abi` 异步 Trait 若需动态分发须显式采用 `dyn` 兼容模式（`BoxFuture` / `async-trait`）或静态 `enum` 分发（原生 AFIT 不支持 `dyn Trait`）；
   - 统一 Rust 2018+ 模块布局（`foo.rs` + `foo/`，不再新增 `mod.rs`），内部实现默认 `pub(crate)`，优先使用 `#[expect(..., reason = "...")]` 替代 `#[allow(...)]`；
   - Cargo Profile 裁剪校验按独立 `-p ... --no-default-features --features <profile>` 执行以防 feature unification 漏检；构建产物脚本通过 `--message-format=json` 获取路径并兼容 `v0` 符号修饰。

---

## 二、两层扩展形态与三套构建 Profile / 十渠道 Matrix

### 1. 两层架构收敛

- **第 1 层（全量内置纯 Rust 核心与驱动，单仓 Cargo Feature 管理）**：
  - 静态编译预置运维（SSH/SFTP、RDP `ironrdp`、VNC `noVNC` 代理、无探针主机监控、直装版 `serial2-tokio`）、M7 基线核心引擎与规划内的 14+ 款数据引擎/空间适配器；
  - 依据实际回归验证划分为 **L1（预览/实验）→ L2（核心能力与事务真机回归，事务仅适用于具备事务语义的引擎）→ L3（生产认证矩阵）** 成熟度等级；
  - 移动端通过逐渠道允许的 Feature 清单默认仅编入高频轻量驱动（SQLite / MySQL & MariaDB / PostgreSQL / Redis / Elasticsearch / TDengine WS）并受包体预算检查门禁约束。
- **第 2 层（轻量 Ed25519 签名 `.pkp` 扩展包）**：
  - **纯声明式封闭规则包**：M7 安全基线规则（同仓独立目录与独立签名流水线先行孵化）、方言查询模板、EPSG 坐标字典；默认随包预置，仅在逐渠道确认政策合规后开放远程热更新；
  - **WASM 沙箱插件（`wasmtime` WASI 0.2）**：桌面采用 Cranelift JIT，移动/鸿蒙采用显式启用 `pulley` 特性的 `pulley64` 解释器，闲置超时立即 `drop(Store)` 释放全部线性内存。

### 2. 三套构建 Profile 与十渠道权限清单

通过三套编译期构建 Profile 管理核心功能开关，同时为 **10 个具体分发渠道** 分别维护独立权限 Manifest、产品签名检查与商店审核验收表：

| 构建 Profile | 覆盖分发渠道 | 本地 Shell & 串口/USB | 第三方可执行 WASM | 文件访问、扩展规则与渠道清单重点 |
| :--- | :--- | :---: | :---: | :--- |
| **`desktop-direct`**<br>*(官网全能直装版)* | 1. Windows EXE / MSI<br>2. macOS 公证 DMG<br>3. Linux DEB / RPM / AppImage | ✅ 编译启用（本地 Shell 独立子进程且不继承数据库凭据） | ✅ 签名 `.pkp`（默认无 FS/网/凭据权限） | 自由访问 `~/.ssh` 与本机目录；支持正规代码签名与公证、Linux 目标发行版 WebKitGTK 4.1 兼容性回归与升级/回退检查 |
| **`desktop-store`**<br>*(桌面商店沙箱版)* | 4. Mac App Store<br>5. Windows Store<br>6. Flathub (Flatpak)<br>7. Snap Store (`strict`) | ❌ 编译期彻底剔除（含依赖检查，确保不可间接触发） | ❌ 仅跑随包预置模块 | 各自独立 Manifest：MAS App Sandbox + `NSOpenPanel` 书签 + 加密合规申报；Microsoft Store 明确 MSIX (`runFullTrust`) 或 Win32 EXE/MSI 路径；Flathub `xdg-desktop-portal` + 离线源码构建清单；Snap `strict` `network-bind` / `password-manager-service` 隔离审查；封闭规则包默认随包，逐渠道确认后开远程更新 |
| **`mobile-store`**<br>*(移动与全场景终端版)* | 8. iOS App Store<br>9. Android Play & 国内商店<br>10. HarmonyOS NEXT | ❌ 编译期彻底剔除 | ❌ 仅随包预置 `pulley64` 模块 | 各自独立 Manifest：iOS 局域网权限、加密申报与前后台重连；Play 强制 16 KB ELF 页对齐 + 国内商店 ICP 备案与隐私合规；HarmonyOS NEXT 独立 ArkTS + ArkWeb + `ohos-rs` + HUKS 壳、签名 HAP 真机打通跨桥流与权限 |

---

## 三、技术栈与依赖锁定清单

### 1. 前端与跨端壳（Shared SolidJS UI + Platform Shells）

| 模块 | 锁定选型与实测版本 | 协议 | 关键实现约束 |
| :--- | :--- | :--- | :--- |
| 应用壳 (Desktop & iOS/Android) | `tauri 2.13.0` + `@tauri-apps/api 2.13.0` | MIT/Apache-2.0 | Linux 启动注入 `WEBKIT_DISABLE_DMABUF_RENDERER=1` 防 Wayland+NVIDIA 崩溃；移动端连接态与缓冲全驻留 Rust 层 |
| 鸿蒙壳 (Phase 3 / M6) | HarmonyOS NEXT 原生 ArkTS + ArkWeb + `napi-ohos 1.2.0` + `ohos-sys 0.9.0` | MIT/Apache-2.0 | 独立壳集成 HUKS 与系统文件选择器；M6 前须在真机跑通高吞吐 `ArrayBuffer` / 受控本地回环二进制通道 |
| 前端框架 | `solid-js 1.9.20` + `vite 8.4.1` + `vite-plugin-solid 2.11.17` + `tailwindcss 4.3.5` | MIT | 锁死 `1.9.20` 规避插件兼容性问题；所有重型视图 Vite 动态分包懒加载 |
| 数据库表格 | `@tanstack/solid-table 9.3.1` + `@tanstack/solid-virtual 3.13.58`（超宽表可选 `@visactor/vtable 1.26.9`） | MIT | 虚拟列表 + 原生列式二进制分块流 |
| SQL 编辑器 | `codemirror 6.0.2` + `@codemirror/state 6.7.6` + `@codemirror/view 6.44.2` + `@codemirror/lang-sql 6.10.0` | MIT | `vite.config.ts` 中配置 `optimizeDeps.include` 去重 |
| 终端渲染 | `@xterm/xterm 5.5.0` + `@xterm/addon-canvas 0.7.0`（或 `6.0.0` + `@xterm/addon-webgl 0.19.0` 自动降级 DOM） | MIT | 保留 Canvas 或 DOM 降级，避免特定 WebKitGTK/WKWebView 丢帧或空白 |
| 块级 Markdown 笔记 | `@milkdown/crepe 7.23.1` | MIT | 通过 Solid `onMount` 动态挂载，关闭标签页显式销毁实例 |
| VNC 客户端视图 | `@novnc/novnc 1.7.0` + Rust 安全隧道代理 | **MPL-2.0** | 按原样依赖使用，按需懒加载与显式销毁 |
| 多 ER 关系图绘制 *(M3)* | `@antv/x6` + `elkjs` | MIT / **EPL-2.0** | 按需动态加载，关页调用 `graph.dispose()` 释放画布资源；`elkjs` 原样使用商业合规 |

### 2. Rust 核心依赖（MSRV = `1.100.1`，当前工具链 `1.100.1`）

| 模块 | Crate 与锁定版本 | 协议 | 关键约束与成熟度 |
| :--- | :--- | :--- | :--- |
| 运行时与网络 | `tokio 1.54.1`、`reqwest 0.13.5`、`rustls 0.23.38`、`quick-xml 0.42.0`、`sqlparser 0.64.0` | MIT/Apache-2.0 | `reqwest` 启用 `rustls-no-provider`；全局安装 `ring` CryptoProvider |
| 密码学与安全 | `argon2 0.6.0`、`hkdf 0.13.0`、`sha2 0.11.3`、`chacha20poly1305 0.11.0`、`aes-gcm 0.11.1`、`ed25519-dalek 3.0.0`、`x25519-dalek 3.0.0`、`zeroize 1.9.2`、`keyring 4.2.0`、`sm2 0.14.0`、`sm3 0.5.0`、`sm4 0.6.0` | MIT/Apache-2.0（`*-dalek` 为 `BSD-3-Clause`） | 均已完成锁定核验；Linux 无头环境 `keyring` 失败时安全回退主密码内存解锁 |
| 高频基础数据库 | `rusqlite 0.43.0` (`bundled`)、`tokio-postgres 0.7.18` + `tokio-postgres-rustls 0.14.0`、`mysql_async 0.37.1` (`default-rustls-no-provider`)、`redis` (`tokio-comp` + `tls-rustls`)、`reqwest` (ES/OpenSearch) | MIT/Apache-2.0 | `SQLite`/`MySQL`/`MariaDB`/`PG` 规划至 `L3`；`Redis`/`ES` 按协议兼容范围标注并随 M3 真机回归升级 |
| 扩展与企业/国产数据库 *(M4 分级交付)* | **TDengine**：`taos` (`ws`+`ws-rustls`，或轻量 WS/REST 封装，禁用 `libtaos`)<br>**MongoDB**：官方纯 Rust `mongodb`<br>**SQL Server**：`tiberius-ng 0.13.2` (`tds80`, `tokio`, `rustls-no-provider`)<br>**Oracle**：纯 Rust Thin TNS（待 M4 核验 `oracledb`/`oracle-rs` 零 `aws-lc-rs`）<br>**达梦 DM8**：`dm-pure` 或授权/洁净室纯 Rust 实现<br>**金仓 KingbaseES / 瀚高 HighGo DB**：PG v3 协议底座 + 纯 Rust `sm3` 认证扩展与系统目录适配 | 逐项核验兼容许可 | 在通过对应版本真实服务端回归前，一律标为 **Preview (`L1`)**，不作全量生产承诺；详细矩阵见 `3-plugin-abi-and-tunnels.md` |
| 远程与文件 | `russh 0.65.4` + `russh-sftp 4.0.0`、`ironrdp 0.17.0`、`serial2-tokio 0.1.26` *(仅 `desktop-direct`)*、`opendal 0.59.5`、`suppaftp 13.1.0` | Apache-2.0/MIT | `ironrdp` 在 M4 前须核验模块组合剔除 `libz-sys`/`cryptoki-sys`/`aws-lc-sys` |
| 插件沙箱 | `wasmtime 51.0.0` + `wasmtime-wasi 51.0.0` + `wasmtime-wasi-http 51.0.0` | Apache-2.0 w/ LLVM-exc | 移动端/鸿蒙显式启用 `pulley` 特性 + `Config::target("pulley64")`；第三方 WASM 仅限 `desktop-direct` |

---

## 四、运行期资源预算、流式边界与三级内存看门狗

### 1. 运行期资源与内存控制策略
放弃“静态代码段一定 0 RSS”的不严谨表述，改为**面向设备分档的可验收运行期预算**：
- **启动零预热**：启动仅注册静态驱动元数据表与路由，不预先建连接池、不常驻加载大词库/EPSG 全表/基线规则全文。
- **全链路流式与严格边界上限**：
  - 每条数据查询与传输链强制设置**最大在途字节数、单行/单 LOB/单几何顶点摘要上限、有界队列深度与取消信号（`CancellationToken`）**；
  - 严禁大结果集、终端滚动流、文件块、桌面帧走 JSON / Base64，统一使用 Tauri Raw `Channel` (`ArrayBuffer`) 零膨胀分块传递。
- **极简连接模型**：单数据源默认维护 **1 条轻量会话连接**（短借复用元数据/监控只读查询），允许按需分配**有上限的专用会话**以支持长查询独立取消与事务隔离。
- **前端按需加载与显式销毁**：`@antv/x6`、`MapLibre GL JS`、`@milkdown/crepe`、`@novnc/novnc` 动态分包按需加载；标签页关闭或进入后台休眠时**必须中止 worker/监听器/异步任务并显式调用 `dispose()` 释放 Canvas/WebGL 资源**，验收反复开关页 20 次后 RSS 趋稳。
- **冷历史压缩与 KDF 约束**：终端超出视口的冷历史按 `lz4_flex` 分块压缩；Argon2id（64 MiB）并发度严格锁死为 1（移动端启动前确认可用内存余量），用完立即释放缓冲。

### 2. 分设备档内存预算与移动端恢复语义
- **设备分档基线预算（目标值，各里程碑以实机采集对照，未实测前不虚构通过）**：
  - **桌面常规档**：冷启动目标 `< 300 ms`；空载 Rust 主进程 RSS `< 40 MB`、含 WebView 整应用 `< 90 MB`；
  - **移动端与受限真机档（iOS / Android / HarmonyOS NEXT）**：以不触发系统 Jetsam/低内存强杀为准线，结合真机实测收紧 `warning_rss_mib` / `critical_rss_mib`。
- **移动端生命周期语义（“回到前台后恢复”）**：
  - 不承诺移动后台长时常驻连接；系统挂起/回收进程或断网后，App 回到前台仅**自动执行只读状态刷新与传输层重连**；
  - 对断连瞬间的在途**写操作 / DDL / DML**，状态一律标为 **「结果未知（Unknown Outcome）」**，在核对远端状态或获得用户明确确认前**严禁自动重放**。

### 3. 三级带回滞（Hysteresis）内存看门狗
每 **2–3 秒**轻量采集进程 RSS 与系统剩余可用内存比例，驱动以下状态机：
1. **状态跃迁与回滞**：
   - `🟢 Normal → 🟡 Warning`：系统可用内存 `< 15%` 或 `process_rss_mib >= warning_rss_mib`；
   - `🟡 Warning → 🟢 Normal`：系统可用内存 `>= 20%` 且 `process_rss_mib < 0.9 × warning_rss_mib`；
   - `🟡 Warning → 🔴 Circuit-Breaker`：系统可用内存 `< 5%` 或 `process_rss_mib >= critical_rss_mib`；
   - `🔴 Circuit-Breaker → 🟡 Warning`：系统可用内存 `>= 10%` 且 `process_rss_mib < 0.9 × critical_rss_mib`。
2. **动作响应**：
   - `Normal`：终端超出视口 **2000 行**历史触发 `lz4_flex` 压缩；
   - `Warning`：自动释放非活跃数据库标签页结果集缓存、终止后台非必要轮询、终端冷历史阈值收紧至 **500 行**、销毁闲置 WASM `Store`、降低主机监控采样频率；
   - `Circuit-Breaker`：立即取消正在排队/运行的大查询、ETL 与大文件预览，优先将未保存草稿加密落盘，全力保活现有 SSH 交互会话并向用户提示可一键释放页清单。
