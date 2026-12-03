# 5. 外部依赖白名单与分平台原生例外清单

> **变更纪律**：本清单为 PolarArk 全仓外部依赖唯一白名单，按**目标平台**和**构建 Profile**生效，覆盖所有直接依赖、传递依赖与构建依赖（`build-dependencies`）。任何新增操作系统级工具链、系统库、SDK 或运行时守护进程，必须先提交 `type:adr` Issue 并经 `@janssenkm` 批准，同步更新本文件；禁止在代码或构建脚本中引入未登记的外部依赖。

---

## 一、外部依赖与登记原生例外的边界定义

- **外部依赖（External Dependencies）**：必须在操作系统层面额外安装的编译工具链、系统级动态/开发库、平台 SDK 或运行时依赖。
- **登记的内置原生组件（Allowed Vendored C/Asm）**：随 Rust crate 自带源码、仅由标准 C 编译器 `cc` 编译且明确登记于第四节表格的组件（如 `rusqlite` `bundled` 中的 SQLite C 实现、`ring` 中的 C/汇编密码原语、`wasmtime` shim、`sqlparser` `psm`）。**不以“零 C”作不实宣称**，所有 C/汇编组件必须可审计、可生成 SBOM 并随特征组合按渠道裁剪。
- **平台外壳组件（Platform Shells）**：Tauri 依赖的系统 WebView（Linux WebKitGTK 4.1 / Windows WebView2 / Apple WKWebView）、HarmonyOS NEXT 原生 ArkTS + ArkWeb，以及仅在 `desktop-direct` 启用由用户主动触发的隔离本地 Shell 进程。

---

## 二、分操作系统外部依赖清单

| 平台 | 构建期外部依赖（Build-time） | 运行期外部依赖（Runtime） | 引入原因与备注 |
| :--- | :--- | :--- | :--- |
| **全平台通用基础** | 1. **Rust 工具链**：`rustup`；工具链版本以 `rust-toolchain.toml` 为准（锁定 **`1.100.1`**，CI 同时检查 MSRV **`1.100.1`**），MSRV 为根 `Cargo.toml` 的 `rust-version` = **`1.100.1`**（`rustfmt` + `clippy`）<br>2. **Node.js + pnpm**：Node.js **`^20.19.0 \|\| >=22.12.0`**（`vite 8.4.1` 引擎下限）+ `pnpm`（版本由根 `package.json` 的 `packageManager` 锁定） | **无**（前端编译为静态资源内嵌进 Rust 原生二进制，用户运行期零 Node.js / 零 pnpm 进程；无 Go 工具链、无常驻侧车进程） | `wasmtime 51.0.0` 要求 `>= 1.97`（由 `1.100.1` 满足）；Vite 构建 SolidJS 前端资产 |
| **Linux**<br>*(Debian/Ubuntu 包名示例)* | 1. **C 编译器**：`build-essential`（`gcc` / `clang`）<br>2. **Tauri v2 WebView 与桌面宿主库**：`libwebkit2gtk-4.1-dev`、`libxdo-dev`、`libayatana-appindicator3-dev`、`librsvg2-dev`、`curl`、`wget`、`file`<br>*(说明：`libssl-dev` 不在本项目允许清单内，M0 `M0-7` 须实测无 `libssl-dev` 完整编译；Flathub 等商店发布另行维护离线源码清单与 `org.gnome.Platform` 运行时声明)* | 1. **系统 WebView**：`libwebkit2gtk-4.1-0`（直装版）/ `org.gnome.Platform`（Flatpak）/ `core24+gnome`（Snap）<br>2. **Secret Service（可选）**：`gnome-keyring` 或 `KWallet`（无头环境安全回退主密码内存解锁） | `cc` 编译第四节登记的 vendored C；`tauri 2.13` 渲染；`keyring` 经纯 Rust `zbus` 通信 |
| **Windows** | 1. **MSVC 工具链**：Visual Studio C++ Build Tools（"Desktop development with C++" 工作负载，含 `cl.exe` 与 Windows SDK）<br>2. 通用 Rust + Node/pnpm | **Microsoft Edge WebView2 Runtime**（Win10 1803+ / Win11 系统预装，缺失时引导安装） | `cc` 调用 MSVC 编译 vendored C；`tauri 2.13` 渲染与 DPAPI/Windows Hello |
| **macOS** | 1. **Xcode Command Line Tools**（含 `clang` 与 macOS SDK；MAS 上架构建需完整 Xcode 签名与沙箱 Manifest）<br>2. 通用 Rust + Node/pnpm | **系统自带 WKWebView & Keychain**（零额外安装） | `cc` 调用 Apple Clang 编译 vendored C；`tauri 2.13` 渲染与 Keychain/TouchID |
| **Android** *(Phase 2 / M6)* | 1. **Android Studio / SDK + NDK**（`clang` 交叉编译，配置 **16 KB ELF 页对齐**）<br>2. **JDK**（Gradle）<br>3. `rustup target add aarch64-linux-android` 等交叉目标 | **Android System WebView & Keystore**（系统自带） | Tauri v2 Mobile 壳；NDK `cc` 交叉编译 |
| **iOS** *(Phase 2 / M6)* | 1. **macOS + 完整 Xcode**（含 iOS SDK 与签名链）<br>2. `rustup target add aarch64-apple-ios` | **系统自带 WKWebView & Secure Enclave**（零额外安装） | Tauri v2 Mobile 壳；`wasmtime` 显式启用 `pulley` + `Config::target("pulley64")` |
| **HarmonyOS NEXT** *(Phase 3 / M6)* | 1. **DevEco Studio + HarmonyOS SDK / OpenHarmony NDK**（含 `ohos` musl 工具链）<br>2. `rustup` 目标（`aarch64-unknown-linux-ohos`） | **系统 ArkWeb & HUKS**（原生外壳集成） | 原生 ArkTS + ArkWeb + `napi-ohos` / `ohos-sys` 壳；`wasmtime` 显式启用 `pulley64` |

---

## 三、禁止引入的外部依赖与禁用 Crate 清单

以下 crate、系统库与外部工具链**全仓严禁引入**（由 `scripts/check-repo-hygiene.sh`、依赖树与 CI 门禁协同拦截，逐步接入 `cargo-deny` 与 SBOM 产物核验）：

- **OpenSSL / 原生 TLS 绑定**：`openssl`、`openssl-sys`、`openssl-src`、`native-tls`（引入 `libssl-dev` 或跨平台 OpenSSL C 编译）。
- **AWS-LC 生态**：`aws-lc-sys`、`aws-lc-rs`、`aws-lc-fips-sys`（跨平台常拉入 `cmake` / `NASM` 且与 `ring` 重复）。
- **重型元构建器与 Clang 绑定器**：`cmake` crate、`bindgen`（需外部 `libclang`）。
- **系统 C 守护进程与重型 C/C++ 客户端库**：`libdbus-sys`、`gmssl`、`libvnc`、`libvncclient`、`freerdp`、`freerdp-sys`、`odpi`、`odpi-c`、`oracle`、`sibyl`、`taos-sys`（`libtaos` 原生客户端绑定；TDengine 仅允许走 `taosAdapter` WS/REST），以及任何 C ODBC / `libdodbc` / 厂商改造 `libpq` 动态库绑定。
- **Go 运行时工具链**：本单仓架构不再包含任何 Go 代码或 CGO/非 CGO Go 子进程依赖。
- **通用禁令**：禁止通过 `pkg-config` 探测并链接未列入第二节表格的系统级 C/C++ 库（已登记例外仅限 Linux 上 `webkit2gtk-sys` 经 `system-deps` 探测 `webkit2gtk-4.1`）。严禁核心与驱动 crate 引入未登记 C++ 依赖。

---

## 四、已登记的内置原生源码组件（仅依赖标准 `cc`）

全仓 `rustls` 统一收敛至单一 **`ring` Provider**（协议 crate 一律使用 `*-no-provider` 或 `*-ring` 特性，启动时调用 `rustls::crypto::ring::default_provider().install_default()`）：

| Crate | 触发 `cc` 的传递依赖 | 用途与裁剪边界 | 所需构建工具 |
| :--- | :--- | :--- | :--- |
| `rusqlite 0.43.0` (`bundled`) | `libsqlite3-sys`（及 wasm 目标 `sqlite-wasm-rs`） | 本地加密元数据存储与内置 FTS5，以及本地 `.sqlite`/`.gpkg`/`.mbtiles`/`.udbx` 解析 | 仅标准 C 编译器（`cc`） |
| `rustls 0.23.38` / `russh 0.65.4` / `suppaftp 13.1.0` | `ring`（含 C 与汇编） | 全仓唯一 TLS / SSH 密码学底层 Provider | 仅标准 C 编译器（`cc`） |
| `wasmtime 51.0.0` | `wasmtime` (`helpers.c`)、`wasmtime-internal-fiber`、`wasmtime-internal-jit-debug`、`ittapi-sys`、`zstd-sys` | WASI 0.2 插件沙箱（仅 `zstd-sys` 可作为其 `cache` 传递依赖，终端压缩仍只用纯 Rust `lz4_flex`；iOS/鸿蒙必须显式启用 `pulley` 特性并调用 `Config::target("pulley64")`） | 仅标准 C 编译器（`cc`） |
| `sqlparser 0.64.0` | `psm`（经 `recursive -> stacker`） | 深层嵌套 SQL 解析栈保护 | 仅标准 C 编译器（`cc`） |

---

## 五、待验证与接入阻塞跟踪表（须先过依赖审计与真机回归）

| 事项 | 当前状态 | 接入前必须完成的验证内容 |
| :--- | :--- | :--- |
| **Tauri Linux `libdbus-sys`** | **M0 `M0-7` 验证项** | `tauri 2.13.0` 默认特性经 `tao` 可能拉入 `libdbus-sys`。M0 初始化 `apps/tauri` 时须通过特征关闭或替代方案确保完整依赖树与最终链接产物不含 `libdbus-sys`。 |
| **Oracle (`oracledb` / `oracle-rs`)** | **待 M4 验证** | 核验选定版本 `Cargo.toml` 及完整特征组合不拉入 `aws-lc-rs` / `openssl-sys` / ODPI-C（如 `oracledb 26.0.0-beta.6` 曾强绑 `aws-lc-rs`，仍标预发布）；核验后须通过目标 Oracle 版本认证/LOB/精度/事务真机回归方脱离 `L1 Preview`。 |
| **达梦 DM8 (`dm-pure` / 纯 Rust 实现)** | **待 M4 验证** | 核验社区 crate 源码完整性、许可与可再分发权；若参照授权驱动源码或按洁净室协议规范补齐，须先冻结权利依据并完成真实 DM8 服务端查询、字符集、事务与 LOB 回归。 |
| **金仓 KingbaseES & 瀚高 HighGo DB** | **待 M4 验证** | 核验基于 PG v3 协议扩展纯 Rust `sm3` / SCRAM-SM3 认证握手、国密 TLS 套件边界、特定系统目录及 ER 外键元数据视图，逐一真机实测。 |
| **TDengine (`taos` WS/REST)** | **待 M4 验证** | 确认禁用默认/原生特性，仅启用 `ws` + `ws-rustls`（或直接轻量 WS/REST 封装）；CI 核验产物绝对不含 `libtaos` / `taos-sys` / `openssl-sys` / `aws-lc-rs`。 |
| **MongoDB (`mongodb`) & `tiberius-ng`** | **待 M3/M4 核验** | 确认 `mongodb` 禁用 `native-tls` 与含 C 编译的压缩选项并完成 `cargo-deny` 审查；验证 `tiberius-ng 0.13.2` 全特征组合零 RustSec 通告且完整走 `rustls + ring`。 |
| **RDP (`ironrdp 0.17.0`)** | **待 M4 验证** | 实测直接组合 `ironrdp-core`/`pdu`/`ironrdp-tls` 绕开 `ironrdp-connector` 可能带入的 `winscard`（`libz-sys`/`cryptoki-sys`）与 `aws-lc-sys`。 |
| **移动与鸿蒙包体/16KB 对齐/`pulley64`** | **待 M6 真机验证** | 在签名 APP/APK/HAP 上实测 iOS Jetsam 内存、Android 16 KB ELF/APK 页对齐、HarmonyOS NEXT `napi-ohos` 高吞吐通道及 `wasmtime` `pulley64` 无 JIT 运行合规性。 |
