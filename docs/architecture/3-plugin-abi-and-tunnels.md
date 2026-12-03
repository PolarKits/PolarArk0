# 3. 插件 ABI、统一 Rust 驱动矩阵、跳板隧道与 OS 识别规范

## 一、统一跳板隧道器（`TunnelDialer`）

为了避免 SSH、SFTP、全部数据库、RDP、VNC 各自重复实现跳板机与代理逻辑，所有出站连接统一经过核心层的 `TunnelDialer`：

1. **输入**：目标 `(host, port)` + 由 `core-vault` 解析出的有效 `JumpChain`（含各级跳板机认证凭据）+ `ProxyConfig`。
2. **两条出站形态**：
   - **零端口直通流（优先）**：对支持自定义传输流的 Rust 驱动（`russh`、`tokio-postgres`、`mysql_async` 定制 stream、`redis`、`reqwest`、`ironrdp`、`noVNC` 代理、纯 Rust TNS/TDS/DM 等），直接注入封装后的 `Box<dyn AsyncStream>`，**不在本机监听任何端口**，彻底杜绝本地进程嗅探风险；
   - **受限本地代理通道（仅限特定平台传输或强绑 Socket 场景）**：优先使用受限内存流或权限 `0600` 的 Unix Domain Socket / 当前用户 SID DACL 的 Named Pipe；如特定渠道确需使用 `127.0.0.1:0` 环回 TCP（如鸿蒙高吞吐回环通道实测备选），必须绑定**一次性随机 Token 鉴权 + 单连接/短时失效窗口**，并在对应渠道 Manifest（如 Snap `network-bind`）显式核验。

---

## 二、统一 Rust 驱动体系与成熟度分级矩阵

PolarArk **彻底移除 Go 侧车与外置数据库动态驱动机制**：全部规划的 **14+ 款数据引擎、空间适配器、远程协议与无探针监控** 均位于主仓 Rust Workspace 内，通过 **Cargo Feature Matrix** 按构建 Profile 与目标平台精确裁剪编译，随安装包静态预置，运行期按会话懒创建并及时释放堆内存。

### 1. 驱动成熟度分级定义（严格禁止未实测先宣称“生产可用”）

| 等级 | 名称 | 定义与退出验收门槛 |
| :---: | :--- | :--- |
| **`L1`** | 预览 / 实验 | 协议握手与基础连接打通，或仍在社区 crate/依赖审计与协议核验阶段；UI 明确标示 `Preview`，不写入正式支持承诺 |
| **`L2`** | 核心回归可用 | 通过对应引擎目标服务端真机回归：认证与 TLS、基础查询与流式分页、参数绑定、错误码映射、查询取消、基础元数据与 ER 外键提取，以及（**仅适用于具备事务语义的引擎**）事务提交/回滚 |
| **`L3`** | 生产认证矩阵 | 覆盖多服务端版本（含字符集/BLOB/LOB/高并发边界）、生产 Safe Mode、批量流式 SQL 导入与长连接故障恢复完整回归 |

### 2. 按真实数据库架构划分的驱动矩阵（不做独立“国产”分类）

| 架构分类 | 引擎 | 实现路线（Rust 单仓 Feature） | 规划成熟度目标与渠道可用边界 |
| :--- | :--- | :--- | :--- |
| **关系型 (RDBMS)** | SQLite | `rusqlite 0.43.0`（`bundled`，已登记原生例外，含 FTS5） | M0 起可用 → M3 `L3`（全 10 渠道） |
| **关系型 (RDBMS)** | MySQL & MariaDB | `mysql_async 0.37.1`（`default-rustls-no-provider`）按版本区分方言 | M3 `L2/L3`（全 10 渠道） |
| **关系型 (RDBMS)** | PostgreSQL | `tokio-postgres 0.7.18` + `tokio-postgres-rustls 0.14.0` | M0 最小纵切 → M3 `L3`（全 10 渠道） |
| **关系型 (RDBMS)** | SQL Server | `tiberius-ng 0.13.2`（`tds80`, `tokio`, `rustls-no-provider`） | M4 `L1 → L2`（桌面全开；移动端按 Feature 清单与包体预算评估） |
| **关系型 (RDBMS)** | MongoDB *(注：属文档型，见下)* | — | — |
| **关系型 (RDBMS)** | Oracle | 纯 Rust Thin TNS（`oracledb`/`oracle-rs`）；**M4 前先核验零 `aws-lc-rs` 并做目标版真机回归** | M4 起步 `L1`，未达 `L2` 前不标正式支持；移动端按需裁剪 |
| **关系型 (RDBMS)** | 达梦 DM8 | 评估 `dm-pure` 或按合法授权/洁净室协议规范实现的纯 Rust DM8 线协议；**须明晰法律/洁净室边界** | M4 `L1` 起步，须经真机回归方升级 `L2` |
| **关系型 (RDBMS)** | 人大金仓 KingbaseES | PG v3 协议底座 + 纯 Rust `sm3`/SCRAM-SM3 认证握手 + 金仓系统目录方言适配 | M4 `L1` 起步，真机回归认证/类型/目录后升 `L2` |
| **关系型 (RDBMS)** | 瀚高 HighGo DB | PG v3 协议底座 + 纯 Rust `sm3` 认证握手 + 瀚高系统目录方言适配 | M4 `L1` 起步，真机回归认证/类型/目录后升 `L2` |
| **时序 (Time-Series)** | TDengine | `taos` crate 仅启用 `ws` + `ws-rustls`（或轻量 WS/REST 客户端）；**文档明确依赖服务端 `taosAdapter` 6041 端口，CI 校验产物绝对不含 `libtaos` / `taos-sys`** | M4 `L1/L2`（含移动端轻量集） |
| **键值 (Key-Value)** | Redis *(兼容目标含 Valkey)* | `redis`（`tokio-comp` + `tls-rustls`），按认证版本与集群/哨兵实测清单标明边界 | M3 `L2`（全 10 渠道） |
| **文档 (Document)** | MongoDB | 官方纯 Rust `mongodb` crate（禁用 `native-tls` 与不兼容 C 压缩传递依赖，严格依赖审计） | M4 `L1/L2` |
| **搜索引擎 (Search Engine)** | Elasticsearch *(含 OpenSearch)* | 基于 `reqwest`（`rustls-no-provider`）封装的 HTTP/REST 连接适配器（明确节点/scroll/PIT/bulk 背压边界） | M3 `L2`（全 10 渠道） |
| **空间与瓦片文件** | PostGIS / ArcSDE / 超图(`.udbx`, SDX+) / `.gpkg` / `.mbtiles` / `.pmtiles` | 通过组合式 `SpatialAdapter` 挂载在 RDBMS/SQLite 或直接解析开放容器格式；ArcSDE 版本化编辑与 `.udbx`/SDX+ 须 M5 前置预研确认格式与授权 | M5 交付；未核验完之前标 Preview |

---

## 三、插件、封闭规则包与供应链验签边界

### 1. `crates/plugin-abi` 契约分层

| 边界 | 契约形式 | 位置 | 说明 |
| :--- | :--- | :--- | :--- |
| host ↔ WASM 插件 | **WIT world + `plugin.manifest.toml`** | `crates/plugin-abi/wit/` | 跨 WASM 边界只认 WIT，默认零权限 |
| host ↔ 内置 Rust 驱动 | **能力组合式 Trait**（`abi_traits`） | `crates/plugin-abi` | `DataSourceDriver`（连接、`TunnelDialer` 注入、`DriverCapabilities`、成熟度等级 `SupportTier`、监控指标 `collect_metrics()`）；四大模型 Trait（`RelationalSqlDriver` 含表/主外键/索引元数据以支撑多 ER 图、`KeyValueDriver`、`DocumentSearchDriver`、`TimeSeriesExt`）；`SpatialAdapter`；`VfsDriver`、`RemoteDriver`、`TunnelDialer`、`MonitorCollector`；M7 只读 `audit` / 确认式 `remediation` 隔离契约 |
| host ↔ 封闭规则包 | **封闭 Schema 声明清单**（`rule_schema`） | `crates/plugin-abi` | 见下节规则包强约束；覆盖所有直接与间接调用路径 |
| host ↔ 前端 | **DTO 与二进制帧**（`bridge_dto`） | `crates/plugin-abi` + `packages/bridge-contract` | 由 `ts-rs` 自动生成 TS 类型与共享 Golden Fixtures 编解码器 |

### 2. 商店合规规则包（`.pkp`）封闭 Schema 与供应链验签

- **封闭 Schema 强约束**：
  - M7 安全基线规则包、方言元数据模板、EPSG 坐标字典必须遵循版本号锁定的封闭 Schema：**只能引用客户端预置检查器 ID 或预置动作 ID，并填入严格类型化参数与资源配额（超时、最大返回字节、正则步数上限）**；
  - 严禁携带任意脚本、WASM、未白名单化的任意 SQL 拼接或 Shell 注入，并阻断间接路由至已裁剪能力（如商店版绝对无法经规则触发本地 Shell 或串口操作）；
  - 默认随安装包预置，仅在对应分发渠道核实平台政策允许纯数据更新后开启远程增量更新。
- **供应链安全要求（不止基础 Ed25519）**：
  - 每个 `.pkp` 包必须携带 **签名 `key_id`**（内置官方信任根 + 可选企业私有根，支持密钥轮换与本地撤销列表）、**单调递增防回滚版本号**、**客户端版本兼容范围**、**内容 SHA-256 哈希**与 **离线签名校验**；
  - 安装/更新强制“校验全部通过后再原子切换（Failure-closed）”，严禁半写入状态或回退至更低安全版本号；高风险规则包发布须经 `@janssenkm` 确认。

### 3. `wasmtime 51.0.0` WASI 0.2 沙箱边界
- 桌面端默认 Cranelift JIT + 内存页限制 + Fuel/Epoch CPU 配额；iOS / 鸿蒙显式开启 `pulley` 特性 + `Config::target("pulley64")`；闲置超时即 `drop(Store)` 释放全部线性内存；
- **严格隔离与凭据约束**：第三方签名 WASM `.pkp` 插件**仅限 `desktop-direct` 开放安装**，商店版与移动端仅运行随包预置并经审核的 WASM 模块；插件升级若扩增权限清单须阻断自动更新并高亮 Diff；
- **宿主机 HTTP 拦截四条硬防线**（针对经 `wasmtime-wasi-http` 发起的请求）：
  1. 禁止自动重定向（`redirect::Policy::none()`）；
  2. 单次 DNS 解析 Pin IP 连接，默认封锁回环、链路本地（`169.254.0.0/16`）与未在 manifest 授权的私网段；
  3. URL 规范化校验（禁 `userinfo`、强制 HTTPS 与路径前缀匹配）；
  4. **凭据代理隔离**：仅允许向插件 manifest 白名单域名注入对应非数据库会话的受限 HTTP `CredentialSlot`；**任何 WASM 插件绝对不能请求、获取或代理导出用户的原始数据库/SSH 凭据**。

---

## 四、远端操作系统自动识别与无探针主机监控通道

| 协议 | 探测与采样策略 | 识别精度 | UI 与缓存策略 |
| :--- | :--- | :---: | :--- |
| **SSH** | 1. 握手期零额外请求读取 SSH Server Banner；<br>2. 建连后经**独立静默 `exec` 通道**执行只读探测 `cat /etc/os-release 2>/dev/null || uname -srm`，并按需复用该只读通道采集 `/proc/*`、`df` 等指标（**绝不向交互终端注入命令或污染历史**） | 🟢 极高 | 自动映射常见 Linux / 国产 OS（openEuler / 银河麒麟 Kylin / 统信 UOS）/ macOS / FreeBSD / Windows 图标，缓存并支持手动覆盖 |
| **RDP** | 读取 NLA/NTLM 握手报文中的 `TargetInfo` 版本字段与服务端标识 | 🟡 较准 | 区分 Windows 10 / 11 / Server 2016–2025 与 Linux `xrdp` |
| **VNC** | 解析 RFB 握手认证子类型（如 Apple ARD）及 `ServerInit` Desktop Name 启发式匹配 | 🟡 启发式 | 无法确认时优雅回退通用远程桌面图标 |
