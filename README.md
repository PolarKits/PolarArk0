# PolarArk（极地方舟）

<!-- governance-validation: temporary PR for verifying the trusted governance status success path; not intended for merge. -->

> **跨平台运维、简易无探针监控、数据管理、多 ER 关系图与安全基线工作台**  
> 表现层 `TypeScript (SolidJS)` × 后端核心与全量内置驱动 `Rust` — 单仓库一体交付，按设备档管控运行期内存。

---

## 核心能力规划

- **按真实架构分类的数据管理（原生协议优先 + 变更暂存确认）**：
  - **关系型数据库**：SQLite、MySQL、MariaDB、PostgreSQL、Oracle、SQL Server、达梦（DM8）、人大金仓（KingbaseES）、瀚高（HighGo DB）；
  - **时序数据库**：TDengine（经 `taosAdapter` WebSocket/REST，不依赖 `libtaos` / `taos-sys`）；
  - **键值数据库**：Redis（协议兼容目标含 Valkey）；
  - **文档数据库**：MongoDB；
  - **搜索引擎**：Elasticsearch（含 OpenSearch HTTP/REST 连接适配器）；
  - **成熟度分级交付**：按 `L1（预览/实验）→ L2（核心能力与事务真机回归）→ L3（生产认证矩阵）` 分阶段落地，不以“能建连”冒充生产支持。支持流式虚拟滚动、Staged Changes + SQL Preview、生产 Safe Mode 与流式大 SQL 导入。
- **多 ER 关系图绘制**：基于 `@antv/x6` + `elkjs` 按需加载，支持同库创建保存多张 ER 图、从对象树自由拖放表节点、字段级正交避障连线、逻辑外键、多种一键自动排列算法（层次依赖 / 力导向 / 辐射 / 紧凑网格）及导出 SVG / PNG / Mermaid / DDL。
- **远程连接、无探针监控与安全基线（M7）**：
  - SSH（多级跳板机、端口转发、X11、会话广播、ZMODEM `rz/sz`）、RDP（`ironrdp`）、VNC（`noVNC` + Rust 安全隧道）、串口（仅桌面官网直装版 `desktop-direct`），支持 SSH / RDP / VNC 自动探测远端操作系统；
  - **无探针监控**：通过独立静默 SSH `exec` 通道与数据源只读状态查询采集实时主机与连接指标，切至后台自动暂停采样，不演化为 7×24 历史监控平台；
  - **安全基线检测与加固（M7）**：针对 CIS Benchmarks、ISO 27001 / NIS2、等保 2.0（GB/T 22239）与国密的可技术验证控制项，严格隔离“只读检测（零配置修改）”与“确认式加固（修改方案、配置 Diff、自动备份、语法预检与可记录恢复方案）”。
- **空间数据库适配、瓦片预览与流式 ETL（M5）**：
  - 以组合式 `SpatialAdapter` 挂载支持 **PostGIS 系列**、**ArcSDE 系列（PostgreSQL / Oracle / SQL Server）**、**超图（`.udbx` 与 SDX+）**，以及 GeoPackage / MBTiles / PMTiles 与开源 `MapLibre GL JS` 视图；
  - 跨资产有界流式 ETL（含 Shapefile 截断、坐标系偏移、拓扑损坏、数值精度 4 类强制预检与对账审计单）。
- **多层分组继承与零知识同步**：
  - 支持无限层级资产分组（`Inherit` / `Override` / `Disabled`），自动继承跳板机链、凭据引用、代理、无探针监控策略与生产安全警戒标；
  - 2SKD（Master Password + 本地 Secret Key）+ Argon2id + 分层密钥信封 + XChaCha20-Poly1305；支持 WebDAV / S3 / 自托管零知识增量同步。
- **笔记与 AI 工作流**：标准 CommonMark/GFM 块级笔记（`@milkdown/crepe` + Runbook）、多 `.toml` AI Provider 配置（OpenAI Responses / Chat、Anthropic Messages），内置本地自动脱敏网关与变更草稿确认。
- **三套编译 Profile 与全渠道分发**：同一单仓通过 `desktop-direct`、`desktop-store`、`mobile-store` 编译开关与各渠道独立权限 Manifest，合规覆盖 Windows / Windows Store / macOS / Mac App Store / Linux（DEB·RPM·AppImage / Flathub / Snap `strict`）/ iOS / Android / HarmonyOS NEXT。

---

## 里程碑进度（Roadmap Progress）

| 里程碑 | 主题 | 状态 | 核心交付范围 |
| :--- | :--- | :--- | :--- |
| **M0** | 工程基础与全局契约冻结 | `In Progress` | 单仓骨架、2SKD 密码学内核、资产与继承/ER图模型、防回滚存储原型、`plugin-abi` 契约与封闭规则 Schema、TS 契约与 `MockBridgeAdapter`、桌面最小纵切（本地 SQLite + SSH 隧道 PG + 水位通道）、基线建档与门禁阻断实测 |
| **M1** | Vault 引擎与桌面端集成 | `Planned` | 磁盘 Vault 格式、系统密钥库集成、三级内存看门狗与分设备档预算动作、SolidJS 深色多工作区桌面端集成 |
| **M2** | SSH / SFTP + 串口 + OS 识别 + 无探针主机监控 + 笔记 | `Planned` | `russh` 终端与跳板穿透、同会话 SFTP 并发、OS 自动探测、SSH 无探针主机监控、直装版串口、`@milkdown/crepe` Runbook |
| **M3** | 核心数据管理 + 多 ER 关系图 + AI 网关 | `Planned` | SQLite/MySQL/MariaDB/PG + Redis + ES 连接与分类目录、多 ER 图与自动排列、数据源状态监控、Safe Mode、本地脱敏 AI 网关 |
| **M4** | WASM 扩展、企业/国产纯 Rust 驱动、远程桌面与同步 | `Planned` | `wasmtime 51` WASI 0.2 沙箱、WebDAV/FTP(S)、零知识增量同步与团队撤销、Oracle/MSSQL/MongoDB/TDengine WS/达梦/金仓/瀚高（按真机回归升级 L1→L2/L3）、RDP/VNC |
| **M5** | 空间数据库适配、瓦片预览与流式 ETL | `Planned` | PostGIS / ArcSDE / 超图（`.udbx` & SDX+）/ MBTiles / PMTiles、Rust MVT 切片 + MapLibre GL JS、有界流式 ETL |
| **M6** | 移动端与 HarmonyOS NEXT 扩展 | `Planned` | Tauri v2 Mobile（iOS/Android）与 HarmonyOS NEXT 原生外壳、轻量核心驱动集、Wasmtime `pulley64`、回到前台自动重连与未决写隔离 |
| **M7** | 无探针安全基线检测与加固 | `Planned` | 同仓 `baselines/` 独立签名流水线与封闭规则包（CIS / ISO 27001 / NIS2 / 等保 2.0 / 国密可验证控制项）、只读检测与确认式加固分离 |

---

## Monorepo 目录结构

```text
PolarArk/
├── crates/
│   ├── core-crypto/          # 密码学原语、2SKD、信封加密、内存保护
│   ├── core-vault/           # 资产模型、分组继承、ER图元数据、本地加密存储与 FTS5
│   └── plugin-abi/           # 驱动 Trait、能力与成熟度分级、封闭规则 Schema、跨端 DTO 与 WIT
├── drivers/                  # 纯 Rust 协议与数据驱动 crate（按技术域扁平命名，Cargo Feature 裁剪；M4/M7 按需建 plugins/ 与 baselines/）
├── packages/
│   └── bridge-contract/      # 前后端共享 TS 契约与 MockBridgeAdapter
├── apps/
│   ├── ui/                   # SolidJS + Tailwind CSS v4 跨端共享前端
│   ├── tauri/                # Win/Mac/Linux/iOS/Android 外壳（desktop-direct/desktop-store/mobile-store）
│   └── harmonyos/            # HarmonyOS NEXT 原生外壳（Phase 3 / M6）
├── docs/
│   ├── architecture/         # 系统总览、安全与继承、插件与驱动矩阵、GIS/ETL、外部依赖白名单
│   ├── process/              # 单账户 AI 自治与独立审查流程
│   ├── adr/                  # 架构决策记录（ADR-<n>-<short-topic>.md）
│   ├── milestones/           # M0–M7 路线图与可执行 Issue 清单
│   └── benchmarks/           # 性能与分设备档内存基线实测记录
├── scripts/                  # 自动化校验、提交归因与隐私检查、worktree 管理脚本
└── vendor-refs/              # [.gitignore] 本地协议与授权参考资料，绝不入库
```

---

## 本地构建与验证

```bash
# 1. 新克隆仓库配置本地 Git 钩子（执行一次）
git config core.hooksPath .githooks

# 2. 运行全量校验门禁（本地无 Docker 容器环境可附加 POLARARK_GATE_ALLOW_HOST=1）
bash scripts/verify-gate.sh
```

- 协作流程：[docs/process/workflow.md](docs/process/workflow.md)
- 外部依赖白名单：[docs/architecture/5-external-dependencies.md](docs/architecture/5-external-dependencies.md)
- M0 任务清单：[docs/milestones/M0-issues.md](docs/milestones/M0-issues.md)

---

## 许可证

本仓库源码按 `MIT OR Apache-2.0` 双重许可，详情见 [LICENSE](LICENSE)、[LICENSE-MIT](LICENSE-MIT) 与 [LICENSE-APACHE](LICENSE-APACHE)。
