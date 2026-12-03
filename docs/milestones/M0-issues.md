# M0 里程碑详细任务清单（工程基础与全局契约冻结）

> **单一事实源说明**：日常任务派发、状态流转与验收证据统一以 **GitHub Issues** 为准。本清单中的 `M0-1` ~ `M0-8` 仅表示阶段内计划拆解顺序与依赖关系，不等于 GitHub 自增编号；建单后在下表「GitHub Issue」列回填真实 `#<n>`。GitHub Issue 标题统一使用 `<scope>: <简明标题>`（例如 `core-crypto: 2SKD 密钥派生、三层信封加密与标准测试向量`），不写编号前缀。

## M0 任务总览

| 计划序号 | GitHub Issue | 模块 | 任务标题 | 依赖前置 | 提交批次建议 |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `M0-1` | 待建 | `crates/core-crypto` | 2SKD 密钥派生、三层信封加密与标准测试向量 | 无 | 第 1 批（待确认后首单提交） |
| `M0-2` | 待建 | `crates/core-vault` | 资产模型与多层分组跳板继承引擎 | 无 | 第 1 批 |
| `M0-3` | 待建 | `crates/core-vault` | 加密元数据本地存储与可重建 FTS5 索引 | `M0-1`, `M0-2` | 第 2 批 |
| `M0-4` | 待建 | `crates/core-vault` | 防回滚高水位、库外锚点与崩溃恢复对账 | `M0-1`, `M0-3` | 第 2 批 |
| `M0-5` | 待建 | `crates/plugin-abi` | 驱动矩阵/成熟度契约、封闭规则 Schema、WIT 与看门狗状态机 | 无 | 第 2 批 |
| `M0-6` | 待建 | `packages/bridge-contract` | 自动 TS 契约生成、二进制帧编解码与 MockBridgeAdapter | `M0-2`, `M0-5` | 第 3 批 |
| `M0-7` | 待建 | `apps/ui` + `apps/tauri` | 桌面最小纵切（本地 SQLite + SSH 隧道 PG + 水位通道与依赖审计） | `M0-6` | 第 3 批 |
| `M0-8` | 待建 | `docs/benchmarks` + `.github` | M0 基线建档与单账户治理阻断路径实测 | `M0-4`, `M0-7` | 第 4 批 |

---

## M0-1：`crates/core-crypto` — 2SKD 密钥派生、三层信封加密与标准测试向量

- **目标与范围（Scope）**：
  - 仅修改 `crates/core-crypto/`（遵循根 `Cargo.toml` 已锁定 workspace 依赖）。
  - 实现纯 Rust 密码学原语：`argon2`、`hkdf`、`sha2`、`chacha20poly1305`、`aes-gcm`、`ed25519-dalek`、`x25519-dalek`、`zeroize`、`rand`。
  - 实现 Secret Key 生成与恢复卡编码（版本前缀 + Crockford Base32 + 校验和）、**并行域分离 2SKD**（Secret Key 不进入 Argon2id 工作内存，KDF 全局单并发锁）、VRK / VaultKey / DEK 三层信封加解密（含 `u32` 大端长度前缀 AAD 编码）、HKDF 扩展 Nonce AES-256-GCM 封装（禁止对长期密钥使用随机 96-bit Nonce）、Ed25519 插件/规则包验签基础函数、`Zeroizing` 与页隔离 `mem_guard` 模块。
- **明确不做（Non-Goals）**：不涉及系统硬件密钥库（`keyring`）、本地数据库持久化、文件读写或团队密钥分发（`TeamKeyset`）。
- **验收要点（Verification）**：
  - KDF 参数校验严格区分**格式允许硬上下界**（`m >= 19 MiB`、`t >= 2`、`p >= 1`、`m >= 8 * p`，以及防 OOM 上限 `m <= 1 GiB`、`t <= 32`、`p <= 16`）与**当前设备档运行期可执行内存预算**（超出设备预算时须在分配前拒绝并引导低配槽，不可强行分配），并将 KDF 参数与 Salt 绑定进 VRK AAD；
  - `unsafe` 仅限 `core-crypto::mem_guard`，模块级优先使用 `#[expect(unsafe_code, reason = "...")]` 且每个独立 `unsafe {}` 块逐处附 `// SAFETY:` 注释；`mlock` 仅锁 `< 16 KiB` 根密钥页且失败时安全降级；
  - 固化不少于 5 组跨版本不可变加密/验签测试向量；
  - 覆盖篡改密文、AAD 长度前缀防碰撞（`"ab"||"c"` vs `"a"||"bc"`）、篡改 `item_id`/`revision`、KDF 越界、错误 Secret Key、错误主密码等失败用例；
  - `cargo test -p core-crypto --locked` 与 `bash scripts/verify-gate.sh` 全部通过。

---

## M0-2：`crates/core-vault` — 资产模型与多层分组跳板继承引擎

- **目标与范围（Scope）**：
  - 在 `crates/core-vault/` 实现纯内存资产与凭据继承模型，严格按真实数据库架构划分为 6 类（关系型、时序、键值、文档、搜索引擎、空间与瓦片文件），覆盖 SSH / RDP / VNC / 串口 / SQLite / MySQL / MariaDB / PostgreSQL / Oracle / SQL Server / 达梦 DM8 / 人大金仓 KingbaseES / 瀚高 HighGo DB / TDengine / Redis / MongoDB / Elasticsearch / 空间与瓦片数据源 / 多 ER 关系图元数据（`ErDiagram`）/ Markdown 笔记 / AI Provider。
  - 支持无限层级分组、三态继承策略（`Inherit` / `Override` / `Disabled`）、多级跳板链 `JumpHop{id, host, port, credential_ref}`、无探针监控采样策略继承、全图 DAG 环路检测（`Override` / `Disabled` 节点不得跳过祖先链检测）、基于 `Hlc{physical_ms, logical}` 的确定性破环（`break_cycle`）、分组与凭据 Tombstone 软删除及系统恢复区迁移规则（`system:unassigned` / `system:recovered`）。
- **明确不做（Non-Goals）**：不引入 `rusqlite`、不写盘、不实现 `TeamKeyset` 与批量重加密。
- **验收要点（Verification）**：
  - 测试覆盖至少 32 层嵌套继承与显式 `Disabled` 阻断；
  - 测试覆盖祖先链成环检测、`break_cycle` 确定性破环及引用存活资产的凭据删除拒绝；
  - `cargo test -p core-vault --locked` 与 `bash scripts/verify-gate.sh` 全部通过。

---

## M0-3：`crates/core-vault` — 加密元数据本地存储与可重建 FTS5 索引

- **目标与范围（Scope）**：
  - 基于 `rusqlite`（`bundled`，已登记原生例外，内置 FTS5）实现本地加密元数据存储原型：`vault.db`（主库）与基于内存库（`:memory:`）的可重建全文索引（严格禁止将未加密的 FTS5 索引、WAL 或临时文件默认写入磁盘；若实现可选落盘缓存，必须整库/字段加密后落盘），自定义二进制信封帧落库。
  - 按 `(item_id, revision, vk_version)` 保存 DEK 封装，主表按 `(item_id, revision)` 追加保存历史密文，禁止删除当前最大未删除 revision；明文路由列仅保留 `item_id`、`item_type`、`revision`、`tombstone`、`vk_version`。
  - 实现游标分页的可中断/续跑 FTS5 重建（单批最多 128 条且明文字节不超过 `4 MiB`，单条超限独占一批，每条前检测内存压力回调）。
- **明确不做（Non-Goals）**：不实现 `vault.replay.db` 与 `vault.anchor`（见 `M0-4`），不实现团队重加密。
- **验收要点（Verification）**：
  - 3 条各 2 MiB 正文的笔记验证每批不超过 4 MiB 且游标断点续跑正确；
  - 验证“落库 → 关闭 → 重开重启解锁 → 继承解析”端到端一致、错误主密码/Secret Key 拒绝解码、磁盘上零未加密 FTS5/WAL/临时文件残留，以及锁库重开后从密文库重建索引完整恢复全文检索。

---

## M0-4：`crates/core-vault` — 防回滚高水位、库外锚点与崩溃恢复对账

- **目标与范围（Scope）**：
  - 实现独立加密持久化的高水位库 `vault.replay.db`（VaultKey 派生密钥 AEAD 认证 + 全表 hash-chain）与第 4 个独立文件 `vault.anchor`（库外锚点）。
  - 实现 5 种开库状态（`LocalGenesis`、`Verified`、`PreBootstrapReplayUndetectable`、`ReplayAnchorRegression`、`AnchorBehindWatermark`）、严格写入顺序（`vault.db` → `vault.replay.db` → `vault.anchor`）以及 `VaultSession::open` / `VaultSession::commit_item` 入口。
- **明确不做（Non-Goals）**：不读写 `vault.cache.db`，不接入系统硬件密钥库。
- **验收要点（Verification）**：
  - 模拟保留 `vault.anchor` 并替换旧 `vault.db` 打开时准确返回 `ReplayAnchorRegression` 并拒绝打开；
  - 注入写入两个崩溃窗口故障，验证重启对账修复水位且能正常重新写入/解锁；篡改锚点任意字节返回 `AnchorTampered`。

---

## M0-5：`crates/plugin-abi` — 驱动矩阵/成熟度契约、封闭规则 Schema、WIT 与看门狗状态机

- **目标与范围（Scope）**：
  - 在 `crates/plugin-abi/` 显式定义 `abi_traits`：公共底座 `DataSourceDriver`（含 `SupportTier`：`L1Preview` / `L2Core` / `L3Certified` 与 `TunnelDialer` 注入）、四类数据模型 Trait（`RelationalSqlDriver` 含表/主键/外键/索引元数据以支撑多 ER 关系图、`KeyValueDriver`、`DocumentSearchDriver`、`TimeSeriesExt`）、可组合空间适配层 `SpatialAdapter`、运维与监控 Trait（`VfsDriver`、`RemoteDriver`、`TunnelDialer`、`MonitorCollector`）、M7 只读 `audit` / 确认式 `remediation` 隔离契约。
  - 定义**封闭规则包 Schema**（`RulePackageManifest`：仅引用预置检查器/动作 ID + 类型化参数 + 资源配额 + Key ID/防回滚单调版本号 + 客户端版本兼容范围，阻断任意脚本/SQL/Shell 与被裁剪能力间接调用），以及 `bridge_dto`（跨端 DTO、在途字节/取消约束、`GeometryRef.vertex_count`、移动恢复“结果未知”枚举、Profile 与 10 渠道 Manifest 描述结构体）。
  - 在 `crates/plugin-abi/wit/` 定义 host 与 WASM 之间的 WIT world 草案及 `plugin.manifest.toml` 最小骨架（严禁插件接触原始数据库凭据）；`crates/plugin-abi` 保持极轻依赖，M0 冻结两条纵切所需的桥接契约与规则 Schema，第三方 WASM WIT 稳定性承诺在 M4 真实沙箱与示例插件落地后冻结。
  - 实现带回滞（Hysteresis）与 `critical_rss_mib` 上限的分设备档三级内存看门狗状态机。
- **明确不做（Non-Goals）**：不实现真实全量数据库/SSH/WASM 运行时驱动（PG/SQLite 最小纵切在 `M0-7`）。
- **验收要点（Verification）**：
  - 单元测试覆盖封闭 Schema 拒绝未注册动作 ID/脚本字段、Profile 能力矩阵互斥（如商店/移动 Profile 不含本地 Shell/串口）、列式页序列化、空间摘要零 WKB 默认行为及看门狗三态回滞跃迁。

---

## M0-6：`packages/bridge-contract` — 自动 TS 契约生成、二进制帧编解码与 MockBridgeAdapter

- **目标与范围（Scope）**：
  - 在 `crates/plugin-abi` 与 `crates/core-vault` 接入 `ts-rs` 自动生成 TypeScript DTO 类型；在 `packages/bridge-contract/` 实现二进制 `ArrayBuffer` 帧编解码器与 Rust ↔ TS 共享 Golden Fixtures 双端校验。
  - 实现高仿真 `MockBridgeAdapter`（支持大列表分页、高刷终端流、跳板机链状态、ER 元数据、内存告警及移动端重连“结果未知”模拟）。
  - 通过独立 `type:adr` 确认后，将 Rust ↔ TS 契约同步校验接入 CI 与 `scripts/verify-gate.sh`。
- **明确不做（Non-Goals）**：不实现真实 Tauri IPC 后端与桌面窗口壳。
- **验收要点（Verification）**：
  - Golden Fixtures 在 Rust 与 TS 侧编解码字节级一致；`pnpm --filter @polarark/bridge-contract typecheck` 与单元测试全部通过。

---

## M0-7：`drivers/` + `apps/ui` + `apps/tauri` — 桌面最小纵切（本地 SQLite + SSH 隧道 PG + 水位通道与依赖审计）

- **目标与范围（Scope）**：
  - 按技术域在 `drivers/sql-sqlite/` 与 `drivers/sql-postgres/` 落地两条最小纵切驱动（或随前序拆分驱动 Issue 对齐），初始化 `apps/ui`（SolidJS 1.9.20 + Tailwind CSS v4）与 `apps/tauri`（Tauri 2.13.0，配置 `desktop-direct` / `desktop-store` / `mobile-store` 编译开关骨架；Linux 注入 `WEBKIT_DISABLE_DMABUF_RENDERER=1`）。
  - 在发布构建配置下贯通两条实测纵切验收路径：**① 本地 SQLite 只读与写入查询；② 经纯 Rust SSH 隧道（`russh`）连接并查询真实 PostgreSQL 实例**，同时打通系统内存采集 Tauri `Channel` 实时水位推送。
  - 验证 Linux 无 `libssl-dev` 环境下完整编译，且依赖树与链接产物均不含 `libdbus-sys`、`openssl-sys`、`aws-lc-rs`。
- **明确不做（Non-Goals）**：不实现完整 UI 多分屏/Vault 全界面（属 M1），不接入其余 12+ 款数据库。
- **验收要点（Verification）**：
  - 在无 `libssl-dev` 环境下构建并通过上述两条发布纵切集成测试（真实本地 SQLite 文件 + 真实 PostgreSQL + SSH 靶机容器），按独立 `--no-default-features --features <profile>` 分别核验 `desktop-direct` / `desktop-store` / `mobile-store` 的依赖树、IPC 命令注册表与构建产物（禁止仅以 `--all-features` 替代），确认商店版彻底剔除本地 Shell/串口符号，且 `bash scripts/verify-gate.sh` 全绿。

---

## M0-8：`docs/benchmarks` + `.github` — M0 基线建档与单账户治理阻断路径实测

- **目标与范围（Scope）**：
  - 按 [docs/benchmarks/README.md](../benchmarks/README.md) 在 `docs/benchmarks/M0-baseline.md` 实测记录 `M0-7` 最小桌面发布产物的二进制体积、空载 RSS（Rust 主进程与含 WebView 整应用）与冷启动耗时，以及本地 SQLite / SSH 隧道 PG 两条纵切路径的延迟与内存快照（M0 仅建档，不设阈值）。
  - **门禁与单账户治理实测（M0 退出硬要求）**：在临时测试分支/测试 PR 上实测并保留证据：① 触及高风险路径缺少 `@janssenkm` 当前 HEAD SHA 放行时必须阻断；② PR 试图修改门禁配置（`.github/` / `scripts/` / `CODEOWNERS`）时触发受保护路径锁定且无法绕过自批，以及追加提交使旧跨模型审查/放行失效。
- **明确不做（Non-Goals）**：不虚构 M1–M6 数据，不放宽已有门禁策略。
- **验收要点（Verification）**：
  - `docs/benchmarks/M0-baseline.md` 附完整测试环境、构建参数、采集命令、原始输出及两条治理阻断路径验证记录；提交 `M0` Milestone 验收汇总单供 `@janssenkm` 确认关闭。
