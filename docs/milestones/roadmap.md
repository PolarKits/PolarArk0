# PolarArk（极地方舟）M0–M7 里程碑路线图

> **推进原则**：长周期规划清晰，当前仅细化最近里程碑。**上一个里程碑全部验收条件达成并经维护者 `@janssenkm` 实机确认关闭后，再拆解并启动下一里程碑的详细 Issue。**
>
> **仓库演进策略（全周期默认单仓）**：
> - **M0–M7 默认在同一单仓 `PolarKits/PolarArk` 内演进**（前后端同仓联调、Cargo Feature Profile 统一裁剪、原生依赖同源审计）；
> - **M7 安全基线规则先在同仓独立目录 + 独立封闭 Schema 校验 + 独立签名发布流水线孵化**，验证版本化兼容契约后，仅在发布节奏或权限边界出现真实拆分需求时再通过 ADR 评估迁出。

---

## M0：工程基础与全局契约冻结（当前阶段）

- **目标**：搭建纯 Rust + SolidJS 单仓骨架与工程规范、落地 2SKD 密码学内核与标准测试向量、资产模型与多层分组继承/`ErDiagram` 模型、加密元数据存储与可重建 FTS5、防回滚高水位与库外锚点（验证重启解锁/错误口令/中断恢复）、`plugin-abi` 契约与封闭规则包 Schema（含驱动成熟度 `L1/L2/L3`、逐渠道 Feature 矩阵定义）、自动生成 TS 契约与 `MockBridgeAdapter`、桌面最小纵切（发布构建下两条真实路径：**本地 SQLite 查询 + 经 SSH 隧道的 PostgreSQL 查询** + 内存水位通道 + 验证无 `libssl-dev` / 无 `libdbus-sys`）、M0 性能基线建档，以及单账户治理两条阻断路径实测（缺少高风险人工放行、PR 修改门禁配置试图自行放行）。
- **验收标准**：`bash scripts/verify-gate.sh` 全绿；密码学、分组继承、存储/崩溃恢复与防回滚测试全量通过；TS 契约与 Rust 100% 同步生成；最小纵切两条查询路径在发布构建上跑通；两条治理阻断路径实测有效；M0 基线仅建档、不设阈值。详细任务清单见 [M0-issues.md](M0-issues.md)。

## M1：Vault 引擎 + 内存看门狗 + 桌面端集成

- **目标**：落地磁盘 Vault 完整格式与系统硬件密钥库集成；实现三级内存看门狗与分设备档预算动作（含反复开关页内存回落压测与防 OOM 取消机制）；完成 SolidJS 深色极简桌面端集成（Vault/Workspace 分离、`Ctrl+K`、自由混排分屏、`MockBridgeAdapter` 切换真实 Tauri 联调、UI 页面契约与视觉截图 Diff 门禁）。
- **验收标准**：桌面端冷启动目标 < 300ms、空载内存目标 Rust 主进程 RSS < 40MB 与含 WebView 整应用 RSS < 90MB（实测建档对照）；多层分组跳板/凭据/监控/安全标继承端到端通过；反复开关标签页与内存熔断压力演练稳定不崩溃。

## M2：SSH / SFTP + 串口 + 远端 OS 识别 + 简易无探针主机监控 + 笔记

- **目标**：`russh` 终端（多级跳板穿透、端口转发、X11、会话广播、ZMODEM `rz/sz`、滚动历史 `lz4_flex` 冷历史压缩）、同会话 SFTP 双栏并发（滑动窗口并发 + 跨服直传 + SUDO 提权编辑）、SSH 静默探测 OS 自动配图标、**SSH 无探针主机监控**（独立静默 `exec` 通道只读采集，内存环形缓冲 + 后台休眠）、`desktop-direct` 桌面串口 `serial2-tokio`（商店/移动 Profile 编译期剔除）、`@milkdown/crepe` 笔记与 Runbook。
- **验收标准**：Docker 多台 Linux/SSH 跳板靶机真实联调通过；`cat 50MB` 高刷日志有界可控不 OOM；无探针监控切后台暂停采样且零交互历史污染；跨服大文件传输 SHA-256 100% 一致；Linux WebKitGTK 实机运行稳定。

## M3：核心数据管理（SQLite / MySQL / MariaDB / PostgreSQL / Redis / Elasticsearch）+ 多 ER 关系图 + AI 网关

- **目标**：SQLite / MySQL & MariaDB / PostgreSQL 原生纯 Rust 驱动真机回归达到 `L3`、数据库架构分类目录视图、`@tanstack/solid-table + virtual` 虚拟分页浏览、CodeMirror 6 智能 SQL 编辑、Staged Changes + SQL Preview + 生产 Safe Mode、流式大 SQL 批量导入；内置 **Redis**（协议兼容目标含 Valkey）与 **Elasticsearch**（含 OpenSearch HTTP/REST 适配器）；**多 ER 关系图绘制**（`@antv/x6` + `elkjs`，单库多图、自由拖放、字段级正交避障连线、逻辑外键、4 种自动排列算法、导出 SVG/PNG/Mermaid/DDL、关页显式 `dispose()`）；对应数据源简易无探针状态监控；多 `.toml` 文件 AI 接入与本地自动脱敏网关。
- **验收标准**：真实 100 万行表有界流式翻阅不 OOM、内存曲线平稳；生产库无 `WHERE` 的 `DELETE/UPDATE` 与高危删键 100% 拦截；抓包核验 AI 请求零明文凭据外泄；ER 图切换与反复开关页后 RSS 趋稳。

## M4：WASM 沙箱、企业与国产纯 Rust 驱动、远程桌面与零知识同步

- **目标**：分两个连续子阶段推进，完成后合并验收关闭 M4：
  - **M4a（WASI 0.2 沙箱、远程文件与零知识同步）**：`wasmtime 51.x` WASI 0.2 沙箱（仅 `desktop-direct` 开放第三方签名安装、凭据代理绝不触及原始数据库凭据、域名白名单与 SSRF 四防线）、WebDAV (`opendal`) & FTP(S) (`suppaftp`)、WebDAV/S3 零知识增量同步（含 `TeamKeyset` 分发、全保留历史版本撤销重加密与状态呈现）。
  - **M4b（企业/国产纯 Rust 驱动与远程桌面）**：先核验依赖清单与授权边界后，在同仓按 Feature 接入 **SQL Server (`tiberius-ng`)**、**MongoDB (`mongodb`)**、**TDengine (`taos` WS/REST，严禁 `libtaos`)**、**Oracle (纯 Rust Thin TNS)**、**达梦（DM8）**、**人大金仓（KingbaseES，含 SM3）**、**瀚高（HighGo DB，含 SM3）**，通过各自最小可证明真机回归集方从 `L1 Preview` 晋级 `L2`；交付纯 Rust RDP (`ironrdp` + 剥离未登记 C 依赖验证) 与 VNC (`noVNC` + Rust 安全隧道)。
- **验收标准**：越权域名与跨能力路径 100% 阻断；双端并发修改冲突无数据丢失；WASM `drop(Store)` 释放线性内存；各渠道构建产物经依存树与链接符号校验不含禁限原生依赖；逐引擎形成支持能力与未支持边界文档。

## M5：空间数据库适配（PostGIS / ArcSDE / 超图）、瓦片预览与跨资产流式 ETL

- **目标**：先完成 ArcSDE（只读浏览 vs 版本化编辑能力分层）与超图（`.udbx` / `SDX+` 格式规范与授权边界）前置预研，确认无需闭源 SDK 后，以 `SpatialAdapter` 交付 **PostGIS**、**ArcSDE 系列（PG / Oracle / SQL Server）**、**超图（`.udbx` 与 SDX+）**、GeoPackage、MBTiles 与 PMTiles 浏览；Rust 流式 MVT 切片 + 前端按需加载 **MapLibre GL JS**（支持天地图与自定义内网瓦片）；流式有界 `Source -> Transform -> Sink` ETL 引擎（Shapefile/CRS/拓扑/数值精度 4 类预检 + Dead-Letter + 对账审计单）。
- **验收标准**：10 万+ 复杂多边形查表与切片有界运行不 OOM；导出 Shapefile 截断预警准确；ETL 完成后总行数、NULL 计数与 BBox 对账 100% 精确。

## M6：移动端与 HarmonyOS NEXT 扩展 + 多渠道商店上架对齐

- **目标**：基于逐渠道 Allowlist（默认编入轻量核心驱动集 + 包体预算门禁）交付 Tauri v2 Mobile 伴侣端（iOS / Android）与 HarmonyOS NEXT 原生外壳（ArkTS + ArkWeb + `ohos-rs` + HUKS）；移动端显式启用 `wasmtime` `pulley64` 解释器，编译期剔除本地 Shell 与串口/USB；实现移动“**回到前台后恢复**”语义（自动重连，在途写操作标为**结果未知**禁止自动重放）。
- **前置实机与商店验签**：按 10 渠道独立 Manifest 在对应签名包（DMG 公证 / MAS / MS Store / Flathub / Snap / Android 16 KB 真机 / iOS 真实演示账号 / 鸿蒙签名 HAP 真机）逐项完成权限与隐私合规试审。
- **验收标准**：全平台加密资产库增量同步互通；iOS / HarmonyOS NEXT 无 JIT/`PROT_EXEC` 异常且不触达 Jetsam 杀进程阈值的内存演练稳定。

## M7：无探针安全基线检测与加固

- **目标**：在同仓独立目录与独立签名流水线（`.pkp` 封闭 Schema、Key ID 轮换/撤销、防回滚版本号、离线验签与资源配额）下孵化无探针安全基线检查与加固模块：
  - **覆盖标准的可技术验证控制项**：CIS Benchmarks（商业再分发须先完成 CIS 授权核验）、ISO 27001 / NIS2 技术控制映射、等保 2.0（GB/T 22239）与国密技术项，清晰标注适用目标系统、不可自动判定条件与人工复核项；
  - **严格分离模式**：只读 `audit`（零远端配置变更）与确认式 `remediation`（修改方案、配置 Diff、自动备份、语法预检如 `sshd -t`、状态漂移二次复核、部分成功记录与可恢复路径）；
  - 不涉及远端软件部署或集群搭建。
- **验收标准**：只读检测在靶机上保持文件与配置零变更；状态漂移注入准确阻断误改；未签名或降级规则包 100% 拒绝加载；支持导出审计报告。
