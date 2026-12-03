# 性能与分设备档内存基准记录（Benchmarks）

每次里程碑验收必须将实测环境、硬件配置、构建参数、目标设备档及真实测量数据记录于本目录（例如 `M0-baseline.md`、`M1-desktop-baseline.md`、`M3-1m-rows-query.md`）。各里程碑只记录当时已交付功能的指标，不虚构尚不存在的功能：

- **M0 只做建档，不设性能通过阈值**（`M0-baseline.md`）：记录桌面最小切片在发布构建配置（含 LTO/strip）下的产物二进制体积、空载 RSS（Rust 主进程与含 WebView 整应用分别记录）与冷启动耗时的实测值与采集命令，同时记录两条最小纵切路径（本地 SQLite 查询、经 SSH 隧道的 PostgreSQL 查询）实测数据。
- **设备分档预算对齐**：自 M1（桌面档）与 M6（移动/低配真机档）起，对照 [1-system-overview.md](../architecture/1-system-overview.md) 中对应的设备分档内存预算，实测记录峰值 RSS、在途字节、连续任务/反复开关重型标签页（ER 图 / 地图 / 笔记）后 RSS 是否回落趋稳，以及触发 `Warning` / `Circuit-Breaker` 或系统杀进程恢复的行为。
- **典型重度负载指标**（如 20 路 SSH + 5 路数据库连接 + 百万行分页、百万行 SQL 导入吞吐与峰值内存）：对应功能在 M3 交付，自 M3 起实测建档。
- **区分目标值与实测值**：规划文档（[roadmap.md](../milestones/roadmap.md)、`docs/architecture/`）里的性能数字属于目标值，未实测前不得当作已完成事实引用；本目录仅记录真实采集输出与原始命令。
