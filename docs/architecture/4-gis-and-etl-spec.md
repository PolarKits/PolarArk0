# 4. 空间数据库适配（PostGIS / ArcSDE / 超图）、瓦片预览与流式 ETL 规范

> **定位说明**：空间数据可视化渲染与全量 ETL 引擎计划在 **M5 里程碑** 交付；核心数据类型、空间适配接口位与结果视图插槽在 **M0 即冻结预留**，避免后期推翻契约。

---

## 一、空间数据库适配与前期架构预留

**PostGIS、ArcSDE 系列与超图（SuperMap）均不作为独立网络协议驱动重复开发**，而是以可组合的 **`SpatialAdapter`** 形态挂载在底层纯 Rust 数据库驱动（PostgreSQL、Oracle、SQL Server、SQLite、达梦/金仓/瀚高）之上，按元表嗅探激活：

1. **统一类型系统一等公民 `DbValue::Geometry(GeometryRef)`**：
   - 严禁将空间字段降级为裸 `Bytes/BLOB`；
   - `GeometryRef` 包含 `srid: Option<i32>`（如 `4326`、`4490`、`3857`）、`kind: GeometryKind`、`bbox: Option<[f64; 4]>`、`byte_len: u32`、`vertex_count: Option<u32>`，以及 **`wkb: Option<Vec<u8>>`（默认 `None`！）**；
   - **防 OOM 核心**：复杂多边形查表流仅传输轻量摘要（`summary_label()` 优先结合 `vertex_count` 显示，缺失时显示字节数），仅在用户点击预览或切入地图视图时按需流式拉取 EWKB 或由 Rust 后端实时切片为 MVT。

2. **空间目录与各系列适配边界（`DriverCapabilities::SPATIAL`）**：
   - **PostGIS 系列（on PostgreSQL）**：复用 `tokio-postgres`，查询 `geometry_columns` / `geography_columns` 并解析 EWKB/WKB。
   - **ArcSDE 系列（ArcSDE for PostgreSQL / Oracle / SQL Server）**：**不引入闭源 ArcObjects SDK**，直接复用对应底层纯 Rust SQL 驱动并识别 `SDE.LAYERS` / `SDE.SPATIAL_REFERENCES`：
     - *只读空间图层浏览（M5 基础目标）*：PostgreSQL / Oracle 经 `sde.st_asbinary` / `sde.st_astext` 读取几何（前提：服务端已部署 `st_shapelib`）；SQL Server 现代版本直接读取原生 `geometry` / `geography`；
     - *明确拆分验收边界*：早期 `SDEBINARY` 专有列解析与 **ArcSDE 版本化地理数据库编辑（Versioned Editing）**列为独立预研项，未通过专项验证前仅标注 Preview / 只读支持。
   - **超图（SuperMap）系列**：
     - *桌面单文件 `.udbx`*：基于 SQLite，复用 `rusqlite` 按公开规范解析 `SmRegister` / `SmFieldInfo` / `SmDataSourceInfo` 与标准 2D/3D 点线面 `SmGeometry`；
     - *数据库型 SDX+（PostgreSQL / Oracle / SQL Server / 达梦 / 金仓 / 瀚高）*：复用底层纯 Rust 驱动查询 `SMREGISTER` / `SMGEOMETRY`；
     - *前置格式与授权核验门禁*：M5 开发前须完成 `.udbx` / `SDX+` 公开规范、复杂 CAD `GeoHeader` 边界与相关授权条款核验（未齐备前仅作 Preview）；明确不支持早期闭源 `.udb/.udd` 文件格式与专有 C++ SDK。
   - **开源地理与瓦片数据源**：本地 SQLite 文件同时嗅探 GeoPackage（`gpkg_contents`）与 MBTiles（`tiles`），并支持开源单文件矢量瓦片归档 **PMTiles**（本地或对象存储 Range 分片读取）。

3. **查询结果区多视图插槽（开源 MapLibre GL JS 视图）**：
   - 前端结果区通过 View Registry 按需切换 `[ 表格视图 | JSON/文本视图 | 地图视图 ]`；
   - 仅当检测到 `Geometry` 列或打开 MBTiles / PMTiles 数据源时，才通过 Vite 动态分包加载开源 **`MapLibre GL JS`**（支持 `MVT / .pbf`、开源样式规范、天地图与自定义内网瓦片服务）；切换或关闭页时显式销毁 WebGL 上下文；
   - 10 万+ 要素大图层由 Rust 后端有界流式即时生成标准 **MVT（`.pbf`）** 喂给地图画布。

---

## 二、跨资产流式 ETL 架构与数据丢失防线

### 1. 流式有界管线
`Source (DB 表 / SQL 查询 / GIS 文件 / 远程 VFS) -> Transform (字段映射 / 类型转换 / SRID 投影) -> Sink (目标库 COPY/Bulk / 目标文件)`
- 中间通道采用固定有界队列上限与在途字节上限，支持随时暂停/取消与实时速率统计。

### 2. 四类强制预检的数据丢失风险（Preflight Check）

| 风险类别 | 常见损毁场景 | PolarArk 强制防护措施 |
| :--- | :--- | :--- |
| **Shapefile 格式物理限制** | `.dbf` 字段名截断至 10 字节、文本限 254 字节、无真 `NULL`、不支持混合几何、单文件超 2GB 损坏 | 执行前弹出**有损预检报告**高亮将被截断/改名的字段；默认推荐无损 **GeoPackage (`.gpkg`) / FlatGeobuf** |
| **坐标系与偏移风险** | CGCS2000 (`4490`) / WGS84 (`4326`) / 地方独立坐标系混用引发几十至数百米偏移 | 强制显式保留 `SRID + WKT2`，**禁止静默丢弃 CRS 或隐式重投影** |
| **高维坐标与无效拓扑** | Z/M 维与圆弧曲线导出至 GeoJSON 退化丢失；自相交多边形触发空间索引异常 | 显式策略开关：**`StrictFail`（零静默丢失，报错中止）** vs **`RepairAndQuarantine`（修复合法几何并将失败要素完整写入异常隔离表 Dead-Letter）** |
| **高精度数值与日期精度** | Oracle `NUMBER(38)`、`BIGINT UNSIGNED` 经 JS `f64` 丢失低位精度 | Rust ETL 通道内部全部以定点数/精确字符串/原始字节透传，严禁经过 JS `Number` |

每次 ETL 完成后必须生成**对账审计单**：核对源与目标的 `总行数`、`NULL 计数`、`空间总 BBox 范围` 与 `异常隔离数`。
