# Drivers

存放纯 Rust 协议与数据驱动 crate，按技术域扁平命名（例如 `drivers/sql-sqlite/`、`drivers/remote-ssh/`），在单一 Cargo Workspace 内通过 Cargo Feature 按构建 Profile 裁剪。M0 阶段暂不预建空壳子目录。

单向依赖红线：`apps/*` → `crates/*` 与 `drivers/*` → `crates/plugin-abi`；驱动层禁止直接触碰 `crates/core-crypto` 根密钥，也禁止反向依赖 `apps/*`。WASI 插件与 M7 基线规则包分别在 M4 / M7 按需创建 `plugins/` 与 `baselines/`。
