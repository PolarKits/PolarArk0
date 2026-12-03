# ADR-1：升级 Rust 1.100.1 基线与本地工程配置骨架

- **状态**：`Accepted`
- **关联 Issue**：`#1`
- **日期**：2026-12-03

## 背景（Background）
- 仓库初始基线锁定工具链为 `1.99`（MSRV `1.97`），根 `Cargo.toml` 仍使用 `resolver = "2"`，缺少 `.cargo/config.toml`、`rustfmt.toml`、`clippy.toml` 与 `.editorconfig` 等本地工程配置文件。
- 官网发布 Rust `1.100.1`（2026-11-27，热修 `1.100.0` 中的 `const Iterator` 类型推断回归），稳定了 Never Type (`!`)、`DropGuard`、`Allocator` 核心 trait、Cargo 原生 lint 体系（`[lints.cargo]`）与供应链冷却期配置（`registry.global-min-publish-age`）。
- 治理审计同时发现 `scripts/lib/path_policy.py` 与 `.github/CODEOWNERS` 未保护 `.cargo/`、`clippy.toml`、`rustfmt.toml`、`deny.toml`，且 `scripts/lib/zero_fake_scan.py` 的 `RUST_SCAN_DIRS` 漏掉了 `plugins/` 与 `baselines/`。

## 决策（Decision）
- 将 `rust-toolchain.toml` 与根 `Cargo.toml` 的 `rust-version` 同步升级至 `1.100.1`，在 `.github/workflows/ci.yml` 中使用固定 Commit SHA 的 `dtolnay/rust-toolchain` 并传参 `toolchain: "1.100.1"`，同时将 MSRV 检查作业同步为 `MSRV 1.100.1`（启用 `CARGO_BUILD_WARNINGS: "deny"`）。
- 在根 `Cargo.toml` 启用 `resolver = "3"`，将 `[workspace.lints.rust]` 收紧为 `unsafe_code = "deny"` 与 `unsafe_op_in_unsafe_fn = "deny"`，补充 `clippy::undocumented_unsafe_blocks` / `clippy::multiple_unsafe_ops_per_block` / `clippy::dbg_macro = "deny"`，启用 `[workspace.lints.cargo] unused_dependencies = "deny"`（对 M0–M4 预锁定依赖暂设 `unused_workspace_dependencies = "allow"`，待 M4 驱动落地后收紧），并配置 `[profile.dev.package."*"]` 与 `[profile.release]`。
- 新增最小本地配置骨架：`.cargo/config.toml`（`global-min-publish-age = "3 days"`）、`rustfmt.toml`（`edition = "2024"`、`style_edition = "2024"`、`newline_style = "Unix"`）、`clippy.toml`（`msrv = "1.100.1"`、`allow-unwrap-in-tests = true`、`allow-expect-in-tests = true`）与 `.editorconfig`。
- 将 `.cargo/`、`clippy.toml`、`.clippy.toml`、`rustfmt.toml`、`.rustfmt.toml`、`deny.toml` 纳入 `scripts/lib/path_policy.py`、`.github/CODEOWNERS` 与 `AGENTS.md` 受保护列表；同步 `scripts/lib/zero_fake_scan.py` 的 `RUST_SCAN_DIRS`；在 `docs/architecture/1-system-overview.md` 补充 Rust 2024 / 1.100.1 编码与契约基线，并同步 `2-vault-crypto-and-hierarchy.md`、`5-external-dependencies.md`、`M0-issues.md`、`workflow.md`。

## 备选方案（Alternatives）
- 方案 A（仅升工具链至 `1.100.1`，MSRV 维持 `1.97`）：虽可兼容旧版外部打包运行时，但全仓代码与配置无法依赖 1.100 特性与 `[workspace.lints.cargo]`，持续承担双版本兼容成本。
- 方案 B（采用：工具链与 MSRV 同步升级至 `1.100.1`）：PolarArk 为锁定工具链构建的终端应用单仓，同步升级收益最大且在 M0 阶段切换零成本。

## 影响文件（Protected Files）
- `rust-toolchain.toml`
- `Cargo.toml`
- `.cargo/config.toml`
- `clippy.toml`
- `rustfmt.toml`
- `.editorconfig`
- `.github/CODEOWNERS`
- `.github/workflows/ci.yml`
- `AGENTS.md`
- `scripts/lib/path_policy.py`
- `scripts/lib/zero_fake_scan.py`
- `docs/adr/ADR-1-rust-1-100-1-baseline.md`
- `docs/architecture/1-system-overview.md`
- `docs/architecture/2-vault-crypto-and-hierarchy.md`
- `docs/architecture/5-external-dependencies.md`
- `docs/milestones/M0-issues.md`
- `docs/process/workflow.md`

## 回滚与验收（Rollback & Verification）
- 验收命令：`bash scripts/verify-gate.sh` 与 `node --test scripts/tests/*.test.mjs` 全绿，且 GitHub Actions 中 `CI & Commit Guard`、`MSRV 1.100.1`、`RustSec Audit` 通过。
- 远端门禁配合：须由 `@janssenkm` 在 GitHub `protect-main` Ruleset 将必选状态检查 `MSRV 1.97` 更新为 `MSRV 1.100.1`，并审阅当前 PR HEAD SHA 后加挂 `approved:protected` 标签。
- 回滚方案：`git revert` 本 ADR 对应的 Squash 提交，并将 `protect-main` Ruleset 必选检查恢复为 `MSRV 1.97`。
