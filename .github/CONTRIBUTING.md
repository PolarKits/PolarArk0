# 参与 PolarArk 贡献（Contributing Guide）

欢迎参与 **PolarArk（极地方舟）** 开发。请先阅读仓库根目录的 [AGENTS.md](../AGENTS.md) 与 [docs/process/workflow.md](../docs/process/workflow.md)。

## 一、贡献流程（Fork → PR → 低权限 CI → 独立审查 → Squash）

1. **先建单或认领 Issue**：
   - 使用 `.github/ISSUE_TEMPLATE/` 提交清晰的任务或缺陷单（标题遵循 `<scope>: <简明标题>`）；
   - 外部贡献者提交的 Issue 在维护者核对规格并评论 `/adopt` 显式采纳后，方可进入 `status:ready` 开发队列。
2. **Fork 并保持环境一致**：
   - 本地工具链使用 `rust-toolchain.toml` 锁定的 **Rust `1.100.1`**（MSRV `1.100.1`，Edition 2024）与 `package.json` 声明的 Node.js / `pnpm`；
   - 克隆后启用仓内 Git 钩子：`git config core.hooksPath .githooks`。
3. **提交前全量自检**：
   - 运行 `bash scripts/verify-gate.sh` 与 `node --test scripts/tests/*.test.mjs`；
   - 严禁遗留 `todo!()`、`unimplemented!()`、空壳返回或 `#[ignore]` / `.skip` 测试；
   - 严禁引入 [docs/architecture/5-external-dependencies.md](../docs/architecture/5-external-dependencies.md) 禁止的外部 C/FFI 库；
   - 严禁使用 `git commit --no-verify`，提交记录中不得出现禁用署名。
4. **发起 Pull Request**：
   - 在 PR 正文使用未加反引号的 `Closes #<issue>` 关联对应 Issue，并如实粘贴 `bash scripts/verify-gate.sh` 退出码与关键输出；
   - 外部 Fork PR 将在 GitHub 低权限 runner 上运行构建与静态门禁（不暴露任何发布/签名凭据），经独立只读审查及维护者 `@janssenkm` 确认（高风险/受保护路径须绑定当前 40 位 HEAD SHA 的 `APPROVE-HEAD: <sha>`）后以 Squash Merge 合入 `main`。
