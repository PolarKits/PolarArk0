# ADR-5：对 `r-efi` 的 Dependency Review 许可例外

- **状态**：`Accepted`
- **关联 Issue**：`#22`
- **日期**：2026-12-03

## 背景（Background）
- PR #18 引入 `rand 0.10.4` 后，`Cargo.lock` 包含 `getrandom 0.4.3` 的全平台依赖 `r-efi 6.0.0`。
- `r-efi` 的许可表达式为 `MIT OR Apache-2.0 OR LGPL-2.1-or-later`。Dependency Review 的 `deny-licenses` 对 OR 表达式做保守匹配，任一分支命中即拒绝整包，因此 PR #18 的 Dependency Review 被拦截。
- 已核实 `r-efi` 仅在 `cfg(all(target_os = "uefi", getrandom_backend = "efi_rng"))` 下编译；PolarArk 当前 Linux、Windows、macOS、Android、iOS、HarmonyOS 目标与三套构建 Profile 均不构建 UEFI target。
- `r-efi` 上游仍活跃，包内 `AUTHORS` 提供 MIT、Apache-2.0 与 LGPL-2.1+ 三选一许可文本，存在选择 MIT 或 Apache-2.0 的合法空间。

## 决策（Decision）
- 在 `.github/workflows/security.yml` 的 Dependency Review 步骤增加 `allow-dependencies-licenses: pkg:cargo/r-efi@6.0.0`，仅对 `r-efi` 包设置许可例外。
- 保留现有 `deny-licenses: GPL-2.0, GPL-3.0, AGPL-3.0, LGPL-2.1, LGPL-3.0, SSPL-1.0` 与 `fail-on-severity: high` 不变，不引入 `allow-licenses` 白名单。
- 增加 `scripts/tests/security-license-policy.test.mjs`，锁定唯一豁免 purl、许可拒绝列表与严重性阈值，并防止出现其他许可豁免或扩大豁免范围的配置。

## 批准范围（Approval Scope）
- 维护者于 2026-12-03 在 Issue #22 明确批准本例外，并允许为本 Issue 启用 `ALLOW_PROTECTED_EDIT=1`；对应 PR 仍须添加 `approved:protected`，并由维护者对最终 HEAD SHA 给出 `APPROVE-HEAD`。
- 已确认当前 `dependency-review-action` 的 `purlsMatch` 忽略 purl 的版本字段，且许可排除发生在许可校验之前。因此 `pkg:cargo/r-efi@6.0.0` 实际是**包名级、覆盖 `r-efi` 全版本与全部许可状态**的豁免，而不是仅限 6.0.0 的版本级例外。
- 本批准仅覆盖 `r-efi` 的上述包名级豁免，不放行其他依赖、其他许可或更宽的匹配规则；构建目标、许可状态或依赖范围发生变化时须重新评审。
- 本批准不构成 PR #18 的整体放行；其 CodeQL 与高风险 `APPROVE-HEAD` 阻塞仍需单独处理。

## 补偿控制（Compensating Controls）
1. **UEFI 构建门禁**：当前不构建 UEFI target，因此该例外不会进入当前产品构建链；未来新增 UEFI target 或启用 `efi_rng` 后端时，必须重新评审 `r-efi` 的许可与构建范围。
2. **保留原有拒绝策略**：`deny-licenses` 六项拒绝列表与 `fail-on-severity: high` 保持不变，其他 GPL、LGPL、AGPL 与 SSPL 依赖仍按原策略阻断。
3. **许可策略回归测试**：断言 `allow-dependencies-licenses` 精确为 `pkg:cargo/r-efi@6.0.0`，且不存在其他条目、`allow-licenses` 白名单或扩大豁免配置。
4. **后续版本级控制**：未来接入 `cargo-deny` 时采用版本级例外，恢复版本维度的 fail-closed；不得把当前包名级豁免直接迁移为全版本许可白名单。
5. **PR 放行边界**：PR #18 仍须独立通过 CodeQL，并满足高风险路径的当前 HEAD SHA `APPROVE-HEAD` 要求。

## 备选方案（Alternatives）
- **方案 A（采用：按 purl 精确豁免 `r-efi`）**：使用 Dependency Review 提供的包级例外，不改变其他许可拦截规则；通过 ADR 与回归测试记录并限制实际覆盖范围。
- **方案 B（改用 `allow-licenses` 白名单）**：需要枚举全部依赖许可，后续新增许可类型都要修改 CI，维护成本高且容易扩大放行面。
- **方案 C（移除 `getrandom` / `r-efi`）**：`getrandom` 被 `argon2`、`crypto-common`、`rand` 三条路径引入，移除会破坏 2SKD 盐与 AEAD nonce 的 OS CSPRNG 来源，安全风险高。
- **方案 D（仅记录 ADR、不改 CI）**：可保留事实，但 PR #18 的 Dependency Review 仍会失败，不能解决当前阻断。

## 影响文件（Protected Files）
- `.github/workflows/security.yml`
- `docs/adr/ADR-5-r-efi-license-exception.md`
- `scripts/tests/security-license-policy.test.mjs`

## 回滚与验收（Rollback & Verification）
- **验收命令**：
  ```bash
  node --test scripts/tests/*.test.mjs
  bash scripts/verify-gate.sh
  ```
- 许可策略回归测试须确认唯一豁免项、拒绝列表和严重性阈值均未变化；完整门禁须实际运行并以退出码 0 通过。
- **回滚方案**：`git revert` 本 ADR 对应的 Squash 提交即可恢复原许可策略。
