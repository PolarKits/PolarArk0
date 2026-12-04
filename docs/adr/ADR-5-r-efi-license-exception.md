# ADR-5：为 getrandom 的 UEFI 专属依赖 `r-efi` 设置 Dependency Review 许可例外

- **状态**：`Accepted`
- **关联 Issue**：`#22`
- **日期**：2026-12-03

## 背景（Background）
- **阻断来源**：PR #18（合入时 HEAD 为 `ccdee73a`）为 `crates/core-crypto` 引入 `rand 0.10.4`，`Cargo.lock` 随之新增 `getrandom 0.4.3` 与 `r-efi 6.0.0`，这两个包在 PR #18 合入前的 `main` 上均不存在。`r-efi` 声明的许可表达式为 `MIT OR Apache-2.0 OR LGPL-2.1-or-later`，其中 `LGPL-2.1-or-later` 分支满足 `.github/workflows/security.yml` 中 `deny-licenses` 的 `LGPL-2.1`。Dependency Review 用 `satisfiesAny` 判断许可表达式能否被拒绝名单中的任一许可满足，满足即拒绝整个包，不因表达式另有 MIT 或 Apache-2.0 分支而放行。PR #18 因此曾被判定 1 个许可不兼容包并阻断。
- **依赖路径（按 PR #18 的 `Cargo.lock` 核对，`ccdee73a` 与早期核对所用的 `dc8dd530` 逐字一致）**：

  | 包 | 直接依赖者 |
  | :--- | :--- |
  | `r-efi 6.0.0` | `getrandom 0.4.3` |
  | `getrandom 0.4.3` | `rand 0.10.4`、`crypto-common 0.2.2`、`password-hash 0.6.1`、`phc 0.6.1` |
  | `phc 0.6.1` | `password-hash 0.6.1` |
  | `password-hash 0.6.1` | `argon2 0.6.0` |
  | `rand 0.10.4`、`argon2 0.6.0` | `core-crypto 0.1.0` |

  Issue #22 最初正文把 `argon2` 列为 `getrandom` 的引入路径（易被读成直接依赖），此处更正：`argon2` 不直接依赖 `getrandom`，而是经 `password-hash` 与 `phc` 间接到达；`crypto-common` 则被 `digest`、`cipher`、`aead`、`universal-hash` 共用。
- **为何进入 `Cargo.lock` 却不进入构建产物**：`getrandom 0.4.3` 只以 target 专属依赖的形式声明 `r-efi`（`[target.'cfg(all(target_os = "uefi", getrandom_backend = "efi_rng"))'.dependencies.r-efi]`），且仅在 `src/backends/efi_rng.rs` 中引用。`Cargo.lock` 与平台无关，会记录全部 target 的依赖，所以 `r-efi` 被写入锁文件。PolarArk 当前的目标平台（Linux、Windows、macOS、Android、iOS、HarmonyOS NEXT）与三套构建 Profile（`desktop-direct`、`desktop-store`、`mobile-store`）都不满足 `target_os = "uefi"`，该依赖不会被编译、链接或分发。
- **许可文本位置**：`r-efi 6.0.0` 发布包内没有独立的 `LICENSE` 或 `NOTICE` 文件。`Cargo.toml` 声明 `license = "MIT OR Apache-2.0 OR LGPL-2.1-or-later"`，相关文本都在包内 `AUTHORS` 文件：`LICENSE:` 段声明三重许可；`AUTHORS-MIT:` 段是 MIT 的完整正文；`AUTHORS-ASL:` 与 `AUTHORS-LGPL:` 段只有简短声明和官方 URL（`http://www.apache.org/licenses/LICENSE-2.0` 与 `http://www.gnu.org/licenses/`），不含 Apache-2.0 与 LGPL-2.1 的完整正文。`README.md` 的 License 一节指向该文件。下游可以选择三者之一适用。
- **豁免的真实语义（已对照上游源码）**：

  | 版本 | 固定 Commit SHA | 运行时 |
  | :--- | :--- | :--- |
  | v4.9.0（`main` 当前固定） | `2031cfc080254a8a887f58cffee85186f0e49e48` | `node20` |
  | v5.0.1（PR #20 计划升级） | `bbc44d14a204704ccc493733616cd1e93a0321ec` | `node24` |

  - 两版的 `src/purl.ts` 逐字一致，`src/licenses.ts` 逻辑一致（仅类型声明与 `catch` 的书写形式不同）。
  - `src/purl.ts` 的 `purlsMatch(a, b)` 只比较 purl 的 `type` 与完整名称（`namespace/name`，大小写不敏感），不比较 `version`。v4.9.0 的 `dist/index.js` 编译产物与源码一致。
  - `src/licenses.ts` 的 `groupChanges()` 先按 `allow-dependencies-licenses` 剔除匹配的包，再对剩余的包做许可校验。被剔除的包既不进入 `licensed` 列表也不进入 `unlicensed` 列表，因此 `deny-licenses`、许可缺失（`NOASSERTION`）与 SPDX 表达式无法解析三类判定都不会作用于它。
  - 结论：`pkg:cargo/r-efi@6.0.0` 是对 `r-efi` 的**包名级、全版本、全许可状态**豁免，`@6.0.0` 只是书写形式，不构成版本约束。v4.9.0 与 v5.0.1 在这一点上行为一致，PR #20 的升级不改变豁免语义。
  - 豁免只作用于许可检查；漏洞检查与 `deny-packages` 机制不受影响（当前未配置 `deny-packages`）。
- **OpenSSF Scorecard 预警**：`r-efi 6.0.0`（上游仓库 `r-efi/r-efi`）的 OpenSSF Scorecard 为 2.8，低于该 action 的默认告警阈值 3，是本次 Diff 中唯一被标记的包；PR #18 早期的 [Dependency Review 摘要](https://github.com/PolarKits/PolarArk/pull/18#issuecomment-7375109782)（2026-12-03）与豁免生效后的运行日志给出同一数值。失分项为 Code-Review 0（30 个 changeset 中 1 个经批准）、Token-Permissions 0、Branch-Protection 0、Security-Policy 0、License 0（未检测到许可证文件）、Fuzzing 0、SAST 0、Pinned-Dependencies 0、Signed-Releases -1、Packaging -1，Maintained 为 4。该预警只作提示，不改变检查结论。
- **上游弃用提示**：`deny-licenses` 在 v4.9.0 与 v5.0.1 的运行摘要中均被标记为“可能在下一个主版本移除”（上游 `actions/dependency-review-action` issue 997）。
- **维护者批准**：`@janssenkm` 于 2026-12-03 在 [Issue #22 的批准评论](https://github.com/PolarKits/PolarArk/issues/22#issuecomment-7381947002)中确认按上述包名级语义批准，并列出补偿控制要求。该批准不构成 PR #18 的整体放行。

## 决策（Decision）
- **配置变更**：在 `.github/workflows/security.yml` 的 `Run Dependency Review` 步骤新增 `allow-dependencies-licenses: pkg:cargo/r-efi@6.0.0`，并以注释写明这是包名级、全版本豁免。
- **保持不变**：`deny-licenses: GPL-2.0, GPL-3.0, AGPL-3.0, LGPL-2.1, LGPL-3.0, SSPL-1.0`、`fail-on-severity: high` 与 `comment-summary-in-pr: on-failure` 保持原值。不引入 `allow-licenses` 白名单，不使用通配 purl（如 `pkg:cargo/*`）。
- **豁免范围**：仅限 `r-efi` 这一个包名在 Dependency Review 许可检查中的豁免，不扩展到其他包、其他检查工具或通配规则。
- **回归测试**：新增 `scripts/tests/security-license-policy.test.mjs`，对 `security.yml` 做静态断言：
  1. `allow-dependencies-licenses` 在整个工作流中只声明一次，且精确等于 `pkg:cargo/r-efi@6.0.0`，不含通配 purl；
  2. 未设置 `allow-licenses`；
  3. 六项 `deny-licenses` 不变；
  4. `fail-on-severity` 为 `high`；
  5. 步骤注释写明 `purlsMatch` 忽略版本、属包名级豁免并引用 ADR-5。

  该测试只能约束豁免清单的书写范围，不能恢复版本维度的校验，也不验证 action 的运行时行为。
- **许可义务**：

  | 阶段 | 事实 | 义务 |
  | :--- | :--- | :--- |
  | 当前 | `r-efi` 仅出现在 `Cargo.lock`，不编译、不链接、不分发，仓库内也不含其源码 | 不分发 `r-efi`，MIT 与 Apache-2.0 的版权与许可声明保留义务、NOTICE 相关义务均不触发 |
  | 未来为 UEFI target 构建并分发 | `r-efi` 经 `getrandom` 的 `efi_rng` 后端被编译并链接进分发产物 | 上述义务触发。选 MIT：随分发副本保留 `AUTHORS` 中 `COPYRIGHT` 段的版权声明与 `AUTHORS-MIT:` 段的许可声明。选 Apache-2.0：包内没有 Apache-2.0 全文，须自行附带完整许可证文本，并保留 `COPYRIGHT` 段等声明；上游若提供 NOTICE 文件，还须保留其中的归属声明。`deny-licenses` 已拒绝 `LGPL-2.1`，不得改用 `LGPL-2.1-or-later` 选项 |

- **重新评审的触发条件**（任一成立即须重新评审，并优先改为版本级的 fail-closed 例外）：
  1. PolarArk 新增 UEFI target，或任何构建启用了 `getrandom` 的 `efi_rng` 后端；
  2. `r-efi` 上游许可声明变化，包括许可表达式调整、`AUTHORS` 中的许可文本变化或新版本许可缺失；
  3. 仓库接入 `cargo-deny`（当前尚无 `deny.toml`）：届时以带精确版本约束的例外替代本豁免，恢复版本维度的 fail-closed；
  4. 上游在新的主版本移除 `deny-licenses`，或许可配置方式发生变化。
- **接受的残余风险**：
  1. **版本维度失去校验**：豁免按包名匹配，`r-efi` 升级到任何版本都不会触发许可告警，新版本即使改为纯 LGPL 或许可缺失也一样放行。自动门禁不会提示这一点，评审 `Cargo.lock` 变更时须人工核对该包的版本与许可表达式。
  2. **上游工程卫生**：OpenSSF Scorecard 2.8 反映上游在代码评审、分支保护与安全策略方面较弱。当前 `r-efi` 不进入构建产物，对分发的产物没有影响；一旦引入 UEFI target，`r-efi` 会位于随机源路径上，必须先处理该风险再放行。
  3. **回归测试的局限**：测试只比对工作流文本，不验证 action 的运行时行为；豁免实际生效的证据是合入后 PR #18 的运行记录（见回滚与验收）。
- **批准与放行要求**：Issue #22 的批准评论允许为本 Issue 启用 `ALLOW_PROTECTED_EDIT=1` 提交受保护文件。对应 PR（#23）须由 `@janssenkm` 添加 `approved:protected` 标签，并对最终 40 位 HEAD SHA 给出 `APPROVE-HEAD: <40-char-sha>`；PR 产生任何新提交后，旧的 `APPROVE-HEAD` 自动失效，须针对新 HEAD 重新确认。PR #23 已按该流程添加 `approved:protected`，并对最终 HEAD `5d683deadc8600d0ba0c72aa9d7810d0553e41c8` 给出 `APPROVE-HEAD` 后合入；后续修订 PR 须重新执行该流程。
- **范围边界**：本 ADR 只处理 Dependency Review 对 `r-efi` 的许可阻断。本 ADR 的验收只证明 `r-efi` 许可豁免生效，不评价 `core-crypto` 的代码质量，也不追溯或授权 PR #18 的合并。

## 备选方案（Alternatives）
- **方案 A（采用：`allow-dependencies-licenses` 对 `r-efi` 做包名级豁免，并以回归测试与本 ADR 约束范围）**：改动最小，不触碰其他许可拦截规则；代价是失去版本维度的校验，由本 ADR 记录并在触发条件出现时重新评审。
- **方案 B（改用 `allow-licenses` 白名单）**：需要枚举全部依赖许可，后续新增许可类型都要修改 CI；上游规定 `allow-licenses` 与 `deny-licenses` 不能同时配置，等于整体替换现有许可策略，超出 Issue #22 的范围。
- **方案 C（移除 `getrandom` 或单独剔除 `r-efi`）**：`core-crypto` 的 Vault 盐与 AEAD nonce 通过 `rand` 取得操作系统随机源，底层即 `getrandom`，移除会破坏 2SKD 与 AEAD 的随机性来源。`r-efi` 是 `getrandom` 自身声明的非可选 target 专属依赖，无法通过关闭特性或调整 PolarArk 的 `Cargo.toml` 剔除；用 `[patch.crates-io]` 替换 `getrandom` 需要长期维护一份分支副本，成本与风险更高。
- **方案 D（仅记录 ADR、不修改 CI）**：事实得以留存，但 PR #18 的 Dependency Review 仍然失败，不能解决阻断。

## 影响文件（Protected Files）
- `.github/workflows/security.yml`（PR #23 已合入）
- `docs/adr/ADR-5-r-efi-license-exception.md`（PR #23 已合入）
- `scripts/tests/security-license-policy.test.mjs`（PR #23 已合入）

## 回滚与验收（Rollback & Verification）
- **本地验收命令**：

  ```bash
  node --test scripts/tests/*.test.mjs
  bash scripts/verify-gate.sh
  ```

  两项均须以退出码 0 结束；PR #23 正文的验证输出记录了两项均为退出码 0。
- **验收时序与结果（已观测）**：
  1. PR #23 只修改工作流、文档与测试脚本，不改变任何依赖清单或锁文件，其自身的 Dependency Review 不会发现依赖变更，通过是预期结果，不能证明豁免生效。
  2. PR #23 于 2026-12-03 14:56 UTC 合入 `main`（Squash 提交 `1fdd25d76dbf78ab5650f234445e1a70a1be0252`，提交时间 14:56:45 UTC）。
  3. 合入后，PR #18 的 `issue/7` 分支基于新的 `main` 重写并推送（HEAD 变为 `ccdee73a`，`Cargo.lock` 未变），于 14:57:36 UTC 产生新的 `pull_request` 运行 [47132751745](https://github.com/PolarKits/PolarArk/actions/runs/47132751745)。该运行的 Dependency Review 步骤带 `allow-dependencies-licenses: pkg:cargo/r-efi@6.0.0` 执行，日志中 Licenses 一组为空，结论为 success；`r-efi 6.0.0` 仍在新增依赖清单中，但不再被报为许可不兼容。此前该分支上最近 7 次同一工作流的运行结论均为 failure。
  4. 同一运行仍输出 `r-efi` 的 OpenSSF Scorecard 2.8 告警（低于阈值 3），属提示信息，不影响通过。
  5. 注意点：`pull_request` 事件运行的是 `refs/pull/18/merge` 上合并提交中的工作流文件；对已有运行点击 Re-run 沿用原触发事件的 `GITHUB_SHA`，读不到合入后的 `security.yml`，所以必须先合入、再产生新的 `pull_request` 事件（`synchronize` 或 `reopened`）。
  6. 其余被拒许可的包仍按原规则拦截。这一点由回归测试锁定 `deny-licenses` 未变来保证，未额外引入被拒许可的包做负向实测。
  7. 截至 2026-12-03 15:24 UTC，PR #18 已合入 `main`（merge commit `f725d5eb89bc8695f07e0fd275e7b09cceb01668`），Dependency Review 与 CodeQL 均通过。本 ADR 的验收只证明 `r-efi` 许可豁免生效，不评价 `core-crypto` 的代码质量，也不追溯或授权 PR #18 的合并。
- **回滚方案**（回滚同样修改受保护文件，需另开 `type:adr` Issue 并经 `@janssenkm` 批准）：
  1. 从 `.github/workflows/security.yml` 的 `Run Dependency Review` 步骤移除 `allow-dependencies-licenses` 及其注释；
  2. 删除 `scripts/tests/security-license-policy.test.mjs`；
  3. 删除 `docs/adr/ADR-5-r-efi-license-exception.md`，并在 Issue #22 说明原因。

  以上三步等价于 `git revert` PR #23 的 Squash 提交 `1fdd25d76dbf78ab5650f234445e1a70a1be0252`。本 ADR 的后续纯文档修订不涉及 `security.yml` 与测试脚本，revert 这些修订 PR 不会改变 CI 的许可策略。回滚后，`r-efi` 已随 PR #18 进入 `main`，已合入的内容不受影响；此后在依赖变更中新增或更新 `r-efi` 的 PR 会再次被许可检查阻断。

## 修订记录（Revision History）
- 2026-12-03：依据 Issue #22 的批准评论更正事实表述（依赖路径、`r-efi` 许可文本位置、豁免语义、治理约束与验收结果）。决策与 CI 配置未变，本次修订只改动本文档。
