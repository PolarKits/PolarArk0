# PolarArk（极地方舟）工程规范与开发准则

> 本文件适用于所有参与 **PolarArk（极地方舟）** 开发的维护者与 AI 编程智能体。  
> 在修改代码、拆解 Issue 或执行验收前，必须先完整阅读本文件及 [docs/process/workflow.md](docs/process/workflow.md)。

---

## 一、核心原则

1. **实事求是，先评估再执行（Rule 0）**
   - 禁止盲从或迎合；收到需求或改动要求时，先独立评估技术可行性、安全性、性能/内存代价与维护成本。
   - 发现模糊边界、架构隐患或更简方案时，先明确指出并确认后再动手。
2. **先思后写（Think Before Coding）**
   - 动笔前先列出假设、边界条件与影响范围；关键架构分歧先澄清，不静默猜测。
3. **极简优先（Simplicity First）**
   - 只写当前 Issue 明确要求的最小必要代码，拒绝为假想需求堆砌抽象或引入膨胀依赖。
4. **精准改动（Surgical Changes）**
   - 只修改当前 Issue 边界内的文件与代码行，不顺手格式化或重构无关已有代码与文档。
5. **目标驱动与真实交付（Zero Fake-Done）**
   - 禁止在生产或测试路径遗留 `todo!()`、`unimplemented!()`、`panic!("not implemented")`、空壳函数、硬编码假数据、注释或跳过断言（`#[ignore]` / `.skip`）。
   - 禁止未真实运行构建与测试就声称通过；所有交付必须附带真实命令退出码与关键输出。

---

## 二、技术与安全红线

1. **统一 Rust 核心与原生例外白名单**
   - 前端表现层统一使用 TypeScript（`SolidJS 1.9.20`），后端核心、驱动与插件沙箱统一使用 **Rust**；**全周期单仓 Monorepo，无 Go 工具链、无常驻产品侧车进程、无运行时按需下载加载的外部数据库驱动**。
   - 原生依赖白名单按**目标平台**与**构建 Profile**生效，覆盖传递依赖与构建依赖；显式登记少量随 crate 自带的 C/汇编组件（`rusqlite` `bundled`、`ring`、`wasmtime` shim、`sqlparser` `psm`）与平台宿主组件（见 [docs/architecture/5-external-dependencies.md](docs/architecture/5-external-dependencies.md)）。
   - 严禁引入未登记的外部系统库与构建器：`openssl` / `openssl-sys` / `openssl-src` / `native-tls`、`aws-lc-sys` / `aws-lc-rs` / `aws-lc-fips-sys`、`cmake`、`bindgen`、`libdbus-sys`、`taos-sys`、`odpi`、`odpi-c`、`oracle`、`sibyl`、`freerdp`、`libvnc`、`gmssl` 及未经登记的 `pkg-config` 系统库。
   - TLS 全线收敛至 `rustls` + `ring`；国密原语使用纯 Rust `sm2` / `sm3` / `sm4`。
2. **三套构建 Profile 与逐渠道权限清单**
   - 通过编译期 Cargo Feature 区分 `desktop-direct`、`desktop-store`、`mobile-store` 三套构建 Profile，并针对 10 个具体分发渠道维护独立权限 Manifest 与验收清单。
   - `desktop-store` 与 `mobile-store` 在编译期彻底剔除本地 Shell、串口/USB 及第三方可执行插件下载加载代码，禁止仅在 UI 层隐藏入口；直装版用户主动启动的本地 Shell 须运行在独立进程且严禁继承数据库凭据。
3. **性能与分设备档内存预算**
   - 禁止通过 JSON / Base64 在 Rust 与前端之间传输大结果集、终端流、文件块、空间几何明细或桌面帧，统一使用原生二进制流（如 Tauri `Channel` / `ArrayBuffer`）。
   - 全链路有界流式管线、单行/单 LOB 上限、在途字节上限、反压与取消；重型前端视图按需动态加载，关闭标签页显式 `dispose()` 销毁异步任务与 Canvas/WebGL 上下文。
   - 单数据源默认维护 1 条轻量会话连接，按需分配有上限的专用会话；接入按设备分档的三级内存看门狗（Normal / Warning / Circuit-Breaker）。
   - 移动端采用“回到前台后恢复”语义：仅网络重连可自动执行，断连期间在途写操作一律标记为**结果未知**，禁止无服务端证据自动重放。
4. **零知识安全边界与封闭规则包**
   - 严格贯彻 2SKD（Master Password + Secret Key）分层信封加密、`zeroize` 内存擦除、小页 `mlock` 防交换、严格长度前缀 AAD 与防回滚锚点，明确标注端到端覆盖范围与目标库/本地会话明文边界。
   - 发送至第三方 AI Provider 前必须经本地自动脱敏网关；AI 生成的变更指令只入草稿确认。
   - WASI 0.2 插件（`wasmtime`：桌面 Cranelift JIT + 移动/鸿蒙 `pulley64`）仅在 `desktop-direct` 开放第三方签名安装，且严禁接触原始数据库凭据；商店热更新规则包必须采用封闭 Schema（仅引用预置检查/动作 ID + 类型化参数 + 资源配额 + Key ID/防回滚版本号），严禁任意脚本、SQL 或 Shell 注入。
5. **契约先行与独立代码审查**
   - 先冻结 `crates/plugin-abi` 契约并自动生成 `packages/bridge-contract` TypeScript 类型，前后端基于同构 `MockBridgeAdapter` 并行开发并按里程碑完成端到端联调。
   - 单人类维护者（`@janssenkm`）+ AI 主力自治模式下，PR 审查与放行按 [ADR-6](docs/adr/ADR-6-ai-cross-review-approval.md) 分级执行，全部绑定最终 PR HEAD SHA，新提交自动使旧审查与放行失效：
     - **常规 PR**（不触及受保护路径与高风险路径）：GptPlus 或 GptTeam 独立只读审查，绑定当前 40 位 HEAD SHA 输出 `PASS`，可代审代批，审查中的 P0/P1 必须处理。
     - **高风险 PR**（`crates/core-crypto/`、`crates/core-vault/`、`baselines/`、`plugins/`）：GptPlus 主审 + GLM 对抗审查，交叉辩论后双方针对同一 40 位 HEAD SHA 输出 `PASS` 且无 P0/P1，再由 `@janssenkm` 在 PR 评论或 Review 中发布 `AI-CROSS-REVIEW-PASS: <40-char-sha>` 标记（须同时写明 `Reviewers: GptPlus, GLM` 与 `P0-P1: none`）方可放行。
     - **受保护文件是例外**：仍必须由 `@janssenkm` 人工添加 `approved:protected` 标签并给出 `APPROVE-HEAD: <40-char-sha>`，AI 交叉审查不能替代。
     - 最终合并由 `@janssenkm` 执行；UI 视觉基线变更仍由 `@janssenkm` 绑定当前 HEAD SHA 确认放行。
     - 高风险 PR 的 AI 代批以 ADR-6 的启用前置条件（ADR 合并、`governance-guard` 真实运行成功、`polarark/governance-approval` 加入 `protect-main` 必需检查）全部满足为生效前提，在此之前高风险路径仍由 `@janssenkm` 以 `APPROVE-HEAD` 放行。

---

## 三、提交归因、隐私与文档体例硬规范

1. **禁止 Claude 署名提交（软门禁 + 硬门禁）**
   - 严禁在 Git Author、Committer 或 Commit Message（含 `Co-Authored-By`、`Signed-off-by` 等 trailer）中出现 `Claude` 或 `Anthropic`。
   - 本地 `.claude/settings.json`、`scripts/hooks/claude-guard.py`、`.githooks/commit-msg` 及 GitHub CI 均会强制拦截。
2. **邮箱隐私保护**
   - 提交身份与 `janssenkm` 关联时，Author 与 Committer 邮箱**必须**使用 `@users.noreply.github.com` 隐私邮箱，严禁在仓库任何文件、测试或提交记录中写入个人真实邮箱。
3. **文档措辞与体例（人类可读 + 机器可读）**
   - 所有规范、架构与里程碑文档采用标准 Markdown 标题层级、表格与有序清单组织（不额外添加 YAML Frontmatter），使用清晰直白的中文与业界通用英文术语（如 `Task`、`Bug`、`ADR`、`Feedback`、`Milestone`、`CI`、`Code Review`）。
   - **严禁凭空造词、使用内部黑话，或使用缺乏软件工程通用先例的跨行业术语**；禁止写入缺乏实测依据的绝对化承诺。
   - `README.md` 仅用于对外项目展示与里程碑进度汇报，不写入内部智能体操作指令。

---

## 四、文件白名单、受保护文件与 `.scratch/` 目录骨架

1. **文件白名单**
   - 阶段总结只输出在对话中、PR 描述或 GitHub Issue；仓内只允许在 `docs/adr/ADR-<n>-<short-topic>.md` 记录架构决策。
   - 严禁在根目录或代码目录新建 `REPORT.md`、`SUMMARY.md`、`NOTES.md`、`FIX_LOG.md`、`TODO.md` 等未授权文件。
2. **受保护文件锁**
   - `AGENTS.md`、`CLAUDE.md`、`GEMINI.md`、`Cargo.toml`、`rust-toolchain.toml`、`clippy.toml`、`.clippy.toml`、`rustfmt.toml`、`.rustfmt.toml`、`deny.toml`、`LICENSE`、`LICENSE-MIT`、`LICENSE-APACHE`、`package.json`、`pnpm-workspace.yaml`、`.cargo/*`、`docs/architecture/*`、`docs/process/*`、`docs/adr/*`、`docs/benchmarks/*`、`docs/milestones/*`、`scripts/*`、`.githooks/*`、`.claude/*`、`.github/*` 受提交检查保护，普通开发任务严禁擅自修改。仅在关联的 `type:adr` Issue 获维护者同意后，方可使用 `ALLOW_PROTECTED_EDIT=1` 提交；对应 PR 须由维护者加上 `approved:protected` 标签，并在 PR issue comment 或 review 中给出匹配当前 HEAD 的 `APPROVE-HEAD: <40-char-sha>`，否则 CI 阻断；AI 交叉审查标记不能替代该人工批准。
   - 严禁使用 `git commit --no-verify`、篡改 `core.hooksPath` 或削弱根 `Cargo.toml` 的 `todo = "deny"` / `unimplemented = "deny"`。
3. **`.scratch/` 唯一临时目录骨架**
   - 所有草稿、计划、日志、原始采集输出与临时脚本**只能**按以下结构存放在 `.scratch/`（已 `.gitignore`，永不入库），禁止在 `.scratch/` 根目录散放文件，禁止在 `.scratch/` 内嵌套克隆仓库或存放 `.bundle` 历史备份：

```text
.scratch/
├── issues/
│   └── <n>/                      # GitHub Issue 原生编号，如 1 / 5（type:adr Issue 同样适用）
│       ├── plan.md               # 实施计划（可选）
│       ├── review.md             # 独立审查记录（可选）
│       ├── logs/                 # 编译、测试、抓包日志
│       └── tmp/                  # 临时脚本与中间产物
├── milestones/
│   └── <milestone>/              # 如 M0 / M1
│       ├── benchmark-raw/        # 性能与内存采集原始输出
│       └── summary.md            # 里程碑验收汇总草稿
└── scratchpad/                   # 未关联 Issue 的临时草稿（可随时清空）
```

4. **并行 Worktree 隔离**
   - 多任务并行开发时，必须通过 `bash scripts/new-worktree.sh <ID>` 创建独立 worktree 目录，严禁多个会话共用同一工作目录互相覆盖。
5. **独立品牌描述**
   - 文档、注释与代码中禁止提及其他第三方商业或同类竞品名称，所有特性均以 PolarArk 自身能力独立描述。

---

## 五、核心文档索引

- 协作与自动化流程：[docs/process/workflow.md](docs/process/workflow.md)
- 架构决策记录（ADR）：[docs/adr/README.md](docs/adr/README.md)
- 系统总览与技术栈：[docs/architecture/1-system-overview.md](docs/architecture/1-system-overview.md)
- 加密体系、继承与同步：[docs/architecture/2-vault-crypto-and-hierarchy.md](docs/architecture/2-vault-crypto-and-hierarchy.md)
- 插件 ABI、驱动矩阵与隧道：[docs/architecture/3-plugin-abi-and-tunnels.md](docs/architecture/3-plugin-abi-and-tunnels.md)
- 空间数据库适配与流式 ETL：[docs/architecture/4-gis-and-etl-spec.md](docs/architecture/4-gis-and-etl-spec.md)
- 外部依赖白名单与待验清单：[docs/architecture/5-external-dependencies.md](docs/architecture/5-external-dependencies.md)
- 里程碑路线图（M0–M7）：[docs/milestones/roadmap.md](docs/milestones/roadmap.md)
- M0 任务清单：[docs/milestones/M0-issues.md](docs/milestones/M0-issues.md)
- 基准记录规范：[docs/benchmarks/README.md](docs/benchmarks/README.md)
