import assert from "node:assert/strict";
import { describe, it } from "node:test";
import { analyzeTitle, evaluate, MARKER, parseSections, resolveWorktreeId } from "../../.github/scripts/issue-guard.mjs";

const validTaskBody = [
  "### 所属里程碑（Milestone）",
  "M0",
  "### 目标与范围（Scope）",
  "- `crates/core-crypto/`",
  "### 明确不做（Non-Goals）",
  "- 不改动网络层",
  "### 接口与契约（Contract）",
  "- `derive_master_key()`",
  "### 验收命令（Verification）",
  "```bash",
  "cargo test -p core-crypto",
  "```",
].join("\n");

describe("issue-guard", () => {
  it("validates GitHub-native titles and rejects legacy prefix placeholders", () => {
    assert.deepEqual(analyzeTitle("core-crypto: 2SKD 密钥派生"), {
      ok: true,
      reason: null,
    });
    assert.equal(analyzeTitle("").reason, "empty");
    assert.equal(analyzeTitle("[ISS-XXX] 密码学核心").reason, "legacy-prefix");
    assert.equal(analyzeTitle("[ISS-1] 密码学核心").reason, "legacy-prefix");
    assert.equal(analyzeTitle("[FB-2] 调整").reason, "legacy-prefix");
  });

  it("marks valid task issue as status:ready and requests native milestone sync", () => {
    const res = evaluate({
      number: 1,
      title: "core-crypto: 2SKD 密钥派生与三层信封加密",
      body: validTaskBody,
      labels: ["type:task", "status:needs-spec"],
      authorAssociation: "OWNER",
      milestoneTitle: null,
    });
    assert.equal(res.action, "ready");
    assert.equal(res.worktreeId, "issue-1");
    assert.equal(res.milestoneTitleToSync, "M0");
    assert.deepEqual(res.labelsToAdd, ["status:ready"]);
    assert.deepEqual(res.labelsToRemove, ["status:needs-spec"]);
    assert.ok(res.commentBody.includes(MARKER));
    assert.ok(res.commentBody.includes("new-worktree.sh issue-1"));
  });

  it("skips milestone sync when native milestone already matches", () => {
    const res = evaluate({
      number: 1,
      title: "core-crypto: 2SKD 密钥派生",
      body: validTaskBody,
      labels: ["type:task"],
      authorAssociation: "OWNER",
      milestoneTitle: "M0",
    });
    assert.equal(res.action, "ready");
    assert.equal(res.milestoneTitleToSync, null);
  });

  it("marks incomplete task issue as status:needs-spec", () => {
    const res = evaluate({
      number: 2,
      title: "core-vault: 缺少验收项",
      body: "### 所属里程碑（Milestone）\nM0\n### 目标与范围（Scope）\n- `crates/core-vault/`",
      labels: ["type:task", "status:ready"],
      authorAssociation: "COLLABORATOR",
    });
    assert.equal(res.action, "needs-spec");
    assert.deepEqual(res.labelsToAdd, ["status:needs-spec"]);
    assert.deepEqual(res.labelsToRemove, ["status:ready"]);
    assert.ok(res.missing.length >= 3);
  });

  it("validates bug, adr, milestone, and feedback issues", () => {
    const bugRes = evaluate({
      number: 3,
      title: "bug(core-vault): 修复启动崩溃",
      body: "### 复现步骤（Reproduction）\n1. 启动\n### 回归测试与验收（Verification）\n- `cargo test`",
      labels: ["type:bug"],
      authorAssociation: "OWNER",
    });
    assert.equal(bugRes.action, "ready");
    assert.equal(bugRes.worktreeId, "issue-3");

    const adrRes = evaluate({
      number: 4,
      title: "adr: 调整依赖白名单",
      body: [
        "### 变更背景（Background）\n背景",
        "### 备选方案（Alternatives）\n方案 A/B",
        "### 受保护文件清单（Protected Files）\n- `Cargo.toml`",
        "### 回滚与验收（Verification）\n- `bash scripts/verify-gate.sh`",
      ].join("\n"),
      labels: ["type:adr"],
      authorAssociation: "OWNER",
    });
    assert.equal(adrRes.action, "owner-review");
    assert.equal(adrRes.worktreeId, "issue-4");

    const msRes = evaluate({
      number: 5,
      title: "M0: 里程碑验收汇总",
      body: [
        "### 目标里程碑（Milestone）\nM0",
        "### 包含的 Issue 与 PR（Included Issues）\n- #1",
        "### 性能与内存实测（Benchmarks）\n见 docs/benchmarks/M0-baseline.md",
        "### 验收清单（Verification）\n- [x] bash scripts/verify-gate.sh",
      ].join("\n"),
      labels: ["type:milestone"],
      authorAssociation: "OWNER",
    });
    assert.equal(msRes.action, "owner-review");
    assert.equal(msRes.worktreeId, "M0");
    assert.equal(msRes.milestoneTitleToSync, "M0");

    const fbRes = evaluate({
      number: 6,
      title: "feedback: 统一错误码前缀",
      body: "建议统一错误码前缀",
      labels: ["type:feedback"],
      authorAssociation: "OWNER",
    });
    assert.equal(fbRes.action, "ready");
    assert.deepEqual(fbRes.labelsToAdd, ["status:ready", "priority:high"]);
  });

  it("rejects untrusted authors and missing or conflicting type labels", () => {
    const untrusted = evaluate({
      number: 7,
      title: "core-crypto: 外部提交",
      body: validTaskBody,
      labels: ["type:task"],
      authorAssociation: "NONE",
    });
    assert.equal(untrusted.action, "untrusted");
    assert.deepEqual(untrusted.labelsToAdd, ["status:needs-spec"]);

    const conflict = evaluate({
      number: 8,
      title: "core-crypto: 标签冲突",
      body: validTaskBody,
      labels: ["type:task", "type:adr"],
      authorAssociation: "OWNER",
    });
    assert.equal(conflict.action, "type-conflict");
    assert.deepEqual(conflict.labelsToAdd, ["status:needs-spec"]);

    const missingType = evaluate({
      number: 9,
      title: "core-crypto: 缺少类型标签",
      body: validTaskBody,
      labels: [],
      authorAssociation: "OWNER",
    });
    assert.equal(missingType.action, "type-conflict");
    assert.deepEqual(missingType.labelsToAdd, ["status:needs-spec"]);
  });

  it("ignores headings inside fenced code blocks when parsing sections", () => {
    const sections = parseSections("```md\n### 目标与范围（Scope）\n```\n### 明确不做（Non-Goals）\n无");
    assert.equal(sections.length, 1);
    assert.equal(sections[0].title, "明确不做（Non-Goals）");
    assert.equal(resolveWorktreeId({ number: 42, kind: "type:task" }), "issue-42");
  });

  it("enforces mutual exclusion between status:ready and status:blocked or open blockers", () => {
    const blockedByDep = evaluate({
      number: 10,
      title: "core-vault: 依赖测试",
      body: validTaskBody,
      labels: ["type:task", "status:ready"],
      authorAssociation: "OWNER",
      openMilestones: ["M0"],
      openBlockers: [1, 2],
    });
    assert.equal(blockedByDep.action, "blocked");
    assert.deepEqual(blockedByDep.labelsToAdd, ["status:blocked"]);
    assert.deepEqual(blockedByDep.labelsToRemove, ["status:ready"]);

    const manualBlocked = evaluate({
      number: 11,
      title: "core-vault: 手工阻塞",
      body: validTaskBody,
      labels: ["type:task", "status:blocked", "status:ready"],
      authorAssociation: "OWNER",
      openMilestones: ["M0"],
      openBlockers: [],
    });
    assert.equal(manualBlocked.action, "blocked");
    assert.deepEqual(manualBlocked.labelsToRemove, ["status:ready"]);
  });

  it("rejects closed or non-existent milestones when openMilestones is checked", () => {
    const res = evaluate({
      number: 12,
      title: "core-vault: 里程碑校验",
      body: validTaskBody,
      labels: ["type:task", "status:ready"],
      authorAssociation: "OWNER",
      openMilestones: ["M1"],
    });
    assert.equal(res.action, "invalid-milestone");
    assert.deepEqual(res.labelsToAdd, ["status:needs-spec"]);
    assert.deepEqual(res.labelsToRemove, ["status:ready"]);
  });

  it("allows untrusted external issue to become ready when adopted by maintainer", () => {
    const res = evaluate({
      number: 13,
      title: "core-vault: 外部贡献采纳",
      body: validTaskBody,
      labels: ["type:task", "status:needs-spec"],
      authorAssociation: "NONE",
      openMilestones: ["M0"],
      adoptedByMaintainer: true,
    });
    assert.equal(res.action, "ready");
    assert.deepEqual(res.labelsToAdd, ["status:ready"]);
    assert.deepEqual(res.labelsToRemove, ["status:needs-spec"]);
  });
});
