// PolarArk Issue Guard: GitHub-native rules + Milestone sync.

export const MARKER = "<!-- polarark-issue-guard -->";

const TRUSTED_ASSOCIATIONS = new Set(["OWNER", "MEMBER", "COLLABORATOR"]);
const TYPE_LABELS = [
  "type:task",
  "type:bug",
  "type:adr",
  "type:feedback",
  "type:milestone",
];
const MAX_TITLE_LENGTH = 255;

const SECTION_SPECS = {
  "type:task": [
    { name: "所属里程碑（Milestone）", re: /所属里程碑|\bmilestone\b/i },
    { name: "目标与范围（Scope）", re: /目标与范围|目标与边界|\bscope\b/i },
    { name: "明确不做（Non-Goals）", re: /明确不做|non[-\s]?goals/i },
    { name: "接口与契约（Contract）", re: /接口与契约|接口与数据契约|\bcontract\b/i },
    { name: "验收命令（Verification）", re: /验收命令|客观验收命令|\bverification\b/i },
  ],
  "type:bug": [
    { name: "复现步骤（Reproduction）", re: /复现步骤|复现|\breproduction\b|\brepro\b/i },
    { name: "回归测试与验收（Verification）", re: /回归测试与验收|验收|回归|\bverification\b|\bregression\b/i },
  ],
  "type:adr": [
    { name: "变更背景（Background）", re: /变更背景|\bbackground\b/i },
    { name: "备选方案（Alternatives）", re: /备选方案|替代方案|\balternatives\b/i },
    { name: "受保护文件清单（Protected Files）", re: /受保护文件清单|protected\s*files/i },
    { name: "回滚与验收（Verification）", re: /回滚与验收|\bverification\b|\brollback\b/i },
  ],
  "type:milestone": [
    { name: "目标里程碑（Milestone）", re: /目标里程碑|\bmilestone\b/i },
    { name: "包含的 Issue 与 PR（Included Issues）", re: /包含的\s*issue|included\s*issues/i },
    { name: "性能与内存实测（Benchmarks）", re: /性能与内存实测|\bbenchmarks?\b/i },
    { name: "验收清单（Verification）", re: /验收清单|\bverification\b/i },
  ],
};

export function parseSections(body) {
  const sections = [];
  let cur = null;
  let fence = null;

  for (const line of String(body || "").split(/\r?\n/)) {
    const trimmed = line.trim();
    if (fence) {
      if (trimmed.startsWith(fence) && trimmed === fence) fence = null;
      if (cur) cur.content.push(line);
      continue;
    }
    const open = line.match(/^ {0,3}(`{3,}|~{3,})/);
    if (open) {
      fence = open[1][0].repeat(open[1].length);
      if (cur) cur.content.push(line);
      continue;
    }
    const heading = line.match(/^ {0,3}(#{1,3})[ \t]+(.+?)[ \t]*$/);
    if (heading) {
      cur = { level: heading[1].length, title: heading[2].trim(), content: [] };
      sections.push(cur);
      continue;
    }
    if (cur) cur.content.push(line);
  }
  return sections;
}

function sectionHasContent(section, mode = "text") {
  const raw = section.content
    .join("\n")
    .replace(/<!--[\s\S]*?-->/g, "")
    .trim();
  if (!raw || raw === "_No response_") return false;
  if (mode === "checkbox") {
    const stripped = raw.replace(/```[\s\S]*?```/g, "").replace(/`[^`]*`/g, "");
    return /^\s*[-*]\s*\[[ xX]\]/m.test(stripped);
  }
  const lines = raw.split("\n").map((l) => l.trim()).filter(Boolean);
  return !(lines.length > 0 && lines.every((l) => /^[-*]\s*\[ \]/.test(l)));
}

function missingSections(sections, specs) {
  return specs
    .filter((spec) => !sections.some((s) => spec.re.test(s.title) && sectionHasContent(s, spec.mode)))
    .map((spec) => spec.name);
}

function normalizeLabels(labels) {
  return new Set(
    (labels || [])
      .map((l) => (typeof l === "string" ? l : l && l.name))
      .filter(Boolean)
      .map((name) => String(name).toLowerCase())
  );
}

export function resolveWorktreeId({ number, kind, milestone }) {
  if (kind === "type:milestone") return milestone || `M0`;
  return `issue-${number}`;
}

export function analyzeTitle(title) {
  const trimmed = String(title || "").trim();
  if (!trimmed) return { ok: false, reason: "empty" };
  if (trimmed.length > MAX_TITLE_LENGTH) return { ok: false, reason: "too-long" };
  if (/^\[(?:ISS|FB)-(?:XXX|xxx|\?|？|编号|[0-9]+)\]/i.test(trimmed)) {
    return { ok: false, reason: "legacy-prefix" };
  }
  return { ok: true, reason: null };
}

function extractMilestone(sections) {
  const sec = sections.find((s) => /所属里程碑|目标里程碑|\bmilestone\b/i.test(s.title));
  if (!sec) return null;
  const match = sec.content.join("\n").match(/\bM([0-7])\b/);
  return match ? `M${match[1]}` : null;
}

export function evaluate({
  number,
  title,
  body,
  labels,
  authorAssociation,
  milestoneTitle = null,
  openMilestones = null,
  openBlockers = [],
  adoptedByMaintainer = false,
}) {
  const labelSet = normalizeLabels(labels);
  const assoc = String(authorAssociation || "NONE").toUpperCase();
  const typeLabels = TYPE_LABELS.filter((t) => labelSet.has(t));
  const kind = typeLabels.length === 1 ? typeLabels[0] : "type:task";

  const add = [];
  const remove = [];
  const ensure = (name) => {
    if (!labelSet.has(name)) add.push(name);
  };
  const drop = (name) => {
    if (labelSet.has(name)) remove.push(name);
  };

  const sections = parseSections(body);
  const milestone = extractMilestone(sections);
  const worktreeId = resolveWorktreeId({ number, kind, milestone });
  const milestoneTitleToSync =
    milestone && milestone !== milestoneTitle ? milestone : null;

  if (!TRUSTED_ASSOCIATIONS.has(assoc) && !adoptedByMaintainer) {
    ensure("status:needs-spec");
    drop("status:ready");
    return {
      action: "untrusted",
      worktreeId,
      milestoneTitleToSync: null,
      missing: [],
      labelsToAdd: add,
      labelsToRemove: remove,
      commentBody:
        `${MARKER}\n### ⛔ 未通过作者校验（\`status:needs-spec\`）\n\n` +
        `仅仓库协作者提交或经维护者显式采纳的 Issue 可进入开发队列（当前关联：\`${assoc}\`）。` +
        "维护者可在补充/确认规格后评论 `/adopt` 显式采纳本 Issue。",
    };
  }

  if (typeLabels.length !== 1) {
    ensure("status:needs-spec");
    drop("status:ready");
    const desc =
      typeLabels.length === 0
        ? "缺少类型标签（请添加 `type:task` / `type:bug` / `type:adr` / `type:feedback` / `type:milestone` 之一）。"
        : `只能保留一个类型标签（当前：${typeLabels.map((t) => `\`${t}\``).join("、")}）。`;
    return {
      action: "type-conflict",
      worktreeId,
      milestoneTitleToSync: null,
      missing: [],
      labelsToAdd: add,
      labelsToRemove: remove,
      commentBody: `${MARKER}\n### ❌ 类型标签不规范（\`status:needs-spec\`）\n\n${desc}`,
    };
  }

  const titleCheck = analyzeTitle(title);
  if (!titleCheck.ok) {
    ensure("status:needs-spec");
    drop("status:ready");
    return {
      action: "invalid-title",
      worktreeId,
      milestoneTitleToSync: null,
      missing: [],
      labelsToAdd: add,
      labelsToRemove: remove,
      commentBody:
        `${MARKER}\n### ❌ 标题不规范（\`status:needs-spec\`）\n\n` +
        `原因：\`${titleCheck.reason}\`。请使用 \`<scope>: <简明标题>\`（无需手写 \`[ISS-x]\` 前缀，直接使用 GitHub 原生 \`#${number}\`）。`,
    };
  }

  if (kind === "type:feedback") {
    const hasBody = String(body || "").replace(/<!--[\s\S]*?-->/g, "").trim().length > 0;
    if (!hasBody) {
      ensure("status:needs-spec");
      drop("status:ready");
      return {
        action: "needs-spec",
        worktreeId,
        milestoneTitleToSync: null,
        missing: ["反馈内容"],
        labelsToAdd: add,
        labelsToRemove: remove,
        commentBody: `${MARKER}\n### ❌ 请填写反馈内容（\`status:needs-spec\`）\n\n反馈正文不能为空。`,
      };
    }
    drop("status:needs-spec");
    ensure("status:ready");
    ensure("priority:high");
    return {
      action: "ready",
      worktreeId,
      milestoneTitleToSync,
      missing: [],
      labelsToAdd: add,
      labelsToRemove: remove,
      commentBody:
        `${MARKER}\n### ✅ 反馈已登记（\`status:ready\` + \`priority:high\`）\n\n` +
        `该反馈不打断进行中的分支；智能体将在下一任务前优先处理。关联 PR 请写 \`Closes #${number}\`。`,
    };
  }

  if (kind === "type:milestone" && !milestone) {
    ensure("status:needs-spec");
    drop("status:ready");
    return {
      action: "needs-spec",
      worktreeId,
      milestoneTitleToSync: null,
      missing: ["目标里程碑（例如 M0）"],
      labelsToAdd: add,
      labelsToRemove: remove,
      commentBody:
        `${MARKER}\n### ❌ 未识别里程碑编号（\`status:needs-spec\`）\n\n` +
        "请在「目标里程碑（Milestone）」段落填写 `M0`–`M7`。",
    };
  }

  if (milestone && Array.isArray(openMilestones) && !openMilestones.includes(milestone)) {
    ensure("status:needs-spec");
    drop("status:ready");
    return {
      action: "invalid-milestone",
      worktreeId,
      milestoneTitleToSync: null,
      missing: [`开放状态的里程碑（${milestone} 不存在或已关闭）`],
      labelsToAdd: add,
      labelsToRemove: remove,
      commentBody:
        `${MARKER}\n### ❌ 里程碑不可用（\`status:needs-spec\`）\n\n` +
        `目标里程碑 \`${milestone}\` 在 GitHub 处于未创建或已关闭状态，请确认或改挂当前开放里程碑。`,
    };
  }

  const missing = missingSections(sections, SECTION_SPECS[kind] || SECTION_SPECS["type:task"]);
  if (missing.length > 0) {
    ensure("status:needs-spec");
    drop("status:ready");
    return {
      action: "needs-spec",
      worktreeId,
      milestoneTitleToSync: null,
      missing,
      labelsToAdd: add,
      labelsToRemove: remove,
      commentBody:
        `${MARKER}\n### ❌ Issue 规格不完整（\`status:needs-spec\`）\n\n` +
        missing.map((m) => `- [ ] 缺少：**${m}**`).join("\n"),
    };
  }

  drop("status:needs-spec");
  if (kind === "type:adr" || kind === "type:milestone") {
    return {
      action: "owner-review",
      worktreeId,
      milestoneTitleToSync,
      missing: [],
      labelsToAdd: add,
      labelsToRemove: remove,
      commentBody:
        `${MARKER}\n### ⏸ 规格完整，等待项目负责人确认（\`#${number}\`）\n\n` +
        (kind === "type:adr"
          ? `涉及受保护文件或架构变更，请 \`@janssenkm\` 确认后推进；后续归档至连续 \`docs/adr/ADR-<序号>-<slug>.md\`，对应 PR 须添加 \`approved:protected\` 标签与 \`APPROVE-HEAD\` 确认。`
          : "里程碑验收汇总完整，请 `@janssenkm` 实机体验确认后关闭本单并开启下一里程碑。"),
    };
  }

  const blockerList = Array.isArray(openBlockers) ? openBlockers.filter(Boolean) : [];
  if (blockerList.length > 0) {
    ensure("status:blocked");
    drop("status:ready");
    return {
      action: "blocked",
      worktreeId,
      milestoneTitleToSync,
      missing: [],
      labelsToAdd: add,
      labelsToRemove: remove,
      commentBody:
        `${MARKER}\n### ⏸ 前置依赖未解除（\`status:blocked\` · \`#${number}\`）\n\n` +
        `存在未关闭的前置阻塞 Issue：${blockerList.map((b) => `\`#${b}\``).join("、")}。全部关闭前不得领取开工。`,
    };
  }

  if (labelSet.has("status:blocked")) {
    drop("status:ready");
    return {
      action: "blocked",
      worktreeId,
      milestoneTitleToSync,
      missing: [],
      labelsToAdd: add,
      labelsToRemove: remove,
      commentBody:
        `${MARKER}\n### ⏸ 任务当前处于阻塞状态（\`status:blocked\` · \`#${number}\`）\n\n` +
        "已保留 `status:blocked` 并保持与 `status:ready` 互斥；解除阻塞后请移除 `status:blocked` 标签以重新进入 `status:ready`。",
    };
  }

  ensure("status:ready");
  return {
    action: "ready",
    worktreeId,
    milestoneTitleToSync,
    missing: [],
    labelsToAdd: add,
    labelsToRemove: remove,
    commentBody:
      `${MARKER}\n### ✅ 规格校验通过（\`status:ready\` · \`#${number}\`）\n\n` +
      `1. 创建隔离工作目录：\`bash scripts/new-worktree.sh ${worktreeId}\`\n` +
      `2. 提交前运行门禁：\`bash scripts/verify-gate.sh\`\n` +
      `3. PR 描述中关联：\`Closes #${number}\``,
  };
}

export async function listAllComments(github, owner, repo, issueNumber) {
  if (github && typeof github.paginate === "function") {
    return github.paginate(github.rest.issues.listComments, {
      owner,
      repo,
      issue_number: issueNumber,
      per_page: 100,
    });
  }
  const res = await github.rest.issues.listComments({
    owner,
    repo,
    issue_number: issueNumber,
    per_page: 100,
  });
  return res.data || [];
}

export async function apply(github, owner, repo, issueNumber, result) {
  for (const name of result.labelsToRemove) {
    try {
      await github.rest.issues.removeLabel({ owner, repo, issue_number: issueNumber, name });
    } catch (err) {
      if (err && err.status !== 404) throw err;
    }
  }
  if (result.labelsToAdd.length > 0) {
    await github.rest.issues.addLabels({
      owner,
      repo,
      issue_number: issueNumber,
      labels: result.labelsToAdd,
    });
  }
  if (result.milestoneTitleToSync) {
    const { data: milestones } = await github.rest.issues.listMilestones({
      owner,
      repo,
      state: "open",
      per_page: 50,
    });
    const matched = (milestones || []).find((m) => m.title === result.milestoneTitleToSync);
    if (matched) {
      await github.rest.issues.update({
        owner,
        repo,
        issue_number: issueNumber,
        milestone: matched.number,
      });
    }
  }
  const comments = await listAllComments(github, owner, repo, issueNumber);
  const existing = comments.find((c) => String(c.body || "").includes(MARKER));
  if (existing) {
    if (String(existing.body || "").trim() !== result.commentBody.trim()) {
      await github.rest.issues.updateComment({
        owner,
        repo,
        comment_id: existing.id,
        body: result.commentBody,
      });
    }
  } else {
    await github.rest.issues.createComment({
      owner,
      repo,
      issue_number: issueNumber,
      body: result.commentBody,
    });
  }
  return { ok: true };
}
