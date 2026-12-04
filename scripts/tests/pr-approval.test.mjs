import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { describe, it } from "node:test";

const SCRIPT = path.resolve("scripts/check-pr-approval.py");
const HEAD_SHA = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
const OLD_SHA = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";

function crossReviewMarker({
  sha = HEAD_SHA,
  reviewers = "GptPlus, GLM",
  p0p1 = "none",
} = {}) {
  return [
    "<!-- polarark-ai-cross-review-pass -->",
    `AI-CROSS-REVIEW-PASS: ${sha}`,
    `Reviewers: ${reviewers}`,
    `P0-P1: ${p0p1}`,
  ].join("\n");
}

function runCheck({
  paths = [],
  filesList = null,
  prData,
  comments = [],
  reviews = [],
  headSha = HEAD_SHA,
}) {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "polarark-pr-approval-"));
  try {
    const prPath = path.join(tmpDir, "pr.json");
    const commentsPath = path.join(tmpDir, "comments.json");
    const reviewsPath = path.join(tmpDir, "reviews.json");
    fs.writeFileSync(prPath, JSON.stringify(prData), "utf8");
    fs.writeFileSync(commentsPath, JSON.stringify(comments), "utf8");
    fs.writeFileSync(reviewsPath, JSON.stringify(reviews), "utf8");

    const args = [
      SCRIPT,
      "--head-sha",
      headSha,
      "--pr-json",
      prPath,
      "--comments-json",
      commentsPath,
      "--reviews-json",
      reviewsPath,
      "--repo-root",
      path.resolve("."),
    ];
    let input;
    if (filesList !== null) {
      const filesPath = path.join(tmpDir, "files.json");
      fs.writeFileSync(filesPath, JSON.stringify(filesList), "utf8");
      args.push("--files-json", filesPath);
    } else {
      input = Buffer.from(paths.join("\0") + (paths.length ? "\0" : ""), "utf8");
    }

    return spawnSync("python3", args, { input, encoding: "utf8" });
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
}

describe("check-pr-approval", () => {
  it("passes when only normal non-protected, non-high-risk paths change", () => {
    const res = runCheck({
      paths: ["apps/ui/src/main.ts", "drivers/sql-sqlite/src/lib.rs"],
      prData: { title: "feat(ui): update view", body: "", labels: [] },
    });
    assert.equal(res.status, 0);
    assert.match(res.stdout, /No protected or high-risk paths/);
  });

  it("blocks protected files when approved:protected label is missing", () => {
    const res = runCheck({
      paths: ["Cargo.toml", "docs/adr/ADR-2-test.md"],
      prData: { title: "adr: update", body: "ADR-2", labels: [] },
      comments: [{ user: { login: "janssenkm" }, body: `APPROVE-HEAD: ${HEAD_SHA}` }],
    });
    assert.equal(res.status, 1);
    assert.match(res.stderr, /approved:protected/);
  });

  it("blocks protected files when APPROVE-HEAD only matches a stale commit SHA", () => {
    const res = runCheck({
      paths: ["Cargo.toml", "docs/adr/ADR-2-test.md"],
      prData: {
        title: "adr: update",
        body: "ADR-2",
        labels: [{ name: "approved:protected" }],
      },
      comments: [{ user: { login: "janssenkm" }, body: `APPROVE-HEAD: ${OLD_SHA}` }],
    });
    assert.equal(res.status, 1);
    assert.match(res.stderr, /APPROVE-HEAD:/);
  });

  it("blocks protected files when APPROVE-HEAD is posted by a non-maintainer", () => {
    const res = runCheck({
      paths: ["Cargo.toml", "docs/adr/ADR-2-test.md"],
      prData: {
        title: "adr: update",
        body: "ADR-2",
        labels: [{ name: "approved:protected" }],
      },
      comments: [{ user: { login: "external-user" }, body: `APPROVE-HEAD: ${HEAD_SHA}` }],
    });
    assert.equal(res.status, 1);
    assert.match(res.stderr, /@janssenkm/);
  });

  it("blocks protected files when no ADR file or ADR-<n> reference is present", () => {
    const res = runCheck({
      paths: ["Cargo.toml"],
      prData: {
        title: "chore: tweak cargo",
        body: "no adr reference here",
        labels: [{ name: "approved:protected" }],
      },
      comments: [{ user: { login: "janssenkm" }, body: `APPROVE-HEAD: ${HEAD_SHA}` }],
    });
    assert.equal(res.status, 1);
    assert.match(res.stderr, /ADR/);
  });

  it("blocks protected files when PR only references a non-existent ADR-999", () => {
    const res = runCheck({
      paths: ["Cargo.toml"],
      prData: {
        title: "chore: tweak cargo (ADR-999)",
        body: "References nonexistent ADR-999",
        labels: [{ name: "approved:protected" }],
      },
      comments: [{ user: { login: "janssenkm" }, body: `APPROVE-HEAD: ${HEAD_SHA}` }],
    });
    assert.equal(res.status, 1);
    assert.match(res.stderr, /valid ADR reference/);
  });

  it("treats LICENSE, package.json, and pnpm-workspace.yaml as protected paths", () => {
    for (const file of ["LICENSE", "package.json", "pnpm-workspace.yaml"]) {
      const res = runCheck({
        paths: [file],
        prData: { title: "chore: update governance file", body: "", labels: [] },
      });
      assert.equal(res.status, 1, `${file} must be blocked without approval`);
      assert.match(res.stderr, /approved:protected/);
    }
  });

  it("passes protected files when label, maintainer APPROVE-HEAD, and ADR-2 reference are present", () => {
    const res = runCheck({
      paths: ["Cargo.toml"],
      prData: {
        title: "chore: apply ADR-2",
        body: "Implements ADR-2",
        labels: [{ name: "approved:protected" }],
      },
      reviews: [{ user: { login: "janssenkm" }, body: `APPROVE-HEAD: ${HEAD_SHA}` }],
    });
    assert.equal(res.status, 0);
    assert.match(res.stdout, /SHA-bound approval verified/);
    assert.match(res.stdout, /maintainer APPROVE-HEAD/);
  });

  it("catches protected file renamed out of protected directory via --files-json", () => {
    const res = runCheck({
      filesList: [
        {
          filename: "scratch/moved-ci.yml",
          previous_filename: ".github/workflows/ci.yml",
          status: "renamed",
        },
      ],
      prData: {
        title: "refactor: move file",
        body: "",
        changed_files: 1,
        labels: [],
      },
    });
    assert.equal(res.status, 1);
    assert.match(res.stderr, /approved:protected/);
  });

  it("rejects removed ADR file as satisfying the ADR requirement in --files-json mode", () => {
    const res = runCheck({
      filesList: [
        { filename: "Cargo.toml", status: "modified" },
        { filename: "docs/adr/ADR-2-governance-hardening-and-m0-spec-fixes.md", status: "removed" },
      ],
      prData: {
        title: "chore: remove ADR-2",
        body: "ADR-2",
        changed_files: 2,
        labels: [{ name: "approved:protected" }],
      },
      comments: [{ user: { login: "janssenkm" }, body: `APPROVE-HEAD: ${HEAD_SHA}` }],
    });
    assert.equal(res.status, 1);
    assert.match(res.stderr, /valid ADR reference/);
  });

  it("fails closed when GitHub API PR file list is truncated", () => {
    const res = runCheck({
      filesList: [{ filename: "apps/ui/src/main.ts", status: "modified" }],
      prData: {
        title: "feat(ui): large pr",
        body: "",
        changed_files: 5,
        labels: [],
      },
    });
    assert.equal(res.status, 1);
    assert.match(res.stderr, /truncated/i);
  });

  it("blocks high-risk code paths without maintainer APPROVE-HEAD", () => {
    const res = runCheck({
      paths: ["crates/core-crypto/src/kdf.rs"],
      prData: { title: "feat(crypto): implement 2SKD", body: "Closes #10", labels: [] },
    });
    assert.equal(res.status, 1);
    assert.match(res.stderr, /high-risk paths/);
  });

  it("passes high-risk code paths with maintainer APPROVE-HEAD even without approved:protected label", () => {
    const res = runCheck({
      paths: ["crates/core-crypto/src/kdf.rs"],
      prData: { title: "feat(crypto): implement 2SKD", body: "Closes #10", labels: [] },
      comments: [{ user: { login: "janssenkm" }, body: `APPROVE-HEAD: ${HEAD_SHA}` }],
    });
    assert.equal(res.status, 0);
    assert.match(res.stdout, /SHA-bound approval verified/);
    assert.match(res.stdout, /maintainer APPROVE-HEAD/);
  });

  it("passes high-risk code paths with a complete maintainer AI cross-review marker", () => {
    const res = runCheck({
      paths: ["crates/core-crypto/src/kdf.rs"],
      prData: { title: "feat(crypto): implement 2SKD", body: "Closes #10", labels: [] },
      comments: [{ user: { login: "janssenkm" }, body: crossReviewMarker() }],
    });
    assert.equal(res.status, 0);
    assert.match(res.stdout, /AI cross-review PASS/);
    assert.match(res.stdout, /marker under the maintainer account/);
  });

  it("accepts a complete AI cross-review marker in an eligible maintainer PR review", () => {
    for (const state of ["APPROVED", "COMMENTED"]) {
      const res = runCheck({
        paths: ["crates/core-vault/src/storage.rs"],
        prData: { title: "feat(vault): update storage", body: "Closes #11", labels: [] },
        reviews: [
          { user: { login: "janssenkm" }, body: crossReviewMarker(), state },
        ],
      });
      assert.equal(res.status, 0, `${state} review must be accepted`);
      assert.match(res.stdout, /AI cross-review PASS/);
    }
  });

  it("rejects AI cross-review markers in ineligible or missing PR review states", () => {
    for (const state of ["REQUEST_CHANGES", "DISMISSED", "PENDING", undefined]) {
      const review = { user: { login: "janssenkm" }, body: crossReviewMarker() };
      if (state !== undefined) {
        review.state = state;
      }
      const res = runCheck({
        paths: ["crates/core-vault/src/storage.rs"],
        prData: { title: "feat(vault): update storage", body: "Closes #11", labels: [] },
        reviews: [review],
      });
      assert.equal(res.status, 1, `${state ?? "missing"} review must be rejected`);
      assert.match(res.stderr, /PR review state/);
      assert.match(res.stderr, /expected APPROVED or COMMENTED/);
    }
  });

  it("does not let an AI cross-review marker replace protected human approval", () => {
    const res = runCheck({
      paths: ["Cargo.toml"],
      prData: {
        title: "chore: apply ADR-2",
        body: "Implements ADR-2",
        labels: [{ name: "approved:protected" }],
      },
      comments: [{ user: { login: "janssenkm" }, body: crossReviewMarker() }],
    });
    assert.equal(res.status, 1);
    assert.match(res.stderr, /APPROVE-HEAD/);
    assert.match(res.stderr, /AI-CROSS-REVIEW-PASS cannot replace human APPROVE-HEAD approval/);
  });

  it("still requires human APPROVE-HEAD when protected and high-risk paths are both touched", () => {
    const res = runCheck({
      paths: ["Cargo.toml", "crates/core-crypto/src/kdf.rs"],
      prData: {
        title: "chore: apply ADR-2",
        body: "Implements ADR-2",
        labels: [{ name: "approved:protected" }],
      },
      comments: [{ user: { login: "janssenkm" }, body: crossReviewMarker() }],
    });
    assert.equal(res.status, 1);
    assert.match(res.stderr, /APPROVE-HEAD/);
  });

  it("rejects an AI cross-review marker bound to a stale HEAD SHA", () => {
    const res = runCheck({
      paths: ["crates/core-crypto/src/kdf.rs"],
      prData: { title: "feat(crypto): implement 2SKD", body: "", labels: [] },
      comments: [
        { user: { login: "janssenkm" }, body: crossReviewMarker({ sha: OLD_SHA }) },
      ],
    });
    assert.equal(res.status, 1);
    assert.match(res.stderr, /marker SHA does not match current HEAD/);
  });

  it("rejects an AI cross-review marker posted by a non-maintainer", () => {
    const res = runCheck({
      paths: ["crates/core-crypto/src/kdf.rs"],
      prData: { title: "feat(crypto): implement 2SKD", body: "", labels: [] },
      comments: [{ user: { login: "external-user" }, body: crossReviewMarker() }],
    });
    assert.equal(res.status, 1);
    assert.match(res.stderr, /no AI-CROSS-REVIEW-PASS marker posted by the maintainer/);
  });

  it("accepts two distinct review models without fixed provider names", () => {
    const res = runCheck({
      paths: ["crates/core-vault/src/storage.rs"],
      prData: { title: "feat(vault): update storage", body: "", labels: [] },
      comments: [
        { user: { login: "janssenkm" }, body: crossReviewMarker({ reviewers: "Model A, Model B" }) },
      ],
    });
    assert.equal(res.status, 0);
    assert.match(res.stdout, /AI cross-review PASS/);
  });

  it("rejects an AI cross-review marker with fewer than two distinct models", () => {
    for (const reviewers of ["", "GptPlus", "GLM", "Model A, model  a", "Model B, "]) {
      const res = runCheck({
        paths: ["crates/core-crypto/src/kdf.rs"],
        prData: { title: "feat(crypto): implement 2SKD", body: "", labels: [] },
        comments: [
          { user: { login: "janssenkm" }, body: crossReviewMarker({ reviewers }) },
        ],
      });
      assert.equal(res.status, 1, `${reviewers} must be rejected`);
      assert.match(res.stderr, /at least two distinct models/);
    }
  });

  it("rejects AI cross-review markers whose P0-P1 value is not none", () => {
    const res = runCheck({
      paths: ["crates/core-crypto/src/kdf.rs"],
      prData: { title: "feat(crypto): implement 2SKD", body: "", labels: [] },
      comments: [
        { user: { login: "janssenkm" }, body: crossReviewMarker({ p0p1: "P1" }) },
      ],
    });
    assert.equal(res.status, 1);
    assert.match(res.stderr, /P0-P1:' must be 'none'/);
  });

  it("rejects AI cross-review fields split across different comments", () => {
    const res = runCheck({
      paths: ["crates/core-crypto/src/kdf.rs"],
      prData: { title: "feat(crypto): implement 2SKD", body: "", labels: [] },
      comments: [
        {
          user: { login: "janssenkm" },
          body: "<!-- polarark-ai-cross-review-pass -->\nAI-CROSS-REVIEW-PASS: " + HEAD_SHA,
        },
        { user: { login: "janssenkm" }, body: "Reviewers: GptPlus, GLM" },
        { user: { login: "janssenkm" }, body: "P0-P1: none" },
      ],
    });
    assert.equal(res.status, 1);
    assert.match(res.stderr, /AI-CROSS-REVIEW-PASS marker/);
  });

  it("rejects cross-review fields without the required HTML marker", () => {
    const res = runCheck({
      paths: ["crates/core-crypto/src/kdf.rs"],
      prData: { title: "feat(crypto): implement 2SKD", body: "", labels: [] },
      comments: [
        {
          user: { login: "janssenkm" },
          body: crossReviewMarker().split("\n").slice(1).join("\n"),
        },
      ],
    });
    assert.equal(res.status, 1);
    assert.match(res.stderr, /no AI-CROSS-REVIEW-PASS marker posted by the maintainer/);
  });
});
