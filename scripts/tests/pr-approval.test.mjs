import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { describe, it } from "node:test";

const SCRIPT = path.resolve("scripts/check-pr-approval.py");
const HEAD_SHA = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
const OLD_SHA = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";

function runCheck({ paths, prData, comments = [], reviews = [], headSha = HEAD_SHA }) {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "polarark-pr-approval-"));
  try {
    const prPath = path.join(tmpDir, "pr.json");
    const commentsPath = path.join(tmpDir, "comments.json");
    const reviewsPath = path.join(tmpDir, "reviews.json");
    fs.writeFileSync(prPath, JSON.stringify(prData), "utf8");
    fs.writeFileSync(commentsPath, JSON.stringify(comments), "utf8");
    fs.writeFileSync(reviewsPath, JSON.stringify(reviews), "utf8");

    const input = Buffer.from(paths.join("\0") + (paths.length ? "\0" : ""), "utf8");
    return spawnSync(
      "python3",
      [
        SCRIPT,
        "--head-sha",
        headSha,
        "--pr-json",
        prPath,
        "--comments-json",
        commentsPath,
        "--reviews-json",
        reviewsPath,
      ],
      { input, encoding: "utf8" }
    );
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
  });
});
