import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { describe, it } from "node:test";

const SCRIPT = path.resolve("scripts/check-commit-attribution.py");

function cleanGitEnv(overrides = {}) {
  const env = { ...process.env };
  delete env.GIT_DIR;
  delete env.GIT_WORK_TREE;
  delete env.GIT_INDEX_FILE;
  delete env.GIT_COMMON_DIR;
  delete env.GIT_OBJECT_DIRECTORY;
  delete env.GIT_ALTERNATE_OBJECT_DIRECTORIES;
  return { ...env, ...overrides };
}

function runHookCheck({ authorName, authorEmail, committerName, committerEmail, message }) {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "polarark-attr-"));
  try {
    execFileSync("git", ["init", "-q"], { cwd: tmpDir, env: cleanGitEnv() });
    const msgFile = path.join(tmpDir, "COMMIT_EDITMSG");
    fs.writeFileSync(msgFile, message, "utf8");
    return execFileSync("python3", [SCRIPT, "--hook", msgFile], {
      cwd: tmpDir,
      encoding: "utf8",
      env: cleanGitEnv({
        GIT_AUTHOR_NAME: authorName,
        GIT_AUTHOR_EMAIL: authorEmail,
        GIT_COMMITTER_NAME: committerName || authorName,
        GIT_COMMITTER_EMAIL: committerEmail || authorEmail,
      }),
    });
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
}

describe("check-commit-attribution", () => {
  it("allows janssenkm with GitHub noreply email and clean message", () => {
    const out = runHookCheck({
      authorName: "janssenkm",
      authorEmail: "230954673+janssenkm@users.noreply.github.com",
      message: "feat(crypto): initialize workspace skeleton\n\n# git comment line",
    });
    assert.match(out, /OK: Commit attribution and email privacy check passed/);
  });

  it("allows normal external contributors", () => {
    const out = runHookCheck({
      authorName: "Alex Rivera",
      authorEmail: "alex@example.org",
      message: "fix(vault): fix edge case",
    });
    assert.match(out, /OK:/);
  });

  it("blocks Claude or Anthropic as author or committer", () => {
    assert.throws(() =>
      runHookCheck({
        authorName: "Claude",
        authorEmail: "noreply@anthropic.com",
        message: "chore: test",
      })
    );
    assert.throws(() =>
      runHookCheck({
        authorName: "janssenkm",
        authorEmail: "230954673+janssenkm@users.noreply.github.com",
        committerName: "Anthropic Bot",
        committerEmail: "bot@anthropic.com",
        message: "chore: test",
      })
    );
  });

  it("blocks Claude/Anthropic Co-Authored-By trailers and generated-with Claude lines", () => {
    assert.throws(() =>
      runHookCheck({
        authorName: "janssenkm",
        authorEmail: "230954673+janssenkm@users.noreply.github.com",
        message: "feat: add module\n\nCo-Authored-By: Claude <noreply@anthropic.com>\n",
      })
    );
    assert.throws(() =>
      runHookCheck({
        authorName: "janssenkm",
        authorEmail: "230954673+janssenkm@users.noreply.github.com",
        message: "feat: add module\n\nGenerated with Claude Code\n",
      })
    );
  });

  it("blocks janssenkm with non-noreply email addresses", () => {
    assert.throws(() =>
      runHookCheck({
        authorName: "janssenkm",
        authorEmail: "janssenkm@example.com",
        message: "chore: test",
      })
    );
    assert.throws(() =>
      runHookCheck({
        authorName: "Developer",
        authorEmail: "janssenkm.personal@example.org",
        message: "chore: test",
      })
    );
  });
});
