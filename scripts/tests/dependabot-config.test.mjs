import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import { describe, it } from "node:test";

const DEPENDABOT_PATH = path.resolve(".github/dependabot.yml");

describe("dependabot configuration", () => {
  it("keeps version 2 ecosystems and omits unsupported semver cooldown keys for github-actions", () => {
    const raw = fs.readFileSync(DEPENDABOT_PATH, "utf8");
    assert.match(raw, /^version:\s*2\b/m);
    for (const eco of ["cargo", "npm", "github-actions"]) {
      assert.match(raw, new RegExp(`package-ecosystem:\\s*["']?${eco}["']?`));
    }

    const blocks = raw.split(/\n\s*-\s+package-ecosystem:/);
    const ghActionsBlock = blocks.find((b) => /^\s*["']?github-actions["']?/.test(b));
    assert.ok(ghActionsBlock, "github-actions ecosystem block must exist");
    assert.match(ghActionsBlock, /default-days:\s*\d+/);
    assert.doesNotMatch(ghActionsBlock, /\bsemver-major-days\b/);
    assert.doesNotMatch(ghActionsBlock, /\bsemver-minor-days\b/);
    assert.doesNotMatch(ghActionsBlock, /\bsemver-patch-days\b/);
  });
});
