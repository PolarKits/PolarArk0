import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import { describe, it } from "node:test";

const WORKFLOW_PATH = path.resolve(".github/workflows/security.yml");

const EXPECTED_ALLOWED_PURLS = ["pkg:cargo/r-efi@6.0.0"];
const EXPECTED_DENIED_LICENSES = [
  "AGPL-3.0",
  "GPL-2.0",
  "GPL-3.0",
  "LGPL-2.1",
  "LGPL-3.0",
  "SSPL-1.0",
];

function readDependencyReviewStep() {
  const raw = fs.readFileSync(WORKFLOW_PATH, "utf8");
  const blocks = raw.split(/\n\s{6}-\s+name:\s*/);
  const block = blocks.find((candidate) => candidate.startsWith("Run Dependency Review"));
  assert.ok(block, "dependency-review job must contain a 'Run Dependency Review' step");
  return block;
}

function readScalar(block, key) {
  const escaped = key.replace(/[-/\\^$*+?.()|[\]{}]/g, "\\$&");
  const match = block.match(new RegExp(`^\\s+${escaped}:[ \\t]*(.*)$`, "m"));
  return match ? match[1].trim() : null;
}

function readCsvList(block, key) {
  const value = readScalar(block, key);
  if (value === null) {
    return [];
  }
  return value
    .split(",")
    .map((entry) => entry.trim())
    .filter((entry) => entry.length > 0);
}

describe("security license policy", () => {
  it("exempts only the configured r-efi cargo purl", () => {
    const raw = fs.readFileSync(WORKFLOW_PATH, "utf8");
    const step = readDependencyReviewStep();
    const occurrences = raw.match(/^\s+allow-dependencies-licenses:/gm) ?? [];
    assert.equal(occurrences.length, 1, "allow-dependencies-licenses must be declared exactly once in the workflow");
    assert.deepEqual(readCsvList(step, "allow-dependencies-licenses"), EXPECTED_ALLOWED_PURLS);
    assert.doesNotMatch(step, /pkg:cargo\/\*|pkg:generic\//);
  });

  it("does not replace the deny-licenses blocklist with an allow-licenses whitelist", () => {
    const step = readDependencyReviewStep();
    assert.equal(readScalar(step, "allow-licenses"), null);
  });

  it("keeps the six deny-licenses entries unchanged", () => {
    const step = readDependencyReviewStep();
    const denied = readCsvList(step, "deny-licenses").sort();
    assert.equal(denied.length, EXPECTED_DENIED_LICENSES.length);
    assert.deepEqual(denied, EXPECTED_DENIED_LICENSES);
  });

  it("keeps fail-on-severity at high", () => {
    const step = readDependencyReviewStep();
    assert.equal(readScalar(step, "fail-on-severity"), "high");
  });

  it("documents that the purl matches every version of the package", () => {
    const step = readDependencyReviewStep();
    assert.match(step, /purlsMatch/);
    assert.match(step, /忽略版本/);
    assert.match(step, /包名级/);
    assert.match(step, /ADR-5/);
  });
});
