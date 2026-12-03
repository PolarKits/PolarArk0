import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { describe, it } from "node:test";

const SCRIPT = path.resolve("scripts/ai-pr-review.py");
const HEAD_SHA = "cccccccccccccccccccccccccccccccccccccccc";

function runOffline({ diffText, mockResponse, maxDiffChars = 120000 }) {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "polarark-ai-review-"));
  try {
    const diffPath = path.join(tmpDir, "pr.diff");
    const respPath = path.join(tmpDir, "response.txt");
    const outPath = path.join(tmpDir, "comment.md");
    const redactedDiffPath = path.join(tmpDir, "redacted.diff");
    fs.writeFileSync(diffPath, diffText, "utf8");
    fs.writeFileSync(respPath, mockResponse, "utf8");
    const res = spawnSync(
      "python3",
      [
        SCRIPT,
        "--head-sha",
        HEAD_SHA,
        "--diff-file",
        diffPath,
        "--mock-response-file",
        respPath,
        "--out-file",
        outPath,
        "--dump-redacted-diff",
        redactedDiffPath,
        "--max-diff-chars",
        String(maxDiffChars),
      ],
      { encoding: "utf8" }
    );
    const rendered = fs.existsSync(outPath) ? fs.readFileSync(outPath, "utf8") : "";
    const redactedDiff = fs.existsSync(redactedDiffPath)
      ? fs.readFileSync(redactedDiffPath, "utf8")
      : "";
    return { res, rendered, redactedDiff };
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
}

describe("ai-pr-review", () => {
  it("skips gracefully with exit 0 when STEPFUN_API_KEY is unset in live mode", () => {
    const env = { ...process.env };
    delete env.STEPFUN_API_KEY;
    const res = spawnSync(
      "python3",
      [SCRIPT, "--repo", "PolarKits/PolarArk", "--pr-number", "1", "--head-sha", HEAD_SHA],
      { env, encoding: "utf8" }
    );
    assert.equal(res.status, 0);
    assert.match(res.stdout, /SKIP: STEPFUN_API_KEY is not configured/);
  });

  it("filters out lockfiles and binary diffs while keeping source code diffs", () => {
    const diffText = [
      "diff --git a/Cargo.lock b/Cargo.lock",
      "--- a/Cargo.lock",
      "+++ b/Cargo.lock",
      "+huge lockfile line",
      "diff --git a/assets/icon.png b/assets/icon.png",
      "Binary files a/assets/icon.png and b/assets/icon.png differ",
      "diff --git a/crates/core-crypto/src/lib.rs b/crates/core-crypto/src/lib.rs",
      "+pub fn ok() {}",
    ].join("\n");
    const { res, rendered } = runOffline({
      diffText,
      mockResponse: JSON.stringify({ verdict: "PASS", summary: "检查通过", findings: [] }),
    });
    assert.equal(res.status, 0);
    assert.match(rendered, /`Cargo\.lock`/);
    assert.match(rendered, /`assets\/icon\.png`/);
    assert.match(rendered, /`PASS`/);
  });

  it("redacts sensitive credentials and personal emails while preserving safe tokens", () => {
    const fakePem = [
      "-----BEGIN OPENSSH PRIVATE KEY-----",
      "b3BlbnNzaC1rZXktdjEAAAAABG5vbmU=",
      "-----END OPENSSH PRIVATE KEY-----",
    ].join("\n");
    const fakeGh = "ghp_" + "A1b2C3d4E5f6G7h8I9j0K1l2";
    const fakeSk = "sk-proj-" + "AbCdEfGhIjKlMnOpQrStUvWx1234";
    const fakeJwt = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c";
    const diffText = [
      "diff --git a/config/sample.txt b/config/sample.txt",
      `+${fakePem}`,
      `+GH=${fakeGh}`,
      `+OPENAI=${fakeSk}`,
      `+URL=postgres://admin:SuperSecretPass123@db.internal:5432/prod`,
      `+Authorization: Bearer topSecretBearerValue12345`,
      `+JWT=${fakeJwt}`,
      `+CUSTOM_API_KEY="myActualVeryLongSecretValue987654"`,
      `+"password": "MyActualLongSecretValue987654",`,
      `+'api_key': 'MyActualLongSecretValue112233'`,
      `+{"client_secret": "MyActualLongSecretValue445566"}`,
      `+CONTACT=maintainer.private@company.org`,
      `+SAFE_NOREPLY=230954673+janssenkm@users.noreply.github.com`,
      `+SAFE_EXAMPLE=dev@example.com`,
      `+SAFE_COMMIT_PASSWORD=aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa`,
      `+SAFE_REF=\${{secrets.STEPFUN_API_KEY}}`,
    ].join("\n");

    const { res, rendered, redactedDiff } = runOffline({
      diffText,
      mockResponse: JSON.stringify({ verdict: "PASS", summary: "脱敏测试通过", findings: [] }),
    });
    assert.equal(res.status, 0);
    assert.match(redactedDiff, /\[REDACTED:PRIVATE_KEY\]/);
    assert.match(redactedDiff, /\[REDACTED:GITHUB_TOKEN\]/);
    assert.match(redactedDiff, /\[REDACTED:API_KEY\]/);
    assert.match(redactedDiff, /postgres:\/\/admin:\[REDACTED:URI_PASSWORD\]@db\.internal:5432\/prod/);
    assert.match(redactedDiff, /Authorization: Bearer \[REDACTED:AUTH_HEADER\]/);
    assert.match(redactedDiff, /\[REDACTED:JWT\]/);
    assert.match(redactedDiff, /CUSTOM_API_KEY="\[REDACTED:SECRET\]"/);
    assert.match(redactedDiff, /"password": "\[REDACTED:SECRET\]",/);
    assert.match(redactedDiff, /'api_key': '\[REDACTED:SECRET\]'/);
    assert.match(redactedDiff, /\{"client_secret": "\[REDACTED:SECRET\]"\}/);
    assert.match(redactedDiff, /CONTACT=\[REDACTED:EMAIL\]/);

    assert.doesNotMatch(redactedDiff, /SuperSecretPass123/);
    assert.doesNotMatch(redactedDiff, /topSecretBearerValue12345/);
    assert.doesNotMatch(redactedDiff, /myActualVeryLongSecretValue987654/);
    assert.doesNotMatch(redactedDiff, /MyActualLongSecretValue987654/);
    assert.doesNotMatch(redactedDiff, /MyActualLongSecretValue112233/);
    assert.doesNotMatch(redactedDiff, /MyActualLongSecretValue445566/);
    assert.doesNotMatch(redactedDiff, /maintainer\.private@company\.org/);

    assert.match(redactedDiff, /230954673\+janssenkm@users\.noreply\.github\.com/);
    assert.match(redactedDiff, /dev@example\.com/);
    assert.match(redactedDiff, /aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa/);
    assert.match(redactedDiff, /\$\{\{secrets\.STEPFUN_API_KEY\}\}/);
    assert.match(rendered, /本地脱敏 \d+ 处/);
  });

  it("truncates oversized diff cleanly and notes truncation in comment", () => {
    const bigDiff = [
      "diff --git a/crates/core-crypto/src/lib.rs b/crates/core-crypto/src/lib.rs",
      "+" + "x".repeat(400),
    ].join("\n");
    const { res, rendered } = runOffline({
      diffText: bigDiff,
      mockResponse: JSON.stringify({ verdict: "PASS", summary: "截断测试", findings: [] }),
      maxDiffChars: 120,
    });
    assert.equal(res.status, 0);
    assert.match(rendered, /已按字符上限截断/);
  });

  it("parses fenced JSON responses into sticky SHA-bound findings table", () => {
    const fenced = [
      "Here is the audit result:",
      "```json",
      JSON.stringify({
        verdict: "CHANGES_REQUESTED",
        summary: "发现未绑定作用域的日志风险",
        findings: [
          {
            severity: "P1",
            file: "crates/core-crypto/src/kdf.rs",
            line: "42",
            issue: "缺少脱敏 Debug 实现",
            suggestion: "手写 redacted Debug",
          },
        ],
      }),
      "```",
    ].join("\n");
    const { res, rendered } = runOffline({
      diffText: "diff --git a/a.rs b/a.rs\n+fn main() {}",
      mockResponse: fenced,
    });
    assert.equal(res.status, 0);
    assert.match(rendered, /^<!-- polarark-ai-review -->/);
    assert.match(rendered, new RegExp(HEAD_SHA));
    assert.match(rendered, /`CHANGES_REQUESTED`/);
    assert.match(rendered, /`P1`/);
    assert.match(rendered, /crates\/core-crypto\/src\/kdf\.rs/);
  });

  it("falls back cleanly to COMMENT when model returns plain text", () => {
    const { res, rendered } = runOffline({
      diffText: "diff --git a/a.rs b/a.rs\n+fn main() {}",
      mockResponse: "整体逻辑清晰，暂无明显安全问题。",
    });
    assert.equal(res.status, 0);
    assert.match(rendered, /`COMMENT`/);
    assert.match(rendered, /整体逻辑清晰，暂无明显安全问题。/);
  });

  it("resolves max_tokens safely and diagnoses reasoning-exhausted empty content", () => {
    const pyCode = `
import importlib.util, io, contextlib, json
spec = importlib.util.spec_from_file_location("ai_pr_review", ${JSON.stringify(SCRIPT)})
mod = importlib.util.module_from_spec(spec)
spec.loader.exec_module(mod)

assert mod.resolve_max_tokens(None) == 16384
assert mod.resolve_max_tokens("8192") == 8192
assert mod.resolve_max_tokens("512") == 16384
assert mod.resolve_max_tokens("999999") == 16384
assert mod.resolve_max_tokens("invalid") == 16384

assert mod.extract_model_content({"choices": [{"finish_reason": "stop", "message": {"content": "ok"}}]}) == "ok"

buf = io.StringIO()
with contextlib.redirect_stderr(buf):
    diag = mod.extract_model_content({
        "choices": [{
            "finish_reason": "length",
            "message": {"content": "", "reasoning_content": "thinking..."}
        }],
        "usage": {"completion_tokens": 4096}
    })
assert "finish_reason=length" in diag
assert "AI_REVIEW_MAX_TOKENS" in diag
assert "finish_reason='length'" in buf.getvalue()
assert "has_reasoning=True" in buf.getvalue()
print("PY_HELPERS_OK")
`;
    const res = spawnSync("python3", ["-B", "-c", pyCode], {
      env: { ...process.env, PYTHONDONTWRITEBYTECODE: "1" },
      encoding: "utf8",
    });
    assert.equal(res.status, 0, res.stderr);
    assert.match(res.stdout, /PY_HELPERS_OK/);
  });
});
