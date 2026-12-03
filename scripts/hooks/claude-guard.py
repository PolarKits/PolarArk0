#!/usr/bin/env python3
"""Claude Code PreToolUse soft/hook guard for PolarArk.

Imports path policy from scripts/lib/path_policy.py (single source of truth)
and blocks forbidden commit commands, attribution trailers, and unsafe git
practices. Repository-wide hard enforcement lives in .githooks/,
scripts/verify-gate.sh, and GitHub CI.
"""

import json
import os
import pathlib
import re
import sys

sys.dont_write_bytecode = True
sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1] / "lib"))

from path_policy import (  # noqa: E402
    CODE_ROOTS,
    FORBIDDEN_CODE_EXTS,
    ROOT_MD_ALLOW,
    is_allowed_docs_path,
    is_protected,
)


def block(msg: str) -> None:
    print(f"[PolarArk Guard BLOCKED] {msg}", file=sys.stderr)
    sys.exit(2)


def normalize_rel(file_path: str, repo_root: pathlib.Path) -> str | None:
    p = pathlib.Path(file_path)
    if not p.is_absolute():
        p = (repo_root / p).resolve()
    else:
        p = p.resolve()
    try:
        return p.relative_to(repo_root.resolve()).as_posix()
    except ValueError:
        return None


def check_write_path(rel: str) -> None:
    if any(ch in rel for ch in ("\x00", "\n", "\r")):
        block(f"Path contains a control character (NUL/newline/CR) and is not allowed: {rel!r}")

    if rel.startswith(".scratch/"):
        return

    if rel.startswith("vendor-refs/") and rel != "vendor-refs/README.md":
        return

    if "/" not in rel and rel.endswith(".md") and rel not in ROOT_MD_ALLOW:
        block(
            f"Forbidden root markdown '{rel}'. Write summaries in chat, Issue Evidence, or '.scratch/'."
        )

    if rel.startswith("docs/") and not is_allowed_docs_path(rel):
        block(
            f"Path '{rel}' violates docs/ naming allowlist. Use '.scratch/' for temporary drafts/reports."
        )

    if rel.startswith(CODE_ROOTS):
        if rel.endswith(".md") and not rel.endswith("/README.md"):
            block(f"Only README.md is permitted inside code dirs, not '{rel}'.")
        if rel.endswith(FORBIDDEN_CODE_EXTS):
            block(f"Temp/script/log file '{rel}' is forbidden inside code dirs; put it in '.scratch/'.")

    if os.environ.get("ALLOW_PROTECTED_EDIT") != "1":
        if is_protected(rel):
            block(
                f"'{rel}' is a protected planning/governance file. Requires explicit approval (ALLOW_PROTECTED_EDIT=1)."
            )


def check_bash_command(cmd: str) -> None:
    if re.search(r"--no-verify\b", cmd):
        block("'--no-verify' is strictly forbidden. Fix the gate issue instead.")
    if re.search(r"core\.hooksPath", cmd):
        block("Modifying git core.hooksPath is forbidden.")
    if re.search(r"rm\s+-[^\n]*\.(githooks|claude)\b", cmd):
        block("Deleting .githooks or .claude governance files is forbidden.")

    if re.search(r"\bgit\b[^\n]*\bcommit\b", cmd):
        if re.search(r"\b(claude|anthropic)\b", cmd, re.IGNORECASE):
            block("Claude/Anthropic attribution or author metadata in git commit is forbidden.")
        for match in re.finditer(r"janssenkm@([A-Za-z0-9.-]+)", cmd, re.IGNORECASE):
            if match.group(1).lower() != "users.noreply.github.com":
                block("Using a non-noreply email address for janssenkm in git commit is forbidden.")

    if re.search(r"\bgit\s+push\b", cmd):
        if re.search(r"(?:^|\s)--force(?:-with-lease)?(?:\s|=|$)", cmd) or re.search(
            r"(?:^|\s)-f(?:\s|=|$)", cmd
        ):
            block("Force push is forbidden; open/update a PR instead.")
        if "--delete" not in cmd:
            tokens = cmd.split()
            pushes_main = any(
                not token.startswith("-")
                and (
                    token == "main"
                    or token == "refs/heads/main"
                    or token.endswith(":main")
                    or token.endswith(":refs/heads/main")
                )
                for token in tokens
            )
            if pushes_main:
                block("Direct push to main is forbidden; open a PR instead.")

    if re.search(r"\bgh\s+pr\s+merge\b", cmd) and re.search(r"(?:^|\s)--admin(?:\s|=|$)", cmd):
        block("'gh pr merge --admin' is forbidden; it bypasses required reviews and checks.")


def main() -> None:
    raw = sys.stdin.read()
    if not raw.strip():
        return
    try:
        payload = json.loads(raw)
    except json.JSONDecodeError:
        return

    repo_root = pathlib.Path(
        os.environ.get("CLAUDE_PROJECT_DIR") or os.getcwd()
    ).resolve()

    tool_name = payload.get("tool_name", "")
    tool_input = payload.get("tool_input") or {}

    if tool_name in ("Write", "Edit", "MultiEdit"):
        fp = tool_input.get("file_path") or tool_input.get("path")
        if isinstance(fp, str) and fp.strip():
            rel = normalize_rel(fp, repo_root)
            if rel is not None:
                check_write_path(rel)
    elif tool_name == "Bash":
        cmd = tool_input.get("command", "")
        if isinstance(cmd, str):
            check_bash_command(cmd)


if __name__ == "__main__":
    main()
