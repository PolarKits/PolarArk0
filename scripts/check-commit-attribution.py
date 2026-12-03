#!/usr/bin/env python3
"""Commit attribution and email privacy guard for PolarArk.

Enforces two repository rules:
1. Claude / Anthropic must never appear as commit author, committer, or
   Co-Authored-By / trailer contributor.
2. Any commit associated with `janssenkm` must use a `@users.noreply.github.com`
   address to prevent accidental personal email exposure.

Usage:
  check-commit-attribution.py --hook <commit-msg-file>
  check-commit-attribution.py --range <git-rev-range>
"""

import argparse
import pathlib
import re
import subprocess
import sys

sys.dont_write_bytecode = True

CLAUDE_IDENT_RE = re.compile(r"(?:^|[^a-z0-9])(claude|anthropic)(?:$|[^a-z0-9])", re.IGNORECASE)
TRAILER_LINE_RE = re.compile(
    r"^\s*(co-authored-by|signed-off-by|authored-by|generated-by)\s*:\s*(.+)$",
    re.IGNORECASE,
)
BANNED_TRAILER_TOOL_RE = re.compile(
    r"(?:^|[^a-z0-9])(claude|anthropic)(?:$|[^a-z0-9])",
    re.IGNORECASE,
)
GENERATED_WITH_CLAUDE_RE = re.compile(
    r"(?:generated\s+(?:with|by)|powered\s+by)\b[^\n]*\b(claude|anthropic)\b",
    re.IGNORECASE,
)
IDENT_LINE_RE = re.compile(r"^(.*?)\s*<([^>]*)>\s+\d+\s+[+-]\d{4}$")
JANSSENKM_RE = re.compile(r"janssenkm", re.IGNORECASE)
NOREPLY_SUFFIX = "@users.noreply.github.com"


def parse_git_ident(var_name: str) -> tuple[str, str]:
    res = subprocess.run(["git", "var", var_name], capture_output=True, text=True)
    if res.returncode != 0:
        detail = res.stderr.strip() or res.stdout.strip() or f"exit {res.returncode}"
        raise RuntimeError(f"failed to read {var_name}: {detail}")
    raw = res.stdout.strip()
    match = IDENT_LINE_RE.match(raw)
    if not match:
        raise RuntimeError(f"unexpected {var_name} format: {raw!r}")
    return match.group(1).strip(), match.group(2).strip()


def strip_git_comment_lines(message: str) -> str:
    return "\n".join(
        line for line in message.splitlines() if not line.startswith("#")
    )


def validate_commit(
    *,
    commit_label: str,
    author_name: str,
    author_email: str,
    committer_name: str,
    committer_email: str,
    message: str,
) -> list[str]:
    errors: list[str] = []

    for role, name, email in (
        ("Author", author_name, author_email),
        ("Committer", committer_name, committer_email),
    ):
        if CLAUDE_IDENT_RE.search(name) or CLAUDE_IDENT_RE.search(email) or "anthropic.com" in email.lower():
            errors.append(
                f"[{commit_label}] {role} '{name} <{email}>' references Claude/Anthropic, "
                "which is forbidden as a contributor."
            )

        local_part = email.split("@", 1)[0] if "@" in email else email
        if JANSSENKM_RE.search(name) or JANSSENKM_RE.search(local_part):
            if not email.strip().lower().endswith(NOREPLY_SUFFIX):
                errors.append(
                    f"[{commit_label}] {role} email '{email}' for janssenkm must end with "
                    f"'{NOREPLY_SUFFIX}' to protect email privacy."
                )

    for lineno, line in enumerate(message.splitlines(), 1):
        trailer = TRAILER_LINE_RE.match(line)
        if trailer:
            value = trailer.group(2)
            if BANNED_TRAILER_TOOL_RE.search(value) or "anthropic.com" in value.lower():
                errors.append(
                    f"[{commit_label}] Commit message line {lineno} contains forbidden Claude/Anthropic "
                    f"attribution trailer: {line.strip()}"
                )
        if GENERATED_WITH_CLAUDE_RE.search(line):
            errors.append(
                f"[{commit_label}] Commit message line {lineno} contains forbidden Claude "
                f"attribution: {line.strip()}"
            )

    return errors


def check_hook(msg_file: pathlib.Path) -> list[str]:
    author_name, author_email = parse_git_ident("GIT_AUTHOR_IDENT")
    committer_name, committer_email = parse_git_ident("GIT_COMMITTER_IDENT")
    raw_msg = msg_file.read_text(encoding="utf-8", errors="replace")
    clean_msg = strip_git_comment_lines(raw_msg)
    return validate_commit(
        commit_label="staged commit",
        author_name=author_name,
        author_email=author_email,
        committer_name=committer_name,
        committer_email=committer_email,
        message=clean_msg,
    )


def check_range(rev_range: str) -> list[str]:
    res = subprocess.run(
        ["git", "log", "--format=%H%x00%an%x00%ae%x00%cn%x00%ce%x00%B%x1e", rev_range],
        capture_output=True,
    )
    if res.returncode != 0:
        detail = res.stderr.decode("utf-8", "replace").strip() or f"exit {res.returncode}"
        raise RuntimeError(f"git log failed for range {rev_range!r}: {detail}")

    records = [r for r in res.stdout.split(b"\x1e") if r.strip(b"\n\r")]
    if not records:
        raise RuntimeError(f"no commits matched range {rev_range!r}")

    errors: list[str] = []
    for record in records:
        record = record.lstrip(b"\n\r")
        parts = record.split(b"\x00", 5)
        if len(parts) != 6:
            raise RuntimeError("unexpected git log record format")
        sha, an, ae, cn, ce, msg = (p.decode("utf-8", "replace") for p in parts)
        errors.extend(
            validate_commit(
                commit_label=sha[:12],
                author_name=an,
                author_email=ae,
                committer_name=cn,
                committer_email=ce,
                message=msg,
            )
        )
    return errors


def main(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(description="Validate PolarArk commit attribution and email privacy.")
    group = parser.add_mutually_exclusive_group(required=True)
    group.add_argument("--hook", type=pathlib.Path, help="Path to commit message file from commit-msg hook")
    group.add_argument("--range", help="Git revision range or commit to inspect (e.g. base..head or HEAD)")
    args = parser.parse_args(argv)

    try:
        errors = check_hook(args.hook) if args.hook else check_range(args.range)
    except Exception as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 2

    if errors:
        for err in errors:
            print(f"ERROR: {err}", file=sys.stderr)
        return 1

    target = str(args.hook) if args.hook else args.range
    print(f"OK: Commit attribution and email privacy check passed ({target}).")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
