#!/usr/bin/env python3
"""Enforce SHA-bound maintainer approval for protected and high-risk PR paths.

Reads NUL-separated changed paths from stdin (or --paths-file) and checks:
- Protected paths: require `approved:protected` label, maintainer `APPROVE-HEAD: <40-hex-sha>`
  matching the current PR HEAD SHA, and an ADR reference (changed `docs/adr/ADR-*.md` or
  `ADR-<n>` in the PR title/body).
- High-risk code paths: require maintainer `APPROVE-HEAD: <40-hex-sha>` matching HEAD SHA.
"""

import argparse
import json
import os
import pathlib
import re
import sys
import urllib.error
import urllib.request

sys.dont_write_bytecode = True
sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent / "lib"))

from path_policy import is_high_risk, is_protected  # noqa: E402

SHA_RE = re.compile(r"^[0-9a-f]{40}$", re.IGNORECASE)
APPROVE_HEAD_RE = re.compile(r"(?i)\bAPPROVE-HEAD\s*:\s*([0-9a-f]{40})\b")
ADR_FILE_RE = re.compile(r"^docs/adr/ADR-[1-9][0-9]*(?:-[a-z0-9-]+)?\.md$")
ADR_REF_RE = re.compile(r"\bADR-[1-9][0-9]*\b")


def _github_get_json(url: str, token: str | None):
    headers = {
        "Accept": "application/vnd.github+json",
        "User-Agent": "polarark-pr-approval",
    }
    if token:
        headers["Authorization"] = f"Bearer {token}"
    req = urllib.request.Request(url, headers=headers)
    try:
        with urllib.request.urlopen(req, timeout=30) as resp:
            return json.loads(resp.read().decode("utf-8"))
    except urllib.error.HTTPError as exc:
        detail = exc.read().decode("utf-8", "replace")
        raise RuntimeError(f"GitHub API GET {url} failed ({exc.code}): {detail}") from exc
    except urllib.error.URLError as exc:
        raise RuntimeError(f"GitHub API GET {url} failed: {exc.reason}") from exc


def _github_get_paginated(base_url: str, token: str | None) -> list[dict]:
    items: list[dict] = []
    page = 1
    while True:
        sep = "&" if "?" in base_url else "?"
        batch = _github_get_json(f"{base_url}{sep}per_page=100&page={page}", token)
        if not isinstance(batch, list):
            raise RuntimeError(f"Expected list from {base_url}, got {type(batch).__name__}")
        items.extend(batch)
        if len(batch) < 100:
            break
        page += 1
    return items


def _read_paths(paths_file: pathlib.Path | None) -> list[str]:
    raw = paths_file.read_bytes() if paths_file else sys.stdin.buffer.read()
    return [chunk.decode("utf-8", "surrogateescape") for chunk in raw.split(b"\0") if chunk]


def _extract_approved_shas(entries: list[dict], maintainer: str) -> set[str]:
    approved: set[str] = set()
    target_login = maintainer.lower()
    for item in entries:
        login = str(((item or {}).get("user") or {}).get("login") or "").lower()
        if login != target_login:
            continue
        body = str((item or {}).get("body") or "")
        for match in APPROVE_HEAD_RE.finditer(body):
            approved.add(match.group(1).lower())
    return approved


def evaluate_approval(
    *,
    changed_paths: list[str],
    head_sha: str,
    maintainer: str,
    pr_data: dict,
    comments: list[dict],
    reviews: list[dict],
) -> tuple[bool, list[str]]:
    protected_paths = [p for p in changed_paths if is_protected(p)]
    high_risk_paths = [p for p in changed_paths if is_high_risk(p)]

    if not protected_paths and not high_risk_paths:
        return True, ["OK: No protected or high-risk paths modified."]

    approved_shas = _extract_approved_shas(comments, maintainer) | _extract_approved_shas(
        reviews, maintainer
    )
    sha_ok = head_sha.lower() in approved_shas
    messages: list[str] = []
    errors: list[str] = []

    if protected_paths:
        messages.append(f"Protected paths touched (HEAD {head_sha}): {', '.join(protected_paths)}")
        labels = {
            str(lbl.get("name", "")).lower()
            for lbl in (pr_data.get("labels") or [])
            if isinstance(lbl, dict)
        }
        if "approved:protected" not in labels:
            errors.append(
                f"::error::PR modifies protected files without 'approved:protected' label for HEAD {head_sha}."
            )
        if not sha_ok:
            errors.append(
                f"::error::Missing maintainer (@{maintainer}) comment or review containing "
                f"'APPROVE-HEAD: {head_sha}' for protected files."
            )
        pr_text = f"{pr_data.get('title') or ''}\n{pr_data.get('body') or ''}"
        has_adr = any(ADR_FILE_RE.match(p) for p in changed_paths) or bool(
            ADR_REF_RE.search(pr_text)
        )
        if not has_adr:
            errors.append(
                "::error::PR modifies protected files without an ADR reference "
                "(change docs/adr/ADR-<n>-*.md or reference ADR-<n> in PR title/body)."
            )

    if high_risk_paths:
        messages.append(f"High-risk paths touched (HEAD {head_sha}): {', '.join(high_risk_paths)}")
        if not sha_ok and not protected_paths:
            errors.append(
                f"::error::PR modifies high-risk paths without maintainer (@{maintainer}) "
                f"'APPROVE-HEAD: {head_sha}' confirmation."
            )

    if errors:
        return False, messages + errors

    messages.append(
        f"OK: SHA-bound approval verified by @{maintainer} for HEAD {head_sha}."
    )
    return True, messages


def main(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(description="Verify SHA-bound PR approval for PolarArk.")
    parser.add_argument("--head-sha", required=True, help="40-character PR HEAD commit SHA")
    parser.add_argument("--maintainer", default="janssenkm", help="Maintainer GitHub login")
    parser.add_argument("--paths-file", type=pathlib.Path, help="Optional NUL-delimited path list")
    parser.add_argument("--repo", help="GitHub repository owner/name")
    parser.add_argument("--pr-number", type=int, help="GitHub pull request number")
    parser.add_argument("--pr-json", type=pathlib.Path, help="Offline PR JSON fixture")
    parser.add_argument("--comments-json", type=pathlib.Path, help="Offline issue comments fixture")
    parser.add_argument("--reviews-json", type=pathlib.Path, help="Offline PR reviews fixture")
    args = parser.parse_args(argv)

    if not SHA_RE.match(args.head_sha):
        print(f"::error::Invalid --head-sha (expected 40 hex chars): {args.head_sha}", file=sys.stderr)
        return 2

    changed_paths = _read_paths(args.paths_file)

    if args.pr_json is not None:
        pr_data = json.loads(args.pr_json.read_text(encoding="utf-8"))
        comments = (
            json.loads(args.comments_json.read_text(encoding="utf-8"))
            if args.comments_json is not None
            else []
        )
        reviews = (
            json.loads(args.reviews_json.read_text(encoding="utf-8"))
            if args.reviews_json is not None
            else []
        )
    elif args.repo and args.pr_number:
        token = os.environ.get("GITHUB_TOKEN") or os.environ.get("GH_TOKEN")
        api_base = f"https://api.github.com/repos/{args.repo}"
        pr_data = _github_get_json(f"{api_base}/pulls/{args.pr_number}", token)
        comments = _github_get_paginated(
            f"{api_base}/issues/{args.pr_number}/comments", token
        )
        reviews = _github_get_paginated(
            f"{api_base}/pulls/{args.pr_number}/reviews", token
        )
    else:
        print(
            "Provide either --pr-json (offline mode) or --repo and --pr-number (GitHub API mode).",
            file=sys.stderr,
        )
        return 2

    ok, messages = evaluate_approval(
        changed_paths=changed_paths,
        head_sha=args.head_sha,
        maintainer=args.maintainer,
        pr_data=pr_data,
        comments=comments,
        reviews=reviews,
    )
    for line in messages:
        stream = sys.stderr if line.startswith("::error::") else sys.stdout
        print(line, file=stream)
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
