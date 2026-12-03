#!/usr/bin/env python3
"""Enforce SHA-bound maintainer approval for protected and high-risk PR paths.

Reads changed paths from stdin (or --paths-file / --files-json / --fetch-paths-from-api)
and checks:
- Protected paths: require `approved:protected` label, maintainer `APPROVE-HEAD: <40-hex-sha>`
  matching the current PR HEAD SHA, and a valid ADR reference (a non-removed changed
  `docs/adr/ADR-*.md` or `ADR-<n>` in the PR title/body matching an existing ADR file).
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
ADR_FILE_RE = re.compile(r"^docs/adr/ADR-([1-9][0-9]*)(?:-[a-z0-9-]+)?\.md$")
ADR_BASENAME_RE = re.compile(r"^ADR-([1-9][0-9]*)(?:-[a-z0-9-]+)?\.md$")
ADR_REF_RE = re.compile(r"\bADR-([1-9][0-9]*)\b")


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


def extract_paths_from_files(
    files_list: list[dict], pr_data: dict
) -> tuple[list[str], list[str], set[str], str | None]:
    """Extract changed paths (including renames) and active ADR files from PR files JSON."""
    expected_count = pr_data.get("changed_files")
    if (
        isinstance(expected_count, int)
        and not isinstance(expected_count, bool)
        and len(files_list) < expected_count
    ):
        return (
            [],
            [],
            set(),
            f"::error::GitHub API PR file list truncated ({len(files_list)} < {expected_count}); failing closed.",
        )

    changed_paths: list[str] = []
    seen_paths: set[str] = set()
    active_adr_files: list[str] = []
    removed_adr_ids: set[str] = set()

    for item in files_list:
        if not isinstance(item, dict):
            continue
        filename = item.get("filename")
        prev_filename = item.get("previous_filename")
        status = str(item.get("status") or "").lower()

        for candidate in (filename, prev_filename):
            if isinstance(candidate, str) and candidate and candidate not in seen_paths:
                seen_paths.add(candidate)
                changed_paths.append(candidate)

        if isinstance(filename, str):
            adr_match = ADR_FILE_RE.match(filename)
            if adr_match:
                if status == "removed":
                    removed_adr_ids.add(adr_match.group(1))
                else:
                    active_adr_files.append(filename)

    return changed_paths, active_adr_files, removed_adr_ids, None


def list_existing_adr_ids(repo_root: pathlib.Path | None) -> set[str]:
    """Return existing ADR numeric IDs found under <repo_root>/docs/adr."""
    if repo_root is None:
        return set()
    adr_dir = repo_root / "docs" / "adr"
    if not adr_dir.is_dir():
        return set()
    ids: set[str] = set()
    for entry in adr_dir.iterdir():
        if not entry.is_file():
            continue
        match = ADR_BASENAME_RE.match(entry.name)
        if match:
            ids.add(match.group(1))
    return ids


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
    active_adr_files: list[str] | None = None,
    removed_adr_ids: set[str] | None = None,
    repo_root: pathlib.Path | None = None,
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
        adr_candidates = active_adr_files if active_adr_files is not None else changed_paths
        has_changed_adr = any(ADR_FILE_RE.match(p) for p in adr_candidates)
        existing_adr_ids = list_existing_adr_ids(repo_root)
        if removed_adr_ids:
            existing_adr_ids -= removed_adr_ids
        referenced_ids = ADR_REF_RE.findall(pr_text)
        has_existing_adr_ref = any(adr_id in existing_adr_ids for adr_id in referenced_ids)
        if not (has_changed_adr or has_existing_adr_ref):
            errors.append(
                "::error::PR modifies protected files without a valid ADR reference "
                "(change a non-removed docs/adr/ADR-<n>-*.md or reference an existing ADR-<n> file in PR title/body)."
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
    parser.add_argument("--files-json", type=pathlib.Path, help="Offline PR files JSON fixture")
    parser.add_argument(
        "--fetch-paths-from-api",
        action="store_true",
        help="Fetch changed files via GitHub PR files API instead of reading stdin",
    )
    parser.add_argument(
        "--repo-root",
        type=pathlib.Path,
        default=pathlib.Path("."),
        help="Repository root used to verify existing docs/adr/ADR-<n>*.md files",
    )
    parser.add_argument("--repo", help="GitHub repository owner/name")
    parser.add_argument("--pr-number", type=int, help="GitHub pull request number")
    parser.add_argument("--pr-json", type=pathlib.Path, help="Offline PR JSON fixture")
    parser.add_argument("--comments-json", type=pathlib.Path, help="Offline issue comments fixture")
    parser.add_argument("--reviews-json", type=pathlib.Path, help="Offline PR reviews fixture")
    args = parser.parse_args(argv)

    if not SHA_RE.match(args.head_sha):
        print(f"::error::Invalid --head-sha (expected 40 hex chars): {args.head_sha}", file=sys.stderr)
        return 2

    if args.files_json is not None and args.fetch_paths_from_api:
        print(
            "Provide only one of --files-json or --fetch-paths-from-api.",
            file=sys.stderr,
        )
        return 2

    token = os.environ.get("GITHUB_TOKEN") or os.environ.get("GH_TOKEN")
    api_base = f"https://api.github.com/repos/{args.repo}" if args.repo else None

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
    elif api_base and args.pr_number:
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

    active_adr_files: list[str] | None = None
    removed_adr_ids: set[str] | None = None

    if args.files_json is not None:
        files_list = json.loads(args.files_json.read_text(encoding="utf-8"))
        if not isinstance(files_list, list):
            print("::error::--files-json must contain a JSON array.", file=sys.stderr)
            return 2
        changed_paths, active_adr_files, removed_adr_ids, err = extract_paths_from_files(
            files_list, pr_data
        )
        if err:
            print(err, file=sys.stderr)
            return 1
    elif args.fetch_paths_from_api:
        if not (api_base and args.pr_number):
            print(
                "--fetch-paths-from-api requires --repo and --pr-number.",
                file=sys.stderr,
            )
            return 2
        files_list = _github_get_paginated(
            f"{api_base}/pulls/{args.pr_number}/files", token
        )
        changed_paths, active_adr_files, removed_adr_ids, err = extract_paths_from_files(
            files_list, pr_data
        )
        if err:
            print(err, file=sys.stderr)
            return 1
    else:
        changed_paths = _read_paths(args.paths_file)

    ok, messages = evaluate_approval(
        changed_paths=changed_paths,
        head_sha=args.head_sha,
        maintainer=args.maintainer,
        pr_data=pr_data,
        comments=comments,
        reviews=reviews,
        active_adr_files=active_adr_files,
        removed_adr_ids=removed_adr_ids,
        repo_root=args.repo_root,
    )
    for line in messages:
        stream = sys.stderr if line.startswith("::error::") else sys.stdout
        print(line, file=stream)
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
