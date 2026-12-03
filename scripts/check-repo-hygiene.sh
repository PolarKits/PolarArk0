#!/usr/bin/env bash
set -euo pipefail

# PolarArk repository hygiene check.
#
# Modes:
#   --staged      read file content from the git index (commit snapshot)
#   --all         read file content from the working tree (snapshot / CI / container)
#   --with-cargo  also run `cargo metadata` (only valid with --all)
#   --no-cargo    explicit static-only default (never invokes cargo)
#   --files-from  read a NUL-separated repo-relative file list instead of git ls-files

usage() {
  cat >&2 <<'EOF'
Usage: check-repo-hygiene.sh <--all|--staged> [--with-cargo|--no-cargo] [--files-from <nul-file>]
  --all          scan the working tree (used in the snapshot, container or CI)
  --staged       read content from the git index and enforce protected/scope checks
  --with-cargo   ALSO run `cargo metadata` (only valid with --all)
  --no-cargo     explicit static-only default (no cargo is ever invoked)
  --files-from   read a NUL-separated file list instead of running git ls-files
EOF
}

MODE=""
WITH_CARGO=0
NO_CARGO=0
FILES_FROM=""
while [ $# -gt 0 ]; do
  case "$1" in
    --all|--staged) MODE="$1" ;;
    --with-cargo) WITH_CARGO=1 ;;
    --no-cargo) NO_CARGO=1 ;;
    --files-from)
      [ $# -ge 2 ] || { usage; exit 2; }
      FILES_FROM="$2"
      shift
      ;;
    -h|--help) usage; exit 0 ;;
    *) echo "Unknown argument: $1" >&2; usage; exit 2 ;;
  esac
  shift
done

if [ -z "$MODE" ]; then
  usage
  exit 2
fi
if [ "$WITH_CARGO" = "1" ] && [ "$NO_CARGO" = "1" ]; then
  echo "--with-cargo and --no-cargo are mutually exclusive" >&2
  exit 2
fi
if [ "$WITH_CARGO" = "1" ] && [ "$MODE" != "--all" ]; then
  echo "--with-cargo is only valid with --all (the git index is always read statically)" >&2
  exit 2
fi
if [ "$MODE" = "--staged" ] && [ -n "$FILES_FROM" ]; then
  echo "--files-from is only valid with --all" >&2
  exit 2
fi

export PYTHONDONTWRITEBYTECODE=1

if ! command -v python3 >/dev/null 2>&1; then
  echo "ERROR: check-repo-hygiene.sh requires Python 3.11+ (tomllib), but python3 was not found in PATH." >&2
  exit 2
fi
if ! python3 -c 'import sys; raise SystemExit(0 if sys.version_info >= (3, 11) else 1)' 2>/dev/null; then
  PYTHON_VERSION="$(python3 -c 'import platform; print(platform.python_version())' 2>/dev/null || echo unknown)"
  echo "ERROR: check-repo-hygiene.sh requires Python 3.11+ (tomllib), found python3 $PYTHON_VERSION." >&2
  exit 2
fi

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$REPO_ROOT"

if [ ! -f "$REPO_ROOT/scripts/lib/path_policy.py" ]; then
  echo "ERROR: scripts/lib/path_policy.py is missing; the hygiene check cannot resolve its path policy." >&2
  exit 2
fi

PYTHONPATH="$REPO_ROOT/scripts/lib${PYTHONPATH:+:$PYTHONPATH}" \
python3 - "$MODE" "$WITH_CARGO" "$FILES_FROM" <<'PY'
import fnmatch
import json
import os
import pathlib
import re
import subprocess
import sys
import tomllib

from path_policy import (
    CODE_ROOTS,
    FORBIDDEN_CODE_EXTS,
    ROOT_MD_ALLOW,
    is_allowed_docs_path,
    is_protected,
)

mode, with_cargo_arg, files_from = sys.argv[1], sys.argv[2], sys.argv[3]
run_cargo = with_cargo_arg == "1"
errors: list[str] = []

SKIP_PARTS = {"target", "node_modules", "vendor", ".git", ".scratch"}
DEP_TABLE_KEYS = ("dependencies", "dev-dependencies", "build-dependencies")


def posix(path: pathlib.PurePath) -> str:
    return pathlib.PurePosixPath(path.as_posix()).as_posix()


def git(args, check=False):
    try:
        res = subprocess.run(["git", *args], capture_output=True)
    except FileNotFoundError:
        if check:
            errors.append("[Path Policy] git executable not found; cannot read the repository index.")
        return None
    if res.returncode != 0:
        if check:
            detail = res.stderr.decode("utf-8", "replace").strip()
            errors.append(f"[Path Policy] git {' '.join(args)} failed: {detail}")
        return None
    return res.stdout


def git_paths(args):
    raw = git(args)
    if raw is None:
        return None
    return [chunk.decode("utf-8", "surrogateescape") for chunk in raw.split(b"\0") if chunk]


class Tree:
    """File content either from the git index (--staged) or from disk (--all)."""

    def __init__(self, selected_mode: str):
        self.selected_mode = selected_mode
        self._cache: dict[str, str | None] = {}

    def read(self, rel: str) -> str | None:
        if rel in self._cache:
            return self._cache[rel]
        text = None
        if self.selected_mode == "--staged":
            res = subprocess.run(["git", "show", f":{rel}"], capture_output=True)
            if res.returncode == 0:
                text = res.stdout.decode("utf-8", "replace")
        else:
            try:
                text = pathlib.Path(rel).read_text(encoding="utf-8", errors="replace")
            except OSError:
                text = None
        self._cache[rel] = text
        return text


tree = Tree(mode)

if mode == "--staged":
    raw_status = git(
        ["diff", "--cached", "--no-renames", "-z", "--diff-filter=ACMRDT", "--name-status"],
        check=True,
    )
    staged_entries: list[tuple[str, str]] = []
    if raw_status is not None:
        parts = raw_status.split(b"\0")
        index = 0
        while index + 1 < len(parts):
            status = parts[index].decode("utf-8", "surrogateescape")
            path = parts[index + 1].decode("utf-8", "surrogateescape")
            if status:
                staged_entries.append((status, path))
            index += 2
    all_touched = [path for _, path in staged_entries]
    active_files = [path for status, path in staged_entries if not status.startswith("D")]
    index_paths = git_paths(["ls-files", "-z"]) or []
elif files_from:
    data = pathlib.Path(files_from).read_bytes()
    active_files = [chunk.decode("utf-8", "surrogateescape") for chunk in data.split(b"\0") if chunk]
    all_touched = list(active_files)
    index_paths = None
else:
    tracked = git_paths(["ls-files", "-z"]) or []
    untracked = git_paths(["ls-files", "--others", "--exclude-standard", "-z"]) or []
    active_files = sorted(set(tracked + untracked))
    all_touched = list(active_files)
    index_paths = tracked

# --- Path Policy: File Allowlist & Temp Guard ---
for path in active_files:
    if path.startswith(".scratch/"):
        errors.append(f"[Path Policy] '.scratch/' is strictly untracked/ignored; cannot commit: {path}")
    if path.startswith("vendor-refs/") and path != "vendor-refs/README.md":
        errors.append(f"[Path Policy] 'vendor-refs/*' (except README.md) must NEVER be committed: {path}")
    if "/" not in path and path.endswith(".md") and path not in ROOT_MD_ALLOW:
        errors.append(
            f"[Path Policy] Forbidden root markdown '{path}'. Allowed: {sorted(ROOT_MD_ALLOW)}. "
            "Reports belong in conversation, PR description, or '.scratch/'."
        )
    if path.startswith("docs/") and not is_allowed_docs_path(path):
        errors.append(f"[Path Policy] Non-compliant path under docs/: {path}")
    if path.startswith(CODE_ROOTS):
        if path.endswith(".md") and not path.endswith("/README.md"):
            errors.append(f"[Path Policy] Only README.md is allowed inside code dirs, found: {path}")
        if path.endswith(FORBIDDEN_CODE_EXTS):
            errors.append(f"[Path Policy] Forbidden temp/script/log file inside code dirs: {path}")

# --- Protected Files Lock ---
if mode == "--staged" and os.environ.get("ALLOW_PROTECTED_EDIT") != "1":
    for path in all_touched:
        if is_protected(path):
            errors.append(
                f"[Protected Files] Protected planning/governance file touched without "
                f"ALLOW_PROTECTED_EDIT=1: {path}"
            )


def load_toml_text(text: str | None, category: str, source: str):
    if text is None:
        return None
    try:
        return tomllib.loads(text)
    except tomllib.TOMLDecodeError as exc:
        errors.append(f"[{category}] Cannot parse {source}: {exc}")
        return None


def dependency_tables(data: dict):
    for key in DEP_TABLE_KEYS:
        table = data.get(key)
        if isinstance(table, dict):
            yield table
    targets = data.get("target")
    if isinstance(targets, dict):
        for conf in targets.values():
            if isinstance(conf, dict):
                for key in DEP_TABLE_KEYS:
                    table = conf.get(key)
                    if isinstance(table, dict):
                        yield table


def path_dependency_dirs(data: dict, base_dir: str):
    for table in dependency_tables(data):
        for spec in table.values():
            if isinstance(spec, dict) and isinstance(spec.get("path"), str):
                joined = os.path.normpath(os.path.join(base_dir or ".", spec["path"]))
                candidate = posix(pathlib.PurePosixPath(joined.replace(os.sep, "/")))
                if candidate != ".." and not candidate.startswith("../"):
                    yield candidate


# --- Lint Policy: Workspace lint inheritance & audit exemptions ---
root_text = tree.read("Cargo.toml")
root_data = load_toml_text(root_text, "Lint Policy", "Cargo.toml")
workspace = root_data.get("workspace") if isinstance(root_data, dict) else None
if not isinstance(workspace, dict):
    workspace = {}

if isinstance(root_data, dict):
    lints = workspace.get("lints") if isinstance(workspace.get("lints"), dict) else {}
    clippy = lints.get("clippy") if isinstance(lints.get("clippy"), dict) else {}
    if clippy.get("todo") != "deny" or clippy.get("unimplemented") != "deny":
        errors.append(
            '[Lint Policy] Root Cargo.toml must keep todo = "deny" and unimplemented = "deny" '
            "in [workspace.lints.clippy]."
        )


def static_member_dirs(root: dict) -> list[str]:
    literals: list[str] = []
    globbed: list[str] = []
    members = root.get("members")
    if isinstance(members, list):
        for entry in members:
            if not isinstance(entry, str) or not entry:
                continue
            if any(ch in entry for ch in "*?["):
                for found in sorted(pathlib.Path(".").glob(entry)):
                    if found.is_dir() and posix(found) not in globbed:
                        globbed.append(posix(found))
            else:
                literals.append(posix(pathlib.PurePosixPath(entry)))
    exclude = [e.rstrip("/") for e in (root.get("exclude") or []) if isinstance(e, str)]

    def excluded(rel: str) -> bool:
        return any(fnmatch.fnmatchcase(rel, pattern) or rel == pattern for pattern in exclude)

    implicit: set[str] = set()
    queue: list[str] = ["."] + literals + globbed
    seen: set[str] = {"."}
    while queue:
        member_dir = queue.pop(0)
        manifest = "Cargo.toml" if member_dir == "." else f"{member_dir}/Cargo.toml"
        data = load_toml_text(tree.read(manifest), "Lint Policy", manifest)
        if not isinstance(data, dict):
            continue
        for dep_dir in path_dependency_dirs(data, "" if member_dir == "." else member_dir):
            if dep_dir in seen:
                continue
            seen.add(dep_dir)
            if tree.read(f"{dep_dir}/Cargo.toml") is None:
                continue
            implicit.add(dep_dir)
            queue.append(dep_dir)

    result = list(dict.fromkeys(literals))
    for candidate in globbed + sorted(implicit):
        if candidate not in result and not excluded(candidate):
            result.append(candidate)
    return result


def metadata_member_dirs() -> list[str] | None:
    try:
        res = subprocess.run(
            ["cargo", "metadata", "--no-deps", "--format-version", "1", "--locked"],
            capture_output=True,
            text=True,
            timeout=600,
        )
    except FileNotFoundError:
        errors.append("[Lint Policy] cargo executable not found; cannot enumerate workspace members.")
        return None
    except subprocess.TimeoutExpired:
        errors.append("[Lint Policy] cargo metadata --no-deps timed out after 600s.")
        return None
    if res.returncode != 0:
        stderr = res.stderr.strip() or res.stdout.strip() or "(no output)"
        errors.append(
            "[Lint Policy] cargo metadata --no-deps --locked failed; workspace members cannot be "
            f"verified (exit {res.returncode}):\n{stderr}"
        )
        return None
    try:
        meta = json.loads(res.stdout)
    except json.JSONDecodeError as exc:
        errors.append(f"[Lint Policy] cargo metadata --no-deps produced invalid JSON: {exc}")
        return None
    cwd = os.getcwd()
    dirs: list[str] = []
    for package in meta.get("packages", []):
        manifest_path = package.get("manifest_path")
        if not isinstance(manifest_path, str):
            continue
        rel = os.path.relpath(manifest_path, cwd).replace(os.sep, "/")
        if rel.startswith("../"):
            continue
        dirs.append(posix(pathlib.PurePosixPath(rel).parent))
    return list(dict.fromkeys(dirs))


if isinstance(root_data, dict):
    if run_cargo:
        member_dirs = metadata_member_dirs()
    else:
        member_dirs = static_member_dirs(workspace)
    if member_dirs is not None:
        for member_dir in member_dirs:
            manifest = "Cargo.toml" if member_dir == "." else f"{member_dir}/Cargo.toml"
            member_data = load_toml_text(tree.read(manifest), "Lint Policy", manifest)
            if member_data is None:
                if member_dir != ".":
                    errors.append(f"[Lint Policy] Workspace member {member_dir} has no Cargo.toml.")
                continue
            member_lints = member_data.get("lints")
            if not isinstance(member_lints, dict) or member_lints.get("workspace") is not True:
                errors.append(
                    f"[Lint Policy] Member crate {manifest} must declare [lints] workspace = true "
                    "so root todo/unimplemented denials apply."
                )

audit_data = load_toml_text(tree.read(".cargo/audit.toml"), "Lint Policy", ".cargo/audit.toml")
if isinstance(audit_data, dict):
    ignore_entries: list = []
    advisories = audit_data.get("advisories")
    if isinstance(advisories, dict) and isinstance(advisories.get("ignore"), list):
        ignore_entries.extend(advisories["ignore"])
    if isinstance(audit_data.get("ignore"), list):
        ignore_entries.extend(audit_data["ignore"])
    if ignore_entries:
        errors.append(
            "[Lint Policy] .cargo/audit.toml has a non-empty ignore list; security advisory "
            "exemptions must be approved via an ADR (see AGENTS.md)."
        )

# --- Dependency Policy: Banned C/Non-Pure-Rust Dependencies ---
# Must stay identical to docs/architecture/5-external-dependencies.md.
BANNED_CRATES = {
    "openssl",
    "openssl-sys",
    "openssl-src",
    "native-tls",
    "aws-lc-sys",
    "aws-lc-rs",
    "aws-lc-fips-sys",
    "cmake",
    "bindgen",
    "libdbus-sys",
    "gmssl",
    "libvnc",
    "libvncclient",
    "freerdp",
    "freerdp-sys",
    "odpi",
    "odpi-c",
    "oracle",
    "sibyl",
    "taos-sys",
}


def walk_dep_table(tbl, where: str, source: str) -> None:
    if not isinstance(tbl, dict):
        return
    for name, spec in tbl.items():
        if name in BANNED_CRATES:
            errors.append(
                f"[Dependency Policy] Banned C/FFI crate '{name}' in {where} (manifest: {source}); "
                "see docs/architecture/5-external-dependencies.md"
            )
        if isinstance(spec, dict):
            package = spec.get("package")
            if isinstance(package, str) and package in BANNED_CRATES:
                errors.append(
                    f"[Dependency Policy] Banned C/FFI crate package='{package}' under '{name}' in {where} "
                    f"(manifest: {source}); see docs/architecture/5-external-dependencies.md"
                )


def check_manifest(rel: str) -> None:
    data = load_toml_text(tree.read(rel), "Dependency Policy", rel)
    if not isinstance(data, dict):
        return
    for key in DEP_TABLE_KEYS:
        walk_dep_table(data.get(key), f"{rel}:{key}", rel)
    targets = data.get("target")
    if isinstance(targets, dict):
        for triple, conf in targets.items():
            if isinstance(conf, dict):
                for key in DEP_TABLE_KEYS:
                    walk_dep_table(conf.get(key), f"{rel}:target[{triple}].{key}", rel)
    ws = data.get("workspace")
    if isinstance(ws, dict):
        walk_dep_table(ws.get("dependencies"), f"{rel}:workspace.dependencies", rel)
    patch = data.get("patch")
    if isinstance(patch, dict):
        for source, tbl in patch.items():
            walk_dep_table(tbl, f"{rel}:patch.{source}", rel)


if mode == "--staged":
    manifest_paths = [
        path for path in index_paths if path == "Cargo.toml" or path.endswith("/Cargo.toml")
    ]
else:
    manifest_paths = []
    for found in sorted(pathlib.Path(".").rglob("Cargo.toml")):
        if any(part in SKIP_PARTS for part in found.parts):
            continue
        manifest_paths.append(posix(found))
for manifest_path in manifest_paths:
    check_manifest(manifest_path)

lock_text = tree.read("Cargo.lock")
if lock_text is not None:
    for lineno, raw in enumerate(lock_text.splitlines(), 1):
        match = re.match(r'^name\s*=\s*"([A-Za-z0-9_-]+)"\s*$', raw.strip())
        if match and match.group(1) in BANNED_CRATES:
            errors.append(
                f"[Dependency Policy] Banned C/FFI crate '{match.group(1)}' resolved in Cargo.lock:{lineno} "
                "(see docs/architecture/5-external-dependencies.md)"
            )


def check_resolved_metadata() -> None:
    try:
        res = subprocess.run(
            ["cargo", "metadata", "--locked", "--format-version", "1"],
            capture_output=True,
            text=True,
            timeout=600,
        )
    except FileNotFoundError:
        errors.append(
            "[Dependency Policy] cargo executable not found; cannot verify the resolved dependency graph."
        )
        return
    except subprocess.TimeoutExpired:
        errors.append("[Dependency Policy] cargo metadata --locked timed out after 600s.")
        return
    if res.returncode != 0:
        stderr = res.stderr.strip() or res.stdout.strip() or "(no output)"
        errors.append(
            "[Dependency Policy] cargo metadata --locked failed; dependency graph cannot be verified "
            f"(exit {res.returncode}):\n{stderr}"
        )
        return
    try:
        meta = json.loads(res.stdout)
    except json.JSONDecodeError as exc:
        errors.append(f"[Dependency Policy] cargo metadata produced invalid JSON: {exc}")
        return
    for package in meta.get("packages", []):
        name = package.get("name")
        if name in BANNED_CRATES:
            errors.append(
                f"[Dependency Policy] Banned C/FFI crate '{name}' {package.get('version')} resolved in "
                "dependency graph (cargo metadata); see "
                "docs/architecture/5-external-dependencies.md"
            )


if run_cargo and root_text is not None:
    check_resolved_metadata()

# --- Submodule Policy: No gitlinks ---
raw_index = git(["ls-files", "-s", "-z"])
if raw_index is not None:
    touched = set(all_touched)
    for entry in raw_index.split(b"\0"):
        if not entry:
            continue
        meta, _, path_bytes = entry.partition(b"\t")
        if not path_bytes:
            continue
        if meta.split(b" ")[0] != b"160000":
            continue
        rel = path_bytes.decode("utf-8", "surrogateescape")
        if mode == "--all" or rel in touched:
            errors.append(
                f"[Submodule Policy] Submodules / gitlinks are not supported by the check (mode 160000): {rel}. "
                "Vendor the code or remove the submodule instead."
            )

# --- Scope Policy: Optional Issue Scope Guard ---
active_scope = os.environ.get("ACTIVE_SCOPE", "").strip()
if mode == "--staged" and active_scope:
    prefixes = [item.strip().rstrip("/") for item in active_scope.split(",") if item.strip()]
    for path in all_touched:
        if not any(path == prefix or path.startswith(prefix + "/") for prefix in prefixes):
            errors.append(f"[Scope Policy] Out-of-scope file '{path}' under ACTIVE_SCOPE='{active_scope}'.")

if errors:
    for err in errors:
        print(err, file=sys.stderr)
    sys.exit(1)

suffix = "" if run_cargo else ", static only"
print(f"OK: Repo hygiene check ({mode}{suffix}) passed ({len(active_files)} files checked).")
PY
