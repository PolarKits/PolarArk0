"""Single source of truth for PolarArk path policy.

Used by scripts/check-repo-hygiene.sh, scripts/hooks/claude-guard.py,
and the CI protected-path check (.github/workflows/ci.yml).

CLI:
    python3 path_policy.py --list-protected < paths.z
Reads a NUL-separated list of repo-relative paths from stdin and prints the
protected ones, one per line, in input order.
"""

import re
import sys

sys.dont_write_bytecode = True

ROOT_MD_ALLOW = {"README.md", "AGENTS.md", "CLAUDE.md", "GEMINI.md"}

DOCS_PATTERNS = [
    r"^docs/architecture/[1-9][0-9]*-[a-z0-9][a-z0-9-]*\.md$",
    r"^docs/process/[a-z0-9][a-z0-9-]*\.md$",
    r"^docs/milestones/(roadmap|M[0-9]+[ab]?-issues)\.md$",
    r"^docs/adr/(README\.md|TEMPLATE\.md|ADR-[1-9][0-9]*(-[a-z0-9][a-z0-9-]*)?\.md)$",
    r"^docs/benchmarks/(README\.md|M[0-9]+[ab]?-[a-z0-9][a-z0-9-]*\.md)$",
]
DOCS_REGEXES = [re.compile(p) for p in DOCS_PATTERNS]

PROTECTED_EXACT = {
    "AGENTS.md",
    "CLAUDE.md",
    "GEMINI.md",
    "Cargo.toml",
    "rust-toolchain.toml",
    "clippy.toml",
    ".clippy.toml",
    "rustfmt.toml",
    ".rustfmt.toml",
    "deny.toml",
    "docs/milestones/roadmap.md",
}
PROTECTED_REGEXES = [
    re.compile(r"^docs/milestones/M[0-9]+[ab]?-issues\.md$"),
]
PROTECTED_PREFIXES = (
    ".cargo/",
    "docs/architecture/",
    "docs/process/",
    "docs/adr/",
    "docs/benchmarks/",
    "scripts/",
    ".githooks/",
    ".claude/",
    ".github/",
)

CODE_ROOTS = ("crates/", "drivers/", "plugins/", "baselines/", "apps/", "packages/")
FORBIDDEN_CODE_EXTS = (".log", ".tmp", ".bak", ".orig", ".py", ".sh")


def is_protected(path: str) -> bool:
    return (
        path in PROTECTED_EXACT
        or path.startswith(PROTECTED_PREFIXES)
        or any(rx.match(path) for rx in PROTECTED_REGEXES)
    )


def is_allowed_docs_path(path: str) -> bool:
    return any(rx.match(path) for rx in DOCS_REGEXES)


def _read_nul_paths(stream) -> list[str]:
    data = stream.read()
    return [chunk.decode("utf-8", "surrogateescape") for chunk in data.split(b"\0") if chunk]


def main(argv: list[str]) -> int:
    if argv[1:] != ["--list-protected"]:
        print(__doc__.strip(), file=sys.stderr)
        return 2
    for path in _read_nul_paths(sys.stdin.buffer):
        if is_protected(path):
            print(path.encode("unicode_escape").decode("ascii", "backslashreplace"))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
