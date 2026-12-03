#!/usr/bin/env python3
"""PolarArk zero-fake-done scanner.

Flags placeholder macros, ignored tests, skipped/focused JS tests and empty test
files. Matching is comment- and string-aware: `// todo!()` or `"todo!()"` are
not findings, while `"http://x"` does not start a comment and `'"'` (a Rust
char literal) does not open a string. The lexers are hand-written state
machines, not unbounded regexes; string/comment stripping is deliberately
conservative (a missed string start becomes a false positive, never a missed
finding).

Usage: zero_fake_scan.py [--root <dir>]
Exit code 0 when clean, 1 when findings, 2 on usage error.
"""

import pathlib
import re
import sys

sys.dont_write_bytecode = True

RUST_SCAN_DIRS = ("crates", "drivers", "plugins", "baselines", "apps", "packages")
RUST_SKIP_PARTS = {"target", "node_modules", "vendor", ".git", ".scratch"}

JS_SCAN_DIRS = ("apps", "packages")
JS_SKIP_PARTS = {
    "node_modules",
    "target",
    "dist",
    "build",
    ".turbo",
    ".next",
    ".git",
    ".scratch",
    "vendor",
}
JS_SOURCE_EXTS = {".ts", ".tsx", ".js", ".jsx", ".mjs", ".cjs"}
TEST_FILE_RE = re.compile(r"\.(?:test|spec)\.(?:mjs|cjs|js|jsx|ts|tsx)$")

RUST_CLEAN_PATTERNS = [
    ("todo!/unimplemented! macro", re.compile(r"\b(?:todo|unimplemented)!\s*[\(\{]")),
]
RUST_STR_PATTERNS = [
    (
        'panic!("todo"/"not implemented")',
        re.compile(r'panic!\s*\(\s*"(?:not implemented|todo)', re.IGNORECASE),
    ),
]

JS_CLEAN_PATTERNS = [
    (
        "skipped test (it/test/describe.skip)",
        re.compile(r"\b(?:it|test|describe)\s*\??\.\s*skip\s*\("),
    ),
    ("skipped test (xit/xdescribe)", re.compile(r"\b(?:xit|xdescribe)\s*\(")),
    (
        "focused test (it/test/describe.only)",
        re.compile(r"\b(?:it|test|describe)\s*\??\.\s*only\s*\("),
    ),
]
# Computed access (`it['skip'](...)`, `it?.['skip'](...)`) keeps the string
# literal, so it is matched against the comment-stripped text.
JS_COMPUTED_PATTERNS = [
    (
        "skipped/focused test (computed property)",
        re.compile(
            r"\b(?:it|test|describe)\s*\??\.?\s*\[\s*['\"](?:skip|only)['\"]\s*\]\s*\("
        ),
    ),
]
JS_STR_PATTERNS = [
    (
        'throw new Error("not implemented")',
        re.compile(r"""throw\s+new\s+Error\s*\(\s*['"]not implemented['"]\s*\)"""),
    ),
]
# TypeScript suppression directives only ever appear inside comments, so they
# are matched against the raw text (stripping comments would hide them).
JS_RAW_PATTERNS = [
    ("@ts-ignore", re.compile(r"@ts-ignore\b")),
    ("@ts-nocheck", re.compile(r"@ts-nocheck\b")),
]
JS_TEST_REGISTRATION = re.compile(r"\b(?:it|test|describe)(?:\.\w+)*\s*\(")

RUST_RAW_START = re.compile(r"(?:br|rb|r)(#*)\"")


def _blank(text: list[str], start: int, end: int) -> None:
    """Blank out a range, keeping newlines so line numbers stay aligned."""
    for k in range(start, end):
        if text[k] != "\n":
            text[k] = " "


def _rust_char_end(text: str, i: int) -> int | None:
    """Return the index just past a Rust char literal starting at i, or None."""
    n = len(text)
    j = i + 1
    if j >= n or text[j] in "\n'":
        return None
    if text[j] == "\\":
        j += 1
        if j >= n:
            return None
        if text[j] == "u" and j + 1 < n and text[j + 1] == "{":
            close = text.find("}", j + 2)
            if close < 0:
                return None
            j = close + 1
        else:
            j += 1
        if j < n and text[j] == "'":
            return j + 1
        return None
    # A single Unicode scalar followed by the closing quote. Anything longer is
    # a lifetime (`'static`) rather than a char literal.
    if j + 1 < n and text[j + 1] == "'":
        return j + 2
    return None


def strip_rust(text: str) -> tuple[str, str]:
    """Return (comments, strings and char literals removed; strings kept)."""
    clean = list(text)
    keep = list(text)
    n = len(text)
    i = 0
    while i < n:
        ch = text[i]
        if text.startswith("//", i):
            end = text.find("\n", i)
            end = n if end < 0 else end
            _blank(clean, i, end)
            _blank(keep, i, end)
            i = end
            continue
        if text.startswith("/*", i):
            depth = 0
            j = i
            while j < n:
                if text.startswith("/*", j):
                    depth += 1
                    j += 2
                elif text.startswith("*/", j):
                    depth -= 1
                    j += 2
                    if depth == 0:
                        break
                else:
                    j += 1
            _blank(clean, i, j)
            _blank(keep, i, j)
            i = j
            continue
        match = RUST_RAW_START.match(text, i) if ch in "rb" else None
        if match:
            hashes = match.group(1)
            terminator = '"' + hashes
            start = match.end()
            end = text.find(terminator, start)
            end = n if end < 0 else end + len(terminator)
            _blank(clean, i, end)
            i = end
            continue
        if ch == '"':
            j = i + 1
            while j < n:
                if text[j] == "\\":
                    j += 2
                    continue
                if text[j] == '"':
                    j += 1
                    break
                j += 1
            _blank(clean, i, j)
            i = j
            continue
        if ch == "'":
            end = _rust_char_end(text, i)
            if end is not None:
                _blank(clean, i, end)
                i = end
            else:
                i += 1
            continue
        i += 1
    return "".join(clean), "".join(keep)


_REGEX_PREV_CHARS = set("(,=:[!&|?{};+-*%<>~^")
_REGEX_PREV_WORDS = {
    "return",
    "typeof",
    "instanceof",
    "in",
    "of",
    "new",
    "delete",
    "void",
    "throw",
    "case",
    "do",
    "else",
    "yield",
    "await",
}
_IDENT_RE = re.compile(r"[A-Za-z_$][A-Za-z0-9_$]*")


class _JsLexer:
    """Small JS/TS lexer: strips comments and string/regex/template literals
    while keeping `${...}` template expressions as code."""

    def __init__(self, text: str):
        self.text = text
        self.clean = list(text)
        self.keep = list(text)
        self.n = len(text)

    def _blank(self, start: int, end: int) -> None:
        _blank(self.clean, start, end)
        _blank(self.keep, start, end)

    def _string_end(self, i: int) -> int:
        quote = self.text[i]
        j = i + 1
        while j < self.n:
            if self.text[j] == "\\":
                j += 2
                continue
            if self.text[j] == quote:
                j += 1
                break
            if quote != "`" and self.text[j] == "\n":
                break
            j += 1
        return min(j, self.n)

    def _regex_end(self, i: int) -> int:
        j = i + 1
        in_class = False
        while j < self.n:
            ch = self.text[j]
            if ch == "\\":
                j += 2
                continue
            if ch == "\n":
                return j
            if ch == "[":
                in_class = True
            elif ch == "]":
                in_class = False
            elif ch == "/" and not in_class:
                return j + 1
            j += 1
        return j

    def run(self, i: int, stop_on_close_brace: bool = False) -> tuple[int, str]:
        """Lex from i. When stop_on_close_brace, stop after the `}` that closes
        the template expression. Returns (index, last significant token)."""
        prev = ""
        depth = 0
        while i < self.n:
            ch = self.text[i]
            if self.text.startswith("//", i):
                end = self.text.find("\n", i)
                end = self.n if end < 0 else end
                self._blank(i, end)
                i = end
                continue
            if self.text.startswith("/*", i):
                end = self.text.find("*/", i + 2)
                end = self.n if end < 0 else end + 2
                self._blank(i, end)
                i = end
                continue
            if ch in "\"'":
                end = self._string_end(i)
                _blank(self.clean, i, end)  # comments are gone; keep strings in `keep`
                i = end
                prev = "str"
                continue
            if ch == "`":
                i, prev = self._template(i)
                continue
            if ch == "/" and (prev == "" or prev in _REGEX_PREV_CHARS or prev in _REGEX_PREV_WORDS):
                end = self._regex_end(i)
                self._blank(i, end)
                i = end
                prev = "regex"
                continue
            if ch == "{":
                depth += 1
                i += 1
                prev = "{"
                continue
            if ch == "}":
                if stop_on_close_brace and depth == 0:
                    return i + 1, "}"
                depth = max(0, depth - 1)
                i += 1
                prev = "}"
                continue
            if ch.isalpha() or ch in "_$":
                match = _IDENT_RE.match(self.text, i)
                word = match.group(0)
                i = match.end()
                prev = word if word in _REGEX_PREV_WORDS else "id"
                continue
            if not ch.isspace():
                prev = ch
            i += 1
        return i, prev

    def _template(self, i: int) -> tuple[int, str]:
        # i points at the opening backtick. Literal chunks are blanked; the
        # expressions inside ${...} stay as code and are lexed recursively.
        j = i + 1
        literal_start = i
        while j < self.n:
            ch = self.text[j]
            if ch == "\\":
                j += 2
                continue
            if ch == "`":
                self._blank(literal_start, j + 1)
                return j + 1, "template"
            if ch == "$" and j + 1 < self.n and self.text[j + 1] == "{":
                self._blank(literal_start, j + 2)
                j, _ = self.run(j + 2, stop_on_close_brace=True)
                literal_start = j
                continue
            j += 1
        self._blank(literal_start, self.n)
        return self.n, "template"


def strip_js(text: str) -> tuple[str, str]:
    lexer = _JsLexer(text)
    lexer.run(0)
    return "".join(lexer.clean), "".join(lexer.keep)


def line_of(text: str, pos: int) -> int:
    return text.count("\n", 0, pos) + 1


def snippet(text: str, pos: int) -> str:
    start = text.rfind("\n", 0, pos) + 1
    end = text.find("\n", pos)
    end = len(text) if end < 0 else end
    return text[start:end].strip()


def _collect(path: pathlib.Path, text: str, haystack: str, patterns, errors) -> None:
    for label, rx in patterns:
        for match in rx.finditer(haystack):
            errors.append(
                f"{path}:{line_of(text, match.start())}: forbidden {label}: "
                f"{snippet(text, match.start())}"
            )


# `#\s*\[` (Rust allows whitespace between `#` and `[`). The attribute body is
# scanned with balanced brackets, so arbitrarily long cfg_attr lists and nested
# calls are handled without an arbitrary length cap.
_ATTR_START = re.compile(r"#\s*\[")


def _rust_ignore_attributes(path: pathlib.Path, text: str, clean: str, errors) -> None:
    pos = 0
    while True:
        match = _ATTR_START.search(clean, pos)
        if not match:
            return
        body_start = match.end()
        depth = 1
        j = body_start
        while j < len(clean) and depth:
            ch = clean[j]
            if ch == "[":
                depth += 1
            elif ch == "]":
                depth -= 1
            j += 1
        body = clean[body_start : j - 1]
        if re.match(r"\s*ignore\b", body) or (
            re.match(r"\s*cfg_attr\b", body) and re.search(r"\bignore\b", body)
        ):
            errors.append(
                f"{path}:{line_of(text, match.start())}: forbidden "
                f"#[ignore] / #[cfg_attr(..., ignore)]: {snippet(text, match.start())}"
            )
        pos = match.end()


def iter_rust_files(root: pathlib.Path):
    for name in RUST_SCAN_DIRS:
        base = root / name
        if not base.is_dir():
            continue
        for path in base.rglob("*.rs"):
            if any(part in RUST_SKIP_PARTS for part in path.relative_to(root).parts):
                continue
            yield path


def iter_js_files(root: pathlib.Path):
    seen: set[pathlib.Path] = set()
    for name in JS_SCAN_DIRS:
        base = root / name
        if not base.is_dir():
            continue
        for path in base.rglob("*"):
            if not path.is_file() or path.suffix not in JS_SOURCE_EXTS:
                continue
            if any(part in JS_SKIP_PARTS for part in path.relative_to(root).parts):
                continue
            seen.add(path)
            yield path
    for path in root.rglob("*"):
        if not path.is_file() or not TEST_FILE_RE.search(path.name):
            continue
        if any(part in JS_SKIP_PARTS for part in path.relative_to(root).parts):
            continue
        if path in seen:
            continue
        yield path


def main(argv: list[str]) -> int:
    root = pathlib.Path(".")
    args = argv[1:]
    if args[:1] == ["--root"]:
        if len(args) != 2:
            print("Usage: zero_fake_scan.py [--root <dir>]", file=sys.stderr)
            return 2
        root = pathlib.Path(args[1])
    elif args:
        print("Usage: zero_fake_scan.py [--root <dir>]", file=sys.stderr)
        return 2

    errors: list[str] = []

    for path in iter_rust_files(root):
        try:
            text = path.read_text(encoding="utf-8", errors="replace")
        except OSError as exc:
            errors.append(f"{path}: cannot read ({exc})")
            continue
        clean, keep = strip_rust(text)
        _collect(path, text, clean, RUST_CLEAN_PATTERNS, errors)
        _collect(path, text, keep, RUST_STR_PATTERNS, errors)
        _rust_ignore_attributes(path, text, clean, errors)

    for path in iter_js_files(root):
        try:
            text = path.read_text(encoding="utf-8", errors="replace")
        except OSError as exc:
            errors.append(f"{path}: cannot read ({exc})")
            continue
        clean, keep = strip_js(text)
        _collect(path, text, clean, JS_CLEAN_PATTERNS, errors)
        _collect(path, text, keep, JS_COMPUTED_PATTERNS, errors)
        _collect(path, text, keep, JS_STR_PATTERNS, errors)
        _collect(path, text, text, JS_RAW_PATTERNS, errors)
        if TEST_FILE_RE.search(path.name) and not JS_TEST_REGISTRATION.search(clean):
            errors.append(
                f"{path}: empty test file: no it( / test( / describe( registration; "
                "a test runner treats this as passing"
            )

    if errors:
        for err in sorted(set(errors)):
            print(err, file=sys.stderr)
        print(
            "ERROR: Forbidden placeholder macro, #[ignore] test, or fake/skipped test found. "
            "Zero Fake-Done rule violated.",
            file=sys.stderr,
        )
        return 1
    print("OK: Zero forbidden placeholders, ignored tests, or fake/skipped tests.")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
