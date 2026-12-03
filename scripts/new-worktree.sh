#!/usr/bin/env bash
set -euo pipefail

usage() {
  cat >&2 <<'EOF'
Usage: new-worktree.sh <ID> [base-branch] [--reuse]
  ID accepts (no leading zeros):
    issue-<n>       e.g. issue-1   -> branch issue/1,   scratch .scratch/issues/1/
    M<n>[a|b]       e.g. M0        -> branch milestone/M0, scratch .scratch/milestones/M0/
    chore-<slug>    e.g. chore-ci  -> branch chore/ci,  scratch .scratch/issues/chore-ci/
  --reuse: reuse an existing directory/branch instead of failing
EOF
}

if [ $# -lt 1 ]; then
  usage
  exit 2
fi

REUSE=0
POSITIONAL=()
for arg in "$@"; do
  case "$arg" in
    --reuse) REUSE=1 ;;
    -h|--help) usage; exit 0 ;;
    -*) echo "Unknown option: $arg" >&2; usage; exit 2 ;;
    *) POSITIONAL+=("$arg") ;;
  esac
done

if [ ${#POSITIONAL[@]} -lt 1 ] || [ ${#POSITIONAL[@]} -gt 2 ]; then
  usage
  exit 2
fi

ISSUE_ID="${POSITIONAL[0]}"
BASE_BRANCH="${POSITIONAL[1]:-main}"

if [[ "$ISSUE_ID" =~ ^issue-([1-9][0-9]*)$ ]]; then
  BRANCH_NAME="issue/${BASH_REMATCH[1]}"
  SCRATCH_REL=".scratch/issues/${BASH_REMATCH[1]}"
  SCRATCH_KIND="issue"
elif [[ "$ISSUE_ID" =~ ^(M[0-9]+[ab]?)$ ]]; then
  BRANCH_NAME="milestone/${BASH_REMATCH[1]}"
  SCRATCH_REL=".scratch/milestones/${BASH_REMATCH[1]}"
  SCRATCH_KIND="milestone"
elif [[ "$ISSUE_ID" =~ ^chore-([a-z0-9][a-z0-9-]*)$ ]]; then
  BRANCH_NAME="chore/${BASH_REMATCH[1]}"
  SCRATCH_REL=".scratch/issues/$ISSUE_ID"
  SCRATCH_KIND="issue"
else
  echo "ERROR: unsupported ID '$ISSUE_ID'. Expected issue-<n>, M<n>[a|b], or chore-<slug> (no leading zeros)." >&2
  exit 2
fi

REPO_ROOT="$(git rev-parse --show-toplevel)"
GIT_COMMON_DIR="$(git rev-parse --git-common-dir)"
case "$GIT_COMMON_DIR" in
  /*) ;;
  *) GIT_COMMON_DIR="$(cd "$GIT_COMMON_DIR" && pwd)" ;;
esac
MAIN_CHECKOUT="$(dirname "$GIT_COMMON_DIR")"
if [ ! -d "$MAIN_CHECKOUT" ] || [ "${GIT_COMMON_DIR##*/}" != ".git" ]; then
  echo "ERROR: cannot locate the main checkout from git-common-dir '$GIT_COMMON_DIR'." >&2
  exit 1
fi
PARENT_DIR="$(dirname "$MAIN_CHECKOUT")"
WORKTREE_DIR="$PARENT_DIR/worktrees/PolarArk-$ISSUE_ID"

mkdir -p "$PARENT_DIR/worktrees"

DIR_EXISTS=0
if [ -d "$WORKTREE_DIR" ]; then DIR_EXISTS=1; fi
BRANCH_EXISTS=0
if git -C "$REPO_ROOT" show-ref --verify --quiet "refs/heads/$BRANCH_NAME"; then BRANCH_EXISTS=1; fi

if [ "$DIR_EXISTS" = "1" ]; then
  if [ ! -e "$WORKTREE_DIR/.git" ]; then
    echo "ERROR: '$WORKTREE_DIR' exists but is not a git worktree." >&2
    exit 1
  fi
  EXISTING_GIT_DIR="$(git -C "$WORKTREE_DIR" rev-parse --absolute-git-dir 2>/dev/null || true)"
  case "$EXISTING_GIT_DIR" in
    "$GIT_COMMON_DIR"/worktrees/*) ;;
    *)
      echo "ERROR: '$WORKTREE_DIR' is not a linked worktree of this repository." >&2
      exit 1
      ;;
  esac
fi

if [ "$DIR_EXISTS" = "1" ] || [ "$BRANCH_EXISTS" = "1" ]; then
  if [ "$REUSE" != "1" ]; then
    echo "ERROR: worktree directory or branch already exists." >&2
    if [ "$DIR_EXISTS" = "1" ]; then echo "  directory: $WORKTREE_DIR" >&2; fi
    if [ "$BRANCH_EXISTS" = "1" ]; then echo "  branch   : $BRANCH_NAME" >&2; fi
    echo "Re-run with --reuse to reuse it explicitly." >&2
    exit 1
  fi
  if [ "$DIR_EXISTS" = "1" ]; then
    echo "Reusing existing worktree: $WORKTREE_DIR"
  else
    git -C "$REPO_ROOT" worktree add "$WORKTREE_DIR" "$BRANCH_NAME"
  fi
else
  git -C "$REPO_ROOT" worktree add -b "$BRANCH_NAME" "$WORKTREE_DIR" "$BASE_BRANCH"
fi

SCRATCH_DIR="$WORKTREE_DIR/$SCRATCH_REL"
if [ "$SCRATCH_KIND" = "milestone" ]; then
  mkdir -p "$SCRATCH_DIR/benchmark-raw" "$WORKTREE_DIR/.scratch/scratchpad"
else
  mkdir -p "$SCRATCH_DIR/logs" "$SCRATCH_DIR/tmp" "$WORKTREE_DIR/.scratch/scratchpad"
fi

cat <<EOF
=== Worktree Ready ===
ID        : $ISSUE_ID
Branch    : $BRANCH_NAME
Directory : $WORKTREE_DIR
Scratch   : $SCRATCH_DIR

Recommended launch:
  cd "$WORKTREE_DIR"
  bash scripts/verify-gate.sh
EOF

if command -v gh >/dev/null 2>&1; then
  echo
  echo "=== Open feedback queue ==="
  gh issue list --label type:feedback --state open || echo "WARN: failed to query feedback issues." >&2
fi

HOOKS_PATH="$(git -C "$WORKTREE_DIR" config --get core.hooksPath || true)"
if [ "$HOOKS_PATH" != ".githooks" ]; then
  echo
  echo "=== Hooks not configured ==="
  echo "Run: git -C \"$WORKTREE_DIR\" config core.hooksPath .githooks"
fi
