#!/usr/bin/env bash
set -euo pipefail

usage() {
  cat >&2 <<'EOF'
Usage: clean-scratch.sh <--all | --issue <N> | --milestone <M> | --scratchpad>
  --all             remove the entire .scratch/ directory
  --issue <N>       remove .scratch/issues/<N> (e.g. --issue 1)
  --milestone <M>   remove .scratch/milestones/<M> (e.g. --milestone M0)
  --scratchpad      remove .scratch/scratchpad
EOF
}

if [ $# -lt 1 ]; then
  usage
  exit 2
fi

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
SCRATCH_ROOT="$REPO_ROOT/.scratch"

validate_segment() {
  local val="$1" label="$2"
  if [ -z "$val" ] || [[ "$val" == *"/"* || "$val" == ".." || "$val" == "." ]]; then
    echo "ERROR: invalid $label '$val'." >&2
    exit 2
  fi
}

case "$1" in
  --all)
    [ $# -eq 1 ] || { usage; exit 2; }
    rm -rf "$SCRATCH_ROOT"
    echo "Cleaned: $SCRATCH_ROOT"
    ;;
  --issue)
    [ $# -eq 2 ] || { usage; exit 2; }
    validate_segment "$2" "issue ID"
    rm -rf "$SCRATCH_ROOT/issues/$2"
    echo "Cleaned: $SCRATCH_ROOT/issues/$2"
    ;;
  --milestone)
    [ $# -eq 2 ] || { usage; exit 2; }
    validate_segment "$2" "milestone ID"
    rm -rf "$SCRATCH_ROOT/milestones/$2"
    echo "Cleaned: $SCRATCH_ROOT/milestones/$2"
    ;;
  --scratchpad)
    [ $# -eq 1 ] || { usage; exit 2; }
    rm -rf "$SCRATCH_ROOT/scratchpad"
    echo "Cleaned: $SCRATCH_ROOT/scratchpad"
    ;;
  -h|--help)
    usage
    exit 0
    ;;
  *)
    echo "Unknown argument: $1" >&2
    usage
    exit 2
    ;;
esac
