#!/usr/bin/env bash
set -euo pipefail

# Locate Rust and Node/pnpm toolchains in non-interactive shells.
NVM_BIN=""
for _nvm_dir in "$HOME"/.nvm/versions/node/*/bin; do
  [ -d "$_nvm_dir" ] && NVM_BIN="$_nvm_dir"
done
export PATH="$HOME/.cargo/bin:${NVM_BIN:+$NVM_BIN:}$HOME/.local/share/pnpm:$HOME/.local/bin:$PATH"

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"

export PYTHONDONTWRITEBYTECODE=1

# ---------------------------------------------------------------------------
# Isolation invariant:
# Never run cargo / rustup / node / pnpm in the real checkout directory.
# Execute either inside a no-credentials isolation container (when dependency
# files changed) or inside an exported temp snapshot directory.
# ---------------------------------------------------------------------------

ALLOW_HOST="${POLARARK_GATE_ALLOW_HOST:-0}"
IN_SNAPSHOT="${POLARARK_GATE_IN_SNAPSHOT:-0}"
TRIGGER_OVERRIDE="${POLARARK_DEP_CHANGED:-}"

TRIGGER_RE='(^|/)(Cargo\.toml|Cargo\.lock|build\.rs|package\.json|pnpm-lock\.yaml|pnpm-workspace\.yaml|\.npmrc|rustfmt\.toml|\.rustfmt\.toml|clippy\.toml|\.clippy\.toml)$|^\.cargo/config(\.toml)?$|^rust-toolchain(\.toml)?$'

matches_trigger() {
  [[ "$1" =~ $TRIGGER_RE ]]
}

TOOLCHAIN_CHANNEL="$(sed -n 's/^channel[[:space:]]*=[[:space:]]*"\([^"]*\)".*/\1/p' "$REPO_ROOT/rust-toolchain.toml" 2>/dev/null | head -n1 || true)"
CONTAINER_IMAGE="rust:${TOOLCHAIN_CHANNEL:-stable}-bookworm"

main_checkout_root() {
  local common
  common="$(git rev-parse --git-common-dir 2>/dev/null || true)"
  [ -n "$common" ] || return 1
  case "$common" in
    /*) ;;
    *) common="$REPO_ROOT/${common#./}" ;;
  esac
  case "$common" in
    */.git) printf '%s\n' "${common%/.git}" ;;
    *) printf '%s\n' "$common" ;;
  esac
}
if [ -z "${POLARARK_REPO_KEY:-}" ]; then
  POLARARK_REPO_KEY="$(python3 -I -c 'import hashlib,sys; print(hashlib.sha256(sys.argv[1].encode()).hexdigest()[:12])' "$(main_checkout_root || printf '%s' "$REPO_ROOT")")"
fi
export POLARARK_REPO_KEY

GATE_CACHE_BASE="${XDG_CACHE_HOME:-$HOME/.cache}/polarark/gate"
GATE_RUN_DIR="$GATE_CACHE_BASE/$POLARARK_REPO_KEY"
CONTAINER_TARGET="${POLARARK_CONTAINER_TARGET:-$GATE_RUN_DIR/target}"
CONTAINER_CARGO_VOLUME="${POLARARK_GATE_CARGO_VOLUME:-polarark-gate-cargo-home-$POLARARK_REPO_KEY}"

SNAPSHOT=""
FILE_LIST=""
GATE_RUNNER=()
CONTAINER_TOOLCHAIN=""

DEP_GATE_HELP="
How to resolve:
  1. Install docker, make sure the daemon is running, then re-run; or
  2. If a container runtime is unavailable, re-run with
     POLARARK_GATE_ALLOW_HOST=1 to explicitly allow host compilation
     (container isolation will NOT be active)."

cleanup() {
  if [ "${SNAPSHOT_OWNED:-0}" = "1" ] && [ -n "$SNAPSHOT" ] && [ -d "$SNAPSHOT" ]; then
    rm -rf "$SNAPSHOT"
  fi
  if [ -n "$FILE_LIST" ]; then
    rm -f "$FILE_LIST" "$FILE_LIST.clean" "$FILE_LIST.tracked"
  fi
}
trap cleanup EXIT

container_unavailable() {
  local reason="$1"
  if [ "$ALLOW_HOST" = "1" ]; then
    echo "########################################################################"
    echo "WARN: dependency files changed but $reason"
    echo "WARN: Falling back to HOST clippy/test in the exported snapshot (POLARARK_GATE_ALLOW_HOST=1)."
    echo "########################################################################"
    USE_CONTAINER=0
    return 0
  fi
  {
    echo "########################################################################"
    echo "ERROR: dependency manifests or lockfiles changed."
    echo "ERROR: an isolation container is required for clippy/test, but $reason"
    echo "$DEP_GATE_HELP"
    echo "########################################################################"
  } >&2
  exit 1
}

reject_gitlinks() {
  local label="$1" entry meta path
  while IFS= read -r -d '' entry; do
    meta="${entry%%$'\t'*}"
    path="${entry#*$'\t'}"
    if [ "${meta%% *}" = "160000" ]; then
      echo "ERROR: $label contains a submodule/gitlink (mode 160000): $path" >&2
      echo "ERROR: submodule content is not part of the verified snapshot." >&2
      exit 1
    fi
  done < <(git ls-files -s -z)
}

write_snapshot_file_list() {
  local source="$1" path
  : > "$FILE_LIST.clean"
  if [ "$source" = "index" ]; then
    while IFS= read -r -d '' path; do
      printf '%s\0' "$path" >> "$FILE_LIST.clean"
    done < <(git ls-files -z)
  else
    while IFS= read -r -d '' path; do
      case "$path" in
        .git/*|*/.git/*|target/*|*/target/*|node_modules/*|*/node_modules/*|.scratch/*|*/.scratch/*) continue ;;
      esac
      { [ -e "$path" ] || [ -L "$path" ]; } || continue
      printf '%s\0' "$path" >> "$FILE_LIST.clean"
    done < <(git ls-files -z --cached --others --exclude-standard)
  fi
}

export_worktree_snapshot() {
  local source="$1" path
  local missing=()
  SNAPSHOT="$(mktemp -d "${TMPDIR:-/tmp}/polarark-gate-snapshot.XXXXXX")"
  SNAPSHOT_OWNED=1
  FILE_LIST="$(mktemp "${TMPDIR:-/tmp}/polarark-gate-files.XXXXXX")"
  git ls-files -z > "$FILE_LIST.tracked"
  write_snapshot_file_list "$source"
  tar --null -T "$FILE_LIST.clean" -cf - | tar -xf - -C "$SNAPSHOT"

  while IFS= read -r -d '' path; do
    if [ ! -e "$SNAPSHOT/$path" ] && [ ! -L "$SNAPSHOT/$path" ]; then
      missing+=("$path")
    fi
  done < "$FILE_LIST.tracked"
  if [ "${#missing[@]}" -gt 0 ]; then
    git checkout-index -f --ignore-skip-worktree-bits --prefix="$SNAPSHOT/" -- "${missing[@]}"
  fi

  while IFS= read -r -d '' path; do
    if [ ! -e "$SNAPSHOT/$path" ] && [ ! -L "$SNAPSHOT/$path" ]; then
      echo "ERROR: exported snapshot is missing tracked path from the index: $path" >&2
      exit 1
    fi
  done < "$FILE_LIST.tracked"
}

verify_mount_source() {
  local dir="$1"
  python3 -I - "$dir" "$REPO_ROOT" <<'PY'
import os
import sys

path = os.path.abspath(sys.argv[1])
repo = os.path.realpath(sys.argv[2])
current = os.path.sep
for part in path.strip(os.path.sep).split(os.path.sep):
    current = os.path.join(current, part)
    if os.path.islink(current):
        print(f"symbolic link in mount path component: {current}", file=sys.stderr)
        sys.exit(1)
real = os.path.realpath(path)
if real == repo or real.startswith(repo + os.sep):
    print(f"mount source is inside the repository: {real}", file=sys.stderr)
    sys.exit(1)
PY
}

compute_trigger() {
  local base="${POLARARK_GATE_BASE:-origin/main}" merge_base found=0 path
  if [ -n "$TRIGGER_OVERRIDE" ]; then
    TRIGGER="$TRIGGER_OVERRIDE"
    return
  fi
  merge_base="$(git merge-base "$base" HEAD 2>/dev/null || true)"
  if [ -z "$merge_base" ]; then
    echo "WARN: cannot resolve base '$base'; treating this run as dependency-changing (fail-closed)." >&2
    TRIGGER=1
    return
  fi
  while IFS= read -r -d '' path; do
    if matches_trigger "$path"; then
      found=1
      break
    fi
  done < <(
    {
      git diff --no-renames -z --diff-filter=ACMRDT --name-only "$merge_base" --
      git ls-files -z --others --exclude-standard
    }
  )
  TRIGGER="$found"
}

setup_container() {
  if ! command -v docker >/dev/null 2>&1; then
    container_unavailable "docker is not installed or not in PATH."
    return
  fi
  if ! docker info >/dev/null 2>&1; then
    container_unavailable "the docker daemon is not reachable."
    return
  fi
  if ! { docker image inspect "$CONTAINER_IMAGE" >/dev/null 2>&1 || docker pull "$CONTAINER_IMAGE" >/dev/null; }; then
    container_unavailable "the image '$CONTAINER_IMAGE' could not be pulled."
    return
  fi

  CONTAINER_TOOLCHAIN="$(docker run --rm "$CONTAINER_IMAGE" rustup toolchain list 2>/dev/null | awk 'NR==1{print $1}' || true)"
  if [ -z "$CONTAINER_TOOLCHAIN" ]; then
    CONTAINER_TOOLCHAIN="${TOOLCHAIN_CHANNEL:-stable}"
  fi

  local host_toolchain_dir="" host_rustc=""
  if command -v rustup >/dev/null 2>&1; then
    host_rustc="$(rustup which rustc 2>/dev/null || true)"
    if [ -n "$host_rustc" ]; then
      host_toolchain_dir="$(dirname "$(dirname "$host_rustc")")"
    fi
  fi
  if [ -z "$host_toolchain_dir" ] || [ ! -d "$host_toolchain_dir" ]; then
    container_unavailable "the host Rust toolchain directory could not be located."
    return
  fi

  mkdir -p "$CONTAINER_TARGET"
  if ! verify_mount_source "$CONTAINER_TARGET"; then
    container_unavailable "the container target directory '$CONTAINER_TARGET' is not a safe mount source."
    return
  fi
  if ! docker volume inspect "$CONTAINER_CARGO_VOLUME" >/dev/null 2>&1; then
    docker volume create "$CONTAINER_CARGO_VOLUME" >/dev/null
  fi
  if ! docker run --rm --user 0:0 --cap-drop=ALL --cap-add=CHOWN \
      -v "$CONTAINER_CARGO_VOLUME:/cargo-home" \
      "$CONTAINER_IMAGE" chown "$(id -u):$(id -g)" /cargo-home >/dev/null 2>&1; then
    container_unavailable "the Cargo cache volume '$CONTAINER_CARGO_VOLUME' could not be prepared."
    return
  fi

  cp "$FILE_LIST.clean" "$CONTAINER_TARGET/gate-files.z"

  GATE_RUNNER=(docker run --rm
    --read-only
    --tmpfs /tmp
    --cap-drop=ALL
    --security-opt no-new-privileges
    -v "$SNAPSHOT:/work:ro"
    -v "$CONTAINER_TARGET:/target"
    -v "$host_toolchain_dir:/usr/local/rustup/toolchains/$CONTAINER_TOOLCHAIN:ro"
    -v "$CONTAINER_CARGO_VOLUME:/cargo-home"
    -e HOME=/tmp
    -e CARGO_HOME=/cargo-home
    -e CARGO_TARGET_DIR=/target
    -e RUSTUP_TOOLCHAIN="$CONTAINER_TOOLCHAIN"
    -w /work
    --user "$(id -u):$(id -g)"
    "$CONTAINER_IMAGE")
  USE_CONTAINER=1
  echo "==> Dependency files changed: running checks in $CONTAINER_IMAGE (isolated, no credentials)."
}

run_container_gate() {
  local rc
  set +e
  "${GATE_RUNNER[@]}" bash -c '
    set -euo pipefail
    cd /work
    bash scripts/check-repo-hygiene.sh --all --with-cargo --files-from /target/gate-files.z
    cargo fmt --all -- --check
    cargo clippy --workspace --all-targets --locked -- -D warnings
    cargo test --workspace --locked
  '
  rc=$?
  set -e
  if [ "$rc" -eq 125 ]; then
    container_unavailable "docker run failed to start the container (exit 125)."
    if [ "$USE_CONTAINER" = "0" ]; then
      run_host_rust_steps
    fi
    return 0
  fi
  return "$rc"
}

run_host_rust_steps() {
  echo "[3/5] Checking Rust formatting (cargo fmt)..."
  cargo fmt --all -- --check
  echo "[4/5] Running Clippy strict lints (-D warnings, --locked)..."
  cargo clippy --workspace --all-targets --locked -- -D warnings
  echo "[5/5] Running Rust workspace tests (--locked)..."
  cargo test --workspace --locked
}

USE_CONTAINER=0

if [ "$IN_SNAPSHOT" = "1" ]; then
  SNAPSHOT="$PWD"
  TRIGGER="${TRIGGER_OVERRIDE:-1}"
  HYGIENE_ARGS=(--staged --no-cargo)
  FILE_LIST="$(mktemp "${TMPDIR:-/tmp}/polarark-gate-files.XXXXXX")"
  write_snapshot_file_list index
else
  cd "$REPO_ROOT"
  reject_gitlinks "the working tree"
  compute_trigger
  export_worktree_snapshot worktree
  ABS_GIT_DIR="$(git rev-parse --absolute-git-dir)"
  if [ -n "${GIT_INDEX_FILE:-}" ]; then
    case "$GIT_INDEX_FILE" in
      /*) ;;
      *) GIT_INDEX_FILE="$REPO_ROOT/${GIT_INDEX_FILE#./}" ;;
    esac
    export GIT_INDEX_FILE
  fi
  cd "$SNAPSHOT"
  export GIT_DIR="$ABS_GIT_DIR"
  export GIT_WORK_TREE="$SNAPSHOT"
  HYGIENE_ARGS=(--all --files-from "$FILE_LIST.clean")
fi

if [ "$TRIGGER" = "1" ] && [ "$ALLOW_HOST" = "1" ]; then
  echo "########################################################################"
  echo "WARN: dependency files changed; running in exported snapshot on host (POLARARK_GATE_ALLOW_HOST=1)."
  echo "########################################################################"
fi

if [ "$TRIGGER" = "1" ] && [ "$ALLOW_HOST" != "1" ]; then
  setup_container
fi

echo "[1/5] Running repo hygiene & banned-dependency checks..."
if [ "$USE_CONTAINER" = "1" ]; then
  STATIC_HYGIENE_ARGS=("${HYGIENE_ARGS[@]}")
  case " ${STATIC_HYGIENE_ARGS[*]} " in
    *" --no-cargo "*) ;;
    *) STATIC_HYGIENE_ARGS+=(--no-cargo) ;;
  esac
  bash scripts/check-repo-hygiene.sh "${STATIC_HYGIENE_ARGS[@]}"
elif [ "$IN_SNAPSHOT" = "1" ]; then
  bash scripts/check-repo-hygiene.sh "${HYGIENE_ARGS[@]}"
else
  bash scripts/check-repo-hygiene.sh "${HYGIENE_ARGS[@]}" --with-cargo
fi

echo "[2/5] Scanning for forbidden placeholders and fake tests..."
python3 scripts/lib/zero_fake_scan.py

if [ "$USE_CONTAINER" = "1" ]; then
  echo "[3/5] Checking Rust formatting (cargo fmt) in isolation container..."
  echo "[4/5] Running Clippy strict lints (-D warnings, --locked) in isolation container..."
  echo "[5/5] Running Rust workspace tests (--locked) in isolation container..."
  run_container_gate
else
  run_host_rust_steps
fi

RUN_NODE=1
if [ "$TRIGGER" = "1" ] && [ "$ALLOW_HOST" != "1" ]; then
  RUN_NODE=0
  echo "==> Dependency files changed: Node tests and frontend typecheck are skipped on host; CI runs them."
fi

if [ "$RUN_NODE" = "1" ]; then
  if compgen -G "scripts/tests/*.test.mjs" > /dev/null; then
    if command -v node >/dev/null 2>&1; then
      echo "[extra] Running Node regression tests (node --test scripts/tests/*.test.mjs)..."
      node --test scripts/tests/*.test.mjs
    else
      echo "WARN: scripts/tests/*.test.mjs found but node is not in PATH; skipping Node tests."
    fi
  fi

  if [ -f "apps/ui/package.json" ] && grep -q '"typecheck"' "apps/ui/package.json"; then
    if command -v pnpm >/dev/null 2>&1; then
      echo "[extra] Running frontend typecheck..."
      pnpm --filter @polarark/ui typecheck
    else
      echo "ERROR: pnpm not found in PATH; frontend typecheck required when apps/ui exists." >&2
      exit 1
    fi
  fi
fi

echo "ALL VERIFICATION GATES PASSED."
