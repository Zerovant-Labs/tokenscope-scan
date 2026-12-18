#!/usr/bin/env bash
# Local verification before a push. Same checks as CI, run where the tools are already installed.
#
#   scripts/verify-local.sh fast          changed files only: fmt, clippy and tests of affected crates
#   scripts/verify-local.sh full          everything CI's verify job runs, with the pinned fixtures
#   scripts/verify-local.sh install-hook  opt in to running `fast` before every push
#   scripts/verify-local.sh remove-hook   remove the hook this script installed
#
# Nothing here installs system packages or touches the network except `full` when it needs the
# pinned Framework checkout, cargo-build-sbf or Solana platform tools and they are missing.
# Batch related changes, run this once, then push once.
set -euo pipefail

root=$(git rev-parse --show-toplevel)
cd "$root"
mode=${1:-fast}
marker="# installed by scripts/verify-local.sh"

say() { printf '==> %s\n' "$*"; }

# Paths changed since the base branch, plus staged, unstaged and untracked work.
changed_files() {
  local base=${VERIFY_BASE:-}
  if [ -z "$base" ]; then
    base=$(git merge-base HEAD origin/main 2>/dev/null || git rev-parse HEAD)
  fi
  {
    git diff --name-only --diff-filter=ACMRD "$base" HEAD
    git diff --name-only --diff-filter=ACMRD HEAD
    git ls-files -o --exclude-standard
  } | sort -u
}

# Same rule as scripts/ci-classify.py: Markdown outside code directories is documentation.
is_doc() {
  case "$1" in
    crates/*|scripts/*|integration/*|.github/*|.cargo/*|examples/*|fixtures/*|tests/*|programs/*|demo/*|fuzz/*) return 1 ;;
    *.md) return 0 ;;
    assets/*.svg) return 0 ;;
    *) return 1 ;;
  esac
}

read_pin() {
  python3 - <<'PY'
import tomllib
with open("crates/tokenscope-scan/Cargo.toml", "rb") as f:
    deps = tomllib.load(f)["dependencies"]
revs = {deps[n]["rev"] for n in ("tokenscope-adapter", "tokenscope-executor", "tokenscope-model")}
assert len(revs) == 1, f"Framework dependencies are not on one revision: {revs}"
print(revs.pop())
PY
}

# Pinned fixtures are built from the Framework revision in the manifest, exactly as CI does.
prepare_fixtures() {
  local rev fw=target/framework dir="$root/target/sbf-programs"
  rev=$(read_pin)
  if [ "$(git -C "$fw" rev-parse HEAD 2>/dev/null || true)" != "$rev" ]; then
    say "checking out Framework $rev into $fw"
    rm -rf "$fw"
    git clone --quiet --no-checkout https://github.com/Zerovant-Labs/tokenscope-framework.git "$fw"
    git -C "$fw" checkout --quiet "$rev"
  fi
  test "$(git -C "$fw" rev-parse HEAD)" = "$rev"
  if ! command -v cargo-build-sbf >/dev/null; then
    say "installing cargo-build-sbf 4.5.0 (once)"
    cargo install cargo-build-sbf --version 4.5.0 --locked
  fi
  local sha pt="$HOME/.cache/solana/v1.58/platform-tools"
  sha=$(sed -n 's/^  PLATFORM_TOOLS_SHA256: *//p' .github/workflows/ci.yml)
  if [ ! -x "$pt/rust/bin/rustc" ]; then
    if [ "$(uname -s)-$(uname -m)" != Linux-x86_64 ]; then
      echo "Solana platform-tools v1.58 is missing and only Linux x86-64 installs it here; install it for your platform at $pt" >&2
      exit 1
    fi
    say "installing Solana platform-tools v1.58 (once)"
    local tmp
    tmp=$(mktemp -d)
    curl -fsSL -o "$tmp/pt.tar.bz2" https://github.com/anza-xyz/platform-tools/releases/download/v1.58/platform-tools-linux-x86_64.tar.bz2
    echo "$sha  $tmp/pt.tar.bz2" | shasum -a 256 -c -
    mkdir -p "$pt"
    tar xjf "$tmp/pt.tar.bz2" -C "$pt"
    rm -rf "$tmp"
  fi
  export TOKENSCOPE_PROGRAM_DIR=$dir TOKENSCOPE_DEMO_DIR=$dir
  mkdir -p "$dir"
  "$fw/scripts/build-programs.sh"
  "$fw/scripts/build-anchor-demo.sh"
}

check_scripts() {
  say "checking shell and Python scripts"
  for f in scripts/*.sh; do bash -n "$f"; done
  for f in scripts/*.py; do python3 -m py_compile "$f"; done
  find scripts -name __pycache__ -type d -prune -exec rm -rf {} +
  if python3 -c 'import yaml' 2>/dev/null; then
    python3 -c 'import sys, yaml; [yaml.safe_load(open(p)) for p in sys.argv[1:]]' .github/workflows/*.yml
  else
    say "PyYAML not installed: workflow YAML was not parsed"
  fi
}

fast() {
  local files
  files=$(changed_files)
  if [ -z "$files" ]; then
    say "no changes since the base branch: nothing to verify"
    return 0
  fi
  local code=() all=0 scripts=0 pkgs=() tests=()
  while IFS= read -r f; do
    if is_doc "$f"; then continue; fi
    code+=("$f")
    case "$f" in
      .github/*|scripts/*) scripts=1 ;;
    esac
    case "$f" in
      crates/*/tests/*.rs)
        pkg=${f#crates/}; pkg=${pkg%%/*}
        t=${f##*/}; tests+=("$pkg:${t%.rs}"); pkgs+=("$pkg") ;;
      crates/*)
        pkg=${f#crates/}; pkg=${pkg%%/*}; pkgs+=("$pkg") ;;
      Cargo.toml|Cargo.lock|rust-toolchain*|.cargo/*|fixtures/*) all=1 ;;
    esac
  done <<<"$files"

  if [ ${#code[@]} -eq 0 ]; then
    say "documentation only: CI would run classify and gate alone, so nothing to run"
    return 0
  fi
  [ "$scripts" = 1 ] && check_scripts
  if [ "$all" = 0 ] && [ ${#pkgs[@]} -eq 0 ]; then
    say "no Rust inputs changed"
    return 0
  fi

  local pkg_args=()
  if [ "$all" = 1 ]; then
    pkg_args=(--workspace)
    say "dependency, toolchain or fixture change: whole workspace"
  else
    while IFS= read -r p; do pkg_args+=(-p "$p"); done < <(printf '%s\n' "${pkgs[@]}" | sort -u)
  fi

  say "cargo fmt --check"
  cargo fmt --all -- --check
  say "cargo clippy ${pkg_args[*]}"
  cargo clippy "${pkg_args[@]}" --locked --all-targets -- -D warnings

  # Tests that need the pinned fixtures run only when TOKENSCOPE_PROGRAM_DIR points at them.
  # Without it they are NOT run here, and CI will run them: this mode says so instead of passing them.
  local skips=()
  if [ -z "${TOKENSCOPE_PROGRAM_DIR:-}" ]; then
    skips=(--skip builtin_layout_scores_only_the_instruction_it_compares --skip replay_without_a_recorded_amount_is_not_a_scored_comparison)
    say "TOKENSCOPE_PROGRAM_DIR not set: fixture-backed tests are not run (use 'full' or set it)"
  fi
  if [ ${#tests[@]} -gt 0 ] && [ "$all" = 0 ]; then
    for entry in $(printf '%s\n' "${tests[@]}" | sort -u); do
      pkg=${entry%%:*}; t=${entry#*:}
      if [ "$t" = autoscan_escrow ] && [ -z "${TOKENSCOPE_PROGRAM_DIR:-}" ]; then
        say "$t needs the pinned fixtures: not run"; continue
      fi
      say "cargo test -p $pkg --test $t"
      cargo test -p "$pkg" --locked --test "$t" -- "${skips[@]}"
    done
    for p in $(printf '%s\n' "${pkgs[@]}" | sort -u); do
      say "cargo test -p $p --lib"
      cargo test -p "$p" --locked --lib
    done
  else
    say "cargo test ${pkg_args[*]}"
    if [ -z "${TOKENSCOPE_PROGRAM_DIR:-}" ]; then
      cargo test "${pkg_args[@]}" --locked --lib
      for t in crates/*/tests/*.rs; do
        n=${t##*/}; n=${n%.rs}
        [ "$n" = autoscan_escrow ] && continue
        cargo test "${pkg_args[@]}" --locked --test "$n" -- "${skips[@]}"
      done
    else
      cargo test "${pkg_args[@]}" --locked
    fi
  fi
  say "fast verification passed (see notes above for anything not run)"
}

full() {
  check_scripts
  prepare_fixtures
  say "cargo fmt --check"
  cargo fmt --all -- --check
  say "cargo clippy"
  cargo clippy --workspace --locked --all-targets -- -D warnings
  say "cargo build"
  cargo build --workspace --locked
  say "cargo test"
  cargo test --workspace --locked
  say "full verification passed"
}

hook_path="$(git rev-parse --git-path hooks)/pre-push"

case "$mode" in
  fast) fast ;;
  full) full ;;
  install-hook)
    if [ -e "$hook_path" ] && ! grep -qF "$marker" "$hook_path"; then
      echo "refusing to overwrite an existing pre-push hook: $hook_path" >&2
      exit 1
    fi
    mkdir -p "$(dirname "$hook_path")"
    printf '#!/usr/bin/env bash\n%s\nexec "$(git rev-parse --show-toplevel)/scripts/verify-local.sh" fast\n' "$marker" >"$hook_path"
    chmod +x "$hook_path"
    say "installed $hook_path (skip once with: git push --no-verify)"
    ;;
  remove-hook)
    if [ -e "$hook_path" ] && grep -qF "$marker" "$hook_path"; then
      rm "$hook_path"
      say "removed $hook_path"
    else
      say "no hook from this script at $hook_path"
    fi
    ;;
  *) echo "usage: $0 fast|full|install-hook|remove-hook" >&2; exit 2 ;;
esac
