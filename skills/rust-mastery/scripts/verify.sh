#!/usr/bin/env bash
# Verify a Rust crate at increasing depth and report exactly what ran.
#
#   verify.sh [crate-dir] [--no-miri] [--seeds N] [-- extra cargo-test args]
#
# Steps: cargo check -> clippy -> test -> (if the crate contains `unsafe` or
# uses threads/atomics, and a nightly toolchain with Miri exists) Miri under
# Stacked Borrows, then Tree Borrows + strict provenance with N seeds.
# Exit status is non-zero if any step that ran failed. Skipped steps are
# listed so the result is never mistaken for more than it is.
set -u

dir="."
run_miri=1
seeds=4
extra=()
while [ $# -gt 0 ]; do
  case "$1" in
    --no-miri) run_miri=0 ;;
    --seeds) shift; seeds="$1" ;;
    --) shift; extra=("$@"); break ;;
    -h|--help) sed -n '2,11p' "$0"; exit 0 ;;
    *) dir="$1" ;;
  esac
  shift
done

cd "$dir" || { echo "verify: cannot cd to $dir"; exit 2; }
[ -f Cargo.toml ] || { echo "verify: no Cargo.toml in $(pwd)"; exit 2; }

results=()
failed=0
step() { # name, command...
  local name="$1"; shift
  echo
  echo "==> $name: $*"
  if "$@"; then results+=("PASS  $name"); else results+=("FAIL  $name"); failed=1; fi
}
skip() { results+=("SKIP  $1 — $2"); }

echo "toolchain: $(rustc --version)   edition: $(grep -m1 -E '^edition' Cargo.toml || echo 'edition = (default 2015)')"

step "check" cargo check --all-targets --quiet
if cargo clippy --version >/dev/null 2>&1; then
  step "clippy" cargo clippy --all-targets --quiet -- -D warnings
else
  skip "clippy" "component not installed (rustup component add clippy)"
fi
step "test" cargo test --quiet "${extra[@]}"

# Does this crate have anything Miri is for?
needs_miri=0
if grep -rqE --include='*.rs' '\bunsafe\b|std::sync::atomic|core::sync::atomic|thread::(spawn|scope)|UnsafeCell' \
     --exclude-dir=target . 2>/dev/null; then
  needs_miri=1
fi

if [ "$run_miri" -eq 0 ]; then
  skip "miri" "disabled with --no-miri"
elif [ "$needs_miri" -eq 0 ]; then
  skip "miri" "no unsafe, atomics or threads found in sources"
elif ! cargo +nightly miri --version >/dev/null 2>&1; then
  skip "miri" "not installed: rustup toolchain install nightly --component miri rust-src"
else
  step "miri (stacked borrows)" cargo +nightly miri test --quiet "${extra[@]}"
  MIRIFLAGS="-Zmiri-tree-borrows -Zmiri-strict-provenance -Zmiri-many-seeds=0..${seeds}" \
    step "miri (tree borrows, strict provenance, ${seeds} seeds)" cargo +nightly miri test --quiet "${extra[@]}"
fi

echo
echo "──────── verification summary ────────"
printf '%s\n' "${results[@]}"
if grep -rqE --include='*.rs' 'extern "C"|extern "system"|#\[link' --exclude-dir=target . 2>/dev/null; then
  echo "NOTE  FFI detected: Miri cannot execute foreign code. Run the FFI paths under ASan"
  echo "      (see references/verification.md) before calling them verified."
fi
exit "$failed"
