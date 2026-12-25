#!/usr/bin/env bash
# The checks to pass before a change is called done. CI stays the authority: it
# also runs the full workspace on three platforms, Android, the minimum Rust
# version and the slow evidence suites.
#
#   scripts/check.sh          format, lint, policy, fixtures and decision tests
#   scripts/check.sh --full   the same, then every workspace test and the live
#                             zsh, fish and Bash sessions, which cargo skips
#
# Every check runs even if an earlier one fails. A missing tool is reported as
# not run and makes the script fail, because a skipped check is not a pass.
set -u
cd "$(dirname "$0")/.." || exit 2

full=0
case "${1-}" in
  '') ;;
  --full) full=1 ;;
  *) echo "usage: scripts/check.sh [--full]" >&2; exit 2 ;;
esac

logs=$(mktemp -d "${TMPDIR:-/tmp}/tirith-check.XXXXXX") || exit 2
trap 'rm -rf "$logs"' EXIT
failed=() missing=()

check() {
  local name=$1 start=$SECONDS
  shift
  if ! command -v "$1" >/dev/null 2>&1; then
    printf 'NOT RUN  %s (%s is not installed)\n' "$name" "$1"
    missing+=("$name")
  elif "$@" >"$logs/out" 2>&1 </dev/null; then
    printf 'ok       %s (%ss)\n' "$name" "$((SECONDS - start))"
  else
    printf 'FAILED   %s (%ss)\n' "$name" "$((SECONDS - start))"
    tail -n 40 "$logs/out" | sed 's/^/    /'
    failed+=("$name")
  fi
}

check 'format' cargo fmt --all --check
check 'format, evidence verifier' cargo fmt --manifest-path tools/qualification/rust/Cargo.toml --check
check 'workflow syntax' actionlint
check 'workflow rules' python3 -B .github/scripts/test-workflow-hygiene.py
check 'documentation links' python3 -B .github/scripts/check-doc-links.py
check 'advisory exceptions and dates' python3 -IB .github/scripts/dependency-health.py policy --output "$logs/policy"
check 'source pins' python3 -B .github/scripts/threatdb_source_pins.py validate .github/threatdb-source-pins.json
for manifest in Cargo.toml fuzz/Cargo.toml tools/qualification/rust/Cargo.toml; do
  check "advisories and licences, $manifest" cargo-deny --manifest-path "$manifest" check
done
check 'lint' cargo clippy --workspace --all-targets --locked -- -D warnings
check 'decision contracts' cargo test --locked -p tirith-core \
  --test golden_fixtures --test c00_contracts --test policy_integration --test c19_cross_cutting
if ((full)); then
  check 'every workspace test' cargo test --workspace --locked --no-fail-fast
  check 'live shell sessions' cargo test --locked -p tirith --test shell_conformance -- --ignored live_sessions
fi

if ((${#failed[@]} + ${#missing[@]} == 0)); then
  echo 'All checks passed.'
  exit 0
fi
((${#failed[@]})) && { echo 'Failed:'; printf '  %s\n' "${failed[@]}"; }
((${#missing[@]})) && { echo 'Not run:'; printf '  %s\n' "${missing[@]}"; }
exit 1
