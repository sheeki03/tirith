#!/usr/bin/env bash

set -euo pipefail

SCRIPT_DIR=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd -P)
CHECK_SCRIPT="$SCRIPT_DIR/check-threatdb-manifest-transition.py"
TEST_ROOT=$(mktemp -d "${TMPDIR:-/tmp}/tirith-threatdb-manifest-test.XXXXXX")
trap 'rm -rf -- "$TEST_ROOT"' EXIT

SIGNATURE="/3t78yjtLW37AZ1lmptI8PXo/yWm/3QzJ9REkgDVLT3PLqGYEbR1yFkP5OpsBcloaP8uzKVLuVKrCpvhF+QZAw=="

cat > "$TEST_ROOT/base.json" <<EOF
{"version":100,"sha256":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","size":1000,"url":"https://github.com/sheeki03/tirith/releases/download/threatdb-latest/tirith-threatdb-100-1.dat","signature":"$SIGNATURE"}
EOF
cat > "$TEST_ROOT/forward.json" <<EOF
{"version":101,"sha256":"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb","size":1001,"url":"https://github.com/sheeki03/tirith/releases/download/threatdb-current/tirith-threatdb-101-1.dat","signature":"$SIGNATURE"}
EOF
cat > "$TEST_ROOT/regression.json" <<EOF
{"version":99,"sha256":"cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc","size":999,"url":"https://github.com/sheeki03/tirith/releases/download/threatdb-latest/tirith-threatdb-99-1.dat","signature":"$SIGNATURE"}
EOF
cat > "$TEST_ROOT/equivocation.json" <<EOF
{"version":100,"sha256":"dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd","size":1000,"url":"https://github.com/sheeki03/tirith/releases/download/threatdb-latest/tirith-threatdb-100-1.dat","signature":"$SIGNATURE"}
EOF
cat > "$TEST_ROOT/duplicate.json" <<EOF
{"version":101,"version":102,"sha256":"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb","size":1001,"url":"https://github.com/sheeki03/tirith/releases/download/threatdb-latest/tirith-threatdb-101-1.dat","signature":"$SIGNATURE"}
EOF
cat > "$TEST_ROOT/foreign-release.json" <<EOF
{"version":101,"sha256":"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb","size":1001,"url":"https://github.com/sheeki03/tirith/releases/download/untrusted/tirith-threatdb-101-1.dat","signature":"$SIGNATURE"}
EOF

python3 "$CHECK_SCRIPT" "$TEST_ROOT/base.json"
python3 "$CHECK_SCRIPT" "$TEST_ROOT/base.json" "$TEST_ROOT/forward.json"

if python3 "$CHECK_SCRIPT" "$TEST_ROOT/base.json" "$TEST_ROOT/regression.json" \
    > "$TEST_ROOT/regression.log" 2>&1; then
  echo "expected a manifest version rollback to fail" >&2
  exit 1
fi
grep -Fq 'manifest version regressed from 100 to 99' "$TEST_ROOT/regression.log"

if python3 "$CHECK_SCRIPT" "$TEST_ROOT/base.json" "$TEST_ROOT/equivocation.json" \
    > "$TEST_ROOT/equivocation.log" 2>&1; then
  echo "expected same-version manifest equivocation to fail" >&2
  exit 1
fi
grep -Fq 'manifest equivocates at version 100' "$TEST_ROOT/equivocation.log"

if python3 "$CHECK_SCRIPT" "$TEST_ROOT/duplicate.json" \
    > "$TEST_ROOT/duplicate.log" 2>&1; then
  echo "expected duplicate manifest keys to fail" >&2
  exit 1
fi
grep -Fq 'duplicate JSON key: version' "$TEST_ROOT/duplicate.log"

if python3 "$CHECK_SCRIPT" "$TEST_ROOT/foreign-release.json" \
    > "$TEST_ROOT/foreign-release.log" 2>&1; then
  echo "expected an untrusted release URL to fail" >&2
  exit 1
fi
grep -Fq 'URL is outside the rolling ThreatDB release' \
  "$TEST_ROOT/foreign-release.log"

# Sealed legacy state is a valid base, not a target for new signed generations.
python3 "$CHECK_SCRIPT" "$TEST_ROOT/base.json" "$TEST_ROOT/base.json"
sed 's/threatdb-current/threatdb-latest/' "$TEST_ROOT/forward.json" > "$TEST_ROOT/sealed.json"
sed 's/"version":101/"version":102/' "$TEST_ROOT/forward.json" > "$TEST_ROOT/reuse.json"
ln -s forward.json "$TEST_ROOT/link.json"
sed 's/"size":1001/"size":true/' "$TEST_ROOT/forward.json" > "$TEST_ROOT/boolean.json"
sed 's/"version":101/"version":9007199254740991/' "$TEST_ROOT/forward.json" > "$TEST_ROOT/unsafe.json"
sed 's@/tirith-threatdb-101-1.dat@/nested/tirith-threatdb-101-1.dat@' \
  "$TEST_ROOT/forward.json" > "$TEST_ROOT/nested.json"

refuse() {
  local message=$1
  shift
  if python3 "$CHECK_SCRIPT" "$@" > "$TEST_ROOT/rejected.log" 2>&1; then
    echo "unexpectedly accepted $*" >&2
    exit 1
  fi
  grep -Fq "$message" "$TEST_ROOT/rejected.log"
}
refuse 'sealed legacy release' "$TEST_ROOT/base.json" "$TEST_ROOT/sealed.json"
refuse 'reuses an immutable asset URL' "$TEST_ROOT/forward.json" "$TEST_ROOT/reuse.json"
refuse 'bounded regular file' "$TEST_ROOT/link.json"
refuse 'invalid database size' "$TEST_ROOT/boolean.json"
refuse 'safe non-negative integer' "$TEST_ROOT/unsafe.json"
refuse 'outside the rolling ThreatDB release' "$TEST_ROOT/nested.json"

# Exercise the actual PR step with committed objects, not just the file-mode CLI.
(
  root="$SCRIPT_DIR/../.."
  step="$TEST_ROOT/transition.sh"
  awk '
    /^        id: threatdb_transition$/ { found = 1; next }
    found && /^        run: \|$/ { body = 1; next }
    body && /^          / { print substr($0, 11); next }
    body && NF { exit }
  ' "$root/.github/workflows/ci.yml" > "$step"
  test -s "$step"

  unset GIT_DIR GIT_WORK_TREE GIT_COMMON_DIR GIT_INDEX_FILE GIT_OBJECT_DIRECTORY GIT_ALTERNATE_OBJECT_DIRECTORIES
  export GIT_CONFIG_NOSYSTEM=1 GIT_CONFIG_GLOBAL=/dev/null GIT_ALLOW_PROTOCOL='' GIT_TEMPLATE_DIR=''
  export GIT_NO_REPLACE_OBJECTS=1 GIT_NO_LAZY_FETCH=1
  export GIT_AUTHOR_NAME=Fixture GIT_COMMITTER_NAME=Fixture
  export GIT_AUTHOR_EMAIL=fixture@example.test GIT_COMMITTER_EMAIL=fixture@example.test
  export GITHUB_EVENT_NAME=pull_request RUNNER_TEMP="$TEST_ROOT" GITHUB_OUTPUT="$TEST_ROOT/output" BASE_SHA GITHUB_SHA
  git init -q --object-format=sha1 "$TEST_ROOT/pr"
  cd "$TEST_ROOT/pr"
  checker=.github/scripts/check-threatdb-manifest-transition.py
  verifier=.github/scripts/verify-threatdb-publication.py
  key=crates/tirith/assets/keys/threatdb-verify.pub
  manifest=threatdb-manifest.json

  # Build private trees without checking out any historical or candidate code.
  entry() { git update-index --add --cacheinfo "$1" "$2" "$3"; }
  commit_fixture() {
    local tree
    tree=$(git write-tree)
    GITHUB_SHA=$(git commit-tree "$tree" -m fixture "$@")
  }
  reject_step() {
    if bash "$step" > "$TEST_ROOT/rejected.log" 2>&1; then
      echo "ordinary PR unexpectedly allowed $1" >&2
      exit 1
    fi
    if ! grep -Fiq "$2" "$TEST_ROOT/rejected.log"; then
      cat "$TEST_ROOT/rejected.log" >&2
      exit 1
    fi
  }
  reject_pointer() {
    commit_fixture -p "$BASE_SHA"
    reject_step "$1" 'Discovery changes require a checked publication transaction'
    git read-tree "$ordinary"
  }

  mkdir -p .github/scripts crates/tirith/assets/keys
  for file in "$checker" "$verifier"; do
    printf 'raise SystemExit("candidate code executed")\n' > "$file"
  done
  : > "$key"
  poison=$(git hash-object -w "$checker")
  empty=$(git hash-object -w "$key")
  invalid=$(git hash-object -w "$TEST_ROOT/base.json")

  exercise_base() {
    local ordinary original changed file
    BASE_SHA=$1
    git read-tree "$BASE_SHA"
    # The PR cannot choose which checker, verifier or key judges its change.
    entry 100755 "$poison" "$checker"
    entry 100644 "$poison" "$verifier"
    entry 100644 "$empty" "$key"
    commit_fixture -p "$BASE_SHA"
    ordinary=$GITHUB_SHA
    bash "$step"

    commit_fixture -p "$ordinary"
    reject_step 'unrelated base' 'first parent'
    original=$(git rev-parse "$BASE_SHA:$manifest")
    changed=$({ git cat-file blob "$original"; printf '\n'; } | git hash-object -w --stdin)
    entry 100644 "$changed" "$manifest"
    reject_pointer 'reformatted signed manifest'
    git update-index --force-remove -- "$manifest"
    reject_pointer 'missing manifest'
    entry 100755 "$original" "$manifest"
    reject_pointer 'executable manifest'
    entry 120000 "$original" "$manifest"
    reject_pointer 'symlink manifest'
    entry 160000 "$BASE_SHA" "$manifest"
    reject_pointer 'gitlink manifest'
    git update-index --force-remove -- "$manifest"
    entry 100644 "$original" "$manifest/file"
    reject_pointer 'directory in place of manifest'
    # U+017F (long s) folds to ASCII s, even under a byte-oriented locale.
    for file in threatdb-index-v2.json threatdb-baseline-v2.json \
        'nested/THREATDB-MANIFEST.JSON.' $'threatdb-manife\xc5\xbft.json' \
        $'extra\nfile\\threatdb-index-v2.json '; do
      entry 100644 "$original" "$file"
      reject_pointer "$file"
    done

    # An unchanged but unauthenticated pointer is not a valid starting point.
    git read-tree "$BASE_SHA"
    entry 100644 "$invalid" "$manifest"
    commit_fixture
    BASE_SHA=$GITHUB_SHA
    entry 100755 "$poison" "$checker"
    commit_fixture -p "$BASE_SHA"
    reject_step 'invalid inherited signature' 'signature'
  }

  # On the upgrade PR depth two includes its actual base. An unrelated later
  # shallow checkout need not have the historical commit; never fetch it.
  prior=${THREATDB_BOOTSTRAP_BASE:-3a1a806ce4f20f824f6dccdb0898b8f8345ad39c}
  [[ "$prior" =~ ^[0-9a-f]{40}$ ]]
  if git -C "$root" cat-file -e "$prior^{commit}" 2>/dev/null; then
    git -C "$root" rev-parse --path-format=absolute --git-path objects > .git/objects/info/alternates
    git read-tree "$prior"
    entry 100755 "$(git hash-object -w "$CHECK_SCRIPT")" "$checker"
    entry 100644 "$(git hash-object -w "$SCRIPT_DIR/verify-threatdb-publication.py")" "$verifier"
    commit_fixture -p "$prior"
    BASE_SHA=$prior
    bash "$step"
    exercise_base "$prior"
  elif [[ -n "${THREATDB_BOOTSTRAP_BASE:-}" || $(git -C "$root" rev-parse --is-shallow-repository) != true ]]; then
    echo "required ThreatDB prior base unavailable: $prior" >&2
    exit 1
  else
    echo 'Historical ThreatDB bootstrap base not present in this unrelated shallow checkout.'
  fi

  git read-tree --empty
  entry 100755 "$(git hash-object -w "$CHECK_SCRIPT")" "$checker"
  entry 100644 "$(git hash-object -w "$SCRIPT_DIR/verify-threatdb-publication.py")" "$verifier"
  entry 100644 "$(git hash-object -w "$root/$key")" "$key"
  entry 100644 "$(git hash-object -w "$root/$manifest")" "$manifest"
  commit_fixture
  current=$GITHUB_SHA
  exercise_base "$current"

  # Retention of a sealed signed generation is allowed only as-is. Use the
  # inert transaction-test seed, never a publishing key or a real release.
  printf '\x30\x2e\x02\x01\x00\x30\x05\x06\x03\x2b\x65\x70\x04\x22\x04\x20' > "$TEST_ROOT/fixture.der"
  printf '%%%.0s' {1..32} >> "$TEST_ROOT/fixture.der"
  openssl pkey -inform DER -in "$TEST_ROOT/fixture.der" -pubout -outform DER | tail -c 32 > "$TEST_ROOT/fixture.pub"
  jq -cSj 'del(.signature)' "$TEST_ROOT/base.json" > "$TEST_ROOT/payload"
  signature=$(openssl pkeyutl -sign -keyform DER -inkey "$TEST_ROOT/fixture.der" \
    -rawin -in "$TEST_ROOT/payload" | openssl base64 -A)
  jq --arg signature "$signature" '.signature = $signature' "$TEST_ROOT/base.json" > "$TEST_ROOT/signed.json"
  git read-tree "$current"
  entry 100644 "$(git hash-object -w "$TEST_ROOT/fixture.pub")" "$key"
  entry 100644 "$(git hash-object -w "$TEST_ROOT/signed.json")" "$manifest"
  commit_fixture
  exercise_base "$GITHUB_SHA"
)

echo "threatdb manifest transition regression passed"
