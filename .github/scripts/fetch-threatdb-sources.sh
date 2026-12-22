#!/usr/bin/env bash

# Fetch every required threat-database source as one fail-closed transaction.
# Jobs write only below a private staging directory. The complete source set is
# exposed to the compiler with one same-filesystem rename after every PID has
# been waited successfully and every expected output has been validated.

set -euo pipefail

SCRIPT_DIR=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd -P)
REPO_ROOT=$(cd -- "$SCRIPT_DIR/../.." && pwd -P)
SOURCE_PINS_FILE=${THREATDB_SOURCE_PINS_FILE:-$REPO_ROOT/.github/threatdb-source-pins.json}

# Only the watcher invokes this private handoff. The no-argument publisher
# never consults a cache, even if the environment or output contains one.
# Each argument is a digest from a passed trial or "-" for a fresh checkout.
OSSF_EXPECTED=-
DD_EXPECTED=-
TYPO_EXPECTED=-
WATCHER_STEP=
if (( $# )); then
  if (( $# != 4 )) || [ "$1" != --watcher ] ||
     [ ! "${THREATDB_FETCH_OUTPUT_DIR:-}" -ef . ] ||
     [ ! -d .verified ] || [ -L .verified ]; then
    echo "::error::invalid watcher handoff" >&2
    exit 1
  fi
  WATCHER_STEP="$PWD/.fetch-step"
  OSSF_EXPECTED=$2
  DD_EXPECTED=$3
  TYPO_EXPECTED=$4
fi

# A private checkpoint, never a child log. In particular, the outer deadline
# can expire before bash has a chance to handle a command's exit code.
fetch_step() {
  if [ -n "$WATCHER_STEP" ]; then
    printf '%s %s\n' "$1" "$2" > "$WATCHER_STEP"
  fi
}
fetch_step transaction manifest

# Capture the producer's status, not just read's status on a process substitution.
if ! manifest=$(python3 "$SCRIPT_DIR/threatdb_source_pins.py" resolve "$SOURCE_PINS_FILE"); then
  echo "::error::cannot resolve the canonical ThreatDB source-pin manifest" >&2
  exit 1
fi
IFS=$'\t' read -r \
  MANIFEST_OSSF_REF MANIFEST_OSSF_COMMIT_TIMESTAMP MANIFEST_OSSF_SELECTED_AT \
  MANIFEST_DD_REF MANIFEST_DD_COMMIT_TIMESTAMP MANIFEST_DD_SELECTED_AT \
  MANIFEST_TYPOSQUAT_REF MANIFEST_TYPOSQUAT_COMMIT_TIMESTAMP MANIFEST_TYPOSQUAT_SELECTED_AT \
  <<< "$manifest"

fetch_step transaction configuration
OUTPUT_ROOT=${THREATDB_FETCH_OUTPUT_DIR:-/tmp}
FINAL_DIR="$OUTPUT_ROOT/tirith-threatdb-sources"

# Reviewed immutable upstream revisions have one canonical manifest. Explicit
# overrides remain available for pre-review shadow builds, but production uses
# the manifest and verifies every checkout before it becomes compiler-visible.
OSSF_MP_REF=${THREATDB_OSSF_MP_REF:-$MANIFEST_OSSF_REF}
DD_MP_REF=${THREATDB_DD_MP_REF:-$MANIFEST_DD_REF}
TYPOSQUAT_REF=${THREATDB_TYPOSQUAT_REF:-$MANIFEST_TYPOSQUAT_REF}
OSSF_PIN_SELECTED_AT=${THREATDB_OSSF_PIN_SELECTED_AT:-}
DD_PIN_SELECTED_AT=${THREATDB_DD_PIN_SELECTED_AT:-}
TYPOSQUAT_PIN_SELECTED_AT=${THREATDB_TYPOSQUAT_PIN_SELECTED_AT:-}
if [ "$OSSF_MP_REF" = "$MANIFEST_OSSF_REF" ]; then
  OSSF_PIN_SELECTED_AT=$MANIFEST_OSSF_SELECTED_AT
fi
if [ "$DD_MP_REF" = "$MANIFEST_DD_REF" ]; then
  DD_PIN_SELECTED_AT=$MANIFEST_DD_SELECTED_AT
fi
if [ "$TYPOSQUAT_REF" = "$MANIFEST_TYPOSQUAT_REF" ]; then
  TYPOSQUAT_PIN_SELECTED_AT=$MANIFEST_TYPOSQUAT_SELECTED_AT
fi
if [ -z "$OSSF_PIN_SELECTED_AT" ] ||
   [ -z "$DD_PIN_SELECTED_AT" ] ||
   [ -z "$TYPOSQUAT_PIN_SELECTED_AT" ]; then
  echo "::error::source-ref overrides require matching THREATDB_*_PIN_SELECTED_AT provenance" >&2
  exit 1
fi
COMPILER_BIN=${THREATDB_COMPILER_BIN:-./target/release/tirith-threatdb-compile}
WEB3_ANCHOR_FILE=${THREATDB_WEB3_ANCHOR_FILE:-$REPO_ROOT/crates/tirith/assets/data/web3_package_anchors.csv}

# Transfer limits for the mutable feed downloads (repo-0241): bounded connect
# and total transfer times, and a hard response-size cap so a hostile or broken
# upstream cannot exhaust the runner or suppress the daily update.
CURL_CONNECT_TIMEOUT_SECONDS=15
CURL_MAX_TIME_SECONDS=120
FEODO_MAX_BYTES=$((16 * 1024 * 1024))
CISA_KEV_MAX_BYTES=$((64 * 1024 * 1024))
# Keep bounded headroom above the reviewed OpenSSF snapshot while still
# rejecting an unexpectedly large tree. Candidate pin changes exercise these
# limits before review and publication.
OSSF_MAX_FILES=400000
OSSF_MAX_BYTES=$((1024 * 1024 * 1024))
DATADOG_MANIFEST_MAX_BYTES=$((64 * 1024 * 1024))
TYPOSQUAT_MAX_BYTES=$((4 * 1024 * 1024))

mkdir -p -- "$OUTPUT_ROOT"
if [ -e "$FINAL_DIR" ]; then
  echo "::error::threatdb source destination already exists: $FINAL_DIR" >&2
  exit 1
fi

pids=()
labels=()
sources=()
borrowed=()

cleanup() {
  local pid directory
  # `${array[@]}` is an error for an empty array under Bash 3.2 + `set -u`;
  # the `${array+...}` guard keeps the cleanup portable to macOS as well as CI.
  for pid in ${pids+"${pids[@]}"}; do
    if kill -0 "$pid" 2>/dev/null; then
      kill "$pid" 2>/dev/null || true
    fi
  done
  for pid in ${pids+"${pids[@]}"}; do
    wait "$pid" 2>/dev/null || true
  done
  # A failed sibling must not destroy a previously qualified control. Return
  # only the exact directories lent by this invocation, never a fresh clone.
  for directory in ${borrowed+"${borrowed[@]}"}; do
    if [ -d "$STAGED_SOURCES/$directory" ]; then
      mv -- "$STAGED_SOURCES/$directory" "$PWD/.verified/$directory" || true
    fi
  done
  rm -rf -- "$STAGING_DIR"
}

STAGING_DIR=$(mktemp -d "$OUTPUT_ROOT/.tirith-threatdb-fetch.XXXXXX")
trap cleanup EXIT
STAGED_SOURCES="$STAGING_DIR/sources"
mkdir -p -- "$STAGED_SOURCES"
# Provenance is part of the same atomic directory rename as every compiler
# input. No source tree can become visible without its exact revisions/hashes.
PINS_FILE="$STAGED_SOURCES/source-provenance.json"

# The reviewed OpenSSF tree contains roughly 200k sparse-materialized advisory
# files. Keep each network/materialization step bounded, but allow enough time
# for that tree on a standard Linux runner; the 600s transaction deadline below
# remains the stricter end-to-end ceiling.
FETCH_TIMEOUT_SECONDS=${THREATDB_FETCH_TIMEOUT_SECONDS:-300}
case "$FETCH_TIMEOUT_SECONDS" in
  ''|*[!0-9]*|0*)
    echo "::error::THREATDB_FETCH_TIMEOUT_SECONDS must be a positive integer" >&2
    exit 1
    ;;
esac
TRANSACTION_TIMEOUT_SECONDS=${THREATDB_TRANSACTION_TIMEOUT_SECONDS:-600}
case "$TRANSACTION_TIMEOUT_SECONDS" in
  ''|*[!0-9]*|0*)
    echo "::error::THREATDB_TRANSACTION_TIMEOUT_SECONDS must be a positive integer" >&2
    exit 1
    ;;
esac
# The bounded registry snapshot is the last networked step and, unlike one git
# or curl fetch, it is a sequence of up to 1,000 metadata requests: the
# reviewed 156-package pinned set measured 148 s end to end on a residential
# link. Give that step its own ceiling inside the transaction deadline instead
# of the per-fetch bound, so one slow registry day cannot fail publication by
# itself. The transaction deadline still fail-closes it.
REGISTRY_TIMEOUT_SECONDS=${THREATDB_REGISTRY_TIMEOUT_SECONDS:-420}
case "$REGISTRY_TIMEOUT_SECONDS" in
  ''|*[!0-9]*|0*)
    echo "::error::THREATDB_REGISTRY_TIMEOUT_SECONDS must be a positive integer" >&2
    exit 1
    ;;
esac
THREATDB_TRANSACTION_DEADLINE_EPOCH=$(($(date +%s) + TRANSACTION_TIMEOUT_SECONDS))

TIMEOUT_BIN=${THREATDB_FETCH_TIMEOUT_BIN:-}
if [ -z "$TIMEOUT_BIN" ]; then
  TIMEOUT_BIN=$(command -v gtimeout 2>/dev/null || command -v timeout 2>/dev/null || true)
fi
if [ -z "$TIMEOUT_BIN" ] || [ ! -x "$TIMEOUT_BIN" ]; then
  echo "::error::GNU timeout is required for bounded threatdb source fetches" >&2
  exit 1
fi

# Background INSIDE the function: `run_fetch ... &` would record this shell's
# subshell PID, so cleanup would kill the subshell and orphan `timeout` and its
# fetch child, which then keeps writing into a staging tree cleanup just removed.
# `$!` set here is visible to the caller.
remaining_timeout_seconds() {
  local ceiling=${1:-$FETCH_TIMEOUT_SECONDS}
  local remaining
  remaining=$((THREATDB_TRANSACTION_DEADLINE_EPOCH - $(date +%s)))
  if (( remaining <= 0 )); then
    echo "::error::threatdb source transaction exceeded ${TRANSACTION_TIMEOUT_SECONDS}s deadline" >&2
    return 124
  fi
  if (( remaining < ceiling )); then
    printf '%s\n' "$remaining"
  else
    printf '%s\n' "$ceiling"
  fi
}

run_bounded() {
  local timeout_seconds
  timeout_seconds=$(remaining_timeout_seconds) || return $?
  "$TIMEOUT_BIN" --signal=TERM --kill-after=10s "${timeout_seconds}s" "$@"
}

run_bounded_registry() {
  local timeout_seconds
  timeout_seconds=$(remaining_timeout_seconds "$REGISTRY_TIMEOUT_SECONDS") || return $?
  "$TIMEOUT_BIN" --signal=TERM --kill-after=10s "${timeout_seconds}s" "$@"
}

run_fetch() {
  local timeout_seconds
  timeout_seconds=$(remaining_timeout_seconds) || return $?
  "$TIMEOUT_BIN" --signal=TERM --kill-after=10s "${timeout_seconds}s" "$@" &
}

run_feed() {
  local output="$STAGED_SOURCES/$1" max_bytes=$2 url=$3
  local args=(-sSfL --retry 2 --retry-connrefused --retry-max-time 240
              --connect-timeout "$CURL_CONNECT_TIMEOUT_SECONDS"
              --max-time "$CURL_MAX_TIME_SECONDS" --max-filesize "$max_bytes"
              "$url" -o "$output")
  if [ -z "$WATCHER_STEP" ]; then
    run_fetch curl "${args[@]}"
    return
  fi
  # The parent may still be waiting for a clone when this download ends.
  # Keep both the transfer and its private evidence inside the same timeout.
  run_fetch /bin/bash -ec '
    output=$1
    shift
    curl "$@"
    completed=$(date -u +%Y-%m-%dT%H:%M:%SZ)
    digest=$(sha256sum < "$output")
    printf "%s %s\n" "${digest%% *}" "$completed" > "$output.download"
  ' watcher "$output" "${args[@]}"
}

git_commit_timestamp() {
  local checkout=$1
  local timestamp
  timestamp=$(run_bounded git -C "$checkout" show -s --format=%cI HEAD) || return $?
  python3 -c '
import datetime
import sys

value = sys.argv[1]
parsed = datetime.datetime.fromisoformat(value.replace("Z", "+00:00"))
if parsed.tzinfo is None:
    raise SystemExit("git commit timestamp is not timezone-aware")
print(parsed.astimezone(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"))
' "$timestamp"
}

run_source_git_step() {
  local label=$1
  local step=$2
  local status
  shift 2
  if run_bounded "$@"; then
    return 0
  else
    status=$?
    echo "::error::${label}: ${step} failed or timed out (exit ${status})" >&2
    return "$status"
  fi
}

materialize_git_source() {
  local label=$1
  local repo=$2
  local ref=$3
  if [ "$4" != - ]; then
    return 0
  fi
  shift 4

  # A blobless partial clone may contact the promisor remote during checkout or
  # sparse expansion. Keep every such operation inside both the per-source cap
  # and the single transaction deadline; nothing here writes outside staging.
  fetch_step "${repo##*/}" revision_fetch
  run_source_git_step "$label" "reviewed revision fetch" \
    git -C "$repo" fetch --depth 1 origin "$ref"
  fetch_step "${repo##*/}" checkout
  run_source_git_step "$label" "reviewed revision checkout" \
    git -C "$repo" checkout --detach "$ref"
  fetch_step "${repo##*/}" sparse
  run_source_git_step "$label" "sparse materialization" \
    git -C "$repo" sparse-checkout set --no-cone "$@"
}

content_sha256() {
  local root=$1
  shift
  (
    cd -- "$root"
    # Hash every regular file in bytewise path order without spawning two
    # processes per file. OpenSSF now contains hundreds of thousands of
    # records, so the former `sha256sum | cut` loop spent minutes creating
    # nearly half a million subprocesses. `lstat` retains `find -type f`
    # semantics: symlinks are not followed or included.
    run_bounded python3 "$SCRIPT_DIR/hash-threatdb-tree.py" "$@"
  )
}

prepare_git_source() {
  local directory=$1 expected=$2 label=$3 url=$4
  if [ "$expected" != - ]; then
    fetch_step "$directory" reuse
    local checkout="$PWD/.verified/$directory"
    if [[ ! "$expected" =~ ^[0-9a-f]{64}$ ]] ||
       [ -L "$checkout" ] || [ -L "$checkout/.git" ] || [ ! -d "$checkout/.git" ]; then
      echo "::error::invalid verified checkout handoff" >&2
      exit 1
    fi
    mv -- "$checkout" "$STAGED_SOURCES/$directory"
    borrowed+=("$directory")
    return 0
  fi
  fetch_step "$directory" clone
  run_fetch git clone --depth 1 --filter=blob:none --sparse --no-checkout \
    "$url" "$STAGED_SOURCES/$directory"
  pids+=("$!")
  labels+=("$label")
  sources+=("$directory")
}

prepare_git_source ossf-mp "$OSSF_EXPECTED" "OpenSSF malicious-packages" \
  https://github.com/ossf/malicious-packages.git
prepare_git_source dd-mp "$DD_EXPECTED" "DataDog malicious-software-packages-dataset" \
  https://github.com/DataDog/malicious-software-packages-dataset.git
prepare_git_source typosquats "$TYPO_EXPECTED" "ecosyste.ms typosquatting-dataset" \
  https://github.com/ecosyste-ms/typosquatting-dataset.git
fetch_step feodo download

run_feed feodo.txt "$FEODO_MAX_BYTES" \
  https://feodotracker.abuse.ch/downloads/ipblocklist.txt
pids+=("$!")
labels+=("Feodo Tracker")
sources+=("feodo")
fetch_step cisa-kev download

run_feed cisa-kev.json "$CISA_KEV_MAX_BYTES" \
  https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json
pids+=("$!")
labels+=("CISA KEV")
sources+=("cisa-kev")

failed=0
for index in "${!pids[@]}"; do
  if (( failed == 0 )); then
    case "${sources[$index]}" in
      feodo|cisa-kev) fetch_step "${sources[$index]}" download ;;
      *) fetch_step "${sources[$index]}" clone ;;
    esac
  fi
  wait "${pids[$index]}" || {
    status=$?
    echo "::error::failed to fetch ${labels[$index]} (exit $status)" >&2
    if (( failed == 0 )); then
      failed=$status
    fi
  }
done
pids=()
if (( failed != 0 )); then
  exit "$failed"
fi

fetch_step anchors required
if [ ! -s "$WEB3_ANCHOR_FILE" ]; then
  echo "::error::required Web3 anchor input is missing or empty: $WEB3_ANCHOR_FILE" >&2
  exit 1
fi

for directory in ossf-mp dd-mp typosquats; do
  fetch_step "$directory" required
  if [ ! -d "$STAGED_SOURCES/$directory/.git" ]; then
    echo "::error::required threatdb checkout is incomplete: $directory" >&2
    exit 1
  fi
done

# A successful transfer can still leave an empty response.
require_feed() {
  fetch_step "$1" required
  if [ ! -s "$STAGED_SOURCES/$2" ]; then
    echo "::error::required $3 feed is missing or empty: $2" >&2
    exit 1
  fi
}
require_feed feodo feodo.txt "Feodo Tracker"
require_feed cisa-kev cisa-kev.json "CISA KEV"
printf 'Fetched %s\n' "${labels[@]}"

# Fetch and detach at each reviewed object, then materialize only its reviewed
# compiler inputs and attribution files. Checkout and sparse expansion can both
# lazy-fetch blobs, so the helper bounds and labels every network-capable step.
materialize_git_source \
  "OpenSSF malicious-packages" \
  "$STAGED_SOURCES/ossf-mp" "$OSSF_MP_REF" "$OSSF_EXPECTED" \
  /osv/ /LICENSE /README.md
materialize_git_source \
  "DataDog malicious-software-packages-dataset" \
  "$STAGED_SOURCES/dd-mp" "$DD_MP_REF" "$DD_EXPECTED" \
  /samples/npm/manifest.json /samples/pypi/manifest.json /LICENSE /README.md
materialize_git_source \
  "ecosyste.ms typosquatting-dataset" \
  "$STAGED_SOURCES/typosquats" "$TYPOSQUAT_REF" "$TYPO_EXPECTED" \
  /typosquats.csv /LICENSE /README.md

# Record the exact upstream revisions that were fetched. A shallow clone's HEAD
# is the resolved commit for the pinned ref above; feeds have no revision, so
# their sha256 is recorded instead.
checkout_revision() {
  local directory=$1 ref=$2 manifest_ref=$3 manifest_time=$4
  fetch_step "$directory" head
  resolved=$(run_bounded git -C "$STAGED_SOURCES/$directory" rev-parse HEAD)
  fetch_step "$directory" identity
  if [[ ! "$resolved" =~ ^[0-9a-f]{40}$ ]] || [ "$resolved" != "$ref" ]; then
    echo "::error::$directory HEAD does not match reviewed revision" >&2
    exit 1
  fi
  fetch_step "$directory" timestamp
  resolved_time=$(git_commit_timestamp "$STAGED_SOURCES/$directory")
  fetch_step "$directory" identity
  if [ "$ref" = "$manifest_ref" ] && [ "$resolved_time" != "$manifest_time" ]; then
    echo "::error::$directory commit timestamp disagrees with the canonical pin manifest" >&2
    exit 1
  fi
}
checkout_revision ossf-mp "$OSSF_MP_REF" "$MANIFEST_OSSF_REF" "$MANIFEST_OSSF_COMMIT_TIMESTAMP"
OSSF_MP_SHA=$resolved
OSSF_COMMIT_TIMESTAMP=$resolved_time
checkout_revision dd-mp "$DD_MP_REF" "$MANIFEST_DD_REF" "$MANIFEST_DD_COMMIT_TIMESTAMP"
DD_MP_SHA=$resolved
DD_COMMIT_TIMESTAMP=$resolved_time
checkout_revision typosquats "$TYPOSQUAT_REF" "$MANIFEST_TYPOSQUAT_REF" "$MANIFEST_TYPOSQUAT_COMMIT_TIMESTAMP"
TYPOSQUAT_SHA=$resolved
TYPOSQUAT_COMMIT_TIMESTAMP=$resolved_time

for required in \
  "$STAGED_SOURCES/ossf-mp/LICENSE" \
  "$STAGED_SOURCES/dd-mp/LICENSE" \
  "$STAGED_SOURCES/dd-mp/samples/npm/manifest.json" \
  "$STAGED_SOURCES/dd-mp/samples/pypi/manifest.json" \
  "$STAGED_SOURCES/typosquats/LICENSE" \
  "$STAGED_SOURCES/typosquats/typosquats.csv"
do
  relative=${required#"$STAGED_SOURCES/"}
  fetch_step "${relative%%/*}" required
  if [ -L "$required" ] || [ ! -f "$required" ] || [ ! -s "$required" ]; then
    echo "::error::required sparse source artifact is missing or empty: $required" >&2
    exit 1
  fi
done

# Count the same regular files as the compiler. Reject symlinks before
# registry projection, including in the quarantined part of the hashed tree.
# Use a command substitution so timeout/validation failures propagate on
# Bash 3.2 too. Do not build multiple lists of the entire OpenSSF corpus.
fetch_step ossf-mp limits
source_counts=$(run_bounded python3 -I - "$STAGED_SOURCES" "$OSSF_MAX_FILES" "$OSSF_MAX_BYTES" \
  "$DATADOG_MANIFEST_MAX_BYTES" "$TYPOSQUAT_MAX_BYTES" "$WATCHER_STEP" <<'PY'
import csv
import os
from pathlib import Path
import stat
import sys

root = Path(sys.argv[1])
max_files, max_bytes, max_dd, max_typo = map(int, sys.argv[2:6])


def checkpoint(source, step):
    if sys.argv[6]:
        Path(sys.argv[6]).write_text(f"{source} {step}\n", encoding="ascii")


osv = root / "ossf-mp/osv"
samples = root / "dd-mp/samples"
if not stat.S_ISDIR(osv.lstat().st_mode):
    raise SystemExit("required sparse source directory is invalid")

files = size = active = 0
pending = [osv]
while pending:
    directory = pending.pop()
    is_active = directory.is_relative_to(osv / "malicious")
    with os.scandir(directory) as entries:
        for entry in entries:
            if entry.is_dir(follow_symlinks=False):
                pending.append(Path(entry.path))
                continue
            if not entry.is_file(follow_symlinks=False):
                checkpoint("ossf-mp", "non_regular")
                raise SystemExit("OpenSSF source contains a non-regular file")
            files += 1
            size += entry.stat(follow_symlinks=False).st_size
            if files > max_files or size > max_bytes:
                checkpoint("ossf-mp", "file_cap" if files > max_files else "byte_cap")
                raise SystemExit("OpenSSF sparse snapshot exceeds file/byte caps")
            if is_active and entry.name.startswith("MAL-") and entry.name.endswith(".json"):
                active += 1
# Raise the limits after a review, before they block a new revision.
if files > max_files * 0.85 or size > max_bytes * 0.85:
    print(f"::warning::OpenSSF snapshot uses {files} of {max_files} files and {size} of {max_bytes} bytes",
          file=sys.stderr)
if active < 100:
    checkpoint("ossf-mp", "active_records")
    raise SystemExit(f"OpenSSF active sparse snapshot has only {active} MAL records")

checkpoint("dd-mp", "limits")
for path in (samples, samples / "npm", samples / "pypi"):
    if not stat.S_ISDIR(path.lstat().st_mode):
        raise SystemExit("required sparse source directory is invalid")
dd_size = sum((samples / name / "manifest.json").stat().st_size for name in ("npm", "pypi"))
if dd_size > max_dd:
    checkpoint("dd-mp", "byte_cap")
    raise SystemExit("Datadog manifests exceed byte cap")
checkpoint("typosquats", "limits")
typo = root / "typosquats/typosquats.csv"
typo_size = typo.stat().st_size
if typo_size > max_typo:
    checkpoint("typosquats", "byte_cap")
    raise SystemExit("typosquat snapshot exceeds byte cap")
checkpoint("typosquats", "csv_records")
# CSV records may contain embedded newlines or lack a final line terminator.
csv.field_size_limit(max_typo)
with typo.open(encoding="utf-8", newline="") as stream:
    rows = sum(1 for row in csv.reader(stream) if row) - 1
if rows < 100:
    raise SystemExit(f"typosquat snapshot has only {rows} data rows")
print(files, size, dd_size, rows, typo_size)
PY
)
read -r OSSF_FILE_COUNT OSSF_FILE_BYTES DD_FILE_BYTES TYPOSQUAT_COUNT TYPOSQUAT_BYTES <<< "$source_counts"

# Recompute, never replay a previous provenance record. Check a loan against
# the in-memory digest of its qualified trial *before* registry projection.
source_digest() {
  local directory=$1 expected=$2 actual
  shift 2
  fetch_step "$directory" hash
  actual=$(content_sha256 "$STAGED_SOURCES/$directory" "$@") || return $?
  if [ "$expected" != - ] && [ "$actual" != "$expected" ]; then
    fetch_step "$directory" reuse
    echo "::error::verified checkout content changed: $directory" >&2
    return 1
  fi
  printf '%s\n' "$actual"
}
OSSF_CONTENT_SHA=$(source_digest ossf-mp "$OSSF_EXPECTED" osv)
DD_CONTENT_SHA=$(source_digest dd-mp "$DD_EXPECTED" samples/npm/manifest.json samples/pypi/manifest.json)
TYPOSQUAT_CONTENT_SHA=$(source_digest typosquats "$TYPO_EXPECTED" typosquats.csv)

# The compiler owns OSV shape classification. It requests registry versions only
# for unique bounded claims and writes one atomic capped snapshot; direct
# introduced:0-without-close claims never trigger a request. This step runs
# under the registry ceiling (see REGISTRY_TIMEOUT_SECONDS), not the per-fetch
# bound.
fetch_step registry snapshot
run_bounded_registry "$COMPILER_BIN" fetch-registry-snapshots \
  --ossf "$STAGED_SOURCES/ossf-mp" \
  --ossf-commit "$OSSF_MP_SHA" \
  --output "$STAGED_SOURCES/registry-versions.json"
fetch_step registry validate
test -s "$STAGED_SOURCES/registry-versions.json"
registry_counts=$(run_bounded python3 -I - "$STAGED_SOURCES/registry-versions.json" "$OSSF_MP_SHA" <<'PY'
import json
import pathlib
import stat
import sys

path = pathlib.Path(sys.argv[1])
info = path.lstat()
if not stat.S_ISREG(info.st_mode) or info.st_size > 128 * 1024 * 1024:
    raise SystemExit("invalid or oversized registry snapshot")
document = json.loads(path.read_bytes())
assert document.get("schema_version") == 2
assert document.get("ossf_commit") == sys.argv[2]
packages = document.get("packages")
assert isinstance(packages, list) and len(packages) <= 2000
# The recorded media type is what the registry served (Content-Type essence).
# npm serves the abbreviated form for 200s but may ignore Accept and serve the
# full document or label valid JSON metadata application/octet-stream. The
# compiler validates the body and package identity before emitting an entry.
# A 404 and everything from PyPI is plain application/json.
allowed_media_types = {
    ("npm", 200): {"application/vnd.npm.install-v1+json", "application/json", "application/octet-stream"},
    ("npm", 404): {"application/json"},
    ("pypi", 200): {"application/json"},
    ("pypi", 404): {"application/json"},
}
for package in packages:
    assert package.get("ecosystem") in {"npm", "pypi"}
    assert isinstance(package.get("name"), str) and package["name"]
    assert isinstance(package.get("source_url"), str) and package["source_url"].startswith("https://")
    assert package.get("media_type") in allowed_media_types.get((package["ecosystem"], package.get("http_status")), set())
    assert isinstance(package.get("response_sha256"), str) and len(package["response_sha256"]) == 64
    assert package["response_sha256"] != "0" * 64
    assert isinstance(package.get("response_bytes"), int) and 0 <= package["response_bytes"] <= 16 * 1024 * 1024
    versions = package.get("versions")
    assert isinstance(versions, list) and len(versions) <= 20000
    resolution = package.get("resolution")
    status = package.get("http_status")
    if resolution == "registry_versions":
        assert status == 200 and package["response_bytes"] > 0 and versions
    elif resolution == "package_unpublished":
        assert package["ecosystem"] == "npm"
        assert status == 200 and package["response_bytes"] > 0 and not versions
    else:
        assert resolution == "package_not_found"
        assert status == 404 and package["response_bytes"] > 0 and not versions
assert sum(package["response_bytes"] for package in packages) <= 128 * 1024 * 1024
print(info.st_size, len(packages), document["retrieved_at"])
PY
)
read -r REGISTRY_SNAPSHOT_BYTES REGISTRY_SNAPSHOT_PACKAGES REGISTRY_SNAPSHOT_RETRIEVED_AT <<< "$registry_counts"

if [ -n "$WATCHER_STEP" ]; then
  fetch_step feodo hash
  read -r FEODO_SHA _ < "$STAGED_SOURCES/feodo.txt.download"
  fetch_step cisa-kev hash
  read -r CISA_KEV_SHA _ < "$STAGED_SOURCES/cisa-kev.json.download"
else
  FEODO_SHA=$(sha256sum "$STAGED_SOURCES/feodo.txt" | cut -d' ' -f1)
  CISA_KEV_SHA=$(sha256sum "$STAGED_SOURCES/cisa-kev.json" | cut -d' ' -f1)
fi
fetch_step registry hash
REGISTRY_SNAPSHOT_SHA=$(sha256sum "$STAGED_SOURCES/registry-versions.json" | cut -d' ' -f1)
fetch_step compiler version
RETRIEVED_AT=$(date -u +%Y-%m-%dT%H:%M:%SZ)
COMPILER_VERSION=$(run_bounded "$COMPILER_BIN" --version | awk '{print $NF}')
case "$COMPILER_VERSION" in
  ''|*[!0-9A-Za-z.+-]*)
    echo "::error::invalid compiler version metadata: $COMPILER_VERSION" >&2
    exit 1
    ;;
esac
fetch_step anchors hash
ANCHOR_ROOT=$(dirname -- "$WEB3_ANCHOR_FILE")
ANCHOR_NAME=$(basename -- "$WEB3_ANCHOR_FILE")
ANCHOR_CONTENT_SHA=$(content_sha256 "$ANCHOR_ROOT" "$ANCHOR_NAME")
ANCHOR_BYTES=$(wc -c < "$WEB3_ANCHOR_FILE")
FEODO_BYTES=$(wc -c < "$STAGED_SOURCES/feodo.txt")
CISA_KEV_BYTES=$(wc -c < "$STAGED_SOURCES/cisa-kev.json")
fetch_step transaction provenance
jq -cS -n \
  --arg retrieved_at "$RETRIEVED_AT" \
  --arg compiler_version "$COMPILER_VERSION" \
  --arg ossf_ref "$OSSF_MP_REF" --arg ossf_commit "$OSSF_MP_SHA" \
  --arg ossf_commit_timestamp "$OSSF_COMMIT_TIMESTAMP" \
  --arg ossf_pin_selected_at "$OSSF_PIN_SELECTED_AT" \
  --arg ossf_content_sha "$OSSF_CONTENT_SHA" \
  --argjson ossf_files "$OSSF_FILE_COUNT" --argjson ossf_bytes "$OSSF_FILE_BYTES" \
  --arg dd_ref "$DD_MP_REF" --arg dd_commit "$DD_MP_SHA" --argjson dd_bytes "$DD_FILE_BYTES" \
  --arg dd_commit_timestamp "$DD_COMMIT_TIMESTAMP" \
  --arg dd_pin_selected_at "$DD_PIN_SELECTED_AT" \
  --arg dd_content_sha "$DD_CONTENT_SHA" \
  --arg typo_ref "$TYPOSQUAT_REF" --arg typo_commit "$TYPOSQUAT_SHA" \
  --arg typo_commit_timestamp "$TYPOSQUAT_COMMIT_TIMESTAMP" \
  --arg typo_pin_selected_at "$TYPOSQUAT_PIN_SELECTED_AT" \
  --arg typo_content_sha "$TYPOSQUAT_CONTENT_SHA" \
  --argjson typo_rows "$TYPOSQUAT_COUNT" --argjson typo_bytes "$TYPOSQUAT_BYTES" \
  --arg registry_retrieved_at "$REGISTRY_SNAPSHOT_RETRIEVED_AT" \
  --arg registry_sha "$REGISTRY_SNAPSHOT_SHA" \
  --argjson registry_packages "$REGISTRY_SNAPSHOT_PACKAGES" \
  --argjson registry_bytes "$REGISTRY_SNAPSHOT_BYTES" \
  --arg feodo_sha "$FEODO_SHA" --argjson feodo_bytes "$FEODO_BYTES" \
  --arg cisa_sha "$CISA_KEV_SHA" --argjson cisa_bytes "$CISA_KEV_BYTES" \
  --arg anchor_content_sha "$ANCHOR_CONTENT_SHA" --argjson anchor_bytes "$ANCHOR_BYTES" \
  '{
    schema_version: 2,
    retrieved_at: $retrieved_at,
    compiler_version: $compiler_version,
    ossf_malicious_packages: ({
      source_url: "https://github.com/ossf/malicious-packages.git",
      ref: $ossf_ref, commit: $ossf_commit, spdx: "Apache-2.0 AND CC-BY-4.0",
      files: $ossf_files, bytes: $ossf_bytes, content_sha256: $ossf_content_sha
    } + {commit_timestamp: $ossf_commit_timestamp, pin_selected_at: $ossf_pin_selected_at}),
    datadog_malicious_software_packages: ({
      source_url: "https://github.com/DataDog/malicious-software-packages-dataset.git",
      ref: $dd_ref, commit: $dd_commit, spdx: "Apache-2.0",
      files: 2, bytes: $dd_bytes, content_sha256: $dd_content_sha
    } + {commit_timestamp: $dd_commit_timestamp, pin_selected_at: $dd_pin_selected_at}),
    ecosystems_typosquatting_dataset: ({
      source_url: "https://github.com/ecosyste-ms/typosquatting-dataset.git",
      ref: $typo_ref, commit: $typo_commit, spdx: "CC0-1.0",
      files: 1, rows: $typo_rows, bytes: $typo_bytes,
      content_sha256: $typo_content_sha
    } + {commit_timestamp: $typo_commit_timestamp, pin_selected_at: $typo_pin_selected_at}),
    registry_version_snapshot: {
      ossf_commit: $ossf_commit, retrieved_at: $registry_retrieved_at,
      source_urls: ["https://registry.npmjs.org/", "https://pypi.org/pypi/"],
      spdx: "LicenseRef-Registry-Metadata", packages: $registry_packages,
      bytes: $registry_bytes, sha256: $registry_sha
    },
    feodo_tracker_ipblocklist: {
      source_url: "https://feodotracker.abuse.ch/downloads/ipblocklist.txt",
      spdx: "LicenseRef-abuse-ch-terms", files: 1,
      bytes: $feodo_bytes, sha256: $feodo_sha
    },
    cisa_known_exploited_vulnerabilities: {
      source_url: "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json",
      spdx: "LicenseRef-US-Government-Work", files: 1,
      bytes: $cisa_bytes, sha256: $cisa_sha
    },
    web3_package_anchors: {
      source_url: "repository:crates/tirith/assets/data/web3_package_anchors.csv",
      spdx: "LicenseRef-Package-Name-Facts", files: 1,
      bytes: $anchor_bytes, content_sha256: $anchor_content_sha
    }
  }' > "$PINS_FILE"
echo "Resolved source revisions:"
cat "$PINS_FILE"

# STAGING_DIR was created inside OUTPUT_ROOT, so this publishes the complete set
# atomically on the same filesystem. No compiler-visible path exists beforehand.
fetch_step transaction transfer
mv -- "$STAGED_SOURCES" "$FINAL_DIR"
echo "Sources fetched successfully into $FINAL_DIR"
