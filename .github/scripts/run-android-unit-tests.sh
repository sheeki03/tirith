#!/data/data/com.termux/files/usr/bin/bash
# Run a cross-built unit-test binary inside Termux.
#
#   run-android-unit-tests.sh SOURCE_ARCHIVE CRATE [LIBTEST_ARGUMENT...]
#
# The binary is CRATE-tests.gz in the home directory.
#
# The tests read their fixtures from the path the source had when they were
# built, so the source must be unpacked to the same place: ~/src.
set -euo pipefail

archive=$1
crate=$2
shift 2
mkdir -p "$HOME/src"
tar xf "$archive" -C "$HOME/src"
gzip -df "$crate-tests.gz"
chmod 755 "$crate-tests"
cd "$HOME/src/crates/$crate"
skipped=()
if (( $(getprop ro.build.version.sdk) < 30 )); then
  # Android 10 and older end an app that asks when a folder was created, so
  # Tirith has no trust for one project there.
  for test in \
    trust_grants::tests::checkout_identity_is_captured_only_when_the_store_has_project_records \
    trust_grants::tests::copied_configuration_and_recycled_inode_stamp_do_not_reuse_project_trust \
    trust_grants::tests::old_readers_cannot_globalize_new_project_grants_even_if_file_is_copied \
    trust_grants::tests::project_identity_rejects_nested_siblings_worktrees_moved_and_replaced_roots \
    cli::trust_lifecycle::tests::explain_resolves_private_grant_id_and_reports_broader_user_eligibility \
    cli::trust_lifecycle::tests::project_grant_applies_only_to_enrolled_checkout_and_next_read_sees_removal
  do
    skipped+=(--skip "$test")
  done
fi
exec "$HOME/$crate-tests" --test-threads 4 "${skipped[@]}" "$@"
