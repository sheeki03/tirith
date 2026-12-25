#!/usr/bin/env python3
"""Check the frozen security inventory and one host's exact Rust contract cases.

Run from the candidate root with Python 3.11+. Supply trusted identities from the
workflow, never from an uploaded index. Use a reviewed checker and --base from
outside the candidate. Bootstrap is a structural/observation check only: even on
exit 0 its status is incomplete. No command certifies the whole register.
On additive revisions only the intersection of the base and this checker's
caller specifications is runnable. Successful observations of that floor are
incomplete until both independently reviewed inputs cover the additions.

For callers, capture the single targeted cargo test --locked --no-run
--message-format=json build in security-contracts.yml in a private native target.
Pass the same --cargo-messages, --target-dir and selection to run and verify.
Verify rebinds retained observations to the build without launching any test.
"""

import argparse
from functools import cache
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import subprocess
import sys
import tempfile
import tomllib
from typing import NamedTuple

INVENTORY = Path("tests/fixtures/security/security-contracts.toml")
HARNESS = Path("crates/tirith-core/tests/security_decisions.rs")
MUTATION_RUNNER = Path("scripts/test-contract-mutations.py")
RELEASE_WORKFLOWS = (Path(".github/workflows/release.yml"), Path(".github/workflows/fuzz.yml"))
RELEASE_GATE_INPUTS = (Path(".github/scripts/release-candidate-evidence.py"), Path("fuzz/Cargo.toml"))
SNAPSHOT = (Path("Cargo.lock"), Path("crates/tirith-core/src/approval.rs"),
            Path("crates/tirith-core/src/verdict.rs"), HARNESS)
INVARIANTS = {f"INV-{i:02d}" for i in range(1, 22)}
# These are the reviewed bootstrap floor, NOT names discovered by --list.
DECISIONS = {
    "verdict_matrix": ("INV-01", 124, ["block_downgrade", "warn_ack_tie"]),
    "late_evidence_order": ("INV-01", 12, []),
    "repo_policy_tightening": ("INV-02", 36, []),
    "approval_composition": ("INV-03", 144, ["fallback", "timeout"]),
}
# Independent of the producer: the approval mutants only touch apply_approval.
MUTATION_ASSERTIONS = {"verdict_matrix": "contract: verdict_matrix",
                       "approval_composition": "contract: approval_composition apply"}
PLATFORMS = {"x86_64-unknown-linux-gnu": "linux", "aarch64-unknown-linux-gnu": "linux",
             "aarch64-unknown-linux-musl": "linux", "aarch64-apple-darwin": "macos",
             "x86_64-apple-darwin": "macos", "x86_64-pc-windows-msvc": "windows"}
STATUSES = {"passed", "failed", "skipped", "unsupported", "incomplete", "missing_evidence", "inconclusive"}
TEXT = {"item_id", "case_id", "owner", "scope", "preconditions", "domain", "bound",
        "expectation", "effects", "gap"}
LISTS = {"callers", "platforms", "modes", "v_tags", "locators", "witnesses", "exclusions", "mutations"}
NAME = r"[a-z][a-z0-9_]*"
DIGEST = r"[0-9a-f]{64}"
MAX_BYTES = 512 * 1024
MAX_LISTING = 2 * 1024 * 1024
ALL = ("linux", "macos", "windows")
UNIX = ("linux", "macos")


class Target(NamedTuple):
    package: str
    kind: str
    name: str
    source: str

    def locator(self, test):
        flag = "--lib" if self.kind == "lib" else f"--{self.kind} {self.name}"
        return f"cargo test -p {self.package} {flag} -- {test} --exact"


TARGETS = {
    "core": Target("tirith-core", "lib", "tirith_core", "src/lib.rs"),
    "cli": Target("tirith", "bin", "tirith", "src/main.rs"),
    "compiler": Target("tirith", "bin", "tirith-threatdb-compile", "src/bin/tirith_threatdb_compile.rs"),
}
CLI_CONSUMERS = {"codex_hook", "command_operand_contract", "cycle_reader_compatibility", "diagnostic_state",
                 "key_material", "native_context", "offline_effect_contract", "receipt_privacy",
                 "remediation_layout", "shell_registration_recovery", "shell_conformance", "powershell_activation"}
STATE_GUARD_TARGETS = (CLI_CONSUMERS - {"shell_registration_recovery", "shell_conformance"}) | {
    "core", "cli", "compiler", "golden_fixtures", "policy_migration_contract", "shell_false_positive_regressions"}
for package, names in (("tirith-core", ("c19_cross_cutting", "golden_fixtures", "policy_migration_contract",
                                         "shell_false_positive_regressions")),
                       ("tirith", CLI_CONSUMERS | {"release_security", "shell_session_identity", "shell_helper_portability"})):
    for target in names:
        TARGETS[target] = Target(package, "test", target, f"tests/{target}.rs")


class Caller(NamedTuple):
    item: str
    target: str
    module: str
    witnesses: tuple[str, ...]
    platforms: tuple[str, ...] = ALL

    def tests(self):
        return tuple(f"{self.module}::{name}" if self.module else name for name in self.witnesses)


# Count each exact libtest once, even when it also reports an inner matrix.
# Pin the target as well as the module: the same Rust path can exist in two bins.
RECEIPT = "execution_state::shell_receipt::tests::receipt_contracts"
PROMPT = "cli::check::receipt_interaction_tests"
CALLERS = {
    "repo_effective": Caller("INV-02", "core", "policy::tests", (
        "repo_boolean_overlays_preserve_effective_warning_and_bypass",
        "repo_denials_and_approvals_compose_under_the_selected_authority",
        "malformed_repo_booleans_refuse_instead_of_merging_a_partial_grant")),
    "approval_refusals": Caller("INV-03", "cli", PROMPT, (
        "explicit_approval_rejection_blocks_every_fallback_without_arming_metadata",
        "prompt_error_never_activates_permissive_fallback")),
    "owned_interactions": Caller("INV-04", "cli", PROMPT, (
        "owned_approval_and_acknowledgement_matrix",
        "owned_approval_grant_authorizes_without_inventing_warn_ack",
        "owned_timeout_uses_frozen_warn_fallback_then_requires_warn_ack",
        "block_fallback_stops_before_warning_ack", "warning_ack_rejection_blocks_without_approval_metadata",
        "bash_preexec_is_the_only_channel_that_cannot_prompt", "armed_exit_contract_has_no_protocol_v2_exit_three",
        "captured_interaction_io_dlp_redacts_policy_canaries_before_terminal_sanitizing")),
    "prompt_terminal": Caller("INV-04", "cli", PROMPT, (
        "expired_prompt_deadline_never_polls", "poll_chunk_timeout_rechecks_the_original_deadline",
        "poll_eintr_reuses_one_monotonic_deadline", "prompt_response_accepts_only_trimmed_y_or_yes",
        "terminal_mode_guard_restores_full_mode_on_restore_and_unwind",
        "signal_during_owned_prompt_restores_exact_terminal_mode_before_propagation",
        "owned_prompt_waits_for_a_late_answer_and_for_its_deadline",
        "closed_stdout_rolls_back_without_default_sigpipe_termination"), UNIX),
    "unpromptable_check": Caller("INV-04", "receipt_privacy", "check_contracts", (
        "unpromptable_owned_checks_never_publish_pending_receipts",), UNIX),
    "receipt_transitions": Caller("INV-05", "core", RECEIPT, (
        "bounded_receipt_transition_cover", "two_consumers_and_cleanup_preserve_one_live_observation"), UNIX),
    "receipt_recovery": Caller("INV-06", "core", RECEIPT, (
        "missing_ledger_is_not_a_missing_transition", "consuming_recovery_rejects_a_different_durable_observation"), UNIX),
    "offline_dispatch": Caller("INV-07", "offline_effect_contract", "", (
        "online_check_reaches_both_server_guards", "offline_flag_and_env_preserve_user_decisions_and_queue_each_audit_record")),
    "generation_cache": Caller("INV-08", "core", "threatdb::tests", (
        "cache_replacement_generation_matrix", "loader_sequence_floor_matrix_for_both_formats")),
    "updater_generation": Caller("INV-08", "cli", "cli::threatdb_cmd::tests", (
        "index_install_generation_matrix", "equal_sequence_discovery_equivocation_fails_closed",
        "legacy_equal_version_signed_equivocation_fails_closed", "force_does_not_bypass_signed_install_guards")),
    "updater_prefetch": Caller("INV-08", "cli", "cli::threatdb_cmd::lifecycle::tests", (
        "unverifiable_candidate_is_refused_before_any_download",)),
    "scan_work": Caller("INV-09", "core", "engine::tests", (
        "nested_scan_budget_blocks_only_below_the_required_work",)),
    "paste_seeds": Caller("INV-10", "core", "engine::tests", (
        "paste_keeps_raw_and_normalized_seeds_independent_under_one_policy",)),
    "mixed_seeds": Caller("INV-10", "core", "rules::prompt_injection::tests", (
        "mixed_encodings_preserve_only_raw_spans_and_independent_seed_evidence",)),
    "shell_offsets": Caller("INV-10", "shell_false_positive_regressions", "", (
        "raw_unicode_offsets_survive_card_stripping_and_alternate_comment_readings",)),
    "display_authorities": Caller("INV-11", "cli", "cli::check::contextual_display_tests", (
        "display_cooldown_requires_every_client_authority",
        "receipt_display_waits_for_both_authorities_and_audits_each_pair_once")),
    "suppression_check": Caller("INV-11", "receipt_privacy", "check_contracts", (
        "suppression_preserves_approval_ack_escalation_and_offline_audit",)),
    "engine_readings": Caller("INV-12", "core", "engine::tests", (
        "dsl_context_only_changes_decisions_for_matching_commands",
        "nested_and_literal_readings_keep_policy_matches_and_typed_evidence")),
    "provider_recapture": Caller("INV-12", "core", "threatdb_api::tests", (
        "package_capture_reuses_provider_hits_and_misses_until_recapture",)),
    "receipt_expiry": Caller("INV-14", "core", RECEIPT, (
        "policy_drift_and_expiry_refuse_consumption_but_allow_cleanup",), UNIX),
    "provider_coverage": Caller("INV-16", "core", "threatdb_api::tests", (
        "offline_provider_gaps_follow_enabled_providers_and_candidates",
        "expired_capture_discloses_each_skipped_lookup_in_both_runtime_modes",
        "alternate_reading_shares_the_package_limit_and_discloses_url_gaps")),
    "go_projection": Caller("INV-16", "compiler", "tests", (
        "go_ossf_ranges_compare_but_refuse_incomplete_projection",
        "go_interval_closures_respect_prerelease_and_pseudo_version_precedence",
        "go_malformed_events_cannot_hide_behind_a_whole_package_claim",
        "go_refusal_is_sanitized_and_cannot_be_masked_by_exact_or_whole_claims",
        "go_whole_and_exact_claims_preserve_module_case_in_both_signed_formats")),
    "diagnostic_inspection": Caller("INV-17", "diagnostic_state", "", (
        "diagnostics_preserve_authority_on_success_refusal_and_explicit_probe",)),
    "offline_append": Caller("INV-18", "offline_effect_contract", "", (
        "failed_offline_audit_append_preserves_agent_refusal_without_queueing",)),
    "receipt_inheritance": Caller("INV-19", "core", "execution_state::shell_receipt::tests", (
        "nested_process_cannot_inherit_receipt_authority_or_reconciliation",), UNIX),
    "policy_replay": Caller("INV-20", "core", "policy_migrations::tests", (
        "trusted_policy_upgrade_and_rollback_preserve_decisions",)),
    "policy_documents": Caller("INV-20", "policy_migration_contract", "", (
        "yaml_policy_decisions_and_diagnostics", "legacy_package_names_preserve_nested_scope_and_real_matching",
        "named_authority_and_repository_overlay_survive_migration", "named_policy_byte_and_encoding_boundaries")),
    "release_dispatch": Caller("INV-21", "release_security", "", (
        "release_workflow_keeps_manual_dispatch_non_publishing",)),
    "release_dependencies": Caller("INV-21", "release_security", "", (
        "candidate_qualification_rejects_missing_skipped_and_failed_dependencies",), UNIX),
}
V2_CASES = frozenset(CALLERS)
PROOF = "execution_state::shell_receipt::shell_verification::tests::native"
PROVIDERS = "threatdb_api::provider_contracts"
CALLERS.update({
    "escalation_action": Caller("INV-01", "core", "escalation::tests", (
        "correlation_reapply_preserves_an_earlier_override_block",
        "late_warning_filtering_respects_approval_and_override_authority",
        "repeat_escalation_at_window_boundary_supersedes_both_obligations")),
    "approval_metadata": Caller("INV-03", "core", "approval::tests", (
        "pending_approval_with_incomplete_metadata_stays_restrictive",
        "malformed_fallback_cannot_displace_block_in_approval_file")),
    "approval_wire": Caller("INV-03", "core", "verdict::tests", (
        "approval_wire_fields_reject_wrong_types_and_timeout_overflow",)),
    "adapter_decisions": Caller("INV-03", "cli", "cli::agent::codex::tests", (
        "check_obligations_outrank_error_and_warning_preferences",
        "lost_or_invalid_responses_never_erase_known_refusals",
        "timeout_or_lost_json_after_a_decision_cannot_fail_open")),
    "adapter_check": Caller("INV-04", "codex_hook", "", (
        "native_hook_checks_without_execution_installation_or_explicit_permission",
        "explicit_codex_origin_drives_policy_and_audit_without_command_text",
        "warnings_never_become_permission_or_an_unsupported_prompt",
        "policy_approval_strict_warning_and_pending_block_survive_fail_open",
        "noninteractive_bypass_requires_trusted_policy", "malformed_ambiguous_and_misrouted_events_are_not_clean_checks",
        "stalled_input_obeys_adapter_deadline_and_error_policy")),
    "runner_confirmation": Caller("INV-04", "core", "approval::tests", (
        "runner_refuses_missing_acknowledgement_and_independent_pending_approval",), UNIX),
    "receipt_obligations": Caller("INV-04", "core", RECEIPT, (
        "rejection_cannot_arm_with_allow_fallback_and_warning_ack",
        "rejection_cannot_arm_with_warn_fallback_and_warning_ack",
        "grant_and_timeout_with_warning_ack_can_each_authorize_once"), UNIX),
    "receipt_pressure": Caller("INV-05", "core", RECEIPT, (
        "receipt_capacity_preserves_live_pairs_and_unacknowledged_evidence",), UNIX),
    "terminal_crash": Caller("INV-06", "core", RECEIPT, (
        "interrupted_creation_reclaims_only_old_unreturned_artifacts",
        "process_exit_at_receipt_publication_preserves_exact_recovery_and_ack"), UNIX),
    "durable_recovery": Caller("INV-06", "core", RECEIPT, (
        "recovery_requires_every_immutable_ledger_binding_and_shell_grade",
        "synced_but_unanchored_slot_is_not_a_commit",
        "rename_failure_before_and_after_ledger_commit_never_returns_permission"), UNIX),
    "recovery_deadline": Caller("INV-06", "core", RECEIPT, (
        "receipt_and_retry_deadlines_are_exclusive_in_storage",
        "expired_consuming_reconciles_only_anchored_evidence_before_cleanup"), UNIX),
    "registered_offline": Caller("INV-07", "offline_effect_contract", "", (
        "registered_offline_warning_queues_redacted_preflight_and_consumes_once",), UNIX),
    "golden_safeguards": Caller("INV-09", "golden_fixtures", "", (
        "test_rule_id_list_is_complete", "test_all_rule_ids_have_fixture_coverage",
        "test_no_url_rules_have_no_url_fixtures", "test_extractor_ids_cover_rule_triggers",
        "test_tier1_coverage", "test_tier1_does_not_gate_findings")),
    "cross_cutting": Caller("INV-09", "c19_cross_cutting", "", (
        "every_rule_a_fixture_proves_can_fire_is_reachable_in_exec_context",
        "no_benign_fixture_produces_a_high_or_critical_finding",
        "no_benign_output_fixture_produces_a_high_or_critical_finding")),
    "destination_checks": Caller("INV-10", "command_operand_contract", "", (
        "curl_numeric_hosts_keep_their_spelling_and_individual_warnings",
        "filtering_a_warning_keeps_raw_evidence_and_both_destination_denials",
        "numeric_option_arguments_never_become_policy_targets", "wget_accept_suffix_is_data_not_a_second_option",
        "wget_base_retains_its_url_and_deny_even_with_another_operand")),
    "loader_assignments": Caller("INV-10", "command_operand_contract", "", (
        "only_literal_zero_character_library_paths_clear_the_search_list",
        "empty_components_whitespace_and_expansions_are_not_clears",
        "literal_clears_have_neither_raw_nor_effective_loader_findings",
        "nonempty_and_dynamic_search_lists_still_block", "clearing_one_assignment_cannot_hide_another")),
    "credential_material": Caller("INV-10", "key_material", "", (
        "delimiter_only_source_is_not_key_material", "lone_heading_and_malformed_armor_without_payload_are_not_exposures",
        "payload_survives_source_quoting_line_endings_and_misleading_suffixes",
        "delimiter_suppression_preserves_independent_findings_below_threshold",
        "mixed_source_counts_only_material_in_either_order", "credential_rule_ignores_delimiter_constants_across_armor_labels",
        "credential_rule_retains_material_even_if_truncated_or_mismatched")),
    "display_boundaries": Caller("INV-11", "core", "output::tests", (
        "issue_295_forged_separators_remain_data_even_on_the_fetch_rule",
        "issue_295_layout_cannot_bypass_redaction_across_the_break",
        "issue_295_local_pipe_does_not_gain_fetch_guidance",
        "issue_295_regression_fetch_guidance_has_a_physical_row",
        "issue_295_regression_unicode_separators_cannot_start_human_rows")),
    "remediation_output": Caller("INV-11", "remediation_layout", "", (
        "issue_295_regression_redirected_iwr_has_a_physical_safer_row",
        "issue_295_json_keeps_exact_pipe_description_and_remediation_in_both_schemas")),
    "remediation_terminal": Caller("INV-11", "remediation_layout", "", (
        "issue_295_regression_narrow_tty_preserves_layout_with_and_without_color",), UNIX),
    "shell_proof": Caller("INV-13", "core", PROOF, (
        "committed_receipt_and_ack_are_not_verification_body_events",
        "authenticated_sequence_requires_actual_body_then_later_status_observation",
        "check_only_out_of_order_duplicate_and_executed_block_probes_never_attest"), UNIX),
    "reported_modes": Caller("INV-13", "cycle_reader_compatibility", "", (
        "inherited_shell_modes_preserve_reporting_without_current_proof",)),
    "clock_drift": Caller("INV-14", "core", RECEIPT, (
        "equal_creation_arm_and_consume_time_is_live", "invalid_clock_cannot_issue_arm_consume_or_end_retention",
        "clock_before_preflight_cannot_issue_a_receipt", "rollback_before_creation_cannot_arm",
        "rollback_before_arm_cannot_consume", "rollback_before_consuming_cannot_reopen_a_retry"), UNIX),
    "proof_drift": Caller("INV-14", "core", PROOF, (
        "projection_revalidates_policy_configuration_cwd_and_loaded_binding_after_capture",
        "projection_revalidates_live_capability_and_refuses_retained_or_foreign_process_proofs",
        "projection_rejects_clock_rollback_and_invalid_time_without_renewing_the_proof"), UNIX),
    "native_facts": Caller("INV-15", "core", "artifact::native::tests::inv15", (
        "imports_alone_are_capabilities", "regression_attribute_access_is_neither_runtime_nor_payload",
        "regression_oid_identifiers_are_not_credential_paths", "contextual_paths_keep_their_own_corroboration",
        "regression_loader_cannot_substitute_for_spawn_with_split_argv",
        "spawn_with_split_argv_and_explicit_launch_both_survive",
        "hash_and_ownership_are_distinct_independent_corroborators",
        "regression_independent_block_does_not_invent_a_payload_target",
        "regression_partial_strings_do_not_prove_an_export_or_execution")),
    "native_members": Caller("INV-15", "core", "artifact::correlate::tests::hash_lookup", (
        "inv15_native_capability_cannot_borrow_another_members_evidence",)),
    "native_context": Caller("INV-15", "native_context", "", (
        "loader_is_visible_but_not_actionable_alone", "malformed_native_blocks_for_incompleteness_not_execution",
        "regression_attribute_and_oid_constants_do_not_block", "regression_native_payload_suffix_is_not_a_runtime_launch",
        "regression_split_argv_is_an_inference_and_ignores_unrelated_identifiers",
        "regression_unrelated_unlisted_script_still_blocks_on_its_own_evidence",
        "separate_spawn_and_argv_block_without_an_integrity_or_coverage_failure")),
    "package_coverage": Caller("INV-16", "core", PROVIDERS, (
        "package_wire_identity_and_budget_follow_distinct_readings",
        "full_reply_correlates_alias_and_cache_hits_do_not_build_clients",
        "mixed_intents_query_only_proven_versions_and_keep_partial_evidence",
        "metadata_only_retains_a_partial_signal_without_osv_or_kev", "disabled_and_offline_admission_at_both_package_caps",
        "failed_osv_reply_is_a_gap_and_not_a_negative_cache_entry", "timeouts_preserve_first_evidence_and_a_fresh_later_slice")),
    "origin_coverage": Caller("INV-16", "core", PROVIDERS, (
        "browsing_scrubs_and_batches_only_missing_public_origins",
        "browsing_origin_limit_cuts_the_batch_only_after_64_distinct_origins",
        "url_only_policy_does_not_require_a_package_version",
        "failed_browsing_batch_keeps_cached_hits_and_discloses_missing_coverage")),
    "encoding_coverage": Caller("INV-16", "key_material", "", (
        "unsupported_encoding_is_a_coverage_gap_not_a_clean_negative",)),
    "session_overlap": Caller("INV-19", "core", RECEIPT, (
        "registered_sessions_overlap_while_cleanup_cannot_unlink_a_locked_consumer",), UNIX),
    "shell_registration": Caller("INV-19", "shell_registration_recovery", "", (
        "exec_keeps_the_live_registration_and_a_fresh_process_recovers",
        "nested_shell_rejects_the_parent_bearer_and_receipt_without_spending_either",
        "overlapping_terminals_keep_independent_armed_receipts_in_one_registry"), UNIX),
    "shell_startup": Caller("INV-19", "shell_session_identity", "", (
        "bash_fresh_hook_session_is_independent_and_double_source_is_stable",
        "zsh_fresh_hook_session_is_independent_and_double_source_is_stable",
        "fish_fresh_hook_session_is_independent_and_double_source_is_stable"), UNIX),
    "redirected_powershell": Caller("INV-19", "shell_session_identity", "", (
        "powershell_noninteractive_source_preserves_the_parent_session",)),
    "policy_schema": Caller("INV-20", "core", "policy_migrations::tests", (
        "malformed_v1_package_settings_do_not_mutate_or_advance_the_document",
        "v1_scoped_overlap_survives_a_second_forward_migration")),
    "package_migration": Caller("INV-20", "policy_migration_contract", "", (
        "malformed_legacy_container_fails_closed", "malformed_legacy_entry_fails_closed",
        "malformed_nested_container_fails_closed_with_or_without_legacy_names",
        "malformed_nested_list_fails_closed_with_or_without_legacy_names",
        "scoped_overlap_protects_the_union_in_both_key_orders", "valid_package_migrations_retain_settings_and_approval")),
    "package_identity": Caller("INV-21", "release_security", "", (
        "candidate_package_checksums_reject_stale_or_ambiguous_packages",), ("linux",)),
})
V3_CASES = frozenset(CALLERS)
HISTORICAL_CALLERS = {1: frozenset(), 2: V2_CASES, 3: V3_CASES}
CALLERS.update({
    "indefinite_wait": Caller("INV-04", "cli", PROMPT, (
        "indefinite_wait_cannot_arm_on_timeout_even_with_ack",), UNIX),
    "lost_response": Caller("INV-06", "core", RECEIPT, ("lost_response_recovery_matrix",), UNIX),
    "signed_installation": Caller("INV-08", "cli", "cli::threatdb_cmd::tests::persisted_generation", (
        "signed_installation_preserves_the_accepted_floor_across_sources",
        "signed_conflict_cannot_publish_even_after_relocation_or_force")),
    "signed_reload": Caller("INV-08", "core", "threatdb::tests", (
        "changed_source_needs_explicit_rollback_to_replace_a_newer_signed_cache",)),
    "scan_credit": Caller("INV-09", "core", "engine::scan_work_budget_tests", (
        "scan_work_limits_and_scope_exits_preserve_exact_credit",
        "best_effort_scan_returns_unused_credit_even_on_a_parse_gap",
        "scan_work_refusal_keeps_proven_paste_evidence")),
    "decoded_credit": Caller("INV-09", "core", "deobfuscate::tests", (
        "short_runs_keep_exact_prefix_and_cut_status_for_both_decoders",
        "base64_and_hex_draw_from_one_saturating_decoded_byte_budget")),
    "paste_limits": Caller("INV-09", "shell_false_positive_regressions", "paste_consumers", (
        "candidate_and_form_limits_block_only_incomplete_decodes",
        "byte_detail_loss_is_a_paste_gap_not_an_exec_escalation")),
    "presentation_limits": Caller("INV-09", "c19_cross_cutting", "", (
        "presentation_receipts_preserve_warning_and_evidence_counts",
        "json_byte_limit_keeps_scan_status_separate_from_presentation_loss")),
    "seed_consumers": Caller("INV-10", "shell_false_positive_regressions", "paste_consumers", (
        "raw_and_alternate_seeds_survive_paste_and_output_consumers",)),
    "receipt_display": Caller("INV-11", "cli", "cli::check::contextual_display_tests", (
        "display_cooldown_preserves_decisions_and_independent_obligations",
        "receipt_display_propagates_failed_warning_and_suppression_writes")),
    "quiet_suppression": Caller("INV-11", "receipt_privacy", "check_contracts", (
        "quiet_suppression_keeps_ack_independent_of_approval",)),
    "reading_refresh": Caller("INV-12", "core", "engine::tests", (
        "inactive_dsl_does_not_spend_the_regex_readings_scan_budget",
        "alternate_readings_refresh_rules_and_trust_between_evaluations")),
    "gate_reuse": Caller("INV-12", "core", "engine::tests", (
        "gate_reuse_preserves_shared_work_and_partial_findings", "gate_reuse_preserves_byte_views_history_and_bypass")),
    "frozen_reuse": Caller("INV-12", "core", "evaluation::tests", (
        "repeated_evaluation_retains_identical_frozen_results",)),
    "preflight_status": Caller("INV-13", "cycle_reader_compatibility", "inv13", (
        "powershell_preflight_is_not_a_verified_shell_observation",)),
    "separate_completion": Caller("INV-13", "cycle_reader_compatibility", "inv13", (
        "shell_receipt_stays_unresolved_when_a_separate_request_completes",), UNIX),
    "editor_delivery": Caller("INV-13", "shell_conformance", "", (
        "zsh_protocol_v3_delivery_and_ledger_conformance",), UNIX),
    "editor_proofs": Caller("INV-13", "shell_conformance", "", (
        "bash_caller_shell_verification_observes_actual_blocking",
        "fish_caller_shell_verification_observes_actual_blocking",
        "zsh_caller_shell_verification_observes_actual_blocking_and_helper_drift",
        "zsh_caller_shell_verification_rejects_disabled_interception",
        "bash_caller_shell_verification_rejects_debug_trap_removal"), UNIX),
    "sealed_reading": Caller("INV-14", "core", "execution_state::shell_receipt::tests", (
        "receipt_carries_the_comment_reading_to_consumption",
        "token_keyed_binding_rejects_same_projection_different_secret"), UNIX),
    "configuration_generation": Caller("INV-14", "core", PROOF, (
        "configuration_generation_drift_requires_a_new_authenticated_observation",), UNIX),
    "consumption_drift": Caller("INV-14", "shell_registration_recovery", "drift", (
        "strict_channels_recheck_bytes_family_directory_and_origin",
        "same_path_identical_image_replacement_cannot_use_the_live_registration",
        "forced_consumption_rereads_policy_before_spending_an_allow",
        "offline_consumption_recaptures_advisories_for_the_sealed_comment_reading"), UNIX),
    "receipt_helper_frame": Caller("INV-14", "shell_helper_portability", "", (
        "receipt_checks_require_one_exact_pinned_line_and_byte_count",), UNIX),
    "managed_activation": Caller("INV-14", "powershell_activation", "unix", (
        "repeated_setup_pins_the_running_image_and_cleanup_leaves_user_lines",
        "red_296_quoted_manual_activation_is_not_duplicated_by_force",
        "duplicate_repair_reports_an_undo_that_restores_the_exact_profile"), UNIX),
    "native_handoff": Caller("INV-15", "core", "artifact::native::tests::inv15", (
        "native_formats_preserve_evidence_across_the_buffer_limit",)),
    "native_attribution": Caller("INV-15", "native_context", "", (
        "loader_path_without_an_entry_is_not_a_chain", "embedded_command_is_high_confidence_but_still_static",
        "confirmed_member_hash_blocks_without_promoting_the_loader_to_a_chain")),
    "provider_decisions": Caller("INV-16", "core", PROVIDERS + "::coverage", (
        "disabled_and_inapplicable_providers_need_no_recovery",
        "failed_and_negative_lookups_have_distinct_frozen_decisions",
        "partial_and_positive_lookups_retain_independent_provider_evidence")),
    "runner_audit": Caller("INV-18", "core", "runner::tests", (
        "complete_review_requires_durable_bypass_audit",), UNIX),
    "live_sessions": Caller("INV-19", "shell_conformance", "live_sessions", (
        "bash_enter_nested_resourcing_and_drift", "fish_nested_resourcing_and_drift",
        "zsh_nested_resourcing_and_drift", "bash_enter_overlap_logout_and_restart",
        "fish_overlap_logout_and_restart", "zsh_overlap_logout_and_restart"), UNIX),
    "scoop_manifest": Caller("INV-21", "powershell_activation", "", (
        "scoop_manifest_delivers_only_the_pinned_windows_binary",)),
    "windows_init": Caller("INV-13", "powershell_activation", "", (
        "powershell_init_is_safe_to_source_twice_in_a_script_host",
        "scoop_current_sources_the_binary_only_install_in_windows_powershell"), ("windows",)),
})


class PendingMatrix(NamedTuple):
    item: str
    group: str
    test: str
    count: int
    modes: tuple[str, ...]
    tag: str
    outcomes: dict[str, int]
    bound: str

    def caller(self):
        spec = CALLERS[self.group]
        return spec.target, spec.tests()[spec.witnesses.index(self.test)]


# A matrix borrows a frozen caller's platform and exact test, not its
# invariant: the INV-07 dispatch tests also exercise INV-18 audit obligations.
# Witness order is frozen by the inventory. Inner counts are evidence for
# their exact execution, never extra libtests or approval of a pending row.
PENDING_BOUNDS = {
    "mandatory_ack_scripts": PendingMatrix(
        "INV-04", "owned_interactions", "owned_approval_and_acknowledgement_matrix", 105, ("scripted",), "V2",
        {"grant_with_ack": 10, "timeout_with_ack": 2, "blocked": 51, "ack_missing": 12, "approval_read_error": 30},
        "5 x (3 + 4) x 3 reachable strict scripts within the 250 scripts of owned_interactions. "
        "The other 15 timeout schedules meet the indefinite wait boundary separately."),
    "live_receipt_words": PendingMatrix(
        "INV-05", "receipt_transitions", "bounded_receipt_transition_cover", 9330, ("bounded-model",), "V2",
        {"accepted": 3081, "refused": 5349, "first_grant": 127, "found": 20, "absent": 753,
         "committed_replay": 19, "acknowledged_replay": 1, "discarded_replay": 186},
        "Depth 1 through 5: 6 + 36 + 216 + 1296 + 7776 words. The source is 11 native traces, "
        "102 steps and 60 phase/event pairs, not 9330 filesystem or CLI runs."),
    "passive_inspections": PendingMatrix(
        "INV-17", "diagnostic_inspection", "diagnostics_preserve_authority_on_success_refusal_and_explicit_probe",
        16, ("offline", "read-only"), "V4",
        {"cold_inspection": 8, "existing_authority": 8, "unavailable_target": 4, "unreadable_policy": 4, "simulation_refused": 2},
        "2 x 2 x 4 passive comparisons in diagnostic_inspection. Two failed simulations, "
        "explicit Unix probe and explicit reset are separate controls."),
    "offline_audit_matrix": PendingMatrix(
        "INV-18", "offline_dispatch", "offline_flag_and_env_preserve_user_decisions_and_queue_each_audit_record",
        16, ("online", "offline"), "V4",
        {"allow": 4, "warning": 4, "approval_pending": 4, "agent_denial": 4, "queued": 8, "append_refused": 8},
        "4 x 2 x 2 paired paths in offline_dispatch, plus four independent --offline flag controls. "
        "Do not count the original healthy paths twice."),
    "registered_audit_recovery": PendingMatrix(
        "INV-18", "registered_offline", "registered_offline_warning_queues_redacted_preflight_and_consumes_once",
        5, ("preflight", "consume"), "V4",
        {"offline_retained": 4, "offline_tightened": 1, "append_failed": 1, "ledger_required": 1,
         "restored_commit": 5, "replay_refused": 5},
        "Five sequences in registered_offline. One successful consume and one refused replay each; "
        "reconcile on flag and contention paths."),
}
MATRIX_LINES = {
    matrix.caller(): f"TIRITH_MATRIX {name} {matrix.count} " + " ".join(map(str, matrix.outcomes.values()))
    for name, matrix in PENDING_BOUNDS.items()
}
# Data only. An ignored installed-image test must never be launched by a
# normal caller run, even on a host with an ambient pwsh or old image.
OPT_IN = {
    "pwsh_profile_host": Caller("INV-13", "powershell_activation", "unix", (
        "red_296_pwsh_evaluates_the_complete_generated_init_stream",), UNIX),
    "pwsh_replacement": Caller("INV-14", "powershell_activation", "unix", (
        "scoop_replacement_and_cleanup_never_launch_an_unapproved_image",), UNIX),
    "scoop_release_transition": Caller("INV-21", "powershell_activation", "", (
        "scoop_upgrade_and_downgrade_select_the_exact_installed_release",)),
}
REGISTER = {
    name: f"INV-{i:02d}" for i, name in enumerate((
        "independent_ack", "single_consumption", "reconciliation", "offline_io", "generation_order",
        "bounded_detection", "supplemental_normalization", "suppression_is_display_only", "reuse_equivalence",
        "evidence_grades", "authorization_drift", "native_corroboration", "coverage_truth", "read_only_inspection",
        "audit_durability", "isolated_sessions", "policy_reader_migration", "qualification_identity"), 4)
}


class ContractError(ValueError):
    """A closed diagnostic, safe to include in the workflow summary."""


def require(condition, reason):
    if not condition:
        raise ContractError(reason)


def text(value):
    return type(value) is str and 0 < len(value) <= 1024 and value.strip() == value and value.isprintable()


def positive(value):
    return type(value) is int and 0 < value < 2**63


def canonical(value):
    return json.dumps(value, sort_keys=True, allow_nan=False, separators=(",", ":")).encode() + b"\n"


def document(raw):
    def unique(pairs):
        obj = dict(pairs)
        require(len(obj) == len(pairs), "duplicate JSON key")
        return obj

    def invalid_number(_):
        raise ValueError("non-integer JSON number")

    obj = json.loads(raw.decode("utf-8"), object_pairs_hook=unique,
                     parse_float=invalid_number, parse_constant=invalid_number)
    require(type(obj) is dict, "expected JSON object")
    return obj


def regular(path):
    info = path.lstat()
    require(stat.S_ISREG(info.st_mode), "expected regular file, not a link or special file")
    return info


def read_bytes(path, limit=MAX_BYTES):
    info = regular(path)
    require(info.st_nlink == 1 and info.st_size <= limit, "linked or oversized document")
    with path.open("rb") as stream:
        data = stream.read(limit + 1)
    require(len(data) == info.st_size, "document changed while reading")
    return data


def sha(data):
    return hashlib.sha256(data).hexdigest()


def digest(path):
    regular(path)
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def validate_inventory(doc, *, historical=False, additive=False):
    require(set(doc) == {"schema_version", "inventory_version", "case"} and
            type(doc["schema_version"]) is int and doc["schema_version"] == 1 and
            positive(doc["inventory_version"]), "invalid inventory version or schema")
    require(type(doc["case"]) is list and doc["case"], "empty inventory")
    cases = {}
    caller_tests = set()
    for row in doc["case"]:
        require(type(row) is dict and set(row) == TEXT | LISTS | {"expected_cases"}, "invalid case schema")
        require(all(text(row[key]) for key in TEXT), "invalid or empty contract text")
        name = row["case_id"]
        require(len(name) <= 80 and re.fullmatch(NAME, name) and name not in cases, "invalid or duplicate case ID")
        require(positive(row["expected_cases"]), f"{name}: invalid case count")
        for key in LISTS:
            items = row[key]
            require(type(items) is list and (items or key == "mutations") and all(map(text, items))
                    and len(items) == len(set(items)), f"{name}: invalid or duplicate {key}")
        require(set(row["platforms"]) <= set(PLATFORMS.values()), f"{name}: invalid platform")
        require({"V0", "V1"} <= set(row["v_tags"]) <= {"V0", "V1", "V2", "V3", "V4"},
                f"{name}: invalid evidence tags")
        require(all(re.fullmatch(NAME, value) for key in ("witnesses", "mutations") for value in row[key]) and
                all(re.fullmatch(r"[a-z][a-z0-9-]*", mode) for mode in row["modes"]),
                f"{name}: invalid witness, mutation or mode")
        if name in OPT_IN:
            spec = OPT_IN[name]
            require(row["scope"] == "pending" and row["item_id"] == spec.item
                    and tuple(row["platforms"]) == spec.platforms and row["expected_cases"] == 1
                    and row["witnesses"] == list(spec.witnesses) and row["modes"] == ["opt-in"]
                    and row["v_tags"] == ["V0", "V1", "V4"] and not row["mutations"]
                    and row["locators"] == [TARGETS[spec.target].locator(spec.tests()[0]) + " --ignored"],
                    f"{name}: changed opt-in control")
        else:
            require(all(re.fullmatch(
                r"cargo test -p tirith(?:-core)? (?:--lib|--bin tirith(?:-threatdb-compile)?|--test [a-z0-9_]+) -- [a-z0-9_:]+ --exact"
                r"|python3 \.github/scripts/test-security-contracts\.py [A-Za-z]+\.test_[a-z_]+", locator)
                for locator in row["locators"]), f"{name}: invalid exact test locator")
        if name in PENDING_BOUNDS:
            matrix = PENDING_BOUNDS[name]
            target, test = matrix.caller()
            require(row["scope"] == "pending" and row["item_id"] == matrix.item
                    and tuple(row["platforms"]) == CALLERS[matrix.group].platforms
                    and row["locators"] == [TARGETS[target].locator(test)]
                    and row["expected_cases"] == matrix.count and row["bound"] == matrix.bound
                    and row["witnesses"] == list(matrix.outcomes) and tuple(row["modes"]) == matrix.modes
                    and row["v_tags"] == ["V0", "V1", matrix.tag] and not row["mutations"],
                    f"{name}: changed pending matrix")
        elif name in DECISIONS:
            item, count, mutants = DECISIONS[name]
            require(row["scope"] == "decisions" and row["item_id"] == item and row["expected_cases"] == count
                    and row["locators"] == [f"cargo test -p tirith-core --test security_decisions -- {name} --exact"]
                    and row["witnesses"] == [name] and row["mutations"] == mutants
                    and set(row["platforms"]) == set(PLATFORMS.values())
                    and row["modes"] == (["libtest", "mutation"] if mutants else ["libtest"])
                    and row["v_tags"] == (["V0", "V1", "V2", "V3"] if mutants else ["V0", "V1", "V2"]),
                    f"{name}: changed decisions scope")
        elif name in CALLERS or row["scope"] == "callers":
            locators = row["locators"]
            require(row["scope"] == "callers" and row["item_id"] in INVARIANTS
                    and row["expected_cases"] == len(row["witnesses"]) == len(locators)
                    and row["modes"] == ["libtest"] and row["v_tags"] == ["V0", "V1"] and not row["mutations"],
                    f"{name}: changed caller scope")
            if name in CALLERS:
                spec = CALLERS[name]
                require(row["item_id"] == spec.item and tuple(row["platforms"]) == spec.platforms
                        and row["witnesses"] == list(spec.witnesses)
                        and locators == [TARGETS[spec.target].locator(test) for test in spec.tests()],
                        f"{name}: changed caller scope")
            else:
                # A future caller is data only. Check its shape, but never
                # resolve a target or execute a locator from the inventory.
                require(additive and doc["inventory_version"] > 4, f"{name}: unsupported caller")
                for locator, witness in zip(locators, row["witnesses"], strict=True):
                    target, _, test = locator.partition(" -- ")
                    require(target.startswith("cargo test ") and not target.endswith("--test security_decisions")
                            and re.fullmatch(rf"(?:[a-z0-9_]+::)*{witness} --exact", test),
                            f"{name}: invalid caller locator")
            require(caller_tests.isdisjoint(locators), "duplicate caller witness")
            caller_tests.update(locators)
        else:
            require(row["scope"] == "pending", f"{name}: unsupported scope")
            require(name in REGISTER or name in OPT_IN or (additive and doc["inventory_version"] > 4),
                    f"{name}: unsupported pending case")
        cases[name] = row
    require(set(DECISIONS) <= cases.keys(), "missing required decisions case")
    # A V1 caller must never stand in for a pending obligation in the register.
    require({row["item_id"] for row in cases.values() if row["scope"] != "callers"} == INVARIANTS,
            "missing or unexpected invariant ID")
    # A historical file can be compared for additions, not used to approve
    # new tests. A change to any reviewed row still requires a new baseline.
    require(all(name in cases and cases[name]["scope"] == "pending" and cases[name]["item_id"] == item
                for name, item in REGISTER.items()), "missing or changed pending obligation")
    required = CALLERS.keys()
    pending = PENDING_BOUNDS.keys() | OPT_IN.keys()
    version = doc["inventory_version"]
    if historical and version in HISTORICAL_CALLERS:
        required = HISTORICAL_CALLERS[version]
        require(pending.isdisjoint(cases), "unversioned pending additions")
    else:
        require(version >= 4 and pending <= cases.keys(), "missing or unversioned matrix additions")
    require(required == CALLERS.keys() & cases.keys(), "missing or unversioned caller case")
    return cases


def compare(base, candidate):
    previous = validate_inventory(base, historical=True, additive=True)
    current = validate_inventory(candidate, additive=True)
    # Outcome text and exclusions cannot safely be ordered mechanically. Changes
    # need an independently reviewed new baseline, never a candidate waiver.
    for name, row in previous.items():
        require(current.get(name) == row, f"{name}: removed or changed reviewed criteria")
    require(candidate["inventory_version"] >= base["inventory_version"] + (len(current) > len(previous)),
            "inventory version regressed or new cases lack a version bump")
    return current


def identity(args, inventory_version, inventory_digest, base_digest):
    for field in (args.source_sha, args.workflow_sha):
        require(re.fullmatch(r"[0-9a-f]{40}", field) and int(field, 16), "expected a full nonzero revision SHA")
    require(positive(args.run_id) and positive(args.run_attempt), "invalid run or attempt")
    require(re.fullmatch(r"rustc [0-9]+\.[0-9]+\.[0-9]+[^\r\n]*", args.toolchain) and text(args.toolchain),
            "invalid Rust toolchain")
    require(bool(args.mutations) == bool(args.mutations_sha256), "supply both mutation report and trusted digest")
    if args.mutations:
        require(re.fullmatch(DIGEST, args.mutations_sha256), "invalid mutation report digest")
    version = tomllib.loads(read_bytes(Path("Cargo.toml")).decode())["workspace"]["package"]["version"]
    require(text(version), "invalid workspace version")
    subject = dict(scope=args.scope, inventory_version=inventory_version, inventory_sha256=inventory_digest,
                   base_inventory_sha256=base_digest, review_state="bootstrap" if args.bootstrap else "reviewed",
                   source_sha=args.source_sha, workflow_sha=args.workflow_sha, run_id=args.run_id,
                   run_attempt=args.run_attempt, platform=args.platform, toolchain=args.toolchain, version=version,
                   checker_sha256=digest(Path(__file__)), lock_sha256=digest(Path("Cargo.lock")))
    if args.scope == "decisions":
        require(args.binary and not args.target_dir and not args.case_id, "decisions requires --binary only")
        subject.update(binary_sha256=digest(args.binary), harness_sha256=digest(HARNESS))
        if args.binary_sha256 is not None:
            require(subject["binary_sha256"] == args.binary_sha256, "binary digest mismatch")
    else:
        require(args.cargo_messages and args.target_dir and args.binary_sha256 is None and
                args.mutations is None and args.mutation_runner == MUTATION_RUNNER,
                "callers requires --cargo-messages and --target-dir, not decision inputs")
    return subject


def check_host(args):
    rustc = subprocess.check_output(["rustc", "-vV"], text=True, timeout=15).splitlines()
    require(rustc and rustc[0] == args.toolchain and f"host: {args.platform}" in rustc,
            "requested platform or toolchain differs from rustc host")
    git = ["git", "--no-optional-locks", "-c", "core.fsmonitor=false"]
    head = subprocess.check_output([*git, "rev-parse", "--verify", "HEAD"], text=True, timeout=15).strip()
    require(head == args.source_sha, "candidate HEAD differs from expected source")
    if not args.bootstrap:
        require(args.inventory.samefile(INVENTORY), "reviewed runs require the candidate inventory")
        inputs = ["Cargo.toml", "Cargo.lock", "crates", str(INVENTORY)]
        if args.scope == "callers":
            inputs.extend(["tests/fixtures", *RELEASE_WORKFLOWS, *RELEASE_GATE_INPUTS,
                           "tests/windows-install.ps1", "packaging/scoop/tirith.json"])
        changes = subprocess.check_output([*git, "status", "--porcelain", "--", *inputs], timeout=15)
        require(not changes, "reviewed run requires clean candidate inputs")


def select_callers(args, unreviewed=()):
    requested = set(args.case_id or ())
    require(len(requested) == len(args.case_id or ()) and requested <= CALLERS.keys()
            and requested.isdisjoint(unreviewed), "unknown, unreviewed or duplicate caller case")
    selected = {}
    excluded = dict.fromkeys(unreviewed, "independent caller review required")
    for name, spec in sorted(CALLERS.items()):
        if name in excluded:
            continue
        if requested and name not in requested:
            excluded[name] = "outside requested subset"
        elif PLATFORMS[args.platform] not in spec.platforms:
            require(not requested, "requested caller is unsupported on this platform")
            excluded[name] = "not applicable on this platform"
        else:
            selected.setdefault(spec.target, []).append(name)
    require(selected, "empty caller scope")
    return selected, excluded


def _cargo_entry(path, kind):
    info = path.lstat()
    require(kind(info.st_mode) and not (getattr(info, "st_file_attributes", 0) & stat.FILE_ATTRIBUTE_REPARSE_POINT),
            "expected real Cargo target directory or image")
    return info


def _cargo_image(executable, message, spec, suffix, target, resolved):
    reason = "Cargo executable does not match native target"
    # Cargo can mix '/' and '\\' on Windows. Only normalize native separators,
    # not traversal, redundant components or a second spelling of the witness.
    spelling = executable.as_posix()
    require(executable.is_absolute() and ".." not in executable.parts
            and message["executable"].replace(os.sep, "/") == spelling
            and type(message["filenames"]) is list, reason)
    witnessed = False
    for filename in message["filenames"]:
        if Path(filename) == executable:
            require(not witnessed and filename.replace(os.sep, "/") == spelling, reason)
            witnessed = True
    require(witnessed, reason)

    root = resolved if executable.is_relative_to(resolved) else target
    require(executable.is_relative_to(root), reason)
    relative = executable.relative_to(root)
    parent = relative.parts[:-1]
    if message["profile"]["test"]:
        name = re.escape(spec.name.replace("-", "_"))
        match = re.fullmatch(name + r"-([0-9a-f]{16})" + re.escape(suffix), executable.name)
        # Compare components as strings even on case-insensitive Windows.
        # Cargo 1.100 places each harness in its package's matching unit.
        require(match and parent in (("debug", "deps"), ("debug", "build", spec.package, match[1], "out")), reason)
    else:
        require(parent == ("debug",) and executable.name == "tirith" + suffix, reason)

    directory = root
    for part in parent:
        directory /= part
        _cargo_entry(directory, stat.S_ISDIR)
    image = _cargo_entry(executable, stat.S_ISREG)
    require(executable.resolve(strict=True) == resolved / relative, reason)
    return image


def cargo_binaries(args, selected, subject):
    """Resolve only the requested native targets from one successful Cargo stream."""
    _cargo_entry(args.target_dir, stat.S_ISDIR)
    target_dir = args.target_dir.absolute()
    resolved = args.target_dir.resolve(strict=True)
    suffix = ".exe" if PLATFORMS[args.platform] == "windows" else ""
    targets = {key: TARGETS[key] for key in selected}
    if CLI_CONSUMERS.intersection(selected):
        # The integration harness executes this second image via CARGO_BIN_EXE_tirith.
        targets["runtime"] = TARGETS["cli"]
    keys = {(t.kind, t.name, key != "runtime"): key for key, t in targets.items()}
    binaries = {}
    images = set()
    emitted = set()
    info = regular(args.cargo_messages)
    require(info.st_nlink == 1 and 0 < info.st_size <= 64 * 1024 * 1024, "invalid Cargo message size or link")
    stream_digest = hashlib.sha256()
    finished = False
    with args.cargo_messages.open("rb") as stream:
        while raw := stream.readline(8 * 1024 * 1024):
            require(not finished and raw.endswith(b"\n") and stream.tell() <= info.st_size, "invalid Cargo stream")
            stream_digest.update(raw)
            message = document(raw)
            reason = message["reason"]
            if reason == "build-finished":
                require(message["success"] is True, "Cargo build failed")
                finished = True
                continue
            if reason in ("compiler-message", "build-script-executed"):
                continue
            require(reason == "compiler-artifact", "unexpected Cargo message")
            if message["executable"] is None:
                continue
            executable = Path(message["executable"])
            require(executable not in emitted, "duplicate Cargo executable")
            emitted.add(executable)
            target = message["target"]
            kind, = target["kind"]
            testing = message["profile"]["test"]
            require(type(testing) is bool, "invalid Cargo test profile")
            key = keys.get((kind, target["name"], testing))
            if key is None:
                continue
            spec = targets[key]
            crate = Path.cwd() / "crates" / spec.package
            version = subject["version"]
            package = "path+" + crate.as_uri() + "#"
            require(key not in binaries and target["kind"] == [spec.kind] and target["test"] is True
                    and message["package_id"] in (package + version, package + spec.package + "@" + version)
                    and Path(message["manifest_path"]) == crate / "Cargo.toml"
                    and Path(target["src_path"]) == crate / spec.source, "duplicate or mismatched Cargo target")
            image = _cargo_image(executable, message, spec, suffix, target_dir, resolved)
            require(image.st_size and os.access(executable, os.X_OK) and (image.st_dev, image.st_ino) not in images,
                    "invalid or shared Cargo executable")
            images.add((image.st_dev, image.st_ino))
            binaries[key] = executable
        require(finished and stream.tell() == info.st_size, "missing Cargo build completion")
    require(binaries.keys() == targets.keys(), "missing required Cargo executable")
    subject["cargo_messages_sha256"] = stream_digest.hexdigest()
    return binaries


def caller_bindings(selected, binaries, subject):
    # Hash each image once per snapshot, not once per test. For unit targets
    # the harness includes tests in submodules, not just lib.rs or main.rs.
    bindings = {}
    source_digest = cache(digest)  # Shared test helpers, only within this snapshot.
    runtime = digest(binaries["runtime"]) if "runtime" in binaries else None
    for key, groups in selected.items():
        target = TARGETS[key]
        root = Path("crates") / target.package
        sources = {root / target.source}
        if key in STATE_GUARD_TARGETS:
            sources.add(Path("crates/tirith-test-support/src/lib.rs"))
        if key in ("core", "cli"):
            for group in groups:
                module = CALLERS[group].module
                if module == PROOF:
                    sources.update(root / "src/execution_state" / path for path in
                                   ("shell_receipt.rs", "shell_verification.rs", "shell_verification_tests.rs"))
                    continue
                if module == RECEIPT:
                    sources.add(root / "src/execution_state/shell_receipt_storage_tests.rs")
                if group in ("signed_reload", "signed_installation"):
                    sources.update((Path("tests/fixtures/test-threatdb.dat"),
                                    Path("crates/tirith-core/assets/keys/threatdb-verify.pub")))
                    if group == "signed_installation":
                        sources.add(root / "assets/keys/threatdb-verify.pub")
                if module in (PROVIDERS, PROVIDERS + "::coverage"):
                    sources.add(root / "src/threatdb_api.rs")
                    if group == "provider_decisions":
                        sources.add(root / "src/evaluation.rs")
                    path = "threatdb_api/provider_contracts"
                elif module == "engine::scan_work_budget_tests":
                    path = "engine"
                    sources.add(root / "src/extract.rs")
                elif module == "cli::threatdb_cmd::lifecycle::tests":
                    path = "cli/threatdb_lifecycle"
                elif module in (PROMPT, "cli::check::contextual_display_tests"):
                    path = "cli/check"
                else:
                    path = module.partition("::tests")[0].replace("::", "/")
                sources.add(root / f"src/{path}.rs")
        elif key == "policy_migration_contract":
            sources.add(Path("tests/fixtures/c00/policy-migration.toml"))
        elif key == "cycle_reader_compatibility":
            sources.add(Path("tests/fixtures/cycle-0.4.2/cli-reader-compatibility.json"))
        elif key in ("golden_fixtures", "c19_cross_cutting"):
            sources.update(Path("tests/fixtures").glob("*.toml"))
        elif key == "release_security":
            sources.update(RELEASE_WORKFLOWS)
            if "release_dependencies" in groups:
                sources.update(RELEASE_GATE_INPUTS)
        elif key in ("shell_registration_recovery", "shell_conformance", "shell_helper_portability"):
            sources.update(root / "tests/pty_support" / name for name in ("mod.rs", "owned.rs", "fixture_helpers.rs"))
            if key != "shell_helper_portability":
                sources.add(root / "assets/shell/lib/bash-hook.bash")
            if key != "shell_registration_recovery":
                sources.update((root / "assets/shell/lib/fish-hook.fish", root / "assets/shell/lib/zsh-hook.zsh"))
        elif key == "powershell_activation":
            sources.update((Path("packaging/scoop/tirith.json"), Path("tests/windows-install.ps1"),
                            root / "assets/shell/lib/powershell-hook.ps1"))
        elif key == "shell_session_identity":
            if PLATFORMS[subject["platform"]] in UNIX:
                sources.add(root / "tests/pty_support/owned.rs")
            if "shell_startup" in groups:
                sources.update(root / "assets/shell/lib" / name for name in
                               ("bash-hook.bash", "zsh-hook.zsh", "fish-hook.fish"))
            if "redirected_powershell" in groups:
                sources.add(root / "assets/shell/lib/powershell-hook.ps1")
        harness = {path.as_posix(): source_digest(path) for path in sources}
        bindings[key] = dict(subject, package=target.package, target_kind=target.kind, target_name=target.name,
                             binary_sha256=digest(binaries[key]), harness_sha256=sha(canonical(harness)),
                             runtime_sha256=runtime if key in CLI_CONSUMERS else None)
    return bindings


# Keep native protocol lines, not arbitrary output, paths, panic text or environment.
NAMES = "(?:" + "|".join(DECISIONS) + ")"
LIST_LINE = re.compile(rf"{NAMES}: test|[0-9]+ tests?, [0-9]+ benchmarks?")
RUN_LINE = re.compile(
    rf"running [0-9]+ tests?|test {NAMES} \.\.\. (?:ok|FAILED|ignored)|TIRITH_WITNESS {NAMES} [0-9]+"
    r"|test result: (?:ok|FAILED)\. [0-9]+ passed; [0-9]+ failed; [0-9]+ ignored; "
    r"[0-9]+ measured; [0-9]+ filtered out; finished in [0-9]+\.[0-9]+s")


CALLER_LIST_LINE = re.compile(r"[A-Za-z0-9_]+(?:::[A-Za-z0-9_]+)*: test|[0-9]+ tests?, 0 benchmarks?")


def caller_environment(target, inherited):
    # Clear private child modes, capture settings and artifact overrides. The
    # PTY driver asserts availability for the families we require, including
    # tests that otherwise return silently or run an empty shell loop.
    env = {key: value for key, value in inherited.items()
           if not key.upper().startswith(("TIRITH_TEST_", "RUST_TEST_", "TIRITH_CAPABILITY_PROCESS_HELPER",
                                          "TIRITH_CERTIFY_", "TIRITH_NATIVE_PROFILE_", "TIRITH_SCOOP_PREVIOUS_"))}
    if target == "shell_conformance":
        env["TIRITH_CERTIFY_SHELLS"] = "bash,fish,zsh"
    elif target == "shell_helper_portability":
        env["TIRITH_CERTIFY_SHELLS"] = "fish,zsh"
    return env


LIBTEST_TIMEOUT = 60
# Allow several progressing waits (180 s), marker polls (90 s) and orderly
# teardown of up to three PTYs. This is a last resort, not a per-marker limit.
PTY_TIMEOUT = 15 * 60
PTY_TESTS = {(CALLERS[group].target, test)
             for group in ("shell_registration", "editor_delivery", "editor_proofs", "live_sessions")
             for test in CALLERS[group].tests()}
PTY_ERRORS = {"pty_timeout": "PTY harness timed out; native cleanup unconfirmed",
              "after_pty_timeout": "not run after PTY timeout; native cleanup unconfirmed"}


def capture(binary, name=None, *, target=None):
    flags = (["--list", "--format", "terse"] if name is None else
             ["--exact", name, "--format", "pretty", "--test-threads=1"])
    if name is not None:
        # Some native controls report an unavailable shell by returning early
        # with a captured skip diagnostic, despite libtest printing "ok".
        flags.append("--show-output")
    crate = Path("crates") / TARGETS[target].package if target is not None else None
    env = caller_environment(target, os.environ)
    pty = (target, name) in PTY_TESTS
    limit = MAX_LISTING if name is None and crate is not None else MAX_BYTES
    with tempfile.TemporaryFile() as stream:
        try:
            result = subprocess.run([binary, "--color", "never", *flags], stdout=stream, cwd=crate, env=env,
                                    stderr=subprocess.STDOUT if crate is None else subprocess.DEVNULL,
                                    stdin=subprocess.DEVNULL, timeout=PTY_TIMEOUT if pty else LIBTEST_TIMEOUT)
        except subprocess.TimeoutExpired:
            return {"error": "pty_timeout" if pty else "timeout"}
        except OSError:
            return {"error": "cannot_launch"}
        stream.seek(0)
        raw = stream.read(limit + 1)
    if len(raw) > limit:
        return {"error": "output_limit"}
    lines = protocol_lines(raw, name, caller=crate is not None)
    if pty and result.returncode:
        # A failed PTY can be impossible to replay on another runner. Retain
        # only a source coordinate, never a transcript, PID or panic message.
        site = re.search(
            rb"(?m)^thread '" + re.escape(name.encode()) + rb"'(?: \([0-9]+\))? panicked at "
            rb"(?:crates/tirith/)?tests/(shell_conformance|shell_registration_recovery|pty_support/(?:mod|owned))"
            rb"\.rs:([1-9][0-9]{0,5}):[1-9][0-9]{0,3}:\r?$", raw)
        if site:
            lines.append(f"PTY failure at {site[1].decode()}.rs:{site[2].decode()}")
    return {"returncode": result.returncode, "lines": lines}


def protocol_lines(raw, name, *, caller=False):
    lines = []
    pattern = LIST_LINE if name is None else RUN_LINE
    if caller:
        pattern = CALLER_LIST_LINE if name is None else re.compile(
            rf"running [0-9]+ tests?|test {re.escape(name)} \.\.\. (?:ok|FAILED|ignored)"
            r"|test result: (?:ok|FAILED)\. [0-9]+ passed; [0-9]+ failed; [0-9]+ ignored; "
            r"[0-9]+ measured; [0-9]+ filtered out; finished in [0-9]+\.[0-9]+s")
    transcript = raw.decode("utf-8", errors="replace").splitlines(keepends=True)
    for i, line in enumerate(transcript):
        if "TIRITH_MATRIX" in line:
            # Only LF or CRLF delimits a plain witness; splitlines also recognizes
            # terminal controls. Never echo a malformed line or arbitrary counts.
            marker = line.removesuffix("\r\n").removesuffix("\n")
            plain = (i == 0 or transcript[i-1].endswith("\n")) and marker in MATRIX_LINES.values()
            lines.append(marker if caller and name is not None and plain else "invalid matrix line")
            continue
        line = line.strip()
        if not line:
            continue
        if pattern.fullmatch(line):
            lines.append(line)
        elif caller and name is not None and re.match(r"(?i)skip(?:ped|ping)?(?:\b|:)", line):
            lines.append("caller skipped")
        elif name is not None and line.startswith(f"test {name} ... ignored,"):
            lines.append(f"test {name} ... ignored")
        elif name is None or line.startswith(("running ", "test ")) or "TIRITH_WITNESS" in line:
            lines.append("invalid libtest line")
    return lines


def listed(observation):
    if type(observation) is not dict or set(observation) != {"returncode", "lines"}:
        return False
    names = sorted(f"{name}: test" for name in DECISIONS)
    lines = observation["lines"]
    return (type(observation["returncode"]) is int and observation["returncode"] == 0
            and type(lines) is list and all(type(line) is str for line in lines)
            and (sorted(lines) == names or sorted(lines) == sorted(names + [f"{len(names)} tests, 0 benchmarks"])))


def caller_listing(listing, groups):
    if "error" in listing:
        return 0
    require(set(listing) == {"returncode", "lines"} and type(listing["lines"]) is list, "invalid libtest listing")
    if type(listing["returncode"]) is not int or listing["returncode"] != 0:
        return 0
    lines = listing["lines"]
    names = set()
    for i, line in enumerate(lines):
        if not CALLER_LIST_LINE.fullmatch(line):
            return 0
        if line.endswith(": test"):
            if line in names:
                return 0
            names.add(line)
        elif i != len(lines) - 1 or not re.fullmatch(rf"{len(names)} tests?, 0 benchmarks?", line):
            return 0
    required = {f"{test}: test" for group in groups for test in CALLERS[group].tests()}
    return len(names) if required <= names else 0


def assess(name, listing, execution):
    if not listed(listing):
        return "failed", "libtest inventory mismatch", 0
    return assess_execution(name, execution, len(DECISIONS), DECISIONS[name][1])


def assess_execution(name, execution, total, count=None, *, target=None):
    require(type(execution) is dict, "invalid execution observation")
    if "error" in execution:
        issue = PTY_ERRORS.get(execution["error"], "libtest invocation unavailable, timed out or exceeded output limit")
        return "inconclusive", issue, 0
    require(set(execution) == {"returncode", "lines"}, "invalid execution schema")
    lines = execution["lines"]
    require(type(lines) is list and all(type(line) is str for line in lines), "invalid observation")
    if f"test {name} ... ignored" in lines or "caller skipped" in lines:
        return "skipped", "required test ignored or skipped", 0
    if type(execution["returncode"]) is not int or execution["returncode"] != 0:
        return "failed", "libtest failed", 0
    expected = ["running 1 test", f"test {name} ... ok"]
    if count is not None:
        if not any(line.startswith("TIRITH_WITNESS ") for line in lines):
            return "missing_evidence", "missing outcome witness", 0
        expected.append(f"TIRITH_WITNESS {name} {count}")
    matrix = MATRIX_LINES.get((target, name))
    if matrix is not None:
        if len(lines) == 3 and lines[:2] == expected:
            return "missing_evidence", "missing matrix witness", 0
        expected.append(matrix)
    summary = rf"test result: ok\. 1 passed; 0 failed; 0 ignored; 0 measured; {total-1} filtered out; finished in [0-9]+\.[0-9]+s"
    if lines[:-1] != expected or not re.fullmatch(summary, lines[-1]):
        return "failed", "wrong test, witness or counters", 0
    return "passed", "", count if count is not None else 1


def record(subject, name, mode, expected, status, reason, location=None, raw=None, exercised=0, witnesses=None):
    require(status in STATUSES and (status == "passed") == (not reason), "invalid qualification result")
    if subject["scope"] == "callers":
        item, tags = CALLERS[name].item, ["V1"]
    else:
        item, tags = DECISIONS[name][0], ["V1", "V2"] if mode == "libtest" else ["V3"]
        witnesses = {name: exercised} if exercised else {}
    row = {**subject, "item_id": item, "case_id": name, "mode": mode, "v_tags": tags,
           "expected": expected, "exercised": exercised, "witnesses": witnesses,
           "status": status, "reason": reason, "evidence_location": location,
           "evidence_digest": sha(raw) if raw is not None else None}
    if mode == "mutation" and status == "passed":
        row["assertion"] = MUTATION_ASSERTIONS[name]
    return row


def mutation_plan():
    return {mutant: name for name, (_, _, mutants) in DECISIONS.items() for mutant in mutants}


# Closed runner diagnostics only. Some failures legitimately precede the
# binary digest; an assertion failure or survivor never does.
BEFORE_BINARY = {"timeout", "build_or_launch_failure", "missing_test_binary", "unexpected_test_binary",
                 "output-limit", "output-drain-timeout", "process-cleanup", "process_cleanup"}
AFTER_BINARY = {"missing_exact_test", "missing_or_invalid_witness", "invalid_success", "unrelated_failure",
                "wrong_mutation_assertion", "missing_or_invalid_failure_witness"}


def mutation_results(report, subject, runner_sha, snapshot_sha):
    """Validate the entire binding and row relationships before trusting any outcome."""
    bindings = {key: subject[key] for key in ("scope", "source_sha", "workflow_sha", "run_id", "run_attempt",
                                               "platform", "toolchain", "harness_sha256")}
    bindings.update(schema_version=1, runner_sha256=runner_sha, snapshot_sha256=snapshot_sha)
    require(set(report) == set(bindings) | {"controls", "mutations", "status", "reason"} and
            canonical({key: report[key] for key in bindings}) == canonical(bindings), "mutation identity mismatch")
    plan = mutation_plan()
    controls, mutants = {}, {}
    binaries = set()
    for key, expected, fields, results in (("controls", set(plan.values()), {"exercised"}, controls),
                                           ("mutations", set(plan), {"mutation_id", "assertion", "outcome"}, mutants)):
        rows = report[key]
        require(type(rows) is list and len(rows) == len(expected), "missing mutation or control")
        mutant = key == "mutations"
        for row in rows:
            require(type(row) is dict and set(row) == fields | {"case_id", "binary_sha256", "status", "reason"},
                    "invalid mutation/control")
            name = row["case_id"]
            identifier = row.get("mutation_id", name)
            require(text(identifier) and identifier in expected and name == plan.get(identifier, identifier),
                    "wrong or duplicate mutation/control")
            expected.remove(identifier)
            status, reason, binary = row["status"], row["reason"], row["binary_sha256"]
            built = True
            if status == "inconclusive":
                require(text(reason), "invalid inconclusive reason")
                built = reason in AFTER_BINARY or (mutant and reason == "reused_binary")
                require(built or reason in BEFORE_BINARY or (mutant and reason in ("missing_control", "missing_site", "duplicate_site")),
                        "unexpected inconclusive reason")
            else:
                require((status, reason) in (("passed", ""), ("failed", "survived" if mutant else "failed")),
                        "unexpected mutation/control result")
            if built:
                require(text(binary) and re.fullmatch(DIGEST, binary) and int(binary, 16), "invalid mutation binary")
            else:
                require(binary == "", "unexpected mutation binary")
            if mutant:
                require((controls[name]["status"] != "passed") == (reason == "missing_control"),
                        "mutation did not match its control")
                outcome = {"passed": "killed", "failed": "survived", "inconclusive": "inconclusive"}[status]
                assertion = MUTATION_ASSERTIONS[name] if status == "passed" else ""
                require(row["outcome"] == outcome and row["assertion"] == assertion
                        and (binary in binaries) == (reason == "reused_binary"), "invalid mutant result or assertion")
            else:
                count = DECISIONS[name][1] if status == "passed" else 0
                require(type(row["exercised"]) is int and row["exercised"] == count, "wrong control count")
            if built:
                binaries.add(binary)
            results[identifier] = row
    failure = next((row for rows in (controls, mutants) for row in rows.values() if row["status"] != "passed"), None)
    expected = ("incomplete", "bootstrap") if subject["review_state"] == "bootstrap" else ("passed", "")
    if failure:
        expected = failure["status"], failure["reason"]
    require((report["status"], report["reason"]) == expected, "inconsistent mutation summary")
    return controls, mutants


def check_mutations(report, subject, runner_sha, snapshot_sha):
    """Independent qualification replay requires all controls and named kills."""
    mutation_results(report, subject, runner_sha, snapshot_sha)
    require(report["status"] in ("passed", "incomplete"), "mutation runner did not pass")


def collect_callers(root, selected, binaries, bindings):
    # A hard cutoff reaps libtest, not the separately owned PTY sessions.
    # Do not signal sampled PIDs or launch another caller into uncertain state.
    stopped = False
    for key, groups in selected.items():
        binary = binaries[key]
        listing = {"error": "after_pty_timeout"} if stopped else capture(binary, target=key)
        executions = {}
        if caller_listing(listing, groups):
            for group in groups:
                for test in CALLERS[group].tests():
                    if stopped:
                        executions[test] = {"error": "after_pty_timeout"}
                    else:
                        executions[test] = capture(binary, test, target=key)
                        stopped = executions[test].get("error") == "pty_timeout"
        with (root / f"{key}.json").open("xb") as output:
            output.write(canonical(dict(subject=bindings[key], listing=listing, executions=executions)))


def produce_callers(args, selected, binaries, bindings, subject):
    check_host(args)
    args.output_dir.mkdir(mode=0o700, parents=True, exist_ok=False)
    collect_callers(args.output_dir, selected, binaries, bindings)
    require(caller_bindings(selected, binaries, subject) == bindings
            and digest(args.cargo_messages) == subject["cargo_messages_sha256"]
            and digest(args.inventory) == subject["inventory_sha256"] and digest(Path("Cargo.lock")) == subject["lock_sha256"],
            "caller inputs changed during execution")


def caller_observations(args, selected, bindings):
    root = args.output_dir
    require(stat.S_ISDIR(root.lstat().st_mode), "evidence root must be a real directory")
    allowed = {"index.json"} | {f"{key}.json" for key in selected}
    require(all(entry.name in allowed for entry in root.iterdir()), "unexpected evidence artifact")
    records = []
    for key, groups in selected.items():
        location = f"{key}.json"
        raw = None
        total = 0
        try:
            raw = read_bytes(root / location, 2 * MAX_LISTING)
        except FileNotFoundError:
            status, reason = "missing_evidence", "missing caller artifact"
        else:
            data = document(raw)
            require(set(data) == {"subject", "listing", "executions"} and type(data["listing"]) is dict
                    and type(data["executions"]) is dict and canonical(data["subject"]) == canonical(bindings[key]),
                    "wrong caller artifact identity")
            total = caller_listing(data["listing"], groups)
            executions = data["executions"]
            required = {test for group in groups for test in CALLERS[group].tests()}
            require(executions.keys() <= required and (total or not executions), "unexpected caller execution")
            status = "inconclusive" if "error" in data["listing"] else "failed"
            reason = PTY_ERRORS.get(data["listing"].get("error"), "libtest inventory unavailable or mismatched")
        for group in groups:
            spec = CALLERS[group]
            witnesses = {}
            if total:
                status, reason = "passed", ""
                for witness, test in zip(spec.witnesses, spec.tests(), strict=True):
                    if test not in executions:
                        outcome, issue = "missing_evidence", "missing exact test"
                    else:
                        outcome, issue, _ = assess_execution(test, executions[test], total, target=key)
                    if outcome == "passed":
                        witnesses[witness] = 1
                    elif status == "passed":
                        status, reason = outcome, f"{witness}: {issue}"
            records.append(record(bindings[key], group, "libtest", len(spec.witnesses), status, reason,
                                  location if raw else None, raw, len(witnesses), witnesses))
    return records


def produce(args, subject):
    check_host(args)
    root = args.output_dir
    root.mkdir(mode=0o700, parents=True, exist_ok=False)
    binary = args.binary.absolute()
    listing = capture(binary)
    if listed(listing):
        for name in DECISIONS:
            observation = {"subject": subject, "case_id": name, "listing": listing, "execution": capture(binary, name)}
            with (root / f"{name}.json").open("xb") as output:
                output.write(canonical(observation))
    else:
        with (root / "listing.json").open("xb") as output:
            output.write(canonical(listing))
    require(digest(binary) == subject["binary_sha256"] and digest(HARNESS) == subject["harness_sha256"],
            "binary or harness changed during execution")
    if args.mutations and args.mutations.exists():
        raw = read_bytes(args.mutations)
        if sha(raw) == args.mutations_sha256:
            with (root / "mutations.json").open("xb") as output:
                output.write(raw)


def observations(args, subject):
    root = args.output_dir
    require(stat.S_ISDIR(root.lstat().st_mode), "evidence root must be a real directory")
    records = []
    allowed = {"index.json"}
    if args.mutations:
        allowed.add("mutations.json")
    listing_failure = None
    if (root / "listing.json").exists():
        allowed.add("listing.json")
        listing_failure = read_bytes(root / "listing.json")
        listing = document(listing_failure)
        require(not listed(listing), "unexpected listing artifact")
        status = "inconclusive" if "error" in listing else "failed"
    else:
        allowed.update(f"{name}.json" for name in DECISIONS)
    require(all(entry.name in allowed for entry in root.iterdir()), "unexpected evidence artifact")
    # Never follow a locator supplied by an uploaded report. Reconstruct every
    # expected filename, digest and row from the independently selected scope.
    for name, (_, count, _) in DECISIONS.items():
        if listing_failure is not None:
            records.append(record(subject, name, "libtest", count, status, "libtest inventory unavailable or mismatched",
                                  "listing.json", listing_failure))
            continue
        location = f"{name}.json"
        try:
            raw = read_bytes(root / location)
        except FileNotFoundError:
            records.append(record(subject, name, "libtest", count, "missing_evidence", "missing test observation"))
            continue
        data = document(raw)
        require(set(data) == {"subject", "case_id", "listing", "execution"} and data["case_id"] == name
                and canonical(data["subject"]) == canonical(subject), "wrong artifact identity")
        status, reason, exercised = assess(name, data["listing"], data["execution"])
        records.append(record(subject, name, "libtest", count, status, reason, location, raw, exercised))
    if args.mutations or not args.bootstrap:
        location = "mutations.json"
        raw = None
        outcomes = {}
        try:
            if args.mutations is None:
                raise FileNotFoundError
            raw = read_bytes(root / location)
            require(sha(raw) == args.mutations_sha256 == digest(args.mutations), "wrong mutation artifact")
            snapshot = sha(b"".join(bytes.fromhex(digest(path)) for path in SNAPSHOT))
            report = document(raw)
            controls, mutants = mutation_results(report, subject, digest(args.mutation_runner), snapshot)
            if PLATFORMS[subject["platform"]] == "windows":
                status, reason = "unsupported", "isolated mutation runner requires a supported Unix host"
            else:
                outcomes = mutants
        except FileNotFoundError:
            status, reason = "missing_evidence", "missing mutation artifact"
        except (ValueError, KeyError, TypeError):
            status, reason = "failed", "invalid or unqualified mutation evidence"
        for mutant, name in mutation_plan().items():
            if outcomes:
                evidence, control = outcomes[mutant], controls[name]
                status, reason = evidence["status"], evidence["reason"]
                if reason == "missing_control":
                    reason += ": " + control["reason"]
            row = record(subject, name, "mutation", 1, status, reason, location if raw else None, raw,
                         int(status == "passed"))
            row.update(case_id=mutant, control_case_id=name, binary_sha256=None, witnesses={})
            if outcomes:
                row.update(binary_sha256=evidence["binary_sha256"] or None,
                           control_binary_sha256=control["binary_sha256"] or None, runner_sha256=report["runner_sha256"])
                if status == "passed":
                    row["witnesses"] = {mutant: 1}
            records.append(row)
    return report_for(args, subject, records)


def report_for(args, subject, records, unreviewed=()):
    require(records, "empty observation scope")
    failure = next((row for row in records if row["status"] != "passed"), None)
    status, reason = "passed", ""
    if failure:
        status, reason = failure["status"], failure["reason"]
    elif args.bootstrap:
        status, reason = "incomplete", "bootstrap observations only; independent inventory review required"
    elif unreviewed:
        status, reason = "incomplete", "independent caller review required"
    report = {"schema_version": 1, "scope": args.scope, "review_state": subject["review_state"],
              "status": status, "reason": reason, "records": records}
    if unreviewed:
        report["unreviewed_callers"] = sorted(unreviewed)
    return report


def verify(args, expected):
    index = read_bytes(args.output_dir / "index.json")
    if args.index_sha256 is not None:
        require(sha(index) == args.index_sha256, "index digest mismatch")
    submitted = document(index)
    # Preserve a failed or missing producer's actual reason even if the retained
    # index claimed success. Only a complete observation set can satisfy it.
    if all(row["status"] == "passed" for row in expected["records"]):
        require(canonical(submitted) == canonical(expected), "index does not match required observations")
    return expected


def arguments(argv):
    parser = argparse.ArgumentParser(description=__doc__, epilog="See run --help and verify --help for required workflow inputs.")
    commands = parser.add_subparsers(dest="command", required=True)
    for name, help_text in (("bootstrap", "check initial inventory shape, never qualify"),
                            ("compare", "reject changes to independently reviewed expectations"),
                            ("run", "execute selected Cargo libtests; create a NEW evidence directory"),
                            ("verify", "check retained evidence without executing the supplied binary")):
        command = commands.add_parser(name, help=help_text, description=help_text, allow_abbrev=False)
        command.add_argument("--inventory", type=Path, default=INVENTORY, help=f"candidate TOML (default: {INVENTORY})")
        if name == "bootstrap":
            continue
        review = command.add_mutually_exclusive_group(required=True)
        review.add_argument("--base", type=Path, help="separately extracted reviewed inventory TOML")
        if name == "compare":
            continue
        review.add_argument("--bootstrap", action="store_true", help="no reviewed base exists; observations only")
        command.add_argument("--scope", choices=["decisions", "callers"], required=True)
        command.add_argument("--case-id", action="append", help="callers only: repeat for an explicit subset; default all applicable")
        command.add_argument("--source-sha", required=True, help="full candidate commit SHA")
        command.add_argument("--workflow-sha", required=True, help="full workflow revision SHA")
        command.add_argument("--run-id", type=int, required=True, help="workflow run ID")
        command.add_argument("--run-attempt", type=int, required=True, help="workflow run attempt")
        command.add_argument("--platform", choices=sorted(PLATFORMS), required=True, help="host triple from rustc -vV")
        command.add_argument("--toolchain", required=True, help="exact rustc --version line")
        build = command.add_mutually_exclusive_group(required=True)
        build.add_argument("--binary", type=Path, help="decisions: exact security_decisions executable")
        build.add_argument("--cargo-messages", type=Path, help="callers: one targeted locked Cargo --no-run JSON stream")
        command.add_argument("--target-dir", type=Path, help="callers: native Cargo target directory from that build")
        command.add_argument("--binary-sha256", help="independently pinned test binary digest")
        command.add_argument("--output-dir", required=True, type=Path, help="directory containing index.json and per-case evidence")
        command.add_argument("--mutations", type=Path, help="isolated mutation report; mandatory for reviewed decisions")
        command.add_argument("--mutations-sha256", help="trusted SHA256 of that report, not the index")
        command.add_argument("--mutation-runner", type=Path, default=MUTATION_RUNNER, help="reviewed script used for mutations")
        if name == "verify":
            command.add_argument("--index-sha256", help="trusted producer digest of index.json")
    return parser.parse_args(argv)


def main(argv=None):
    args = arguments(argv)
    try:
        raw = read_bytes(args.inventory)
        candidate = tomllib.loads(raw.decode())
        base_digest = None
        unreviewed = set()
        if args.command != "bootstrap" and args.base:
            require(not args.base.samefile(args.inventory) and not args.base.resolve().is_relative_to(Path.cwd()),
                    "base must be extracted independently outside the candidate")
            base = read_bytes(args.base)
            prior = tomllib.loads(base.decode())
            cases = compare(prior, candidate)
            reviewed = CALLERS.keys() & {row["case_id"] for row in prior["case"] if row["scope"] == "callers"}
            unreviewed = {name for name, row in cases.items() if row["scope"] == "callers"} - reviewed
            base_digest = sha(base)
        else:
            cases = validate_inventory(candidate)
        if args.command in ("bootstrap", "compare"):
            print(json.dumps({"scope": "inventory", "status": "incomplete", "reason": "structure only; no observations",
                              "inventory_version": candidate["inventory_version"], "inventory_sha256": sha(raw),
                              "invariants": len(INVARIANTS), "cases": len(cases),
                              "unreviewed_callers": sorted(unreviewed),
                              "pending": sum(row["scope"] == "pending" for row in cases.values())}))
            return 0
        subject = identity(args, candidate["inventory_version"], sha(raw), base_digest)
        if args.scope == "callers":
            selected, excluded = select_callers(args, unreviewed)
            subject["selection_sha256"] = sha(canonical(selected))
            binaries = cargo_binaries(args, selected, subject)
            bindings = caller_bindings(selected, binaries, subject)
            if args.command == "run":
                produce_callers(args, selected, binaries, bindings, subject)
            report = report_for(args, subject, caller_observations(args, selected, bindings), unreviewed)
            report.update(excluded=excluded, register_status="incomplete",
                          pending=sorted(name for name, row in cases.items() if row["scope"] == "pending"))
        else:
            if args.command == "run":
                produce(args, subject)
            report = observations(args, subject)
        if args.command == "run":
            with (args.output_dir / "index.json").open("xb") as output:
                output.write(canonical(report))
        else:
            report = verify(args, report)
        summary = {key: report[key] for key in ("scope", "review_state", "status", "reason")}
        if args.command == "verify" and args.index_sha256:
            summary.update({key: subject[key] for key in ("platform", "source_sha", "workflow_sha", "run_id",
                                                         "run_attempt", "inventory_sha256", "inventory_version",
                                                         "base_inventory_sha256", "checker_sha256", "version",
                                                         "lock_sha256", "toolchain")})
            if args.scope == "callers" and unreviewed:
                summary.update(unreviewed_callers=report["unreviewed_callers"], whole_reviewed_scope=not args.case_id)
            summary.update(index_sha256=args.index_sha256, evidence_location=f"{args.scope}/index.json",
                           whole_host_scope=not args.case_id and (not unreviewed if args.scope == "callers"
                                                                 else args.mutations is not None),
                           expected=sum(row["expected"] for row in report["records"]),
                           exercised=sum(row["exercised"] for row in report["records"]))
        print(json.dumps(summary))
        return int(any(row["status"] != "passed" for row in report["records"]))
    except FileNotFoundError:
        print(json.dumps({"status": "missing_evidence", "reason": "required input missing"}), file=sys.stderr)
        return 1
    except (ValueError, TypeError, KeyError, OSError, subprocess.SubprocessError, RecursionError) as error:
        # No subprocess transcript, raw test output, local path or uploaded string in CI logs.
        reason = str(error) if isinstance(error, ContractError) else "invalid or unavailable input"
        print(json.dumps({"status": "failed", "reason": reason[:200]}), file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
