#!/usr/bin/env python3
"""Inert CI-09 input fixtures. The separate run command exercises real libtest."""

from contextlib import chdir, redirect_stderr, redirect_stdout
from copy import deepcopy
import hashlib
import importlib.util
import io
import json
import os
from pathlib import Path
import sys
import tempfile
import tomllib
import unittest
from unittest.mock import patch

SPEC = importlib.util.spec_from_file_location("contracts", Path(__file__).with_name("check-security-contracts.py"))
CHECK = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(CHECK)
ROOT = Path(__file__).resolve().parents[2]
INVENTORY = ROOT / "tests/fixtures/security/security-contracts.toml"
COUNTS = {"verdict_matrix": 124, "approval_composition": 144, "repo_policy_tightening": 36, "late_evidence_order": 12}
MUTANTS = {"block_downgrade": "verdict_matrix", "warn_ack_tie": "verdict_matrix",
           "fallback": "approval_composition", "timeout": "approval_composition"}

# Freeze the pre-extension witnesses independently of the checker's selection.
V1_PENDING = {
    "independent_ack", "single_consumption", "reconciliation", "offline_io", "generation_order",
    "bounded_detection", "supplemental_normalization", "suppression_is_display_only", "reuse_equivalence",
    "evidence_grades", "authorization_drift", "native_corroboration", "coverage_truth", "read_only_inspection",
    "audit_durability", "isolated_sessions", "policy_reader_migration", "qualification_identity",
}
V2_CALLERS = {
    "repo_effective", "approval_refusals", "owned_interactions", "prompt_terminal", "unpromptable_check",
    "receipt_transitions", "receipt_recovery", "offline_dispatch", "generation_cache", "updater_generation",
    "updater_prefetch", "scan_work", "paste_seeds", "mixed_seeds", "shell_offsets", "display_authorities",
    "suppression_check", "engine_readings", "provider_recapture", "receipt_expiry", "provider_coverage",
    "go_projection", "diagnostic_inspection", "offline_append", "receipt_inheritance", "policy_replay",
    "policy_documents", "release_dispatch", "release_dependencies",
}
V3_CALLERS = V2_CALLERS | {
    "escalation_action", "approval_metadata", "approval_wire", "adapter_decisions", "adapter_check",
    "runner_confirmation", "receipt_obligations", "receipt_pressure", "terminal_crash", "durable_recovery",
    "recovery_deadline", "registered_offline", "golden_safeguards", "cross_cutting", "destination_checks",
    "loader_assignments", "credential_material", "display_boundaries", "remediation_output", "remediation_terminal",
    "shell_proof", "reported_modes", "clock_drift", "proof_drift", "native_facts", "native_members", "native_context",
    "package_coverage", "origin_coverage", "encoding_coverage", "session_overlap", "shell_registration",
    "shell_startup", "redirected_powershell", "policy_schema", "package_migration", "package_identity",
}
V4_BOUNDS = {"mandatory_ack_scripts": 105, "live_receipt_words": 9330, "passive_inspections": 16,
             "offline_audit_matrix": 16, "registered_audit_recovery": 5}
MATRIX_WITNESSES = {
    ("cli", "cli::check::receipt_interaction_tests::owned_approval_and_acknowledgement_matrix"):
        "TIRITH_MATRIX mandatory_ack_scripts 105 10 2 51 12 30",
    ("core", "execution_state::shell_receipt::tests::receipt_contracts::bounded_receipt_transition_cover"):
        "TIRITH_MATRIX live_receipt_words 9330 3081 5349 127 20 753 19 1 186",
    ("diagnostic_state", "diagnostics_preserve_authority_on_success_refusal_and_explicit_probe"):
        "TIRITH_MATRIX passive_inspections 16 8 8 4 4 2",
    ("offline_effect_contract", "offline_flag_and_env_preserve_user_decisions_and_queue_each_audit_record"):
        "TIRITH_MATRIX offline_audit_matrix 16 4 4 4 4 8 8",
    ("offline_effect_contract", "registered_offline_warning_queues_redacted_preflight_and_consumes_once"):
        "TIRITH_MATRIX registered_audit_recovery 5 4 1 1 1 5 5",
}
OPT_IN = {"pwsh_profile_host", "pwsh_replacement", "scoop_release_transition"}
PENDING = V1_PENDING | V4_BOUNDS.keys() | OPT_IN
# Exact tests per harness in Linux, macOS, Windows order. Not an inference
# from --list, selected groups, a previous report or a platform success flag.
HOST_COUNTS = {
    "core": (100, 100, 64), "cli": (33, 33, 24), "compiler": (5, 5, 5),
    "c19_cross_cutting": (5, 5, 5), "golden_fixtures": (6, 6, 6), "policy_migration_contract": (10, 10, 10),
    "shell_false_positive_regressions": (4, 4, 4), "codex_hook": (7, 7, 7), "command_operand_contract": (10, 10, 10),
    "cycle_reader_compatibility": (3, 3, 2), "diagnostic_state": (1, 1, 1), "key_material": (8, 8, 8),
    "native_context": (10, 10, 10), "offline_effect_contract": (4, 4, 3), "receipt_privacy": (3, 3, 2),
    "release_security": (3, 2, 1), "remediation_layout": (3, 3, 2), "shell_registration_recovery": (7, 7, 0),
    "shell_session_identity": (4, 4, 1), "shell_conformance": (12, 12, 0), "shell_helper_portability": (1, 1, 0),
    "powershell_activation": (4, 4, 3),
}


def digest(data):
    return hashlib.sha256(data).hexdigest()


def invoke(*argv):
    output = io.StringIO()
    with redirect_stdout(output), redirect_stderr(output):
        code = CHECK.main(list(argv))
    return code, json.loads(output.getvalue())


def inventory_bytes(doc):
    # Fixture values are just strings, integers and arrays of strings.
    lines = ["schema_version = 1", f'inventory_version = {doc["inventory_version"]}']
    for row in doc["case"]:
        lines.append("[[case]]")
        lines.extend(f"{key} = {json.dumps(value, ensure_ascii=False)}" for key, value in row.items())
    return ("\n".join(lines) + "\n").encode()


def historical_inventory(inventory, version):
    # A structural comparison fixture, never a source of review authority.
    names = COUNTS.keys() | V1_PENDING | {1: set(), 2: V2_CALLERS, 3: V3_CALLERS}[version]
    return dict(inventory, inventory_version=version, case=[r for r in inventory["case"] if r["case_id"] in names])


def additive_inventory(inventory):
    control = next(row for row in inventory["case"] if row["case_id"] == "scan_work")
    extra = dict(control, case_id="additional_scan", witnesses=["new_bound"],
                 locators=["cargo test -p tirith-core --test future_harness -- new_bound --exact"])
    return dict(inventory, inventory_version=5, case=[*inventory["case"], extra])


class InventoryTests(unittest.TestCase):
    def setUp(self):
        self.inventory = tomllib.loads(INVENTORY.read_text(encoding="utf-8"))

    def test_independent_scope_and_pending_register(self):
        cases = CHECK.validate_inventory(self.inventory)
        self.assertEqual({row["item_id"] for row in cases.values()}, {f"INV-{n:02d}" for n in range(1, 22)})
        self.assertEqual({key: row["expected_cases"] for key, row in cases.items() if row["scope"] == "decisions"}, COUNTS)
        self.assertEqual({row["item_id"] for row in cases.values() if row["scope"] == "pending"},
                         {f"INV-{n:02d}" for n in range(4, 22)})
        self.assertEqual({name for name, row in cases.items() if row["scope"] == "pending"}, PENDING)
        self.assertEqual({cases[name]["item_id"] for name in V1_PENDING}, {f"INV-{n:02d}" for n in range(4, 22)})
        for name, row in cases.items():
            self.assertTrue(row["gap"])
            if row["scope"] == "callers":
                self.assertEqual(row["expected_cases"], len(row["witnesses"]))
                self.assertEqual(row["v_tags"], ["V0", "V1"])
            elif name in COUNTS:
                self.assertEqual(row["witnesses"], [name])
                self.assertEqual(row["locators"], [f"cargo test -p tirith-core --test security_decisions -- {name} --exact"])
                self.assertEqual(set(row["mutations"]), {key for key, case in MUTANTS.items() if case == name})
                self.assertNotIn("V4", row["v_tags"])

    def test_caller_additions_preserve_pending_register_and_require_version_bump(self):
        previous = historical_inventory(self.inventory, 1)
        CHECK.compare(previous, self.inventory)
        with self.assertRaises(ValueError):
            CHECK.compare(previous, dict(self.inventory, inventory_version=1))
        with self.assertRaises(ValueError):
            CHECK.validate_inventory(previous)
        for removed in ("receipt_transitions", "single_consumption"):
            rows = [row for row in self.inventory["case"] if row["case_id"] != removed]
            with self.subTest(removed=removed), self.assertRaises(ValueError):
                CHECK.validate_inventory(dict(self.inventory, case=rows))

    def test_v2_cannot_lose_a_witness_or_approve_new_tests(self):
        prior = historical_inventory(self.inventory, 2)
        self.assertEqual(sum(r["expected_cases"] for r in prior["case"] if r["scope"] == "callers"), 64)
        CHECK.compare(prior, self.inventory)
        with self.assertRaises(ValueError):
            CHECK.validate_inventory(prior)
        with self.assertRaises(ValueError):
            CHECK.compare(prior, dict(self.inventory, inventory_version=2))
        for name in ("terminal_crash", "golden_safeguards", "cross_cutting", "shell_proof", "native_context",
                     "shell_registration", "package_identity", "approval_metadata", "policy_documents"):
            candidate = deepcopy(self.inventory)
            row = next(r for r in candidate["case"] if r["case_id"] == name)
            row["witnesses"].pop()
            row["locators"].pop()
            row["expected_cases"] -= 1
            candidate["inventory_version"] += 1
            with self.subTest(case=name), self.assertRaises(ValueError):
                CHECK.compare(prior, candidate)

    def test_v3_to_v4_additions_are_monotone_and_exact(self):
        previous = historical_inventory(self.inventory, 3)
        self.assertEqual(len(previous["case"]), 88)
        self.assertEqual(sum(r["expected_cases"] for r in previous["case"] if r["scope"] == "callers"), 186)
        current = CHECK.compare(previous, self.inventory)
        self.assertEqual(self.inventory["inventory_version"], 4)
        self.assertEqual({r["case_id"]: r for r in previous["case"]},
                         {name: current[name] for name in COUNTS.keys() | V1_PENDING | V3_CALLERS})
        with self.assertRaises(ValueError):
            CHECK.validate_inventory(previous)
        with self.assertRaises(ValueError):
            CHECK.compare(previous, dict(self.inventory, inventory_version=3))
        for name in ("shell_registration", "registered_offline", "receipt_transitions", "single_consumption"):
            candidate = deepcopy(self.inventory)
            row = next(r for r in candidate["case"] if r["case_id"] == name)
            row["bound"] = "one sample"
            with self.subTest(case=name), self.assertRaisesRegex(ValueError, "reviewed criteria"):
                CHECK.compare(previous, candidate)
        for name in ("live_sessions", "provider_decisions", "receipt_helper_frame", "live_receipt_words",
                     "scoop_release_transition", "windows_init", "read_only_inspection"):
            rows = [r for r in self.inventory["case"] if r["case_id"] != name]
            with self.subTest(missing=name), self.assertRaises(ValueError):
                CHECK.compare(previous, dict(self.inventory, case=rows))
        for operation in ("drop", "edit", "duplicate", "retarget", "cross-group"):
            candidate = deepcopy(self.inventory)
            row = next(r for r in candidate["case"] if r["case_id"] == "live_sessions")
            if operation == "drop":
                row["locators"].pop()
                row["witnesses"].pop()
                row["expected_cases"] -= 1
            elif operation == "edit":
                row["locators"][0] = row["locators"][0].replace("live_sessions::", "other::")
            elif operation == "duplicate":
                row["locators"][0] = row["locators"][1]
            elif operation == "retarget":
                row["locators"][0] = row["locators"][0].replace("shell_conformance", "shell_session_identity")
            else:
                candidate["inventory_version"] += 1
                candidate["case"].append(dict(row, case_id="borrowed_session"))
            with self.subTest(operation=operation), self.assertRaises(ValueError):
                CHECK.compare(previous, candidate)

    def test_inner_matrices_borrow_the_exact_v3_test_not_its_obligation(self):
        prior = historical_inventory(self.inventory, 3)
        frozen = {row["case_id"]: row for row in prior["case"]}
        cases = CHECK.compare(prior, self.inventory)
        for name, item, group, index in (
                ("mandatory_ack_scripts", "INV-04", "owned_interactions", 0),
                ("live_receipt_words", "INV-05", "receipt_transitions", 0),
                ("passive_inspections", "INV-17", "diagnostic_inspection", 0),
                ("offline_audit_matrix", "INV-18", "offline_dispatch", 1),
                ("registered_audit_recovery", "INV-18", "registered_offline", 0)):
            matrix, caller = cases[name], frozen[group]
            with self.subTest(matrix=name):
                self.assertEqual((matrix["scope"], matrix["item_id"]), ("pending", item))
                self.assertEqual((caller["scope"], caller["item_id"]), ("callers", "INV-07" if item == "INV-18" else item))
                self.assertEqual(matrix["platforms"], caller["platforms"])
                self.assertEqual(matrix["locators"], [caller["locators"][index]])
                self.assertTrue(set(matrix["witnesses"]).isdisjoint(caller["witnesses"]))
        for name in ("offline_dispatch", "registered_offline"):
            rows = [dict(row, item_id="INV-18") if row["case_id"] == name else row for row in self.inventory["case"]]
            with self.subTest(retagged=name), self.assertRaisesRegex(ValueError, "changed caller scope"):
                CHECK.validate_inventory(dict(self.inventory, case=rows))

    def test_bootstrap_and_v3_additions_require_every_matrix_outcome_and_bound(self):
        prior = historical_inventory(self.inventory, 3)
        cases = {row["case_id"]: row for row in self.inventory["case"]}
        other_test = cases["offline_dispatch"]["locators"][0]
        for name, count in V4_BOUNDS.items():
            row = cases[name]
            for field, value in (("item_id", "INV-07"), ("scope", "callers"), ("platforms", ["linux"]),
                                 ("locators", [other_test]), ("bound", "one sample"), ("expected_cases", count - 1),
                                 ("witnesses", row["witnesses"][:-1]), ("witnesses", [*row["witnesses"][:-1], "other"]),
                                 ("modes", ["libtest"]), ("v_tags", ["V0", "V1"]), ("mutations", ["extra"])):
                rows = [dict(case, **{field: value}) if case is row else case for case in self.inventory["case"]]
                candidate = dict(self.inventory, case=rows)
                with self.subTest(matrix=name, field=field, value=value):
                    with self.assertRaisesRegex(ValueError, "changed pending matrix"):
                        CHECK.validate_inventory(candidate)
                    with self.assertRaisesRegex(ValueError, "changed pending matrix"):
                        CHECK.compare(prior, candidate)

    def test_unversioned_pending_alias_cannot_extend_a_frozen_profile(self):
        matrix = next(row for row in self.inventory["case"] if row["case_id"] == "offline_audit_matrix")
        extra = dict(matrix, case_id="additional_audit")
        for version in (1, 2, 3, 4):
            profile = self.inventory if version == 4 else historical_inventory(self.inventory, version)
            expanded = dict(profile, case=[*profile["case"], extra])
            with self.subTest(version=version), self.assertRaisesRegex(ValueError, "unsupported pending case"):
                CHECK.validate_inventory(expanded, historical=True, additive=True)
        candidate = dict(self.inventory, inventory_version=5, case=[*self.inventory["case"], extra])
        self.assertEqual(CHECK.compare(self.inventory, candidate)["additional_audit"]["scope"], "pending")

    def test_matrix_bounds_and_installed_images_are_not_native_counts(self):
        cases = CHECK.validate_inventory(self.inventory)
        exact = [locator for row in cases.values() if row["scope"] == "callers" for locator in row["locators"]]
        self.assertEqual(len(exact), len(set(exact)))
        self.assertEqual(len(exact), 245)
        self.assertFalse(any("--ignored" in test for test in exact))
        for name, count in V4_BOUNDS.items():
            self.assertEqual(cases[name]["expected_cases"], count)
            locator, = cases[name]["locators"]
            self.assertEqual(exact.count(locator), 1)
        for name in OPT_IN:
            locator, = cases[name]["locators"]
            self.assertTrue(locator.endswith(" --exact --ignored"))
            self.assertNotIn(locator.removesuffix(" --ignored"), exact)
            for changed in (dict(scope="callers", modes=["libtest"], v_tags=["V0", "V1"]),
                            dict(locators=[locator.removesuffix(" --ignored")])):
                row = dict(cases[name], **changed)
                rows = [row if r["case_id"] == name else r for r in self.inventory["case"]]
                with self.subTest(name=name, change=changed), self.assertRaises(ValueError):
                    CHECK.validate_inventory(dict(self.inventory, case=rows))

    def test_future_additions_cannot_relax_or_replace_reviewed_criteria(self):
        candidate = additive_inventory(self.inventory)
        CHECK.compare(self.inventory, candidate)
        with self.assertRaises(ValueError):
            CHECK.validate_inventory(candidate)  # No independent specifications for bootstrap.
        with self.assertRaises(ValueError):
            CHECK.compare(self.inventory, dict(candidate, inventory_version=4))
        for name in ("scan_work", "qualification_identity", "additional_scan"):
            base = candidate if name == "additional_scan" else self.inventory
            rows = [r for r in candidate["case"] if r["case_id"] != name]
            row = next(r for r in candidate["case"] if r["case_id"] == name)
            for changed in (rows, [*rows, dict(row, bound="one sample")]):
                with self.subTest(name=name, removed=len(changed) == len(rows)), self.assertRaises(ValueError):
                    CHECK.compare(base, dict(candidate, inventory_version=6, case=changed))
        existing = next(row for row in candidate["case"] if row["case_id"] == "scan_work")
        for invalid in (dict(item_id="INV-99"), dict(expected_cases=2), dict(v_tags=["V0", "V1", "V4"]),
                        dict(modes=["mutation"]), dict(mutations=["unreviewed"]), dict(witnesses=["wrong_name"]),
                        dict(locators=existing["locators"], witnesses=existing["witnesses"])):
            altered = dict(candidate["case"][-1], **invalid)
            with self.subTest(fields=tuple(invalid)), self.assertRaises(ValueError):
                CHECK.compare(self.inventory, dict(candidate, case=[*candidate["case"][:-1], altered]))

    def test_unreviewed_caller_cannot_change_target_witness_platform_or_claim(self):
        for field, value in (("expected_cases", 1), ("platforms", ["linux", "macos"]),
                             ("v_tags", ["V0", "V1", "V2"]), ("scope", "pending"),
                             ("witnesses", ["near_match"]), ("locators", None)):
            candidate = deepcopy(self.inventory)
            row = next(r for r in candidate["case"] if r["case_id"] == "go_projection")
            row[field] = value if value is not None else [
                locator.replace("--bin tirith-threatdb-compile", "--bin tirith") for locator in row["locators"]]
            with self.subTest(field=field), self.assertRaises(ValueError):
                CHECK.validate_inventory(candidate)
        candidate = deepcopy(self.inventory)
        candidate["inventory_version"] += 1
        row = next(r for r in candidate["case"] if r["case_id"] == "scan_work")
        row["gap"] = "Nothing remains."
        with self.assertRaisesRegex(ValueError, "reviewed criteria"):
            CHECK.compare(self.inventory, candidate)

    def test_first_inventory_and_separate_reviewed_base(self):
        code, result = invoke("bootstrap", "--inventory", str(INVENTORY))
        self.assertEqual((code, result["status"], result["invariants"]), (0, "incomplete", 21))
        self.assertEqual((result["cases"], result["pending"]), (126, len(PENDING)))
        with tempfile.TemporaryDirectory() as directory:
            base = Path(directory) / "reviewed.toml"
            base.write_bytes(INVENTORY.read_bytes())
            self.assertEqual(invoke("compare", "--base", str(base), "--inventory", str(INVENTORY))[0], 0)
            self.assertNotEqual(invoke("compare", "--base", str(base), "--inventory", str(base))[0], 0)
            with chdir(directory):
                # A second file inside the candidate is not an independent review.
                Path("copy.toml").write_bytes(base.read_bytes())
                code, outcome = invoke("compare", "--base", str(base), "--inventory", "copy.toml")
                self.assertEqual((code, outcome["status"]), (1, "failed"))
            base.write_text("schema_version = 1\ninventory_version = 1\ncase = []\n")
            self.assertNotEqual(invoke("compare", "--base", str(base), "--inventory", str(INVENTORY))[0], 0)

    def test_missing_duplicate_and_unknown_cases(self):
        for change in ("remove_decision", "remove_invariant", "duplicate", "unknown", "empty"):
            candidate = deepcopy(self.inventory)
            cases = candidate["case"]
            if change == "remove_decision":
                cases.remove(next(row for row in cases if row["case_id"] == "late_evidence_order"))
            elif change == "remove_invariant":
                candidate["case"] = [row for row in cases if row["item_id"] != "INV-07"]
            elif change == "duplicate":
                cases.append(deepcopy(cases[-1]))
            elif change == "unknown":
                cases[-1]["item_id"] = "INV-98"
            else:
                cases.clear()
            with self.subTest(change=change), self.assertRaises(ValueError):
                CHECK.validate_inventory(candidate)

    def test_bootstrap_refuses_invalid_or_unrunnable_rows(self):
        for key, value in (("expected_cases", True), ("expected_cases", 0), ("expected_cases", 123),
                           ("owner", " "), ("mutations", []), ("witnesses", []), ("v_tags", ["V0", "V5"]),
                           ("locators", ["cargo test -p tirith-core --test other -- verdict_matrix --exact"]),
                           ("case_id", "../verdict_matrix"), ("platforms", ["linux", "linux"]), ("modes", [])):
            candidate = deepcopy(self.inventory)
            next(row for row in candidate["case"] if row["case_id"] == "verdict_matrix")[key] = value
            with self.subTest(key=key, value=value), self.assertRaises(ValueError):
                CHECK.validate_inventory(candidate)

    def test_version_bump_cannot_approve_relaxed_criteria(self):
        for key, value in (("bound", "depth 1"), ("expected_cases", 1), ("platforms", ["linux"]),
                           ("modes", ["zsh"]), ("v_tags", ["V0", "V1"]), ("mutations", []),
                           ("exclusions", ["skip replay"]), ("expectation", "any outcome"),
                           ("witnesses", ["first_commit"]), ("callers", ["other"])):
            candidate = deepcopy(self.inventory)
            candidate["inventory_version"] += 1
            next(row for row in candidate["case"] if row["item_id"] == "INV-05")[key] = value
            with self.subTest(key=key), self.assertRaisesRegex(ValueError, "reviewed criteria"):
                CHECK.compare(self.inventory, candidate)


LISTING = {"returncode": 0, "lines": [f"{name}: test" for name in COUNTS]}


def transcript(name):
    return f"""
running 1 test
test {name} ... ok

successes:

---- {name} stdout ----
private diagnostic is not evidence
TIRITH_WITNESS {name} {COUNTS[name]}

successes:
    {name}

test result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; 3 filtered out; finished in 0.01s
""".encode()


def execution(name, raw=None):
    return {"returncode": 0, "lines": CHECK.protocol_lines(transcript(name) if raw is None else raw, name)}


def caller_execution(key, name, total):
    marker = MATRIX_WITNESSES.get((key, name), "")
    raw = (f"running 1 test\ntest {name} ... ok\nsuccesses:\n---- {name} stdout ----\n{marker}\n"
           f"test result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; {total-1} filtered out; finished in 0.13s\n")
    return {"returncode": 0, "lines": CHECK.protocol_lines(raw.encode(), name, caller=True)}


class LibtestTests(unittest.TestCase):
    def test_exact_single_runs(self):
        for name, count in COUNTS.items():
            with self.subTest(case=name):
                observation = execution(name)
                self.assertEqual(CHECK.assess(name, LISTING, observation), ("passed", "", count))
                self.assertNotIn("private diagnostic", json.dumps(observation))

    def test_matrix_protocol_is_exact_and_private(self):
        for (key, name), marker in MATRIX_WITNESSES.items():
            first = f"running 1 test\ntest {name} ... ok\n"
            last = "test result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; 1 filtered out; finished in 0.03s\n"

            def observed(witness):
                raw = (first + witness + "\n" + last).replace("\n", "\r\n").encode()
                return {"returncode": 0, "lines": CHECK.protocol_lines(raw, name, caller=True)}

            valid = observed(marker)
            self.assertEqual(CHECK.assess_execution(name, valid, 2, target=key), ("passed", "", 1))
            self.assertEqual(CHECK.assess_execution(name, valid, 2, target="other")[0], "failed")
            self.assertEqual(CHECK.assess_execution(name, observed(""), 2, target=key)[0], "missing_evidence")
            self.assertEqual(CHECK.assess_execution(name, observed("skipping: unavailable"), 2, target=key)[0], "skipped")
            self.assertEqual(CHECK.assess_execution(name, dict(observed(""), returncode=101), 2, target=key)[0], "failed")
            malformed = [" " + marker, marker + " ", marker.replace(" ", "  ", 1), marker + " 1",
                         marker + " private diagnostic", "prefix: " + marker, marker.rsplit(" ", 1)[0],
                         marker + "\rprivate diagnostic", marker + "\vprivate diagnostic", "private\r" + marker]
            fields = marker.split()
            for i in range(2, len(fields)):
                for changed in ("0", "0" + fields[i], str(int(fields[i]) + 1)):
                    malformed.append(" ".join([*fields[:i], changed, *fields[i+1:]]))
            for bad in malformed:
                with self.subTest(name=name, bad=bad):
                    run = observed(bad)
                    self.assertNotIn(bad, run["lines"])
                    self.assertNotIn("private", json.dumps(run))
                    self.assertEqual(CHECK.assess_execution(name, run, 2, target=key)[0], "failed")
            for extra in MATRIX_WITNESSES.values():
                self.assertEqual(CHECK.assess_execution(name, observed(marker + "\n" + extra), 2, target=key)[0], "failed")
        name = "verdict_matrix"
        extra = transcript(name).replace(b"private diagnostic is not evidence", marker.encode())
        self.assertEqual(CHECK.assess(name, LISTING, execution(name, extra))[0], "failed")

    def test_exact_listing_not_substrings_or_duplicate_tests(self):
        names = LISTING["lines"]
        for lines in ([], names[1:], [*names, names[0]], [*names, "extra: test"],
                      ["module::verdict_matrix: test", *names[1:]], [*names, "3 tests, 0 benchmarks"]):
            listing = {"returncode": 0, "lines": CHECK.protocol_lines("\n".join(lines).encode(), None)}
            with self.subTest(lines=lines):
                self.assertFalse(CHECK.listed(listing))

    def test_zero_ignored_wrong_counters_and_missing_branch_witness(self):
        name = "verdict_matrix"
        raw = transcript(name)
        witness = b"TIRITH_WITNESS verdict_matrix 124"
        for old, new in ((witness, b""), (witness, witness + b"\n" + witness), (witness, b"TIRITH_WITNESS approval_composition 144"),
                         (b"124", b"0"), (b"124", b"125"), (b"1 passed", b"0 passed"), (b"1 passed", b"2 passed"),
                         (b"0 ignored", b"1 ignored"), (b"0 failed", b"1 failed"), (b"0 measured", b"1 measured"),
                         (b"3 filtered", b"4 filtered"), (b"running 1 test", b"running 0 tests"),
                         (b"test verdict_matrix", b"test repo_policy_tightening")):
            with self.subTest(new=new):
                status, reason, exercised = CHECK.assess(name, LISTING, execution(name, raw.replace(old, new)))
                self.assertNotEqual(status, "passed")
                self.assertTrue(reason)
                self.assertEqual(exercised, 0)
        ignored = execution(name, raw.replace(b"... ok", b"... ignored, fixture unsupported"))
        self.assertEqual(CHECK.assess(name, LISTING, ignored)[0], "skipped")
        self.assertEqual(CHECK.assess(name, LISTING, {"error": "timeout"})[0], "inconclusive")
        self.assertEqual(CHECK.assess(name, LISTING, dict(execution(name), returncode=101))[0], "failed")


def mutations(subject):
    assertions = {"verdict_matrix": "contract: verdict_matrix",
                  "approval_composition": "contract: approval_composition apply"}
    report = {key: subject[key] for key in ("source_sha", "workflow_sha", "run_id", "run_attempt", "toolchain",
                                           "platform", "harness_sha256")}
    inputs = ["Cargo.lock", "crates/tirith-core/src/approval.rs", "crates/tirith-core/src/verdict.rs",
              "crates/tirith-core/tests/security_decisions.rs"]
    snapshot = digest(b"".join(hashlib.sha256(Path(path).read_bytes()).digest() for path in inputs))
    report.update(schema_version=1, scope="decisions", status="passed", reason="", snapshot_sha256=snapshot,
                  runner_sha256=digest(Path("scripts/test-contract-mutations.py").read_bytes()),
                  controls=[dict(case_id=name, exercised=COUNTS[name], status="passed", reason="", binary_sha256="b" * 64)
                            for name in ("verdict_matrix", "approval_composition")],
                  mutations=[dict(case_id=name, mutation_id=mid, outcome="killed", assertion=assertions[name],
                                  status="passed", reason="", binary_sha256=digest(mid.encode()))
                             for mid, name in MUTANTS.items()])
    return report


class EvidenceTests(unittest.TestCase):
    def setUp(self):
        self.enterContext(chdir(ROOT))
        work = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.root = work / "observations"
        self.root.mkdir()
        self.binary = work / "inert-subject"
        self.binary.write_bytes(b"fixture bytes, never executed")
        base = work / "base.toml"
        base.write_bytes(INVENTORY.read_bytes())
        self.argv = ["verify", "--scope", "decisions", "--base", str(base), "--source-sha", "a" * 40,
                     "--workflow-sha", "c" * 40, "--run-id", "31", "--run-attempt", "2", "--platform",
                     "aarch64-apple-darwin", "--toolchain", "rustc 1.83.0 (fixture)", "--binary", str(self.binary),
                     "--output-dir", str(self.root)]
        inventory = tomllib.loads(INVENTORY.read_text(encoding="utf-8"))
        self.subject = CHECK.identity(CHECK.arguments(self.argv), inventory["inventory_version"],
                                      digest(INVENTORY.read_bytes()), digest(base.read_bytes()))
        report = mutations(self.subject)
        self.mutation_bytes = json.dumps(report).encode()
        self.original = work / "mutations.json"
        self.original.write_bytes(self.mutation_bytes)
        (self.root / "mutations.json").write_bytes(self.mutation_bytes)
        self.direct = self.argv.copy()
        self.argv.extend(["--mutations", str(self.original), "--mutations-sha256", digest(self.mutation_bytes)])
        self.index = self.root / "index.json"
        self.good = self.write_evidence(self.argv)

    def write_evidence(self, argv):
        for name in COUNTS:
            row = dict(subject=self.subject, case_id=name, listing=LISTING, execution=execution(name))
            (self.root / f"{name}.json").write_text(json.dumps(row))
        report = CHECK.observations(CHECK.arguments(argv), self.subject)
        self.index.write_text(json.dumps(report))
        return report

    def test_exact_report_and_reviewed_controls(self):
        code, report = invoke(*self.argv, "--index-sha256", digest(self.index.read_bytes()))
        self.assertEqual((code, report["status"], report["scope"]), (0, "passed", "decisions"))
        self.assertTrue(report["whole_host_scope"])
        self.assertEqual(report["index_sha256"], digest(self.index.read_bytes()))
        for field in ("base_inventory_sha256", "inventory_sha256", "inventory_version", "checker_sha256",
                      "version", "lock_sha256", "toolchain"):
            self.assertEqual(report[field], self.subject[field])
        self.assertEqual((report["expected"], report["exercised"]), (320, 320))
        records = self.good["records"]
        self.assertEqual({row["case_id"]: row["exercised"] for row in records if row["mode"] == "libtest"}, COUNTS)
        self.assertEqual({row["case_id"]: row["control_case_id"] for row in records if row["mode"] == "mutation"}, MUTANTS)
        self.assertEqual({row["case_id"]: row["assertion"] for row in records
                          if row.get("control_case_id") == "approval_composition"},
                         {"fallback": "contract: approval_composition apply", "timeout": "contract: approval_composition apply"})
        self.assertNotEqual(invoke(*self.direct)[0], 0, "reviewed scope cannot omit mutation evidence")
        self.assertNotEqual(invoke(*self.argv, "--index-sha256", "0" * 64)[0], 0)

    def test_bootstrap_can_never_supply_reviewed_status(self):
        bootstrap = self.direct.copy()
        offset = bootstrap.index("--base")
        bootstrap[offset:offset + 2] = ["--bootstrap"]
        self.subject.update(review_state="bootstrap", base_inventory_sha256=None)
        (self.root / "mutations.json").unlink()
        self.write_evidence(bootstrap)
        code, report = invoke(*bootstrap, "--index-sha256", digest(self.index.read_bytes()))
        self.assertEqual((code, report["status"], report["exercised"]), (0, "incomplete", 316))
        self.assertFalse(report["whole_host_scope"])
        self.assertNotEqual(invoke(*self.argv)[0], 0)
        (self.root / "verdict_matrix.json").unlink()
        self.assertNotEqual(invoke(*bootstrap)[0], 0)

    def test_bootstrap_mutants_require_complete_controls_but_never_qualify(self):
        bootstrap = self.argv.copy()
        offset = bootstrap.index("--base")
        bootstrap[offset:offset + 2] = ["--bootstrap"]
        self.subject.update(review_state="bootstrap", base_inventory_sha256=None)
        report = dict(json.loads(self.mutation_bytes), status="incomplete", reason="bootstrap")
        for missing in (False, True):
            if missing:
                report["controls"].pop()
            raw = json.dumps(report).encode()
            bootstrap[bootstrap.index("--mutations-sha256") + 1] = digest(raw)
            self.original.write_bytes(raw)
            (self.root / "mutations.json").write_bytes(raw)
            self.write_evidence(bootstrap)
            code, result = invoke(*bootstrap, "--index-sha256", digest(self.index.read_bytes()))
            self.assertEqual((code, result["status"]), (1, "failed") if missing else (0, "incomplete"))
            self.assertEqual((result["review_state"], result["base_inventory_sha256"]), ("bootstrap", None))
            self.assertTrue(result["whole_host_scope"])
            self.assertEqual((result["expected"], result["exercised"]), (320, 316 if missing else 320))

    def test_wrong_identity(self):
        for key, wrong in (("source_sha", "9" * 40), ("workflow_sha", "1" * 40), ("run_id", 32),
                           ("run_attempt", 1), ("platform", "x86_64-pc-windows-msvc"), ("mode", "native"),
                           ("binary_sha256", "c" * 64), ("harness_sha256", "b" * 64), ("lock_sha256", "d" * 64),
                           ("toolchain", "rustc 1.84.0"), ("version", "999.9.9"), ("inventory_version", True),
                           ("inventory_sha256", "b" * 64), ("checker_sha256", "0" * 64),
                           ("base_inventory_sha256", "8" * 64), ("review_state", "bootstrap")):
            bad = deepcopy(self.good)
            bad["records"][0][key] = wrong
            self.index.write_text(json.dumps(bad))
            with self.subTest(key=key):
                code, result = invoke(*self.argv, "--index-sha256", digest(self.index.read_bytes()))
                self.assertEqual((code, result["status"]), (1, "failed"))
        self.index.write_text(json.dumps(self.good))
        self.binary.write_bytes(b"other artifact")
        self.assertNotEqual(invoke(*self.argv)[0], 0)

    def test_skipped_decision_and_unsupported_mutations_cannot_qualify(self):
        path = self.root / "verdict_matrix.json"
        row = json.loads(path.read_bytes())
        row["execution"] = execution("verdict_matrix", b"running 1 test\ntest verdict_matrix ... ignored\n")
        path.write_text(json.dumps(row))
        code, result = invoke(*self.argv, "--index-sha256", digest(self.index.read_bytes()))
        self.assertEqual((code, result["status"], result["expected"], result["exercised"]), (1, "skipped", 320, 196))

        # Even internally consistent, correctly pinned kills cannot stand in
        # for a supported native mutation run on this target.
        self.subject["platform"] = "x86_64-pc-windows-msvc"
        self.argv[self.argv.index("--platform") + 1] = self.subject["platform"]
        raw = json.dumps(mutations(self.subject)).encode()
        self.argv[self.argv.index("--mutations-sha256") + 1] = digest(raw)
        self.original.write_bytes(raw)
        (self.root / "mutations.json").write_bytes(raw)
        observed = self.write_evidence(self.argv)
        self.assertEqual({r["case_id"]: r["status"] for r in observed["records"] if r["mode"] == "mutation"},
                         dict.fromkeys(MUTANTS, "unsupported"))
        code, result = invoke(*self.argv, "--index-sha256", digest(self.index.read_bytes()))
        self.assertEqual((code, result["status"], result["expected"], result["exercised"]), (1, "unsupported", 320, 316))

    def test_duplicate_missing_extra_unqualified_and_forged_counters(self):
        for key, wrong in (("case_id", "unlisted"), ("item_id", "INV-21"), ("exercised", 0), ("expected", 1),
                           ("witnesses", {}), ("status", "skipped"), ("status", "unsupported"),
                           ("status", "cancelled"), ("status", "failed"), ("status", "inconclusive")):
            bad = deepcopy(self.good)
            bad["records"][0][key] = wrong
            self.index.write_text(json.dumps(bad))
            with self.subTest(key=key, wrong=wrong):
                self.assertNotEqual(invoke(*self.argv)[0], 0)
        rows = self.good["records"]
        for subset in ([], rows[1:], [rows[1], *rows[1:]], [*rows, rows[0]]):
            self.index.write_text(json.dumps(dict(self.good, records=subset)))
            self.assertNotEqual(invoke(*self.argv)[0], 0)
        for invalid in (b'{"records":[],"records":[]}', b'{"run_id": NaN}', b'{"run_attempt":1.0}'):
            with self.assertRaises(ValueError):
                CHECK.document(invalid)

    def test_missing_or_substituted_evidence(self):
        path = self.root / "verdict_matrix.json"
        path.unlink()
        missing = CHECK.observations(CHECK.arguments(self.argv), self.subject)
        row = next(item for item in missing["records"] if item["case_id"] == "verdict_matrix")
        self.assertEqual(row["status"], "missing_evidence")
        self.assertIsNone(row["evidence_digest"])
        self.assertIsNone(row["evidence_location"])
        self.assertNotEqual(invoke(*self.argv)[0], 0)
        # Even a freshly recomputed, valid SHA256 is not a case binding.
        path.write_bytes((self.root / "approval_composition.json").read_bytes())
        row = next(item for item in self.good["records"] if item["case_id"] == "verdict_matrix")
        row["evidence_digest"] = digest(path.read_bytes())
        self.index.write_text(json.dumps(self.good))
        self.assertNotEqual(invoke(*self.argv)[0], 0)

    def test_extra_and_stale_artifacts_cannot_qualify(self):
        duplicate = self.root / "previous-run.json"
        duplicate.write_bytes((self.root / "approval_composition.json").read_bytes())
        self.assertNotEqual(invoke(*self.argv)[0], 0)
        duplicate.unlink()
        path = self.root / "approval_composition.json"
        stale = json.loads(path.read_bytes())
        stale["subject"]["run_attempt"] -= 1
        path.write_text(json.dumps(stale))
        row = next(item for item in self.good["records"] if item["case_id"] == "approval_composition")
        row["evidence_digest"] = digest(path.read_bytes())
        self.index.write_text(json.dumps(self.good))
        self.assertNotEqual(invoke(*self.argv)[0], 0)

    def test_untrusted_artifact_locations(self):
        for location in ("../verdict_matrix.json", "/tmp/test.json", "file:///tmp/test.json", "C:\\untrusted.json",
                         "approval_composition.json", "subdir/../verdict_matrix.json"):
            bad = deepcopy(self.good)
            bad["records"][0]["evidence_location"] = location
            self.index.write_text(json.dumps(bad))
            with self.subTest(location=location):
                self.assertNotEqual(invoke(*self.argv)[0], 0)
        self.index.write_text(json.dumps(self.good))
        path = self.root / "verdict_matrix.json"
        outside = path.rename(self.root.parent / path.name)
        path.hardlink_to(outside)
        self.assertNotEqual(invoke(*self.argv)[0], 0)
        path.unlink()
        try:
            path.symlink_to(outside)
        except OSError as error:
            if sys.platform == "win32" and error.winerror == 1314:
                self.skipTest("creating symbolic links requires Windows developer mode")
            raise
        self.assertNotEqual(invoke(*self.argv)[0], 0)

    def mutation_attempt(self, report):
        raw = json.dumps(report).encode()
        self.original.write_bytes(raw)
        (self.root / "mutations.json").write_bytes(raw)
        self.argv[self.argv.index("--mutations-sha256") + 1] = digest(raw)
        observed = self.write_evidence(self.argv)
        code, summary = invoke(*self.argv, "--index-sha256", digest(self.index.read_bytes()))
        self.assertEqual(code, 1)
        self.assertEqual(summary["status"], observed["status"])
        self.assertEqual(sum(row["exercised"] for row in observed["records"] if row["mode"] == "libtest"), 316)
        return summary, {row["case_id"]: row for row in observed["records"] if row["mode"] == "mutation"}

    def test_bound_mutation_failure_preserves_other_kills_but_never_qualifies(self):
        for status, reason, outcome, built in (
                ("inconclusive", "timeout", "inconclusive", False),
                ("inconclusive", "build_or_launch_failure", "inconclusive", False),
                ("inconclusive", "wrong_mutation_assertion", "inconclusive", True),
                ("failed", "survived", "survived", True)):
            with self.subTest(reason=reason):
                report = json.loads(self.mutation_bytes)
                report.update(status=status, reason=reason)
                row = next(row for row in report["mutations"] if row["mutation_id"] == "timeout")
                row.update(status=status, reason=reason, outcome=outcome, assertion="")
                if not built:
                    row["binary_sha256"] = ""
                summary, rows = self.mutation_attempt(report)
                self.assertEqual((summary["status"], summary["reason"], summary["exercised"]), (status, reason, 319))
                self.assertEqual({name for name, result in rows.items() if result["status"] == "passed"},
                                 MUTANTS.keys() - {"timeout"})
                failed = rows["timeout"]
                self.assertEqual((failed["status"], failed["reason"], failed["binary_sha256"]),
                                 (status, reason, row["binary_sha256"] or None))
                self.assertEqual((failed["exercised"], failed["witnesses"]), (0, {}))
                self.assertNotIn("assertion", failed)
                self.assertEqual(rows["fallback"]["assertion"], "contract: approval_composition apply")
                with self.assertRaises(ValueError):
                    CHECK.check_mutations(report, self.subject, report["runner_sha256"], report["snapshot_sha256"])

    def test_inconclusive_control_cannot_authorize_its_mutants(self):
        report = json.loads(self.mutation_bytes)
        report.update(status="inconclusive", reason="timeout")
        report["controls"][0].update(status="inconclusive", reason="timeout", exercised=0, binary_sha256="")
        for row in report["mutations"][:2]:
            row.update(status="inconclusive", reason="missing_control", outcome="inconclusive", assertion="", binary_sha256="")
        summary, rows = self.mutation_attempt(report)
        self.assertEqual((summary["status"], summary["exercised"]), ("inconclusive", 318))
        for name in ("block_downgrade", "warn_ack_tie"):
            self.assertEqual((rows[name]["reason"], rows[name]["exercised"]), ("missing_control: timeout", 0))
        report["mutations"][0] = json.loads(self.mutation_bytes)["mutations"][0]
        summary, _ = self.mutation_attempt(report)
        self.assertEqual((summary["status"], summary["exercised"]), ("failed", 316))

    def test_unbound_or_malformed_partial_report_never_contributes_kills(self):
        report = json.loads(self.mutation_bytes)
        report.update(status="inconclusive", reason="timeout")
        report["mutations"][-1].update(status="inconclusive", reason="timeout", outcome="inconclusive",
                                       assertion="", binary_sha256="")
        for field, value in (("run_attempt", 3), ("snapshot_sha256", "f" * 64), ("status", "passed"),
                             ("reason", "survived"), ("reason", "private diagnostic"), ("binary_sha256", "a" * 64),
                             ("outcome", "killed"), ("assertion", "contract: approval_composition apply")):
            bad = deepcopy(report)
            if field in bad:
                bad[field] = value
            if field not in bad or field == "reason":
                bad["mutations"][-1][field] = value
            with self.subTest(field=field):
                summary, rows = self.mutation_attempt(bad)
                self.assertEqual((summary["status"], summary["exercised"]), ("failed", 316))
                self.assertNotIn("private", json.dumps(rows))

    def test_mutants_need_independent_controls_and_named_kills(self):
        valid = json.loads(self.mutation_bytes)
        for section, key, value in (("controls", "exercised", 0), ("controls", "status", "skipped"),
                                    ("mutations", "mutation_id", "warn_ack_tie"), ("mutations", "outcome", "survived"),
                                    ("mutations", "case_id", "approval_composition"), ("mutations", "outcome", "inconclusive"),
                                    ("mutations", "binary_sha256", "b" * 64), ("mutations", "assertion", "unrelated")):
            bad = deepcopy(valid)
            bad[section][0][key] = value
            with self.subTest(key=key), self.assertRaises(ValueError):
                CHECK.check_mutations(bad, self.subject, valid["runner_sha256"], valid["snapshot_sha256"])
        for mutant in ("fallback", "timeout"):
            for phase in ("", " check", " evidence", " apply_extra"):
                bad = deepcopy(valid)
                row = next(row for row in bad["mutations"] if row["mutation_id"] == mutant)
                row["assertion"] = "contract: approval_composition" + phase
                with self.subTest(mutant=mutant, phase=phase), self.assertRaises(ValueError):
                    CHECK.check_mutations(bad, self.subject, valid["runner_sha256"], valid["snapshot_sha256"])
        for key in ("source_sha", "run_id", "snapshot_sha256", "runner_sha256", "harness_sha256", "mutations", "controls"):
            bad = deepcopy(valid)
            bad[key] = [] if key in ("controls", "mutations") else "f" * 64
            with self.subTest(key=key), self.assertRaises(ValueError):
                CHECK.check_mutations(bad, self.subject, valid["runner_sha256"], valid["snapshot_sha256"])
        (self.root / "mutations.json").write_bytes(self.mutation_bytes + b"\n")
        self.assertNotEqual(invoke(*self.argv)[0], 0)


class CallerEvidenceTests(unittest.TestCase):
    CORE = "engine::tests::nested_scan_budget_blocks_only_below_the_required_work"
    ONLINE = "online_check_reaches_both_server_guards"
    OFFLINE = "offline_flag_and_env_preserve_user_decisions_and_queue_each_audit_record"

    def setUp(self):
        self.enterContext(chdir(ROOT))
        self.work = Path(self.enterContext(tempfile.TemporaryDirectory())).resolve()
        self.target = self.work / "target"
        self.deps = self.target / "debug" / "deps"
        self.deps.mkdir(parents=True)
        self.root = self.work / "observations"
        self.root.mkdir()
        self.messages = self.work / "cargo.jsonl"
        self.inventory = tomllib.loads(INVENTORY.read_text(encoding="utf-8"))
        self.version = tomllib.loads(Path("Cargo.toml").read_text(encoding="utf-8"))["workspace"]["package"]["version"]
        self.core = self.artifact("tirith-core", "lib", "tirith_core", "src/lib.rs", "tirith_core-123456789abcdef0")
        self.integration = self.artifact("tirith", "test", "offline_effect_contract", "tests/offline_effect_contract.rs",
                                         "offline_effect_contract-123456789abcdef1")
        self.runtime = self.artifact("tirith", "bin", "tirith", "src/main.rs", "tirith", testing=False)
        self.build = [self.core, self.integration, self.runtime, {"reason": "build-finished", "success": True}]
        self.write_messages(self.build)
        self.argv = ["verify", "--scope", "callers", "--bootstrap", "--source-sha", "a" * 40,
                     "--workflow-sha", "c" * 40, "--run-id", "31", "--run-attempt", "2",
                     "--platform", "aarch64-apple-darwin", "--toolchain", "rustc 1.83.0 (fixture)",
                     "--cargo-messages", str(self.messages), "--target-dir", str(self.target),
                     "--output-dir", str(self.root), "--case-id", "scan_work", "--case-id", "offline_dispatch"]
        self.index = self.root / "index.json"

    def artifact(self, package, kind, name, src, filename, testing=True):
        crate = Path.cwd() / "crates" / package
        image = (self.deps if testing else self.deps.parent) / filename
        image.write_bytes(b"inert fixture; verify must never launch this " + filename.encode())
        image.chmod(0o700)
        return {"reason": "compiler-artifact", "manifest_path": str(crate / "Cargo.toml"),
                "package_id": f"path+{crate.as_uri()}#{self.version}",
                "target": {"kind": [kind], "name": name, "src_path": str(crate / src), "test": True},
                "profile": {"test": testing}, "executable": str(image), "filenames": [str(image)]}

    def write_messages(self, rows):
        self.messages.write_bytes(b"".join(json.dumps(row).encode() + b"\n" for row in rows))

    def write_evidence(self, argv, observed=None, unreviewed=()):
        args = CHECK.arguments(argv)
        selected, excluded = CHECK.select_callers(args, unreviewed)
        raw = args.inventory.read_bytes()
        inventory = tomllib.loads(raw.decode())
        subject = CHECK.identity(args, inventory["inventory_version"], digest(raw),
                                 None if args.bootstrap else digest(args.base.read_bytes()))
        subject["selection_sha256"] = digest(CHECK.canonical(selected))
        binaries = CHECK.cargo_binaries(args, selected, subject)
        bindings = CHECK.caller_bindings(selected, binaries, subject)
        if observed is None:
            observed = {"core": (self.CORE,), "offline_effect_contract": (self.ONLINE, self.OFFLINE)}
        for key, tests in observed.items():
            lines = [f"{name}: test" for name in tests] + ["unselected::control: test"]
            listing = {"returncode": 0, "lines": [*lines, f"{len(lines)} tests, 0 benchmarks"]}
            executions = {name: caller_execution(key, name, len(lines)) for name in tests}
            (self.root / f"{key}.json").write_text(json.dumps(
                dict(subject=bindings[key], listing=listing, executions=executions)))
        report = CHECK.report_for(args, subject, CHECK.caller_observations(args, selected, bindings), unreviewed)
        report.update(excluded=excluded, register_status="incomplete",
                      pending=sorted(row["case_id"] for row in inventory["case"] if row["scope"] == "pending"))
        self.index.write_text(json.dumps(report))
        return report

    def test_release_dependency_replay_binds_helper_and_target_manifest(self):
        candidate = self.work / "candidate"
        candidate.mkdir()
        runtime_inputs = (".github/scripts/release-candidate-evidence.py", "fuzz/Cargo.toml")
        with chdir(candidate):
            for source in ("Cargo.toml", "Cargo.lock", "crates/tirith/tests/release_security.rs",
                           ".github/workflows/release.yml", ".github/workflows/fuzz.yml", *runtime_inputs):
                path = Path(source)
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_bytes((ROOT / path).read_bytes())
            release = self.artifact("tirith", "test", "release_security", "tests/release_security.rs",
                                    "release_security-123456789abcdef2")
            self.write_messages([release, self.build[-1]])
            argv = [*self.argv[:-4], "--case-id", "release_dependencies", "--inventory", str(INVENTORY)]
            offset = argv.index("--bootstrap")
            base = self.work / "base.toml"
            base.write_bytes(INVENTORY.read_bytes())
            argv[offset:offset + 1] = ["--base", str(base)]
            self.write_evidence(argv, {"release_security": ("candidate_qualification_rejects_missing_skipped_and_failed_dependencies",)})
            argv.extend(["--index-sha256", digest(self.index.read_bytes())])
            self.assertEqual(invoke(*argv)[0], 0)
            for source in runtime_inputs:
                with self.subTest(source=source):
                    path = Path(source)
                    original = path.read_bytes()
                    path.write_bytes(original + b"\n# altered independently\n")
                    code, result = invoke(*argv)
                    self.assertEqual((code, result["reason"]), (1, "wrong caller artifact identity"))
                    path.write_bytes(original)

    def test_replay_binds_shared_native_helpers_to_each_importing_harness(self):
        targets = {"shell_conformance": ["editor_delivery"], "shell_registration_recovery": ["shell_registration"],
                   "shell_helper_portability": ["receipt_helper_frame"], "shell_session_identity": ["shell_startup"]}
        images = dict.fromkeys(targets, Path(self.core["executable"]))
        images["runtime"] = Path(self.runtime["executable"])
        subject = {"platform": "aarch64-apple-darwin"}
        with chdir(self.work):
            tests = Path("crates/tirith/tests")
            hooks = tests.parent / "assets/shell/lib"
            helpers = tests / "pty_support"
            helpers.mkdir(parents=True)
            hooks.mkdir(parents=True)
            for target in targets:
                path = tests / f"{target}.rs"
                path.write_bytes((ROOT / path).read_bytes())
            for directory, names in ((hooks, ("bash-hook.bash", "fish-hook.fish", "zsh-hook.zsh")),
                                     (helpers, ("mod.rs", "owned.rs", "fixture_helpers.rs"))):
                for name in names:
                    path = directory / name
                    path.write_bytes((ROOT / path).read_bytes())
            original = CHECK.caller_bindings(targets, images, subject)
            for name in ("fixture_helpers.rs", "owned.rs"):
                path = helpers / name
                saved = path.read_bytes()
                path.write_bytes(saved + b"\n// changed helper\n")
                changed = CHECK.caller_bindings(targets, images, subject)
                affected = {key for key in targets if original[key]["harness_sha256"] != changed[key]["harness_sha256"]}
                self.assertEqual(affected, targets.keys() if name == "owned.rs" else targets.keys() - {"shell_session_identity"})
                path.write_bytes(saved)

    def test_each_selected_matrix_replays_only_at_its_exact_caller(self):
        argv, _, _ = self.linux_inputs()
        groups = ("owned_interactions", "receipt_transitions", "diagnostic_inspection", "offline_dispatch", "registered_offline")
        for group in groups:
            argv.extend(["--case-id", group])
        observed = self.linux_witnesses({"case": [r for r in self.inventory["case"] if r["case_id"] in groups]})
        good = self.write_evidence(argv, observed)
        total = sum(map(len, observed.values()))
        self.assertEqual(sum(row["exercised"] for row in good["records"]), total)
        for (key, test), marker in MATRIX_WITNESSES.items():
            path = self.root / f"{key}.json"
            original = path.read_bytes()
            other = next(line for line in MATRIX_WITNESSES.values() if line != marker)
            for replacement in ([], [marker, marker], [other], [marker.rsplit(" ", 1)[0] + " 0"],
                                [marker.rsplit(" ", 1)[0] + " 999"], [" " + marker]):
                data = json.loads(original)
                lines = data["executions"][test]["lines"]
                self.assertEqual(lines[2], marker)
                lines[2:3] = replacement
                raw = json.dumps(data).encode()
                path.write_bytes(raw)
                report = deepcopy(good)
                for row in report["records"]:
                    if row["evidence_location"] == path.name:
                        row["evidence_digest"] = digest(raw)
                self.index.write_text(json.dumps(report))
                with self.subTest(test=test, replacement=replacement):
                    code, summary = invoke(*argv, "--index-sha256", digest(self.index.read_bytes()))
                    self.assertEqual((code, summary["status"], summary["exercised"]),
                                     (1, "failed" if replacement else "missing_evidence", total - 1))
            path.write_bytes(original)

    @unittest.skipUnless(os.name == "posix", "native shell collectors require Unix")
    def test_failed_pty_reports_only_the_selected_test_coordinate(self):
        name = "live_sessions::bash_enter_overlap_logout_and_restart"
        child = self.work / "failed-pty"
        child.write_text(f"""#!/bin/sh
echo 'running 1 test'
echo 'test {name} ... FAILED'
echo "thread 'another_case' panicked at tests/shell_conformance.rs:123:4:"
echo "thread '{name}' panicked at /private/home/tests/shell_conformance.rs:234:5:"
echo "thread '{name}' (9876) panicked at crates/tirith/tests/pty_support/mod.rs:345:6:"
echo 'private diagnostic'
exit 101
""")
        child.chmod(0o700)
        run = CHECK.capture(child, name, target="shell_conformance")
        self.assertEqual(run["lines"], ["running 1 test", f"test {name} ... FAILED",
                                        "PTY failure at pty_support/mod.rs:345"])
        self.assertEqual(CHECK.assess_execution(name, run, 1), ("failed", "libtest failed", 0))

    @unittest.skipUnless(os.name == "posix", "native shell collectors require Unix")
    def test_pty_outer_deadline_allows_delayed_marker_then_stops_after_a_stall(self):
        # Keep the successful PTY and listing deadlines independent of runner
        # load. Scale only the limit that each leg must demonstrably exceed.
        target = "shell_conformance"
        test = "zsh_protocol_v3_delivery_and_ledger_conformance"
        selected = {target: ["editor_delivery", "editor_proofs"], "core": ["scan_work"]}
        listing = [name + ": test" for name in self.linux_witnesses(self.inventory)[target]]
        child = self.work / "inert"
        child.write_text(f"""#!/usr/bin/env python3
import os, sys, time
from pathlib import Path
if any(key.startswith('RUST_TEST_') for key in os.environ):
    sys.exit(3)
if '--list' in sys.argv:
    print(*{listing!r}, sep='\\n')
elif 'verdict_matrix' in sys.argv:
    print('test verdict_matrix ... ignored')
elif {test!r} in sys.argv:
    if Path(__file__).with_suffix('.stall').exists():
        time.sleep(10)
    time.sleep(0.25)
    Path(__file__).with_suffix('.marker').write_text('done')
else:
    Path(__file__).with_suffix('.unexpected').touch()
""")
        child.chmod(0o700)
        bindings = {key: {"scope": "callers"} for key in selected}
        with patch.dict(os.environ, RUST_TEST_NOCAPTURE="1"):
            direct = CHECK.capture(child, "verdict_matrix")
            self.assertEqual(CHECK.assess("verdict_matrix", LISTING, direct)[0], "skipped")
            with patch.object(CHECK, "LIBTEST_TIMEOUT", 0.1):
                delayed = CHECK.capture(child, test, target=target)
                self.assertEqual(delayed, {"returncode": 0, "lines": []})
                self.assertEqual(child.with_suffix(".marker").read_text(), "done")
                child.with_suffix(".marker").unlink()
            child.with_suffix(".stall").touch()
            with patch.object(CHECK, "PTY_TIMEOUT", 1):
                CHECK.collect_callers(self.root, selected, dict.fromkeys(selected, child), bindings)
        records = CHECK.caller_observations(CHECK.arguments(self.argv), selected, bindings)
        self.assertEqual([row["status"] for row in records], ["inconclusive"] * 3)
        self.assertIn("PTY harness timed out", records[0]["reason"])
        for row in records[1:]:
            self.assertIn("not run after PTY timeout", row["reason"])
            self.assertEqual(row["exercised"], 0)
        self.assertFalse(child.with_suffix(".unexpected").exists())
        self.assertFalse(child.with_suffix(".marker").exists())

    def test_native_platform_selection_and_explicit_exclusions(self):
        args = CHECK.arguments(self.argv)
        args.case_id = None
        unix_only = {
            "prompt_terminal", "unpromptable_check", "receipt_transitions", "receipt_recovery",
            "receipt_expiry", "receipt_inheritance", "release_dependencies", "runner_confirmation",
            "receipt_obligations", "receipt_pressure", "terminal_crash", "durable_recovery",
            "recovery_deadline", "registered_offline", "remediation_terminal", "shell_proof", "clock_drift",
            "proof_drift", "session_overlap", "shell_registration", "shell_startup",
            "indefinite_wait", "lost_response", "separate_completion", "editor_delivery", "editor_proofs",
            "sealed_reading", "configuration_generation", "consumption_drift", "receipt_helper_frame",
            "managed_activation", "runner_audit", "live_sessions",
        }
        rows = {r["case_id"]: r for r in self.inventory["case"] if r["scope"] == "callers"}
        self.assertEqual({r["item_id"] for r in rows.values()}, {f"INV-{i:02d}" for i in range(1, 22)})
        for i, platform in enumerate(("x86_64-unknown-linux-gnu", "aarch64-apple-darwin", "x86_64-pc-windows-msvc")):
            args.platform = platform
            selected, excluded = CHECK.select_callers(args)
            groups = {group for names in selected.values() for group in names}
            expected_exclusions = ({"windows_init"}, {"windows_init", "package_identity"}, unix_only | {"package_identity"})[i]
            self.assertEqual(groups, rows.keys() - expected_exclusions)
            self.assertEqual(excluded, dict.fromkeys(expected_exclusions, "not applicable on this platform"))
            self.assertEqual({target: sum(rows[group]["expected_cases"] for group in names)
                              for target, names in selected.items()},
                             {key: counts[i] for key, counts in HOST_COUNTS.items() if counts[i]})
            self.assertIn("suppression_check", selected["receipt_privacy"])
            self.assertEqual(sum(rows[name]["expected_cases"] for name in groups), (243, 242, 168)[i])
            for floor, totals in ((V2_CALLERS, (64, 64, 48)), (V3_CALLERS, (186, 185, 136))):
                additions = rows.keys() - floor
                prior, omitted = CHECK.select_callers(args, additions)
                reviewed = {group for names in prior.values() for group in names}
                self.assertEqual(reviewed, floor - expected_exclusions)
                self.assertEqual(sum(rows[name]["expected_cases"] for name in reviewed), totals[i])
                self.assertEqual(omitted, dict.fromkeys(additions, "independent caller review required") |
                                 dict.fromkeys(floor & expected_exclusions, "not applicable on this platform"))
        for cases in (["receipt_transitions"], ["unknown"], ["scan_work", "scan_work"], ["live_sessions"],
                      ["pwsh_profile_host"], ["pwsh_replacement"], ["scoop_release_transition"], ["live_receipt_words"]):
            args.case_id = cases
            with self.subTest(cases=cases), self.assertRaises(ValueError):
                CHECK.select_callers(args)

    @staticmethod
    def linux_witnesses(inventory):
        # Keep the Cargo target as part of the identity even for older
        # selections; the same Rust path can legitimately occur in two images.
        observed = {}
        for row in inventory["case"]:
            if row["scope"] != "callers" or "linux" not in row["platforms"]:
                continue
            for locator in row["locators"]:
                fields = locator.split()
                key = {"--lib": "core", "--bin": "cli" if fields[5] == "tirith" else "compiler",
                       "--test": fields[5]}[fields[4]]
                observed.setdefault(key, []).append(fields[-2])
        return observed

    def linux_inputs(self):
        # Supply the locked build's named images including an unrelated integration
        # test from the same stream. Never infer success from a compiler message.
        core_tests = {"golden_fixtures", "c19_cross_cutting", "policy_migration_contract",
                      "shell_false_positive_regressions", "security_decisions"}
        images = [*self.build[:-1],
                  self.artifact("tirith", "bin", "tirith", "src/main.rs", "tirith-123456789abcdef2"),
                  self.artifact("tirith", "bin", "tirith-threatdb-compile", "src/bin/tirith_threatdb_compile.rs",
                                "tirith_threatdb_compile-123456789abcdef3")]
        for i, target in enumerate(sorted((HOST_COUNTS.keys() | core_tests) -
                                          {"core", "cli", "compiler", "offline_effect_contract"})):
            package = "tirith-core" if target in core_tests else "tirith"
            images.append(self.artifact(package, "test", target, f"tests/{target}.rs", f"{target}-{i:016x}"))
        self.write_messages([*images, self.build[-1]])
        observed = self.linux_witnesses(self.inventory)
        self.assertEqual({key: len(names) for key, names in observed.items()},
                         {key: counts[0] for key, counts in HOST_COUNTS.items()})
        argv = self.argv[:-4]
        argv[argv.index("--platform") + 1] = "x86_64-unknown-linux-gnu"
        return argv, observed, images

    def test_full_linux_review_requires_both_bin_harnesses_and_every_caller_artifact(self):
        argv, observed, images = self.linux_inputs()
        self.write_evidence(argv, observed)
        code, bootstrap = invoke(*argv, "--index-sha256", digest(self.index.read_bytes()))
        self.assertEqual((code, bootstrap["status"], bootstrap["review_state"]), (0, "incomplete", "bootstrap"))
        self.assertIsNone(bootstrap["base_inventory_sha256"])
        self.assertTrue(bootstrap["whole_host_scope"])
        self.assertEqual((bootstrap["expected"], bootstrap["exercised"]), (243, 243))
        base = self.work / "reviewed.toml"
        base.write_bytes(INVENTORY.read_bytes())
        offset = argv.index("--bootstrap")
        argv[offset:offset + 1] = ["--base", str(base)]
        self.assertNotEqual(invoke(*argv)[0], 0)
        report = self.write_evidence(argv, observed)
        pin = digest(self.index.read_bytes())
        code, summary = invoke(*argv, "--index-sha256", pin)
        self.assertEqual((code, summary["scope"], summary["status"], summary["review_state"]),
                         (0, "callers", "passed", "reviewed"))
        self.assertEqual((summary["index_sha256"], summary["evidence_location"]), (pin, "callers/index.json"))
        self.assertTrue(summary["whole_host_scope"])
        self.assertEqual((summary["expected"], summary["exercised"]), (243, 243))
        self.assertEqual(report["excluded"], {"windows_init": "not applicable on this platform"})
        self.assertEqual((report["register_status"], report["pending"]), ("incomplete", sorted(PENDING)))
        runtime = digest(Path(self.runtime["executable"]).read_bytes())
        for row in report["records"]:
            self.assertEqual(row["evidence_digest"], digest((self.root / row["evidence_location"]).read_bytes()))
            if row["target_name"] in ("native_context", "shell_registration_recovery", "cycle_reader_compatibility",
                                      "shell_conformance", "powershell_activation"):
                self.assertEqual(row["runtime_sha256"], runtime)
        for target in ("cli", "compiler", "core", "native_context", "shell_registration_recovery", "c19_cross_cutting",
                       "shell_conformance", "shell_helper_portability", "powershell_activation"):
            path = self.root / f"{target}.json"
            saved = path.read_bytes()
            path.unlink()
            with self.subTest(target=target):
                self.assertEqual(invoke(*argv, "--index-sha256", pin)[0], 1)
            path.write_bytes(saved)
        self.index.write_text(json.dumps({"scope": "callers", "status": "passed", "records": []}))
        self.assertNotEqual(invoke(*argv, "--index-sha256", digest(self.index.read_bytes()))[0], 0)
        self.write_messages([*images, self.build[-1], *images, self.build[-1]])
        self.assertIn("Cargo stream", invoke(*argv)[1]["reason"])

    def test_additions_run_only_the_independently_reviewed_floor(self):
        argv, observed, _ = self.linux_inputs()
        base = self.work / "base.toml"
        offset = argv.index("--bootstrap")
        argv[offset:offset + 1] = ["--base", str(base)]
        prior = historical_inventory(self.inventory, 2)
        base.write_bytes(inventory_bytes(prior))
        additions = {r["case_id"] for r in self.inventory["case"] if r["scope"] == "callers"} - V2_CALLERS
        report = self.write_evidence(argv, self.linux_witnesses(prior), additions)
        self.assertEqual({r["case_id"] for r in report["records"]}, V2_CALLERS)
        self.assertEqual(len(additions & V3_CALLERS), 37)
        self.assertEqual(len(additions), 67)
        pin = digest(self.index.read_bytes())
        code, summary = invoke(*argv, "--index-sha256", pin)
        self.assertEqual((code, summary["status"], summary["expected"], summary["exercised"]), (0, "incomplete", 64, 64))
        self.assertEqual(summary["unreviewed_callers"], sorted(additions))
        self.assertTrue(summary["whole_reviewed_scope"])
        self.assertFalse(summary["whole_host_scope"])
        self.assertIn("unreviewed", invoke(*argv, "--case-id", "package_identity")[1]["reason"])

        # The checker already knows these tests. Only a separate updated
        # base AND observations rebound to it can cover every Linux witness.
        base.write_bytes(INVENTORY.read_bytes())
        self.assertNotEqual(invoke(*argv, "--index-sha256", pin)[0], 0)
        self.write_evidence(argv, observed)
        code, summary = invoke(*argv, "--index-sha256", digest(self.index.read_bytes()))
        self.assertEqual((code, summary["status"], summary["expected"], summary["exercised"]), (0, "passed", 243, 243))
        self.assertTrue(summary["whole_host_scope"])

    def test_v3_comparison_never_approves_the_v4_additions(self):
        argv, _, _ = self.linux_inputs()
        prior = historical_inventory(self.inventory, 3)
        base = self.work / "historical.toml"
        base.write_bytes(inventory_bytes(prior))
        policy = ["--base", str(base), "--inventory", str(INVENTORY)]
        code, comparison = invoke("compare", *policy)
        self.assertEqual((code, comparison["status"]), (0, "incomplete"))
        additions = {r["case_id"] for r in self.inventory["case"] if r["scope"] == "callers"} - V3_CALLERS
        self.assertEqual(comparison["unreviewed_callers"], sorted(additions))
        self.assertEqual(len(additions), 30)
        offset = argv.index("--bootstrap")
        argv[offset:offset + 1] = policy
        report = self.write_evidence(argv, self.linux_witnesses(prior), additions)
        self.assertEqual({row["case_id"] for row in report["records"]}, V3_CALLERS)
        code, result = invoke(*argv, "--index-sha256", digest(self.index.read_bytes()))
        self.assertEqual((code, result["status"], result["expected"], result["exercised"]), (0, "incomplete", 186, 186))
        self.assertFalse(result["whole_host_scope"])
        self.assertEqual(result["unreviewed_callers"], sorted(additions))
        self.assertIn("unreviewed", invoke(*argv, "--case-id", "live_sessions")[1]["reason"])
        self.index.write_text(json.dumps(dict(report, status="passed", reason="")))
        self.assertNotEqual(invoke(*argv, "--index-sha256", digest(self.index.read_bytes()))[0], 0)

    def test_new_native_witness_requires_execution_not_listing_or_bootstrap(self):
        argv, observed, _ = self.linux_inputs()
        argv.extend(["--case-id", "live_sessions"])
        names = [name for name in observed["shell_conformance"] if name.startswith("live_sessions::")]
        report = self.write_evidence(argv, {"shell_conformance": names})
        code, result = invoke(*argv, "--index-sha256", digest(self.index.read_bytes()))
        self.assertEqual((code, result["status"], result["expected"], result["exercised"]), (0, "incomplete", 6, 6))
        self.assertFalse(result["whole_host_scope"])
        self.index.write_text(json.dumps(dict(report, status="passed", reason="")))
        self.assertNotEqual(invoke(*argv, "--index-sha256", digest(self.index.read_bytes()))[0], 0)
        self.index.write_text(json.dumps(report))
        path = self.root / "shell_conformance.json"
        original = json.loads(path.read_bytes())
        name = "live_sessions::fish_overlap_logout_and_restart"
        for change, status in (("missing", "missing_evidence"), ("ignored", "skipped"), ("skip", "skipped"),
                               ("wrong_name", "failed")):
            data = deepcopy(original)
            runs = data["executions"]
            if change == "missing":
                del runs[name]
            elif change == "ignored":
                runs[name]["lines"][1] = f"test {name} ... ignored"
            elif change == "skip":
                raw = "\n".join([*runs[name]["lines"], "skipping live session: fish unavailable"])
                runs[name]["lines"] = CHECK.protocol_lines(raw.encode(), name, caller=True)
            else:
                runs[name]["lines"][1] = "test fish_overlap_logout_and_restart ... ok"
            path.write_text(json.dumps(data))
            with self.subTest(change=change):
                code, failure = invoke(*argv, "--index-sha256", digest(self.index.read_bytes()))
                self.assertEqual((code, failure["status"], failure["exercised"]), (1, status, 5))

    def test_shell_requirements_override_ambient_certification_and_activation(self):
        inherited = {"PATH": "fixture", "TIRITH_CERTIFY_SHELLS": "", "TIRITH_CERTIFY_FISH": "other",
                     "TIRITH_CERTIFY_BINARY": "replacement", "TIRITH_CERTIFY_HOOK_DIR": "alternate",
                     "TIRITH_NATIVE_PROFILE_EXECUTABLE": "unapproved", "TIRITH_SCOOP_PREVIOUS_EXE": "old",
                     "RUST_TEST_NOCAPTURE": "1"}
        for key, required in (("shell_conformance", "bash,fish,zsh"), ("shell_helper_portability", "fish,zsh")):
            self.assertEqual(CHECK.caller_environment(key, inherited), {"PATH": "fixture", "TIRITH_CERTIFY_SHELLS": required})
        self.assertEqual(CHECK.caller_environment("powershell_activation", inherited), {"PATH": "fixture"})

    def test_future_inventory_cannot_supply_its_own_checker_approval(self):
        argv, observed, _ = self.linux_inputs()
        base, candidate = self.work / "base.toml", self.work / "candidate.toml"
        candidate.write_bytes(inventory_bytes(additive_inventory(self.inventory)))
        policy = ["--base", str(base), "--inventory", str(candidate)]
        offset = argv.index("--bootstrap")
        argv[offset:offset + 1] = policy
        # Neither a proposed addition nor its presence in a later inventory
        # gives this checker an independently selected future_harness.
        for version, source in ((4, INVENTORY), (5, candidate)):
            with self.subTest(base=version):
                base.write_bytes(source.read_bytes())
                code, comparison = invoke("compare", *policy)
                self.assertEqual((code, comparison["unreviewed_callers"]), (0, ["additional_scan"]))
                report = self.write_evidence(argv, observed, ["additional_scan"])
                self.assertEqual(report["excluded"], {"additional_scan": "independent caller review required",
                                                      "windows_init": "not applicable on this platform"})
                self.assertEqual(len(report["records"]), 95)
                self.assertEqual(report["pending"], sorted(PENDING))
                code, result = invoke(*argv, "--index-sha256", digest(self.index.read_bytes()))
                self.assertEqual((code, result["status"], result["exercised"]), (0, "incomplete", 243))
                self.assertFalse(result["whole_host_scope"])
                self.assertIn("unreviewed", invoke(*argv, "--case-id", "additional_scan")[1]["reason"])
                self.index.write_text(json.dumps(dict(report, status="passed", reason="")))
                self.assertNotEqual(invoke(*argv, "--index-sha256", digest(self.index.read_bytes()))[0], 0)
                (self.root / "core.json").unlink()
                code, result = invoke(*argv, "--index-sha256", digest(self.index.read_bytes()))
                self.assertEqual((code, result["status"], result["exercised"]), (1, "missing_evidence", 143))

    def test_unavailable_shell_is_not_a_positive_witness(self):
        name = "fish_fresh_hook_session_is_independent_and_double_source_is_stable"
        raw = (f"running 1 test\ntest {name} ... ok\nsuccesses:\n---- {name} stdout ----\n"
               "skipping session initialization: fish unavailable\n"
               "test result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; 3 filtered out; finished in 0.01s\n")
        lines = CHECK.protocol_lines(raw.encode(), name, caller=True)
        status, _, count = CHECK.assess_execution(name, {"returncode": 0, "lines": lines}, 4)
        self.assertEqual((status, count), ("skipped", 0))

    def test_exact_subset_and_native_artifact_replay(self):
        report = self.write_evidence(self.argv)
        code, summary = invoke(*self.argv, "--index-sha256", digest(self.index.read_bytes()))
        self.assertEqual((code, summary["status"]), (0, "incomplete"))
        self.assertFalse(summary["whole_host_scope"])
        self.assertEqual({row["case_id"]: row["exercised"] for row in report["records"]},
                         {"scan_work": 1, "offline_dispatch": 2})
        offline = next(row for row in report["records"] if row["case_id"] == "offline_dispatch")
        self.assertEqual(offline["witnesses"], {self.ONLINE: 1, self.OFFLINE: 1})
        self.assertEqual(offline["runtime_sha256"], digest(Path(self.runtime["executable"]).read_bytes()))
        self.assertIn("offline_io", report["pending"])
        self.assertIn("receipt_transitions", report["excluded"])
        self.assertEqual(invoke(*self.argv[:-4], *self.argv[-2:], *self.argv[-4:-2])[0], 0)
        self.assertNotEqual(invoke(*self.argv[:-2])[0], 0)
        self.assertNotEqual(invoke(*self.argv[:-4])[0], 0)
        self.assertNotEqual(invoke(*self.argv, "--index-sha256", "0" * 64)[0], 0)
        base = self.work / "separate-reviewed.toml"
        base.write_bytes(INVENTORY.read_bytes())
        reviewed = ["--base" if item == "--bootstrap" else item for item in self.argv]
        reviewed.insert(reviewed.index("--base") + 1, str(base))
        self.assertNotEqual(invoke(*reviewed)[0], 0, "bootstrap observations cannot be promoted")
        result = self.write_evidence(reviewed)
        self.assertEqual((invoke(*reviewed)[0], result["status"], result["register_status"]), (0, "passed", "incomplete"))
        self.assertFalse(invoke(*reviewed, "--index-sha256", digest(self.index.read_bytes()))[1]["whole_host_scope"])

    @staticmethod
    def image_at(artifact, path):
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(Path(artifact["executable"]).read_bytes())
        path.chmod(0o700)
        return dict(artifact, executable=str(path), filenames=[str(path)])

    def test_native_cargo_layouts_replay_each_harness_and_distinct_runtime(self):
        cli = self.artifact("tirith", "bin", "tirith", "src/main.rs", "tirith-123456789abcdef2")
        compiler = self.artifact("tirith", "bin", "tirith-threatdb-compile", "src/bin/tirith_threatdb_compile.rs",
                                 "tirith_threatdb_compile-123456789abcdef3")
        groups = ("scan_work", "offline_dispatch", "approval_refusals", "go_projection")
        observed = self.linux_witnesses({"case": [row for row in self.inventory["case"] if row["case_id"] in groups]})
        debug = self.target / "debug"
        for platform, suffix in (("aarch64-apple-darwin", ""), ("x86_64-pc-windows-msvc", ".exe")):
            argv = [*self.argv, "--case-id", "approval_refusals", "--case-id", "go_projection"]
            argv[argv.index("--platform") + 1] = platform
            for layout in ("deps", "build"):
                with self.subTest(platform=platform, layout=layout):
                    images = []
                    for artifact, package in ((self.core, "tirith-core"), (self.integration, "tirith"),
                                              (cli, "tirith"), (compiler, "tirith")):
                        filename = Path(artifact["executable"]).name + suffix
                        unit = Path(artifact["executable"]).name.rsplit("-", 1)[1]
                        if layout == "build":
                            package_dir = debug / "build" / package
                            tail = Path(unit) / "out" / filename
                            row = self.image_at(artifact, package_dir / tail)
                            # The executable can mix separators even when filenames does not.
                            row["executable"] = f"{package_dir}/{tail}"
                        else:
                            row = self.image_at(artifact, self.deps / filename)
                        images.append(row)
                    runtime = self.image_at(self.runtime, debug / ("tirith" + suffix))
                    self.write_messages([*images, runtime, self.build[-1]])
                    report = self.write_evidence(argv, observed)
                    code, summary = invoke(*argv, "--index-sha256", digest(self.index.read_bytes()))
                    self.assertEqual((code, summary["status"]), (0, "incomplete"))
                    records = {row["case_id"]: row for row in report["records"]}
                    self.assertEqual(records.keys(), set(groups))
                    for group, image in zip(groups, images, strict=True):
                        self.assertEqual(records[group]["binary_sha256"], digest(Path(image["executable"]).read_bytes()))
                    self.assertEqual(records["offline_dispatch"]["runtime_sha256"],
                                     digest(Path(runtime["executable"]).read_bytes()))
                    self.assertIsNone(records["approval_refusals"]["runtime_sha256"])

    def test_native_cargo_unit_paths_reject_wrong_identity_and_extra_components(self):
        args = CHECK.arguments(self.argv)
        selected, _ = CHECK.select_callers(args)
        debug = self.target / "debug"
        unit = "123456789abcdef0"
        name = "tirith_core-" + unit
        package = debug / "build" / "tirith-core"
        out = package / unit / "out"
        for index, path in (
                (0, package / "123456789abcdef1" / "out" / name),
                (0, package / unit.upper() / "out" / name),
                (0, package / unit[:-1] / "out" / name[:-1]),
                (0, package / unit.upper() / "out" / name.upper()),
                (0, debug / "build" / "tirith" / unit / "out" / name),
                (0, debug / "build" / "tirith_core" / unit / "out" / name),
                (0, out / "extra" / name), (0, out / "extra" / ".." / name),
                (0, out / (name + ".exe")), (0, out / (name + ".pdb")),
                (0, out / ("tirith-core-" + unit)), (0, debug / name),
                (2, debug / "deps" / "tirith"), (2, debug / "build" / "tirith" / unit / "out" / "tirith"),
                (2, debug / "build" / "tirith" / unit / "out" / ("tirith-" + unit))):
            rows = self.build.copy()
            rows[index] = self.image_at(rows[index], path)
            self.write_messages(rows)
            with self.subTest(path=path), self.assertRaises(CHECK.ContractError):
                CHECK.cargo_binaries(args, selected, {"version": self.version})

        valid = self.image_at(self.core, out / name)
        duplicate = dict(valid, filenames=[valid["executable"], (out / name).as_posix()])
        for rows in ([duplicate, *self.build[1:]], [valid, *self.build]):
            self.write_messages(rows)
            with self.assertRaises(CHECK.ContractError):
                CHECK.cargo_binaries(args, selected, {"version": self.version})

    def test_native_cargo_unit_output_cannot_redirect_outside_target(self):
        args = CHECK.arguments(self.argv)
        selected, _ = CHECK.select_callers(args)
        out = self.target / "debug" / "build" / "tirith-core" / "123456789abcdef0" / "out"
        out.parent.mkdir(parents=True)
        outside = self.work / "outside"
        name = Path(self.core["executable"]).name
        self.image_at(self.core, outside / name)
        if os.name == "nt":
            import _winapi
            _winapi.CreateJunction(str(outside), str(out))
        else:
            out.symlink_to(outside, target_is_directory=True)
        image = str(out / name)
        self.write_messages([dict(self.core, executable=image, filenames=[image]), *self.build[1:]])
        with self.assertRaises(CHECK.ContractError):
            CHECK.cargo_binaries(args, selected, {"version": self.version})

    def test_build_requires_a_unique_exact_native_image_and_completed_stream(self):
        args = CHECK.arguments(self.argv)
        selected, _ = CHECK.select_callers(args)
        alternative = self.artifact("tirith", "bin", "tirith", "src/main.rs", "tirith-123456789abcdef2")
        wrong = [dict(self.core, manifest_path=self.integration["manifest_path"]),
                 dict(self.core, package_id=self.integration["package_id"]),
                 dict(self.core, target=dict(self.core["target"], kind=["bin"])),
                 dict(self.core, target=dict(self.core["target"], name="other")),
                 dict(self.core, target=dict(self.core["target"], src_path=alternative["target"]["src_path"])),
                 dict(self.core, profile={"test": False}), dict(self.core, profile={"test": 1}),
                 dict(self.core, filenames=[]),
                 dict(self.core, executable=alternative["executable"], filenames=alternative["filenames"])]
        outside = self.work / Path(self.core["executable"]).name
        outside.write_bytes(b"inert image outside the native target")
        outside.chmod(0o700)
        wrong.append(dict(self.core, executable=str(outside), filenames=[str(outside)]))
        corrupt = [[row, *self.build[1:]] for row in wrong]
        corrupt.extend(([self.core, *self.build], self.build[1:], self.build[:-1], [*self.build, self.core],
                        [self.core, self.integration, self.build[-1]],
                        [*self.build[:-1], {"reason": "build-finished", "success": False}]))
        for i, rows in enumerate(corrupt):
            self.write_messages(rows)
            with self.subTest(change=i), self.assertRaises(ValueError):
                CHECK.cargo_binaries(args, selected, {"version": self.version})

    def test_compiler_target_must_not_resolve_to_cli_bin(self):
        args = CHECK.arguments(self.argv)
        args.case_id = ["go_projection"]
        selected, _ = CHECK.select_callers(args)
        compiler = self.artifact("tirith", "bin", "tirith-threatdb-compile", "src/bin/tirith_threatdb_compile.rs",
                                 "tirith_threatdb_compile-123456789abcdef2")
        self.write_messages([compiler, self.build[-1]])
        subject = {"version": self.version}
        self.assertEqual(CHECK.cargo_binaries(args, selected, subject), {"compiler": Path(compiler["executable"])})
        other = self.artifact("tirith", "bin", "tirith", "src/main.rs", "tirith-123456789abcdef3")
        self.write_messages([dict(compiler, executable=other["executable"], filenames=other["filenames"]), self.build[-1]])
        with self.assertRaises(ValueError):
            CHECK.cargo_binaries(args, selected, subject)

    def test_zero_skipped_duplicate_missing_and_lookalike_test_observations(self):
        self.write_evidence(self.argv)
        path = self.root / "offline_effect_contract.json"
        original = json.loads(path.read_bytes())
        for change, expected in (("skipped", "skipped"), ("missing", "missing_evidence"), ("wrong", "failed"),
                                 ("duplicate", "failed"), ("zero", "failed"), ("filtered", "failed"),
                                 ("extra", "failed"), ("timeout", "inconclusive"), ("duplicate_list", "failed"),
                                 ("wrong_list", "failed"), ("bad_summary", "failed")):
            data = deepcopy(original)
            runs = data["executions"]
            lines = runs[self.ONLINE]["lines"]
            listing = data["listing"]["lines"]
            if change == "skipped":
                lines[1] = f"test {self.ONLINE} ... ignored"
            elif change == "missing":
                del runs[self.ONLINE]
            elif change == "wrong":
                lines[1] = f"test other::{self.ONLINE} ... ok"
            elif change == "duplicate":
                lines.insert(1, lines[1])
            elif change == "zero":
                lines[0] = "running 0 tests"
            elif change == "filtered":
                lines[2] = lines[2].replace("2 filtered", "1 filtered")
            elif change == "extra":
                runs["other::" + self.ONLINE] = runs[self.ONLINE]
            elif change == "timeout":
                runs[self.ONLINE] = {"error": "timeout"}
            elif change == "duplicate_list":
                listing[2] = listing[1]
            elif change == "wrong_list":
                listing[0] = "other::" + listing[0]
            else:
                listing[-1] = "2 tests, 0 benchmarks"
            path.write_text(json.dumps(data))
            with self.subTest(change=change):
                code, result = invoke(*self.argv)
                self.assertEqual((code, result["status"]), (1, expected))

    def test_target_binding_includes_runtime_messages_and_attempt(self):
        report = self.write_evidence(self.argv)
        for field, value in (("target_kind", "bin"), ("target_name", "tirith"), ("package", "tirith"),
                             ("run_attempt", 1), ("exercised", 0), ("witnesses", {})):
            bad = deepcopy(report)
            next(row for row in bad["records"] if row["case_id"] == "scan_work")[field] = value
            self.index.write_text(json.dumps(bad))
            with self.subTest(field=field):
                self.assertNotEqual(invoke(*self.argv)[0], 0)
        self.index.write_text(json.dumps(report))
        self.write_messages([self.integration, self.core, *self.build[2:]])
        self.assertNotEqual(invoke(*self.argv)[0], 0, "do not reuse a previous build stream")
        self.write_messages(self.build)
        for subject in (self.runtime, self.core, self.integration):
            image = Path(subject["executable"])
            data = image.read_bytes()
            image.write_bytes(b"changed image")
            self.assertNotEqual(invoke(*self.argv)[0], 0)
            image.write_bytes(data)

    def test_rehashed_artifact_from_wrong_target_is_not_a_witness(self):
        report = self.write_evidence(self.argv)
        path = self.root / "core.json"
        other = json.loads((self.root / "offline_effect_contract.json").read_bytes())
        forged = json.loads(path.read_bytes())
        forged["subject"] = other["subject"]
        path.write_text(json.dumps(forged))
        row = next(row for row in report["records"] if row["case_id"] == "scan_work")
        row["evidence_digest"] = digest(path.read_bytes())
        self.index.write_text(json.dumps(report))
        self.assertNotEqual(invoke(*self.argv)[0], 0)


if __name__ == "__main__":
    unittest.main()
