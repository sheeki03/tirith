#!/usr/bin/env python3
"""Offline GitHub metadata and isolated rehearsal fixtures. Never release evidence."""

from contextlib import redirect_stderr, redirect_stdout
import hashlib
import importlib.util
import io
import json
from pathlib import Path
import tempfile
import unittest


SPEC = importlib.util.spec_from_file_location("controls", Path(__file__).with_name("check-release-controls.py"))
CONTROLS = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(CONTROLS)
HEAD, PR, MOVED = "a" * 40, "b" * 40, "c" * 40
REPO = "sheeki03/tirith"
START = "2025-02-01T00:00:00Z"
END = "2025-02-01T01:00:00Z"
RUST_UPLOAD = "11111111-1111-4111-8111-111111111111"
ACTIONS_UPLOAD = "22222222-2222-4222-8222-222222222222"


def generation(sequence, fmt, status):
    return {"sequence": sequence, "cold_format": fmt, "verified": {"primary": sequence, "fallback": sequence},
            "commits": [[{"filename": "threatdb-manifest.json", "status": "modified"}],
                        [{"filename": "threatdb-index-v2.json", "status": status}]]}


def stopped(at, outcome):
    return {"observed_sha": at, "final_sha": at, "commits": [], "pruned": False, "outcome": outcome}


def snapshot():
    # These two records are independent of the read-only API projections.
    exercise = {
        "source_sha": HEAD, "status": "passed", "route": "checked_change", "independent_validation": "passed",
        "watcher": {"valid": "artifact_only", "stale": "no_proposal", "permissions": {"contents": "read"},
                    "signing_credentials": False, "writes": []},
        "previous_sequence": 6,
        "publish": generation(7, 2, "added"),
        "rollback": {**generation(8, 1, "removed"), "disabled_before_drain": True,
                     "retired": ["fallback", "primary"], "index_http": {"primary": 404, "fallback": 404},
                     "retained_signed_baseline": 7, "baseline_assets_verified": True},
        "concurrent_head": stopped(MOVED, "refused"), "failure": stopped(HEAD, "held_for_reconciliation"),
        "unrelated_change": stopped(HEAD, "refused"),
    }
    review = {
        "source_sha": HEAD, "pr_head_sha": PR, "response_owner_id": 12,
        "access": "passed", "noise": "passed", "credential_boundaries": "passed", "reviewer_availability": "passed",
        "required_checks": ["Rustfmt", "Workflow and ThreatDB fixtures"],
        "tag_maintainers": [{"actor_type": "RepositoryRole", "actor_id": 5, "bypass_mode": "always"}],
        "release_reviewers": [{"type": "User", "id": 12}],
    }
    docs = {
        "review": review, "exercise": exercise, "observed": END,
        "repository": {"full_name": REPO, "default_branch": "main", "security_and_analysis": {
            "secret_scanning": {"status": "enabled"}, "secret_scanning_push_protection": {"status": "enabled"}}},
        "reporting": {"enabled": True}, "alerts": 204, "updates": {"enabled": True, "paused": False},
        "main": {"name": "main", "sha": HEAD, "protected": True,
                 "checks": {"enforcement_level": "off", "contexts": [], "checks": []}},
        "rules": [{"type": "required_status_checks", "ruleset_id": 17, "parameters": {"required_status_checks": [
            {"context": "Rustfmt", "integration_id": 15368},
            {"context": "Workflow and ThreatDB fixtures", "integration_id": 15368}]}}],
        "branch-17": {"id": 17, "target": "branch", "source": REPO, "enforcement": "active", "bypass_actors": []},
        "tag": {"id": 18, "target": "tag", "source": REPO, "enforcement": "active",
                "conditions": {"ref_name": {"include": ["refs/tags/v*"], "exclude": []}},
                "rules": [{"type": kind} for kind in ("creation", "update", "deletion")],
                "bypass_actors": [{"actor_type": "RepositoryRole", "actor_id": 5, "bypass_mode": "always"}]},
        "release": {"name": "release", "can_admins_bypass": False, "protection_rules": [
            {"type": "required_reviewers", "prevent_self_review": True, "reviewers": [{"type": "User", "id": 12}]}],
            "deployment_branch_policy": {"protected_branches": False, "custom_branch_policies": True}},
        "policies": {"total_count": 1, "branch_policies": [{"type": "tag", "name": "v*"}]},
        "codeql-uploads": [{"job_id": 231, "sarif_id": RUST_UPLOAD}, {"job_id": 232, "sarif_id": ACTIONS_UPLOAD}],
        "analyses": [{"id": ident, "sarif_id": upload, "tool": {"name": "CodeQL", "version": "2.25.0"},
                      "ref": "refs/heads/main",
                      "commit_sha": HEAD, "analysis_key": ".github/workflows/codeql.yml:analyze",
                      "category": "/language:" + language, "created_at": "2025-02-01T00:30:00Z",
                      "rules_count": 35, "results_count": 0, "error_free": True, "warning_free": True}
                     for ident, language, upload in ((51, "rust", RUST_UPLOAD), (52, "actions", ACTIONS_UPLOAD))],
    }
    for ident, kind, source in ((21, "push", HEAD), (22, "pull_request", PR), (23, "codeql", HEAD)):
        docs[kind] = {"id": ident, "run_attempt": 2, "event": "push" if kind == "codeql" else kind,
                      "repository": REPO, "head_branch": "feature" if source == PR else "main", "head_sha": source,
                      "path": ".github/workflows/codeql.yml" if kind == "codeql" else ".github/workflows/ci.yml",
                      "bases": [{"ref": "main", "sha": PR}] if source == PR else [], "status": "completed",
                      "conclusion": "success", "run_started_at": START, "updated_at": END}
        names = ["Analyze (rust)", "Analyze (actions)"] if kind == "codeql" else review["required_checks"]
        docs[kind + "-jobs"] = {"total_count": len(names), "jobs": [
            {"id": ident * 10 + index, "name": name, "run_id": ident, "run_attempt": 2, "head_sha": source,
             "status": "completed", "conclusion": "success"} for index, name in enumerate(names, 1)]}
    return docs


class ReleaseControls(unittest.TestCase):
    def check(self, docs, expected, raw=None, missing=None):
        with tempfile.TemporaryDirectory() as root:
            encoded = {key: json.dumps(value) for key, value in docs.items() if key != "review"}
            digest = hashlib.sha256(encoded["exercise"].encode()).hexdigest()
            encoded["review"] = json.dumps({"exercise_sha256": digest, **docs["review"]})
            encoded.update(raw or {})
            if missing:
                del encoded[missing]
            for name, content in encoded.items():
                (Path(root) / (name + ".json")).write_text(content, encoding="utf-8")
            out = io.StringIO()
            with redirect_stdout(out), redirect_stderr(out):
                status = CONTROLS.main([root, "--head", HEAD, "--since", START])
            self.assertEqual(status, expected, out.getvalue())
            self.assertEqual("passed:" in out.getvalue(), expected == 0)
            return out.getvalue()

    def reject(self, cases):
        for field, value in cases:
            with self.subTest(field=field, value=value):
                docs = snapshot()
                target = docs
                *parents, key = field.split(".")
                for name in parents:
                    target = target[int(name) if name.isdigit() else name]
                target[key] = value
                self.check(docs, 1)

    def test_observed_required_jobs_with_ruleset_or_classic_protection(self):
        self.check(snapshot(), 0)
        docs = snapshot()
        docs["rules"] = []
        names = docs["review"]["required_checks"]
        docs["main"]["checks"] = {"enforcement_level": "everyone", "contexts": names,
                                  "checks": [{"context": n, "app_id": 15368} for n in names]}
        self.check(docs, 0)
        docs["main"]["checks"]["enforcement_level"] = "non_admins"
        self.check(docs, 1)

    def test_missing_redacted_duplicate_and_stale_evidence(self):
        for missing in ("review", "reporting", "analyses", "codeql-jobs", "codeql-uploads",
                        "exercise", "policies", "branch-17"):
            self.assertIn("missing_evidence", self.check(snapshot(), 1, missing=missing))
        self.assertNotIn("private-detail", self.check(snapshot(), 1, {
            "reporting": '{"enabled":"private-detail","enabled":true}'}))
        self.reject([("repository.full_name", "other/fork"), ("main.sha", MOVED), ("main.protected", False),
                     ("observed", "2024-01-01T00:00:00Z"), ("review.noise", "inconclusive"),
                     ("review.response_owner_id", True), ("review.exercise_sha256", None),
                     ("review.exercise_sha256", "0" * 64), ("review.credential_boundaries", "skipped")])

    def test_security_settings_are_not_inferred_from_access_or_static_configuration(self):
        self.reject([("reporting.enabled", 1), ("reporting.enabled", False), ("alerts", 200), ("alerts", 404),
                     ("updates.enabled", False), ("updates.paused", True), ("updates", {"enabled": True}),
                     ("repository.security_and_analysis", None),
                     ("repository.security_and_analysis.secret_scanning.status", "disabled"),
                     ("repository.security_and_analysis.secret_scanning_push_protection.status", "unknown")])

    def test_required_jobs_must_run_on_each_event_and_attempt(self):
        self.reject([("rules", []), ("rules.0.type", "merge_queue"), ("branch-17.bypass_actors", None),
                     ("branch-17.bypass_actors", [{"actor_type": "Integration", "actor_id": 15368}]),
                     ("rules.0.parameters.required_status_checks.0.integration_id", -1),
                     ("review.required_checks", ["Rustfmt"]), ("push.event", "workflow_dispatch"),
                     ("push.path", ".github/workflows/release.yml"), ("pull_request.bases.0.ref", "other"),
                     ("pull_request.head_sha", MOVED), ("pull_request-jobs.jobs.0.name", "other"),
                     ("pull_request-jobs.jobs.1.conclusion", "skipped"), ("push-jobs.jobs.0.run_attempt", 1),
                     ("push-jobs.jobs.1.head_sha", PR), ("push-jobs.total_count", 3)])

    def test_codeql_and_ci_must_agree_on_run_identity(self):
        docs = snapshot()
        self.reject([("codeql.id", docs[kind]["id"]) for kind in ("pull_request", "push")])

        docs["codeql"] = docs["push"].copy()
        jobs = docs["push-jobs"]["jobs"]
        jobs.extend({**job, "run_id": docs["push"]["id"]} for job in docs["codeql-jobs"]["jobs"])
        docs["push-jobs"]["total_count"] = len(jobs)
        docs["codeql-jobs"] = {"total_count": len(jobs), "jobs": [job.copy() for job in jobs]}
        for row in docs["analyses"]:
            row["analysis_key"] = docs["push"]["path"] + ":analyze"
        self.check(docs, 0)
        docs["codeql"]["run_attempt"] += 1
        for job in docs["codeql-jobs"]["jobs"]:
            job["run_attempt"] = docs["codeql"]["run_attempt"]
        self.check(docs, 1)

    def test_codeql_uploads_bind_each_analysis_despite_overlapping_runs(self):
        docs = snapshot()
        docs["codeql-uploads"].reverse()
        self.check(docs, 0)
        # A second run of this workflow on the same SHA uploaded Rust in the
        # same time window. There are still exactly two distinct languages.
        docs["analyses"][0].update(id=53, sarif_id="33333333-3333-4333-8333-333333333333")
        self.check(docs, 1)

    def test_codeql_upload_owner_must_pass_on_the_exact_attempt(self):
        self.reject([("codeql-uploads.0.job_id", 211), ("codeql-uploads.1.job_id", True),
                     ("codeql-jobs.total_count", 3), ("codeql-jobs.jobs.1.id", 231),
                     ("codeql-jobs.jobs.0.run_id", 24), ("codeql-jobs.jobs.1.run_attempt", 1),
                     ("codeql-jobs.jobs.1.head_sha", PR), ("codeql-jobs.jobs.0.status", "in_progress"),
                     ("codeql-jobs.jobs.1.conclusion", "skipped")])

    def test_codeql_rejects_missing_redacted_or_reused_uploads(self):
        self.reject([("codeql-uploads", []), ("codeql-uploads.0.sarif_id", None),
                     ("codeql-uploads.1.sarif_id", RUST_UPLOAD), ("analyses.1.sarif_id", RUST_UPLOAD)])
        for source in ("analyses", "codeql-uploads"):
            docs = snapshot()
            del docs[source][0]["sarif_id"]
            self.check(docs, 1)
        docs = snapshot()
        docs["analyses"][0]["sarif_id"] = docs["codeql-uploads"][0]["sarif_id"] = "redacted"
        self.check(docs, 1)

    def test_uploader_or_prior_codeql_run_is_not_both_language_analyses(self):
        self.reject([("analyses", []), ("analyses.0.category", "/language:actions"), ("analyses.1.id", 51),
                     ("analyses.1.analysis_key", ".github/workflows/other.yml:upload"),
                     ("analyses.0.tool.name", "upload-sarif"), ("analyses.1.commit_sha", PR),
                     ("analyses.0.created_at", "2025-01-31T23:59:59Z"), ("analyses.0.rules_count", 0),
                     ("analyses.1.error_free", False), ("codeql.conclusion", "cancelled")])

    def test_release_requires_one_explicit_self_review_prohibition(self):
        self.reject([("release.protection_rules.0.prevent_self_review", value)
                     for value in (False, None, 1, "true", "redacted")])
        docs = snapshot()
        rules = docs["release"]["protection_rules"]
        rules.append(rules[0].copy())
        self.check(docs, 1)
        rules.pop()
        del rules[0]["prevent_self_review"]
        self.check(docs, 1)

    def test_release_requires_protected_tags_and_a_reviewed_tag_only_environment(self):
        self.reject([("tag.target", "branch"), ("tag.enforcement", "evaluate"), ("tag.rules.2.type", "creation"),
                     ("tag.conditions.ref_name.exclude", ["refs/tags/v1*"]), ("tag.bypass_actors", None),
                     ("release.can_admins_bypass", True), ("release.protection_rules.0.reviewers", []),
                     ("release.deployment_branch_policy.custom_branch_policies", False), ("policies.total_count", 2),
                     ("policies.branch_policies.0.type", "branch"), ("policies.branch_policies.0.name", "*")])
        docs = snapshot()
        docs["tag"]["bypass_actors"] = docs["review"]["tag_maintainers"] = [
            {"actor_type": "Integration", "actor_id": 15368, "bypass_mode": "always"}]
        self.check(docs, 1)

    def test_rehearsal_rejects_unchecked_writes_lost_updates_and_incomplete_retirement(self):
        self.reject([("exercise.source_sha", PR), ("exercise.route", "direct_push"),
                     ("exercise.independent_validation", "skipped"), ("exercise.watcher.stale", "artifact_only"),
                     ("exercise.watcher.permissions.contents", "write"), ("exercise.watcher.writes", ["refresh_pr"]),
                     ("exercise.publish.commits.0.0.filename", "NOTICE"), ("exercise.publish.verified.fallback", 6),
                     ("exercise.concurrent_head.final_sha", HEAD), ("exercise.failure.pruned", True),
                     ("exercise.unrelated_change.outcome", "published"), ("exercise.rollback.sequence", 7),
                     ("exercise.rollback.commits.1.0.status", "modified"), ("exercise.rollback.index_http.primary", 200),
                     ("exercise.rollback.retired", ["primary", "fallback"]), ("exercise.rollback.cold_format", 2),
                     ("exercise.rollback.retained_signed_baseline", 6), ("exercise.rollback.baseline_assets_verified", False)])


if __name__ == "__main__":
    unittest.main()
