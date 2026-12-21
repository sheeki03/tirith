#!/usr/bin/env python3
r"""Check a private, operator-supplied snapshot. No GitHub access or release authority.

Collect separately in a NEW private directory (Bash, gh and jq). Set head to the
pinned main SHA, tag_rule to the reviewed ruleset ID, and push, pull_request and
codeql to actual Actions run IDs. Use GETs only; do not dispatch or retry runs.
Missing access (including redacted bypass actors) is a hold, not an empty list.

  set -euo pipefail; umask 077
  get() { gh api --method GET "repos/sheeki03/tirith$1" "${@:2}"; }
  get '' | jq '{full_name,default_branch,security_and_analysis}' > repository.json
  get /private-vulnerability-reporting > reporting.json
  get /vulnerability-alerts -i | awk 'NR==1 {print $2}' > alerts.json
  get /automated-security-fixes > updates.json
  get '/rules/branches/main?per_page=100' --paginate | jq -s 'add | map({type,ruleset_id,parameters})' > rules.json
  for id in $(jq -r 'map(.ruleset_id) | unique[]' rules.json); do
    get "/rulesets/$id" | jq '{id,source,target,enforcement,bypass_actors}' > "branch-$id.json"
  done
  get "/rulesets/$tag_rule" | jq '{id,source,target,enforcement,bypass_actors,conditions,rules}' > tag.json
  get /environments/release | jq '{name,can_admins_bypass,deployment_branch_policy,protection_rules:
    [.protection_rules[] | select(.type=="required_reviewers") |
      {type,prevent_self_review,reviewers:[.reviewers[]|{type,id:.reviewer.id}]}]}' > release.json
  get /environments/release/deployment-branch-policies | jq '{total_count,branch_policies:[.branch_policies[]|{type,name}]}' > policies.json
  for event in push pull_request codeql; do
    get "/actions/runs/${!event}" | jq '{id,run_attempt,event,head_sha,head_branch,path,status,conclusion,
      repository:.repository.full_name,run_started_at,updated_at,bases:[.pull_requests[]|{ref:.base.ref,sha:.head.sha}]}' > "$event.json"
    attempt=$(jq -er .run_attempt "$event.json")
    get "/actions/runs/${!event}/attempts/$attempt/jobs?per_page=100" | jq '{total_count,jobs:
      [.jobs[]|{id,name,run_id,run_attempt,head_sha,status,conclusion}]}' > "$event-jobs.json"
  done
  # Collect codeql-uploads.json independently (below). If the CodeQL uploader
  # recorded its result in a job's log, inspect that job privately:
  # get "/actions/jobs/$job_id/logs" > "$job_id.log"
  get '/code-scanning/analyses?tool_name=CodeQL&ref=refs%2Fheads%2Fmain&per_page=100' | jq --arg sha "$head" --slurpfile run codeql.json '
    [.[]|select(.commit_sha==$sha and .created_at>=$run[0].run_started_at and .created_at<=$run[0].updated_at)|
      {id,sarif_id,tool,ref,commit_sha,analysis_key,category,created_at,rules_count,results_count,
      error_free:(.error==""),warning_free:(.warning=="")}]' > analyses.json
  get /branches/main | jq '{name,protected,sha:.commit.sha,checks:.protection.required_status_checks}' > main.json
  date -u '+"%Y-%m-%dT%H:%M:%SZ"' > observed.json

Supply codeql-uploads.json as two private {job_id, sarif_id} records in a
JSON array. Pair each numeric Actions job ID with the upload UUID from the
original CodeQL uploader result retained for that job (e.g. its sarif-id
output). The analyses API supplies sarif_id, not an Actions run/attempt.
Never derive these pairs from analyses, timestamps or workflow names. If
either job's upload evidence is missing, redacted or ambiguous, hold.

Supply review.json from the independent owner review and exercise.json from the
isolated publication/watcher rehearsal (see test-release-controls.py for fields).
Review the actual check inventory, role membership, reviewer availability, alert
access/noise, credential boundaries and exercise digest. Never use test data as
proof. --since is the start of the operator's evidence window (UTC). Recollect
if settings, source or runs change. This checks consistency, not authenticity.
"""

import argparse
from datetime import datetime, timezone
import hashlib
import json
from pathlib import Path
import re
import sys
from uuid import UUID


REPO = "sheeki03/tirith"
MANIFEST = "threatdb-manifest.json"
INDEX = "threatdb-index-v2.json"


class Hold(ValueError):
    pass


def require(condition, reason):
    if not condition:
        raise Hold(reason)


def unique(pairs):
    result = dict(pairs)
    require(len(result) == len(pairs), "duplicate JSON key")
    return result


def positive(value):
    return type(value) is int and value > 0


def sha(value):
    return re.fullmatch(r"[0-9a-f]{40}", value) and value != "0" * 40


def utc(value):
    return datetime.strptime(value, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc)


def branch_checks(load, branch):
    # Branch protection and rulesets can apply simultaneously. The effective
    # branch-rules endpoint excludes disabled/evaluate rules but hides bypasses.
    classic = branch["checks"]
    checks = classic["checks"]
    require(type(checks) is list and classic["enforcement_level"] == ("everyone" if checks else "off") and
            sorted(c["context"] for c in checks) == sorted(classic["contexts"]) and
            all(c["app_id"] == 15368 for c in checks), "unverified classic Actions checks")
    names = set(classic["contexts"])
    rules = load("rules")
    require(type(rules) is list, "missing effective main rules")
    inspected = set()
    for rule in rules:
        require(rule["type"] not in ("merge_queue", "workflows"), "additional event or workflow evidence required")
        ident = rule["ruleset_id"]
        require(positive(ident), "invalid main ruleset ID")
        if ident not in inspected:
            detail = load(f"branch-{ident}")
            require(positive(detail["id"]) and detail["id"] == ident and detail["source"] == REPO and
                    detail["target"] == "branch" and detail["enforcement"] == "active" and
                    detail["bypass_actors"] == [], "main ruleset bypass or scope")
            inspected.add(ident)
        if rule["type"] != "required_status_checks":
            continue
        for check in rule["parameters"]["required_status_checks"]:
            require(check["integration_id"] == 15368, "check not bound to GitHub Actions")
            names.add(check["context"])
    require(names and all(name.strip() for name in names), "no required main checks")
    return names


def _passed_on_attempt(job, run):
    return (positive(job["run_id"]) and positive(job["run_attempt"]) and
            job["run_id"] == run["id"] and job["run_attempt"] == run["run_attempt"] and
            job["head_sha"] == run["head_sha"] and job["status"] == "completed" and job["conclusion"] == "success")


def runs(load, names, head, pr_head, since, observed):
    by_id = {}
    for kind, source in (("push", head), ("pull_request", pr_head), ("codeql", head)):
        run = load(kind)
        path = run["path"].split("@", 1)[0]
        start, end = utc(run["run_started_at"]), utc(run["updated_at"])
        require(positive(run["id"]) and positive(run["run_attempt"]) and run["repository"] == REPO and
                run["head_sha"] == source and run["status"] == "completed" and run["conclusion"] == "success" and
                since <= start <= end <= observed, kind + " run missing, stale or unsuccessful")
        # CodeQL may run in CI, but one run ID cannot describe two different runs or attempts.
        require(by_id.setdefault(run["id"], run) == run, "conflicting Actions run identity")
        if kind == "pull_request":
            require({"ref": "main", "sha": source} in run["bases"], "missing PR targeting main")
        else:
            require(run["head_branch"] == "main", "wrong main run branch")
        page = load(kind + "-jobs")
        jobs = page["jobs"]
        require(type(jobs) is list and positive(page["total_count"]) and len(jobs) == page["total_count"],
                kind + " incomplete jobs")
        if kind == "codeql":
            require(run["event"] in ("push", "schedule", "workflow_dispatch") and
                    path.startswith((".github/workflows/", "dynamic/github-code-scanning/")), "wrong CodeQL run")
            rows = load("analyses")
            analyses(rows, source, path, start, end)
            _upload_owners(rows, load("codeql-uploads"), jobs, run)
            continue
        require(run["event"] == kind and path == ".github/workflows/ci.yml", "wrong CI event or workflow")
        for name in names:
            matching = [j for j in jobs if j["name"] == name]
            require(len(matching) == 1, kind + " missing or ambiguous required job")
            require(_passed_on_attempt(matching[0], run), kind + " required job did not pass on this attempt")


def _upload_owners(rows, receipts, jobs, run):
    # Only a job-scoped upload result bridges the two API projections.
    require(type(receipts) is list and len(receipts) == 2, "need both CodeQL upload receipts")
    owned = set()
    for receipt in receipts:
        require(type(receipt) is dict and receipt.keys() == {"job_id", "sarif_id"} and positive(receipt["job_id"]),
                "invalid CodeQL upload receipt")
        matching = [job for job in jobs if job["id"] == receipt["job_id"]]
        require(len(matching) == 1 and positive(matching[0]["id"]) and _passed_on_attempt(matching[0], run),
                "missing, ambiguous or unsuccessful CodeQL upload job on this attempt")
        upload = UUID(receipt["sarif_id"])
        require(upload.int and str(upload) == receipt["sarif_id"], "invalid CodeQL upload ID")
        owned.add(receipt["sarif_id"])
    require(len(owned) == 2 and owned == {row["sarif_id"] for row in rows},
            "analyses do not match distinct CodeQL uploads on this attempt")


def analyses(rows, source, path, start, end):
    # A successful Actions job (or upload-sarif step) alone proves no analysis.
    seen = set()
    for row in rows:
        language = row["category"].split("/")[-1]
        require(language in ("language:rust", "language:actions") and
                row["tool"]["name"] == "CodeQL" and row["tool"]["version"].strip() and
                row["commit_sha"] == source and row["ref"] == "refs/heads/main" and
                row["analysis_key"].startswith(path + ":") and start <= utc(row["created_at"]) <= end and
                row["error_free"] is True and row["warning_free"] is True and positive(row["rules_count"]) and
                type(row["results_count"]) is int and row["results_count"] >= 0 and positive(row["id"]),
                "invalid CodeQL analysis")
        seen.add(language)
    require(len(rows) == len(seen) == len({r["id"] for r in rows}) == 2, "need distinct Rust and Actions analyses")


def authority(load, review):
    tag = load("tag")
    refs = tag["conditions"]["ref_name"]
    require(positive(tag["id"]) and tag["source"] == REPO and tag["target"] == "tag" and
            tag["enforcement"] == "active" and refs["exclude"] == [] and
            set(refs["include"]) & {"refs/tags/v*", "refs/tags/*", "~ALL"} and
            {"creation", "update", "deletion"} <= {rule["type"] for rule in tag["rules"]}, "unprotected v* tags")
    actors = tag["bypass_actors"]
    require(actors and actors == review["tag_maintainers"] and all(
        a["bypass_mode"] == "always" and positive(a["actor_id"]) and
        (a["actor_type"] == "Team" or (a["actor_type"] == "RepositoryRole" and a["actor_id"] == 5))
        for a in actors), "tag bypass is not restricted to reviewed release maintainers")
    env = load("release")
    policy = env["deployment_branch_policy"]
    rules = [r for r in env["protection_rules"] if r["type"] == "required_reviewers"]
    require(len(rules) == 1 and rules[0]["prevent_self_review"] is True, "release must prevent self-review")
    reviewers = rules[0]["reviewers"]
    require(env["name"] == "release" and env["can_admins_bypass"] is False and reviewers and
            reviewers == review["release_reviewers"] and all(r["type"] in ("Team", "User") and positive(r["id"])
            for r in reviewers), "release reviewer or bypass mismatch")
    policies = load("policies")
    require(policy["protected_branches"] is False and policy["custom_branch_policies"] is True and
            positive(policies["total_count"]) and policies["total_count"] == 1 and
            policies["branch_policies"] == [{"type": "tag", "name": "v*"}], "release must admit only v* tags")


def rehearsal(report, head):
    require(report["source_sha"] == head and report["status"] == "passed" and report["route"] == "checked_change"
            and report["independent_validation"] == "passed", "unqualified publication path")
    watcher = report["watcher"]
    require(watcher["valid"] == "artifact_only" and watcher["stale"] == "no_proposal" and
            watcher["permissions"] == {"contents": "read"} and watcher["signing_credentials"] is False and
            watcher["writes"] == [], "watcher not isolated")
    previous = report["previous_sequence"]
    require(positive(previous), "missing signed baseline")
    for case, index_states, fmt in (("publish", ("added", "modified"), 2), ("rollback", ("removed",), 1)):
        row = report[case]
        sequence = row["sequence"]
        require(positive(sequence) and sequence > previous and positive(row["cold_format"]) and row["cold_format"] == fmt and
                row["verified"] == {"primary": sequence, "fallback": sequence}, case + " generation not verified")
        require(any(row["commits"] == [[{"filename": MANIFEST, "status": "modified"}],
                                       [{"filename": INDEX, "status": state}]] for state in index_states),
                case + " changed more than the permitted pointers")
        previous = sequence
    rollback = report["rollback"]
    require(rollback["disabled_before_drain"] is True and rollback["retired"] == ["fallback", "primary"] and
            rollback["index_http"] == {"primary": 404, "fallback": 404} and
            rollback["retained_signed_baseline"] == report["publish"]["sequence"] and
            rollback["baseline_assets_verified"] is True, "incomplete v2 retirement")
    for case in ("concurrent_head", "failure", "unrelated_change"):
        row = report[case]
        require(sha(row["observed_sha"]) and (row["observed_sha"] != head) == (case == "concurrent_head") and
                row["final_sha"] == row["observed_sha"] and row["commits"] == [] and row["pruned"] is False and
                row["outcome"] == ("held_for_reconciliation" if case == "failure" else "refused"),
                case + " did not stop publication safely")


def check(directory, head, since):
    def load(name, digest=None):
        with (directory / (name + ".json")).open("rb") as stream:
            data = stream.read(1_048_577)
        require(len(data) <= 1_048_576, "oversized " + name)
        if digest is not None:
            require(hashlib.sha256(data).hexdigest() == digest, "exercise digest mismatch")
        return json.loads(data, object_pairs_hook=unique)

    repo, branch, observed = load("repository"), load("main"), utc(load("observed"))
    require(since <= observed <= datetime.now(timezone.utc) and repo["full_name"] == REPO and
            repo["default_branch"] == branch["name"] == "main" and branch["protected"] is True and
            sha(head) and branch["sha"] == head, "main snapshot stale, unprotected or mismatched")
    require(load("reporting")["enabled"] is True, "private reporting not enabled")
    for key in ("secret_scanning", "secret_scanning_push_protection"):
        require(repo["security_and_analysis"][key]["status"] == "enabled", key + " not enabled")
    alerts, updates = load("alerts"), load("updates")
    require(type(alerts) is int and alerts == 204 and updates["enabled"] is True and updates["paused"] is False,
            "Dependabot alerts or security updates unavailable")
    review = load("review")
    require(review["source_sha"] == head and sha(review["pr_head_sha"]) and positive(review["response_owner_id"]) and
            all(review[key] == "passed" for key in ("access", "noise", "credential_boundaries", "reviewer_availability")),
            "operator review incomplete")
    names = branch_checks(load, branch)
    require(type(review["required_checks"]) is list and sorted(names) == sorted(review["required_checks"]),
            "required check inventory mismatch")
    runs(load, names, head, review["pr_head_sha"], since, observed)
    authority(load, review)
    require(type(review["exercise_sha256"]) is str, "exercise digest missing")
    rehearsal(load("exercise", review["exercise_sha256"]), head)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("directory", type=Path)
    parser.add_argument("--head", required=True)
    parser.add_argument("--since", required=True, metavar="YYYY-MM-DDTHH:MM:SSZ")
    args = parser.parse_args(argv)
    try:
        check(args.directory, args.head, utc(args.since))
    except Hold as error:
        print("failed:", error, file=sys.stderr)
    except OSError as error:
        print("missing_evidence: unreadable", Path(error.filename).name if error.filename else "snapshot", file=sys.stderr)
    except KeyError as error:
        print("incomplete: missing field", error.args[0], file=sys.stderr)
    except (TypeError, ValueError, AttributeError, RecursionError):
        print("incomplete: malformed or redacted evidence", file=sys.stderr)
    else:
        print("passed: offline control evidence for", args.head, "(not release authorization)")
        return 0
    return 1


if __name__ == "__main__":
    sys.exit(main())
