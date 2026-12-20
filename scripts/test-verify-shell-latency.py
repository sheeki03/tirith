#!/usr/bin/env python3
"""Synthetic, offline CI-06 evidence controls. No PTY, credentials, builds or Actions required."""

import importlib.util
import io
import json
from pathlib import Path
import tarfile
import tempfile
import unittest

SPEC = importlib.util.spec_from_file_location("verify", Path(__file__).with_name("verify-shell-latency.py"))
V = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(V)
M = V.M


def encoded(value):
    return (json.dumps(value, separators=(",", ":")) + "\n").encode()


def increasing(start, count):
    # The fixture's clocks increase by one ns per observation, including the
    # warm series across session boundaries. Only cohorts of 100 or 500 here.
    return dict(count=count, p50=start + count // 2, p95=start + count * 95 // 100, p99=start + count * 99 // 100)


class Fixture:
    def __init__(self, directory, system="Linux", smoke=False, *, shell="zsh", dispatch=None):
        self.directory = directory
        self.smoke = smoke
        self.linux = system == "Linux"
        self.sessions, self.samples = (1, 2) if smoke else (100, 5)
        target = M.NATIVE[V.HOSTS[system]]
        pin = M.PUBLISHED[target]
        self.env = dict(KEY=("linux_" if self.linux else "macos_") + shell, FAMILY=shell, RUNNER_OS=system,
                        PROFILE="offline-miss" if smoke else "default", FULL="false" if smoke else "true",
                        SCOPE="diagnostic" if smoke else "release", BASELINE_LOCK_SHA256=M.BASELINE_LOCK_SHA256,
                        TIRITH_LATENCY_DRIVER_SHA="c" * 40, OBSERVER_SHA256="" if smoke else "e" * 64,
                        GITHUB_SHA="a" * 40, GITHUB_WORKFLOW_SHA="a" * 40, DRIVER_SHA="c" * 40,
                        BASELINE_SHA=M.DEVELOPMENT_SHA if smoke else M.RELEASE_SHA, GITHUB_RUN_ID="101", GITHUB_RUN_ATTEMPT="3")
        if dispatch is not None:
            self.env.update(dispatch)
        # Bind the sessions to the dispatch before computing any evidence digests.
        ids = {key: self.env[key] for key in ("GITHUB_SHA", "GITHUB_WORKFLOW_SHA", "DRIVER_SHA", "BASELINE_SHA",
                                              "GITHUB_RUN_ID", "GITHUB_RUN_ATTEMPT")}
        names = ("runner harness shell driver_lock driver_test process_owner package_verifier resource_reader "
                 "evidence_verifier baseline_lock candidate_lock baseline_binary candidate_binary baseline_hook "
                 "candidate_hook baseline_.hooks-version candidate_.hooks-version baseline_tirith.sh candidate_tirith.sh")
        self.hashes = {key: V.sha(key.encode()) for key in names.split()}
        self.hashes["baseline_lock"] = M.BASELINE_LOCK_SHA256
        self.database = None
        self.profile = "offline" if smoke else "default"
        self.report = dict(schema_version=1, item_id="03", status="passed", cohort_status="passed", speed_claim=False,
                           started_at=1000, completed_at=3000, measurement_id=V.sha(self.env["KEY"].encode())[:32],
                           shell=shell, profile=self.profile,
                           host=dict(system=V.HOSTS[system][0], machine=V.HOSTS[system][1], release="1", logical_cpus=2,
                                     python="3.14.0", shell_version={"bash": "5.2", "zsh": "5.9", "fish": "3.7"}[shell]),
                           baseline_target=target,
                           baseline_kind="development-build" if smoke else "published-v0.5.0", release_required=not smoke,
                           mode="smoke" if smoke else "full", sessions_per_arm=self.sessions, warm_per_session=self.samples,
                           qualification="inconclusive" if smoke else "passed", pairs=[],
                           resource_status="incomplete" if smoke else "passed",
                           resource_source="not requested" if smoke else ("linux-strace" if self.linux else "independent"),
                           unmeasured=list(M.RESOURCES[2:]) if smoke else [], **{k.lower(): v for k, v in ids.items()})
        if not smoke:
            self.hashes.update(baseline_binary=pin["binary_sha256"], baseline_archive=pin["archive_sha256"],
                               baseline_manifest=M.RELEASE_MANIFEST_SHA256, resource_observer=self.env["OBSERVER_SHA256"],
                               database="f" * 64, database_manifest="4" * 64, database_verifier="5" * 64, database_key="6" * 64)
            self.hashes["baseline_.hooks-version"] = V.sha(b"0.5.0\n")
            self.database = {"sha256": self.hashes["database"], "sequence": 23}
            self.report["baseline_version"] = "0.5.0"
        self.env.update(CANDIDATE_BUILD=ids["GITHUB_SHA"] + ":" + self.hashes["candidate_binary"],
                        DRIVER_BUILD=ids["DRIVER_SHA"] + ":" + self.hashes["harness"])
        self.report.update(sha256=self.hashes.copy(), verified_database=self.database)
        for phase, index, order in M.schedule(smoke):
            pair = dict(phase=phase, index=index, order=order, arms={})
            offset = ((2, 4, -3) if phase == "calibration" else (-45, -65, -55))[index - 1]
            for label in order:
                subject = "baseline" if label == "repeat" else label
                case = f"{phase}-{index:02d}-{label}"
                pair["arms"][label] = self.arm(case, subject, 0 if label == "baseline" else offset)
            if not smoke:
                pair["improvement_pct"] = self.change(-offset)
            self.report["pairs"].append(pair)
        if not smoke:
            self.report["calibrated_tolerance_pct"] = self.change(4)
            self.report["measured_gate"] = dict(status="passed", target="warm_p95_ns", tolerance_pct=self.change(4),
                                                median_improvement_pct=self.change(55), regressions=[], unmeasured=[],
                                                target_exceeds_noise=True)

    @staticmethod
    def change(delta):
        return dict(dict.fromkeys(M.REQUIRED_METRICS, 0.0), warm_p50_ns=100 * delta / 1250,
                    warm_p95_ns=100 * delta / 1475)

    def cohort(self, case, subject, kind, offset, binding):
        replay, bare = kind == "resources", kind == "unprotected"
        start, warm = (100 if bare else 1000), (50 if bare else 1000 + offset)
        series = {"startup": start, "first": 200}
        if not bare:
            series.update(dict.fromkeys(("block", "custom_block", *M.DECISIONS), 300))
        path = self.directory / (case + ".jsonl")
        with path.open("xb") as output:
            for n in range(1, self.sessions + 1):
                key = f"{case}-{n:03d}"
                children = dict(waited_drivers=n, adopted_descendants=0 if self.linux else None)
                event = dict(schema_version=1, shell=self.report["shell"], profile="unprotected" if bare else self.profile,
                             workload="printf_builtin", case_id=key, status="passed", child_diagnostics=children,
                             binding_sha256=M.digest({"arm": binding, "session": key}))
                if bare:
                    event.update(advisory_only=True, cohort="unprotected", ordered_effects=True, sessions=1,
                                 samples_per_phase=self.samples, counts=dict(ordered_effects=self.samples + 1,
                                    verdicts_before_exit=0, same_round_reclaimed_acks=0))
                else:
                    event.update(activation="managed-init", controls=dict.fromkeys(M.CONTROLS, True),
                                 db_state="offline_miss" if self.smoke else "verified_not_due",
                                 db_sha256=self.hashes.get("database"), db_sequence=None if self.smoke else 23,
                                 db_stale=None if self.smoke else False)
                if replay:
                    counters = dict(process_launches=12, lock_acquisitions=4, filesystem_writes=4,
                                    lock_wait_ns=10, detached_processes=1)
                    if not self.linux:
                        counters.update(cpu_ns=800, peak_rss_bytes=5000)
                        sidecar = encoded(dict(schema_version=1, scope="driver_tree", status="complete",
                                               binding_sha256=event["binding_sha256"], resources=counters))
                        event.update(sidecar=sidecar.decode(), sidecar_sha256=V.sha(sidecar))
                    event.update(resources=counters, warm_samples=self.samples, decisions=["block", "custom_block", *M.DECISIONS])
                else:
                    children.update(ru_inblock=n, ru_oublock=n, cpu_ns=1000 * n, peak_rss_bytes=6000)
                    last = warm + n * self.samples
                    event.update(startup_ns=start + n, first_ns=200 + n, warm_ns=list(range(last - self.samples + 1, last + 1)))
                    if not self.smoke:
                        event["warm_percentiles_ns"] = dict(count=5, p50=last - 2, p95=last, p99=last)
                    if not bare:
                        event.update(block_ns=300 + n, custom_block_ns=300 + n, decision_ns=dict.fromkeys(M.DECISIONS, 300 + n))
                output.write(encoded(event))
        result = dict(case_id=case, subject=subject, status="passed", errors=0, sessions=self.sessions,
                      evidence_location=path.name, evidence_digest=V.sha(path.read_bytes()), child_diagnostics=children)
        if not bare:
            result["database_stale"] = False
        if replay:
            totals = dict(process_launches=1200, lock_acquisitions=400, filesystem_writes=400, lock_wait_ns=1000,
                          detached_processes=100)
            if not self.linux:
                totals.update(cpu_ns=80000, peak_rss_bytes=5000)
            result.update(binding_sha256=binding, resources=totals)
        else:
            result["warm_samples"] = self.sessions * self.samples
            if not self.smoke:
                result["timings_ns"] = {key: increasing(base, 100) for key, base in series.items()}
                result["timings_ns"]["warm"] = increasing(warm, 500)
        return result

    def arm(self, case, subject, offset):
        ref = case + "-unprotected"
        arm = self.cohort(case, subject, "protected", offset, M.cohort_binding(self.report, case, subject))
        arm.update(item_id="03", platform=self.report["host"]["system"],
                   mode=f"{self.report['shell']}/{self.profile}/{self.report['mode']}",
                   source_sha=self.report["baseline_sha" if subject == "baseline" else "github_sha"],
                   unprotected=self.cohort(ref, subject, "unprotected", offset, M.cohort_binding(self.report, ref, subject)))
        if self.smoke:
            arm.update(startup_overhead_ns=900, resources=dict(dict.fromkeys(M.RESOURCES), cpu_ns=1000, peak_rss_bytes=6000))
        else:
            arm["timings_ns"]["startup_overhead"] = dict(count=100, p50=900, p95=900, p99=900)
            arm["objectives"] = M.objectives(arm["timings_ns"], self.profile)
            arm["resource_evidence"] = self.cohort(case + "-resources", subject, "resources", offset,
                                                    M.resource_binding(self.report, arm))
            arm["resources"] = dict(cpu_ns=100000 if self.linux else 80000, peak_rss_bytes=6000 if self.linux else 5000,
                                    process_launches=1200, filesystem_writes=400, lock_wait_ns=1000, detached_processes=100)
        return arm

    def verify(self):
        data = encoded(self.report)
        (self.directory / "report.json").write_bytes(data)
        self.env["MEASURED_REPORT_SHA256"] = V.sha(data)
        return V.verify(self.directory, self.env, self.hashes, self.database)


class Evidence(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.directory = Path(temp.name)

    def test_local_smoke(self):
        sample = Fixture(self.directory, smoke=True)
        receipt = sample.verify()
        self.assertEqual(receipt["baseline_kind"], "development-build")
        self.assertEqual(receipt["qualification"], "inconclusive")
        self.assertEqual(receipt["cohort_count"], 4)
        self.assertIsNone(receipt["database_sha256"])
        self.assertIsNone(receipt["database_sequence"])
        self.assertIsNone(receipt["observer_sha256"])
        self.assertIsNone(receipt["baseline_archive_sha256"])
        sample.env["SCOPE"] = "release"
        sample.report["release_required"] = True
        with self.assertRaises(ValueError):
            sample.verify()

    def test_both_published_platforms_and_separate_observers(self):
        for system in V.HOSTS:
            directory = self.directory / system
            directory.mkdir()
            sample = Fixture(directory, system)
            receipt = sample.verify()
            expected = {path.name: V.sha(path.read_bytes()) for path in directory.glob("*.jsonl")}
            self.assertEqual(receipt["cohort_count"], 36)
            self.assertEqual(receipt["cohorts_sha256"], M.digest(expected))
            self.assertEqual(receipt["qualification"], "passed")
            self.assertEqual(receipt["baseline_binary_sha256"], M.PUBLISHED[receipt["baseline_target"]]["binary_sha256"])
            self.assertEqual(receipt["database_sequence"], 23)
            self.assertEqual(receipt["database_sha256"], sample.database["sha256"])
            self.assertEqual(receipt["activation"], "managed-init")
            for replacement in (dict(sample.database, sequence=24), dict(sample.database, sha256="7" * 64)):
                with self.subTest(system=system, database=replacement), self.assertRaisesRegex(ValueError, "database generation"):
                    V.check_run(sample.report, sample.env, sample.hashes, replacement)
            wrong = "independent" if system == "Linux" else "linux-strace"
            with self.subTest(system=system, observer=wrong), self.assertRaisesRegex(ValueError, "wrong resource observer"):
                V.check_run(dict(sample.report, resource_source=wrong), sample.env, sample.hashes, sample.database)
            sample.env["OBSERVER_SHA256"] = "4" * 64
            with self.assertRaises(ValueError):
                sample.verify()

    def test_report_alone_missing_replay_or_changed_file_is_not_evidence(self):
        sample = Fixture(self.directory)
        for suffix in ("", "-unprotected", "-resources"):
            path = self.directory / ("calibration-01-baseline" + suffix + ".jsonl")
            data = path.read_bytes()
            path.unlink()
            with self.subTest(suffix=suffix), self.assertRaises(ValueError):
                sample.verify()
            path.write_bytes(b" " + data)
            with self.assertRaises(ValueError):
                sample.verify()
            path.write_bytes(data)
        for path in self.directory.glob("*.jsonl"):
            path.unlink()
        with self.assertRaises(ValueError):
            sample.verify()

    def test_projections_are_verified_even_with_replaced_file_checksums(self):
        sample = Fixture(self.directory, "macOS")
        arm = sample.report["pairs"][0]["arms"]["baseline"]
        for kind, summary, changes in (
            ("protected", arm, ({"activation": "direct"}, {"db_stale": True}, {"db_sequence": 24},
                {"db_sha256": "e" * 64}, {"warm_ns": [1]}, {"warm_percentiles_ns": {}},
                {"controls": {"audit": True}}, {"skipped": True})),
            ("unprotected", arm["unprotected"], ({"activation": "managed-init"}, {"ordered_effects": False},
                {"advisory_only": 1})),
            ("resources", arm["resource_evidence"], ({"activation": "direct"}, {"controls": {}}, {"db_stale": True},
                {"binding_sha256": "0" * 64}, {"resources": {}}, {"sidecar_sha256": "8" * 64},
                {"sidecar": "{}", "sidecar_sha256": V.sha(b"{}")})),
        ):
            path = self.directory / summary["evidence_location"]
            data = path.read_bytes()
            case, subject = summary["case_id"], summary["subject"]
            binding = (M.resource_binding(sample.report, arm) if kind == "resources"
                       else M.cohort_binding(sample.report, case, subject))

            # Project this file alone: changing either timing file also invalidates
            # the subsequent resource binding, which must not satisfy this test.
            def project(content):
                path.write_bytes(content)
                result, _ = V.cohort(self.directory, sample.report, {}, set(), case, subject, kind, binding)
                return result

            reencoded = project(b" " + data)
            self.assertNotEqual(reencoded["evidence_digest"], summary["evidence_digest"])
            if kind == "resources":
                self.assertEqual(reencoded["resources"], summary["resources"])
            else:
                self.assertEqual(reencoded["timings_ns"]["warm"], summary["timings_ns"]["warm"])
            first, second, tail = data.split(b"\n", 2)
            for change in changes:
                changed = encoded({**json.loads(first), **change}) + second + b"\n" + tail
                with self.subTest(file=path.name, change=change), self.assertRaises(ValueError):
                    project(changed)
            with self.subTest(file=path.name, order="swapped"), self.assertRaises(ValueError):
                project(second + b"\n" + first + b"\n" + tail)
            # Keep cumulative child counters in order to reach the session
            # identity check, even with valid observer records for both rows.
            a, b = json.loads(first), json.loads(second)
            a["child_diagnostics"], b["child_diagnostics"] = b["child_diagnostics"], a["child_diagnostics"]
            with self.subTest(file=path.name), self.assertRaisesRegex(ValueError, "wrong session projection"):
                project(encoded(b) + encoded(a) + tail)
            path.write_bytes(data)

    def test_wrong_build_bytes_or_source_cannot_qualify_with_matching_report_hashes(self):
        measurements = self.directory / "measurements"
        measurements.mkdir()
        sample = Fixture(measurements, smoke=True)
        harness = self.directory / "driver/release/deps/shell_latency-fixture"
        candidate = self.directory / "candidate/target/release/tirith"
        sample.env["MEASURED_HARNESS"] = str(harness)
        builds = ((harness, "harness", "DRIVER_BUILD"), (candidate, "candidate_binary", "CANDIDATE_BUILD"))
        for path, key, _ in builds:
            path.parent.mkdir(parents=True)
            path.write_bytes(key.encode())
            path.chmod(0o700)
        V._preflight_builds(self.directory, sample.env)
        self.assertEqual(sample.verify()["qualification"], "inconclusive")
        for path, key, pin in builds:
            with self.subTest(build=key):
                wrong_source = dict(sample.env, **{pin: "d" * 40 + ":" + sample.hashes[key]})
                with self.assertRaisesRegex(ValueError, "build provenance"):
                    V._preflight_builds(self.directory, wrong_source)
                path.write_bytes(b"different build")
                with self.assertRaisesRegex(ValueError, "build provenance"):
                    V._preflight_builds(self.directory, sample.env)
                changed = dict(sample.hashes, **{key: V.sha(path.read_bytes())})
                report = dict(sample.report, sha256=changed)
                with self.assertRaisesRegex(ValueError, "build provenance"):
                    V.check_run(report, sample.env, changed, sample.database)
                path.write_bytes(key.encode())

    def test_aggregate_ranks_calibration_and_score_cannot_override_the_samples(self):
        sample = Fixture(self.directory)
        report = sample.report
        pair = report["pairs"][0]
        arm = pair["arms"]["baseline"]
        for record, name, value in ((arm["timings_ns"]["warm"], "p95", 1474),
                                    (arm["resources"], "cpu_ns", 50000),
                                    (arm["resource_evidence"]["resources"], "lock_wait_ns", 0),
                                    (pair["improvement_pct"], "warm_p95_ns", 22),
                                    (report["calibrated_tolerance_pct"], "warm_p95_ns", 0),
                                    (report["measured_gate"]["median_improvement_pct"], "warm_p95_ns", 99)):
            original, record[name] = record[name], value
            with self.subTest(metric=name), self.assertRaises(ValueError):
                sample.verify()
            record[name] = original

    def test_rebuild_with_matching_version_and_lock_cannot_replace_the_shipping_bytes(self):
        sample = Fixture(self.directory)
        for key in ("baseline_binary", "baseline_archive", "baseline_manifest"):
            original = sample.hashes[key]
            sample.hashes[key] = sample.report["sha256"][key] = V.sha(b"development build")
            with self.subTest(key=key), self.assertRaisesRegex(ValueError, "published release inputs"):
                sample.verify()
            sample.hashes[key] = sample.report["sha256"][key] = original
        sample.env["BASELINE_SHA"] = sample.report["baseline_sha"] = M.DEVELOPMENT_SHA
        with self.assertRaisesRegex(ValueError, "driver or baseline"):
            sample.verify()

    def test_staging_extracts_only_a_digest_checked_root_binary(self):
        pin = dict(archive="fixture.tar.gz", binary_sha256=V.sha(b"fixture"))
        with tarfile.open(self.directory / pin["archive"], "w:gz") as archive:
            for name in ("tirith", "extra"):
                member = tarfile.TarInfo(name)
                member.size = 7
                archive.addfile(member, io.BytesIO(b"fixture"))
        binary = self.directory / "tirith"
        with self.assertRaises(ValueError):
            V.unpack_binary(self.directory, dict(pin, binary_sha256="c" * 64))
        self.assertFalse(binary.stat().st_mode & 0o111)
        binary.unlink()
        V.unpack_binary(self.directory, pin)
        self.assertEqual(binary.read_bytes(), b"fixture")
        self.assertFalse((self.directory / "extra").exists())


if __name__ == "__main__":
    unittest.main()
