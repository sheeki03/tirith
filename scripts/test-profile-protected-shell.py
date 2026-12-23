#!/usr/bin/env python3
"""Local framing and accounting controls. No Tirith invocation or editor session."""

from contextlib import redirect_stdout
import hashlib
import importlib.util
import io
import json
import os
from pathlib import Path
import tempfile
import unittest

SPEC = importlib.util.spec_from_file_location("stages", Path(__file__).with_name("profile-protected-shell.py"))
STAGES = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(STAGES)


class Frames(unittest.TestCase):
    def test_native_wc_variants_and_byte_observer_agree(self):
        native = STAGES.CERT.owner_runtime()
        hook = (Path(STAGES.__file__).parents[1] / "crates/tirith/assets/shell/lib/zsh-hook.zsh").read_text()
        functions = "".join("%s() {%s\n}\n" % (name, hook.split("\n%s() {" % name, 1)[1].split("\n}\n", 1)[0])
                            for name in ("_tirith_v3_has_builtins", "_tirith_v3_counts_match"))
        script = STAGES.FRAMING + STAGES.HELPERS + functions + r'''
 _TIRITH_WC_BIN=/usr/bin/wc
 zmodload -F zsh/system b:sysopen b:sysread && zmodload -F zsh/files b:zf_rm && _TIRITH_V3_BUILTINS=1 || exit 1
 helper_only "$1"
'''
        good = STAGES.FRAME
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder).resolve()
            env = native.isolated_env(root)
            for data in (good, good[:-1], good[:-1] + b"\0", good + b"\n", good + b"\0",
                         good[:-2] + b"G\n", good[:-2] + b"\nX"):
                (root / "inert.frame").write_bytes(data)
                if data == good:
                    self.assertIsNotNone(STAGES.inspect_frame(data, b"diagnostic", False))
                else:
                    with self.assertRaises(STAGES.LATENCY.Refused):
                        STAGES.inspect_frame(data, b"", False)
                for variant in ("wc_pair", "wc_single", "zsh_calls", "env_wc"):
                    with self.subTest(variant=variant, data=data):
                        argv = [STAGES.ZSH, "-dfc", script, "fixture", variant]
                        job = native.Job("wc", argv, root, env, timeout=5)
                        result, = native.finish([job])
                        self.assertTrue(all(result["cleanup"].values()))
                        self.assertIsNone(result["failure"])
                        if data == good:
                            self.assertEqual(result["exit"], 0)
                        else:
                            self.assertIn(result["exit"], (27,) if variant == "zsh_calls" and len(data) != len(good)
                                          else (17, 18, 27), "must fail in frame validation")

    def test_a_committed_answer_never_passes_for_an_armed_one(self):
        committed = STAGES.FRAME.replace(b"EXECUTION", b"COMMITTED")
        self.assertEqual(len(committed), len(STAGES.FRAME))
        self.assertIsNotNone(STAGES.inspect_frame(committed, b"", False, True))
        for data, expected in ((committed, False), (STAGES.FRAME, True)):
            with self.assertRaises(STAGES.LATENCY.Refused):
                STAGES.inspect_frame(data, b"", False, expected)

    def test_wrong_stream_or_empty_refusal_is_not_an_observation(self):
        for stdout, stderr, blocked in ((b"", b"", True), (STAGES.FRAME, b"BLOCKED", True),
                                        (b"", STAGES.FRAME, False), (STAGES.FRAME, STAGES.FRAME, False)):
            with self.assertRaises(STAGES.LATENCY.Refused) as caught:
                STAGES.inspect_frame(stdout, stderr, blocked)
            self.assertNotIn("a" * 64, str(caught.exception))

    def test_nonprivate_and_linked_files_do_not_qualify(self):
        with tempfile.TemporaryDirectory() as folder:
            file = Path(folder) / "capture"
            file.write_bytes(STAGES.FRAME)
            file.chmod(0o644)
            with self.assertRaises(STAGES.LATENCY.Refused):
                STAGES.private_bytes(file, 100)
            file.chmod(0o600)
            alias = file.with_name("link")
            alias.symlink_to(file)
            with self.assertRaises(STAGES.LATENCY.Refused):
                STAGES.private_bytes(alias, 100)
            os.link(file, file.with_name("hardlink"))
            with self.assertRaises(STAGES.LATENCY.Refused):
                STAGES.private_bytes(file, 100)

    def test_both_scripted_frame_counts_exclude_inert_controls(self):
        for key, count in (("wc_pair_frame", 2), ("wc_single_frame", 1)):
            summary = STAGES.summarize([{"mktemp_err": 3, "mktemp_out": 3, "check": 7,
                                          key: 4, "rm": 2, "consume_ack": 8}])
            self.assertEqual(summary["external_commands"], 5 + count)
            self.assertEqual(summary["executable_invocations"]["wc"], count)
            self.assertEqual(summary["executable_invocations"]["tirith_consume"], 1)
            self.assertNotIn("env", summary["executable_invocations"])

    def test_zsh_calls_start_only_tirith(self):
        summary = STAGES.summarize([{"create_pair": 1, "pair_handoff": 1, "check": 7, "zsh_calls_frame": 1,
                                      "zsh_rm": 1, "consume_ack": 8}])
        self.assertEqual(summary["executable_invocations"], {"tirith_check": 1, "tirith_consume": 1})
        summary = STAGES.summarize([{"check": 9, "zsh_calls_frame": 1, "zsh_rm": 1, "accept": 1}])
        self.assertEqual(summary["executable_invocations"], {"tirith_check": 1})

    def test_env_replaces_its_image_without_a_second_process(self):
        summary = STAGES.summarize([{"wc_pair": 31, "wc_single": 17, "env_wc": 23},
                                    {"env_wc": 29, "wc_single": 16, "wc_pair": 33}])
        self.assertEqual(summary["external_commands"], 8)
        self.assertEqual(summary["executable_invocations"], {"wc": 8, "env": 2})
        self.assertEqual(summary["stage_ns"]["wc_single"]["p95"], 17)


class Evidence(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.root = Path(folder.name)
        self.fills = (r"printf 'echo TL %s.\n' fill3 | sh", r"printf 'echo TL %s.\n' fill4 | sh")

    def test_same_action_duplicate_cannot_replace_an_audited_command(self):
        log = self.root / "data/tirith/log.jsonl"
        log.parent.mkdir(parents=True)
        rows = []
        for command in ("printf profile1", "printf profile2", *self.fills, "printf profile5"):
            blocked = command in self.fills
            rows.append(json.dumps(dict(entry_type="verdict", session_id="fixture", interactive=True,
                                        bypass_honored=False, command_redacted=command,
                                        action="Block" if blocked else "Allow",
                                        rule_ids=["pipe_to_interpreter"] if blocked else [])) + "\n")
        log.write_text("".join(rows))
        STAGES.audit(self.root, "fixture", 1, 2)
        for start in (0, 2):
            repeated = rows.copy()
            repeated[start + 1] = rows[start]
            log.write_text("".join(repeated))
            with self.subTest(start=start), self.assertRaisesRegex(STAGES.LATENCY.Refused, "wrong audit command"):
                STAGES.audit(self.root, "fixture", 1, 2)

    def test_distinct_discarded_files_must_cover_distinct_fill_commands(self):
        expected = {hashlib.sha256(command.encode()).hexdigest() for command in self.fills}
        first, second = self.root / "first.json", self.root / "second.json"
        for path, command in zip((first, second), self.fills):
            record = dict(state={"status": "discarded"}, session_id="fixture", action="block", channel="zsh",
                          interactive=True, bypass_honored=False, command_sha256=hashlib.sha256(command.encode()).hexdigest())
            path.touch(mode=0o600)
            path.write_text(json.dumps(record))
            path.with_suffix(".lock").touch(mode=0o600)
        before = STAGES._pressure(self.root, "fixture", expected)
        second.write_bytes(second.read_bytes() + b"\n")
        self.assertNotEqual(STAGES._pressure(self.root, "fixture", expected), before)
        second.write_bytes(first.read_bytes())
        with self.assertRaisesRegex(STAGES.LATENCY.Refused, "wrong refusal command"):
            STAGES._pressure(self.root, "fixture", expected)


class Handoff(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory(dir="/tmp")
        self.addCleanup(folder.cleanup)
        self.root = Path(folder.name).resolve()
        self.env = STAGES.CERT.owner_runtime().isolated_env(self.root)
        (self.root / "system choice").mkdir(mode=0o700)

    def test_exact_names_inside_and_outside_tmpdir(self):
        sentinel = self.root / "tmp/unrelated"
        sentinel.write_bytes(b"unrelated")
        driver = STAGES.CHANNELS + r'''
umask 077
mark ready
err=$(command /usr/bin/mktemp "$TMPDIR/tmp.XXXXXXXXXX") || exit 30
capture_mark mktemp_err "$err"
out=$(command /usr/bin/mktemp "$PWD/system choice/tmp.XXXXXXXXXX") || exit 31
capture_mark mktemp_out "$out"
builtin print -rn -- diagnostic >"$err"
builtin print -rn -- payload >"$out"
mark check
command /bin/rm -f -- "$err" "$out" || exit 32
mark rm
'''
        with STAGES.staged_shell(self.root, self.env, driver, "wc_single") as (clock, captures, _):
            _, err = captures.take(clock, "mktemp_err")
            _, out = captures.take(clock, "mktemp_out")
            self.assertEqual(err.parent, self.root / "tmp")
            self.assertEqual(out.parent, self.root / "system choice")
            clock.step("check")
            self.assertEqual(captures.read(err, 10), b"diagnostic")
            self.assertEqual(captures.read(out, 7), b"payload")
            with self.assertRaises(STAGES.LATENCY.Refused):
                captures.read(out, 6)
            clock.step("rm")
            captures.removed()
            clock.release("finish")
        self.assertEqual(sentinel.read_bytes(), b"unrelated")

    def test_interrupted_native_capture_removes_pinned_and_pending_names(self):
        driver = STAGES.CHANNELS + r'''
umask 077
mark ready
err=$(command /usr/bin/mktemp) || exit 30
capture_mark mktemp_err "$err"
out=$(command /usr/bin/mktemp "$PWD/system choice/tmp.XXXXXXXXXX") || exit 31
capture_mark mktemp_out "$out"
'''
        with self.assertRaisesRegex(STAGES.LATENCY.Refused, "interrupted"):
            with STAGES.staged_shell(self.root, self.env, driver, "wc_pair") as (clock, captures, _):
                _, err = captures.take(clock, "mktemp_err")
                clock.step("mktemp_out")
                clock.expect("named")
                raise STAGES.LATENCY.Refused("interrupted")
        self.assertFalse(err.exists())
        self.assertFalse(any((self.root / "system choice").iterdir()))

    def test_substitution_never_reads_or_removes_a_replacement(self):
        driver = STAGES.CHANNELS + r'''
umask 077
mark ready
file=$(command /usr/bin/mktemp "$TMPDIR/tmp.XXXXXXXXXX") || exit 30
capture_mark mktemp_err "$file"
'''
        with self.assertRaisesRegex(STAGES.LATENCY.Refused, "identity changed"):
            with STAGES.staged_shell(self.root, self.env, driver, "wc_pair") as (clock, captures, _):
                _, path = captures.take(clock, "mktemp_err")
                path.unlink()
                path.touch(mode=0o600)
                captures.read(path, 0)
        self.assertTrue(path.is_file())

    def test_unowned_or_unbounded_handoff_cannot_delete_a_private_file(self):
        file = self.root / "private"
        file.touch(mode=0o600)
        info = file.stat()
        prefix = f"{info.st_dev}:{info.st_ino}:".encode()
        for data in (b"1:0:" + bytes(file) + b"\n", prefix + b"private\n",
                     prefix + b"/" + b"x" * 512 + b"\n", prefix + bytes(file) + b"\nextra\n"):
            reader, writer = os.pipe()
            try:
                os.set_blocking(reader, False)
                os.write(writer, data)
                captures = STAGES.Captures(reader)
                with self.assertRaises(STAGES.LATENCY.Refused):
                    captures.close()
            finally:
                os.close(reader)
                os.close(writer)
            self.assertTrue(file.is_file())

    def test_startup_failure_is_not_a_clock_sample(self):
        self.env.update(TIRITH_CERTIFY_HOOK_DIR=str(self.root), TIRITH_CERTIFY_BINARY=str(self.root / "absent"))
        with self.assertRaisesRegex(STAGES.LATENCY.Refused, "startup") as failure:
            with STAGES.staged_shell(self.root, self.env, STAGES.DRIVER, "wc_pair"):
                self.fail("missing hook reached the first timing window")
        self.assertNotIn(str(self.root), str(failure.exception))

    def test_failed_subject_has_no_timings_paths_or_speed_claim(self):
        output = io.StringIO()
        with redirect_stdout(output):
            status = STAGES.main(["--candidate", str(self.root / "missing"),
                                  "--candidate-hooks", str(self.root / "lib"), "--framing", "wc_single"])
        report = json.loads(output.getvalue())
        self.assertEqual((status, report["status"]), (1, "failed"))
        self.assertFalse(report["speed_claim"])
        self.assertNotIn("cohorts", report)
        self.assertNotIn(str(self.root), output.getvalue())


if __name__ == "__main__":
    unittest.main()
