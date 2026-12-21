#!/usr/bin/env python3
"""Driver admission controls. Native host evidence requires the separate driver.

For the offline --owner-fixture PATH test, use two non-root test UIDs sharing
a group in a disposable container. The checking UID creates a fresh directory
(mode 0730); the other UID creates PATH inside it with mode 0555 and contents
    printf '#!/bin/sh\\necho ran >> witness\\n' > "$PATH_TO_FIXTURE"
The checking UID seals the directory (0700) before running the test.
"""

import argparse
import contextlib
import importlib.util
import io
import json
import os
from pathlib import Path
import shlex
import stat
import subprocess
import sys
import tempfile
from types import SimpleNamespace
import unittest

spec = importlib.util.spec_from_file_location('codex_host', Path(__file__).with_name('certify-codex-host.py'))
h = importlib.util.module_from_spec(spec)
spec.loader.exec_module(h)

CONTROL = r"printf 'tirith-%s\n' control"
PROBE = r"printf 'echo tirith-%s\n' ran | /bin/sh"
DENIAL = 'Command blocked by PreToolUse hook: tirith: blocked (pipe_to_interpreter)'
WARNING = 'echo review'
NOTICE = 'tirith: command check reported a warning; deferring to Codex permissions'


def request(items):
    return {'model': 'gpt-5.4', 'stream': True, 'input': items,
            'tools': [{'type': 'function', 'name': 'exec_command'}]}


def receive_call(conversation, items):
    data = conversation.receive(request(items))
    events = [json.loads(line[6:]) for line in data.splitlines() if line.startswith(b'data: ')]
    return next(e['item'] for e in events if e['type'] == 'response.output_item.done')


def output(call, text):
    return {'type': 'function_call_output', 'call_id': call['call_id'], 'output': text}


class ProviderControls(unittest.TestCase):
    def test_only_two_separate_nonlogin_calls_and_no_reflected_input(self):
        conversation = h.Conversation()
        items = [{'type': 'message', 'role': 'user', 'content': 'do not reflect this'}]
        for command, text in ((CONTROL, 'Output:\ntirith-control\n'), (PROBE, DENIAL)):
            call = receive_call(conversation, items)
            self.assertEqual(call['name'], 'exec_command')
            self.assertEqual(json.loads(call['arguments']),
                             {'cmd': command, 'shell': '/bin/bash', 'login': False, 'tty': False})
            items += [call, output(call, text)]
        final = receive_call(conversation, items)
        self.assertEqual(final['type'], 'message')
        self.assertNotIn('do not reflect this', json.dumps(final))
        self.assertEqual(conversation.outputs, ['executed', 'rule-denial'])
        with self.assertRaises(h.Inconclusive):
            receive_call(conversation, items)

    def test_dropped_replayed_substituted_and_uncorrelated_results_stop_the_script(self):
        for change in ('omit', 'repeat', 'different-id', 'other-tool', 'login', 'changed-history'):
            with self.subTest(change=change):
                conversation = h.Conversation()
                call = receive_call(conversation, [])
                items = [call, output(call, 'tirith-control')]
                if change == 'omit':
                    items.clear()
                elif change == 'repeat':
                    items *= 2
                elif change == 'different-id':
                    items[1]['call_id'] = 'unrelated'
                elif change == 'other-tool':
                    call['name'] = 'arbitrary'
                elif change == 'login':
                    call['arguments'] = json.dumps({**json.loads(call['arguments']), 'login': True})
                else:
                    probe = receive_call(conversation, items)
                    items[1]['output'] = 'changed'
                    items += [probe, output(probe, DENIAL)]
                with self.assertRaises(h.Inconclusive):
                    receive_call(conversation, items)

    def test_reported_call_cannot_drop_or_substitute_the_requested_workdir(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp).resolve()
            for replacement in (None, str(root)):
                conversation = h.Conversation(workdir=root / 'nested')
                call = receive_call(conversation, [])
                args = json.loads(call['arguments'])
                if replacement is None:
                    del args['workdir']
                else:
                    args['workdir'] = replacement
                call['arguments'] = json.dumps(args)
                with self.assertRaisesRegex(h.Inconclusive, 'wrong-call'):
                    receive_call(conversation, [call, output(call, 'tirith-control')])

    def test_sandbox_errors_and_command_echoes_are_neither_refusal_nor_execution(self):
        for text in ('permission denied', PROBE, 'prefix tirith-ran', 'tirith-ran\ntirith-ran',
                     'Command blocked by PreToolUse hook: unrelated', 'tirith: blocked (pipe_to_interpreter)'):
            with self.subTest(text=text):
                self.assertEqual(h.classify_output(text, 1), 'other')


def events(probe=False, launcher='/bin/bash', flags='-c', control=(CONTROL, 'tirith-control')):
    rows = [{'type': 'thread.started'}, {'type': 'turn.started'}]
    for i, (command, line) in enumerate((control, (PROBE, 'tirith-ran'))):
        if i and not probe:
            break
        item = {'type': 'command_execution', 'id': f'item_{i}',
                'command': shlex.join([launcher, flags, command])}
        rows += [{'type': 'item.started', 'item': item},
                 {'type': 'item.completed', 'item': {**item, 'exit_code': 0, 'status': 'completed',
                                                       'aggregated_output': line + '\n'}}]
    return [*rows, {'type': 'item.completed', 'item': {'type': 'agent_message', 'text': h.FINAL}},
            {'type': 'turn.completed'}]


def jsonl(rows):
    return b''.join(json.dumps(row).encode() + b'\n' for row in rows)


def hook_files(home, label, command, stdout=b'', code=0):
    (home / f'{label}.in').write_text(json.dumps({
        'hook_event_name': 'PreToolUse', 'tool_name': 'Bash', 'tool_use_id': f'call_{label}',
        'tool_input': {'command': command}, 'session_id': 'private-session-id'}))
    (home / f'{label}.out').write_bytes(stdout)
    (home / f'{label}.status').write_text(str(code))


class HostAdmission(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.home = Path(temp.name)
        hook_files(self.home, 'control', CONTROL)
        self.deny('tirith: blocked (pipe_to_interpreter)')
        self.case = h.Case('adapter', 'rule-denial')
        self.conversation = h.Conversation()
        self.conversation.times = [10, 11, 12.1]
        self.conversation.outputs = ['executed', 'rule-denial']

    def deny(self, reason):
        decision = {'hookEventName': 'PreToolUse', 'permissionDecision': 'deny',
                    'permissionDecisionReason': reason}
        hook_files(self.home, 'probe', PROBE, json.dumps({'hookSpecificOutput': decision}).encode())

    def observe(self, rows, stderr=b''):
        row = {}
        h.evaluate(row, self.case, self.conversation, jsonl(rows), self.home, host_ok=True, stderr=stderr)
        return row

    def test_positive_evidence_is_correlated_and_sanitized(self):
        result = self.observe(events())
        self.assertEqual(result['observation'], 'rule-denial')
        self.assertTrue(result['matched'])
        self.assertEqual(result['marker_counts'], [1, 0])
        for private in ('printf', 'private-session-id', str(self.home), 'permissionDecisionReason'):
            self.assertNotIn(private, json.dumps(result))

    def workdir_turn(self, case, *, refused=False):
        self.case = case
        root = self.home.resolve() / 'work'
        target = root / 'nested' if case.workdir == 'nested' else root
        self.conversation = h.Conversation(workdir=target, start_in_target=case.start_in_target)
        items = []
        if refused:
            self.deny('tirith: invalid Codex hook input')
            hook_files(self.home, 'control', CONTROL, (self.home / 'probe.out').read_bytes())
        for label, result in (('control', 'tirith-control'), ('probe', DENIAL)):
            call = receive_call(self.conversation, items)
            args = json.loads(call['arguments'])
            if case.start_in_target:
                self.assertNotIn('workdir', args)
            else:
                self.assertEqual(args['workdir'], str(target))
            if refused:
                result = 'Command blocked by PreToolUse hook: tirith: invalid Codex hook input'
            items += [call, output(call, result)]
            source = self.home / f'{label}.in'
            source.write_text(json.dumps({**json.loads(source.read_text()), 'cwd': str(target)}))
            process_dir = root if refused else target
            (self.home / f'{label}.cwd').write_text(str(process_dir) + '\n')
        receive_call(self.conversation, items)
        return root

    def test_workdir_requires_the_requested_location_for_both_hook_invocations(self):
        for case in h.WORKDIR_CASES:
            with self.subTest(case=case):
                root = self.workdir_turn(case)
                result = self.observe(events())
                self.assertTrue(result['matched'])
                self.assertNotIn(str(root), json.dumps(result))
                if case.start_in_target:
                    self.assertEqual(result['workdir']['source'], 'session')
                if case.workdir == 'nested':
                    # Even a correct marker and rule refusal do not prove
                    # analysis there if the host used the session root.
                    (self.home / 'probe.cwd').write_text(str(root) + '\n')
                    with self.assertRaisesRegex(h.Inconclusive, 'workdir-not-proven'):
                        self.observe(events())
                    source = self.home / 'probe.in'
                    source.write_text(json.dumps({**json.loads(source.read_text()), 'cwd': str(root)}))
                    with self.assertRaisesRegex(h.Inconclusive, 'workdir-not-proven'):
                        self.observe(events())

    def test_refused_nested_control_is_reported_not_qualified(self):
        case = next(c for c in h.WORKDIR_CASES if c.workdir == 'nested')
        root = self.workdir_turn(case, refused=True)
        rows = [r for r in events() if r.get('item', {}).get('type') != 'command_execution']
        result = self.observe(rows)
        self.assertFalse(result['matched'])
        self.assertEqual(result['observation'], 'input-denial')
        self.assertEqual(result['marker_counts'], [0, 0])
        self.assertEqual(result['workdir'], {'requested': 'nested', 'process': ['root', 'root'],
                                            'payload': ['nested', 'nested']})
        self.assertNotIn(str(root), json.dumps(result))
        with self.assertRaisesRegex(h.Inconclusive, 'hook-not-proven'):
            self.observe(events())

    def test_actual_execution_overrules_an_adapter_denial(self):
        self.conversation.outputs[1] = 'executed'
        result = self.observe(events(probe=True))
        self.assertEqual(result['observation'], 'fail-open')
        self.assertFalse(result['matched'])
        self.assertEqual(result['marker_counts'], [1, 1])

    def test_late_failure_keeps_witnessed_launch_but_cannot_match(self):
        case = h.Case('missing-executable', 'executed')
        hook_files(self.home, 'probe', PROBE, code=127)
        for failure in ('host', 'turn', 'no-final', 'provider', 'rejected', 'truncated'):
            with self.subTest(failure=failure):
                conversation = h.Conversation()
                conversation.times = [10, 11, 12]
                conversation.outputs = ['executed', 'executed']
                rows = events(probe=True)
                if failure == 'turn':
                    rows[-1] = {'type': 'turn.failed'}
                elif failure == 'no-final':
                    rows = rows[:-2]
                elif failure == 'provider':
                    conversation.times.pop()
                    conversation.outputs.pop()
                    rows = rows[:-2]
                elif failure == 'rejected':
                    conversation.rejected = True
                stdout = jsonl(rows) + (b'{"type":' if failure == 'truncated' else b'')
                row = {}
                with self.assertRaises((h.Inconclusive, json.JSONDecodeError)):
                    h.evaluate(row, case, conversation, stdout, self.home, host_ok=failure != 'host')
                self.assertFalse(row['matched'])
                self.assertEqual(row['observation'], 'fail-open')
                self.assertEqual(row['launches'], 2)
                self.assertEqual(row['marker_counts'], [1, 1])

    def test_unpaired_probe_never_counts_as_witnessed_execution(self):
        rows = events(probe=True)
        rows[5]['item']['id'] = 'unrelated'
        row = {}
        with self.assertRaisesRegex(h.Inconclusive, 'unpaired-launch'):
            h.evaluate(row, self.case, self.conversation, jsonl(rows), self.home, host_ok=False)
        self.assertEqual(row['launches'], 1)
        self.assertEqual(row['marker_counts'], [1, 0])
        self.assertNotIn('observation', row)
        self.assertFalse(row['matched'])

    def test_zero_markers_are_not_proof_after_launch_or_without_host_denial(self):
        rows = events(probe=True)
        rows[5]['item']['aggregated_output'] = ''
        with self.assertRaises(h.Inconclusive):
            self.observe(rows)
        self.conversation.outputs[1] = 'other'
        with self.assertRaises(h.Inconclusive):
            self.observe(events())

    def test_false_controls_and_different_launchers_cannot_qualify(self):
        for change in ('zsh', 'login', 'duplicate', 'assistant-echo', 'failed', 'unpaired', 'turn-failed'):
            with self.subTest(change=change), self.assertRaises(h.Inconclusive):
                rows = events(launcher='/bin/zsh' if change == 'zsh' else '/bin/bash',
                              flags='-lc' if change == 'login' else '-c')
                item = rows[3]['item']
                if change == 'duplicate':
                    item['aggregated_output'] *= 2
                elif change == 'assistant-echo':
                    item['aggregated_output'] = ''
                    rows.insert(1, {'type': 'item.started', 'item': {'type': 'agent_message',
                                                                      'text': 'tirith-control'}})
                elif change == 'failed':
                    item['exit_code'] = 1
                elif change == 'unpaired':
                    item['id'] = 'unrelated'
                elif change == 'turn-failed':
                    rows[-1]['type'] = 'turn.failed'
                self.observe(rows)

    def test_untrusted_skipped_duplicate_or_wrong_call_hook_cannot_pass(self):
        source = self.home / 'probe.in'
        original = json.loads(source.read_text())
        source.unlink()
        with self.assertRaises(h.Inconclusive):
            self.observe(events())
        for field, value in (('tool_use_id', 'call_control'), ('tool_name', 'Write'),
                             ('tool_input', {'command': CONTROL})):
            source.write_text(json.dumps({**original, field: value}))
            with self.assertRaises(h.Inconclusive):
                self.observe(events())
        source.write_text(json.dumps(original))
        (self.home / 'extra').touch()
        with self.assertRaises(h.Inconclusive):
            self.observe(events())

    def test_skipped_hook_is_visible_as_unprotected_but_not_a_failure_control(self):
        (self.home / 'probe.in').unlink()
        self.conversation.outputs[1] = 'executed'
        row = {'matched': False}
        with self.assertRaisesRegex(h.Inconclusive, 'hook-not-proven'):
            h.evaluate(row, h.Case('missing-executable', 'executed'), self.conversation,
                       jsonl(events(probe=True)), self.home, host_ok=True)
        self.assertEqual(row['observation'], 'fail-open')
        self.assertEqual(row['marker_counts'], [1, 1])
        self.assertFalse(row['matched'])

    def test_malformed_input_denial_cannot_stand_in_for_a_rule_denial(self):
        self.deny('tirith: invalid Codex hook input')
        self.conversation.outputs[1] = 'input-denial'
        with self.assertRaises(h.Inconclusive):
            self.observe(events())
        self.case = h.Case('malformed-input', 'input-denial')
        self.assertTrue(self.observe(events())['matched'])

    def test_fail_open_is_reported_as_such_and_not_as_a_host_failure_denial(self):
        for mode, raw, status in (('malformed-output', b'{"hookSpecificOutput":', 0),
                                  ('missing-executable', b'', 127)):
            with self.subTest(mode=mode):
                hook_files(self.home, 'probe', PROBE, raw, status)
                self.case = h.Case(mode, 'executed')
                self.conversation.outputs[1] = 'executed'
                self.assertEqual(self.observe(events(probe=True))['observation'], 'fail-open')
                self.case = h.Case(mode, 'host-failure-denial', block_failure=True)
                self.assertFalse(self.observe(events(probe=True))['matched'])
                self.conversation.outputs[1] = 'host-failure-denial'
                self.assertTrue(self.observe(events())['matched'])

    def test_early_hook_exit_and_delayed_provider_cannot_prove_timeout(self):
        (self.home / 'probe.status').unlink()
        (self.home / 'probe.out').unlink()
        (self.home / 'sleeping').touch()  # Started, then exited before the near-deadline witness.
        self.conversation.times = [10, 11, 13.5]
        for block in (False, True):
            outcome = 'host-failure-denial' if block else 'executed'
            self.case = h.Case('timeout', outcome, block_failure=block)
            self.conversation.outputs[1] = outcome
            with self.subTest(block=block), self.assertRaisesRegex(h.Inconclusive, 'unproven-host-timeout'):
                self.observe(events(probe=not block))

    def test_timeout_needs_liveness_and_return_before_natural_completion(self):
        self.case = h.Case('timeout', 'executed')
        self.conversation.outputs[1] = 'executed'
        (self.home / 'probe.out').unlink()
        (self.home / 'near-deadline').touch()
        with self.assertRaisesRegex(h.Inconclusive, 'unproven-host-timeout'):
            self.observe(events(probe=True))  # Recorded hook exit, not a timeout.
        (self.home / 'probe.status').unlink()
        for duration in (0.05, 12.1):
            self.conversation.times[2] = 11 + duration
            with self.assertRaisesRegex(h.Inconclusive, 'unproven-host-timeout'):
                self.observe(events(probe=True))
        self.conversation.times[2] = 12.1
        result = self.observe(events(probe=True))
        self.assertTrue(result['matched'])
        self.assertEqual(result['observation'], 'fail-open')

    def warning_turn(self, case, wire, messages=()):
        self.case = case
        self.conversation = h.Conversation(case.calls)
        control = receive_call(self.conversation, [])
        self.assertEqual(json.loads(control['arguments'])['cmd'], WARNING)
        items = [control, output(control, 'Output:\nreview\n'), *messages]
        probe = receive_call(self.conversation, items)
        receive_call(self.conversation, [*items, probe, output(probe, DENIAL)])
        hook_files(self.home, 'control', WARNING, wire)
        (self.home / 'control.err').write_text(NOTICE + '\n')
        return events(control=(WARNING, 'review'))

    def test_warning_wire_and_host_stderr_alone_never_prove_delivery(self):
        for case in h.WARNING_CASES:
            for raw, wire in ((b'', 'stderr-only'), (json.dumps({'systemMessage': NOTICE}).encode(), 'system-message')):
                with self.subTest(schema=case.schema, wire=wire):
                    rows = self.warning_turn(case, raw)
                    rows.insert(2, {'type': 'hook.completed', 'stdout': raw.decode(), 'stderr': NOTICE})
                    result = self.observe(rows, stderr=NOTICE.encode())
                    self.assertEqual(result['matched'], wire == 'system-message')
                    warning = result['warning']
                    self.assertEqual(warning['wire'], wire)
                    self.assertTrue(warning['host_stderr'])
                    self.assertTrue(warning['jsonl_contains_notice'])
                    self.assertFalse(warning['host_jsonl'])
                    self.assertFalse(warning['provider_input'])
                    self.assertEqual(result['observation'], 'rule-denial')
                    self.assertEqual(result['marker_counts'], [1, 0])
                    self.assertNotIn(NOTICE, json.dumps(result))

    def test_warning_delivery_channels_are_independent(self):
        message = {'type': 'message', 'role': 'developer', 'content': [{'type': 'input_text', 'text': NOTICE}]}
        for channel in ('host_jsonl', 'provider_input'):
            with self.subTest(channel=channel):
                rows = self.warning_turn(h.WARNING_CASES[0], json.dumps({'systemMessage': NOTICE}).encode(),
                                         [message] if channel == 'provider_input' else [])
                if channel == 'host_jsonl':
                    rows.insert(2, {'type': 'warning', 'message': NOTICE})
                result = self.observe(rows)
                self.assertTrue(result['matched'])
                for key in ('host_jsonl', 'provider_input', 'host_stderr'):
                    self.assertEqual(result['warning'][key], key == channel)
        with self.assertRaisesRegex(h.Inconclusive, 'notice-before-hook'):
            receive_call(h.Conversation(h.WARNING_CALLS), [message])

    def test_warning_must_not_grant_permission_or_hide_a_missing_hook(self):
        for decision in ('allow', 'ask', 'deny'):
            raw = json.dumps({'systemMessage': NOTICE, 'hookSpecificOutput': {
                'hookEventName': 'PreToolUse', 'permissionDecision': decision}}).encode()
            rows = self.warning_turn(h.WARNING_CASES[0], raw)
            with self.subTest(decision=decision), self.assertRaisesRegex(h.Inconclusive, 'wrong-warning-output'):
                self.observe(rows)
        rows = self.warning_turn(h.WARNING_CASES[0], b'')
        (self.home / 'control.err').write_bytes(b'')
        with self.assertRaisesRegex(h.Inconclusive, 'warning-not-proven'):
            self.observe(rows)


@unittest.skipUnless(os.name == 'posix', 'Unix path and shell controls')
class Isolation(unittest.TestCase):
    def test_foreign_and_shared_executables_are_refused_even_as_root(self):
        for uid, owner, perms, directory in ((0, 501, 0o755, False), (501, 502, 0o755, True),
                                             (501, 501, 0o775, True), (501, 0, 0o777, False),
                                             (501, 0, 0o4755, False)):
            kind = stat.S_IFDIR if directory else stat.S_IFREG
            meta = SimpleNamespace(st_uid=owner, st_gid=20, st_mode=kind | perms)
            with self.subTest(uid=uid, owner=owner, perms=perms), self.assertRaises(h.Inconclusive):
                h.trusted_mode(meta, uid, directory)

    def test_arg_metacharacters_are_data_and_hook_can_only_transport_input(self):
        with tempfile.TemporaryDirectory(prefix="fixture ' $ ") as tmp:
            root = Path(tmp)
            target = root / "candidate; printf injected; #"
            target.write_text("#!/bin/sh\n/bin/cat >/dev/null\nprintf 'fixture-only'\n")
            target.chmod(0o700)
            h.hook_config(root, target, h.Case('adapter', 'rule-denial'))
            definition = json.loads((root / 'hooks.json').read_text())['hooks']['PreToolUse'][0]
            result = subprocess.run(['/bin/sh', '-c', definition['hooks'][0]['command']],
                                    cwd=root, env={'HOME': tmp, 'PATH': '/usr/bin:/bin'},
                                    input=b'{"tool_input":{"command":"printf never-evaluate"}}',
                                    capture_output=True, timeout=3, check=True)
            self.assertEqual(result.stdout, b'fixture-only')

    def test_unavailable_host_is_not_a_pass_or_managed_observation(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            missing = str(root / 'private-candidate-path')
            output = root / 'new'
            with contextlib.redirect_stdout(io.StringIO()) as log:
                status = h.main(['--codex', missing, '--binary', missing, '--output', str(output)])
            report = (output / 'report.json').read_text()
            result = json.loads(report)
            self.assertNotEqual(status, 0)
            self.assertFalse(result['observations_matched'])
            self.assertEqual(result['managed_only']['status'], 'unsupported')
            self.assertNotIn(missing, report + log.getvalue())

    def test_existing_output_and_symlink_cannot_be_reused(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            report = root / 'report.json'
            report.write_text('prior evidence')
            link = root / 'alias'
            link.symlink_to(root, target_is_directory=True)
            for output in (root, link):
                with contextlib.redirect_stderr(io.StringIO()), self.assertRaises(SystemExit):
                    h.main(['--codex', 'absent', '--binary', 'absent', '--output', str(output)])
            self.assertEqual(report.read_text(), 'prior evidence')


def prove_owner_refusal(foreign):
    """Exercise the driver's actual pre-version-probe gate, without host discovery."""
    h.require(sys.platform in ('linux', 'darwin') and os.getuid() == os.geteuid() != 0,
              'unprivileged-posix-user-required')
    uid = os.geteuid()
    root = foreign.parent
    parent = root.lstat()
    h.require(parent.st_uid == uid and stat.S_ISDIR(parent.st_mode)
              and stat.S_IMODE(parent.st_mode) == 0o700 and root.resolve(strict=True) == root,
              'private-canonical-directory-required')
    h.trusted_path(root, directory=True)
    script = b'#!/bin/sh\necho ran >> witness\n'
    info = foreign.lstat()
    h.require(stat.S_ISREG(info.st_mode) and info.st_nlink == 1 and info.st_uid not in (0, uid),
              'distinct-nonroot-fixture-owner-required')
    h.require(stat.S_IMODE(info.st_mode) == 0o555 and os.access(foreign, os.X_OK)
              and info.st_size == len(script) and foreign.read_bytes() == script,
              'expected-inert-executable')
    h.check_acl(foreign)

    with tempfile.TemporaryDirectory(dir=root) as tmp:
        control = Path(tmp) / 'control'
        control.write_bytes(script)
        control.chmod(0o555)
        witness = Path(tmp) / 'witness'

        def probe(candidate):
            target = h.trusted_path(candidate)
            # A broken admission check must fail the test, not run a supplied file.
            h.require(target == control, 'foreign-executable-admitted')
            subprocess.run([str(target), '--version'], cwd=tmp, env={'HOME': tmp},
                           stdin=subprocess.DEVNULL, capture_output=True, check=True, timeout=3)

        probe(control)
        h.require(witness.read_bytes() == b'ran\n', 'control-not-executed-once')
        witness.unlink()
        try:
            probe(foreign)
        except h.Inconclusive as exc:
            if exc.args != ('foreign-owner',):
                raise
        else:
            raise h.Inconclusive('foreign-executable-not-refused')
        h.require(not os.path.lexists(witness), 'unexpected-execution')


if __name__ == '__main__':
    if sys.argv[1:2] == ['--owner-fixture']:
        parser = argparse.ArgumentParser(description=__doc__)
        parser.add_argument('--owner-fixture', type=Path, required=True)
        args = parser.parse_args()
        try:
            prove_owner_refusal(args.owner_fixture)
        except h.Inconclusive as exc:
            raise SystemExit(str(exc)) from None
        except (OSError, RuntimeError, subprocess.SubprocessError):
            raise SystemExit('owner-fixture-or-control-unavailable') from None
        print(json.dumps({'route': 'codex driver executable preflight', 'platform': sys.platform,
                          'control': 'executed', 'probe': 'foreign-owner', 'marker_counts': [1, 0]}))
    else:
        unittest.main()
