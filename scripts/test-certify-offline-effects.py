#!/usr/bin/env python3
"""Synthetic observer/admission regressions. Not native INV-07 evidence."""
from collections import Counter
import importlib.util
import json
import os
from pathlib import Path
import select
import shutil
import subprocess
import sys
import tempfile
import unittest

spec = importlib.util.spec_from_file_location('offline', Path(__file__).with_name('certify-offline-effects.py'))
offline = importlib.util.module_from_spec(spec)
spec.loader.exec_module(offline)


class NamespaceControls(unittest.TestCase):
    def test_dns_nxdomain_correlates_exact_questions_without_reflecting_options(self):
        for name, kind, witness in [(b'\x03API\x03osv\x03dev', 1, 'miss'),
                                    (b'\x03api\x03osv\x03DEV', 28, 'miss'),
                                    (b'\x03api\x03osv\x03dev', 16, None),
                                    (b'\x10offline-contract\x07example', 1, 'url'),
                                    (b'\x10offline-contract\x07example\x03dns', 1, None)]:
            question = name + bytes((0, 0, kind, 0, 1))
            query = b'\x12\x34\x01\x00\0\1\0\0\0\0\0\1' + question + b'\0\0\x29\x04\xd0' + bytes(6)
            observed, reply = offline.dns_response(query, stall=False)
            self.assertEqual(observed, witness)
            self.assertEqual(reply, b'\x12\x34\x81\x83\0\1' + bytes(6) + question)
            self.assertEqual(offline.dns_response(query, stall=True), (witness, None))
        with self.assertRaises(offline.Invalid):
            offline.dns_response(query[:16], stall=False)

    def test_dormant_tunnels_are_not_active_links_or_routes(self):
        lo = {'ifname': 'lo', 'flags': ['LOOPBACK', 'UP'],
              'addr_info': [{'local': '127.0.0.1'}, {'local': '::1'}]}
        tunnel = {'ifname': 'tunl0', 'flags': ['NOARP'], 'addr_info': []}
        local = [{'dev': 'lo', 'dst': '127.0.0.0/8'}, {'dev': 'lo', 'dst': '::1'}]
        self.assertTrue(offline.isolated_links([lo, tunnel], local))
        self.assertFalse(offline.isolated_links([tunnel], []))
        for change in ({'flags': ['UP']}, {'operstate': 'UP'}, {'addr_info': [{'local': '10.0.0.3'}]},
                       {'addr_info': [{'local': 'fe80::1'}]}):
            self.assertFalse(offline.isolated_links([lo, {**tunnel, **change}], local))
        for route in ({'dev': 'eth0', 'dst': '192.0.2.0/24'}, {'dev': 'tunl0', 'dst': '2001:db8::/32'},
                      {'dev': 'lo', 'dst': 'default'}, {'dst': 'default'}):
            self.assertFalse(offline.isolated_links([lo], [*local, route]))


class TraceControls(unittest.TestCase):
    @unittest.skipUnless(sys.platform == 'linux' and shutil.which('strace', path=offline.PATH),
                         'requires Linux strace')
    def test_trace_timeout_terminates_grandchild_in_separate_session(self):
        # Only the grandchild can signal readiness. Hold a duplicate of the
        # reader across Popen cleanup: EOF proves no descendant kept writing.
        driver = '''import os, select
if os.fork():
    os.wait()
else:
    os.setsid()
    closed = select.poll()
    closed.register(1, select.POLLERR)
    os.write(1, b'R')
    closed.poll(5000)  # Self-release if the test closes its reader on failure.
'''
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            offline._require_trace_cleanup(root)
            with self.assertRaises(subprocess.TimeoutExpired), offline._traced(
                    root, [sys.executable, '-IBS', '-c', driver]) as proc:
                reader = os.dup(proc.stdout.fileno())
                self.addCleanup(os.close, reader)
                self.assertTrue(select.select([reader], [], [], 3)[0], 'worker did not start')
                self.assertEqual(os.read(reader, 1), b'R')
                proc.communicate(timeout=0)
            self.assertTrue(select.select([reader], [], [], 1)[0], 'separate-session worker survived timeout')
            self.assertEqual(os.read(reader, 1), b'')

    def test_failed_connect_in_grandchild_is_not_silence(self):
        tasks = {1: offline.task('''execve(0xa, 0xb, 0xc) = 0
clone3({flags=CLONE_VM|CLONE_THREAD}, 88) = 2
+++ exited with 0 +++
'''), 2: offline.task('''clone3({flags=CLONE_VM}, 88) = -1 ENOSYS (Function not implemented)
clone(child_stack=NULL, flags=SIGCHLD) = 3
+++ exited with 0 +++
'''), 3: offline.task('''execve(0x1, 0x2, 0x3) = 0
socket(AF_INET6, SOCK_DGRAM|SOCK_CLOEXEC, IPPROTO_IP) = 3
connect(3, {sa_family=AF_INET6, sin6_port=htons(53)}, 28) = -1 ENETUNREACH (Network is unreachable)
+++ exited with 1 +++
''')}
        status, io = offline.observe(tasks, 1, set())
        self.assertEqual(status, 0)
        self.assertEqual(io['dns_connect'], 1)
        self.assertEqual(io['failed_network_child'], 1)
        self.assertEqual(io['exec'], 2)
        with self.assertRaises(offline.Invalid):
            offline.observe({1: tasks[1], 2: tasks[2]}, 1, set())

    def test_sink_publication_needs_current_drainer_and_both_transport_attempts(self):
        def attempt(port):
            return (f'connect(5, {{sa_family=AF_INET, sin_port=htons({port}), '
                    'sin_addr=inet_addr("192.0.0.9")}, 16) = -1 ENETUNREACH\n')

        worker = 'prctl(PR_SET_NAME, "tirith-audit-dr"...) = 0\n'
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            # An earlier CLI, an unrelated connection on the current main
            # thread, and a named worker without its own attempt cannot help.
            (root / 'trace.1').write_text(worker + attempt(41303) + attempt(41302))
            (root / 'trace.2').write_text('clone3({flags=CLONE_THREAD}, 88) = 3\n')
            main = root / 'trace.3'
            main.write_text(attempt(41303) + 'clone(child_stack=NULL, flags=CLONE_THREAD) = 4\n')
            self.assertFalse(offline._sinks_started(root, 2))
            (root / 'trace.4').write_text(worker + 'clone3({flags=CLONE_THREAD}, 88) = 5\n')
            client = root / 'trace.5'
            client.write_text(attempt(41302) + attempt(41303))
            self.assertFalse(offline._sinks_started(root, 2))
            main.write_text(main.read_text() + attempt(41302))
            for incomplete in ('', attempt(41301), attempt(41303).rstrip()):
                client.write_text(incomplete)
                self.assertFalse(offline._sinks_started(root, 2))
            client.write_text(attempt(41303))
            self.assertTrue(offline._sinks_started(root, 2))
            with self.assertRaisesRegex(offline.Invalid, 'unterminated_trace'):
                offline.task(client.read_text())

    def test_sink_publication_failure_preserves_partial_matrix_without_credit(self):
        rows = {case: dict(case=case, stages={}, failures=[]) for case in offline.CASES}
        rows['cli-sinks-online'].update(stages={'check': dict(pid=71)}, failures=['sink_publication_failed'])
        report = {}
        with self.assertRaisesRegex(offline.Invalid, '^sink_publication_failed$'):
            offline.evaluate(Path('.'), {'driver': 70, 'results': list(rows.values())}, report)
        failed = next(row for row in report['results'] if row['case'] == 'cli-sinks-online')
        self.assertEqual(failed['stages'], {'check': {}})
        self.assertEqual(failed['failures'], ['sink_publication_failed'])

    def test_daemon_socket_is_local_but_refused_connect_is_not_a_daemon_witness(self):
        line = 'connect(4, {sa_family=AF_UNIX, sun_path="/tmp/owned/daemon.sock"}, 28)'
        for result, count in [('0', 1), ('-1 ECONNREFUSED', 0)]:
            _, io, _ = offline.task(f'{line} = {result}\n+++ exited with 0 +++\n')
            self.assertEqual(io['daemon_connect'], count)
            self.assertNotIn('network_connect', io)

    def test_truncated_trace_or_empty_matrix_is_inconclusive(self):
        for trace in ('', 'execve(0xa,0xb,0xc) = 0\n', '+++ killed by SIGKILL +++\n'):
            with self.assertRaises(offline.Invalid):
                offline.task(trace)
        with self.assertRaisesRegex(offline.Invalid, 'matrix'):
            offline.evaluate(Path('.'), {'results': []}, {})
        with self.assertRaisesRegex(offline.Invalid, 'missing_dns_stall_control'):
            offline.evaluate(Path('.'), {'results': []}, {}, stall=True)

    def test_watchdog_preserves_partial_matrix_before_trace_admission(self):
        for failures in (['cli_timeout'], ['daemon_teardown_timeout'], ['cli_timeout', 'daemon_teardown_timeout']):
            for trace in ('+++ killed by SIGKILL +++\n', 'execve(0xa, 0xb, 0xc) = 0\n', None):
                with self.subTest(failures=failures, trace=trace), tempfile.TemporaryDirectory() as directory:
                    root = Path(directory)
                    rows = {case: dict(case=case, stages={}, failures=[]) for case in offline.CASES}
                    rows['cli-hit-online'].update(decision='allow', rules=[], stages={'check': dict(pid=71, exit=0)})
                    stages = {'server': dict(pid=72, dns_nxdomain=0), 'check': dict(pid=73)}
                    for name, reason, code in [('server', 'daemon_teardown_timeout', 0), ('check', 'cli_timeout', 1)]:
                        if reason not in failures:
                            stages[name]['exit'] = code
                        elif trace is not None:
                            (root / f"trace.{stages[name]['pid']}").write_text(trace)
                    rows['daemon-url-online'].update(failures=failures, stages=stages)
                    report = {}
                    with self.assertRaisesRegex(offline.Invalid, '^' + failures[0] + '$'):
                        offline.evaluate(root, {'driver': 70, 'results': list(rows.values())}, report)
                    retained = {row['case']: row for row in report['results']}
                    self.assertEqual(list(retained), list(offline.CASES))
                    self.assertEqual(retained['cli-hit-online']['stages'], {'check': {'exit': 0}})
                    failed = retained['daemon-url-online']
                    self.assertEqual(failed['failures'], failures)
                    self.assertEqual(failed['stages']['server']['dns_nxdomain'], 0)
                    for name, reason in [('server', 'daemon_teardown_timeout'), ('check', 'cli_timeout')]:
                        stage = failed['stages'][name]
                        self.assertEqual('exit' in stage, reason not in failures)
                        self.assertNotIn('pid', stage)
                        self.assertNotIn('io', stage)

    def test_stall_watchdog_keeps_matrix_and_unanswered_observations(self):
        report = {'results': [{'case': 'cli-hit-online', 'decision': 'allow'}]}
        row = dict(case='cli-miss-dns-stall', failures=['dns_stall_timeout'], limit_ms=2500,
                   stages={'check': dict(pid=80, elapsed_ms=2501, dns_unanswered=2)})
        with self.assertRaisesRegex(offline.Invalid, 'dns_stall_timeout'):
            offline.evaluate(Path('.'), {'results': [row]}, report, stall=True)
        self.assertEqual(report['results'], [{'case': 'cli-hit-online', 'decision': 'allow'}])
        self.assertEqual(report['dns_stall_control']['stages'], {'check': {'elapsed_ms': 2501, 'dns_unanswered': 2}})


class AdmissionControls(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name)

    def failures(self, case, stages, **facts):
        row = {'case': case, 'failures': [], 'stages': stages, **facts}
        offline.qualify(row, self.root)
        return row['failures']

    def test_check_cannot_take_credit_for_a_local_daemon_fallback(self):
        data = self.root / 'data/tirith'
        data.mkdir(parents=True)
        event = {'entry_type': 'verdict', 'session_id': 'inv07-contract', 'action': 'Allow',
                 'rule_ids': [], 'interactive': False, 'policy_path': 'client'}
        verdict = {'action': 'allow', 'bypass_honored': False, 'findings': [], 'policy_path_used': 'client'}
        (data / 'log.jsonl').write_text(json.dumps(event))
        result = subprocess.CompletedProcess([], 0, json.dumps(verdict).encode())
        with self.assertRaisesRegex(offline.Invalid, 'local_fallback'):
            offline.decision(self.root, 'hit', 'env', 'server', False, result, {})
        event['policy_path'] = 'server'
        (data / 'log.jsonl').write_text(json.dumps(event))
        with self.assertRaisesRegex(offline.Invalid, 'local_fallback'):
            offline.decision(self.root, 'hit', 'env', 'server', False, result, {})

    def test_policy_audit_must_hide_the_marker_for_each_authority(self):
        log = self.root / 'data/tirith/log.jsonl'
        log.parent.mkdir(parents=True)
        rules = ['custom_rule_match']
        for route in ('daemon', 'cli', 'receipt'):
            receipt = route == 'receipt'
            path = 'server' if route == 'daemon' else 'client'
            event = {'entry_type': 'verdict', 'session_id': 'inv07-contract', 'action': 'Warn',
                     'rule_ids': rules, 'interactive': receipt, 'policy_path': path,
                     'command_redacted': '' if route == 'daemon' else 'echo [REDACTED]'}
            verdict = {'action': 'warn', 'policy_path_used': path, 'bypass_honored': False,
                       'findings': [{'rule_id': 'custom_rule_match'}]}
            for mode in ('env', 'flag', 'online'):
                with self.subTest(case=f'{route}-policy-{mode}'):
                    bypass = route == 'daemon' and mode == 'flag'
                    verdict['bypass_requested'] = bypass
                    result = subprocess.CompletedProcess([], 2, b'' if receipt else json.dumps(verdict).encode())
                    log.write_text(json.dumps(event))
                    row = {}
                    offline.decision(self.root, 'policy', mode, path, receipt, result, row, bypass=bypass)
                    self.assertEqual(row, {'decision': 'warn', 'rules': rules, 'policy_source': 'local_not_remote'})
                    for leak in (json.dumps({**event, 'command_redacted': 'echo inv07marker'}),
                                 json.dumps({**event, 'detail': ['inv07marker']}).replace('inv07', r'inv\u00307')):
                        log.write_text(leak)
                        with self.assertRaisesRegex(offline.Invalid, 'audit_marker_exposed'):
                            offline.decision(self.root, 'policy', mode, path, receipt, result, {}, bypass=bypass)

    def test_armed_is_not_consumed_and_consumption_cannot_go_online(self):
        stages = {'register': {'exit': 0, 'dns_nxdomain': 0, 'io': Counter({'exec': 1})},
                  'preflight': {'exit': 2, 'dns_nxdomain': 0, 'io': Counter({'exec': 1})},
                  'consume': {'exit': 0, 'dns_nxdomain': 0, 'io': Counter({'exec': 1})}}
        facts = {'decision': 'warn', 'rules': ['package_lookup_incomplete'], 'consumption': 'committed'}
        self.assertFalse(self.failures('receipt-miss-flag', stages, **facts))
        del stages['consume']['dns_nxdomain']
        self.assertIn('consume_wrong_dns_control', self.failures('receipt-miss-flag', stages, **facts))
        stages['consume']['dns_nxdomain'] = 0
        stages['consume']['io']['network_socket'] = 1
        self.assertIn('consume_unexpected_network', self.failures('receipt-miss-flag', stages, **facts))
        stages['consume']['io']['network_socket'] = 0
        stages['consume']['exit'] = 1
        facts['consumption'] = 'decision_changed'
        self.assertIn('consume_not_committed', self.failures('receipt-miss-env', stages, **facts))
        del stages['consume']
        self.assertIn('missing_stage_or_decision', self.failures('receipt-miss-env', stages, **facts))

    def test_lookups_require_both_the_authority_socket_and_matching_dns_traffic(self):
        for profile, code, action, rules in [('miss', 2, 'warn', ['package_lookup_incomplete']),
                                             ('url', 1, 'block', ['plain_http_to_sink', 'analysis_incomplete'])]:
            stages = {'server': {'exit': 0, 'io': Counter(exec=1, network_socket=1, datagram=1)},
                      'check': {'exit': code, 'io': Counter(exec=1, daemon_connect=1)}}
            case = f'daemon-{profile}-online'
            facts = {'decision': action, 'rules': rules}
            if profile == 'miss':
                facts['gap_reason'] = 'transport_failed'
            self.assertIn('server_lookup_not_observed', self.failures(case, stages, **facts))
            stages['server']['dns_nxdomain'] = 1
            self.assertFalse(self.failures(case, stages, **facts))
            for missing in ('network_socket', 'datagram'):
                del stages['server']['io'][missing]
                self.assertIn('server_lookup_not_observed', self.failures(case, stages, **facts))
                stages['server']['io'][missing] = 1
            stages['server']['io'] = Counter(exec=1)
            stages['check']['io'].update(network_socket=1, datagram=1)
            failures = self.failures(case, stages, **facts)
            self.assertIn('server_lookup_not_observed', failures)
            self.assertIn('check_unexpected_network', failures)

    def test_stalled_dns_requires_bounded_incomplete_cli_and_unanswered_query(self):
        case = 'cli-miss-dns-stall'
        facts = dict(decision='warn', rules=['package_lookup_incomplete'], limit_ms=2500,
                     gap_reason='deadline_exhausted')
        sockets = dict(network_socket=1, datagram=1)
        check = dict(exit=2, elapsed_ms=1100, dns_unanswered=1, io=Counter(exec=2, child_exec=1, **sockets))
        self.assertFalse(self.failures(case, {'check': check}, **facts))
        for change in (dict(elapsed_ms=0), dict(elapsed_ms=2500), dict(elapsed_ms=5682),
                       dict(dns_unanswered=0), dict(dns_nxdomain=1), dict(io=Counter(exec=2, child_exec=1)),
                       dict(io=Counter(exec=2, child_exec=1, network_socket=1)),
                       dict(io=Counter(exec=1, **sockets)), dict(io=Counter(exec=3, child_exec=2, **sockets)),
                       dict(exit=0)):
            with self.subTest(change=change):
                self.assertTrue(self.failures(case, {'check': {**check, **change}}, **facts))
        for change in (dict(gap_reason='transport_failed'), dict(gap_reason='offline'),
                       dict(decision='allow', rules=[]), dict(limit_ms=6000)):
            with self.subTest(change=change):
                self.assertTrue(self.failures(case, {'check': check}, **{**facts, **change}))

    def test_online_miss_requires_transport_failure_not_an_expired_deadline(self):
        data = self.root / 'data/tirith'
        data.mkdir(parents=True)
        event = {'entry_type': 'verdict', 'session_id': 'inv07-contract', 'action': 'Warn',
                 'rule_ids': ['package_lookup_incomplete'], 'interactive': False, 'policy_path': 'server'}
        (data / 'log.jsonl').write_text(json.dumps(event))
        gap = {'rule_id': 'package_lookup_incomplete', 'severity': 'MEDIUM'}
        verdict = {'action': 'warn', 'bypass_honored': False, 'policy_path_used': 'server', 'findings': [gap]}
        for failure in ('deadline exhausted', 'was skipped by offline mode'):
            gap['description'] = 'OSV lookup ' + failure
            with self.assertRaisesRegex(offline.Invalid, 'wrong_gap_reason'):
                offline.decision(self.root, 'miss', 'online', 'server', False,
                                 subprocess.CompletedProcess([], 2, json.dumps(verdict).encode()), {})
        for mode, reason, expected in [('online', 'transport failed', 'transport_failed'),
                                       ('dns-stall', 'deadline exhausted', 'deadline_exhausted'),
                                       ('flag', 'was skipped by offline mode', 'offline')]:
            gap['description'] = 'OSV lookup ' + reason
            result = subprocess.CompletedProcess([], 2, json.dumps(verdict).encode())
            row = {}
            offline.decision(self.root, 'miss', mode, 'server', False, result, row)
            self.assertEqual(row['gap_reason'], expected)
            if mode != 'dns-stall':
                with self.assertRaisesRegex(offline.Invalid, 'wrong_gap_reason'):
                    offline.decision(self.root, 'miss', 'dns-stall', 'server', False, result, {})
        gap['description'] = 'OSV lookup transport failed; OSV lookup deadline exhausted'
        with self.assertRaisesRegex(offline.Invalid, 'wrong_gap_reason'):
            offline.decision(self.root, 'miss', 'dns-stall', 'server', False,
                             subprocess.CompletedProcess([], 2, json.dumps(verdict).encode()), {})

    def test_url_gap_reason_must_distinguish_transport_failure_from_offline(self):
        data = self.root / 'data/tirith'
        data.mkdir(parents=True)
        rules = ['plain_http_to_sink', 'analysis_incomplete']
        event = {'entry_type': 'verdict', 'session_id': 'inv07-contract', 'action': 'Block',
                 'rule_ids': rules, 'interactive': False, 'policy_path': 'server'}
        (data / 'log.jsonl').write_text(json.dumps(event))
        gap = {'rule_id': 'analysis_incomplete', 'severity': 'HIGH'}
        verdict = {'action': 'block', 'bypass_honored': False, 'policy_path_used': 'server',
                   'findings': [gap, {'rule_id': 'plain_http_to_sink'}]}
        skipped = 'Safe Browsing URL checks were skipped because offline mode forbids DNS and HTTP'
        dns = 'Safe Browsing DNS classification failed; unverified origins were not sent'
        deadline = 'Safe Browsing URL lookup deadline exhausted'
        for mode, reason in [('flag', skipped), ('env', skipped), ('online', dns)]:
            gap['description'] = reason
            result = subprocess.CompletedProcess([], 1, json.dumps(verdict).encode())
            offline.decision(self.root, 'url', mode, 'server', False, result, {})
        for mode, reason in [('online', skipped), ('env', dns), ('online', deadline),
                             ('online', dns + '; ' + deadline), ('flag', skipped + '; ' + deadline),
                             ('online', dns + '; ' + skipped), ('env', skipped + '; ' + dns)]:
            with self.subTest(mode=mode, reason=reason), self.assertRaisesRegex(offline.Invalid, 'url_gap_not_disclosed'):
                gap['description'] = reason
                result = subprocess.CompletedProcess([], 1, json.dumps(verdict).encode())
                offline.decision(self.root, 'url', mode, 'server', False, result, {})
        verdict['findings'].pop(0)
        with self.assertRaisesRegex(offline.Invalid, 'wrong_verdict'):
            offline.decision(self.root, 'url', 'online', 'server', False,
                             subprocess.CompletedProcess([], 1, json.dumps(verdict).encode()), {})

    def test_dispatch_controls_require_both_transports_and_the_local_queue(self):
        _, io, _ = offline.task('''execve(0x1, 0x2, 0x3) = 0
prctl(PR_SET_NAME, "tirith-audit-dr"...) = 0
connect(5, {sa_family=AF_INET, sin_port=htons(41303), sin_addr=inet_addr("192.0.0.9")}, 16) = -1 ENETUNREACH
connect(6, {sa_family=AF_INET, sin_port=htons(41302), sin_addr=inet_addr("192.0.0.9")}, 16) = -1 ENETUNREACH
+++ exited with 2 +++
''')
        stages = {'check': {'exit': 2, 'io': io}}
        facts = {'decision': 'warn', 'rules': ['custom_rule_match'], 'queued_redacted': True}
        self.assertFalse(self.failures('cli-sinks-online', stages, **facts))
        self.assertIn('check_unexpected_network', self.failures('cli-sinks-env', stages, **facts))
        for witness in ('webhook_connect', 'audit_connect', 'audit_worker'):
            io[witness] = 0
            self.assertIn('missing_sink_control', self.failures('cli-sinks-online', stages, **facts))
            io[witness] = 1
        facts['queued_redacted'] = False
        self.assertIn('redacted_queue_missing', self.failures('cli-sinks-online', stages, **facts))

    def test_policy_fallback_requires_attempt_online_and_silence_offline(self):
        stages = {'check': {'exit': 2, 'io': Counter({'exec': 1})}}
        facts = {'decision': 'warn', 'rules': ['custom_rule_match'], 'policy_source': 'local_not_remote'}
        self.assertIn('check_policy_not_observed', self.failures('cli-policy-online', stages, **facts))
        stages['check']['io'].update(network_connect=1, policy_connect=1)
        self.assertFalse(self.failures('cli-policy-online', stages, **facts))
        self.assertIn('check_unexpected_network', self.failures('cli-policy-flag', stages, **facts))

    def test_update_timestamps_alone_do_not_witness_a_refresh(self):
        for name in ('threatdb-spawned-at', 'threatdb-next-check-at'):
            (self.root / name).write_text('120')
        stages = {'check': {'exit': 0, 'io': Counter({'exec': 1})}}
        facts = {'decision': 'allow', 'rules': []}
        self.assertIn('refresh_attempt_not_observed', self.failures('cli-refresh-online', stages, **facts))
        self.assertIn('unexpected_threatdb-spawned-at', self.failures('cli-refresh-env', stages, **facts))
        stages['check']['io'].update({'exec': 1, 'child_exec': 1, 'failed_network_child': 1, 'network_socket': 1})
        self.assertFalse(self.failures('cli-refresh-online', stages, **facts))


if __name__ == '__main__':
    unittest.main()
