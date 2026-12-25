#!/usr/bin/env python3
"""Offline evidence admission tests. These do not qualify a host or run a candidate."""

from contextlib import redirect_stdout
import errno
import hashlib
import importlib.util
import io
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch


spec = importlib.util.spec_from_file_location('boundary', Path(__file__).with_name('certify-platform-boundaries.py'))
boundary = importlib.util.module_from_spec(spec)
spec.loader.exec_module(boundary)


class Decision(unittest.TestCase):
    def warning(self, schema=3):
        value = {'schema_version': schema, 'action': 'warn', 'requires_approval': True,
                 'bypass_honored': False, 'interactive_detected': False,
                 'findings': [{'rule_id': 'custom_rule_match'}]}
        if schema == 4:
            value['recovery'] = {'schema_version': 1, 'execution_permitted': False}
        return value

    def admit(self, body, schema=3, code=2, *, policy_gate=False):
        if isinstance(body, dict):
            body = json.dumps(body).encode()
        result = subprocess.CompletedProcess([], code, body, b'')
        return boundary.verdict(result, schema, 'warn', True, 'custom_rule_match', policy_gate=policy_gate)

    def test_inactive_rows_reject_even_one_gate_field(self):
        for schema in (3, 4):
            for action, code, pending in (('allow', 0, False), ('block', 1, False),
                                          ('warn', 2, False), ('warn', 2, True)):
                value = dict(self.warning(schema), action=action, requires_approval=pending)
                if action == 'allow':
                    value['findings'] = []
                for field, stale in (('approval_rule', 'custom_rule_match'), ('approval_fallback', 'block'),
                                     ('approval_timeout_secs', 0), ('approval_description', 'old review')):
                    for extra in (stale, None):
                        with self.subTest(schema=schema, action=action, pending=pending, field=field, extra=extra):
                            body = json.dumps({**value, field: extra}).encode()
                            result = subprocess.CompletedProcess([], code, body, b'')
                            with self.assertRaisesRegex(boundary.Gap, 'spurious approval gate'):
                                boundary.verdict(result, schema, action, pending)

    def test_policy_gate_preserves_configured_indefinite_timeout(self):
        for schema in (3, 4):
            value = dict(self.warning(schema), approval_rule='custom_rule_match', approval_fallback='block',
                         approval_timeout_secs=0, approval_description='Review required')
            admitted = self.admit(value, schema, policy_gate=True)
            self.assertEqual(admitted['approval_timeout_secs'], 0)
            for field, changes in (('approval_timeout_secs', (None, False, 0.0, '0', 1)),
                                   ('approval_rule', ('other',)), ('approval_fallback', ('allow',)),
                                   ('approval_description', (None, False))):
                for change in changes:
                    with self.subTest(schema=schema, field=field, change=change), self.assertRaises(boundary.Gap):
                        self.admit({**value, field: change}, schema, policy_gate=True)
            del value['approval_timeout_secs']
            with self.assertRaises(boundary.Gap):
                self.admit(value, schema, policy_gate=True)

    def test_usage_or_ambiguous_approval_is_not_a_warning(self):
        body = json.dumps(self.warning()).encode()
        for bad in (b'', b'{}', b'[]', body + body, b'{"other":NaN,' + body[1:],
                    b'{"requires_approval":false,' + body[1:]):
            with self.assertRaises(boundary.Gap):
                self.admit(bad)
        for schema in (3, 4):
            value = self.warning(schema)
            del value['requires_approval']
            for bad in (value, *[dict(value, requires_approval=x) for x in (False, 1, 'true', None)]):
                with self.assertRaises(boundary.Gap):
                    self.admit(bad, schema)

    def test_obligation_and_causal_finding_survive_both_schemas(self):
        for schema in (3, 4):
            value = self.warning(schema)
            self.assertIs(self.admit(value, schema)['requires_approval'], True)
            for changes in ({'action': 'allow'}, {'findings': [{'rule_id': 'other'}]},
                            {'bypass_honored': True}, {'interactive_detected': True},
                            {'schema_version': float(schema)}, {'recovery': {'schema_version': 1,
                                                                           'execution_permitted': True}}):
                with self.subTest(schema=schema, changes=changes), self.assertRaises(boundary.Gap):
                    self.admit({**value, **changes}, schema)
            with self.assertRaises(boundary.Gap):
                self.admit(value, schema, code=0)


class Isolation(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name).resolve()

    def test_crlf_output_still_requires_one_unambiguous_document(self):
        result = b'{\r\n  "version": "0.5.0"\r\n}\r\n'
        self.assertEqual(boundary.document(result), {'version': '0.5.0'})
        for extra in (result, b'partial\r\n', b'\r\n{}'):
            with self.subTest(extra=extra), self.assertRaises(boundary.Gap):
                boundary.document(result + extra)

    def test_missing_checker_cannot_qualify_native_controls_or_expose_paths(self):
        output = io.StringIO()
        with redirect_stdout(output):
            status = boundary.main(['--binary', str(self.root / 'absent'), '--android'])
        report = json.loads(output.getvalue())
        self.assertNotEqual(status, 0)
        self.assertNotIn(str(self.root), output.getvalue())
        for name in ('subject', '261.runtime', '272.stdin', '266.malformed', '266.directory'):
            self.assertEqual(report['records'][name]['status'], 'missing_evidence')
        self.assertEqual(report['records']['272.external_sources']['status'], 'skipped')

    def test_child_receives_only_private_state_and_piped_input(self):
        with patch.dict(os.environ, {'TIRITH': '0', 'TIRITH_POLICY_ROOT': 'ambient',
                                     'HERMES_HOME': 'ambient', 'TIRITH_DEFER': '1',
                                     'COMSPEC': 'ambient', 'PATHEXT': 'ambient'}):
            binary = boundary.Executable(Path(sys.executable).resolve(strict=True))
            binary.pin()
            fixture = boundary.Fixture(binary, self.root)
            if os.name == 'nt':
                for key in ('SystemRoot', 'WINDIR'):
                    self.assertEqual(fixture.env.get(key), os.environ.get(key))
            result = fixture.run(('-IB', '-c', '''
import os, sys
from pathlib import Path
assert Path('.git').is_dir()
for name in ('TIRITH', 'TIRITH_POLICY_ROOT', 'HERMES_HOME', 'TIRITH_DEFER', 'COMSPEC', 'PATHEXT'):
    assert name not in os.environ
if os.name == 'nt':
    assert os.environ['SystemRoot']
for name in ('PATH', 'HOME', 'XDG_CONFIG_HOME', 'XDG_STATE_HOME', 'XDG_DATA_HOME', 'TMPDIR'):
    assert Path(os.environ[name]).parent == Path.cwd().parent
assert os.environ['TIRITH_OFFLINE'] == '1'
assert os.environ['TIRITH_LOG'] == '0'
assert not sys.stdin.isatty() and sys.stdin.buffer.read() == b'echo review'
'''), boundary.REVIEW)
        self.assertEqual(result.returncode, 0, result.stderr)

    def test_disconnected_and_ordinary_absent_are_not_phantom_evidence(self):
        def disconnected():
            raise OSError(errno.ENOTCONN, 'sensitive-path')

        absent = boundary.observe(lambda: boundary.mount_lookup(self.root))
        lost = boundary.observe(disconnected)
        self.assertEqual((absent['status'], lost['status']), ('unsupported', 'unsupported'))
        self.assertNotEqual(absent['reason'], lost['reason'])
        self.assertNotIn('sensitive-path', lost['reason'])

    def test_unrepresentable_or_trimmed_root_is_unsupported_before_lookup(self):
        # The second name encodes to valid UTF-8, but decodes to a different name.
        for name in ('bad-\udcff', 'alias-\udcc3\udca9', 'trimmed ', 'nul\0byte'):
            with self.subTest(name=name):
                row = boundary.observe(lambda: boundary.mount_lookup(self.root / name))
                self.assertEqual(row['status'], 'unsupported')
                self.assertIn('UTF-8', row['reason'])
                self.assertNotIn(str(self.root), row['reason'])

    def test_real_named_directory_is_not_a_virtual_control(self):
        named = self.root / '.tirith/policy.yaml'
        named.mkdir(parents=True)
        with self.assertRaisesRegex(boundary.Gap, 'empty listing'):
            boundary.mount_lookup(self.root)
        self.assertTrue(named.is_dir())

    def test_non_posix_android_probe_is_unsupported_without_loading_the_process(self):
        with patch.object(os, 'name', 'nt'), patch.object(boundary.ctypes, 'CDLL', side_effect=AssertionError):
            result = boundary.observe(lambda: boundary.android_runtime(None))
        self.assertEqual(result['status'], 'unsupported')

    def test_android_environment_variables_are_not_device_evidence(self):
        if os.name == 'posix' and getattr(boundary.ctypes.CDLL(None), '__system_property_get', None) is not None:
            self.skipTest('requires a non-Bionic workstation')
        with patch.dict(os.environ, {'ANDROID_ROOT': '/system', 'ANDROID_API': '35', 'TERMUX_VERSION': '1'}):
            result = boundary.observe(lambda: boundary.android_runtime(None))
        self.assertEqual(result['status'], 'unsupported')


class ExecutableIdentity(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory())).resolve()
        self.binary = self.root / 'checker'
        self.binary.write_bytes(b'build A')
        self.binary.chmod(0o700)
        self.launches = []

    def version(self, argv, **kwargs):
        # Both synthetic images advertise the same version.
        self.launches.append(Path(argv[0]).read_bytes())
        return subprocess.CompletedProcess(argv, 0, b'{"version":"0.5.0"}', b'')

    def replace(self):
        other = self.root / 'other'
        other.write_bytes(b'build B')
        other.chmod(0o700)
        other.replace(self.binary)

    def report(self, run):
        output = io.StringIO()
        with patch.object(subprocess, 'run', run), redirect_stdout(output):
            code = boundary.main(['--binary', str(self.binary)])
        report = json.loads(output.getvalue())
        self.assertNotIn(str(self.root), output.getvalue())
        self.assertEqual(code, 1)
        self.assertEqual(report['selected_controls'], 'incomplete')
        self.assertEqual(report['records']['subject']['status'], 'failed')
        return report['records']

    def virtual_probe(self, change):
        if not hasattr(boundary.signal, 'SIGALRM'):
            self.skipTest('requires POSIX lookup deadline')
        sandbox = Path(self.enterContext(tempfile.TemporaryDirectory(dir=self.root)))
        view = sandbox / 'view'
        (view / '.tirith/policy.yaml').mkdir(parents=True)
        empty = sandbox / 'empty'
        empty.mkdir()
        binary = boundary.Executable(self.binary)
        binary.pin()
        fixture = boundary.Fixture(binary, sandbox / 'private')

        # Hide the real directory only from enumeration. Named lookups and
        # replacements use real filesystem objects, not scripted stat results.
        scan = os.scandir

        def unlisted(path):
            return scan(empty if path == view else path)

        def run(argv, *, env, input, **kwargs):
            change(Path(env['TIRITH_POLICY_ROOT']), input)
            clean = input == boundary.CLEAN
            value = {'schema_version': 3, 'action': 'allow' if clean else 'warn',
                     'requires_approval': False, 'bypass_honored': False, 'interactive_detected': False,
                     'findings': [] if clean else [{'rule_id': 'custom_rule_match', 'custom_rule_id': 'local-review'}]}
            return subprocess.CompletedProcess(argv, 0 if clean else 2, json.dumps(value).encode(), b'')

        with patch.object(sys, 'platform', 'linux'), patch.object(os, 'scandir', unlisted), \
                patch.object(subprocess, 'run', run):
            return boundary.observe(lambda: boundary.virtual_policy(fixture, view))

    def test_ordinary_absence_after_either_probe_is_not_virtual_evidence(self):
        for lost_at in (boundary.CLEAN, boundary.REVIEW):
            def change(root, command):
                named = root / '.tirith/policy.yaml'
                if command == lost_at:
                    named.rmdir()
                elif command == boundary.REVIEW:
                    # A check only at the very end would miss the earlier loss.
                    named.mkdir()

            with self.subTest(lost_at=lost_at):
                row = self.virtual_probe(change)
                self.assertEqual(row['status'], 'unsupported')
                self.assertIn('ordinary absent lookup', row['reason'])

    def test_equivalent_lookups_on_replaced_directories_are_not_one_view(self):
        for replace_root in (False, True):
            def change(root, command):
                if command == boundary.REVIEW:
                    target = root if replace_root else root / '.tirith/policy.yaml'
                    old = root.parent / 'old'
                    target.rename(old)
                    target.mkdir()
                    if replace_root:
                        (old / '.tirith').rename(root / '.tirith')

            with self.subTest(replace_root=replace_root):
                row = self.virtual_probe(change)
                self.assertEqual(row['status'], 'failed')
                self.assertIn('virtual policy view changed', row['reason'])

    def test_virtual_check_rejects_replaced_executable(self):
        def change(root, command):
            if command == boundary.REVIEW:
                self.replace()

        row = self.virtual_probe(change)
        self.assertEqual(row['status'], 'failed')
        self.assertIn('executable identity changed', row['reason'])

    def test_named_exe_must_match_the_open_handle_even_for_identical_bytes(self):
        image = self.root / "Owner's tool.exe"
        other = self.root / 'other.exe'
        self.binary.rename(image)
        shutil.copy2(image, other)
        binary = boundary.Executable(image)
        self.assertEqual(binary.pin(), hashlib.sha256(b'build A').hexdigest())
        with other.open('rb') as stream:
            with self.assertRaisesRegex(boundary.Gap, 'identity changed'):
                binary.verify(stream)
        with self.assertRaisesRegex(boundary.Gap, 'identity changed'):
            binary.digest()

    def test_first_failed_control_does_not_mask_later_refusals(self):
        output = io.StringIO()
        # A version-only process cannot satisfy any checker contract. Every
        # independent control must still run and report its own check site.
        with patch.object(subprocess, 'run', self.version), redirect_stdout(output):
            code = boundary.main(['--binary', str(self.binary)])
        self.assertEqual(code, 1)
        self.assertNotIn(str(self.root), output.getvalue())
        report = json.loads(output.getvalue())
        self.assertEqual(report['selected_controls'], 'incomplete')
        self.assertEqual(report['records']['subject']['status'], 'passed')
        for name in ('272.stdin', '266.malformed', '266.directory'):
            row = report['records'][name]
            self.assertEqual(row['status'], 'failed')
            self.assertGreater(row['line'], 0)
        self.assertIn('unknown option', report['records']['272.stdin']['reason'])
        for name in ('266.malformed', '266.directory'):
            self.assertIn('wrong action or exit', report['records'][name]['reason'])

    def test_same_version_replacement_before_first_control_is_not_launched(self):
        stdin_contract = boundary.stdin_contract

        def replaced(fixture):
            self.replace()
            return stdin_contract(fixture)

        with patch.object(boundary, 'stdin_contract', replaced):
            rows = self.report(self.version)
        self.assertEqual(self.launches, [b'build A'])
        self.assertIn('identity changed', rows['272.stdin']['reason'])
        self.assertEqual(rows['266.malformed']['status'], 'missing_evidence')

    def test_change_during_version_withdraws_the_diagnostic(self):
        def changed(argv, **kwargs):
            result = self.version(argv, **kwargs)
            self.replace()
            return result

        rows = self.report(changed)
        self.assertNotIn('version', rows['subject'])
        self.assertEqual(rows['272.stdin']['status'], 'missing_evidence')
        self.assertEqual(self.launches, [b'build A'])

    def test_final_rehash_withdraws_earlier_successes_even_with_stale_metadata(self):
        def probe(fixture, directory=False):
            result = fixture.diagnostic('version')
            if directory:
                self.binary.write_bytes(b'build B')
            return result

        # Simulate a filesystem still serving the initial metadata after a
        # same-size write. The actual executable bytes and hashes are not mocked.
        initial = boundary.file_identity(self.binary.stat())
        with patch.object(boundary, 'file_identity', return_value=initial), \
                patch.object(boundary, 'stdin_contract', probe), \
                patch.object(boundary, 'policy_refusal', probe):
            rows = self.report(self.version)
        self.assertIn('SHA-256 changed', rows['subject']['reason'])
        self.assertEqual(rows['subject']['binary_sha256'], hashlib.sha256(b'build A').hexdigest())
        for name in ('272.stdin', '266.malformed', '266.directory'):
            self.assertEqual(rows[name]['status'], 'inconclusive')


class ExternalProvider(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name).resolve()
        self.package = self.root / 'tirith'
        self.package.mkdir()
        # A synthetic flat Git tree of identical "hello\n" blobs. No real
        # provider source or imports, and no shelling out to a user's Git.
        blob = bytes.fromhex('ce013625030ba8dba906f756967f9e9ca394464a')
        entries = []
        for name in sorted(boundary.PLUGIN_FILES):
            (self.package / name).write_bytes(b'hello\n')
            entries.append(b'100644 ' + name.encode() + b'\0' + blob)
        tree = b''.join(entries)
        identity = hashlib.sha1(b'tree %d\0' % len(tree) + tree, usedforsecurity=False).hexdigest()
        self.synthetic = {'repository': 'fixture', 'tag': 'fixture', 'tree': identity}

    def test_one_copy_is_source_only_and_alias_or_second_root_is_duplicate(self):
        with patch.dict(boundary.PLUGIN, self.synthetic, clear=True):
            row = boundary.providers([self.root])
            self.assertEqual(row['external_copies'], 1)
            self.assertNotIn('host', row)
            repeated = boundary.observe(lambda: boundary.providers([self.root, self.root]))
            self.assertEqual(repeated['status'], 'inconclusive')
            duplicate = self.root / 'renamed'
            shutil.copytree(self.package, duplicate)
            with self.assertRaisesRegex(boundary.Gap, 'duplicate'):
                boundary.providers([self.root])
            other = self.root / 'second-root'
            other.mkdir()
            duplicate.rename(other / 'tirith')
            with self.assertRaisesRegex(boundary.Gap, 'duplicate'):
                boundary.providers([self.root, other])

    def test_manifest_alone_or_modified_module_cannot_identify_the_release(self):
        with self.assertRaisesRegex(boundary.Gap, 'unrecognized'):
            boundary.providers([self.root])
        with patch.dict(boundary.PLUGIN, self.synthetic, clear=True):
            module = self.package / '_scan.py'
            module.write_bytes(b'world\n')
            with self.assertRaisesRegex(boundary.Gap, 'unrecognized'):
                boundary.providers([self.root])
            module.unlink()
            row = boundary.observe(lambda: boundary.providers([self.root]))
            self.assertEqual(row['status'], 'missing_evidence')

    @unittest.skipUnless(os.name == 'posix', 'requires POSIX links and FIFOs')
    def test_link_or_fifo_is_refused_before_reading(self):
        module = self.package / '_scan.py'
        module.unlink()
        module.symlink_to(self.package / '_state.py')
        with self.assertRaisesRegex(boundary.Gap, 'regular release member'):
            boundary.plugin_tree(self.package)
        module.unlink()
        os.mkfifo(module)
        with self.assertRaisesRegex(boundary.Gap, 'regular release member'):
            boundary.plugin_tree(self.package)


if __name__ == '__main__':
    unittest.main()
