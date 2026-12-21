#!/usr/bin/env python3
"""Admission of serialized inert reports only; no shell, build, profile or upload."""
from copy import deepcopy
import importlib.util
import json
import os
from pathlib import Path
import tempfile
import unittest


def sibling(name):
    spec = importlib.util.spec_from_file_location(name, Path(__file__).with_name(name + '.py'))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


check = sibling('powershell-console-evidence')
fixture = sibling('test-qualification-index')
editor = check.native.script('test-certify-powershell-console')


class ConsoleProof(unittest.TestCase):
    def prepare(self, runner):
        windows = runner == 'Windows'
        work = Path(self.enterContext(tempfile.TemporaryDirectory())).resolve()
        self.host = runner + '-fixture'
        self.source = work / 'workspace'
        self.shell = work / 'runtime/pwsh'
        self.home = work / 'home'
        self.home.mkdir()
        self.root = work / f'ps-qualification-{runner}-{fixture.SOURCE}-31-2'
        self.env = dict(PS_ROOT=self.root.name, RUNNER_TEMP=str(work), RUNNER_OS=runner, HOME=str(self.home),
                        GITHUB_RUN_ID='31', GITHUB_RUN_ATTEMPT='2', GITHUB_SHA=fixture.SOURCE,
                        GITHUB_WORKFLOW_SHA=fixture.SOURCE, GITHUB_SERVER_URL='https://example.test',
                        GITHUB_REPOSITORY='owner/project')
        self.binary = self.source / 'target/debug' / ('tirith.exe' if windows else 'tirith')
        self.pins = dict(cli_sha=fixture.save(self.binary, b'candidate'),
                         powershell_sha256=fixture.save(self.shell, b'pwsh'),
                         hook_sha256=check.resolver.digest(check.console.SHIPPED))
        self.binary.chmod(0o700)
        self.shell.chmod(0o700)
        self.steps = dict(candidate=dict(outcome='success', outputs=dict(binary_sha256=self.pins['cli_sha'])),
                          interactive=dict(outcome='success'), redirected=dict(outcome='success' if windows else 'skipped'),
                          profile=dict(outcome='skipped' if windows else 'success'),
                          keep=dict(outcome='success', outputs={
                              'artifact-id': '27', 'artifact-digest': 'b' * 64,
                              'artifact-url': 'https://example.test/owner/project/actions/runs/31/artifacts/27'}))
        hook = fixture.hook_report(runner, self.pins)
        hook['harness_sha256'] = check.resolver.digest(Path(check.hook.__file__))
        self.first = self.root / 'interactive/report.json'
        if windows:
            self.second = self.root / 'redirected/report.json'
            self.control = 'redirected'
            self.record('interactive', dict(editor.observations(conpty=True), schema_version=1, platform=self.host,
                        passed=True, status='passed', scope='windows-conpty-psreadline',
                        workflow_event_revision=fixture.SOURCE, clipboard='private-text-fixture',
                        binary_sha256=self.pins['cli_sha'], powershell_sha256=self.pins['powershell_sha256'],
                        hook_sha256=self.pins['hook_sha256'], fixture_sha256=hook['harness_sha256'],
                        harness_sha256=check.resolver.digest(Path(check.console.__file__))))
            self.record('redirected', hook)
        else:
            self.second = self.root / 'tirith-powershell-targets/report.json'
            self.control = 'profile'
            self.full_hook = hook
            self.record_pty(hook)
            self.profile()

    def record_pty(self, hook):
        # The full CI fixture also has six redirected and five inactive PTY cases.
        self.record('interactive', dict(hook, scope='posix-terminal-only', results=hook['results'][11:]))

    def profile(self, image='deps/tirith-0123456789abcdef'):
        manifest = self.source / 'crates/tirith/Cargo.toml'
        fixture.save(manifest, b'fixture')
        test = self.source / 'target/debug' / image
        test_sha = fixture.save(test, b'test image')
        test.chmod(0o700)
        artifact, messages = fixture.cli_test_messages(manifest, test)
        inventory_sha = fixture.save(self.root / 'cargo.jsonl', messages)
        fixture.target_reports(self.root, self.root, dict(test_sha=test_sha, inventory_sha=inventory_sha))
        report = json.loads(self.second.read_bytes())
        staged = self.home / '.tirith-pwsh-runtime-fixture'
        staging = dict(staged=str(staged), cleanup_confirmed=True,
                       root_identity=dict(device=1, inode=10, uid=os.getuid(), gid=os.getgid(), mode=0o700))
        inventory = check.resolver.runtime_inventory(self.shell.parent)
        report.update(cargo_artifact=artifact, powershell_path=str(staged / 'pwsh'),
                      harness_sha256=check.resolver.digest(Path(check.resolver.__file__)),
                      helper_sha256=check.resolver.HELPER_SHA, runtime_staging=staging,
                      runtime_copy=dict(staging, source=str(self.shell.parent), source_inventory=inventory,
                                        installed_runtime_modified=False, source_omissions=[],
                                        staged_inventory=[dict(row, mode=0o700 if row['kind'] == 'directory' else 0o500)
                                                          for row in inventory]))
        for row in report['cases']:
            row['owned_process']['argv'] = [str(test), '--exact', check.resolver.TEST, '--ignored', '--nocapture',
                                            '--test-threads=1']
            path = self.second.parent / row['name'] / 'native.json'
            witness = json.loads(path.read_bytes())
            config = witness['xdg_config']
            profile = str(Path(config or self.home / '.config') / 'powershell/Microsoft.PowerShell_profile.ps1')
            witness['test_binary']['path'] = str(test)
            witness['native_executable']['path'] = report['powershell_path']
            witness.update(schema_version=1, target=dict(shell='pwsh', operator_home=str(self.home),
                           operator_uid=os.getuid(), unsupported_reason=None, profiles=[dict(path=profile)]),
                           observed=dict(host_name='ConsoleHost', version='7.5.0', major=7, edition='Core',
                                         home=str(self.home), executable=report['powershell_path'], xdg=config,
                                         profile=profile, current_user_current_host=profile))
            row['native_report_sha256'] = fixture.save(path, witness)
        self.record('profile', report)

    def record(self, step, report):
        path = self.first if step == 'interactive' else self.second
        self.steps[step]['outputs'] = dict(report_sha256=fixture.save(path, report))

    def admit(self, **env):
        job = dict(self.env, RUN_STEPS=json.dumps(self.steps))
        job.update(env)
        return check.witness(job, self.source, self.shell, '7.5.0', self.host)

    def reject_changes(self, step, changes):
        path = self.first if step == 'interactive' else self.second
        original = json.loads(path.read_bytes())
        for name, change in changes.items():
            with self.subTest(step=step, change=name):
                report = deepcopy(original)
                change(report)
                # Even a matching producer digest and successful step are not sufficient.
                self.record(step, report)
                with self.assertRaises(ValueError):
                    self.admit()
        self.record(step, original)

    def test_complete_native_pairs_bind_the_retained_bytes(self):
        for runner, scope in [('Windows', 'windows-conpty-psreadline'), ('macOS', 'posix-terminal-only')]:
            with self.subTest(runner=runner):
                self.prepare(runner)
                proof = self.admit()
                self.assertEqual(proof['scope'], scope)
                self.assertEqual(proof['reports'], [fixture.sha(path.read_bytes()) for path in (self.first, self.second)])
                self.assertEqual(proof['binary_sha256'], self.pins['cli_sha'])
                self.assertEqual(proof['upload']['artifact-id'], '27')

    def test_profile_requires_matching_cargo_unit_even_with_rehashed_witnesses(self):
        self.prepare('macOS')
        self.profile('build/tirith/e22336b0e70a5705/out/tirith-e22336b0e70a5705')
        self.assertEqual(self.admit()['reports'][1], fixture.sha(self.second.read_bytes()))
        # Rebuild every path, argv and digest around a mismatched unit.
        self.profile('build/tirith/e22336b0e70a5705/out/tirith-0123456789abcdef')
        with self.assertRaisesRegex(ValueError, 'wrong CLI test location'):
            self.admit()

    def test_each_native_report_requires_the_current_revision_even_when_rehashed(self):
        for runner in ('Windows', 'macOS'):
            with self.subTest(runner=runner):
                self.prepare(runner)
                for step in ('interactive', self.control):
                    self.reject_changes(step, {
                        'foreign source': lambda r: r.update(workflow_event_revision='d' * 40),
                        'missing source': lambda r: r.pop('workflow_event_revision'),
                        'unset source': lambda r: r.update(workflow_event_revision=None),
                    })

    def test_replay_binds_raw_conpty_coordinates_to_both_witnesses(self):
        self.prepare('Windows')

        def combining(report):
            return next(row for row in report['results'] if row['case'] == 'combining-input')

        self.reject_changes('interactive', {
            'different PSReadLine': lambda r: r['console']['reference']['console'].update(psreadline='2.3.6'),
            'different host geometry': lambda r: r['console']['reference']['console'].update(height=39),
            'missing input code page': lambda r: r['console'].pop('input_code_page'),
            'lossy reference output': lambda r: r['console']['reference']['console'].update(output_code_page=437),
            'missing glyph control': lambda r: r['console']['reference']['console'].pop('cell_columns'),
            'different glyph mode': lambda r: r['console'].update(cell_columns=[1, 3, 6]),
            'missing native control': lambda r: combining(r)['reference'].pop('column'),
            'missing VT control': lambda r: combining(r)['reference'].pop('screen'),
            'missing cursor provenance': lambda r: combining(r)['screen'].pop('absolute_column'),
            'unobserved control': lambda r: combining(r)['reference'].update(probe_skipped='no live editor'),
            'native drift': lambda r: combining(r).update(column=11),
            'VT drift': lambda r: combining(r)['screen'].update(column=12, absolute_column=12),
        })

        self.prepare('macOS')

        def split_carets(report):
            host = report['editor_console']
            host['psreadline'] = host['reference']['console']['psreadline'] = '2.4.5'
            row = next(row for row in report['results'] if row['case'] == 'editor-combining-input')
            row['column'] = row['reference']['column'] = 12

        self.reject_changes('interactive', {'ConPTY readings under PTY': split_carets})

    def test_windows_headers_and_positive_counts_do_not_qualify(self):
        self.prepare('Windows')
        self.reject_changes('interactive', {
            'missing selected refusal': lambda r: r['results'].pop(12),
            'missing reference': lambda r: r['results'][12].pop('reference'),
            'stale screen': lambda r: r['results'][12]['reference']['screen'].update(column=10),
            'missing interactions': lambda r: r.pop('interactions'),
            'wrong approval': lambda r: r['interactions'][1].update(effects=1),
            'stale fixture': lambda r: r.update(fixture_sha256='f' * 64),
            'wrong host': lambda r: r.update(platform='Windows-other'),
            'failed cleanup': lambda r: r['console']['reference']['cleanup'].update(job_empty=False),
        })
        self.reject_changes('redirected', {
            'duplicate case': lambda r: r['results'].__setitem__(1, r['results'][0]),
            'missing file case': lambda r: r['results'].pop(2),
            'contradictory status': lambda r: r.update(status='unsupported'),
            'wrong session': lambda r: r['results'][2]['state'].update(session='active'),
            'handler replaced': lambda r: r['results'][4]['state'].update(after='CustomAction'),
            'not redirected': lambda r: r['results'][0]['state'].update(output_redirected=False),
            'different runtime': lambda r: r.update(powershell_sha256='3' * 64),
            'different driver': lambda r: r.update(harness_sha256='3' * 64),
            'interactive substitution': lambda r: r.update(scope='posix-terminal-only'),
        })

    def test_full_and_interactive_only_require_the_same_terminal_observations(self):
        self.prepare('macOS')

        def reject(report, reason):
            with self.assertRaisesRegex(ValueError, reason):
                check.native.validate_hook(report, 'macOS', self.pins['cli_sha'])
            self.record_pty(report)
            with self.assertRaisesRegex(ValueError, reason):
                self.admit()

        report = deepcopy(self.full_hook)
        state = next(row['state'] for row in report['results'] if row['case'] == 'multiline-paste-retains-exact-text')
        state['line'] = state['line'].replace('\n', ' ')  # Same length, cursor and selection.
        reject(report, 'multiline-paste-retains-exact-text: PSReadLine buffer')
        report = deepcopy(self.full_hook)
        report['metadata_faults'].pop(2)
        reject(report, 'missing PTY metadata controls')
        for control in (False, True):
            for key in ('paste_request', 'absolute_column', 'display'):
                with self.subTest(control=control, key=key):
                    report = deepcopy(self.full_hook)
                    name = 'wrapped-input' if key == 'display' else 'allowed-once'
                    row = next(row for row in report['results'] if row['case'] == 'editor-' + name)
                    if control:
                        row = row['reference']
                    if key == 'display':
                        row[key] = ['PROBE>']
                    else:
                        del (row['screen'] if key == 'absolute_column' else row)[key]
                    reject(report, name)

    def test_pty_and_two_distinct_native_profiles_are_required(self):
        self.prepare('macOS')

        def different_version(report):
            host = report['editor_console']
            host['version'] = host['reference']['console']['version'] = '7.5.1'

        self.reject_changes('interactive', {
            'missing preflight': lambda r: r['results'].pop(0),
            'failed case': lambda r: r['results'][0].update(passed=1),
            'editor omission': lambda r: r['results'].pop(-4),
            'misplaced editor': lambda r: r['results'].append(r['results'].pop(0)),
            'different version': different_version,
            'changed refusal': lambda r: r['results'][-4].update(selection_length=0),
            'extra effect': lambda r: r['interactions'][0].update(effects=1),
            'other hook': lambda r: r.update(hook_sha256='2' * 64),
        })
        self.reject_changes('profile', {
            'repeated variant': lambda r: r['cases'][1].update(name='default-xdg'),
            'failed variant': lambda r: r['cases'][0].update(passed=False),
            'ignored test': lambda r: r['cases'][0]['owned_process'].update(stdout='running 0 tests'),
            'incomplete cleanup': lambda r: r['cases'][0]['owned_process']['cleanup'].update(output_eof=False),
            'substitute test': lambda r: r.update(test_binary_sha256='c' * 64),
            'other runtime': lambda r: r.update(powershell_sha256='c' * 64),
            'stale staging': lambda r: r['runtime_staging'].update(cleanup_confirmed=False),
            'changed private runtime': lambda r: r['runtime_copy']['staged_inventory'][1].update(sha256='c' * 64),
        })
        report = json.loads(self.second.read_bytes())
        path = self.second.parent / 'private-xdg/native.json'
        observed = json.loads(path.read_bytes())
        observed['observed']['xdg'] = None
        report['cases'][1]['native_report_sha256'] = fixture.save(path, observed)
        self.record('profile', report)
        with self.assertRaisesRegex(ValueError, 'native observation'):
            self.admit()

    def test_wrong_attempt_steps_or_changed_bytes_cannot_issue_proof(self):
        self.prepare('Windows')
        for changes in (dict(GITHUB_RUN_ATTEMPT='3'), dict(GITHUB_WORKFLOW_SHA='0' * 40), dict(RUNNER_OS='macOS')):
            with self.subTest(changes=changes), self.assertRaises(ValueError):
                self.admit(**changes)
        for name in ('candidate', 'interactive', 'redirected', 'keep'):
            self.steps[name]['outcome'] = 'skipped'
            with self.subTest(step=name), self.assertRaises(ValueError):
                self.admit()
            self.steps[name]['outcome'] = 'success'
        self.steps['keep']['outputs']['artifact-url'] += '/other'
        with self.assertRaisesRegex(ValueError, 'upload'):
            self.admit()
        self.steps['keep']['outputs']['artifact-url'] = self.steps['keep']['outputs']['artifact-url'].removesuffix('/other')
        data = self.first.read_bytes()
        self.first.write_bytes(data + b' ')
        with self.assertRaisesRegex(ValueError, 'changed after native run'):
            self.admit()
        self.record('interactive', b'{"passed":false,' + data[1:])
        with self.assertRaisesRegex(ValueError, 'duplicate evidence'):
            self.admit()
        self.record('interactive', data)
        self.binary.write_bytes(b'replacement')
        with self.assertRaisesRegex(ValueError, 'changed after build'):
            self.admit()


if __name__ == '__main__':
    unittest.main()
