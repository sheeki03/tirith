#!/usr/bin/env python3
"""Inert downloads and independent scope/receipt fixtures. No network or binary execution."""

from contextlib import chdir, redirect_stderr, redirect_stdout
from copy import deepcopy
from datetime import date
import gzip
import hashlib
import importlib.util
import io
import json
import os
from pathlib import Path, PureWindowsPath
import shutil
import tarfile
import tempfile
import tomllib
from types import SimpleNamespace
import unittest
from unittest.mock import patch

SPEC = importlib.util.spec_from_file_location('admission', Path(__file__).with_name('check-qualification-index.py'))
CHECK = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(CHECK)
SOURCE = 'a' * 40
TOOLCHAIN = 'rustc 1.83.0 (fixture)'
TARGET = 'x86_64-unknown-linux-gnu'
WINDOWS_TARGET = 'x86_64-pc-windows-msvc'
REPOSITORY = 'https://github.com/sheeki03/tirith'
HARNESS = hashlib.sha256(b'reviewed fixture harness').hexdigest()
STAGED_CORE = hashlib.sha256(b'release core archive').hexdigest()
DOWNSTREAM = b'[[package]]\nname = "downstream"\nversion = "0.0.0"\ndependencies = ["tirith-core"]\n\n'


def sha(data):
    return hashlib.sha256(data).hexdigest()


def save(path, value):
    path.parent.mkdir(parents=True, exist_ok=True)
    data = value if isinstance(value, bytes) else json.dumps(value).encode()
    path.write_bytes(data)
    return sha(data)


def case(item_id, case_id, mode, evidence_location):
    return dict(item_id=item_id, case_id=case_id, mode=mode, evidence_location=evidence_location)


def identity(platform):
    return dict(source_sha=SOURCE, run_id='31', run_attempt='2', platform=platform, repository_url=REPOSITORY)


def process(pid, name, stdout='', exit_code=0):
    return dict(pid=pid, name=name, exit=exit_code, failure=None, stdout=stdout, stderr='', elapsed_seconds=0.012,
                cleanup=dict(leader_reaped=True, group_signaled_or_absent=True, group_members_exited=True, output_eof=True))


def cargo_command(words):
    return dict(argv=words.split(), exit_code=0, output='')


def workspace_checks(compiler):
    check = f'cargo +{compiler} check --locked --workspace'
    return {
        'workspace-default': dict(commands=[cargo_command(check)]),
        'workspace-all': dict(commands=[cargo_command(check + ' --all-targets --all-features')]),
    }


def consumer_lock(local, version, source, checksum):
    return b'version = 4\n\n' + local + (
        f'[[package]]\nname = "tirith-core"\nversion = "{version}"\n'
        f'source = "{source}"\nchecksum = "{checksum}"\n').encode()


def cli_archive(version, embedded, mtime=0):
    manifest = (f'[package]\nname = "tirith"\nversion = "{version}"\n[features]\ndefault = []\n'
                f'[dependencies.tirith-core]\nversion = "{version}"\n').encode()
    payload = io.BytesIO()
    with tarfile.open(fileobj=payload, mode='w') as archive:
        for name, data in (('Cargo.toml', manifest), ('Cargo.lock', embedded)):
            member = tarfile.TarInfo(f'tirith-{version}/{name}')
            member.size = len(data)
            archive.addfile(member, io.BytesIO(data))
    # Independent lanes can retain identical archives, or different bytes for the same manifest and lock.
    return gzip.compress(payload.getvalue(), mtime=mtime)


def cli_artifacts(version, source):
    cli = f'path+file://<temp>/consumer#tirith@{version}'
    targets = [(cli, name, 'bin') for name in CHECK.HEALTH.CLI_BINARIES]
    targets.append((f'{source}#tirith-core@{version}', 'tirith_core', 'lib'))
    return ''.join(json.dumps(dict(reason='compiler-artifact', package_id=package,
                                   target=dict(name=name, kind=[kind]), features=['default'])) + '\n'
                   for package, name, kind in targets) + '{"reason":"build-finished","success":true}\n'


def library_artifacts(version, source):
    core = dict(reason='compiler-artifact', package_id=f'{source}#tirith-core@{version}',
                target=dict(name='tirith_core', kind=['lib']), features=['default'])
    root = dict(reason='compiler-artifact', package_id='path+file://<temp>/consumer#downstream@0.0.0',
                target=dict(name='downstream', kind=['lib'], src_path='<temp>/consumer/src/lib.rs'), features=[])
    return ''.join(json.dumps(row) + '\n' for row in (core, root, dict(reason='build-finished', success=True)))


def api_types(graph):
    return ('jiff', 'yaml_serde') if graph == 'proposed' else ('chrono', 'serde_yaml')


def workspace_lock(graph):
    edges = json.dumps(api_types(graph))
    return (f'version = 4\n[[package]]\nname = "tirith-core"\nversion = "0.5.0"\ndependencies = {edges}\n'
            '[[package]]\nname = "jiff"\nversion = "0.2.35"\n').encode()


def api_fixture(graph, compiler, core, source_sha):
    clock, yaml = api_types(graph)
    proposed = graph == 'proposed'
    public = 'registry+' + CHECK.HEALTH.CRATES_IO
    packages = {clock: '0.2.35' if proposed else '0.4.43', yaml: '0.10.7' if proposed else '0.9.34+deprecated',
                'serde_json': '1.0.157' if proposed else '1.0.149', 'tempfile': '3.24.0'}
    binary = 'tirith-graph-consumer'
    features = {'tirith-core': ['default'], binary: ['published'] if graph == 'published' else []}
    local = (f'[[package]]\nname = "{binary}"\nversion = "0.0.0"\n'
             f'dependencies = {json.dumps([*packages, "tirith-core"])}\n\n').encode()
    # Record the same registry packages in the archive seed and the API lock.
    dependencies = f'dependencies = {json.dumps(list(packages))}\n'
    messages = []
    for name, version in packages.items():
        checksum = sha(f'{name}-{version}'.encode())
        dependencies += (f'\n[[package]]\nname = "{name}"\nversion = "{version}"\n'
                         f'source = "{public}"\nchecksum = "{checksum}"\n')
        enabled = ['serde', 'std'] if name == 'jiff' else ['default', 'serde'] if name == 'chrono' else []
        messages.append(dict(reason='compiler-artifact', package_id=f'{public}#{name}@{version}',
                             target=dict(name=name, kind=['lib']), features=enabled))
    messages.append(dict(reason='compiler-artifact', package_id=f'{core["source"]}#tirith-core@{core["version"]}',
                         target=dict(name='tirith_core', kind=['lib']), features=features['tirith-core']))
    messages.append(dict(reason='compiler-artifact', package_id=f'path+file://<temp>/consumer#{binary}@0.0.0',
                         target=dict(name=binary, kind=['bin'], src_path='<temp>/consumer/src/main.rs'),
                         executable='<temp>/target/debug/' + binary, features=features[binary]))
    messages.append(dict(reason='build-finished', success=True))
    marker = f'TIRITH_CONSUMER graph={graph} clock={clock} yaml={yaml} legacy_deadlines=2'
    # Construct inert observations independently, including wrong-floor and
    # wrong-graph controls which the producer must not be able to launch.
    flags = ' --features published' if graph == 'published' else ''
    commands = [cargo_command(f'cargo +{compiler} tree --depth 0 --quiet{flags}'),
                cargo_command(f'cargo +{compiler} run --locked --offline --bin {binary} --message-format=json --quiet{flags}')]
    commands[-1]['output'] = ''.join(json.dumps(row) + '\n' for row in messages) + marker + '\n'
    api = dict(graph=graph, source_sha256=source_sha, commands=commands, core=core, features=features, marker=marker)
    tail = dependencies.encode()
    return api, consumer_lock(local, **core) + tail, tail


def windows_process(pid, exit_code=0):
    return dict(process_id=pid, exit_code=exit_code, leader_exit_code=exit_code, native_job=True, job_empty=True,
                leader_reaped=True, output_drained=True, timed_out=False, descendants_leaked=False,
                output_overflow=False, error='', cleanup_error='')


def windows_workspace(source, names, tests, *, passed=None):
    debug = r'D:\runner\src\target\debug'
    image = debug + r'\build\tirith/a64dd5de3aebcc0c\out\tirith-a64dd5de3aebcc0c.exe'
    cli = dict(package_name='tirith', target='tirith', kind=['bin'], executable=dict(path=image, sha256=sha(b'test')))
    dashboard = dict(package_name='tirith', target='control_dashboard', kind=['test'],
                     executable=dict(sha256=sha(b'dashboard')))
    build = dict(artifacts=[dashboard, cli], cli=dict(path=debug + r'\tirith.exe', sha256=sha(b'cli')))
    pins = dict(inventory_sha=save(source / names[1], build), test_sha=sha(b'test'), cli_sha=sha(b'cli'))
    save(source / names[2], dict(profile='llvm-windows-msvc', tools=[
        dict(name=tool) for tool in ('clang-cl', 'llvm-lib', 'lld-link')]))
    counts = dict(passed=len(tests) if passed is None else passed, failed=0, ignored=0, measured=0, filtered=0)
    worker = dict(success=True, listed_tests=tests, list_process=windows_process(121), test_process=windows_process(122),
                  counts=counts)
    standard = dict(success=True, worker=worker, elevated_negative=windows_process(113, 1),
                    wrong_sid=dict(JobEmpty=True), wrong_hash=dict(JobEmpty=True), lifetime_probe=dict(JobEmpty=True),
                    native=dict(ProcessId=120, ExitCode=0, LeaderExitCode=0, JobEmpty=True, TimedOut=False,
                                DescendantsLeaked=False, Error=''))
    report = dict(success=True, errors=[], standard_account=standard,
                  build=windows_process(111), doctests=windows_process(123), harnesses=[
                      dict(package='tirith', target='tirith', account='ci', success=True,
                           executable=cli['executable'], process=windows_process(112)),
                      dict(package='tirith', target='control_dashboard', account='standard', success=True,
                           executable=dashboard['executable'])])
    save(source / names[0], report)
    save(source / names[3], worker)
    save(source / names[4], dict(success=False, error='Pinned input changed'))
    save(source / names[5], dict(pid=127))
    return pins, report


def target_reports(source, origin, pins, windows=False):
    directory = 'tirith-powershell-targets'
    report = dict(schema_version=1, passed=True, status='native_targets_matched', cases=[],
                  workflow_event_revision=SOURCE, automatic_adapter_qualified=False)
    if windows:
        report.update(test_binary=dict(sha256=pins['test_sha']), controller=dict(sha256=HARNESS),
                      inventory=dict(sha256=pins['inventory_sha'], path=str(origin / 'tirith-windows-tests/inventory.json')))
    else:
        report.update(test_binary_sha256=pins['test_sha'], cargo_messages_sha256=pins['inventory_sha'],
                      powershell_sha256=sha(b'pwsh'), harness_sha256=HARNESS, scope=CHECK.NATIVE.resolver.SCOPE)
    stdout = (f'running 1 test\ntest {CHECK.NATIVE.resolver.TEST} ... ok\n\n'
              'test result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; 4 filtered out; finished in 0.01s\n')
    variants = ('powershell', 'pwsh') if windows else ('default-xdg', 'private-xdg')
    for pid, name in enumerate(variants, 101):
        shell = name if windows else 'pwsh'
        path = Path(directory) / name / 'native.json'
        native = dict(passed=True, status='native_target_matched', scope=CHECK.NATIVE.resolver.SCOPE,
                      test_binary=dict(sha256=pins['test_sha'], pid=pid), native_executable=dict(sha256=sha(shell.encode())),
                      profile_writes=False, profile_loaded=False, automatic_adapter_qualified=False, profile_unchanged=True,
                      profile_before=dict(exists=False), profile_after=dict(exists=False), poisoned_user_module_not_loaded=True,
                      shell=shell, xdg_config=str(origin / path.parent / 'config') if name == 'private-xdg' else None,
                      child=dict(outcome='completed', success=True, supervised_cleanup_confirmed=True))
        checksum = save(source / path, native)
        if windows:
            save(source / path.parent / 'test.stdout.log', stdout.replace('\n', '\r\n').encode())
            row = dict(shell=shell, passed=True, status='native_target_matched', process=windows_process(pid),
                       executable=dict(sha256=sha(shell.encode())), native_report=dict(sha256=checksum, path=str(origin / path)))
        else:
            row = dict(name=name, passed=True, native_report_sha256=checksum, cleanup_errors=[],
                       owned_process=process(pid, name, stdout))
        report['cases'].append(row)
    save(source / directory / 'report.json', report)


def cli_test_messages(manifest, executable):
    cargo = dict(reason='compiler-artifact', profile=dict(test=True), target=dict(name='tirith', kind=['bin']),
                 manifest_path=str(manifest), executable=str(executable))
    return cargo, json.dumps(cargo).encode() + b'\n{"reason":"build-finished","success":true}\n'


def coordination_report(local, revision=SOURCE):
    base = local / 'tirith-service-coordination'
    cargo, stream = cli_test_messages('/runner/src/crates/tirith/Cargo.toml',
                                     '/runner/src/target/debug/build/tirith/e22336b0e70a5705/out/tirith-e22336b0e70a5705')
    pins = dict(test_sha=sha(b'coordination image'), inventory_sha=save(base / 'cargo.jsonl', stream))
    save(base / 'selected-test.json', dict(source_revision=revision, sha256=pins['test_sha'], cargo_artifact=cargo))
    limits = dict(signed_update_verified=False, binary_replacement_verified=False, final_byte_coverage=False)
    observed = dict(limits, schema_version=1, scope='instrumented_native_worker_service_coordination', passed=True,
                    test_process_pid=103, binary_sha256=pins['test_sha'],
                    old_service_id='11111111-1111-4111-8111-111111111111',
                    fresh_service_id='22222222-2222-4222-8222-222222222222',
                    fresh_service_identity_required=True, same_test_binary_for_both_service_instances=True)
    marker = 'TIRITH_SERVICE_COORDINATION_RESULT ' + json.dumps(observed) + '\n'
    stdout = (f'running 1 test\ntest {CHECK.NATIVE.COORDINATION_TEST} ... \n{marker}ok\n'
              'test result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; 4 filtered out; finished in 0.05s\n')
    owned = process(103, 'service-coordination-fixture', stdout)
    owned['argv'] = [cargo['executable'], '--exact', CHECK.NATIVE.COORDINATION_TEST, '--ignored',
                     '--nocapture', '--test-threads=1']
    report = dict(limits, schema_version=1, scope=observed['scope'], passed=True, harness_sha256=HARNESS,
                  coordination=observed, fixture_retained=False, fixture_root=str(base / 'native/fixture-test'),
                  owned_process=owned, cleanup_errors=[], test_binary_sha256=pins['test_sha'])
    return pins, report


def hook_report(platform, pins):
    windows = platform == 'Windows'
    report = dict(schema_version=1, platform=platform + '-fixture', passed=True, workflow_event_revision=SOURCE,
                  scope='noninteractive-only' if windows else 'noninteractive-and-posix-terminal',
                  harness_sha256=HARNESS, binary_sha256=pins['cli_sha'],
                  hook_sha256=pins.get('hook_sha256', sha(b'shipped hook')),
                  powershell_sha256=pins.get('powershell_sha256', sha(b'pwsh')), results=[])
    results = report['results']

    def inactive(name, redirected):
        state = dict(version='7.5.0', user_interactive=True, input_redirected=redirected, output_redirected=redirected,
                     before='AcceptLine', after='AcceptLine', paste_before='Paste', paste_after='Paste',
                     loaded=False, status='off', integration=None, session=None)
        results.append(dict(case=name, passed=True, state=state))

    for name in ('noninteractive', 'command', 'file', 'encoded', 'noexit-redirected', 'payload-noexit'):
        inactive(name, True)
    if windows:
        return report
    for name in ('noninteractive', 'command', 'file-payload-noexit', 'encoded', 'noexit-noninteractive'):
        inactive('terminal-' + name, False)

    def buffer(text='', status='blocks'):
        return dict(status=status, line=text, cursor=len(text), selection_start=-1, selection_length=0)

    results.extend([
        dict(case='allowed-once', passed=True),
        dict(case='hook-load-recorded-current', passed=True, hook_freshness=dict(
            this_shell='current', evidence='registered_hook_presence', shell='pwsh', blocking_proof=False)),
        dict(case='blocked-never', passed=True, state=buffer()),
        dict(case='missing-checker-no-execution', passed=True, state=dict(status='degraded', last_exit=0)),
        dict(case='checker-recovery', passed=True),
        dict(case='unexpected-exit-existing-enter-fallback', passed=True),
        dict(case='unexpected-exit-paste-not-inserted', passed=True, state=buffer(status='degraded')),
        dict(case='missing-checker-paste-not-inserted', passed=True, state=buffer(status='degraded')),
        dict(case='paste-inserts-before-enter-executes-once', passed=True, state=buffer('Add-Content paste-allowed.txt ran')),
        dict(case='multiline-paste-retains-exact-text', passed=True,
             state=buffer('Add-Content multiline.txt first\nAdd-Content multiline.txt second')),
        dict(case='missing-temporary-storage-no-execution', passed=True),
        dict(case='temporary-storage-recovery', passed=True),
    ])
    # Both terminal drivers emit the same editor observations. Use the
    # independent inert console fixtures, never a real terminal or shell.
    editor = CHECK.NATIVE.script('test-certify-powershell-console').observations()
    results.extend(dict(row, passed=True, case='editor-' + row['case']) for row in editor['results'])
    report.update(editor_pid=editor['pid'], editor_console=editor['console'], editor_final_effects=editor['final_effects'])
    report['interactions'] = [
        dict(case='hard-block', approval_prompts=0, ack_prompts=0, effects=0),
        dict(case='reject', approval_prompts=1, ack_prompts=0, effects=0),
        dict(case='grant-reject-ack', approval_prompts=1, ack_prompts=1, effects=0),
        dict(case='grant-and-ack', approval_prompts=1, ack_prompts=1, effects=1),
        dict(case='timeout-reject-ack', approval_prompts=1, ack_prompts=1, effects=1),
        dict(case='timeout-and-ack', approval_prompts=1, ack_prompts=1, effects=2),
        dict(case='timeout-block', approval_prompts=1, ack_prompts=0, effects=2),
        dict(case='ack-only', approval_prompts=0, ack_prompts=1, effects=3),
    ]
    report['metadata_faults'] = [dict(case=name, status='degraded', effects=0) for name in
                                 ('unreadable-approval', 'duplicate-approval', 'missing-ack', 'conflicting-ack')]
    return report


class Admission(unittest.TestCase):
    def setUp(self):
        self.work = Path(self.enterContext(tempfile.TemporaryDirectory())).resolve()
        self.root = self.work / 'downloads'
        self.plan = self.work / 'reviewed.json'
        self.index = self.work / 'collector.json'
        self.inventory = dict(schema_version=1, scope='candidate-controls', source_sha=SOURCE, version='0.5.0',
                              lock_sha256=sha(b'workspace fixture'), artifacts=[])
        self.receipts = deepcopy(self.inventory)

    def add(self, path, caller, records, inputs, **overrides):
        binding = dict(index=path, caller=caller, platform='Linux', target=TARGET, toolchain=TOOLCHAIN,
                       workflow_sha='c' * 40, run_id='31', run_attempt='2', harness_sha256=HARNESS, inputs=inputs)
        binding.update(overrides)
        self.inventory['artifacts'].append(dict(deepcopy(binding), records=records))
        number = str(100 + len(self.receipts['artifacts']))
        upload = {'outcome': 'success', 'outputs': {'artifact-id': number, 'artifact-digest': sha(number.encode()),
                  'artifact-url': f"{REPOSITORY}/actions/runs/{binding['run_id']}/artifacts/{number}"}}
        self.receipts['artifacts'].append(dict(binding, index_sha256=sha((self.root / path).read_bytes()),
                                               job='success', verification='success', upload=upload))

    def invoke(self, *, plan=None, receipt=None, pin=None, args=None):
        plan_sha = save(self.plan, self.inventory if plan is None else plan)
        gate = dict(self.receipts, inventory_sha256=plan_sha) if receipt is None else receipt
        gate_sha = save(self.index, gate)
        options = {'scope': 'candidate-controls', 'source-sha': SOURCE, 'inventory': self.plan,
                   'inventory-sha256': plan_sha, 'index': self.index, 'index-sha256': pin or gate_sha,
                   'evidence': self.root}
        options.update(args or {})
        output = io.StringIO()
        with redirect_stdout(output), redirect_stderr(output):
            code = CHECK.main([arg for key, value in options.items() for arg in ('--' + key, str(value))])
        return code, json.loads(output.getvalue())

    def refused(self, **options):
        code, report = self.invoke(**options)
        self.assertEqual(code, 1)
        self.assertIn(report['status'], ('failed', 'skipped', 'unsupported', 'incomplete', 'missing_evidence', 'inconclusive'))
        self.assertNotIn('sensitive', json.dumps(report))
        self.assertNotIn(str(self.work), json.dumps(report))
        return report['status']

    def replace(self, i, doc):
        receipt = self.receipts['artifacts'][i]
        receipt['index_sha256'] = save(self.root / receipt['index'], doc)

    def repin_native(self, i, changes):
        path = self.root / self.receipts['artifacts'][i]['index']
        doc = json.loads(path.read_bytes())
        for name, data in changes.items():
            row, = [row for row in doc['checks'] if name in row['files']]
            row['files'][name] = save(path.parent / name, data)
            if row['evidence_location'] == name:
                row['evidence_digest'] = row['files'][name]
        self.replace(i, doc)


class Native(Admission):
    def setUp(self):
        super().setUp()
        # Exercise the actual staging code. Its indexes explicitly predate upload;
        # copy bytes as an artifact download would, not the producer's local links.
        subject = identity('Linux')
        source = self.source = self.work / CHECK.NATIVE.qualification_id(subject)
        trace = [dict(family=name, passed=True, function='full_source_registration', trace=True, inherited_export=False,
                      checks=dict(shell_completed=True, capability_absent=True, registered_once=True, protocol_active=True,
                                  not_globally_exported=True, trace_restored=True)) for name in ('bash', 'zsh', 'fish')]
        save(source / 'tirith-shell-trace.json', dict(failures=0, cases=trace, retained_roots=[],
             native_processes=[process(pid, 'trace-registration') for pid in range(41, 44)]))
        save(source / 'tirith-shell-private-environment.json', dict(
            cases=1, failures=[], native_processes=[process(51, 'deferred-eval')], retained_roots=[],
            observed_events=[dict(name='deferred-eval', fixture_root='/runner/private/1',
                                  events=[dict(role='ordinary', issues=[], args=[], stdin='', umask=0o027,
                                               modes=dict(file=0o640, directory=0o750))])]))
        receipts = [process(pid, 'shell-package-command', exit_code=code) for pid, code in enumerate((0, 7), 61)]
        save(source / 'tirith-shell-receipt-ack.json', dict(schema_version=1, passed=True, fixture_removed=True,
             processes=receipts, test_methods=1, subcases_invoked=len(receipts), test_failures=[]))
        pins = dict(test_sha=sha(b'CLI test image'), inventory_sha=sha(b'Cargo inventory'))
        target_reports(source, source, pins)
        steps = {key: dict(outcome='success') for key in ('trace', 'private_env', 'receipts', 'targets')}
        steps['inputs'] = dict(outputs=deepcopy(pins))
        states = CHECK.NATIVE.reports(source, subject, steps)
        for case_id in ('trace', 'private_env', 'receipts', 'targets'):
            self.assertEqual(states[case_id], 'valid', case_id)
        for name in ('shell', 'targets'):
            shutil.copytree(source / 'retain' / name, self.root / name)
        self.add('shell/index.json', 'native/shell', [
            case('CI-02', 'trace', 'native', 'tirith-shell-trace.json'),
            case('CI-02', 'private_env', 'native', 'tirith-shell-private-environment.json'),
            case('CI-02', 'receipts', 'native', 'tirith-shell-receipt-ack.json')], {})
        self.add('targets/index.json', 'native/targets', [
            case('CI-02', 'targets', 'native', 'tirith-powershell-targets/report.json')], pins)
        self.shell = json.loads((self.root / 'shell/index.json').read_bytes())

    def test_real_retained_groups_and_exact_independent_scope(self):
        self.receipts['artifacts'].reverse()
        code, report = self.invoke()
        self.assertEqual(code, 0, report)
        self.assertEqual((code, report['status'], report['checks']), (0, 'passed', 4))
        self.refused(args={'scope': 'candidate-all'})
        self.refused(args={'source-sha': 'b' * 40})
        self.refused(args={'inventory-sha256': 'f' * 64})
        self.refused(pin='e' * 64)
        self.refused(args={'evidence': self.source / 'retain'})
        self.plan = self.root / 'inventory.json'
        self.refused()

    def test_missing_duplicate_extra_or_empty_inventory(self):
        for collection in ('artifacts', 'records'):
            for action in ('duplicate', 'drop', 'clear'):
                plan = deepcopy(self.inventory)
                items = plan['artifacts'] if collection == 'artifacts' else plan['artifacts'][0]['records']
                if action == 'duplicate':
                    items.append(items[0])
                elif action == 'drop':
                    items.pop()
                else:
                    items.clear()
                with self.subTest(collection=collection, action=action):
                    self.refused(plan=plan)
        rows = self.shell['checks']
        for checks in ([], rows[:-1], rows + rows[:1], [rows[0], rows[1], rows[1]]):
            self.replace(0, dict(self.shell, checks=checks))
            self.refused()

    def test_nonpositive_ids_invalid_types_and_duplicate_json_keys(self):
        self.refused(plan=b'{"schema_version":1,' + json.dumps(self.inventory).encode()[1:])
        raw = json.dumps(self.shell).replace('"status":', '"status":"failed", "status":', 1)
        self.replace(0, raw.encode())
        self.refused()
        for key, values in [('run_attempt', ('0', '-1', True, '02', 0, '')),
                            ('workflow_sha', ('0' * 40,)), ('toolchain', ('', None))]:
            for value in values:
                plan = deepcopy(self.inventory)
                receipt = deepcopy(self.receipts)
                plan['artifacts'][0][key] = receipt['artifacts'][0][key] = value
                receipt['inventory_sha256'] = sha(json.dumps(plan).encode())
                doc = deepcopy(self.shell)
                if key == 'run_attempt':
                    for row in doc['checks']:
                        row[key] = value
                receipt['artifacts'][0]['index_sha256'] = save(self.root / 'shell/index.json', doc)
                with self.subTest(key=key, value=value):
                    self.refused(plan=plan, receipt=receipt)

    def test_only_one_attempt_per_run_even_when_each_group_is_correctly_pinned(self):
        receipt = self.receipts['artifacts'][0]
        for run, expected in (('31', 1), ('32', 0)):
            with self.subTest(shell_run=run):
                for item in (self.inventory['artifacts'][0], receipt, *self.shell['checks']):
                    item.update(run_id=run, run_attempt='1')
                outputs = receipt['upload']['outputs']
                outputs['artifact-url'] = f"{REPOSITORY}/actions/runs/{run}/artifacts/{outputs['artifact-id']}"
                self.replace(0, self.shell)
                code, report = self.invoke()
                self.assertEqual(code, expected, report)

    def test_required_job_and_verification_preserve_the_first_unsatisfied_outcome(self):
        for stage in ('job', 'verification'):
            for outcome, status in (('skipped', 'skipped'), ('cancelled', 'incomplete'), ('failure', 'failed')):
                with self.subTest(stage=stage, outcome=outcome):
                    receipt = self.receipts['artifacts'][0]
                    receipt.update(job='success', verification='skipped')
                    receipt[stage] = outcome
                    self.assertEqual(self.refused(), status)

    def test_native_groups_cannot_share_an_extraction_root_or_receipt(self):
        (self.root / 'targets').rename(self.root / 'shell/targets')
        first, second = self.receipts['artifacts']
        second['index'] = self.inventory['artifacts'][1]['index'] = 'shell/targets/index.json'
        self.refused()
        second['upload'] = first['upload']
        self.refused()

    def test_receipts_cannot_change_identity_or_cover_another_upload(self):
        for key, value in (('run_attempt', '1'), ('toolchain', 'rustc 1.89.0'), ('run_id', '44'),
                           ('workflow_sha', 'e' * 40), ('platform', 'Windows'), ('target', 'aarch64-apple-darwin'),
                           ('harness_sha256', 'f' * 64), ('caller', 'native/hook'), ('index', 'other/index.json'),
                           ('index_sha256', '0' * 64)):
            receipt = deepcopy(self.receipts)
            receipt['inventory_sha256'] = sha(json.dumps(self.inventory).encode())
            receipt['artifacts'][0][key] = value
            with self.subTest(key=key):
                self.refused(receipt=receipt)
        upload = self.receipts['artifacts'][0]['upload']
        for invalid in (dict(upload, outcome='failure'), dict(upload, outcome='skipped'),
                        dict(upload, outputs={}), self.receipts['artifacts'][1]['upload'],
                        dict(upload, outputs={**upload['outputs'], 'artifact-digest': '0' * 64}),
                        dict(upload, outputs={**upload['outputs'], 'artifact-url': f'{REPOSITORY}/actions/runs/32/artifacts/100'}),
                        dict(upload, outputs={**upload['outputs'], 'artifact-url': f'{REPOSITORY}/actions/runs/31/artifacts/101'}),
                        dict(upload, outputs={**upload['outputs'], 'artifact-url': 'https://github.com/other/tirith/actions/runs/31/artifacts/100'}),
                        dict(upload, outputs={**upload['outputs'], 'artifact-url': '::error::sensitive'})):
            self.receipts['artifacts'][0]['upload'] = invalid
            self.refused()

    def test_index_substitution_after_collection(self):
        save(self.root / 'shell/index.json', dict(self.shell, checks=list(reversed(self.shell['checks']))))
        self.refused()
        self.replace(0, self.shell)
        self.assertEqual(self.invoke()[0], 0)
        self.receipts['artifacts'].pop()
        self.refused()

    def test_preupload_success_cannot_override_failed_or_substituted_rows(self):
        changes = [('status', s) for s in ('failed', 'skipped', 'unsupported', 'incomplete', 'missing_evidence',
                                          'inconclusive', 'success', True)]
        changes.extend([('producer', 'cancelled'), ('report', 'unsupported'), ('reason', '::error::sensitive'),
                        ('source_sha', 'e' * 40), ('platform', 'macOS'), ('run_attempt', '1'), ('run_id', '32'),
                        ('repository_url', 'https://github.com/other/tirith'),
                        ('mode', 'execution'), ('item_id', 'INV-13'), ('evidence_digest', None),
                        ('evidence_location', '../targets/index.json'), ('evidence_location', 'tirith-shell-receipt-ack.json')])
        for key, value in changes:
            doc = deepcopy(self.shell)
            doc['checks'][0][key] = value
            self.replace(0, doc)
            with self.subTest(key=key, value=value):
                self.refused()

    def test_correct_digest_for_wrong_witness_or_missing_companion(self):
        trace = self.shell['checks'][0]
        name = trace['evidence_location']
        raw = (self.root / 'shell/tirith-shell-receipt-ack.json').read_bytes()
        trace['files'][name] = trace['evidence_digest'] = save(self.root / 'shell' / name, raw)
        self.replace(0, self.shell)
        self.refused()
        self.replace(0, json.loads((self.source / 'retain/shell/index.json').read_bytes()))
        shutil.copyfile(self.source / 'retain/shell' / name, self.root / 'shell' / name)
        witness = self.root / 'targets/tirith-powershell-targets/private-xdg/native.json'
        witness.write_bytes(b'{}')
        self.refused()
        witness.unlink()
        self.assertEqual(self.invoke()[1]['status'], 'missing_evidence')

    def test_rehashed_shell_reports_need_distinct_completed_processes_and_events(self):
        for row in self.shell['checks']:
            name = row['evidence_location']
            original = json.loads((self.source / name).read_bytes())
            field = 'processes' if row['case_id'] == 'receipts' else 'native_processes'
            processes = original[field]
            invalid = [dict(original, **{field: replacement}) for replacement in (
                [], [{}], [processes[0]] * max(2, len(processes)),
                [dict(processes[0], exit=1), *processes[1:]],
                [dict(processes[0], cleanup=dict(processes[0]['cleanup'], output_eof=False)), *processes[1:]])]
            if row['case_id'] == 'private_env':
                invalid.append(dict(original, observed_events=[dict(name='startup', events=[])]))
            for changed in invalid:
                with self.subTest(case=row['case_id']):
                    self.repin_native(0, {name: changed})
                    self.refused()
            self.repin_native(0, {name: original})
        self.assertEqual(self.invoke()[0], 0)

    def test_relocated_profile_must_match_the_original_attempt_and_directory(self):
        name = 'tirith-powershell-targets/private-xdg/native.json'
        primary = 'tirith-powershell-targets/report.json'
        native = json.loads((self.source / name).read_bytes())
        report = json.loads((self.source / primary).read_bytes())
        for root in (self.work / 'other' / self.source.name, self.source.with_name(self.source.name[:-1] + '1'),
                     self.root / 'targets'):
            with self.subTest(root=root):
                wrong = dict(native, xdg_config=str(root / Path(name).parent / 'config'))
                report['cases'][1]['native_report_sha256'] = sha(json.dumps(wrong).encode())
                self.repin_native(1, {name: wrong, primary: report})
                self.refused()
        original = json.loads((self.source / primary).read_bytes())
        for key, value in (('workflow_event_revision', 'e' * 40), ('test_binary_sha256', 'e' * 64),
                           ('harness_sha256', 'e' * 64), ('automatic_adapter_qualified', True)):
            self.repin_native(1, {name: native, primary: dict(original, **{key: value})})
            self.refused()

    def test_cross_directory_links_at_every_boundary(self):
        for path in ('targets/tirith-powershell-targets/private-xdg/native.json',
                     'targets/tirith-powershell-targets', 'targets/index.json', 'targets', '.'):
            file = self.root / path
            external = self.work / 'external'
            file.rename(external)
            file.symlink_to(external, target_is_directory=external.is_dir())
            with self.subTest(path=path):
                self.refused()
            file.unlink()
            external.rename(file)
        os.link(self.root / 'shell/index.json', self.work / 'alias')
        self.refused()


class ProducerIndexes(Admission):
    def stage_hook(self, platform, target):
        subject = identity(platform)
        local = self.work / CHECK.NATIVE.qualification_id(subject)
        pins = dict(cli_sha=sha(b'CLI'), hook_sha256=sha(b'shipped hook'), powershell_sha256=sha(b'pwsh'))
        location = 'tirith-powershell-native/report.json'
        report = hook_report(platform, pins)
        save(local / location, report)
        states = CHECK.NATIVE.reports(local, subject, dict(hook=dict(outcome='success'), inputs=dict(outputs=pins)))
        self.assertEqual(states['hook'], 'valid')
        shutil.copytree(local / 'retain/hook', self.root / 'hook')
        mode = 'noninteractive-only' if platform == 'Windows' else 'noninteractive-and-posix-terminal'
        record = case('CI-02', 'hook', mode, location)
        self.add('hook/index.json', 'native/hook', [record], pins, platform=platform, target=target)
        self.assertEqual(self.invoke()[0], 0)
        for wrong in (dict(report, workflow_event_revision='b' * 40),
                      {key: value for key, value in report.items() if key != 'workflow_event_revision'}):
            with self.subTest(platform=platform, revision=wrong.get('workflow_event_revision')):
                self.repin_native(0, {location: wrong})
                self.refused()
        self.repin_native(0, {location: report})
        return record, report

    def test_windows_redirected_hook_cannot_be_promoted_to_interactive_delivery(self):
        record, report = self.stage_hook('Windows', WINDOWS_TARGET)
        original = deepcopy(report)
        report['results'][0]['state']['input_redirected'] = False
        self.repin_native(0, {record['evidence_location']: report})
        self.refused()
        self.repin_native(0, {record['evidence_location']: original})
        artifact = json.loads((self.root / 'hook/index.json').read_bytes())
        record['mode'] = artifact['checks'][0]['mode'] = 'noninteractive-and-posix-terminal'
        self.replace(0, artifact)
        self.refused()

    def test_posix_hook_replays_terminal_activation_and_exact_editor_observations(self):
        record, report = self.stage_hook('macOS', 'aarch64-apple-darwin')
        location = record['evidence_location']
        for name, key, value in (('terminal-command', 'state', {}), ('blocked-never', 'state', {}),
                                 ('editor-wrapped-input', 'screen', {}), ('editor-allowed-once', 'effects', []),
                                 ('editor-paste-enter-once', 'case', 'editor-paste-before-enter')):
            with self.subTest(case=name):
                changed = deepcopy(report)
                next(row for row in changed['results'] if row['case'] == name)[key] = value
                self.repin_native(0, {location: changed})
                self.refused()
        prompts = report['interactions']
        faults = report['metadata_faults']
        for changes in (dict(platform='Windows-11'), dict(editor_final_effects=[]), dict(editor_pid=report['editor_pid'] + 1),
                        dict(editor_console=dict(report['editor_console'], unbound_refused=False)),
                        dict(interactions=[]), dict(interactions=[dict(prompts[0], effects=False), *prompts[1:]]),
                        dict(interactions=[*prompts[:-1], dict(prompts[-1], ack_prompts=0)]),
                        dict(metadata_faults=faults[:-1]), dict(metadata_faults=[dict(faults[0], effects=1), *faults[1:]]),
                        dict(powershell_sha256=sha(b'another shell')), dict(results=report['results'][:-1])):
            self.repin_native(0, {location: dict(report, **changes)})
            self.refused()

    def test_live_and_replayed_cli_tests_require_exact_cargo_paths(self):
        source = self.work / 'checkout'
        manifest = source / 'crates/tirith/Cargo.toml'
        save(manifest, b'[package]\nname = "tirith"\n')
        steps = dict(unix_inventory=dict(outcome='success'))
        debug = source / 'target/debug'
        for relative, valid in (
                ('deps/tirith-0123456789abcdef', True),
                ('build/tirith/e22336b0e70a5705/out/tirith-e22336b0e70a5705', True),
                ('build/tirith/e22336b0e70a5705/out/tirith-0123456789abcdef', False),
                ('build/tirith-core/e22336b0e70a5705/out/tirith-e22336b0e70a5705', False),
                ('build/tirith/e22336b0e70a5705/tmp/tirith-e22336b0e70a5705', False),
                ('other/deps/tirith-0123456789abcdef', False),
                ('deps/tirith-0123456789abcde', False),
                ('deps/tirith-0123456789ABCDEF', False),
                ('deps/tirith-0123456789abcdef.exe', False),
                ('deps/../deps/tirith-0123456789abcdef', False)):
            with self.subTest(image=relative):
                image = debug / relative
                digest = save(image, b'test image')
                image.chmod(0o700)
                claim, stream = cli_test_messages(manifest, image)
                pin = save(self.root / CHECK.NATIVE.UNIX / 'cargo.jsonl', stream)
                pins = CHECK.NATIVE.inputs(self.root, source, 'Linux', steps)
                if valid:
                    self.assertEqual(pins, dict(test_sha=digest, inventory_sha=pin))
                    self.assertEqual(CHECK.NATIVE.coordination_image(self.root, claim, pin), str(image))
                else:
                    self.assertEqual(pins, {})
                    with self.assertRaisesRegex(ValueError, 'wrong CLI test location'):
                        CHECK.NATIVE.coordination_image(self.root, claim, pin)

    def test_live_cargo_image_refuses_an_aliased_unit_output(self):
        source = self.work / 'checkout'
        manifest = source / 'crates/tirith/Cargo.toml'
        save(manifest, b'[package]\nname = "tirith"\n')
        image = source / 'target/debug/build/tirith/e22336b0e70a5705/out/tirith-e22336b0e70a5705'
        other = self.work / 'other' / image.name
        save(other, b'test image')
        other.chmod(0o700)
        image.parent.parent.mkdir(parents=True)
        image.parent.symlink_to(other.parent, target_is_directory=True)
        claim, stream = cli_test_messages(manifest, image)
        pin = save(self.root / CHECK.NATIVE.UNIX / 'cargo.jsonl', stream)
        steps = dict(unix_inventory=dict(outcome='success'))
        self.assertEqual(CHECK.NATIVE.inputs(self.root, source, 'Linux', steps), {})
        # Offline review reads only retained bytes, never the producer filesystem.
        self.assertEqual(CHECK.NATIVE.coordination_image(self.root, claim, pin), str(image))

    def test_unix_coordination_requires_the_launched_test_and_single_matching_result(self):
        subject = identity('Linux')
        local = self.work / CHECK.NATIVE.qualification_id(subject)
        base = 'tirith-service-coordination/'
        pins, report = coordination_report(local)
        owned, observed = report['owned_process'], report['coordination']
        stdout = owned['stdout']
        marker = 'TIRITH_SERVICE_COORDINATION_RESULT ' + json.dumps(observed) + '\n'
        location = base + 'native/result.json'
        save(local / location, report)
        states = CHECK.NATIVE.reports(local, subject, dict(unix_inventory=dict(outcome='success'),
                                     coordination=dict(outcome='success'), inputs=dict(outputs=pins)))
        self.assertEqual(states['coordination'], 'valid')
        shutil.copytree(local / 'retain/unix', self.root / 'unix')
        self.add('unix/index.json', 'native/unix', [case('CI-02', 'unix_inventory', 'native', base + 'cargo.jsonl'),
                 case('CI-02', 'coordination', 'native', location)], pins)
        self.assertEqual(self.invoke()[0], 0)
        for changes in (dict(pid=104), dict(argv=['other']), dict(stdout=stdout.replace(marker, '')),
                        dict(stdout=stdout.replace(marker, marker * 2)), dict(stdout=stdout.replace('103', '104'))):
            self.repin_native(0, {location: dict(report, owned_process=dict(owned, **changes))})
            self.refused()
        previous = local.with_name(local.name[:-1] + '1')
        for changes in (dict(fixture_root=str(previous / base / 'native/fixture-test')),
                        dict(binary_replacement_verified=True), dict(harness_sha256=sha(b'another harness'))):
            self.repin_native(0, {location: dict(report, **changes)})
            self.refused()
        for changes in (dict(fresh_service_id=observed['old_service_id']), dict(final_byte_coverage=True),
                        dict(fresh_service_identity_required=False)):
            wrong = dict(observed, **changes)
            output = stdout.replace(json.dumps(observed), json.dumps(wrong))
            self.repin_native(0, {location: dict(report, coordination=wrong, owned_process=dict(owned, stdout=output))})
            self.refused()
        selected = json.loads((local / base / 'selected-test.json').read_bytes())
        for changes in (dict(profile=dict(test=False)), dict(target=dict(name='other', kind=['bin'])),
                        dict(reason='compiler-message')):
            artifact = dict(selected['cargo_artifact'], **changes)
            stream = json.dumps(artifact).encode() + b'\n{"reason":"build-finished","success":true}\n'
            for index in (self.inventory, self.receipts):
                index['artifacts'][0]['inputs']['inventory_sha'] = sha(stream)
            self.repin_native(0, {location: report, base + 'selected-test.json': dict(selected, cargo_artifact=artifact),
                                  base + 'cargo.jsonl': stream})
            self.refused()

    def reject_windows_observations(self, case_id, names, changes):
        # Re-pin the altered bytes under a claimed pass. Independently run both
        # the offline reviewer and the live collector with a successful producer.
        self.repin_native(0, changes)
        self.refused()
        entry, = self.inventory['artifacts']
        source = (self.root / entry['index']).parent
        steps = {case_id: dict(outcome='success'), 'inputs': dict(outputs=entry['inputs'])}
        with tempfile.TemporaryDirectory(dir=self.work) as destination:
            row = CHECK.NATIVE.collect(source, Path(destination), case_id, names, identity('Windows'), steps)
        self.assertEqual((row['report'], row['status'], row['reason']), ('invalid', 'inconclusive', 'report_invalid'))

    def test_windows_workspace_needs_each_retained_harness_and_real_process_completion(self):
        subject = identity('Windows')
        source = self.work / CHECK.NATIVE.qualification_id(subject)
        names = CHECK.NATIVE.inventory('Windows')['windows']['windows_workspace']
        tests = ['activity_starts_with_newest_checks_and_pages_older_without_shifting_on_append',
                 'real_service_reuses_identity_and_rejects_unauthorized_mutations',
                 'browser_profile_plan_is_read_only_until_apply_and_retries_keep_identity',
                 'no_change_request_remains_immutable_after_policy_drift',
                 'trickled_body_hits_overall_deadline_without_saving_a_plan',
                 'explicit_project_review_is_inert_and_revalidates_retained_files',
                 'threatdb_refresh_is_a_guarded_write_and_lifecycle_writes_are_gone',
                 'browser_npm_inspection_and_comparison_are_project_scoped_and_inert',
                 'real_service_reports_writer_failure_even_when_no_history_record_was_saved']
        pins, report = windows_workspace(source, names, tests)
        standard = report['standard_account']
        worker = standard['worker']
        states = CHECK.NATIVE.reports(source, subject, dict(windows_workspace=dict(outcome='success'), inputs=dict(outputs=pins)))
        self.assertEqual(states['windows_workspace'], 'valid')
        shutil.copytree(source / 'retain/windows', self.root / 'windows')
        self.add('windows/index.json', 'native/windows', [case('CI-02', 'windows_workspace', 'native', names[0])],
                 pins, platform='Windows', target=WINDOWS_TARGET)
        self.assertEqual(self.invoke()[0], 0)
        cli, dashboard = report['harnesses']
        for failure, changes in (
                ('duplicate harness', dict(harnesses=[cli, cli])),
                ('no harnesses', dict(harnesses=[])),
                ('wrong binary', dict(harnesses=[dict(cli, executable=dashboard['executable']), dashboard])),
                ('wrong account', dict(harnesses=[cli, dict(dashboard, account='ci')])),
                ('build', dict(build=dict(report['build'], leader_reaped=False))),
                ('doctests', dict(doctests=dict(report['doctests'], output_drained=False))),
                ('harness', dict(harnesses=[dict(cli, process=dict(cli['process'], descendants_leaked=True)), dashboard])),
                ('standard account', dict(standard_account=dict(standard, native=dict(standard['native'], JobEmpty=False)))),
                ('negative probe', dict(standard_account=dict(standard, lifetime_probe=dict(JobEmpty=False)))),
                ('elevated refusal', dict(standard_account=dict(standard, elevated_negative=windows_process(113))))):
            with self.subTest(failure=failure):
                self.reject_windows_observations('windows_workspace', names, {names[0]: dict(report, **changes)})
        for failure, substitute in (
                ('listing', dict(worker, list_process=dict(worker['list_process'], output_overflow=True))),
                ('tests', dict(worker, test_process=dict(worker['test_process'], cleanup_error='not drained'))),
                ('substitution', dict(worker, listed_tests=[*tests[:-1], 'unrelated_dashboard_control']))):
            with self.subTest(failure=failure):
                summary = dict(report, standard_account=dict(standard, worker=substitute))
                self.reject_windows_observations('windows_workspace', names, {names[0]: summary, names[3]: substitute})
        self.reject_windows_observations('windows_workspace', names, {names[0]: report,
                                                                     names[3]: dict(worker, listed_tests=tests[::-1])})
        build = json.loads((source / names[1]).read_bytes())
        image = next(row['executable'] for row in build['artifacts'] if row['kind'] == ['bin'])
        image['path'] = image['path'].replace('-a64dd5de3aebcc0c.exe', '-0123456789abcdef.exe')
        cli['executable'] = image
        for index in (self.inventory, self.receipts):
            index['artifacts'][0]['inputs']['inventory_sha'] = sha(json.dumps(build).encode())
        self.reject_windows_observations('windows_workspace', names,
                                         {names[0]: report, names[1]: build, names[3]: worker})

    def test_windows_targets_require_both_native_logs_after_download(self):
        subject = identity('Windows')
        local = self.work / CHECK.NATIVE.qualification_id(subject)
        origin = PureWindowsPath('D:/runner/temp') / local.name
        pins = dict(test_sha=sha(b'CLI test image'), inventory_sha=sha(b'Windows inventory'))
        target_reports(local, origin, pins, windows=True)
        # Use the actual collector with an inert Windows producer location,
        # not the reviewing host's temp prefix.
        destination = local / 'retain/targets'
        steps = dict(targets=dict(outcome='success'), inputs=dict(outputs=pins))
        names = CHECK.NATIVE.inventory('Windows')['targets']['targets']
        row = CHECK.NATIVE.collect(local, destination, 'targets', names, subject, steps)
        self.assertEqual(row['status'], 'passed')
        save(destination / 'index.json', CHECK.NATIVE.report_index(origin, 'targets', [row]))
        shutil.copytree(destination, self.root / 'targets')
        path = 'targets/index.json'
        location = 'tirith-powershell-targets/report.json'
        self.add(path, 'native/targets', [case('CI-02', 'targets', 'native', location)], pins,
                 platform='Windows', target=WINDOWS_TARGET)
        self.assertEqual(self.invoke()[0], 0)
        for shell in ('powershell', 'pwsh'):
            name = f'tirith-powershell-targets/{shell}/test.stdout.log'
            output = (local / name).read_bytes()
            for wrong in (b'{}', output * 2, output.replace(b'1 passed', b'0 passed')):
                self.repin_native(0, {name: wrong})
                self.refused()
            self.repin_native(0, {name: output})
        report = json.loads((local / location).read_bytes())
        for index, field, value in ((1, 'job_empty', False), (0, 'output_drained', 1), (0, 'leader_exit_code', 1)):
            with self.subTest(shell=report['cases'][index]['shell'], field=field):
                changed = deepcopy(report)
                changed['cases'][index]['process'][field] = value
                self.reject_windows_observations('targets', names, {location: changed})
        del report['cases'][0]['process']['cleanup_error']
        self.reject_windows_observations('targets', names, {location: report})

    def security_pins(self):
        raw = (CHECK.NATIVE.ROOT / CHECK.CONTRACTS.INVENTORY).read_bytes()
        register = tomllib.loads(raw.decode())
        return dict(inventory_version=register['inventory_version'], inventory_sha256=sha(raw),
                    base_inventory_sha256=sha(raw), checker_sha256=CHECK.CONTRACTS.digest(Path(CHECK.CONTRACTS.__file__)))

    def stage_decisions(self):
        fixtures = CHECK.sibling('test-security-contracts')
        self.enterContext(chdir(fixtures.ROOT))
        root = self.root / 'security/decisions'
        contracts = CHECK.CONTRACTS
        pins = dict(self.security_pins(), binary_sha256=sha(b'decisions image'))
        subject = dict(pins, scope='decisions', review_state='reviewed', source_sha=SOURCE, workflow_sha='c' * 40,
                       run_id=31, run_attempt=2, platform=TARGET, toolchain=TOOLCHAIN, version='0.5.0',
                       harness_sha256=HARNESS, lock_sha256=self.inventory['lock_sha256'])
        records = []
        for name in fixtures.COUNTS:
            save(root / (name + '.json'), dict(subject=subject, case_id=name, listing=fixtures.LISTING,
                                               execution=fixtures.execution(name)))
            records.append(case(contracts.DECISIONS[name][0], name, 'libtest', name + '.json'))
        for name, control in fixtures.MUTANTS.items():
            records.append(case(contracts.DECISIONS[control][0], name, 'mutation', 'mutations.json'))
        report = fixtures.mutations(subject)
        mutation = self.work / 'mutations.json'
        pins.update(runner_sha256=report['runner_sha256'], snapshot_sha256=report['snapshot_sha256'],
                    mutations_sha256=save(mutation, report))
        save(root / 'mutations.json', report)
        args = contracts.arguments(['verify', '--scope', 'decisions', '--base', 'reviewed.toml', '--source-sha', SOURCE,
                                    '--workflow-sha', 'c' * 40, '--run-id', '31', '--run-attempt', '2', '--platform', TARGET,
                                    '--toolchain', TOOLCHAIN, '--binary', 'unused', '--output-dir', str(root),
                                    '--mutations', str(mutation), '--mutations-sha256', pins['mutations_sha256']])
        doc = contracts.observations(args, subject)
        save(root / 'index.json', doc)
        self.add('security/decisions/index.json', 'decisions', records, pins, platform=TARGET)
        return root, doc

    def test_exact_decision_observations_and_mutants_not_bootstrap_or_zero(self):
        root, doc = self.stage_decisions()
        self.assertEqual(self.invoke()[0], 0)
        self.replace(0, dict(doc, review_state='bootstrap', status='incomplete'))
        self.refused()
        for key, value in (('exercised', 0), ('witnesses', {}), ('version', '0.4.0'), ('run_attempt', True),
                           ('toolchain', 'rustc 1.82.0'), ('binary_sha256', 'e' * 64)):
            changed = deepcopy(doc)
            changed['records'][0][key] = value
            self.replace(0, changed)
            with self.subTest(key=key):
                self.refused()
        self.replace(0, doc)
        (root / 'mutations.json').unlink()
        self.refused()

    def test_reviewed_v2_selection_is_limited_to_its_original_register(self):
        self.exercise_callers(historical=2)

    def test_v3_selection_cannot_add_v4_exclusions(self):
        self.exercise_callers(historical=3)

    def test_v3_pin_cannot_attest_to_a_v4_test_even_with_matching_artifacts(self):
        self.exercise_callers(historical=3, new_control=True)

    def test_current_callers_require_the_selected_tests_images_and_runtime(self):
        self.exercise_callers()

    def stage_callers(self, *, historical=None, new_control=False, directory='callers', platform=TARGET,
                      run_id='31', workflow_sha='c' * 40, **review_pins):
        fixtures = CHECK.sibling('test-security-contracts')
        self.enterContext(chdir(fixtures.ROOT))
        contracts = CHECK.CONTRACTS
        root = self.root / directory
        core = 'frozen_reuse' if new_control else 'scan_work'
        args = SimpleNamespace(scope='callers', platform=platform, case_id=[core, 'offline_dispatch'],
                               output_dir=root, bootstrap=False)
        selected, excluded = contracts.select_callers(args)
        pins = dict(self.security_pins(), cargo_messages_sha256=sha(b'Cargo build stream'))
        if historical:
            # Synthetic pins exercise compatibility, not an actual review.
            version = f'v{historical}'.encode()
            pins.update(inventory_version=historical, inventory_sha256=sha(version + b' register'),
                        base_inventory_sha256=sha(version + b' register'), checker_sha256=sha(version + b' checker'))
            # Do not let the checker's own historical table define the expected exclusions.
            floor = {2: fixtures.V2_CALLERS, 3: fixtures.V3_CALLERS}[historical]
            excluded = {key: 'outside requested subset' for key in floor - set(args.case_id)}
        pins.update(review_pins)
        subject = dict(pins, scope='callers', review_state='reviewed', source_sha=SOURCE, workflow_sha=workflow_sha,
                       run_id=int(run_id), run_attempt=2, platform=platform, toolchain=TOOLCHAIN, version=self.inventory['version'],
                       lock_sha256=self.inventory['lock_sha256'], selection_sha256=sha(contracts.canonical(selected)))
        images = {key: self.work / key for key in (*selected, 'runtime')}
        for key, path in images.items():
            save(path, b'inert ' + key.encode())
        bindings = contracts.caller_bindings(selected, images, subject)
        pins['runtime_sha256'] = contracts.digest(images['runtime'])
        pins['targets'] = {key: dict(binary_sha256=contracts.digest(images[key]), harness_sha256=row['harness_sha256'])
                           for key, row in bindings.items()}
        harness = sha(contracts.canonical({key: row['harness_sha256'] for key, row in bindings.items()}))
        tests = fixtures.CallerEvidenceTests
        test = 'evaluation::tests::repeated_evaluation_retains_identical_frozen_results' if new_control else tests.CORE
        for key, names in [('core', (test,)), ('offline_effect_contract', (tests.ONLINE, tests.OFFLINE))]:
            listing = dict(returncode=0, lines=[name + ': test' for name in names])
            runs = {name: fixtures.caller_execution(key, name, len(names)) for name in names}
            save(root / (key + '.json'), dict(subject=bindings[key], listing=listing, executions=runs))
        pending = sorted(fixtures.V1_PENDING if historical else fixtures.PENDING)
        pins['pending_sha256'] = sha(contracts.canonical(pending))
        doc = contracts.report_for(args, subject, contracts.caller_observations(args, selected, bindings))
        doc.update(excluded=excluded, register_status='incomplete', pending=pending)
        save(root / 'index.json', doc)
        self.add(directory + '/index.json', 'callers', [
            case('INV-12' if new_control else 'INV-09', core, 'libtest', 'core.json'),
            case('INV-07', 'offline_dispatch', 'libtest', 'offline_effect_contract.json')], pins,
            platform=platform, target=platform, harness_sha256=harness, run_id=run_id, workflow_sha=workflow_sha)
        return args, doc, tests

    def exercise_callers(self, *, historical=None, new_control=False):
        args, doc, tests = self.stage_callers(historical=historical, new_control=new_control)
        root = args.output_dir
        contracts = CHECK.CONTRACTS
        if new_control:
            self.refused()
            # The pre-v4 checker mistakenly accepted the current exclusion set
            # with a v3 pin. Even this internally consistent replay must refuse.
            self.replace(0, dict(doc, excluded=contracts.select_callers(args)[1]))
            self.refused()
            return
        code, admitted = self.invoke()
        self.assertEqual(code, 0, admitted)
        self.assertEqual(admitted['checks'], 2)
        if historical:
            self.replace(0, dict(doc, excluded=contracts.select_callers(args)[1]))
            self.refused()
            return
        for changes in (dict(register_status='passed'), dict(review_state='bootstrap'), dict(excluded={}), dict(pending=[])):
            self.replace(0, dict(doc, **changes))
            self.refused()
        path = root / 'offline_effect_contract.json'
        original = json.loads(path.read_bytes())
        for mutation in ('stale', 'runtime', 'image', 'duplicate', 'zero', 'missing', 'missing_matrix'):
            witness = deepcopy(original)
            if mutation in ('stale', 'runtime', 'image'):
                field = {'stale': 'run_attempt', 'runtime': 'runtime_sha256', 'image': 'binary_sha256'}[mutation]
                witness['subject'][field] = 1 if mutation == 'stale' else sha(b'wrong image')
            elif mutation == 'missing':
                del witness['executions'][tests.ONLINE]
            elif mutation == 'missing_matrix':
                witness['executions'][tests.OFFLINE]['lines'].remove('TIRITH_MATRIX offline_audit_matrix 16 4 4 4 4 8 8')
            else:
                lines = witness['executions'][tests.ONLINE]['lines']
                if mutation == 'zero':
                    lines[0] = 'running 0 tests'
                else:
                    lines *= 2
            altered = deepcopy(doc)
            row = next(row for row in altered['records'] if row['case_id'] == 'offline_dispatch')
            row['evidence_digest'] = save(path, witness)
            self.replace(0, altered)
            with self.subTest(change=mutation):
                self.refused()

    def test_security_pair_shares_one_receipt_only_within_its_linux_archive(self):
        _, decisions = self.stage_decisions()
        self.stage_callers(directory='security/callers')
        first, second = self.receipts['artifacts']
        self.refused()  # two upload IDs cannot describe one extraction root
        second['upload'] = deepcopy(first['upload'])
        second['upload']['outputs']['artifact-digest'] = sha(b'different archive')
        self.refused()
        second['upload'] = deepcopy(first['upload'])
        code, report = self.invoke()
        self.assertEqual((code, report.get('checks')), (0, len(decisions['records']) + 2), report)

        self.inventory['artifacts'].reverse()
        self.stage_callers(directory='security-macos/callers', platform='aarch64-apple-darwin')
        self.stage_callers(directory='security-windows/callers', platform=WINDOWS_TARGET)
        code, report = self.invoke()
        self.assertEqual((code, report.get('checks')), (0, len(decisions['records']) + 6), report)
        windows = self.receipts['artifacts'][-1]
        upload = windows['upload']
        windows['upload'] = first['upload']
        self.refused()
        windows['upload'] = upload
        self.stage_callers(directory='duplicate/callers')
        self.refused()
        self.inventory['artifacts'].pop()
        self.receipts['artifacts'].pop()
        (self.root / first['index']).unlink()
        self.assertEqual(self.refused(), 'missing_evidence')

    def test_separate_security_uploads_share_the_review_only_within_one_run(self):
        _, decisions = self.stage_decisions()
        self.stage_callers(directory='security/callers')
        first, second = self.receipts['artifacts']
        second['upload'] = first['upload']
        mac = dict(directory='security-macos/callers', platform='aarch64-apple-darwin')
        other_base = sha(b'another reviewed base')
        for pin, value in (('workflow_sha', 'd' * 40), ('inventory_version', 5),
                           ('inventory_sha256', sha(b'another register')), ('base_inventory_sha256', other_base),
                           ('checker_sha256', sha(b'another checker'))):
            with self.subTest(pin=pin):
                # The macOS observations, collector and inventory agree with each other.
                self.stage_callers(**mac, **{pin: value})
                self.assertEqual(self.refused(), 'failed')
                self.inventory['artifacts'].pop()
                self.receipts['artifacts'].pop()
        self.stage_callers(**mac, run_id='32', base_inventory_sha256=other_base)
        code, report = self.invoke()
        self.assertEqual((code, report.get('checks')), (0, len(decisions['records']) + 4), report)

    def test_shared_security_upload_rejects_aliases_and_different_reviewed_subjects(self):
        self.stage_decisions()
        for directory, overrides in (('security/callers', {'historical': 3}),
                                     ('security/callers', {'platform': 'aarch64-apple-darwin'}),
                                     ('security/other', {}), ('security/nested/callers', {}),
                                     ('SECURITY/callers', {}), ('another/callers', {})):
            with self.subTest(directory=directory, overrides=overrides):
                self.stage_callers(directory=directory, **overrides)
                first, second = self.receipts['artifacts']
                second['upload'] = first['upload']
                self.refused()
                self.inventory['artifacts'].pop()
                self.receipts['artifacts'].pop()

    def test_dependency_command_binds_the_actual_rustc_host_and_invocation(self):
        root = self.root / 'development'
        pins = dict(workflow_sha256='f' * 64, fuzz_lock_sha256=sha(b'fuzz fixture'))
        doc = dict(schema_version=1, harness_sha256=HARNESS, workflow_sha256=pins['workflow_sha256'],
                   python='3.12.3', tools=dict(rustc=TOOLCHAIN + '\nhost: ' + TARGET, target=TARGET, cargo='cargo 1.83.0'),
                   records=[], locks={})
        for name, path, data in [('Cargo.lock', 'workspace.Cargo.lock', b'workspace fixture'),
                                 ('fuzz/Cargo.lock', 'fuzz.Cargo.lock', b'fuzz fixture')]:
            doc['locks'][name] = dict(path=path, sha256=save(root / path, data))
        argv = ['cargo', '+stable', 'clippy', '--locked', '--workspace', '--all-targets', '--', '-D', 'warnings']
        detail = dict(commands=[dict(argv=argv, exit_code=0, output='')])
        records = []
        for name, data in [('clippy', detail), ('lock-integrity', doc['locks'])]:
            spec = case('22', 'development-stable/' + name, 'development-stable', name + '.json')
            records.append(spec)
            doc['records'].append(dict(spec, source_sha=SOURCE, platform='Linux-x86_64', run_id='31', run_attempt='2',
                                       status='passed', evidence_digest=save(root / (name + '.json'), data),
                                       reason='repository locks unchanged' if name == 'lock-integrity'
                                       else 'completed recorded Cargo commands'))
        save(root / 'index.json', doc)
        self.add('development/index.json', 'dependency/development-stable', records, pins, platform='Linux-x86_64')
        self.assertEqual(self.invoke()[0], 0)
        self.replace(0, dict(doc, tools=dict(doc['tools'], rustc='rustc 1.89.0\nhost: ' + TARGET)))
        self.refused()
        for commands in ([], [{}], detail['commands'] * 2, [dict(detail['commands'][0], exit_code=False)]):
            doc['records'][0]['evidence_digest'] = save(root / 'clippy.json', dict(commands=commands))
            self.replace(0, doc)
            self.refused()
        argv.remove('--all-targets')
        doc['records'][0]['evidence_digest'] = save(root / 'clippy.json', detail)
        self.replace(0, doc)
        self.refused()

    def historical_fixture(self, root):
        # A shallow checkout need not contain the old Git objects. Check the
        # reviewed digests before using inert bytes for just these two pins.
        history = CHECK.HEALTH.HISTORICAL
        self.assertEqual({name: lock['sha256'] for name, lock in history['locks'].items()}, {
            'Cargo.lock': 'c530f7189a5c690b843121961fe4c56707854d877a9b8f621b7162422468bdb4',
            'fuzz/Cargo.lock': '923a25c73afdc18c67106a7d2fda7bc325db744c48a9364fa85cd78aa1ac9032'})
        trusted = deepcopy(history)
        locks = {}
        for name, path in (('Cargo.lock', 'historical.workspace.Cargo.lock'),
                           ('fuzz/Cargo.lock', 'historical.fuzz.Cargo.lock')):
            data = f'# historical {name}\nversion = 4\n'.encode()
            trusted['locks'][name]['sha256'] = sha(data)
            locks[name] = dict(path=path, sha256=save(root / path, data))
        self.addCleanup(setattr, CHECK.HEALTH, 'HISTORICAL', history)
        CHECK.HEALTH.HISTORICAL = trusted
        exclusions = [dict(case_id='candidate-locked', status='unsupported', reason='candidate requires Rust 1.89.0')]
        exclusions.extend(dict(case_id=name, status='unsupported', reason='fresh resolution can require edition2024')
                          for name in ('published-fresh', 'historical-packaged-fresh', 'candidate-packaged-fresh'))
        return dict(source_sha='3a1a806ce4f20f824f6dccdb0898b8f8345ad39c', locks=locks, exclusions=exclusions)

    def stage_cargo_lane(self, lane, details, *, directory=None, arch='x86_64', run_id='31', **pins):
        mode, _, compiler = lane.partition('-')
        directory = directory or mode
        root = self.root / directory
        target = arch + '-unknown-linux-gnu'
        platform = 'Linux-' + arch
        toolchain = f'rustc {compiler} (fixture)'
        pins.update(workflow_sha256=sha(b'dependency workflow'), fuzz_lock_sha256=sha(b'fuzz fixture'))
        # Even the historical lane retains the dispatch graph independently
        # of the two older locks used by the 1.83 workspace checks.
        workspace = workspace_lock(pins.get('api_graph', 'proposed'))
        self.inventory['lock_sha256'] = self.receipts['lock_sha256'] = sha(workspace)
        locks = {name: dict(path=path, sha256=save(root / path, data)) for name, path, data in (
            ('Cargo.lock', 'workspace.Cargo.lock', workspace),
            ('fuzz/Cargo.lock', 'fuzz.Cargo.lock', b'fuzz fixture'))}
        tools = dict(rustc=toolchain + '\nhost: ' + target, target=target, cargo=f'cargo {compiler} (fixture)')
        doc = dict(schema_version=1, harness_sha256=HARNESS, workflow_sha256=pins['workflow_sha256'],
                   python='3.12.3', tools=tools, records=[], locks=locks)
        if mode == 'historical':
            history = doc['historical'] = self.historical_fixture(root)
            pins.update(historical_source_sha=history['source_sha'],
                        historical_lock_sha256=history['locks']['Cargo.lock']['sha256'],
                        historical_fuzz_lock_sha256=history['locks']['fuzz/Cargo.lock']['sha256'])
        records = []
        for name, detail in {**details, 'lock-integrity': locks}.items():
            path = name + '.json'
            spec = case('22', lane + '/' + name, lane, path)
            records.append(spec)
            doc['records'].append(dict(spec, source_sha=SOURCE, platform=platform, run_id=run_id, run_attempt='2',
                                       status='passed', evidence_digest=save(root / path, detail),
                                       reason='repository locks unchanged' if name == 'lock-integrity'
                                       else 'completed recorded Cargo commands'))
        save(root / 'index.json', doc)
        self.add(directory + '/index.json', 'dependency/' + lane, records, pins, platform=platform,
                 target=target, toolchain=toolchain, run_id=run_id)
        return doc

    def stage_release(self, package=STAGED_CORE):
        binaries = {name: sha(name.encode()) for name in
                    ('tirith', 'tirith-threatdb-compile', 'tirith-package-approval-authority')}
        details = {
            'cli': dict(commands=[cargo_command('cargo +1.97.0 build --release --locked --bins --package tirith')],
                        matched_workspace_versions=dict(cli='0.5.0', core='0.5.0'), binaries=binaries),
            'core-package': dict(commands=[cargo_command('cargo +1.97.0 package --locked --package tirith-core')],
                                 package_sha256=package),
        }
        doc = self.stage_cargo_lane('release-1.97.0', details, binaries=binaries, package_sha256=package)
        return doc, details

    def test_release_binary_set_and_package_digest_require_independent_pins(self):
        doc, details = self.stage_release()
        binaries = details['cli']['binaries']
        self.assertEqual(self.invoke()[0], 0)
        original = self.inventory['artifacts'][0]['inputs']
        for name, field, value, also_pinned in (
                ('cli', 'binaries', None, False),
                ('core-package', 'package_sha256', None, False),
                ('cli', 'binaries', dict(binaries, tirith=sha(b'another image')), False),
                ('core-package', 'package_sha256', sha(b'another package'), False),
                ('cli', 'binaries', None, True),
                ('core-package', 'package_sha256', None, True),
                ('cli', 'binaries', {'tirith': binaries['tirith']}, True),
                ('cli', 'binaries', dict(binaries, extra=sha(b'unreviewed')), True),
                ('cli', 'binaries', dict(binaries, tirith='0' * 64), True),
                ('core-package', 'package_sha256', '0' * 64, True)):
            with self.subTest(name=name, value=value, also_pinned=also_pinned):
                altered = details[name].copy()
                pins = original.copy()
                for item in (altered, pins) if also_pinned else (altered,):
                    if value is None:
                        del item[field]
                    else:
                        item[field] = value
                self.inventory['artifacts'][0]['inputs'] = self.receipts['artifacts'][0]['inputs'] = pins
                row = next(r for r in doc['records'] if r['evidence_location'] == name + '.json')
                path = self.root / 'release' / row['evidence_location']
                row['evidence_digest'] = save(path, altered)
                self.replace(0, doc)
                self.refused()
                row['evidence_digest'] = save(path, details[name])

    def stage_historical(self, compiler='1.83.0'):
        return self.stage_cargo_lane('historical-' + compiler, workspace_checks(compiler))

    def refuse_floor(self, doc, i=0, **changes):
        # Rebind both controls: even matching receipts and an amended selection
        # cannot turn a different contract into an admissible compiler lane.
        plan = deepcopy(self.inventory)
        entry = plan['artifacts'][i]
        entry.update(changes, records=[{k: row[k] for k in CHECK.CHECK} for row in doc['records']])
        receipt = deepcopy(self.receipts)
        receipt['inventory_sha256'] = sha(json.dumps(plan).encode())
        receipt['artifacts'][i].update(changes, index_sha256=save(self.root / entry['index'], doc))
        self.refused(plan=plan, receipt=receipt)

    def test_historical_comparator_and_current_consumers_are_distinct_complete_lanes(self):
        history = self.stage_historical()
        candidate, _ = self.stage_msrv()
        code, report = self.invoke()
        self.assertEqual((code, report['status'], report['checks']), (0, 'passed', 8))
        for i, doc in enumerate((history, candidate)):
            for j, row in enumerate(doc['records']):
                with self.subTest(case=row['case_id']):
                    changed = deepcopy(doc)
                    changed['records'][j]['status'] = 'unsupported'
                    self.replace(i, changed)
                    self.refused()
                    changed['records'].pop(j)
                    plan = deepcopy(self.inventory)
                    plan['artifacts'][i]['records'].pop(j)
                    self.replace(i, changed)
                    self.refused(plan=plan)
            self.replace(i, doc)
        self.replace(1, dict(candidate, historical=history['historical']))
        self.refused()

    def test_historical_and_candidate_consumer_evidence_cannot_cross_lanes(self):
        history = self.stage_historical()
        candidate, details = self.stage_msrv()
        self.assertEqual(self.invoke()[0], 0)
        for i, doc in enumerate((history, candidate)):
            own = self.inventory['artifacts'][i]['inputs']
            other = self.inventory['artifacts'][1 - i]['inputs']
            for key in other.keys() - own.keys():
                with self.subTest(lane=i, pin=key):
                    self.refuse_floor(doc, i, inputs={**own, key: other[key]})
        locked = workspace_checks('1.83.0')['workspace-default']
        for name in ('published', 'packaged'):
            for probe in ('cli', 'api'):
                with self.subTest(consumer=name, probe=probe):
                    self.repin_witness(history, 'workspace-default', {**locked, probe: details[name][probe]})
                    self.refused()
                    self.repin_witness(history, 'workspace-default', locked)
                    # Historical workspace success cannot replace a candidate probe.
                    self.repin_witness(candidate, name, {k: v for k, v in details[name].items() if k != probe}, i=1)
                    self.refused()
                    self.repin_witness(candidate, name, details[name], i=1)
        self.assertEqual(self.invoke()[0], 0)

    def test_historical_scope_cannot_relabel_exclusions_as_observations(self):
        doc = self.stage_historical()
        history = doc['historical']
        exclusions = history['exclusions']
        self.refuse_floor({k: v for k, v in doc.items() if k != 'historical'})
        for i, excluded in enumerate(exclusions):
            with self.subTest(case=excluded['case_id']):
                self.refuse_floor(dict(doc, historical=dict(history, exclusions=exclusions[:i] + exclusions[i+1:])))
                for changes in (dict(status='passed'), dict(reason='not run'), dict(case_id='published')):
                    wrong = deepcopy(exclusions)
                    wrong[i].update(changes)
                    self.refuse_floor(dict(doc, historical=dict(history, exclusions=wrong)))
                row = doc['records'][0]
                extra = dict(row, case_id=row['mode'] + '/' + excluded['case_id'])
                self.refuse_floor(dict(doc, records=[*doc['records'], extra]))
        self.refuse_floor(dict(doc, historical=dict(history, exclusions=exclusions[::-1])))
        self.refuse_floor(dict(doc, historical=dict(history, exclusions=exclusions + exclusions[:1])))

    def test_historical_requires_separate_reviewed_inputs_and_both_retained_graphs(self):
        doc = self.stage_historical()
        history = doc['historical']
        root = self.root / 'historical'
        pins = self.inventory['artifacts'][0]['inputs']
        for key in pins:
            with self.subTest(omitted=key):
                self.refuse_floor(doc, inputs={k: v for k, v in pins.items() if k != key})
        self.refuse_floor(doc, inputs=dict(pins, package_toolchain='1.97.0'))
        self.refuse_floor(doc, inputs=dict(pins, historical_source_sha=SOURCE))
        self.refuse_floor(dict(doc, historical=dict(history, source_sha=SOURCE)),
                          inputs=dict(pins, historical_source_sha=SOURCE))
        for name, key in (('Cargo.lock', 'historical_lock_sha256'), ('fuzz/Cargo.lock', 'historical_fuzz_lock_sha256')):
            with self.subTest(lock=name):
                candidate = doc['locks'][name]
                substituted = dict(pins, **{key: candidate['sha256']})
                self.refuse_floor(doc, inputs=substituted)
                locks = deepcopy(history['locks'])
                del locks[name]
                self.refuse_floor(dict(doc, historical=dict(history, locks=locks)))
                locks[name] = candidate
                self.refuse_floor(dict(doc, historical=dict(history, locks=locks)), inputs=substituted)
                for graphs in (history['locks'], doc['locks']):
                    path = root / graphs[name]['path']
                    original = path.read_bytes()
                    path.unlink()
                    self.refuse_floor(doc)
                    save(path, b'substituted graph')
                    self.refuse_floor(doc)
                    save(path, original)
        row = next(row for row in doc['records'] if row['evidence_location'] == 'lock-integrity.json')
        row['evidence_digest'] = save(root / 'lock-integrity.json', history['locks'])
        self.refuse_floor(doc)

    def test_historical_requires_locked_workspace_commands_and_actual_floor(self):
        doc = self.stage_historical()
        tools = doc['tools']
        self.refuse_floor(dict(doc, tools=dict(tools, cargo='cargo 1.89.0 (fixture)')))
        rustc = 'rustc 1.89.0 (fixture)'
        self.refuse_floor(dict(doc, tools=dict(tools, rustc=rustc + '\nhost: ' + TARGET)), toolchain=rustc)
        for row in doc['records'][:2]:
            path = self.root / 'historical' / row['evidence_location']
            original = path.read_bytes()
            for wrong in (original.replace(b'+1.83.0', b'+1.89.0'), original.replace(b'--locked', b'--offline')):
                row['evidence_digest'] = save(path, wrong)
                self.refuse_floor(doc)
            row['evidence_digest'] = save(path, original)

    def test_historical_cannot_run_on_the_candidate_floor(self):
        self.stage_historical('1.89.0')
        self.refused()

    def test_candidate_cannot_use_the_historical_floor(self):
        self.stage_msrv('1.83.0')
        self.refused()

    def test_candidate_cannot_replay_the_supported_graph_on_the_proposed_floor(self):
        self.stage_msrv(graph='supported')
        self.refused()

    def stage_msrv(self, compiler='1.89.0', *, directory='msrv', package=STAGED_CORE, archive_mtime=0,
                   arch='x86_64', run_id='31', graph='proposed', supported_source=sha(b'reviewed supported API caller')):
        root = self.root / directory
        health = CHECK.HEALTH
        public = 'registry+' + health.CRATES_IO
        pins = dict(package_toolchain='1.97.0', package_sha256=package, api_graph=graph,
                    published_api_source_sha256=supported_source,
                    packaged_api_source_sha256=sha(b'reviewed Jiff API caller') if graph == 'proposed' else supported_source)
        details = workspace_checks(compiler)

        def retain(path, lock):
            return dict(path=path, sha256=save(root / path, lock))

        for name in ('published', 'packaged'):
            packaged = name == 'packaged'
            version = self.inventory['version'] if packaged else health.PUBLISHED_CORE
            source = 'registry+' + health.CANDIDATE if packaged else public
            checksum = package if packaged else health.PUBLISHED_CORE_SHA256
            core = dict(source=source, version=version, checksum=checksum)
            commands = []
            if packaged:
                commands.append(cargo_command('cargo +1.97.0 package --locked --no-verify --package tirith-core'))
            commands.extend([cargo_command(f'cargo +{compiler} generate-lockfile'),
                             cargo_command(f'cargo +{compiler} check --locked --lib --message-format=json --quiet')])
            commands[-1]['output'] = library_artifacts(version, source)
            local = (f'[[package]]\nname = "tirith"\nversion = "{version}"\ndependencies = ["tirith-core"]\n\n').encode()
            api, resolved, dependencies = api_fixture(graph if packaged else 'published', compiler, core,
                                                      pins[name + '_api_source_sha256'])
            pins[name + '_api_lock_sha256'] = sha(resolved)
            api['resolved_lock'] = retain(name + '-api.Cargo.lock', resolved)
            embedded = consumer_lock(local, version, public, checksum) + dependencies
            if packaged:
                archive = cli_archive(version, embedded, archive_mtime)
                cli_sha = pins['cli_package_sha256'] = sha(archive)
                save(root / 'packaged-cli.crate', archive)
            else:
                # Only the miniature public lock differs from the reviewed published inputs.
                self.enterContext(patch.object(health, 'PUBLISHED_CLI_LOCK_SHA256', sha(embedded)))
                cli_sha = health.PUBLISHED_CLI_SHA256
            cli_commands = [dict(argv=argv, exit_code=0, output='') for argv in
                            health.cli_commands(name, version, compiler, pins['package_toolchain'])]
            cli_commands[-1]['output'] = cli_artifacts(version, source)
            cli = dict(commands=cli_commands, version=version, package_sha256=cli_sha, core=core,
                       features={'tirith': ['default'], 'tirith-core': ['default']},
                       packaged_lock=retain(name + '-cli.packaged.Cargo.lock', embedded),
                       resolved_lock=retain(name + '-cli.Cargo.lock', consumer_lock(local, **core) + dependencies))
            lock = consumer_lock(DOWNSTREAM, version, source, checksum)
            details[name] = dict(commands=commands, features={'downstream': [], 'tirith-core': ['default']},
                                 core_version=version, core=core, cli=cli, api=api,
                                 package_sha256=package if packaged else None, resolved_lock=retain(name + '.Cargo.lock', lock))
        doc = self.stage_cargo_lane('msrv-' + compiler, details, directory=directory, arch=arch, run_id=run_id, **pins)
        return doc, details

    def repin_witness(self, doc, name, detail, i=0):
        row = next(r for r in doc['records'] if r['evidence_location'] == name + '.json')
        root = (self.root / self.receipts['artifacts'][i]['index']).parent
        row['evidence_digest'] = save(root / row['evidence_location'], detail)
        self.replace(i, doc)

    def test_msrv_consumer_requires_the_pinned_packager_and_complete_command_sequence(self):
        doc, details = self.stage_msrv()
        self.assertEqual(self.invoke()[0], 0)
        pins = self.inventory['artifacts'][0]['inputs']
        self.refuse_floor(doc, inputs={k: v for k, v in pins.items() if k != 'package_toolchain'})
        for name in ('published', 'packaged'):
            detail = details[name]
            commands = detail['commands']
            for wrong in (commands[1:], commands[:-1], commands + commands[-1:]):
                self.repin_witness(doc, name, dict(detail, commands=wrong))
                self.refused()
            changed = deepcopy(detail)
            for command in changed['commands']:
                if command['argv'][1] == '+1.89.0':
                    command['argv'][1] = '+1.83.0'
            self.repin_witness(doc, name, changed)
            self.refused()
            if name == 'packaged':
                for compiler in ('1.83.0', '1.89.0'):
                    changed = deepcopy(detail)
                    changed['commands'][0]['argv'][1] = '+' + compiler
                    self.repin_witness(doc, name, changed)
                    self.refused()
                    changed['cli']['commands'][0]['argv'][1] = '+' + compiler
                    self.repin_witness(doc, name, changed)
                    self.refuse_floor(doc, inputs=dict(pins, package_toolchain=compiler))
            path = self.root / 'msrv' / detail['resolved_lock']['path']
            valid = path.read_bytes()
            for invalid in (valid.replace(DOWNSTREAM, b''), valid.replace(b'["tirith-core"]', b'[]'),
                            valid.replace(detail['core']['checksum'].encode(), sha(b'other core').encode())):
                with self.subTest(consumer=name, lock=invalid):
                    lock = dict(detail['resolved_lock'], sha256=save(path, invalid))
                    self.repin_witness(doc, name, dict(detail, resolved_lock=lock))
                    self.refused()
            save(path, valid)
            self.repin_witness(doc, name, detail)
        self.assertEqual(self.invoke()[0], 0)

    def test_msrv_fresh_library_requires_its_own_complete_compiler_output(self):
        doc, details = self.stage_msrv()
        for name in ('published', 'packaged'):
            detail = details[name]
            check = detail['commands'][-1]
            core, root, end = check['output'].splitlines(keepends=True)
            mixed = core + 'warning: fixture diagnostic\n{"reason":"compiler-message"}\n' + root + end
            commands = [*detail['commands'][:-1], dict(check, output=mixed)]
            self.repin_witness(doc, name, dict(detail, commands=commands))
            self.assertEqual(self.invoke()[0], 0)
            other = details['packaged' if name == 'published' else 'published']
            unlocked = dict(reason='compiler-artifact', package_id=f'registry+{CHECK.HEALTH.CRATES_IO}#other@1.0.0',
                            target=dict(name='other', kind=['lib']), features=[])
            for label, output in (
                    ('no records', ''), ('wrong consumer', detail['cli']['commands'][-1]['output']),
                    ('wrong registry', other['commands'][-1]['output']), ('missing root', core + end),
                    ('missing core', root + end), ('missing finish', core + root), ('late root', core + end + root),
                    ('duplicate core', core + check['output']), ('duplicate end', check['output'] + end),
                    ('failed', core + root + end.replace('true', 'false')),
                    ('unlocked', json.dumps(unlocked) + '\n' + check['output']),
                    ('wrong kind', core + root.replace('"lib"', '"bin"') + end),
                    ('wrong source', core + root.replace('/lib.rs', '/main.rs') + end),
                    ('executable', core + json.dumps(dict(json.loads(root), executable='a-binary')) + '\n' + end),
                    ('diagnostic only', mixed.replace(core, '')),
                    ('wrong features', core.replace('"default"', '"test-network-seams"') + root + end),
                    ('duplicate field', core.replace('"features":', '"features": [], "features":') + root + end)):
                with self.subTest(case=name, change=label):
                    commands = [*detail['commands'][:-1], dict(check, output=output)]
                    self.repin_witness(doc, name, dict(detail, commands=commands))
                    self.refused()
            self.repin_witness(doc, name, dict(detail, features={'downstream': [], 'tirith-core': []}))
            self.refused()
            self.repin_witness(doc, name, detail)
            self.assertEqual(self.invoke()[0], 0)

    def test_msrv_api_requires_independent_source_selection_and_real_execution(self):
        doc, details = self.stage_msrv()
        self.assertEqual(self.invoke()[0], 0)
        for name in ('published', 'packaged'):
            detail = details[name]
            api = detail['api']
            self.repin_witness(doc, name, {key: value for key, value in detail.items() if key != 'api'})
            self.refused()
            resolve, run = api['commands']
            other = details['packaged' if name == 'published' else 'published']['api']
            clock, yaml = api_types(api['graph'])
            other_clock, other_yaml = api_types(other['graph'])
            for change, altered in (
                    ('same version, other core', dict(api, core=other['core'])),
                    ('other graph', dict(api, graph=other['graph'])),
                    ('other source', dict(api, source_sha256=sha(b'other caller'))),
                    ('wrong features', dict(api, features=other['features'])),
                    ('other runtime', dict(api, marker=other['marker'])),
                    ('missing execution', dict(api, commands=[resolve])),
                    ('library check', dict(api, commands=detail['commands'])),
                    ('other feature flags', dict(api, commands=[resolve, dict(run, argv=other['commands'][-1]['argv'])]))):
                with self.subTest(consumer=name, change=change):
                    self.repin_witness(doc, name, dict(detail, api=altered))
                    self.refused()
            output = run['output']
            for change, execution in (
                    ('boolean exit', dict(run, exit_code=False)), ('nonzero with marker', dict(run, exit_code=101)),
                    ('unlocked', dict(run, argv=[arg for arg in run['argv'] if arg != '--locked'])),
                    ('marker alone', dict(run, output=api['marker'] + '\n')),
                    ('no marker', dict(run, output=output.replace(api['marker'], ''))),
                    ('other graph output', dict(run, output=output.replace(api['marker'], other['marker']))),
                    ('wrong binary', dict(run, output=output.replace('debug/tirith-graph-consumer', 'debug/tirith'))),
                    ('wrong clock', dict(run, output=output.replace(f'#{clock}@', f'#{other_clock}@'))),
                    ('wrong YAML', dict(run, output=output.replace(f'#{yaml}@', f'#{other_yaml}@')))):
                with self.subTest(consumer=name, change=change):
                    altered = dict(api, commands=[resolve, execution])
                    self.repin_witness(doc, name, dict(detail, api=altered))
                    self.refused()
            self.repin_witness(doc, name, detail)

    def test_msrv_api_locks_require_reviewed_bytes_and_seeded_direct_edges(self):
        doc, details = self.stage_msrv()
        self.assertEqual(self.invoke()[0], 0)
        original = self.inventory['artifacts'][0]['inputs']
        for name in ('published', 'packaged'):
            detail = details[name]
            api = detail['api']
            path = self.root / 'msrv' / api['resolved_lock']['path']
            valid = path.read_bytes()
            clock, yaml = api_types(api['graph'])
            other_clock, other_yaml = api_types('proposed' if name == 'published' else 'published')
            for change, data in (
                    ('same graph, unreviewed bytes', valid + b'\n'),
                    ('no direct core', valid.replace(b'"tirith-core"]', b'"other"]', 1)),
                    ('wrong clock', valid.replace(f'"{clock}"'.encode(), f'"{other_clock}"'.encode(), 1)),
                    ('wrong YAML', valid.replace(f'"{yaml}"'.encode(), f'"{other_yaml}"'.encode(), 1)),
                    ('unseeded package', valid.replace(b'3.24.0', b'3.25.0')),
                    ('same version, other archive', valid.replace(api['core']['checksum'].encode(), sha(b'other').encode()))):
                with self.subTest(consumer=name, change=change):
                    lock = dict(api['resolved_lock'], sha256=save(path, data))
                    self.repin_witness(doc, name, dict(detail, api=dict(api, resolved_lock=lock)))
                    pins = original.copy()
                    # Even a consistent resolution pin cannot override the reviewed archive or its seed.
                    if change != 'same graph, unreviewed bytes':
                        pins[name + '_api_lock_sha256'] = lock['sha256']
                    self.inventory['artifacts'][0]['inputs'] = self.receipts['artifacts'][0]['inputs'] = pins
                    self.refused()
            save(path, valid)
            self.repin_witness(doc, name, detail)
            self.inventory['artifacts'][0]['inputs'] = self.receipts['artifacts'][0]['inputs'] = original
        self.assertEqual(self.invoke()[0], 0)

    def test_msrv_api_proposal_needs_reviewed_jiff_graph_not_just_rust_189(self):
        doc, details = self.stage_msrv('1.89.0', graph='proposed')
        self.assertEqual(self.invoke()[0], 0)
        original = self.inventory['artifacts'][0]['inputs']
        for key, value in (('api_graph', 'supported'), ('api_graph', 'published'),
                           ('packaged_api_source_sha256', original['published_api_source_sha256']),
                           ('published_api_source_sha256', sha(b'unreviewed public comparator')),
                           ('packaged_api_lock_sha256', original['published_api_lock_sha256'])):
            with self.subTest(key=key, value=value):
                pins = {**original, key: value}
                self.inventory['artifacts'][0]['inputs'] = self.receipts['artifacts'][0]['inputs'] = pins
                self.refused()
        self.inventory['artifacts'][0]['inputs'] = self.receipts['artifacts'][0]['inputs'] = original
        detail = details['packaged']
        api = detail['api']
        resolve, run = api['commands']
        for before, after in (('#jiff@', '#chrono@'), ('#yaml_serde@', '#serde_yaml@')):
            altered = dict(api, commands=[resolve, dict(run, output=run['output'].replace(before, after))])
            self.repin_witness(doc, 'packaged', dict(detail, api=altered))
            self.refused()
        self.repin_witness(doc, 'packaged', detail)
        # A consistent receipt and reviewed lock digest for the supported graph
        # still cannot identify a Jiff package on the same compiler and version.
        digest = save(self.root / 'msrv/workspace.Cargo.lock', workspace_lock('supported'))
        self.inventory['lock_sha256'] = self.receipts['lock_sha256'] = digest
        doc['locks']['Cargo.lock']['sha256'] = digest
        self.repin_witness(doc, 'lock-integrity', doc['locks'])
        self.refused()

    def test_msrv_workflow_replays_both_programs_against_separate_inputs(self):
        doc, details = self.stage_msrv()
        pins = self.inventory['artifacts'][0]['inputs']
        root = self.root / 'msrv'
        archives = self.work / 'reference'
        checkout = self.work / 'subject'
        self.enterContext(patch.object(CHECK.HEALTH, 'ROOT', checkout))
        save(checkout / 'Cargo.toml', b'[workspace.package]\nversion = "0.5.0"\n')
        save(checkout / 'Cargo.lock', workspace_lock('proposed'))
        save(archives / 'tirith-core-0.5.0.crate', b'release core archive')
        save(archives / 'tirith-0.5.0.crate', (root / 'packaged-cli.crate').read_bytes())
        options = dict(evidence=root, archives=archives, toolchain='1.89.0', packager='1.97.0',
                       api_graph='proposed', published_api_source_sha256=pins['published_api_source_sha256'],
                       packaged_api_source_sha256=pins['packaged_api_source_sha256'])

        def replay(**changes):
            argv = [word for k, v in dict(options, **changes).items() for word in ('--' + k.replace('_', '-'), str(v))]
            errors = io.StringIO()
            with redirect_stderr(errors):
                code = CHECK.observe_msrv(argv)
            self.assertNotIn(str(self.work), errors.getvalue())
            return code

        self.assertEqual(replay(), 0)
        self.assertEqual(replay(api_graph='supported'), 1)
        self.assertEqual(replay(toolchain='1.83.0'), 1)
        self.assertEqual(replay(packager='1.89.0'), 1)
        self.assertEqual(replay(published_api_source_sha256=sha(b'stale comparator')), 1)
        self.assertEqual(replay(packaged_api_source_sha256=sha(b'stale caller')), 1)
        self.replace(0, dict(doc, historical=CHECK.HEALTH.HISTORICAL))
        self.assertEqual(replay(), 1)
        self.replace(0, doc)
        for name in ('published', 'packaged'):
            detail = details[name]
            for probe in ('library', 'cli', 'api'):
                with self.subTest(consumer=name, probe=probe):
                    changed = deepcopy(detail)
                    commands = (changed if probe == 'library' else changed[probe])['commands']
                    commands[-1]['argv'][1] = '+1.83.0'
                    self.repin_witness(doc, name, changed)
                    self.refused()
                    self.assertEqual(replay(), 1)
            self.repin_witness(doc, name, {key: value for key, value in detail.items() if key != 'api'})
            self.assertEqual(replay(), 1)
            self.repin_witness(doc, name, detail)
        self.assertEqual(replay(), 0)
        save(archives / 'tirith-core-0.5.0.crate', b'another 0.5.0 package')
        self.assertEqual(replay(), 1)

    def test_msrv_cli_requires_its_own_commands_and_compiler_artifacts(self):
        doc, details = self.stage_msrv()
        self.assertEqual(self.invoke()[0], 0)
        for name in ('published', 'packaged'):
            detail = details[name]
            cli = detail['cli']
            self.repin_witness(doc, name, {key: value for key, value in detail.items() if key != 'cli'})
            self.refused()
            prepare, *resolve, check = cli['commands']
            wrong_tool = dict(prepare, argv=['cargo', '+1.82.0', *prepare['argv'][2:]])
            historical = dict(check, argv=['cargo', '+1.83.0', *check['argv'][2:]])
            not_bins = dict(check, argv=[arg for arg in check['argv'] if arg != '--bins'])
            for change, commands in (
                    ('no prepare', [*resolve, check]), ('no resolve', [prepare, check]), ('no check', [prepare, *resolve]),
                    ('other toolchain', [wrong_tool, *resolve, check]), ('wrong targets', [prepare, *resolve, not_bins]),
                    ('historical compiler', [prepare, *resolve, historical]),
                    ('boolean exit', [prepare, dict(resolve[0], exit_code=False), *resolve[1:], check]),
                    # The published CLI also pins its library after resolving.
                    *([('no library pin', [prepare, resolve[0], check])] if name == 'published' else []),
                    ('failed check', [prepare, *resolve, dict(check, exit_code=101)]),
                    ('success alone', [prepare, *resolve, dict(check, output='{"reason":"build-finished","success":true}')]),
                    ('missing binary', [prepare, *resolve, dict(check, output=check['output'].partition('\n')[2])]),
                    ('failed build', [prepare, *resolve, dict(check, output=check['output'] +
                                                            '{"reason":"build-finished","success":false}\n')])):
                with self.subTest(consumer=name, change=change):
                    self.repin_witness(doc, name, dict(detail, cli=dict(cli, commands=commands)))
                    self.refused()
            self.repin_witness(doc, name, detail)

    def test_msrv_cli_rejects_rehashed_stale_embedded_and_resolved_locks(self):
        doc, details = self.stage_msrv()
        root = self.root / 'msrv'
        self.assertEqual(self.invoke()[0], 0)
        for name in ('published', 'packaged'):
            detail = details[name]
            cli = detail['cli']
            for field in ('packaged_lock', 'resolved_lock'):
                with self.subTest(consumer=name, field=field):
                    path = root / cli[field]['path']
                    original = path.read_bytes()
                    # A semantically identical retained lock still must match the exact embedded bytes.
                    altered = original + b'\n' if field == 'packaged_lock' else original.replace(b'["tirith-core"]', b'[]')
                    lock = dict(cli[field], sha256=save(path, altered))
                    self.repin_witness(doc, name, dict(detail, cli={**cli, field: lock}))
                    self.refused()
                    save(path, original)
            self.repin_witness(doc, name, detail)

        # Even a newly pinned archive cannot bind its embedded lock to the old public core.
        cli = details['packaged']['cli']
        path = root / cli['packaged_lock']['path']
        stale = path.read_bytes().replace(STAGED_CORE.encode(), CHECK.HEALTH.PUBLISHED_CORE_SHA256.encode())
        cli['packaged_lock']['sha256'] = save(path, stale)
        cli['package_sha256'] = save(root / 'packaged-cli.crate', cli_archive(cli['version'], stale))
        for index in (self.inventory, self.receipts):
            index['artifacts'][0]['inputs']['cli_package_sha256'] = cli['package_sha256']
        self.repin_witness(doc, 'packaged', details['packaged'])
        self.refused()

    def test_msrv_standalone_requires_independent_core_and_cli_archive_pins(self):
        doc, details = self.stage_msrv()
        self.assertEqual(self.invoke()[0], 0)
        original = self.inventory['artifacts'][0]['inputs']
        for field in ('package_sha256', 'cli_package_sha256', 'published_api_source_sha256', 'packaged_api_source_sha256',
                      'published_api_lock_sha256', 'packaged_api_lock_sha256', 'api_graph'):
            for value in (None, '0' * 64, sha(b'other archive')):
                with self.subTest(field=field, value=value):
                    pins = original.copy()
                    if value is None:
                        del pins[field]
                    else:
                        pins[field] = value
                    self.inventory['artifacts'][0]['inputs'] = self.receipts['artifacts'][0]['inputs'] = pins
                    self.refused()
        self.inventory['artifacts'][0]['inputs'] = self.receipts['artifacts'][0]['inputs'] = original
        root = self.root / 'msrv'
        cli = details['packaged']['cli']
        embedded = (root / cli['packaged_lock']['path']).read_bytes()
        other = save(root / 'packaged-cli.crate', cli_archive(cli['version'], embedded, mtime=1))
        self.refused()
        cli['package_sha256'] = other
        self.repin_witness(doc, 'packaged', details['packaged'])
        self.refused()

    def test_msrv_archive_pins_agree_across_consumer_and_release_lanes(self):
        # Use distinct native hosts and runs, not a duplicate lane or an unapproved compiler.
        other = dict(directory='other-msrv', arch='aarch64', run_id='45')
        for stage, options in ((self.stage_msrv, dict(other, archive_mtime=1)),
                               (self.stage_msrv, dict(other, supported_source=sha(b'other reviewed caller'))),
                               (self.stage_msrv, dict(other, package=sha(b'other staged core'))),
                               (self.stage_release, dict(package=sha(b'other release core')))):
            with self.subTest(lane=stage.__name__, options=options):
                # Each lane has consistent records, external pins, receipt and archive in isolation.
                stage(**options)
                self.assertEqual(self.invoke()[0], 0)
                self.stage_msrv()
                self.refused()
                self.inventory['artifacts'].clear()
                self.receipts['artifacts'].clear()
        self.stage_msrv()
        self.stage_msrv(**other)
        self.stage_release()
        code, report = self.invoke()
        self.assertEqual((code, report.get('checks')), (0, 13), report)

    def stage_policy(self, deny, audit, today):
        root = self.root / 'policy'
        pins = dict(workflow_sha256='f' * 64, fuzz_lock_sha256=sha(b'fuzz fixture'),
                    deny_sha256=sha(deny.encode()), audit_sha256=sha(audit.encode()))
        doc = dict(schema_version=1, harness_sha256=HARNESS, workflow_sha256=pins['workflow_sha256'],
                   python='3.12.3', policy_sha256=dict(deny=pins['deny_sha256'], audit=pins['audit_sha256']),
                   records=[], locks={})
        for name, path, data in [('Cargo.lock', 'workspace.Cargo.lock', b'workspace fixture'),
                                 ('fuzz/Cargo.lock', 'fuzz.Cargo.lock', b'fuzz fixture')]:
            doc['locks'][name] = dict(path=path, sha256=save(root / path, data))
        for name, status, reason, evidence in CHECK.HEALTH.policy_checks(deny, audit, today):
            location = name + '.json'
            doc['records'].append(dict(case('29', 'policy/' + name, 'policy', location), source_sha=SOURCE,
                                       platform='Linux-x86_64', run_id='31', run_attempt='2', status=status,
                                       reason=reason, evidence_digest=save(root / location, evidence)))
        save(root / 'index.json', doc)
        self.add('policy/index.json', 'dependency/policy', [case('29', 'policy/parity', 'policy', 'parity.json'),
                 case('29', 'policy/reviews', 'policy', 'reviews.json')], pins,
                 platform='Linux-x86_64', toolchain='Python 3.12.3')
        return root, doc

    def test_dependency_policy_checks_require_both_lock_graphs(self):
        policy = '[advisories]\nignore = []\n'
        root, _ = self.stage_policy(policy, policy, date(2026, 1, 1))
        self.assertEqual(self.invoke()[0], 0)
        (root / 'fuzz.Cargo.lock').write_bytes(b'other graph')
        self.refused()

    def test_retained_repository_policy_requires_a_recorded_utc_day(self):
        repo = CHECK.NATIVE.ROOT
        root, doc = self.stage_policy((repo / 'deny.toml').read_text(), (repo / '.cargo/audit.toml').read_text(),
                                      date(2026, 12, 26))
        code, report = self.invoke()
        self.assertEqual((code, report.get('checks')), (0, 2), report)
        path = root / 'reviews.json'
        detail = json.loads(path.read_bytes())
        del detail['as_of_utc']
        doc['records'][1]['evidence_digest'] = save(path, detail)
        self.replace(0, doc)
        self.refused()

    def test_rehashed_policy_needs_one_current_dated_review_per_advisory(self):
        advisory = 'RUSTSEC-2025-9001'
        audit = f'[advisories]\nignore = ["{advisory}"]\n'
        deny = audit + f'# {advisory} review-by: 2026-01-01; reason: Only the test reader uses this format.\n'
        root, doc = self.stage_policy(deny, audit, date(2026, 1, 1))
        self.assertEqual(self.invoke()[0], 0)  # The deadline itself is covered.
        parity = json.loads((root / 'parity.json').read_bytes())
        detail = json.loads((root / 'reviews.json').read_bytes())
        note = detail['reviews'][advisory]
        malformed = advisory.lower()
        cases = [
            ('duplicate', dict(ids=[advisory, advisory]), detail),
            ('malformed', dict(ids=[malformed]), dict(detail, reviews={malformed: note})),
            ('absent', parity, dict(missing=[], errors=[])),
            ('missing', parity, dict(detail, reviews={})),
            ('obsolete', parity, dict(detail, reviews={advisory: note, 'RUSTSEC-2025-9002': note})),
            ('substitution', parity, dict(detail, reviews={'RUSTSEC-2025-9002': note})),
            ('compact observation', parity, dict(detail, as_of_utc='20260101')),
            ('impossible observation', parity, dict(detail, as_of_utc='2025-02-29')),
        ]
        for change in (dict(review_by='2025-12-31'), dict(review_by='20260101'), dict(review_by='2026-02-29'),
                       dict(reason='   '), dict(reason=None)):
            cases.append((change, parity, dict(detail, reviews={advisory: dict(note, **change)})))
        for change, ids, reviews in cases:
            with self.subTest(change=change):
                doc['records'][0]['evidence_digest'] = save(root / 'parity.json', ids)
                doc['records'][1]['evidence_digest'] = save(root / 'reviews.json', reviews)
                self.replace(0, doc)
                self.assertEqual(self.refused(), 'failed')

    def test_missing_dated_review_preserves_incomplete_producer_status(self):
        policy = '[advisories]\nignore = ["RUSTSEC-2025-9001"]\n'
        self.stage_policy(policy, policy, date(2026, 1, 1))
        self.assertEqual(self.refused(), 'incomplete')


if __name__ == '__main__':
    unittest.main()
