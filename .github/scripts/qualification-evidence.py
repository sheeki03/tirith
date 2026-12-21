#!/usr/bin/env python3
"""Admit native inputs, retain original reports, then gate their upload receipts."""

import hashlib
import http.client
import importlib.util
import json
import os
from pathlib import Path, PurePosixPath, PureWindowsPath
import re
import stat
import sys
from urllib.request import urlopen

ROOT = Path(__file__).resolve().parents[2]
UNIX = 'tirith-service-coordination'
WINDOWS = 'tirith-windows-tests'
TARGETS = 'tirith-powershell-targets'
HOOK = 'tirith-powershell-native'
MAX_REPORT = 64 * 1024 * 1024
BAD_DATA = (OSError, ValueError, KeyError, TypeError, AttributeError, RecursionError)
REPORT_STATES = ('valid', 'missing', 'invalid', 'failed', 'unsupported')
COORDINATION_TEST = 'cli::control::lifecycle::native_fixture::pending_job_quiesce_and_identity_native_fixture'
# Get-CiTestNames in windows-test-common.ps1 requires these even as the
# dashboard suite grows. Replay must not substitute other passing tests.
DASHBOARD_TESTS = frozenset((
    'activity_starts_with_newest_checks_and_pages_older_without_shifting_on_append',
    'real_service_reuses_identity_and_rejects_unauthorized_mutations',
    'browser_profile_plan_is_read_only_until_apply_and_retries_keep_identity',
    'no_change_request_remains_immutable_after_policy_drift',
    'trickled_body_hits_overall_deadline_without_saving_a_plan',
    'explicit_project_review_is_inert_and_revalidates_retained_files',
    'threatdb_refresh_is_a_guarded_write_and_lifecycle_writes_are_gone',
    'browser_npm_inspection_and_comparison_are_project_scoped_and_inert',
    'real_service_reports_writer_failure_even_when_no_history_record_was_saved',
))

# The Windows job here is redirected-only. An interactive-only run, even if
# successful, cannot replace the full POSIX qualification in this job.
REDIRECTED_HOOK_CASES = {'noninteractive', 'command', 'file', 'encoded', 'noexit-redirected', 'payload-noexit'}
PTY_HOOK_CASES = {
    'allowed-once', 'hook-load-recorded-current', 'blocked-never',
    'missing-checker-no-execution', 'checker-recovery', 'unexpected-exit-existing-enter-fallback',
    'unexpected-exit-paste-not-inserted', 'missing-checker-paste-not-inserted',
    'paste-inserts-before-enter-executes-once', 'multiline-paste-retains-exact-text',
    'missing-temporary-storage-no-execution', 'temporary-storage-recovery',
    'editor-allowed-once', 'editor-wrapped-input', 'editor-blocked-never', 'editor-edit-after-block',
    'editor-cancel-after-block', 'editor-wide-input', 'editor-combining-input', 'editor-multiline-paste',
    'editor-selection', 'editor-before-display', 'editor-refused-paste', 'editor-edit-after-display',
    'editor-selected-refusal', 'editor-cancel-edit', 'editor-paste-before-enter', 'editor-paste-enter-once',
}
POSIX_HOOK_CASES = REDIRECTED_HOOK_CASES | PTY_HOOK_CASES | {
    'terminal-noninteractive', 'terminal-command', 'terminal-file-payload-noexit', 'terminal-encoded',
    'terminal-noexit-noninteractive',
}
METADATA_FAULTS = ('unreadable-approval', 'duplicate-approval', 'missing-ack', 'conflicting-ack')


def script(name):
    spec = importlib.util.spec_from_file_location(name, ROOT / 'scripts' / (name + '.py'))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


resolver = script('certify-powershell-target')


def qualification_id(identity):
    return '-'.join(identity[key] for key in ('platform', 'source_sha', 'run_id', 'run_attempt'))


def inventory(platform):
    """Upload group -> required producer -> primary report and supporting witnesses."""
    require(platform in ('Linux', 'macOS', 'Windows'))
    groups = {}
    if platform == 'Linux':
        groups['shell'] = {'trace': ('tirith-shell-trace.json',),
                           'private_env': ('tirith-shell-private-environment.json',),
                           'receipts': ('tirith-shell-receipt-ack.json',)}
    if platform == 'Windows':
        groups['windows'] = {'windows_workspace': tuple(f'{WINDOWS}/{name}.json' for name in (
            'summary', 'inventory', 'compiler-tools', 'dashboard-standard/result',
            'wrong-hash/result', 'lifetime-probe/lifetime-child'))}
        variants = ('powershell', 'pwsh')
    else:
        groups['unix'] = {'unix_inventory': (f'{UNIX}/cargo.jsonl',),
                          'coordination': (f'{UNIX}/native/result.json', f'{UNIX}/selected-test.json')}
        variants = ('default-xdg', 'private-xdg')
    targets = (f'{TARGETS}/report.json', *(f'{TARGETS}/{name}/native.json' for name in variants))
    if platform == 'Windows':
        # The Windows controller writes stdout separately; Unix embeds it in each case.
        targets += tuple(f'{TARGETS}/{name}/test.stdout.log' for name in variants)
    groups['targets'] = {'targets': targets}
    groups['hook'] = {'hook': (f'{HOOK}/report.json',)}
    return groups


class InvalidEvidence(ValueError):
    """Only fixed validator diagnostics may reach the offline reviewer's output."""


def require(condition, reason='invalid native evidence'):
    if not condition:
        raise InvalidEvidence(reason)


def regular(root, relative, limit=MAX_REPORT):
    relative = Path(relative)
    require(relative.parts and not relative.anchor and '..' not in relative.parts)
    path = root
    for part in relative.parts:
        path /= part
        info = path.lstat()
        require(not stat.S_ISLNK(info.st_mode) and not getattr(info, 'st_reparse_tag', 0))
    require(stat.S_ISREG(info.st_mode) and info.st_size <= limit)
    return path


def outcome(steps, name):
    value = steps.get(name, {}).get('outcome')
    return value if value in ('success', 'failure', 'skipped', 'cancelled') else 'not_started'


def executable_sha(source, path, pin=None):
    require(path.is_relative_to(source / 'target/debug'))
    path = regular(source, path.relative_to(source), 512 * 1024 * 1024)
    require(path.stat().st_size and os.access(path, os.X_OK))
    with path.open('rb') as stream:
        digest = hashlib.file_digest(stream, 'sha256').hexdigest()
    if pin is not None:
        require(Path(pin['path']) == path and pin['sha256'] == digest and pin['size'] == path.stat().st_size)
    return digest


def windows_test_image(build):
    test, = (row['executable'] for row in build['artifacts']
             if row['package_name'] == row['target'] == 'tirith' and row['kind'] == ['bin'])
    return test


def inputs(root, source, platform, steps):
    """Issue each output only for a usable image from this attempt's build."""
    pins = {}
    windows = platform == 'Windows'
    if windows:
        try:
            require(outcome(steps, 'windows_workspace') in ('success', 'failure'))
            data = regular(root, f'{WINDOWS}/inventory.json').read_bytes()
            build = resolver.document(data)
            pins['inventory_sha'] = hashlib.sha256(data).hexdigest()
        except BAD_DATA:
            return pins  # Both Windows images depend on the same inventory.
    try:
        if windows:
            selected = windows_test_image(build)
            require(isinstance(build['runtime_paths'], list) and build['runtime_paths']
                    and all(Path(p).is_absolute() and Path(p).is_dir() for p in build['runtime_paths']))
            test = resolver.cli_test_path(source, selected['path'], windows=True)
            pins['test_sha'] = executable_sha(source, test, selected)
        else:
            require(outcome(steps, 'unix_inventory') == 'success')
            data = regular(root, f'{UNIX}/cargo.jsonl').read_bytes()
            build = resolver.select_artifact(data.decode('utf-8'), source)
            pins['test_sha'] = executable_sha(source, Path(build['executable']))
            pins['inventory_sha'] = hashlib.sha256(data).hexdigest()
    except BAD_DATA:
        pass  # The companion CLI has its own admission check below.
    try:
        if windows:
            require(isinstance(build['cli'], dict))
            pins['cli_sha'] = executable_sha(source, source / 'target/debug/tirith.exe', build['cli'])
        elif outcome(steps, 'unix_cli') == 'success':
            pins['cli_sha'] = executable_sha(source, source / 'target/debug/tirith')
    except BAD_DATA:
        pass
    return pins


def positive(value):
    return type(value) is int and value > 0


def records(rows):
    return type(rows) is list and bool(rows) and all(type(row) is dict for row in rows)


def completed_process(row):
    return (positive(row['pid']) and type(row['exit']) is int and row['failure'] is None
            and all(row['cleanup'][key] is True for key in
                    ('leader_reaped', 'group_signaled_or_absent', 'group_members_exited', 'output_eof')))


def owned_test(row, test):
    process = row['owned_process']
    require(completed_process(process) and process['exit'] == 0 and row['cleanup_errors'] == [])
    resolver.validate_test_run(process['stdout'], test)
    return process['pid']


def append_document(documents, case, name, data):
    # A Windows resolver invocation has a separate libtest transcript, not
    # another JSON report. Use the same decoder before and after retention.
    if case == 'targets' and name.endswith('/test.stdout.log'):
        resolver.validate_test_run(data.decode('utf-8'), resolver.TEST)
    else:
        documents.append(resolver.document(data))


def retained_target_root(documents, identity, root_sha256):
    # Bind the producer's original absolute location without opening a path
    # from a report or assuming the reviewer is running on the producer's OS.
    report, _, private = documents
    windows = identity['platform'] == 'Windows'
    if windows:
        location = PureWindowsPath(report['cases'][0]['native_report']['path'])
    else:
        location = PurePosixPath(private['xdg_config'])
    root = location.parents[2]
    require(root.is_absolute() and '..' not in root.parts and str(root).isprintable()
            and root.name == qualification_id(identity)
            and hashlib.sha256(str(root).encode()).hexdigest() == root_sha256)
    if windows:
        require(PureWindowsPath(report['inventory']['path']) == root / WINDOWS / 'inventory.json')
        for row in report['cases']:
            require(PureWindowsPath(row['native_report']['path']) == root / TARGETS / row['shell'] / 'native.json')
    return root


def validate_hook(report, platform, cli_sha):
    windows = platform == 'Windows'
    scope = 'noninteractive-only' if windows else 'noninteractive-and-posix-terminal'
    require(type(report['schema_version']) is int and report['schema_version'] == 1
            and report['passed'] is True and report['scope'] == scope and report['binary_sha256'] == cli_sha
            and report['platform'].startswith(platform + '-') and 'failure' not in report and records(report['results']))
    events = {row['case']: row for row in report['results']}
    require(len(events) == len(report['results']) and all(row['passed'] is True for row in events.values())
            and events.keys() == (REDIRECTED_HOOK_CASES if windows else POSIX_HOOK_CASES))
    for name, row in events.items():
        redirected = name in REDIRECTED_HOOK_CASES
        if redirected or name.startswith('terminal-'):
            state = row['state']
            require(state['input_redirected'] is redirected and state['output_redirected'] is redirected
                    and state['loaded'] is False and state['status'] == 'off'
                    and state['integration'] is None and state['session'] is None
                    and state['before'] == state['after'] and state['paste_before'] == state['paste_after'])
    if windows:
        require(not {'editor_pid', 'editor_console', 'editor_final_effects', 'interactions', 'metadata_faults'} & report.keys())
        return

    validate_terminal(report, events, script('certify-powershell-hook'))


def validate_terminal(report, events, hook):
    """Shared POSIX observations, after each workflow has checked its own case set."""
    freshness = events['hook-load-recorded-current']['hook_freshness']
    hook.require(freshness['this_shell'] == 'current' and freshness['evidence'] == 'registered_hook_presence'
                 and freshness['shell'] == 'pwsh' and freshness['blocking_proof'] is False, 'wrong hook registration')
    missing = events['missing-checker-no-execution']['state']
    hook.require(missing['status'] == 'degraded' and type(missing['last_exit']) is int and missing['last_exit'] == 0,
                 'wrong missing checker state')
    for name, status, text in (
            ('blocked-never', 'blocks', ''),
            ('unexpected-exit-paste-not-inserted', 'degraded', ''),
            ('missing-checker-paste-not-inserted', 'degraded', ''),
            ('paste-inserts-before-enter-executes-once', 'blocks', 'Add-Content paste-allowed.txt ran'),
            ('multiline-paste-retains-exact-text', 'blocks', 'Add-Content multiline.txt first\nAdd-Content multiline.txt second')):
        state = events[name]['state']
        hook.require(state['status'] == status, 'wrong PTY state')
        hook.check_buffer(name, state, text, len(text), -1, 0)
    hook.validate_console(report['editor_console'], report['editor_pid'])
    editor = [dict(row, case=name.removeprefix('editor-')) for name, row in events.items() if name.startswith('editor-')]
    hook.validate_editor(editor, report['editor_final_effects'])
    hook.validate_interactions(report.get('interactions'))
    faults = report.get('metadata_faults')
    hook.require(records(faults) and len(faults) == len(METADATA_FAULTS), 'missing PTY metadata controls')
    for row, name in zip(faults, METADATA_FAULTS, strict=True):
        hook.require(row['case'] == name and row['status'] == 'degraded'
                     and type(row['effects']) is int and row['effects'] == 0, 'wrong PTY metadata result')


def windows_process(process, *, refusal=False):
    """Replay Save-CiProcessResult, including the leader result before cleanup."""
    code = process['exit_code']
    require(positive(process['process_id']) and type(code) is int and (code != 0) == refusal
            and type(process['leader_exit_code']) is int and process['leader_exit_code'] == code
            and all(process[key] is True for key in ('native_job', 'job_empty', 'leader_reaped', 'output_drained'))
            and all(process[key] is False for key in ('descendants_leaked', 'timed_out', 'output_overflow'))
            and process['error'] == process['cleanup_error'] == '', 'incomplete Windows process')
    return process['process_id']


def windows_workspace(documents, digests, pins):
    report, build, tools, dashboard, negative, lifetime = documents
    standard = report['standard_account']
    artifacts = build['artifacts']
    harnesses = report['harnesses']
    require(report['success'] is True and report['errors'] == [] and standard['success'] is True)
    require(len(harnesses) == len(artifacts) <= 512 and records(harnesses) and records(artifacts),
            'unexecuted Windows harness')
    require(digests[f'{WINDOWS}/inventory.json'] == pins['inventory_sha']
            and build['cli']['sha256'] == pins['cli_sha'] and pins['test_sha'])
    test = windows_test_image(build)
    require(test['sha256'] == pins['test_sha'], 'wrong Windows test binary')
    # The retained companion pin anchors the test to the same Windows checkout.
    cli = PureWindowsPath(build['cli']['path'])
    require(cli.is_absolute() and cli.parts[-3:] == ('target', 'debug', 'tirith.exe')
            and cli.as_posix() == build['cli']['path'].replace('\\', '/'), 'wrong Windows CLI location')
    resolver.cli_test_path(cli.parents[2], test['path'], windows=True)
    windows_process(report['build'])
    windows_process(report['doctests'])

    # Cargo order is not execution order: the standard-account dashboard runs last.
    required = {(row['package_name'], row['target'], row['executable']['sha256']): row for row in artifacts}
    dashboard_key = ('tirith', 'control_dashboard')
    require(len(required) == len(artifacts) and sum(key[:2] == dashboard_key for key in required) == 1,
            'duplicate Windows test binary or missing dashboard')
    for harness in harnesses:
        key = (harness['package'], harness['target'], harness['executable']['sha256'])
        artifact = required.pop(key, None)
        require(artifact is not None and harness['success'] is True and harness['executable'] == artifact['executable'],
                'wrong Windows harness')
        if key[:2] == dashboard_key:
            require(artifact['kind'] == ['test'] and harness['account'] == 'standard',
                    'missing standard-account dashboard witness')
        else:
            require(harness['account'] == 'ci', 'wrong Windows test account')
            windows_process(harness['process'])

    require(tools['profile'] == 'llvm-windows-msvc' and len(tools['tools']) == 3
            and {item['name'] for item in tools['tools']} == {'clang-cl', 'llvm-lib', 'lld-link'})
    windows_process(standard['elevated_negative'], refusal=True)
    # The logon controller emits StandardResult, not a redirected ProcessResult.
    # Its negative controls intentionally fail or time out, but must empty their Jobs.
    native = standard['native']
    require(all(standard[key]['JobEmpty'] is True for key in ('native', 'wrong_sid', 'wrong_hash', 'lifetime_probe'))
            and positive(native['ProcessId']) and type(native['ExitCode']) is int and native['ExitCode'] == 0
            and type(native['LeaderExitCode']) is int and native['LeaderExitCode'] == 0
            and native['TimedOut'] is False and native['DescendantsLeaked'] is False and native['Error'] == '',
            'incomplete Windows dashboard process')
    tests = dashboard['listed_tests']
    worker = standard['worker']
    require(type(tests) is list and len(DASHBOARD_TESTS) <= len(tests) <= 512
            and all(type(test) is str and re.fullmatch('[A-Za-z0-9_:]+', test) for test in tests)
            and len({test.lower() for test in tests}) == len(tests)
            and DASHBOARD_TESTS.issubset(tests) and worker == dashboard)
    for witness in (dashboard, worker):
        windows_process(witness['list_process'])
        windows_process(witness['test_process'])
        counts = witness['counts']
        require(witness['success'] is True and positive(counts['passed']) and counts['passed'] == len(tests)
                and all(type(counts[key]) is int and counts[key] == 0
                        for key in ('failed', 'filtered', 'ignored', 'measured')))
    require(negative['success'] is False and negative['error'] == 'Pinned input changed' and positive(lifetime['pid']))


def same_record(left, right):
    # Python equality alone allows a number to replace a boolean in a witness.
    return json.dumps(left, sort_keys=True, allow_nan=False) == json.dumps(right, sort_keys=True, allow_nan=False)


def coordination_image(root, claimed, inventory_sha):
    # Offline replay must never open a manifest or executable from the report.
    # Select the CLI test from the same bytes we hash, not from selected-test.json.
    manifest = PurePosixPath(claimed['manifest_path'])
    digest = hashlib.sha256()

    def messages(stream):
        for line in stream:
            digest.update(line)
            yield line.decode('utf-8')

    with regular(root, f'{UNIX}/cargo.jsonl').open('rb') as stream:
        artifact = resolver.select_manifest_artifact(messages(stream), manifest)
    require(digest.hexdigest() == inventory_sha and same_record(artifact, claimed), 'wrong CLI test selection')
    return artifact['executable']


def validate_coordination(report, selected, identity, pins, root):
    process, observed = report['owned_process'], report['coordination']
    pid = owned_test(report, COORDINATION_TEST)
    fixture = PurePosixPath(report['fixture_root'])
    require(fixture.is_absolute() and '..' not in fixture.parts and str(fixture) == report['fixture_root']
            and fixture.parts[-4:-1] == (qualification_id(identity), UNIX, 'native')
            and re.fullmatch('fixture-[a-zA-Z0-9_-]+', fixture.name), 'wrong coordination attempt')
    # The Rust fixture prints a leading newline after the libtest prefix.
    prefix = 'TIRITH_SERVICE_COORDINATION_RESULT '
    marker, = [line[len(prefix):] for line in process['stdout'].splitlines() if line.startswith(prefix)]
    require(same_record(resolver.document(marker), observed) and selected['source_revision'] == identity['source_sha']
            and report['scope'] == observed['scope'] == 'instrumented_native_worker_service_coordination'
            and all(type(row['schema_version']) is int and row['schema_version'] == 1 and row['passed'] is True
                    and all(row[key] is False for key in
                            ('signed_update_verified', 'binary_replacement_verified', 'final_byte_coverage'))
                    for row in (report, observed))
            and report['fixture_retained'] is False and positive(observed['test_process_pid'])
            and observed['test_process_pid'] == pid and process['name'] == 'service-coordination-fixture'
            and selected['sha256'] == report['test_binary_sha256'] == observed['binary_sha256'] == pins['test_sha'],
            'wrong coordination process or scope')
    require(observed['fresh_service_identity_required'] is True
            and observed['same_test_binary_for_both_service_instances'] is True
            and observed['old_service_id'] != observed['fresh_service_id']
            and all(re.fullmatch('[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}', observed[key])
                    for key in ('old_service_id', 'fresh_service_id')), 'wrong coordination service identity')
    binary = coordination_image(root, selected['cargo_artifact'], pins['inventory_sha'])
    require(process['argv'] == [binary, '--exact', COORDINATION_TEST, '--ignored', '--nocapture', '--test-threads=1'],
            'wrong coordination invocation')


def validate(case, documents, digests, identity, pins, root):
    """Verify the producer's success contract, not merely the presence of JSON."""
    if case == 'unix_inventory':
        require(next(iter(digests.values())) == pins['inventory_sha'] and pins['test_sha'])
        return 'valid'
    report, *witnesses = documents
    windows = identity['platform'] == 'Windows'
    if report.get('passed') is False or report.get('success') is False:
        return 'unsupported' if report.get('status') == 'unsupported' else 'failed'
    if case in ('targets', 'hook'):
        require(report.get('workflow_event_revision') == identity['source_sha'], 'wrong PowerShell source revision')
    if case in ('trace', 'private_env', 'receipts'):
        processes = report['processes' if case == 'receipts' else 'native_processes']
        require(records(processes) and all(map(completed_process, processes))
                and len({row['pid'] for row in processes}) == len(processes))
        # Receipt controls intentionally propagate both success and exit 7.
        exits = (0, 7) if case == 'receipts' else (0,)
        require(all(row['exit'] in exits for row in processes))
    if case == 'trace':
        require(type(report['failures']) is int and report['failures'] == 0 and len(processes) == len(report['cases']))
        require(records(report['cases']) and {'bash', 'zsh', 'fish'} == {row['family'] for row in report['cases']})
        require(all(row['passed'] is True and type(row['checks']) is dict and row['checks']
                    and all(value is True for value in row['checks'].values()) for row in report['cases']))
    elif case == 'private_env':
        events = report['observed_events']
        require(positive(report['cases']) and report['failures'] == [] and records(events)
                and len(processes) == len(events) >= report['cases']
                and all(type(row['name']) is str and row['name'].strip() and records(row['events'])
                        and all(type(event['role']) is str and event['role'].strip() for event in row['events'])
                        for row in events))
    elif case == 'receipts':
        require(report['passed'] is True and report['fixture_removed'] is True
                and positive(report['test_methods']) and positive(report['subcases_invoked'])
                and len(processes) >= report['subcases_invoked'] and report['test_failures'] == [])
    elif case == 'coordination':
        selected, = witnesses
        validate_coordination(report, selected, identity, pins, root)
    elif case == 'windows_workspace':
        windows_workspace(documents, digests, pins)
    elif case == 'targets':
        require(report['passed'] is True and report['status'] == 'native_targets_matched'
                and report['automatic_adapter_qualified'] is False
                and records(report['cases']) and len(report['cases']) == 2)
        inventory_sha = report['inventory']['sha256'] if windows else report['cargo_messages_sha256']
        binary_sha = report['test_binary']['sha256'] if windows else report['test_binary_sha256']
        require(inventory_sha == pins['inventory_sha'] and binary_sha == pins['test_sha'])
        names = (name for name in digests if name.endswith('/native.json'))
        pids = set()
        for row, native, name in zip(report['cases'], witnesses, names, strict=True):
            variant = Path(name).parent.name
            require(row['passed'] is True and row['shell' if windows else 'name'] == variant)
            if windows:
                digest = row['native_report']['sha256']
                shell_sha = row['executable']['sha256']
                pid = windows_process(row['process'])
                require(native['shell'] == variant and row['status'] == 'native_target_matched')
            else:
                digest = row['native_report_sha256']
                shell_sha = report['powershell_sha256']
                pid = owned_test(row, resolver.TEST)
                config = str(root / TARGETS / variant / 'config') if variant == 'private-xdg' else None
                require(native['shell'] == 'pwsh' and native['xdg_config'] == config)
            require(digest == digests[name] and positive(pid) and pid not in pids
                    and positive(native['test_binary']['pid']) and native['test_binary']['pid'] == pid
                    and native['poisoned_user_module_not_loaded'] is True)
            pids.add(pid)
            resolver.validate_report(native, binary_sha, shell_sha)
    elif case == 'hook':
        validate_hook(report, identity['platform'], pins['cli_sha'])
    else:
        raise ValueError('unknown native producer')
    return 'valid'


# Only named reports and diagnostic streams, never fixture homes, CLI copies,
# symlinks, executable inputs or arbitrary files left behind by a failed test.
LOGS = {'unix': (f'{UNIX}/build.stderr',),
        'windows': (f'{WINDOWS}/*.log', f'{WINDOWS}/dashboard-standard/*.log'),
        'targets': (f'{TARGETS}/*/test.stderr.log',),
        'hook': (f'{HOOK}/*/process.log', f'{HOOK}/*/terminal.log')}


def retain(root, destination, name):
    path = regular(root, name)
    require(path.stat().st_nlink == 1)
    target = destination / name
    target.parent.mkdir(parents=True, exist_ok=True)
    os.link(path, target)
    return target


def collect(root, destination, case, names, identity, steps):
    documents, digests, issues = [], {}, {}
    for name in names:
        try:
            path = retain(root, destination, name)
            if case == 'unix_inventory':
                with path.open('rb') as stream:
                    digests[name] = hashlib.file_digest(stream, 'sha256').hexdigest()
            else:
                data = path.read_bytes()
                digests[name] = hashlib.sha256(data).hexdigest()
                append_document(documents, case, name, data)
        except FileNotFoundError:
            issues[name] = 'missing'
        except BAD_DATA:
            issues[name] = 'invalid'
    if issues:
        report = next(iter(issues.values()))
    else:
        try:
            report = validate(case, documents, digests, identity, steps.get('inputs', {}).get('outputs', {}), root)
            if case == 'coordination' and report == 'valid':
                require(Path(documents[0]['fixture_root']).parent == root.resolve(strict=True) / UNIX / 'native',
                        'wrong local coordination directory')
        except BAD_DATA:
            report = 'invalid'
    producer = outcome(steps, case)
    status, reason = result(producer, report)
    mode = 'native'
    if case == 'hook':
        mode = 'noninteractive-only' if identity['platform'] == 'Windows' else 'noninteractive-and-posix-terminal'
    return {**identity, 'item_id': 'CI-02', 'case_id': case, 'mode': mode,
            'producer': producer, 'report': report, 'status': status, 'reason': reason,
            'evidence_digest': digests.get(names[0]), 'evidence_location': names[0] if names[0] in digests else None,
            'files': digests, 'issues': issues}


def report_index(root, group, rows):
    index = {'schema_version': 1, 'scope': 'local reports before upload', 'checks': rows}
    if group == 'targets':
        index['producer_root_sha256'] = hashlib.sha256(str(root).encode()).hexdigest()
    return index


def reports(root, identity, steps):
    results = {}
    (root / 'retain').mkdir()
    for group, checks in inventory(identity['platform']).items():
        destination = root / 'retain' / group
        destination.mkdir()
        rows = [collect(root, destination, case, names, identity, steps) for case, names in checks.items()]
        for pattern in LOGS.get(group, ()):
            for path in root.glob(pattern):
                try:
                    retain(root, destination, path.relative_to(root))
                except (OSError, ValueError):
                    continue  # Unsafe or oversized optional diagnostic, never a report.
        index = report_index(root, group, rows)
        (destination / 'index.json').write_text(json.dumps(index, indent=2) + '\n', encoding='utf-8')
        for row in rows:
            results[row['case_id']] = row['report']
    return results


def upload_status(steps, name, run_url, receipts):
    state = outcome(steps, name)
    if state != 'success':
        return state
    outputs = steps[name].get('outputs', {})
    if not isinstance(outputs, dict):
        return 'invalid_receipt'
    artifact = outputs.get('artifact-id')
    if not isinstance(artifact, str) or not re.fullmatch('[1-9][0-9]{0,18}', artifact):
        return 'missing_artifact'
    digest = outputs.get('artifact-digest')
    if (artifact in receipts or not isinstance(digest, str) or not re.fullmatch('[0-9a-f]{64}', digest)
            or not int(digest, 16) or outputs.get('artifact-url') != f'{run_url}/artifacts/{artifact}'):
        return 'invalid_receipt'
    receipts.add(artifact)
    return 'success'


def result(producer, report, upload='success'):
    if producer == 'failure':
        return 'failed', 'producer_failed'
    if producer == 'cancelled':
        return 'incomplete', 'producer_cancelled'
    if producer != 'success':
        return 'skipped', 'producer_skipped'
    if report != 'valid':
        status = {'missing': 'missing_evidence', 'unsupported': 'unsupported', 'failed': 'failed'}
        return status.get(report, 'inconclusive'), f'report_{report}'
    if upload != 'success':
        return 'missing_evidence', f'upload_{upload}'
    return 'passed', 'ok'


def actions_status(data):
    actions, = [item['status'] for item in resolver.document(data)['components'] if item['name'] == 'Actions']
    return {'major_outage': 'unavailable', 'partial_outage': 'partial outage',
            'degraded_performance': 'degraded', 'operational': 'operational'}.get(actions, 'unknown')


def service_status():
    # upload-artifact exposes no cause on failure. Report the provider's public
    # Actions status separately; never infer an outage or waive a failed upload.
    try:
        with urlopen('https://www.githubstatus.com/api/v2/components.json', timeout=3) as response:
            return actions_status(response.read(128 * 1024))
    except (OSError, ValueError, KeyError, TypeError, RecursionError, http.client.HTTPException):
        return 'unknown'


def summary(identity, steps, job_status, service=service_status, *, dispatch=False):
    platform = identity['platform']
    groups = inventory(platform)
    linux = platform == 'Linux'
    errors = []

    def check_steps(*names):
        for name in names:
            state = outcome(steps, name)
            if state != 'success':
                errors.append(f'{name}: {state}')

    # Keep the first problem in ci.yml execution order, not upload-group order.
    check_steps('checkout', 'evidence', 'node', 'openclaw', 'ipython', 'npm_launcher')
    if platform == 'Windows':
        check_steps('installer')
    if linux:
        check_steps('shells', 'offline_tools', 'trace', 'private_env', 'receipts')
    check_steps('toolchain', 'cache')
    if platform == 'Windows':
        check_steps('windows_runner', 'windows_workspace', 'inputs')
    else:
        check_steps('unix_workspace')
        if linux:
            check_steps('capsule_receipt')
        check_steps('unix_inventory', 'unix_cli', 'inputs', 'coordination')
    check_steps('targets', 'hook')
    if linux:
        check_steps('capsule', 'offline')

    batch = outcome(steps, 'reports')
    reports_out = steps.get('reports', {}).get('outputs', {})
    if not isinstance(reports_out, dict) or reports_out.get('qualification_id') != qualification_id(identity):
        reports_out = {}
    run_url = f'{identity["repository_url"]}/actions/runs/{identity["run_id"]}'
    rows, uploads, receipts = [], {}, set()
    for group, cases in groups.items():
        upload = upload_status(steps, 'keep_' + group, run_url, receipts)
        uploads[group] = upload
        if group == 'shell':
            # The Linux offline report has its own verifier and summary.
            uploads['offline'] = upload_status(steps, 'keep_offline', run_url, receipts)
        for case in cases:
            producer = outcome(steps, case)
            report = reports_out.get(case)
            if report not in REPORT_STATES:
                report = 'unchecked'
            status, reason = result(producer, report, upload)
            if report != 'valid' and (batch == 'success' or report != 'unchecked'):
                errors.append(f'{case}: report {report}')
            rows.append(f'| {case} | {producer} | {report} | {upload} | {status} | {reason} |')
    if batch != 'success':
        errors.append('reports: ' + batch)
    if linux:
        check_steps('offline_report')
        if dispatch:
            check_steps('adapters')
    errors.extend(f'keep_{name}: {state}' for name, state in uploads.items() if state != 'success')
    if linux:
        check_steps('offline_gate')
    if job_status != 'success':
        errors.append('job: ' + job_status)
    lines = [f'### Native qualification: {platform} (run {identity["run_id"]}, attempt {identity["run_attempt"]})',
             f'Source: `{identity["source_sha"]}` · Job before final gate: `{job_status}`', '']
    if errors:
        lines.extend([f'First problem: **{errors[0]}**', ''])
    if platform == 'Windows':
        lines.extend(['PowerShell hook scope: noninteractive only (no Console/ConPTY claim).', ''])
    if 'failure' in uploads.values():
        lines.extend([f'GitHub Actions service status: {service()} (not an attribution).', ''])
    lines.extend(['| Check | Producer | Report | Upload | Result | Reason |', '|---|---|---|---|---|---|', *rows])
    return not errors, '\n'.join(lines) + '\n'


def main(command):
    identity = {'source_sha': os.environ['GITHUB_SHA'], 'platform': os.environ['RUNNER_OS'],
                'repository_url': f'{os.environ["GITHUB_SERVER_URL"]}/{os.environ["GITHUB_REPOSITORY"]}',
                'run_id': os.environ['GITHUB_RUN_ID'], 'run_attempt': os.environ['GITHUB_RUN_ATTEMPT']}
    require(identity['platform'] in ('Linux', 'macOS', 'Windows') and re.fullmatch('[0-9a-f]{40}', identity['source_sha'])
            and int(identity['source_sha'], 16))
    require(all(re.fullmatch('[1-9][0-9]*', identity[key]) for key in ('run_id', 'run_attempt')))
    steps = resolver.document(os.environ['RUN_STEPS'])
    if command == 'summary':
        status = os.environ['RUN_STATUS']
        require(status in ('success', 'failure', 'cancelled'))
        passed, text = summary(identity, steps, status, dispatch=os.environ['GITHUB_EVENT_NAME'] == 'workflow_dispatch')
        with open(os.environ['GITHUB_STEP_SUMMARY'], 'a', encoding='utf-8') as stream:
            stream.write(text)
        if not passed:
            print(text)
        return passed
    root = Path(os.environ['NATIVE_ROOT'])
    require(root.name == qualification_id(identity))
    if command == 'inputs':
        outputs = inputs(root, ROOT, identity['platform'], steps)
        missing = [key for key in ('test_sha', 'cli_sha') if key not in outputs]
        if missing:
            print('No usable native input for: ' + ', '.join(missing))
        passed = not missing
    elif command == 'reports':
        outputs = reports(root, identity, steps)
        passed = all(state == 'valid' for state in outputs.values())
        outputs['qualification_id'] = qualification_id(identity)
    else:
        raise SystemExit('expected inputs, reports or summary')
    with open(os.environ['GITHUB_OUTPUT'], 'a', encoding='utf-8') as stream:
        for name, value in outputs.items():
            print(f'{name}={value}', file=stream)
    return passed


if __name__ == '__main__':
    sys.exit(0 if main(sys.argv[1]) else 1)
