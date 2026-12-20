#!/usr/bin/env python3
"""Admit the exact native console reports retained by one Actions matrix leg."""
import argparse
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import platform
import re

ROOT = Path(__file__).resolve().parents[2]
spec = importlib.util.spec_from_file_location('console', ROOT / 'scripts/certify-powershell-console.py')
console = importlib.util.module_from_spec(spec)
spec.loader.exec_module(console)
native, hook = console.native, console.hook
resolver = native.resolver
require = hook.require


def read(root, name):
    # Hash the bytes we parse, not a second open after validation. Include the
    # attempt directory itself in the no-symlink/no-reparse walk.
    path = native.regular(root.parent, Path(root.name) / name)
    info = path.stat()
    require(info.st_nlink == 1 and info.st_size, 'aliased or empty evidence')
    with path.open('rb') as stream:
        data = stream.read(info.st_size + 1)
    require(len(data) == info.st_size, 'evidence changed while reading')
    return data, hashlib.sha256(data).hexdigest()


def validate_header(report, scope, host, pins, harness):
    require(type(report['schema_version']) is int and report['schema_version'] == 1
            and report['scope'] == scope and report['passed'] is True and report['platform'] == host
            and not {'error', 'failure', 'failure_trace', 'editor_reference'} & report.keys()
            and ('status' in report) == (scope == 'windows-conpty-psreadline')
            and all(report.get(key) == value for key, value in pins.items())
            and report['harness_sha256'] == harness, 'wrong console scope, host or inputs')


def validate_windows(report, redirected, version):
    require(report['status'] == 'passed'
            and report['clipboard'] == 'private-text-fixture' and report['console']['version'] == version,
            'wrong ConPTY run')
    console.validate_evidence(report)
    native.validate_hook(redirected, 'Windows', report['binary_sha256'])
    require([row['case'] for row in redirected['results']] == [
        'noninteractive', 'command', 'file', 'encoded', 'noexit-redirected', 'payload-noexit'],
        'wrong redirected invocation sequence')
    for row in redirected['results']:
        state = row['state']
        require(state['version'] == version and type(state['user_interactive']) is bool
                and all(isinstance(state[key], str) and state[key] for key in ('before', 'paste_before')),
                'missing native redirected state')


def validate_pty(report, version):
    # This driver deliberately omits the inactive cases. Do not synthesize
    # rows or relabel it as the full POSIX run accepted by validate_hook.
    rows = report['results']
    require(native.records(rows) and all(row['passed'] is True for row in rows), 'failed PTY case')
    events = {row['case']: row for row in rows}
    require(len(events) == len(rows) and events.keys() == native.PTY_HOOK_CASES, 'wrong PTY cases')
    require(report['editor_console']['version'] == version, 'wrong PowerShell version')
    for name, row in zip(hook.CASES, rows[-len(hook.CASES):], strict=True):
        require(row['case'] == 'editor-' + name, 'misplaced PTY editor observation')
    native.validate_terminal(report, events, hook)


def validate_runtime(report, shell, home):
    copy, staging = report['runtime_copy'], report['runtime_staging']
    staged = Path(staging['staged'])
    identity = staging['root_identity']
    require(copy['source'] == str(shell.parent) and copy['staged'] == str(staged)
            and staged.parent == home.resolve(strict=True) and staged.name.startswith('.tirith-pwsh-runtime-')
            and report['powershell_path'] == str(staged / shell.name)
            and identity == copy['root_identity'] and identity['mode'] == 0o700 and identity['uid'] == os.getuid()
            and copy['installed_runtime_modified'] is False and copy['source_omissions'] == []
            and copy['cleanup_confirmed'] is True and staging['cleanup_confirmed'] is True
            and resolver.path_is_absent(staged), 'wrong or uncleared private PowerShell runtime')
    inventory = resolver.runtime_inventory(shell.parent)
    require(inventory == copy['source_inventory'], 'installed runtime changed')
    for original, private in zip(inventory, copy['staged_inventory'], strict=True):
        # stage_runtime preserves content, but deliberately restricts private
        # directory and file modes. Symlink modes are set by the native OS.
        if original['kind'] == 'directory':
            mode = 0o700
        elif original['kind'] == 'file':
            mode = 0o500 if original['mode'] & 0o111 else 0o400
        else:
            mode = private['mode']
            require(type(mode) is int and 0 <= mode <= 0o7777, 'invalid private link mode')
        require(private == dict(original, mode=mode), 'private runtime inventory differs')


def validate_profile(root, source, identity, report, shell, shell_sha, version, home):
    require(type(report['schema_version']) is int and report['schema_version'] == 1
            and report['scope'] == resolver.SCOPE and report['powershell_sha256'] == shell_sha
            and report['harness_sha256'] == resolver.digest(Path(resolver.__file__))
            and report['helper_sha256'] == resolver.HELPER_SHA == resolver.digest(resolver.HELPER)
            and not {'error', 'runtime_cleanup_error'} & report.keys(), 'wrong profile inputs')
    messages, cargo_sha = read(root, 'cargo.jsonl')
    artifact = resolver.select_artifact(messages.decode('utf-8'), source)
    test = Path(artifact['executable'])
    require(artifact == report['cargo_artifact'] and test.parent == source / 'target/debug/deps',
            'wrong CLI test image')
    pins = {'inventory_sha': cargo_sha, 'test_sha': native.executable_sha(source, test)}
    documents, digests = [report], {}
    for name in native.inventory('macOS')['targets']['targets'][1:]:
        data, digests[name] = read(root, name)
        documents.append(resolver.document(data))
    require(native.validate('targets', documents, digests, identity, pins, root) == 'valid',
            'invalid native profile controls')
    validate_runtime(report, shell, home)
    for case, observed in zip(report['cases'], documents[1:], strict=True):
        process, host = case['owned_process'], observed['observed']
        target = observed['target']
        config = observed['xdg_config']
        base = Path(config) if config is not None else home / '.config'
        profile = str(base / 'powershell/Microsoft.PowerShell_profile.ps1')
        require(type(observed['schema_version']) is int and observed['schema_version'] == 1
                and 'error' not in observed and case['name'] == process['name'] and 'error' not in case
                and process['argv'] == [str(test), '--exact', resolver.TEST, '--ignored', '--nocapture', '--test-threads=1']
                and observed['test_binary']['path'] == str(test) and observed['native_executable']['path']
                == host['executable'] == report['powershell_path'] and host['version'] == version
                and host['major'] == 7 and host['edition'] == 'Core' and host['host_name'] == 'ConsoleHost'
                and host['xdg'] == config and host['home'] == target['operator_home'] == str(home)
                and target['shell'] == 'pwsh' and target['operator_uid'] == os.getuid()
                and target['unsupported_reason'] is None and len(target['profiles']) == 1
                and target['profiles'][0]['path'] == host['profile'] == host['current_user_current_host'] == profile,
                'profile process, runtime or native observation changed')


def witness(env, source, shell, version, host):
    runner = env['RUNNER_OS']
    windows = runner == 'Windows'
    identity = dict(platform=runner, source_sha=env['GITHUB_SHA'], run_id=env['GITHUB_RUN_ID'],
                    run_attempt=env['GITHUB_RUN_ATTEMPT'])
    revision = identity['source_sha']
    require(runner in ('Windows', 'macOS') and host.startswith(runner + '-') and version.startswith('7.')
            and re.fullmatch('[0-9a-f]{40}', revision) and int(revision, 16) and revision == env['GITHUB_WORKFLOW_SHA']
            and all(re.fullmatch('[1-9][0-9]{0,18}', identity[key]) for key in ('run_id', 'run_attempt'))
            and env['PS_ROOT'] == 'ps-qualification-' + native.qualification_id(identity), 'wrong workflow or runner')
    root = Path(env['RUNNER_TEMP']) / env['PS_ROOT']
    steps = resolver.document(env['RUN_STEPS'])
    control, unused = ('redirected', 'profile') if windows else ('profile', 'redirected')
    run_url = f"{env['GITHUB_SERVER_URL']}/{env['GITHUB_REPOSITORY']}/actions/runs/{identity['run_id']}"
    require(all(native.outcome(steps, step) == 'success' for step in ('candidate', 'interactive', control))
            and native.outcome(steps, unused) == 'skipped'
            and native.upload_status(steps, 'keep', run_url, set()) == 'success', 'missing native step or upload')
    binary = source / 'target/debug' / ('tirith.exe' if windows else 'tirith')
    binary_sha = native.executable_sha(source, binary)
    require(binary_sha == steps['candidate']['outputs']['binary_sha256'], 'candidate changed after build')
    shell = shell.resolve(strict=True)
    pins = dict(workflow_event_revision=revision, binary_sha256=binary_sha,
                powershell_sha256=resolver.digest(shell, 256 * 1024 * 1024), hook_sha256=resolver.digest(console.SHIPPED))
    fixture = resolver.digest(Path(hook.__file__))
    reports = []

    def load(step, directory):
        data, digest = read(root, directory + '/report.json')
        require(digest == steps[step]['outputs']['report_sha256'], 'report changed after native run')
        reports.append(digest)
        return resolver.document(data)

    first = load('interactive', 'interactive')
    second = load(control, 'redirected' if windows else native.TARGETS)
    if windows:
        validate_header(first, 'windows-conpty-psreadline', host, dict(pins, fixture_sha256=fixture),
                        resolver.digest(Path(console.__file__)))
        validate_header(second, 'noninteractive-only', host, pins, fixture)
        validate_windows(first, second, version)
    else:
        validate_header(first, 'posix-terminal-only', host, pins, fixture)
        validate_pty(first, version)
        validate_profile(root, source, identity, second, shell, pins['powershell_sha256'], version, Path(env['HOME']))
    return dict(identity, workflow_sha=revision, scope=first['scope'], binary_sha256=binary_sha,
                reports=reports, upload=steps['keep']['outputs'])


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--powershell', type=Path, required=True)
    parser.add_argument('--version', required=True)
    args = parser.parse_args()
    try:
        proof = witness(os.environ, ROOT, args.powershell, args.version, platform.platform())
    except native.BAD_DATA:
        raise SystemExit('Native console evidence refused') from None
    with open(os.environ['GITHUB_OUTPUT'], 'a', encoding='utf-8') as stream:
        print(proof['platform'] + '=' + json.dumps(proof, separators=(',', ':')), file=stream)


if __name__ == '__main__':
    main()
