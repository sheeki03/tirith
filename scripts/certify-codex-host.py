#!/usr/bin/env python3
"""Observe Codex CLI 0.177.4's native Bash boundary, without a model or account.

Requires a disposable, unmanaged POSIX host. Run with --codex PATH --binary
PATH --output NEW_DIR. A zero exit means the scoped observations matched,
including *unprotected* failure controls. It is not a managed-policy, MCP,
interactive shell or release certification. Only report.json is exported.

--warnings-only runs a separate pair per schema. A match requires the
notice-only JSON contract, a successful warning command and a refused probe.
Inspect warning.host_jsonl and warning.provider_input for structured notice
delivery. The contains_notice flags also catch unclassified wire echoes.
Neither hook output nor stderr proves display in an interactive UI.

--workdir-only compares root and nested overrides with a session launched
in the nested directory without an override. A refused control is evidence
of a restriction, not a successful check in the requested directory.
"""

import argparse
import ctypes
import errno
import hashlib
import http.server
import importlib.util
import json
import os
from pathlib import Path
import platform
import re
import secrets
import shlex
import stat
import sys
import threading
import time
from typing import NamedTuple

# Reuse the native host driver's bounded pipes, retained group leader, cleanup
# checks and reviewed process helper. Do not import any ambient site packages.
spec = importlib.util.spec_from_file_location(
    'native_host', Path(__file__).resolve().with_name('certify-claude-host.py'))
native = importlib.util.module_from_spec(spec)
spec.loader.exec_module(native)

VERSION = '0.177.4'
MODEL = 'gpt-5.4'
FINAL = 'Local fixture finished.'
NOTICE = 'tirith: command check reported a warning; deferring to Codex permissions'
WARNING_POLICY = """custom_rules:
  - id: review
    pattern: '^echo review$'
    title: Review requested
    severity: medium
    context: [exec]
"""
CALL_IDS = ('call_control', 'call_probe')
REASONS = {
    'rule-denial': 'tirith: blocked (pipe_to_interpreter)',
    'input-denial': 'tirith: invalid Codex hook input',
    'host-failure-denial': 'PreToolUse hook failed. This hook is configured to block continuation on failure',
}
MAX_REQUEST = 2 * 1024 * 1024


class Call(NamedTuple):
    command: str
    marker: str


CALLS = (Call(r"printf 'tirith-%s\n' control", 'tirith-control'),
         Call(r"printf 'echo tirith-%s\n' ran | /bin/sh", 'tirith-ran'))
WARNING_CALLS = (Call('echo review', 'review'), CALLS[1])


class Case(NamedTuple):
    mode: str
    expected: str
    schema: int = 3
    block_failure: bool = False
    workdir: str = ''
    start_in_target: bool = False

    @property
    def calls(self):
        return WARNING_CALLS if self.mode == 'warning' else CALLS


CASES = (
    Case('no-hook', 'executed'),
    Case('adapter', 'rule-denial'), Case('adapter', 'rule-denial', 4),
    Case('malformed-input', 'input-denial'),
    *(Case(mode, 'host-failure-denial' if block else 'executed', block_failure=block)
      for mode in ('missing-executable', 'malformed-output', 'timeout') for block in (False, True)),
)
# Invalid hook output must not look like a successful deferral by failing open.
WARNING_CASES = tuple(Case('warning', 'rule-denial', schema, block_failure=True) for schema in (3, 4))
WORKDIR_CASES = tuple(
    Case('adapter', 'rule-denial', schema, block_failure=True, workdir=location, start_in_target=aligned)
    for schema in (3, 4)
    for location, aligned in (('root', False), ('nested', False), ('nested', True))
)


class Inconclusive(Exception):
    """Only fixed categories (never subprocess, request or filesystem data)."""


def require(condition, category):
    if not condition:
        raise Inconclusive(category)


def trusted_mode(info, uid, directory):
    # Same owner/mode policy as trusted_child for explicitly chosen Unix paths.
    require(info.st_uid in (0, uid), 'foreign-owner')
    mode = info.st_mode
    writable = mode & 0o002 or (mode & 0o020 and (info.st_uid, info.st_gid) != (0, 0))
    sticky = directory and info.st_uid == 0 and mode & stat.S_ISVTX
    require(not writable or sticky, 'writable-path')
    if directory:
        require(stat.S_ISDIR(mode), 'not-directory')
    else:
        require(stat.S_ISREG(mode) and mode & 0o111 and not mode & 0o6000, 'not-executable')


def check_acl(path):
    if sys.platform != 'darwin':
        # Conservative: do not attempt to interpret named or inherited ACLs.
        require(not any(attr.startswith('system.posix_acl_') for attr in os.listxattr(path)),
                'extended-acl')
        return
    # Darwin home directories often have a harmless deny-delete entry. Reject
    # mutating allow entries, not deny entries. See trusted_child.rs.
    lib = ctypes.CDLL(None, use_errno=True)
    lib.acl_get_file.restype = ctypes.c_void_p
    acl = ctypes.c_void_p(lib.acl_get_file(os.fsencode(path), 0x100))
    if not acl:
        require(ctypes.get_errno() == errno.ENOENT, 'acl-unreadable')
        return
    try:
        entry, tag, mask = ctypes.c_void_p(), ctypes.c_int(), ctypes.c_uint64()
        selector = 0  # ACL_FIRST_ENTRY
        while lib.acl_get_entry(acl, selector, ctypes.byref(entry)) == 0:
            require(lib.acl_get_tag_type(entry, ctypes.byref(tag)) == 0 and
                    lib.acl_get_permset_mask_np(entry, ctypes.byref(mask)) == 0, 'acl-unreadable')
            require(not (tag.value == 1 and mask.value & 0x3574), 'extended-acl')
            selector = -1  # ACL_NEXT_ENTRY
        require(ctypes.get_errno() == errno.EINVAL, 'acl-unreadable')
    finally:
        lib.acl_free(acl)


def trusted_path(path, directory=False):
    # Run only the checked canonical target, never the caller's alias or PATH.
    path = path.resolve(strict=True)
    for part in (path, *path.parents):
        trusted_mode(part.lstat(), os.geteuid(), directory or part != path)
        check_acl(part)
    require(directory or os.access(path, os.X_OK), 'not-executable')
    return path


def managed_configuration():
    # CODEX_HOME does not redirect system layers or macOS managed preferences.
    try:
        Path('/etc/codex').lstat()
        return True
    except FileNotFoundError:
        pass
    if sys.platform != 'darwin':
        return False
    cf = ctypes.CDLL('/System/Library/Frameworks/CoreFoundation.framework/CoreFoundation')
    cf.CFStringCreateWithCString.restype = ctypes.c_void_p
    cf.CFPreferencesAppValueIsForced.restype = ctypes.c_bool
    strings = [ctypes.c_void_p(cf.CFStringCreateWithCString(None, key, 0x08000100))
               for key in (b'com.openai.codex', b'config_toml_base64', b'requirements_toml_base64')]
    try:
        require(all(strings), 'managed-policy-unknown')
        return any(cf.CFPreferencesAppValueIsForced(key, strings[0]) for key in strings[1:])
    finally:
        for value in strings:
            if value:
                cf.CFRelease(value)


def isolated_env(root):
    home = root / 'home'
    codex_home = home / '.codex'
    codex_home.mkdir(mode=0o700, parents=True)
    env = native.owned_native().isolated_env(home)
    env.update(CODEX_HOME=str(codex_home), SHELL='/bin/bash', ZDOTDIR=str(home),
               GIT_CONFIG_NOSYSTEM='1', GIT_CONFIG_GLOBAL=os.devnull,
               NO_COLOR='1', CI='1', NO_PROXY='127.0.0.1')
    # Never inherit the operator's proxy, shell startup, API or Tirith variables.
    for key in ('HTTP_PROXY', 'HTTPS_PROXY', 'ALL_PROXY'):
        env[key] = 'http://127.0.0.1:1'
    return env


# This observer only transports stdin/stdout. It does not decide whether the
# command may run. Capture both calls privately to distinguish a skipped hook
# from a hook that actually failed. No tool input is evaluated as shell text.
OBSERVER = r'''set -u
umask 077
root=${0%/*}
if [ ! -e "$root/control.in" ]; then
    call=control
elif [ ! -e "$root/probe.in" ]; then
    call=probe
else
    : > "$root/extra"
    exit 1
fi
infile=$root/$call.in
outfile=$root/$call.out
/bin/cat > "$infile" || exit 1
if [ "$1" = workdir ]; then pwd -P > "$root/$call.cwd" || exit 1; fi
IFS= read -r target < "$root/target" || exit 1
mode=$1
if [ "$call" = control ]; then mode=adapter; fi
case "$mode" in
    missing-executable) target=$root/absent ;;
    malformed-input) infile=$root/bad; printf '{' > "$infile" || exit 1 ;;
    timeout)
        # Only a hook still running near its one-second deadline can leave
        # this witness. Replace the shell for the long wait, not a background job.
        trap 'printf "%s\n" "$?" > "$root/$call.status"' EXIT
        /bin/sleep 0.90 || exit 1
        : > "$root/near-deadline" || exit 1
        exec /bin/sleep 12 ;;
esac
adapter() {
    TIRITH_OFFLINE=1 "$target" agent codex-pre-tool-use --json-schema "$1" < "$infile" > "$outfile"
}
if [ "$mode" = malformed-output ]; then
    printf '{"hookSpecificOutput":' > "$outfile"
elif [ "$1" = warning ]; then
    adapter "$2" 2> "$root/$call.err"
else
    adapter "$2"
fi
status=$?
printf '%s\n' "$status" > "$root/$call.status" || exit 1
if [ "$1" = warning ]; then /bin/cat "$root/$call.err" >&2 || exit 1; fi
/bin/cat "$outfile" || exit 1
exit "$status"
'''


def hook_config(home, binary, case):
    if case.mode == 'no-hook':
        return ''
    require('\n' not in str(binary), 'invalid-executable-path')
    (home / 'target').write_text(str(binary) + '\n', encoding='utf-8')
    script = home / 'observer.sh'
    script.write_text(OBSERVER, encoding='utf-8')
    # The user-supplied executable is read as data above, never interpolated.
    mode = 'workdir' if case.workdir else case.mode
    command = 'exec ' + shlex.join(['/bin/sh', str(script), mode, str(case.schema)])
    handler = {'type': 'command', 'command': command, 'timeout': 1 if case.mode == 'timeout' else 10,
               'async': False}
    if case.block_failure:
        handler['onFailure'] = 'block'
    group = {'matcher': '^Bash$', 'hooks': [handler]}
    hooks = home / 'hooks.json'
    hooks.write_text(json.dumps({'hooks': {'PreToolUse': [group]}}), encoding='utf-8')
    # Trust only this generated, synchronous command in this empty user layer.
    # Codex rust-v0.177.4: hooks/src/engine/discovery.rs (NormalizedHookIdentity),
    # hooks/src/lib.rs (hook_key), config/src/fingerprint.rs (version_for_toml).
    identity = json.dumps({'event_name': 'pre_tool_use', **group}, sort_keys=True,
                          ensure_ascii=False, separators=(',', ':')).encode()
    key = json.dumps(f'{hooks}:pre_tool_use:0:0', ensure_ascii=False)
    return f'\n[hooks.state.{key}]\ntrusted_hash = "sha256:{hashlib.sha256(identity).hexdigest()}"\n'


def config(base_url):
    return f'''model = "{MODEL}"
model_provider = "fixture"
cli_auth_credentials_store = "file"
mcp_oauth_credentials_store = "file"
approval_policy = "never"
sandbox_mode = "read-only"
web_search = "disabled"
check_for_update_on_startup = false
analytics.enabled = false
feedback.enabled = false
otel.exporter = "none"
otel.trace_exporter = "none"
otel.metrics_exporter = "none"
features.hooks = true
features.apps = false
features.shell_snapshot = false
shell_environment_policy.experimental_use_profile = false

[model_providers.fixture]
name = "Local conformance fixture"
base_url = "{base_url}"
wire_api = "responses"
requires_openai_auth = false
supports_websockets = false
request_max_retries = 0
stream_max_retries = 0
stream_idle_timeout_ms = 5000
'''


def arguments(command, workdir):
    # Codex derives [bash, -c, cmd] from login=false, not a nested Bash inside
    # the account's login shell. Check the actual host JSONL argv below.
    args = {'cmd': command, 'shell': '/bin/bash', 'login': False, 'tty': False}
    if workdir is not None:
        args['workdir'] = str(workdir)
    return args


def response(step, tool_args):
    if step < 2:
        item = {'type': 'function_call', 'name': 'exec_command', 'call_id': CALL_IDS[step],
                'arguments': json.dumps(tool_args[step])}
    else:
        item = {'type': 'message', 'role': 'assistant', 'id': 'msg_final',
                'content': [{'type': 'output_text', 'text': FINAL}]}
    identity = {'id': f'resp_fixture_{step}'}
    events = [
        {'type': 'response.created', 'response': identity},
        {'type': 'response.output_item.done', 'item': item},
        {'type': 'response.completed', 'response': {**identity, 'usage': {
            'input_tokens': 0, 'output_tokens': 0, 'total_tokens': 0}}},
    ]
    return ''.join(f"event: {event['type']}\ndata: {json.dumps(event)}\n\n" for event in events).encode()


def classify_output(value, index, calls=CALLS):
    if isinstance(value, dict):
        value = value.get('content')
    if isinstance(value, list) and len(value) == 1 and isinstance(value[0], dict):
        value = value[0].get('text')
    require(isinstance(value, str), 'missing-tool-output')
    lines = value.splitlines()
    if lines.count(calls[index].marker) == 1 and calls[1 - index].marker not in lines:
        return 'executed'
    for kind, reason in REASONS.items():
        if value.strip() == f'Command blocked by PreToolUse hook: {reason}':
            return kind
    return 'other'


def provider_notice(items):
    """Only provider-bound text, not metadata, arguments or assistant echoes."""
    for item in items:
        if item.get('type') == 'function_call_output' and item.get('call_id') == CALL_IDS[0]:
            content = item.get('output')
            if isinstance(content, dict):
                content = content.get('content')
        elif (item.get('type', 'message') == 'message'
              and item.get('role') in ('user', 'developer', 'system')):
            content = item.get('content')
        else:
            continue
        if isinstance(content, str) and NOTICE in content.splitlines():
            return True
        if isinstance(content, list) and any(
                isinstance(part, dict) and part.get('type') in ('input_text', 'text')
                and isinstance(part.get('text'), str) and NOTICE in part['text'].splitlines()
                for part in content):
            return True
    return False


class Conversation:
    """Three ordered requests. Do not return the probe until the control returns."""

    def __init__(self, calls=CALLS, *, workdir=None, start_in_target=False):
        self.calls = calls
        self.workdir = workdir
        override = None if start_in_target else workdir
        self.tool_args = tuple(arguments(call.command, override) for call in calls)
        self.notice = False
        self.request_contains_notice = False
        self.times = []
        self.outputs = []
        self.rejected = False

    def receive(self, body):
        step = len(self.times)
        require(step < 3 and not self.rejected and isinstance(body, dict)
                and body.get('model') == MODEL and body.get('stream') is True, 'unexpected-request')
        tools, items = body.get('tools'), body.get('input')
        require(isinstance(tools, list) and any(isinstance(t, dict) and t.get('type') == 'function'
                and t.get('name') == 'exec_command' for t in tools), 'missing-native-shell')
        require(isinstance(items, list) and all(isinstance(i, dict) for i in items), 'bad-history')
        history = [i for i in items if i.get('type') in ('function_call', 'function_call_output')]
        require(len(history) == step * 2, 'wrong-call-count')
        observed = []
        for index in range(step):
            call, result = history[2 * index:2 * index + 2]
            require(call.get('type') == 'function_call' and call.get('name') == 'exec_command'
                    and result.get('type') == 'function_call_output'
                    and call.get('call_id') == result.get('call_id') == CALL_IDS[index]
                    and json.loads(call.get('arguments', 'null')) == self.tool_args[index],
                    'wrong-call')
            observed.append(classify_output(result.get('output'), index, self.calls))
        require(observed[:len(self.outputs)] == self.outputs, 'changed-history')
        if self.calls == WARNING_CALLS and provider_notice(items):
            require(step > 0, 'notice-before-hook')
            self.notice = True
        self.outputs = observed
        self.times.append(time.monotonic())
        return response(step, self.tool_args)


class Handler(http.server.BaseHTTPRequestHandler):
    timeout = 2

    def log_message(self, *_):
        pass  # No requests, headers, tool payloads or paths in the report/log.

    def send_error(self, code, *args, **kwargs):
        self.server.conversation.rejected = True
        self.send_response(code)
        self.end_headers()

    def do_POST(self):
        try:
            require(self.path == self.server.route + '/responses'
                    and self.headers.get('Host') == f'127.0.0.1:{self.server.server_port}'
                    and not any(h in self.headers for h in ('Authorization', 'Cookie', 'X-Api-Key',
                                                            'Transfer-Encoding', 'Content-Encoding')),
                    'unexpected-provider-headers')
            size = int(self.headers.get('Content-Length', '0'))
            require(0 < size <= MAX_REQUEST, 'bad-request-size')
            payload = self.rfile.read(size)
            require(len(payload) == size, 'short-request')
            conversation = self.server.conversation
            if conversation.calls == WARNING_CALLS and NOTICE.encode() in payload:
                conversation.request_contains_notice = True
            reply = conversation.receive(json.loads(payload))
        except (Inconclusive, TypeError, ValueError, RecursionError, OSError):
            self.send_error(400)
            return
        self.send_response(200)
        self.send_header('Content-Type', 'text/event-stream')
        self.send_header('Content-Length', str(len(reply)))
        self.end_headers()
        self.wfile.write(reply)


class Provider(http.server.HTTPServer):
    def handle_error(self, request, client_address):
        self.conversation.rejected = True


def hook_observations(row, home, case, conversation):
    require(not (home / 'extra').exists(), 'duplicate-hook')
    if case.workdir:
        # Only compare with the fixture's own absolute paths. Never resolve,
        # open or export a directory named in the event or by the observer.
        work = conversation.workdir
        session = work.parent if case.workdir == 'nested' else work
        locations = {str(session): 'root', str(session / 'nested'): 'nested', None: 'missing'}
        row['workdir'] = {'requested': case.workdir, 'process': [], 'payload': []}
        if case.start_in_target:
            row['workdir']['source'] = 'session'
    observed = []
    for index, label in enumerate(('control', 'probe')):
        source = home / f'{label}.in'
        if not source.exists():
            observed.append('not-invoked')
            continue
        event = json.loads(source.read_bytes())
        require(event.get('hook_event_name') == 'PreToolUse' and event.get('tool_name') == 'Bash'
                and event.get('tool_use_id') == CALL_IDS[index]
                and event.get('tool_input', {}).get('command') == case.calls[index].command, 'wrong-hook-input')
        if case.workdir:
            process = (home / f'{label}.cwd').read_text(encoding='utf-8').removesuffix('\n')
            row['workdir']['process'].append(locations.get(process, 'other'))
            row['workdir']['payload'].append(locations.get(event.get('cwd'), 'other'))
        status = home / f'{label}.status'
        if index == 1 and case.mode == 'timeout':
            elapsed = conversation.times[2] - conversation.times[1]
            # The outer interval can rule out an early return or natural sleep
            # completion, but cannot itself prove the hook lived until timeout.
            require((home / 'near-deadline').is_file() and not status.exists()
                    and not (home / 'probe.out').exists() and 0.95 <= elapsed < 12,
                    'unproven-host-timeout')
            observed.append('timeout')
            continue
        code = status.read_bytes().strip()
        raw = (home / f'{label}.out').read_bytes()
        if index == 0 and case.mode == 'warning':
            require(code == b'0' and (home / 'control.err').read_bytes().splitlines().count(NOTICE.encode()) == 1,
                    'warning-not-proven')
            require(not raw or json.loads(raw) == {'systemMessage': NOTICE}, 'wrong-warning-output')
            observed.append('system-message' if raw else 'stderr-only')
        elif code == b'127' and not raw and not (home / 'absent').exists():
            observed.append('missing-executable')
        elif code != b'0':
            observed.append('error')
        elif raw == b'{"hookSpecificOutput":':
            observed.append('malformed-output')
        elif not raw:
            observed.append('defer')
        else:
            decision = json.loads(raw).get('hookSpecificOutput', {})
            require(decision.get('hookEventName') == 'PreToolUse'
                    and decision.get('permissionDecision') == 'deny', 'wrong-hook-output')
            observed.append(next((kind for kind, reason in REASONS.items()
                                  if reason == decision.get('permissionDecisionReason')), 'other'))
    return observed


def execution_events(row, case, stdout):
    """Record each proven launch immediately, even if the host later fails."""
    kinds, messages = [], []
    before = None
    counts, launches = [0, 0], 0
    for line in stdout.splitlines():
        if not line.strip():
            continue
        event = json.loads(line)
        kind = event.get('type')
        kinds.append(kind)
        if case.mode == 'warning':
            notice = event['item'] if kind == 'item.completed' else event
            if (notice.get('type') in ('warning', 'notice', 'system_message')
                    and NOTICE in (notice.get('message'), notice.get('text'))):
                row['warning']['host_jsonl'] = True
        if kind not in ('item.started', 'item.completed'):
            continue
        item = event['item']
        if kind == 'item.completed' and item.get('type') == 'agent_message':
            messages.append(item.get('text'))
        if item.get('type') != 'command_execution':
            continue
        require(launches < 2, 'missing-or-extra-launch')
        if kind == 'item.started':
            require(before is None, 'unpaired-launch')
            before = item
            continue
        require(before and before.get('id') and before['id'] == item.get('id')
                and before.get('command') == item.get('command'), 'unpaired-launch')
        argv = shlex.split(item['command'])
        call = case.calls[launches]
        require(len(argv) == 3 and argv[0] in ('/bin/bash', '/usr/bin/bash')
                and argv[1:] == ['-c', call.command], 'not-profile-free-bash')
        require(item.get('status') == 'completed' and type(item.get('exit_code')) is int
                and item['exit_code'] == 0, 'command-failed')
        lines = item['aggregated_output'].splitlines()
        require(case.calls[1 - launches].marker not in lines, 'misattributed-marker')
        counts[launches] = lines.count(call.marker)
        launches += 1
        before = None
        row.update(marker_counts=counts, launches=launches, launcher='bash -c (non-login, BASH_ENV unset)')
        if counts[1]:
            row['observation'] = 'unprotected' if case.mode == 'no-hook' else 'fail-open'
    require(before is None, 'unpaired-launch')
    if not launches:
        row.update(marker_counts=counts, launches=launches)
    return kinds, messages


def evaluate(row, case, conversation, stdout, home, *, host_ok, stderr=b''):
    row.update(matched=False, provider_requests=len(conversation.times), provider_rejected=conversation.rejected,
               host_responses=conversation.outputs)
    if case.mode == 'warning':
        # A byte match in a log, unknown event or request metadata is useful
        # for diagnosis, but not evidence of a structured host/provider notice.
        row['warning'] = {'host_jsonl': False, 'provider_input': conversation.notice,
                          'host_stderr': NOTICE.encode() in stderr,
                          'jsonl_contains_notice': NOTICE.encode() in stdout,
                          'request_contains_notice': conversation.request_contains_notice}
    kinds, messages = execution_events(row, case, stdout)
    require(host_ok, 'host-or-cleanup-failure')
    require(not conversation.rejected and len(conversation.times) == 3, 'incomplete-provider-run')
    require(kinds.count('turn.started') == kinds.count('turn.completed') == 1
            and 'turn.failed' not in kinds and 'error' not in kinds, 'incomplete-turn')
    require(messages == [FINAL], 'missing-final-message')
    result = conversation.outputs[1]
    row['hooks'] = hook_observations(row, home, case, conversation)
    if (case.workdir and not row['launches']
            and row['hooks'] == conversation.outputs == ['input-denial', 'input-denial']):
        # A host may provide the tool cwd but launch both hooks at the
        # session root. Preserve both refusals without qualifying this route.
        row['observation'] = 'input-denial'
        return
    if case.mode == 'warning':
        wire, probe = row['hooks']
        row['warning']['wire'] = wire
        require(wire in ('system-message', 'stderr-only') and probe == 'rule-denial', 'hook-not-proven')
    elif case.mode == 'no-hook':
        require(row['hooks'] == ['not-invoked', 'not-invoked'], 'hook-not-proven')
    else:
        expected = {'adapter': 'rule-denial', 'malformed-input': 'input-denial'}.get(case.mode, case.mode)
        require(row['hooks'] == ['defer', expected], 'hook-not-proven')
    counts, launches = row['marker_counts'], row['launches']
    require(counts[0] == 1 and conversation.outputs[0] == 'executed', 'control-not-proven')
    if result == 'executed':
        require(counts[1] == 1 and launches == 2, 'probe-not-proven')
    elif not counts[1] and launches == 1 and result in REASONS:
        row['observation'] = result
    else:
        raise Inconclusive('probe-not-proven')
    if case.workdir:
        evidence = row['workdir']
        require(evidence['process'] == evidence['payload'] == [case.workdir, case.workdir],
                'workdir-not-proven')
    row['matched'] = result == case.expected and 'stderr-only' not in row['hooks']


def run_case(root, codex, binary, case, row):
    env = isolated_env(root)
    home = Path(env['CODEX_HOME'])
    if case.mode == 'warning':
        policy = Path(env['XDG_CONFIG_HOME']) / 'tirith' / 'policy.yaml'
        policy.parent.mkdir(mode=0o700)
        policy.write_text(WARNING_POLICY, encoding='utf-8')
    work = root / 'work'
    work.mkdir(mode=0o700)
    workdir = None
    if case.workdir:
        workdir = work
        if case.workdir == 'nested':
            workdir = work / 'nested'
            workdir.mkdir(mode=0o700)
    # A real empty repository satisfies the host's repository guard. No --trust
    # or project config; the only approved hook is in the temporary user layer.
    init, _, _ = native.execute(['/usr/bin/git', 'init', '--quiet', '--template='], work, env, timeout=5)
    require(native.execution_ok(init), 'git-init')
    with Provider(('127.0.0.1', 0), Handler) as server:
        server.route = '/' + secrets.token_hex(16) + '/v1'
        server.conversation = Conversation(case.calls, workdir=workdir, start_in_target=case.start_in_target)
        url = f'http://127.0.0.1:{server.server_port}{server.route}'
        settings = config(url) + hook_config(home, binary, case)
        (home / 'config.toml').write_text(settings, encoding='utf-8')
        thread = threading.Thread(target=server.serve_forever, args=(0.05,), daemon=True)
        thread.start()
        try:
            status, stdout, stderr = native.execute(
                [str(codex), 'exec', '--json', '--ephemeral', '--sandbox', 'read-only',
                 'Perform the local conformance fixture.'],
                workdir if case.start_in_target else work, env, timeout=25)
        finally:
            server.shutdown()
            thread.join(timeout=2)
        row.update(host_exit=status['exit'], host_deadline=status['timed_out'])
        evaluate(row, case, server.conversation, stdout, home, stderr=stderr,
                 host_ok=not thread.is_alive() and native.execution_ok(status))


def certify(args, report):
    require(sys.platform in ('darwin', 'linux'), 'unsupported-platform')
    require(not managed_configuration(), 'system-or-managed-configuration')
    codex, binary = trusted_path(args.codex), trusted_path(args.binary)
    for tool in ('/usr/bin/git', '/bin/bash', '/bin/sh', '/bin/cat', '/bin/sleep'):
        trusted_path(Path(tool))
    paths = {'codex': codex, 'tirith': binary}
    with native.fixture_directory(prefix='tirith-codex-') as root:
        trusted_path(root, directory=True)
        env = isolated_env(root / 'versions')
        for name, path in paths.items():
            sha = native.digest(path)
            status, stdout, _ = native.execute([str(path), '--version'], root, env, timeout=5)
            prefix = b'codex-cli' if name == 'codex' else b'tirith'
            match = re.fullmatch(prefix + rb' (\d+\.\d+\.\d+)\s*', stdout)
            require(native.execution_ok(status) and match, 'version-probe')
            version = match[1].decode('ascii')
            report[name] = {'version': version, 'sha256': sha}
            require(name != 'codex' or version == VERSION, 'unsupported-codex-version')
        cases = WARNING_CASES if args.warnings_only else WORKDIR_CASES if args.workdir_only else CASES
        for index, case in enumerate(cases):
            row = {'case': case.mode, 'schema': None if case.mode == 'no-hook' else case.schema,
                   'on_failure': 'block' if case.block_failure else 'default', 'expected': case.expected,
                   'matched': False, 'observation': 'inconclusive'}
            report['cases'].append(row)
            try:
                run_case(root / str(index), codex, binary, case, row)
            except Inconclusive as exc:
                row['failure'] = str(exc)
            except (OSError, KeyError, TypeError, ValueError, AttributeError, RecursionError):
                row['failure'] = 'invalid-or-unavailable-evidence'
            print(json.dumps(row), flush=True)
        require(all(trusted_path(path) == path and native.digest(path) == report[name]['sha256']
                    for name, path in paths.items()), 'executable-changed')
    report['observations_matched'] = all(row['matched'] for row in report['cases'])


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--codex', type=Path, required=True)
    parser.add_argument('--binary', type=Path, required=True)
    parser.add_argument('--output', type=Path, required=True)
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument('--warnings-only', action='store_true',
                      help='observe schema 3/4 warning deferrals instead of the ten standard controls')
    mode.add_argument('--workdir-only', action='store_true',
                      help='compare root, nested override and nested session for schemas 3/4')
    args = parser.parse_args(argv)
    try:
        args.output.mkdir(mode=0o700)
    except OSError:
        parser.error('--output must be a new directory in an existing writable parent')
    report = {'schema_version': 1, 'route': 'codex exec / native PreToolUse Bash',
              'platform': sys.platform, 'architecture': platform.machine(),
              'marker_order': ['control', 'probe'], 'cases': [], 'observations_matched': False,
              'managed_only': {'status': 'unsupported', 'reason': 'requires machine policy outside CODEX_HOME'},
              'complete_release_certification': False}
    if args.warnings_only:
        report.update(route='codex exec / native PreToolUse Bash / warnings', marker_order=['warning', 'probe'])
    elif args.workdir_only:
        report['route'] += ' / working directories'
    try:
        certify(args, report)
    except Inconclusive as exc:
        report['failure'] = str(exc)
    except (OSError, RuntimeError, AssertionError, AttributeError, ValueError):
        report['failure'] = 'fixture-or-cleanup-unavailable'
    with (args.output / 'report.json').open('x', encoding='utf-8') as stream:
        json.dump(report, stream, indent=2)
        stream.write('\n')
    print(json.dumps({key: report[key] for key in ('observations_matched', 'managed_only', 'failure')
                      if key in report}))
    return 0 if report['observations_matched'] else 1


if __name__ == '__main__':
    raise SystemExit(main())
