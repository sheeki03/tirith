#!/usr/bin/env python3
"""INV-07: trace a trusted Linux Tirith binary in a disconnected network namespace.

Use --isolated only inside a disposable, unprivileged --network=none container
with only nameserver 127.0.0.1 and UDP port 53 available to the unprivileged user.
Otherwise create a fresh user/network/mount namespace. Never execute the analyzed
text. The matrix receives local NXDOMAIN; a separate CLI deadline control gets no reply.
Online Tirith controls MUST attempt I/O, not successfully contact a provider.
No claim about service responses, the daemon's idle timer, enrolled teams or real shells.
"""
import argparse
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
import hashlib
import ipaddress
import json
import os
from pathlib import Path
import re
import select
import shutil
import signal
import socket
import subprocess
import sys
import tempfile
import threading
import time


PATH = '/usr/sbin:/usr/bin:/sbin:/bin'
# Server clients reject all private and documentation addresses pre-connect.
# A globally classified literal, unreachable in the checked namespace, lets us
# witness the actual transport attempt without DNS or a private-network bypass.
SINK = '192.0.0.9'
PORTS = {'policy': 41301, 'webhook': 41302, 'audit': 41303}
DNS_WITNESSES = {b'\x03api\x03osv\x03dev': 'miss', b'\x10offline-contract\x07example': 'url'}
PACKAGE = 'tirith-offline-cli-fixture'
INSTALL = f'pip install {PACKAGE}==9.9.9'
REVIEW_MARKER = 'inv07marker'
REVIEW = f'echo {REVIEW_MARKER}'
MODES = ('online', 'flag', 'env')
PROFILES = {
    'cli': ('hit', 'miss', 'advisory', 'policy', 'url', 'refresh', 'sinks'),
    'daemon': ('hit', 'miss', 'policy', 'url'),
    'receipt': ('hit', 'miss', 'policy'),
}
CASES = {f'{route}-{profile}-{mode}': (route, profile, mode)
         for route, profiles in PROFILES.items() for profile in profiles for mode in MODES}
STALL_CASE = 'cli-miss-dns-stall'
STALL_SPEC = ('cli', 'miss', 'dns-stall')
# Whole traced CLI, not an extension to the provider's 500 ms budget. Allow
# startup on debug/ARM builds but fail well before a libc resolver timeout.
STALL_LIMIT_MS = 2500
# The lookup that the check gave up goes on in a process of its own, for this
# long at most (LATE_BUDGET). The tracer waits for it, the check does not.
LATE_LOOKUP_SECONDS = 30
GAP_TEXT = {'offline': 'OSV lookup was skipped by offline mode',
            'transport_failed': 'OSV lookup transport failed',
            'deadline_exhausted': 'OSV lookup deadline exhausted'}


class Unsupported(Exception):
    pass


class Invalid(Exception):
    pass


def require(ok, reason):
    if not ok:
        raise Invalid(reason)


def isolated_links(links, routes):
    # Linux can create dormant, unnumbered tunnel devices even with --net=none.
    loopback = False
    for link in links:
        flags, addresses = link['flags'], link['addr_info']
        if link['ifname'] != 'lo':
            if 'UP' in flags or link.get('operstate') == 'UP' or addresses:
                return False
        else:
            if 'LOOPBACK' not in flags or 'UP' not in flags:
                return False
            for address in addresses:
                if not ipaddress.ip_address(address['local']).is_loopback:
                    return False
                loopback |= address['local'] == '127.0.0.1'
    return loopback and all(route.get('dev') == 'lo' and route.get('dst') not in (None, 'default')
                            for route in routes)


def require_isolation():
    status = dict(line.split(':', 1) for line in Path('/proc/self/status').read_text().splitlines())
    if not int(status['TracerPid']) or any(int(status[field], 16) for field in ('CapEff', 'CapPrm', 'CapAmb')):
        raise Unsupported('unprivileged_traced_process_required')
    # Avoid outsourcing libc lookups through a host daemon's filesystem socket.
    if any(Path(path).exists() for path in ('/var/run/nscd/socket', '/run/nscd/socket',
                                            '/run/systemd/resolve/io.systemd.Resolve')):
        raise Unsupported('shared_resolver_socket')

    def ip(*args):
        return json.loads(subprocess.check_output(['ip', '-j', *args], timeout=3))

    try:
        routes = [route for af in ('-4', '-6') for route in ip(af, 'route', 'show', 'table', 'all')]
        if not isolated_links(ip('address', 'show'), routes):
            raise Unsupported('disconnected_loopback_namespace_required')
    except (OSError, subprocess.SubprocessError, KeyError, ValueError, TypeError) as error:
        raise Unsupported('cannot_observe_namespace') from error


def loopback_control():
    # Both ends of each exchange are ours. Close these sockets before checks.
    with socket.socket() as server, socket.socket() as client:
        server.bind(('127.0.0.1', 0))
        server.listen(1)
        client.connect(server.getsockname())
        client.sendall(b'HEAD / HTTP/1.0\r\n\r\n')
        client.shutdown(socket.SHUT_WR)
        with server.accept()[0] as peer, peer.makefile('rb') as request:
            require(request.read() == b'HEAD / HTTP/1.0\r\n\r\n', 'probe_request')
            peer.sendall(b'HTTP/1.0 204 No Content\r\n\r\n')
        with client.makefile('rb') as response:
            require(response.read() == b'HTTP/1.0 204 No Content\r\n\r\n', 'probe_response')
    with socket.socket(type=socket.SOCK_DGRAM) as listener, socket.socket(type=socket.SOCK_DGRAM) as sender:
        listener.bind(('127.0.0.1', 0))
        sender.connect(listener.getsockname())
        sender.send(b'probe')
        listener.settimeout(2)
        require(listener.recv(16) == b'probe', 'probe_datagram')


def dns_response(query, *, stall):
    # Count only exact IN A/AAAA questions, not a suffix, another type,
    # or a record embedded in an EDNS option.
    require(len(query) >= 17 and not query[2] & 0xf8 and query[4:10] == b'\0\1' + bytes(4),
            'invalid_dns_query')
    end = query.find(b'\0', 12)
    require(12 < end <= len(query) - 5, 'invalid_dns_question')
    witness = None
    if query[end + 1:end + 5] in (b'\0\1\0\1', b'\0\x1c\0\1'):
        witness = DNS_WITNESSES.get(query[12:end].lower())
    if stall:
        return witness, None
    # QR, original RD, RA, RCODE=NXDOMAIN, QDCOUNT=1. Echo just the question
    # (including randomized case). REFUSED is retried by musl until timeout.
    header = query[:2] + bytes((0x80 | (query[2] & 1), 0x83)) + b'\0\1' + bytes(6)
    return witness, header + query[12:end + 5]


@contextmanager
def local_resolver(*, stall):
    # Only bind after verifying network isolation. The stall run has its
    # own listener and counters, never shared with the 42-case matrix.
    nameservers = re.findall(r'^[ \t]*nameserver[ \t]+(\S+)', Path('/etc/resolv.conf').read_text(), re.M)
    if set(nameservers) != {'127.0.0.1'}:
        raise Unsupported('loopback_nameserver_required')
    with socket.socket(type=socket.SOCK_DGRAM) as listener, ThreadPoolExecutor(max_workers=1) as pool:
        try:
            listener.bind(('127.0.0.1', 53))
        except OSError as error:
            raise Unsupported('private_dns_listener_unavailable') from error
        listener.settimeout(0.1)
        done = threading.Event()
        counts = Counter()

        def serve():
            while not done.is_set():
                try:
                    query, addr = listener.recvfrom(4096)
                except TimeoutError:
                    continue
                witness, response = dns_response(query, stall=stall)
                if witness:
                    counts[witness] += 1
                if response is not None:
                    listener.sendto(response, addr)

        worker = pool.submit(serve)
        try:
            yield counts
        finally:
            done.set()
            worker.result()


def fixture(root, profile):
    for subdir in ('project/.git', 'config/tirith', 'state/tirith', 'data', 'tmp', 'cache'):
        (root / subdir).mkdir(parents=True)
    env = {'PATH': PATH, 'HOME': str(root), 'TMPDIR': str(root / 'tmp'), 'NO_COLOR': '1',
           'TIRITH_SESSION_ID': 'inv07-contract', 'TIRITH_LOG': '1', 'TIRITH_AUDIT_DEBUG': '1',
           'RES_OPTIONS': 'attempts:1 timeout:1'}
    for kind in ('config', 'state', 'data', 'cache'):
        env[f'XDG_{kind.upper()}_HOME'] = str(root / kind)
    policy = f'''policy_fetch_fail_mode: open
threat_intel:
  auto_update_hours: {int(profile == 'refresh')}
  osv_enabled: {'true' if profile in ('miss', 'hit', 'advisory') else 'false'}
  deps_dev_enabled: false
'''
    if profile == 'url':
        policy += '  google_safe_browsing_key: fixture-only\n'
    if profile in ('policy', 'sinks'):
        policy += f'''dlp_custom_patterns: ['{REVIEW_MARKER}']
custom_rules:
  - id: offline-review
    pattern: '^{REVIEW}$'
    title: Review required
    severity: medium
    context: [exec]
'''
    if profile == 'policy':
        policy += (f'policy_server_url: https://{SINK}:{PORTS["policy"]}\n'
                   'policy_server_api_key: fixture-only\n'
                   'allow_bypass_env_noninteractive: false\n')
    if profile == 'sinks':
        # The ambient pair also selects legacy policy. That client refuses
        # plaintext *before* connect, even with the test's HTTP opt-in. Only
        # the actual audit drainer can reach this port. Use no real key.
        env.update(TIRITH_ALLOW_HTTP='1', TIRITH_SERVER_URL=f'http://{SINK}:{PORTS["audit"]}',
                   TIRITH_API_KEY='fixture-only')
        policy += f'webhooks:\n  - url: https://{SINK}:{PORTS["webhook"]}/event\n    min_severity: medium\n'
    path = root / 'config/tirith/policy.yaml'
    path.write_text(policy)
    if profile in ('hit', 'advisory'):
        cache = root / 'state/tirith/threatdb-api-cache'
        cache.mkdir()

        def seed(kind, key, value):
            digest = hashlib.sha256(f'{kind}:{key}'.encode()).hexdigest()[:32]
            envelope = {'fetched_at': int(time.time()), 'value': value}
            (cache / f'{kind}-{digest}.json').write_text(json.dumps(envelope))

        vulns = []
        if profile == 'advisory':
            vulns.append({'id': 'INV07-LOCAL-ONLY'})
            seed('kev', 'active', [])
        # These controls represent a complete response, not an older cache
        # whose writer did not record whether the provider had another page.
        seed('osv', f'pypi:{PACKAGE}:9.9.9',
             {'vulns': vulns, 'truncated': False, 'has_more_pages': False})
    return env, path


def snapshot_cache(root):
    cache = root / 'state/tirith/threatdb-api-cache'
    return {path.name: path.read_bytes() for path in cache.glob('*.json')}


def expectation(profile):
    if profile in ('hit', 'refresh'):
        return 0, 'allow', []
    if profile == 'miss':
        return 2, 'warn', ['package_lookup_incomplete']
    if profile == 'advisory':
        return 1, 'block', ['threat_osv_vulnerable']
    if profile == 'url':
        return 1, 'block', ['plain_http_to_sink', 'analysis_incomplete']
    return 2, 'warn', ['custom_rule_match']


def expected_gap(mode):
    if mode == 'dns-stall':
        return 'deadline_exhausted'
    return 'transport_failed' if mode == 'online' else 'offline'


def decision(root, profile, mode, policy_path, receipt, result, row, *, bypass=False):
    code, action, rules = expectation(profile)
    require(result.returncode == code, 'wrong_check_exit')
    log = (root / 'data/tirith/log.jsonl').read_bytes()
    event = json.loads(log)
    require(event['entry_type'] == 'verdict' and event['session_id'] == 'inv07-contract'
            and event['action'] == action.title() and sorted(event['rule_ids']) == sorted(rules)
            and event['interactive'] is receipt, 'wrong_audit_decision')
    # An ordinary local fallback has the client's config path, NEVER the
    # daemon's. A successful Unix socket connect alone is not a response.
    require(event['policy_path'] == str(policy_path), 'wrong_authority_or_local_fallback')
    if profile in ('policy', 'sinks'):
        # Only the credited policy knows the marker. A daemon client can
        # withhold the preview, but no field may retain it, even JSON-escaped.
        require(REVIEW_MARKER.encode() not in log
                and (b'\\u' not in log or REVIEW_MARKER not in json.dumps(event)), 'audit_marker_exposed')
    if profile == 'sinks':
        queue = (root / 'state/tirith/audit-queue.jsonl').read_bytes()
        require(queue == log and event['command_redacted'].startswith('echo '), 'redacted_queue_missing')
        row['queued_redacted'] = True
    if not receipt:
        verdict = json.loads(result.stdout)
        require(verdict['policy_path_used'] == str(policy_path), 'wrong_authority_or_local_fallback')
        if bypass:
            require(verdict['bypass_requested'] is True, 'missing_bypass_request')
        findings = verdict['findings']
        require(verdict['action'] == action and verdict['bypass_honored'] is False
                and sorted(f['rule_id'] for f in findings) == sorted(rules), 'wrong_verdict')
        if profile == 'miss':
            reasons = [name for name, text in GAP_TEXT.items() if text in findings[0]['description']]
            require(findings[0]['severity'] == 'MEDIUM' and reasons == [expected_gap(mode)],
                    'wrong_gap_reason')
            row['gap_reason'] = reasons[0]
        if profile == 'advisory':
            require('INV07-LOCAL-ONLY' in findings[0]['description'], 'cache_hit_not_witnessed')
        if profile == 'url':
            gap = next(f for f in findings if f['rule_id'] == 'analysis_incomplete')
            reason = gap['description']
            # The single NXDOMAIN origin is unverified, never a provider request.
            expected = 'DNS classification failed' if mode == 'online' else 'offline mode forbids DNS and HTTP'
            conflict = 'offline mode' if mode == 'online' else 'DNS classification failed'
            require(gap['severity'] == 'HIGH' and 'Safe Browsing' in reason and expected in reason
                    and conflict not in reason and 'URL lookup' not in reason, 'url_gap_not_disclosed')
    row['decision'] = action
    row['rules'] = rules
    if profile == 'policy':
        row['policy_source'] = 'local_not_remote'


def _communicate_sinks(proc, data, traces, timeout):
    import ctypes
    import fcntl

    # As in the Rust combined control, hold publication, not the network.
    # The CLI is still waiting for its command on stdin. Fill its stdout
    # pipe before supplying that command; it dispatches both sinks before
    # writing JSON. The subsequent webhook wait does NOT join the drainer.
    deadline = time.monotonic() + timeout
    padding = bytes(fcntl.fcntl(proc.stdout, fcntl.F_SETPIPE_SZ, 1))
    writer = os.open(f'/proc/self/fd/{proc.stdout.fileno()}', os.O_WRONLY | os.O_NONBLOCK)
    with os.fdopen(writer, 'wb', buffering=0) as pipe:
        require(pipe.write(padding) == len(padding), 'sink_publication_failed')

    # Watch before dispatch, then check the predicate before each wait.
    # Only trace writes wake us; a closed stdout before release is failure.
    libc = ctypes.CDLL(None)
    changes = libc.inotify_init1(os.O_CLOEXEC | os.O_NONBLOCK)
    require(changes >= 0, 'sink_publication_failed')
    with os.fdopen(changes, 'rb', buffering=0) as events:
        modify = 0x00000002  # IN_MODIFY
        require(libc.inotify_add_watch(changes, os.fsencode(traces), modify) >= 0, 'sink_publication_failed')
        watch = select.poll()
        watch.register(changes, select.POLLIN)
        watch.register(proc.stdout, 0)  # POLLHUP / POLLERR, not our padding
        proc.stdin.write(data)
        proc.stdin.close()
        proc.stdin = None  # communicate must not flush the closed pipe
        while not _sinks_started(traces, proc.pid):
            remaining = deadline - time.monotonic()
            if remaining <= 0 or not (ready := watch.poll(int(remaining * 1000))):
                raise subprocess.TimeoutExpired([], timeout)
            require(ready == [(changes, select.POLLIN)], 'sink_publication_failed')
            events.read(4096)
        require(proc.poll() is None, 'sink_publication_failed')

    # Publication and teardown share the original CLI watchdog. The full
    # terminal traces, verdict and redacted queue still decide admission.
    out, err = proc.communicate(timeout=max(0, deadline - time.monotonic()))
    require(out.startswith(padding), 'sink_publication_failed')
    return out[len(padding):], err


def drive_case(binary, root, row, route, profile, mode, queries):
    env, policy = fixture(root, profile)
    stall = mode == 'dns-stall'
    if stall:
        # A short libc timeout must not stand in for the provider deadline.
        env['RES_OPTIONS'] = 'attempts:1 timeout:5'
        row['limit_ms'] = STALL_LIMIT_MS
    before = snapshot_cache(root)
    cwd = root / 'project'
    env['TIRITH_OFFLINE'] = '1' if mode == 'env' else '0'
    command = {'hit': INSTALL, 'miss': INSTALL, 'advisory': INSTALL,
               'url': 'curl http://offline-contract.example/script.sh',
               'refresh': 'echo ready'}.get(profile, REVIEW)
    receipt = route == 'receipt'
    stages = row['stages']

    def run(name, args, data=b''):
        prior = queries[profile]
        if stall:
            started = time.monotonic_ns()
        with subprocess.Popen([binary, *args], cwd=cwd, env=env, stdin=subprocess.PIPE,
                              stdout=subprocess.PIPE, stderr=subprocess.PIPE, start_new_session=stall) as proc:
            stages[name] = {'pid': proc.pid}
            timeout = 15
            if stall:
                timeout = max(0, STALL_LIMIT_MS / 1000 - (time.monotonic_ns() - started) / 1e9)
            try:
                if profile == 'sinks' and mode == 'online':
                    try:
                        out, err = _communicate_sinks(proc, data, root.parent, timeout)
                    except (Invalid, OSError) as error:
                        proc.kill()
                        raise Invalid('sink_publication_failed') from error
                else:
                    out, err = proc.communicate(data, timeout=timeout)
            except subprocess.TimeoutExpired:
                if stall:
                    # Close the whole private process group, even if a child
                    # kept the pipes open after the CLI itself exited.
                    try:
                        os.killpg(proc.pid, signal.SIGKILL)
                        proc.wait(timeout=1)
                    except (ProcessLookupError, subprocess.TimeoutExpired):
                        pass  # Cleanup cannot replace the original deadline.
                    raise Invalid('dns_stall_timeout') from None
                proc.kill()
                raise Invalid('cli_timeout') from None
            else:
                stages[name]['exit'] = proc.returncode
            finally:
                if stall:
                    stages[name]['elapsed_ms'] = (time.monotonic_ns() - started) // 1_000_000
                if profile in ('miss', 'url'):
                    # Only the authority may have an IP socket. A client's fallback
                    # cannot qualify even when it produces the same DNS question.
                    authority = 'server' if route == 'daemon' else name
                    field = 'dns_unanswered' if stall else 'dns_nxdomain'
                    stages[authority][field] = queries[profile] - prior
            # Keep command text, receipt frames, and diagnostics private.
            return subprocess.CompletedProcess([], proc.returncode, out, err)

    check = ['check', '--shell', 'posix']
    if mode == 'flag':
        check.append('--offline')
    if receipt:
        pid = str(os.getpid())
        registration = run('register', ['__execution-receipt', 'register', '--family', 'zsh', '--shell-pid', pid])
        require(registration.returncode == 0 and re.fullmatch(rb'[0-9a-f]{64}\n', registration.stdout),
                'registration_refused')
        env.update(_TIRITH_RECEIPT_INSTANCE=registration.stdout.decode().strip(),
                   _TIRITH_RECEIPT_SHELL_PID=pid, _TIRITH_RECEIPT_FAMILY='zsh', _TIRITH_HOOK='1')
        check += ['--interactive', '--approval-check', '--execution-receipt', 'zsh', '--', command]
        preflight = run('preflight', check)
        decision(root, profile, mode, policy, True, preflight, row)
        armed = re.fullmatch(rb'TIRITH_EXECUTION_RECEIPT=([0-9a-f]{64})\n', preflight.stdout)
        require(armed, 'receipt_not_armed')
        del env['_TIRITH_HOOK']
        # There is no consume --offline. In the flag case DO NOT repair a
        # lost preflight decision by setting TIRITH_OFFLINE at consumption.
        consumed = run('consume', ['__execution-receipt', 'consume', '--channel', 'zsh'],
                       armed[1] + b'\n' + command.encode())
        row['consumption'] = ('committed' if consumed.returncode == 0 and not consumed.stdout
                              else 'decision_changed' if b'fresh shell decision changed' in consumed.stderr
                              else 'refused')
    else:
        check += ['--json', '--non-interactive']
        if route == 'daemon':
            # Give the server the opposite ambient setting. Only the request
            # may select online/offline; only the server sees this policy.
            server_policy = root / 'server/tirith/policy.yaml'
            server_policy.parent.mkdir(parents=True)
            policy.rename(server_policy)
            # A missing client policy would independently schedule a download
            # before consulting the daemon. Keep its own local fallback distinct.
            policy.write_text('threat_intel:\n  auto_update_hours: 0\n')
            server_env = dict(env, XDG_CONFIG_HOME=str(root / 'server'),
                              TIRITH_OFFLINE='1' if mode == 'online' else '0')
            bypass = profile == 'policy' and mode == 'flag'
            if bypass:
                # Exercise discovery before a denied bypass as well as the
                # ordinary engine discovery. The server itself has no bypass.
                env['TIRITH'] = '0'
            with subprocess.Popen([binary, 'daemon', 'start'], cwd=cwd, env=server_env, stdin=subprocess.DEVNULL,
                                  stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL) as server:
                stages['server'] = {'pid': server.pid}
                try:
                    deadline = time.monotonic() + 5
                    while not (root / 'state/tirith/daemon.sock').is_socket():
                        require(server.poll() is None and time.monotonic() < deadline, 'daemon_unavailable')
                        time.sleep(0.01)
                    result = run('check', check, command.encode())
                    decision(root, profile, mode, server_policy, False, result, row, bypass=bypass)
                except Invalid as error:
                    # A second watchdog during teardown must not mask the first.
                    row['failures'].append(str(error))
                finally:
                    server.terminate()
                    try:
                        stages['server']['exit'] = server.wait(timeout=5)
                    except subprocess.TimeoutExpired:
                        server.kill()
                        raise Invalid('daemon_teardown_timeout') from None
        else:
            result = run('check', [*check, '--no-daemon'], command.encode())
            decision(root, profile, mode, policy, False, result, row)
    require(snapshot_cache(root) == before, 'cache_mutated')


def drive(binary, root, *, stall):
    os.umask(0o077)
    require_isolation()
    loopback_control()
    results = []
    cases = {STALL_CASE: STALL_SPEC} if stall else CASES
    with local_resolver(stall=stall) as queries:
        for index, (case, spec) in enumerate(cases.items()):
            row = {'case': case, 'stages': {}, 'failures': []}
            try:
                drive_case(binary, root / str(index), row, *spec, queries)
            except Invalid as error:
                row['failures'].append(str(error))
            except (OSError, ValueError, KeyError, TypeError, AttributeError) as error:
                row['failures'].append('invalid_observation_' + type(error).__name__)
            results.append(row)
    require_isolation()
    print(json.dumps({'driver': os.getpid(), 'results': results}))


# strace follows the Python parent so it stays the registered direct parent of
# Tirith. -ff separates concurrent threads and waits for detached updater execs.
# Never trace read/write/send buffers; all input fds are files, pipes or null,
# so even a UDP send must first create a socket. execve arguments are raw pointers.
SPAWN = re.compile(r'^(?:clone3?|vfork|fork)\(.*\)\s+=\s+(\d+)$', re.M)
EXIT = re.compile(r'\+\+\+ exited with (\d+) \+\+\+\s*\Z')


def _effects(text):
    counters = Counter()
    for line in text.splitlines():
        if line.startswith(('execve(', 'execveat(')):
            counters['exec'] += 1
        elif line.startswith('socket(') and not line.startswith(('socket(AF_UNIX,', 'socket(AF_NETLINK,')):
            counters['network_socket'] += 1
            if 'SOCK_DGRAM' in line:
                counters['datagram'] += 1
        elif (line.startswith('bind(') and '127.0.0.1' in line and 'htons(53)' in line
              and line.endswith('= 0')):
            counters['dns_listener'] += 1
        elif line.startswith('connect('):
            if 'AF_UNIX' in line:
                if '/daemon.sock"' in line and line.endswith('= 0'):
                    counters['daemon_connect'] += 1
                continue
            counters['network_connect'] += 1
            if '127.0.0.1' in line and line.endswith('= 0'):
                counters['loopback_success'] += 1
            if 'htons(53)' in line:
                counters['dns_connect'] += 1
            for kind, port in PORTS.items():
                if SINK in line and f'htons({port})' in line:
                    counters[kind + '_connect'] += 1
        elif 'PR_SET_NAME, "tirith-audit-dr' in line:
            counters['audit_worker'] += 1
    return counters, list(map(int, SPAWN.findall(text)))


def task(text):
    end = EXIT.search(text)
    require(end, 'unterminated_trace')
    return int(end[1]), *_effects(text)


def _sinks_started(traces, pid):
    # Live readiness only. Previous cases share the directory, and reqwest
    # can connect on a child of the named drainer, not the drainer itself.
    pending = [(pid, False)]
    seen = set()
    audit = webhook = False
    while pending:
        tid, draining = pending.pop()
        require(tid not in seen, 'missing_or_duplicate_task')
        seen.add(tid)
        try:
            text = (traces / f'trace.{tid}').read_text(errors='replace')
        except FileNotFoundError:
            continue  # clone can be visible before the new task's trace
        # Never follow a half-written PID or credit a partial syscall.
        io, children = _effects(text[:text.rfind('\n') + 1])
        draining = draining or (tid != pid and bool(io['audit_worker']))
        if draining:
            audit |= bool(io['audit_connect'])
        else:
            webhook |= bool(io['webhook_connect'])
        if audit and webhook:
            return True
        pending.extend((child, draining) for child in children)
    return False


def observe(tasks, pid, seen):
    require(pid not in seen and pid in tasks, 'missing_or_duplicate_task')
    seen.add(pid)
    status, counts, children = tasks[pid]
    total = counts.copy()
    for child in children:
        child_status, child_counts = observe(tasks, child, seen)
        if tasks[child][1]['exec']:
            total['child_exec'] += 1
            if child_status == 1 and child_counts['network_socket']:
                total['failed_network_child'] += 1
        total.update(child_counts)
    return status, total


def qualify(row, state):
    stall = row['case'] == STALL_CASE
    route, profile, mode = STALL_SPEC if stall else CASES[row['case']]
    failed = row['failures']
    stages = row['stages']
    expected = {'receipt': {'register', 'preflight', 'consume'}, 'daemon': {'server', 'check'},
                'cli': {'check'}}[route]
    code, action, rules = expectation(profile)
    if (set(stages) != expected or row.get('decision') != action or row.get('rules') != rules
            or stages['preflight' if route == 'receipt' else 'check']['exit'] != code):
        failed.append('missing_stage_or_decision')
        return
    if profile == 'miss' and route != 'receipt' and row.get('gap_reason') != expected_gap(mode):
        failed.append('wrong_gap_reason')
    if stall:
        elapsed = stages['check'].get('elapsed_ms')
        if row.get('limit_ms') != STALL_LIMIT_MS or type(elapsed) is not int or not 0 < elapsed < STALL_LIMIT_MS:
            failed.append('dns_stall_out_of_bounds')
    if profile == 'sinks' and row.get('queued_redacted') is not True:
        failed.append('redacted_queue_missing')
    if profile == 'policy' and row.get('policy_source') != 'local_not_remote':
        failed.append('missing_policy_fallback')
    if route == 'daemon' and (stages['server']['exit'] != 0 or not stages['check']['io']['daemon_connect']):
        failed.append('daemon_not_observed')
    if route == 'receipt' and row.get('consumption') != 'committed':
        failed.append('consume_not_committed')
    for name, stage in stages.items():
        io = stage['io']
        refresh = profile == 'refresh' and mode == 'online'
        workers = int(refresh or stall)
        if io['exec'] != 1 + workers or io['child_exec'] != workers:
            failed.append(name + '_unexpected_worker_count')
        client = route == 'daemon' and name == 'check'
        if mode in ('flag', 'env') or name == 'register' or profile in ('hit', 'advisory') or client:
            if (io['network_socket'] or io['network_connect'] or io['audit_worker']
                    or stage.get('dns_nxdomain') or stage.get('dns_unanswered')):
                failed.append(name + '_unexpected_network')
            if profile in ('miss', 'url') and not client and type(stage.get('dns_nxdomain')) is not int:
                failed.append(name + '_wrong_dns_control')
        elif profile in ('miss', 'url'):
            count = stage.get('dns_unanswered' if stall else 'dns_nxdomain')
            if not (io['network_socket'] and io['datagram'] and type(count) is int and count > 0):
                failed.append(name + '_lookup_not_observed')
            if ('dns_nxdomain' if stall else 'dns_unanswered') in stage:
                failed.append(name + '_wrong_dns_control')
        elif profile == 'policy' and not io['policy_connect']:
            failed.append(name + '_policy_not_observed')
        elif profile == 'sinks':
            if not (io['webhook_connect'] and io['audit_connect'] and io['audit_worker']):
                failed.append('missing_sink_control')
        elif refresh and not io['failed_network_child']:
            failed.append('refresh_attempt_not_observed')
    # Inspect timestamps after the tracer has waited for *all* descendants.
    for path in ('threatdb-spawned-at', 'threatdb-next-check-at'):
        stamp = state / path
        if profile == 'refresh' and mode == 'online':
            if not stamp.is_file() or not stamp.read_bytes().strip().isdigit():
                failed.append('missing_' + path)
        elif stamp.exists():
            failed.append('unexpected_' + path)


def evaluate(root, observations, report, *, stall=False):
    rows = observations['results']
    cases = [row['case'] for row in rows]
    if stall:
        require(cases == [STALL_CASE], 'missing_dns_stall_control')
    else:
        require(cases == list(CASES) and len(rows) == 42, 'incomplete_case_matrix')

    # Retain the driver's normalized observations even when trace admission
    # fails. PIDs are private; missing exit and I/O evidence is not zero.
    stages = [(stage.pop('pid'), stage) for row in rows for stage in row['stages'].values()]
    if stall:
        report['dns_stall_control'] = rows[0]
    else:
        report['results'] = rows
    for row in rows:
        for failure in row['failures']:
            if failure in ('cli_timeout', 'daemon_teardown_timeout', 'dns_stall_timeout', 'sink_publication_failed'):
                raise Invalid(failure)

    tasks = {int(path.suffix[1:]): task(path.read_text(errors='replace')) for path in root.glob('trace.*')}
    driver = observations['driver']
    require(driver in tasks, 'driver_trace_missing')
    status, probe, direct = tasks[driver]
    require(probe['dns_listener'] == 1, 'dns_listener_not_observed')
    require(status == 0 and probe['loopback_success'] == 2 and probe['datagram'] == 3,
            'loopback_control_not_observed')
    seen = {driver}
    for pid, stage in stages:
        require(pid in direct, 'not_direct_child')
        status, io = observe(tasks, pid, seen)
        require(status == stage['exit'], 'trace_status_mismatch')
        stage['io'] = io
    for index, row in enumerate(rows):
        qualify(row, root / str(index) / 'state/tirith')
    # The isolation snapshots and DNS worker must not open their own IP
    # sockets. The worker answers on the driver's observed loopback listener.
    for pid in direct:
        if pid not in seen:
            _, counts = observe(tasks, pid, seen)
            require(not counts['network_socket'], 'unattributed_network')
    require(seen == tasks.keys(), 'orphaned_trace')


def digest(path):
    with path.open('rb') as stream:
        return hashlib.file_digest(stream, 'sha256').hexdigest()


@contextmanager
def _traced(root, driver, *, prefix=(), name='trace'):
    # The group owns namespace setup and the tracer. EXITKILL owns every
    # followed tracee, including the stall CLI after it starts a new session.
    command = [*prefix, 'strace', '-ff', '--kill-on-exit', '-q', '-s', '160', '-o', root / name,
               '-e', 'trace=%process,socket,connect,bind,prctl', '-e', 'raw=execve,execveat',
               '--', *driver]
    with subprocess.Popen(command, cwd=root, env={'PATH': PATH, 'HOME': str(root), 'LC_ALL': 'C'},
                          stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                          start_new_session=True) as proc:
        try:
            yield proc
        finally:
            # Never signal a group by a leader PID we have already reaped.
            if proc.returncode is None:
                try:
                    os.killpg(proc.pid, signal.SIGKILL)
                except ProcessLookupError:
                    pass


def _require_trace_cleanup(root):
    # Probe the actual options and ptrace permission, not a version string.
    # Keep probe files out of the matrix's trace.* observations.
    reason = 'strace_kill_on_exit_unavailable'
    try:
        with _traced(root, ['/bin/true'], name='probe') as proc:
            _, errors = proc.communicate(timeout=3)
    except (OSError, subprocess.TimeoutExpired) as error:
        raise Unsupported(reason) from error
    if proc.returncode or errors or not any(root.glob('probe.*')):
        raise Unsupported(reason)


def trace(args, binary, harness, report, *, stall):
    # These changes apply ONLY to a fresh network namespace and private
    # mounts. Never write host/container resolver files or adjust an existing
    # namespace's port threshold. Drop capabilities before tracing.
    prefix = [] if args.isolated else [
        'unshare', '--user', '--map-root-user', '--net', '--mount', '--propagation', 'private',
        '--', '/bin/sh', '-ec',
        'ip link set dev lo up; mount --bind ./resolv.conf /etc/resolv.conf; '
        'read first < /proc/sys/net/ipv4/ip_unprivileged_port_start; '
        'if [ "$first" -gt 53 ]; then echo 53 > /proc/sys/net/ipv4/ip_unprivileged_port_start; fi; '
        'exec setpriv --no-new-privs --bounding-set=-all --inh-caps=-all '
        '--ambient-caps=-all -- "$@"', 'offline-namespace']
    with tempfile.TemporaryDirectory(prefix='inv07-', dir='/tmp') as directory:
        root = Path(directory)
        if not stall:
            _require_trace_cleanup(root)
        if not args.isolated:
            (root / 'resolv.conf').write_text('nameserver 127.0.0.1\n')
        driver = [sys.executable, '-I', '-B', harness, '--drive-stall' if stall else '--drive', binary, root]
        with _traced(root, driver, prefix=prefix) as proc:
            out, errors = proc.communicate(timeout=25 + LATE_LOOKUP_SECONDS if stall else 180)
        if proc.returncode == 77:
            raise Unsupported(json.loads(out)['unsupported'])
        if proc.returncode and not list(root.glob('trace.*')):
            raise Unsupported('namespace_or_trace_unavailable')
        require(proc.returncode == 0 and not errors, 'trace_or_driver_failure')
        evaluate(root, json.loads(out), report, stall=stall)


def certify(args, report):
    if sys.platform != 'linux':
        raise Unsupported('linux_required')
    tools = ['strace', 'ip'] + ([] if args.isolated else ['unshare', 'mount', 'setpriv'])
    if any(not shutil.which(tool, path=PATH) for tool in tools):
        raise Unsupported('namespace_or_trace_tool_missing')
    binary = args.binary.resolve(strict=True)
    harness = Path(__file__).resolve()
    report.update(binary_sha256=digest(binary), harness_sha256=digest(harness), arch=os.uname().machine)
    trace(args, binary, harness, report, stall=False)
    report['loopback_control'] = 'http_and_udp_observed'
    # Run separately so even a watchdog kill cannot erase the matrix traces.
    trace(args, binary, harness, report, stall=True)
    require(digest(binary) == report['binary_sha256'] and digest(harness) == report['harness_sha256'],
            'inputs_changed')
    require(not any(row['failures'] for row in report['results'])
            and not report['dns_stall_control']['failures'], 'contract_failure')


def main():
    if len(sys.argv) == 4 and sys.argv[1] in ('--drive', '--drive-stall'):
        try:
            drive(Path(sys.argv[2]), Path(sys.argv[3]), stall=sys.argv[1] == '--drive-stall')
            return 0
        except Unsupported as error:
            print(json.dumps({'unsupported': str(error)}))
            return 77
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--binary', type=Path, required=True)
    parser.add_argument('--output', type=Path, required=True)
    parser.add_argument('--isolated', action='store_true', help='already in a disposable --network=none namespace')
    args = parser.parse_args()
    if sys.platform == 'linux':
        # The tracer is in a separate session. Unwind its owner on shutdown
        # too, including SIGTERM to the container's PID 1.
        def interrupted(signum, _frame):
            raise SystemExit(128 + signum)

        signal.signal(signal.SIGTERM, interrupted)
        signal.signal(signal.SIGHUP, interrupted)
    args.output.mkdir(mode=0o700, parents=True, exist_ok=False)
    report = {'schema_version': 1, 'scope': 'linux-offline-check-attempts', 'platform': sys.platform,
              'isolation': 'preexisting' if args.isolated else 'unshare', 'results': [],
              'workflow_event_revision': os.environ.get('GITHUB_SHA'), 'status': 'failed', 'passed': False}
    try:
        certify(args, report)
        report.update(passed=True, status='passed')
    except Unsupported as error:
        report.update(status='unsupported', failure=str(error))
    except Invalid as error:
        report['failure'] = str(error)
    except Exception as error:
        report['failure'] = type(error).__name__
    (args.output / 'report.json').write_text(json.dumps(report, indent=2) + '\n')
    print(json.dumps({'status': report['status'], 'cases': len(report['results']),
                      'failed': [row['case'] for row in report['results'] if row['failures']],
                      'dns_stall_control': report.get('dns_stall_control', {}).get('failures'),
                      'failure': report.get('failure')}))
    return 0 if report['passed'] else 1


if __name__ == '__main__':
    raise SystemExit(main())
