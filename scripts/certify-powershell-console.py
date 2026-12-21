#!/usr/bin/env python3
"""Drive the shipped PowerShell 7 hook through Windows ConPTY, not redirected stdin."""
import argparse
from contextlib import ExitStack, contextmanager
import ctypes as ct
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import platform
import re
import subprocess
import threading
import time
import traceback

ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location('native', ROOT / '.github/scripts/qualification-evidence.py')
native = importlib.util.module_from_spec(spec)
spec.loader.exec_module(native)
hook = native.script('certify-powershell-hook')
SHIPPED = ROOT / 'crates/tirith/assets/shell/lib/powershell-hook.ps1'


def digest(path):
    with path.open('rb') as stream:
        return hashlib.file_digest(stream, 'sha256').hexdigest()


def validate_cleanup(report):
    hook.require(all(report.get('cleanup', {}).get(key) is True for key in
                     ('leader_reaped', 'job_empty', 'console_closed', 'output_drained')),
                 'ConPTY cleanup unconfirmed')
    hook.require(native.positive(report.get('terminal_bytes')) and report['terminal_bytes'] <= hook.MAX_OUTPUT
                 and re.fullmatch('[0-9a-f]{64}', report.get('terminal_sha256', ''))
                 and int(report['terminal_sha256'], 16), 'missing ConPTY output evidence')


def validate_evidence(report):
    mark = hook.validate_console(report['console'], report['pid'], conpty=True)
    validate_cleanup(report['console']['reference'])
    validate_cleanup(report)
    hook.validate_editor(report.get('results'), report.get('final_effects'), conpty_mark=mark)
    hook.validate_interactions(report.get('interactions'))
    hook.validate_approval_windows(report.get('approval_windows'), report['pid'])


if os.name == 'nt':
    from ctypes import wintypes as w
    import msvcrt

    class Coord(ct.Structure):
        _fields_ = [('x', w.SHORT), ('y', w.SHORT)]

    class StartupInfoEx(ct.Structure):
        _fields_ = [('cb', w.DWORD), ('reserved', w.LPWSTR), ('desktop', w.LPWSTR), ('title', w.LPWSTR),
                    ('geometry_and_flags', w.DWORD * 8), ('show', w.WORD), ('reserved_size', w.WORD),
                    ('reserved_bytes', w.LPVOID), ('stdio', w.HANDLE * 3), ('attributes', w.LPVOID)]

    class ProcessInfo(ct.Structure):
        _fields_ = [('process', w.HANDLE), ('thread', w.HANDLE), ('pid', w.DWORD), ('tid', w.DWORD)]

    class JobLimits(ct.Structure):
        _fields_ = [('times', ct.c_int64 * 2), ('flags', w.DWORD), ('working_set', ct.c_size_t * 2),
                    ('active_limit', w.DWORD), ('affinity', ct.c_size_t), ('priority', w.DWORD),
                    ('scheduling', w.DWORD), ('io', ct.c_uint64 * 6), ('memory', ct.c_size_t * 4)]

    class Accounting(ct.Structure):
        _fields_ = [('times', ct.c_int64 * 4), ('faults', w.DWORD), ('total', w.DWORD),
                    ('active', w.DWORD), ('terminated', w.DWORD)]


def kernel32():
    if os.name != 'nt':
        raise hook.Unsupported('windows_conpty_required')
    kernel = ct.WinDLL('kernel32', use_last_error=True)
    if not hasattr(kernel, 'CreatePseudoConsole'):
        raise hook.Unsupported('conpty_unavailable')

    def checked(value, function, args):
        # Services can legitimately have NULL standard handles. GetStdHandle
        # reports failure with INVALID_HANDLE_VALUE, not NULL.
        if function is kernel.GetStdHandle:
            failed = value == w.HANDLE(-1).value
        else:
            failed = not value
        if failed:
            raise ct.WinError(ct.get_last_error())
        return value

    def bind(name, result, *args):
        function = getattr(kernel, name)
        function.restype, function.argtypes = result, args
        # BOOL and HRESULT are both c_long; CreatePseudoConsole succeeds on zero.
        if result is not None and name not in ('InitializeProcThreadAttributeList', 'CreatePseudoConsole',
                                               'WaitForSingleObject'):
            function.errcheck = checked

    ptr, size, handle, dword = w.LPVOID, ct.c_size_t, w.HANDLE, w.DWORD
    bind('CreatePseudoConsole', w.LONG, Coord, handle, handle, dword, ct.POINTER(handle))
    bind('ClosePseudoConsole', None, handle)
    bind('InitializeProcThreadAttributeList', w.BOOL, ptr, dword, dword, ct.POINTER(size))
    bind('UpdateProcThreadAttribute', w.BOOL, ptr, dword, size, ptr, size, ptr, ptr)
    bind('DeleteProcThreadAttributeList', None, ptr)
    bind('GetStdHandle', handle, dword)
    bind('SetStdHandle', w.BOOL, dword, handle)
    bind('CreateProcessW', w.BOOL, w.LPCWSTR, w.LPWSTR, ptr, ptr, w.BOOL, dword, ptr, w.LPCWSTR,
         ct.POINTER(StartupInfoEx), ct.POINTER(ProcessInfo))
    bind('CreateJobObjectW', handle, ptr, w.LPCWSTR)
    bind('SetInformationJobObject', w.BOOL, handle, dword, ptr, dword)
    bind('QueryInformationJobObject', w.BOOL, handle, dword, ptr, dword, ptr)
    bind('TerminateJobObject', w.BOOL, handle, w.UINT)
    bind('WaitForSingleObject', dword, handle, dword)
    bind('GetExitCodeProcess', w.BOOL, handle, ct.POINTER(dword))
    bind('CloseHandle', w.BOOL, handle)
    return kernel


@contextmanager
def _console_stdio(get_handle, set_handle):
    # Even with bInheritHandles=FALSE, Windows can duplicate a console
    # parent's redirected standard handles into a console child. Leave
    # STARTF_USESTDHANDLES off and let console attachment populate all
    # three empty slots before .NET first inspects them. SetStdHandle
    # changes the process table, not handle ownership. Launches here are
    # serial; the drain thread reads only its own pipe descriptor.
    with ExitStack() as restore:
        for slot in (-10, -11, -12):  # STD_INPUT_HANDLE, STD_OUTPUT_HANDLE, STD_ERROR_HANDLE
            original = get_handle(slot)
            if original is not None:
                set_handle(slot, None)
                restore.callback(set_handle, slot, original)
        yield


class Console:
    def __init__(self, path, report):
        self.path, self.report = path, report
        self.api = kernel32()
        self.console = w.HANDLE()
        self.trace = hook.TerminalTrace()
        self.screen = hook.Screen()
        self.read_error = None
        self.deadline = time.monotonic() + 120

    def drain(self, fd):
        # Keep draining after overflow, including during ClosePseudoConsole:
        # older Windows builds block the close while output is backpressured.
        try:
            while chunk := os.read(fd, 16384):
                if len(self.trace) + len(chunk) > hook.MAX_OUTPUT:
                    self.read_error = 'ConPTY output exceeded limit'
                elif not self.read_error:
                    self.trace.record(chunk, time.monotonic())
        except BrokenPipeError:
            pass
        except OSError as error:
            self.read_error = str(error)
        finally:
            os.close(fd)

    def close_console(self):
        if not self.console:
            return
        closer = threading.Thread(target=self.api.ClosePseudoConsole, args=(self.console,), daemon=True)
        closer.start()
        closer.join(5)
        self.reader.join(5)
        self.report['cleanup'].update(console_closed=not closer.is_alive(),
                                      output_drained=not self.reader.is_alive() and not self.read_error)
        self.report['terminal_bytes'] = len(self.trace)
        self.report['terminal_sha256'] = hashlib.sha256(self.trace).hexdigest()

    def terminate(self):
        # The hook itself starts a background job. Reaping just pwsh does not
        # prove that all processes which can touch the effect file are gone.
        self.api.TerminateJobObject(self.job, 1)
        cleanup = self.report['cleanup']
        cleanup['leader_reaped'] = self.api.WaitForSingleObject(self.process.process, 5000) == 0
        accounting = Accounting()
        deadline = time.monotonic() + 5
        while True:
            self.api.QueryInformationJobObject(self.job, 1, ct.byref(accounting), ct.sizeof(accounting), None)
            cleanup['job_empty'] = accounting.active == 0
            if cleanup['job_empty'] or time.monotonic() >= deadline:
                break
            time.sleep(.025)

    def start(self, stack, pwsh, env):
        api = self.api
        stack.callback(self.close_console)  # close input before the console, keep draining output
        with ExitStack() as ends:
            incoming, self.input = os.pipe()
            ends.callback(os.close, incoming)
            stack.callback(os.close, self.input)
            output, outgoing = os.pipe()
            ends.callback(os.close, outgoing)
            self.reader = threading.Thread(target=self.drain, args=(output,), daemon=True)
            self.reader.start()
            result = api.CreatePseudoConsole(Coord(hook.WIDTH, hook.HEIGHT), msvcrt.get_osfhandle(incoming),
                                             msvcrt.get_osfhandle(outgoing), 0, ct.byref(self.console))
            hook.require(result == 0, f'CreatePseudoConsole HRESULT {result:#x}')

        self.job = w.HANDLE(api.CreateJobObjectW(None, None))
        stack.callback(api.CloseHandle, self.job)
        limits = JobLimits(flags=0x2000)  # JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE
        api.SetInformationJobObject(self.job, 9, ct.byref(limits), ct.sizeof(limits))
        # Supply both attributes at creation. There is no running, unowned
        # interval in which the new shell can start a child outside our Job.
        size = ct.c_size_t()
        api.InitializeProcThreadAttributeList(None, 2, 0, ct.byref(size))
        hook.require(ct.get_last_error() == 122 and size.value, 'cannot size process attributes')
        attributes = ct.create_string_buffer(size.value)
        if not api.InitializeProcThreadAttributeList(attributes, 2, 0, ct.byref(size)):
            raise ct.WinError(ct.get_last_error())
        try:
            # PROC_THREAD_ATTRIBUTE_PSEUDOCONSOLE takes HPCON itself;
            # PROC_THREAD_ATTRIBUTE_JOB_LIST takes a pointer to a handle array.
            api.UpdateProcThreadAttribute(attributes, 0, 0x20016, self.console, ct.sizeof(w.HANDLE), None, None)
            api.UpdateProcThreadAttribute(attributes, 0, 0x2000d, ct.byref(self.job), ct.sizeof(w.HANDLE), None, None)
            startup = StartupInfoEx(cb=ct.sizeof(StartupInfoEx), attributes=ct.addressof(attributes))
            self.process = ProcessInfo()
            args = [str(pwsh), '-NoLogo', '-NoProfile', '-NoExit', '-File', str(self.path / 'init.ps1')]
            command = ct.create_unicode_buffer(subprocess.list2cmdline(args))
            block = ct.create_unicode_buffer(''.join(f'{key}={env[key]}\0' for key in sorted(env, key=str.upper)))
            with _console_stdio(api.GetStdHandle, api.SetStdHandle):
                # EXTENDED_STARTUPINFO_PRESENT | CREATE_UNICODE_ENVIRONMENT
                api.CreateProcessW(str(pwsh), command, None, None, False, 0x80400, block, str(self.path),
                                   ct.byref(startup), ct.byref(self.process))
                # Own the child even if restoring a parent stream fails.
                stack.callback(api.CloseHandle, self.process.process)
                stack.callback(self.terminate)
                api.CloseHandle(self.process.thread)
                self.report['pid'] = self.process.pid
        finally:
            api.DeleteProcThreadAttributeList(attributes)

    def is_running(self):
        return self.api.WaitForSingleObject(self.process.process, 0) == 258  # WAIT_TIMEOUT

    def wait_exit(self, seconds):
        # Observe the original process handle while the Job and console are
        # intact. The ExitStack's later forced cleanup cannot supply this proof.
        handle = self.process.process
        remaining = min(seconds, self.deadline - time.monotonic())
        result = self.api.WaitForSingleObject(handle, max(0, int(remaining * 1000)))
        if result == 0xffffffff:  # WAIT_FAILED
            raise ct.WinError(ct.get_last_error())
        hook.require(result == 0, 'PowerShell did not exit naturally')
        code = w.DWORD()
        self.api.GetExitCodeProcess(handle, ct.byref(code))
        hook.require(code.value == 0, f'abnormal PowerShell exit: {code.value}')

    def wait(self, predicate, event):
        deadline = min(self.deadline, time.monotonic() + 30)
        while time.monotonic() < deadline:
            hook.require(not self.read_error, self.read_error)
            if predicate():
                return
            hook.require(self.is_running(), 'PowerShell exited before ' + event)
            time.sleep(.025)
        raise ValueError('native event not observed: ' + event)

    def send(self, keys):
        data = keys.encode('utf-8')
        hook.require(os.write(self.input, data) == len(data), 'short ConPTY input write')


def certify(args, report):
    if os.name != 'nt':
        raise hook.Unsupported('windows_conpty_required')
    binary, pwsh, source = (p.resolve(strict=True) for p in (args.binary, args.powershell, args.hook))
    hook.require(source == SHIPPED.resolve(strict=True), 'qualification requires the shipped hook')
    inputs = {'binary_sha256': binary, 'powershell_sha256': pwsh, 'hook_sha256': source,
              'harness_sha256': Path(__file__), 'fixture_sha256': Path(hook.__file__)}
    report.update({key: digest(path) for key, path in inputs.items()})
    root = args.output.resolve()

    def run(path, env, data, reference=None):
        terminal = Console(path, data)
        try:
            with ExitStack() as handles:
                terminal.start(handles, pwsh, env)
                hook.exercise_editor(terminal, data, terminal.process.pid, reference, conpty=True)
        finally:
            data['final_effects'] = hook.effects(path)

    reference = report['editor_reference'] = {'results': [], 'cleanup': {}}
    path, env, _ = hook.editor_fixture(root, 'editor-reference', pwsh)
    run(path, env, reference)
    validate_cleanup(reference)
    path, env, executable = hook.editor_fixture(root, 'interactive', pwsh, binary, source, synchronize=True)
    report['approval_windows'] = []
    hook.require(digest(executable) == report['binary_sha256'], 'staged binary differs from candidate')
    run(path, env, report, reference)
    finish_evidence(report, inputs, executable)


def finish_evidence(report, inputs, executable):
    validate_evidence(report)
    hook.require(all(digest(path) == report[key] for key, path in inputs.items())
                 and digest(executable) == report['binary_sha256'], 'native inputs changed')
    # A late input mismatch still needs the reference progress in the failure
    # record. Success already carries the paired samples in each edit.
    del report['editor_reference']


def failure_context(error, report):
    # The native batch discards fixture files. Give it source coordinates
    # and progress counters, never an exception message, path or screen.
    source, line = 'unknown', 0
    for frame, number in traceback.walk_tb(error.__traceback__):
        code = frame.f_code
        if code.co_filename == __file__:
            source, line = 'console', number
        elif code.co_filename == hook.__file__ and code.co_name != 'require':
            source, line = 'hook', number
    reference = report.get('editor_reference', {})
    return {'source': source, 'line': line, 'reference': len(reference.get('results', [])),
            'interactions': len(report.get('interactions', []))}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--binary', type=Path, required=True)
    parser.add_argument('--powershell', type=Path, required=True)
    parser.add_argument('--hook', type=Path, required=True)
    parser.add_argument('--output', type=Path, required=True)
    args = parser.parse_args()
    args.output.mkdir(mode=0o700, parents=True, exist_ok=False)
    report = {'schema_version': 1, 'platform': platform.platform(), 'scope': 'windows-conpty-psreadline',
              'workflow_event_revision': os.environ.get('GITHUB_SHA'), 'clipboard': 'private-text-fixture',
              'results': [], 'cleanup': {}, 'passed': False, 'status': 'failed'}
    summary = {'report': str(args.output / 'report.json')}
    try:
        certify(args, report)
        report.update(passed=True, status='passed')
    except Exception as error:
        if isinstance(error, hook.Unsupported):
            report['status'] = 'unsupported'
        report['failure'] = str(error)[:2048]
        summary['diagnostic'] = failure_context(error, report)
    finally:
        hook.write_json(args.output / 'report.json', report)
    print(json.dumps(dict(summary, status=report['status'], cases=len(report['results']))))
    return 0 if report['passed'] else 1


if __name__ == '__main__':
    raise SystemExit(main())
