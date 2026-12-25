#!/usr/bin/env python3
"""Exercise a pinned PowerShell hook in disposable native processes and terminals.

POSIX PTY checks require Python os.waitid with WNOWAIT (Python 3.13+ on macOS).
"""
import argparse
import base64
import codecs
from collections import deque
from contextlib import contextmanager
import errno
import hashlib
import json
import os
from pathlib import Path
import platform
import re
import select
import shlex
import signal
import subprocess
import threading
import time
import traceback
import unicodedata

MAX_OUTPUT = 2 * 1024 * 1024


def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def quote(value):
    return "'" + str(value).replace("'", "''") + "'"


def write_json(path, value):
    path.write_text(json.dumps(value, indent=2) + '\n')


def report_location(requested, written):
    # The native caller binds the exact path it supplied. Resolving a Windows
    # temporary directory can expand a short name or change its case.
    selected = requested.absolute() / 'report.json'
    require(selected.samefile(written), 'report destination changed')
    return str(selected)


def fixture(root, name, binary):
    path = root / name
    path.mkdir(mode=0o700)
    (path / '.git').mkdir()  # Never discover a policy outside this disposable fixture.
    (path / 'bin').mkdir()
    executable = path / 'bin' / ('tirith.exe' if os.name == 'nt' else 'tirith')
    if binary is not None:
        if os.name == 'nt':
            import shutil
            shutil.copyfile(binary, executable)
        else:
            executable.symlink_to(binary)
    env = {k: os.environ[k] for k in ('SystemRoot', 'WINDIR', 'COMSPEC', 'PATHEXT') if k in os.environ}
    env.update({
        'HOME': str(path), 'USERPROFILE': str(path),
        'PATH': str(path / 'bin') + os.pathsep + (str(Path(env.get('SystemRoot', 'C:/Windows')) / 'System32') if os.name == 'nt' else '/usr/bin:/bin'),
        'TMPDIR': str(path), 'TEMP': str(path), 'TMP': str(path),
        'XDG_CONFIG_HOME': str(path / 'config'), 'XDG_DATA_HOME': str(path / 'data'),
        'XDG_STATE_HOME': str(path / 'state'), 'XDG_CACHE_HOME': str(path / 'cache'),
        'APPDATA': str(path / 'appdata'), 'LOCALAPPDATA': str(path / 'localappdata'),
        'TIRITH_LOG': '0', 'TIRITH_OFFLINE': '1', 'TERM': 'xterm-256color',
        'POWERSHELL_TELEMETRY_OPTOUT': '1', 'POWERSHELL_UPDATECHECK': 'Off',
    })
    return path, env, executable


# File appearance is the observation barrier. Set-Content can expose the
# destination while it is still empty. Only the rolling prompt is replaced.
WRITE_PROBE = r"""
function global:Write-Probe($Name, $Value, [switch]$Replace) {
    $ErrorActionPreference = 'Stop'
    $dest = [IO.Path]::Combine($global:ProbeRoot, "$Name.json")
    [IO.File]::WriteAllText("$dest.tmp", (ConvertTo-Json -Compress -InputObject $Value))
    if ($Replace) { [IO.File]::Move("$dest.tmp", $dest, $true) }
    else { [IO.File]::Move("$dest.tmp", $dest) }
}
"""


def state_script(hook, executable, output):
    return (
        "Import-Module PSReadLine -ErrorAction Stop; "
        "$before=(Get-PSReadLineKeyHandler -Chord Enter).Function; "
        "$pasteBefore=(Get-PSReadLineKeyHandler -Chord Ctrl+v).Function; . " + quote(hook) +
        " -TirithExecutable " + quote(executable) + "; "
        "$global:ProbeRoot = " + quote(output.parent) + "; " + WRITE_PROBE +
        "Write-Probe " + quote(output.stem) + " ([pscustomobject]@{version=$PSVersionTable.PSVersion.ToString();"
        "user_interactive=[Environment]::UserInteractive;input_redirected=[Console]::IsInputRedirected;output_redirected=[Console]::IsOutputRedirected;before=$before;"
        "after=(Get-PSReadLineKeyHandler -Chord Enter).Function;"
        "paste_before=$pasteBefore;paste_after=(Get-PSReadLineKeyHandler -Chord Ctrl+v).Function;"
        "status=$global:TIRITH_STATUS;loaded=$global:_TIRITH_PS_LOADED;"
        "integration=$env:TIRITH_INTEGRATION_SHELL;session=$env:TIRITH_SESSION_ID})"
    )


def read_fixture(path, *, retry=os.name == 'nt', seconds=2):
    # Windows can refuse a reader for a moment while the writer still closes
    # or renames the file. Wait only for that refusal, and only briefly: a
    # file that stays unreadable, or any other error, is still a failure.
    deadline = time.monotonic() + seconds
    while True:
        try:
            return path.read_text(encoding='utf-8-sig')
        except PermissionError:
            if not retry or time.monotonic() >= deadline:
                raise
        time.sleep(.025)


def read_json(path):
    return json.loads(read_fixture(path))


def hook_load_records(path):
    """PowerShell hook load records (`tirith __hook-presence`) in a fixture."""
    return sorted((path / 'state/tirith/sessions/execution-receipts').glob('.hook-presence-*.record'))


def run_bounded(command, cwd, env, log, timeout=45):
    with log.open('wb') as sink:
        proc = subprocess.Popen(command, cwd=cwd, env=env, stdin=subprocess.DEVNULL,
                                stdout=sink, stderr=subprocess.STDOUT,
                                start_new_session=os.name == 'posix')
        deadline = time.monotonic() + timeout
        try:
            while proc.poll() is None:
                if time.monotonic() > deadline or log.stat().st_size > MAX_OUTPUT:
                    raise AssertionError('native process exceeded time/output limit')
                time.sleep(.1)
            assert log.stat().st_size <= MAX_OUTPUT, 'native process exceeded output limit'
            assert proc.returncode == 0, f'native process exit {proc.returncode}; see {log.name}'
        finally:
            # A completed shell may still own background jobs. Close its
            # disposable process group even when the direct child has exited.
            if os.name == 'posix':
                try:
                    os.killpg(proc.pid, signal.SIGKILL)
                except ProcessLookupError:
                    pass
            elif proc.poll() is None:
                proc.kill()
            proc.wait(timeout=10)


def inactive_cases(root, pwsh, binary, hook, results=None):
    if results is None:
        results = []
    for mode in ('noninteractive', 'command', 'file', 'encoded', 'noexit-redirected', 'payload-noexit'):
        path, env, executable = fixture(root, mode, binary)
        code = state_script(hook, executable, path / 'state.json')
        if mode == 'file':
            (path / 'init.ps1').write_text(code)
            args = ['-File', str(path / 'init.ps1')]
        elif mode == 'encoded':
            args = ['-EncodedCommand', base64.b64encode(code.encode('utf-16-le')).decode()]
        elif mode == 'payload-noexit':
            args = ['-Command', "$unused='-NoExit'; " + code]
        elif mode == 'noexit-redirected':
            args = ['-NoExit', '-Command', code + '; exit 0']
        else:
            args = (['-NonInteractive'] if mode == 'noninteractive' else []) + ['-Command', code]
        run_bounded([str(pwsh), '-NoLogo', '-NoProfile', *args], path, env, path / 'process.log')
        state = read_json(path / 'state.json')
        assert state['input_redirected'] is True and state['output_redirected'] is True, state
        assert state['after'] == state['before'] and state['paste_after'] == state['paste_before'], state
        assert state['loaded'] is False and state['status'] == 'off', state
        assert state['integration'] is None and state['session'] is None, state
        assert not (path / 'state/tirith/env_snapshot.json').exists()
        assert not hook_load_records(path), mode
        results.append({'case': mode, 'passed': True, 'state': state})
    return results


# Both terminal drivers run the same keystrokes against an unmodified hook.
# All fixture characters are BMP: PSReadLine's UTF-16 offsets and Python string
# indices agree, but neither is a terminal column for 界 or a combining mark.
WIDTH, HEIGHT = 48, 40
PROMPT = 'PROBE> '
TYPED = 'Add-Content effects.txt typed'
REFUSED = "Write-Output 'Write-Output safe' | Invoke-Expression; Add-Content effects.txt refused"
RETRY = 'Add-Content effects.txt retry'
WIDE = "Add-Content effects.txt cancelled; Write-Output '界"
PREFIX = WIDE + 'e\u0301'
SUFFIX = "end'"
MULTILINE = ' wide 界 and combining e\u0301 across a wrapped line\nanchor'
BUFFER = PREFIX + MULTILINE + SUFFIX
INSERT = len(PREFIX + MULTILINE)
EDITED = PREFIX + MULTILINE + '!' + SUFFIX
PASTED = 'Add-Content effects.txt pasted'

# (observed prompt invocation, complete editor buffer, insertion point).
# Both a new read and PSReadLine's InvokePrompt redraw evaluate prompt.
# Each refusal must redraw exactly once without a command effect.
CASES = {
    'allowed-once': (2, '', 0),
    'wrapped-input': (2, REFUSED, len(REFUSED) - 1),
    'blocked-never': (3, '', 0),
    'edit-after-block': (3, RETRY, len(RETRY)),
    'cancel-after-block': (4, '', 0),
    'wide-input': (4, WIDE, len(WIDE)),
    'combining-input': (4, PREFIX, len(PREFIX)),
    'multiline-paste': (4, BUFFER, INSERT),
    'selection': (4, BUFFER, INSERT - 1),
    'before-display': (4, BUFFER, INSERT),
    'refused-paste': (5, BUFFER, INSERT),
    'edit-after-display': (5, EDITED, INSERT + 1),
    'selected-refusal': (6, EDITED, INSERT),
    'cancel-edit': (7, '', 0),
    'paste-before-enter': (7, PASTED, len(PASTED)),
    'paste-enter-once': (8, '', 0),
}
# State *at the hook's private Get-Clipboard call*, not a preceding Ctrl+G
# that could itself end the selection before the interception being tested.
PASTE_REQUESTS = {
    'multiline-paste': (PREFIX + SUFFIX, len(PREFIX), -1, 0),
    'refused-paste': (BUFFER, INSERT, -1, 0),
    'selected-refusal': (EDITED, INSERT, INSERT, 1),
    'paste-before-enter': ('', 0, -1, 0),
}
DISPLAYS = {
    'allowed-once': (PROMPT.rstrip(),),
    'blocked-never': ('command>', 'tirith: BLOCKED', PROMPT.rstrip()),
    'cancel-after-block': (PROMPT.rstrip(),),
    'refused-paste': ('paste>', 'tirith: BLOCKED', PROMPT.rstrip()),
    'selected-refusal': ('paste>', 'tirith: BLOCKED', PROMPT.rstrip()),
    'cancel-edit': (PROMPT.rstrip(),),
    'paste-enter-once': (PROMPT.rstrip(),),
}

# The unhooked editor cancels instead of executing commands. It has no
# diagnostic redraws: the untouched before-display is the refusal control.
CONTROL_PROMPTS = {'allowed-once', 'blocked-never', 'cancel-after-block', 'cancel-edit', 'paste-enter-once'}
CONTROL_GENERATIONS = {'edit-after-display': 4, 'selected-refusal': 4, 'cancel-edit': 5,
                       'paste-before-enter': 5, 'paste-enter-once': 6}

# Case, approval prompts, acknowledgement prompts, cumulative command effects.
INTERACTIONS = (
    ('hard-block', 0, 0, 0),
    ('reject', 1, 0, 0),
    ('grant-reject-ack', 1, 1, 0),
    ('grant-and-ack', 1, 1, 1),
    ('timeout-reject-ack', 1, 1, 1),
    ('timeout-and-ack', 1, 1, 2),
    ('timeout-block', 1, 0, 2),
    ('ack-only', 0, 1, 3),
)

# Do not count a terminal title, control string, or an incomplete escape at
# a pipe read boundary as displayed text. Allow colour changes and wrapping.
VT = re.compile(r'\x1b(?:\[[0-?]*[ -/]*[@-~]|[\]P^_X][^\x07\x1b]*(?:\x07|\x1b\\)|'
                r'(?![\[\]P^_X])[ -/]*[0-~])')
TOKENS = re.compile(br'command>|paste>|tirith: BLOCKED|PROBE>')


class Unsupported(ValueError):
    """No usable console on this host. Never a successful qualification."""


def require(value, message):
    if not value:
        raise ValueError(message)


def display_tokens(data):
    screen = Screen()
    screen.begin_phase()
    screen.update(data)
    return screen.display.tokens()


def displayed(name, tokens):
    # Require the prompt *after* the diagnostic, never a stale prompt or a
    # block from a different handler. Edits alone must not produce diagnostics.
    return isinstance(tokens, list) and tuple(tokens) == DISPLAYS.get(name, ())


def cells(char, mark_width=0):
    if unicodedata.combining(char):
        return mark_width
    return 2 if unicodedata.east_asian_width(char) in 'WF' else 1


class _Display:
    """This phase's rendered ASCII, in write order, including scrollback."""

    def __init__(self, width, height):
        # Each live cell owns a position in the transcript. Repainting or
        # erasing it revokes the old glyph; scrolling it off does not.
        self.rows = [[None] * width for _ in range(height)]
        self.wraps = [None] * height
        self.history = bytearray()
        self.writes = bytearray()
        self.next_cell = None

    def erase(self, row, start, end):
        line = self.rows[row]
        for column in range(start, end):
            pos = line[column]
            if pos is not None:
                self.writes[pos] = 0
                line[column] = None

    def write(self, row, column, size, char):
        self.erase(row, column, column + size)
        if self.wraps[row] is not None and column + size > self.wraps[row]:
            self.wraps[row] = None
        if column == 0 and row and self.next_cell == (row - 1, len(self.rows[row])):
            # ConPTY can explicitly position the first cell of a soft wrap.
            self.wraps[row - 1] = len(self.rows[row])
        elif self.next_cell != (row, column):
            self.writes.append(0)
        self.rows[row][column] = len(self.writes)
        self.writes.append(ord(char) if char.isascii() else 0)
        self.next_cell = (row, column + size)

    def _line(self, row):
        end = self.wraps[row]
        cells = self.rows[row]
        text = bytes(self.writes[pos] if pos is not None else 0 for pos in cells)
        return text[:end] if end is not None else text.rstrip(b'\0') + b'\0'

    def down(self, row, column, line):
        # A soft wrap or an explicit CRLF can continue a marker, but not
        # across a blank line, a cursor jump, or the tail of another edit.
        end = self.next_cell
        if (end and end[0] == row and end[1] and column == 0
                and all(line[i] == ' ' for i in range(end[1], len(line)))):
            self.wraps[row] = end[1]
            self.next_cell = (min(row + 1, len(self.rows) - 1), 0)
        else:
            self.next_cell = None

    def shift_lines(self, drop, insert, count, scrollback):
        width = len(self.rows[0])
        for row in range(drop, drop + count):
            if scrollback:
                self.history.extend(self._line(row))
            else:
                self.erase(row, 0, width)
        if not scrollback and min(drop, insert):
            self.wraps[min(drop, insert) - 1] = None
        del self.rows[drop:drop + count]
        del self.wraps[drop:drop + count]
        self.rows[insert:insert] = [[None] * width for _ in range(count)]
        self.wraps[insert:insert] = [None] * count

    def clear_scrollback(self):
        self.history.clear()
        visible = {pos for row in self.rows for pos in row if pos is not None}
        for pos in range(len(self.writes)):
            if pos not in visible:
                self.writes[pos] = 0

    def rendered(self):
        return self.history + b''.join(self._line(row) for row in range(len(self.rows)))

    def contains(self, marker):
        return marker in self.writes and marker in self.rendered()

    def tokens(self):
        # Require both visible row order and emission order. Moving the cursor
        # to insert an earlier diagnostic above an old prompt is not a redraw.
        tokens = TOKENS.findall(self.rendered())
        # An insertion may split a previously contiguous word. Every
        # surviving marker still has to occur in sequence in the writes.
        emitted = iter(TOKENS.findall(self.writes))
        if any(token not in emitted for token in tokens):
            return []
        return [token.decode('ascii') for token in tokens]

    def fresh_prompt(self, row):
        return all(self.rows[row][i] is not None for i in range(len(PROMPT.rstrip())))


class Screen:
    """Track the VT cells emitted by ConsoleHost, including POSIX cursor queries."""
    def __init__(self, width=WIDTH, height=HEIGHT, *, mark_width=0):
        self.width, self.height = width, height
        self.mark_width = mark_width
        self.lines = [[' '] * width for _ in range(height)]
        self.row = self.column = self.consumed = 0
        self.absolute_column = None
        self.wrap = False
        self.cursor_visible = True
        self.decoder = codecs.getincrementaldecoder('utf-8')('replace')
        self.pending = ''
        self.display = None

    def begin_phase(self, capture=True):
        self.display = _Display(self.width, self.height) if capture else None

    def erase(self, row, start, end):
        if self.display:
            self.display.erase(row, start, end)
        self.lines[row][start:end] = [' '] * (end - start)

    def _shift_lines(self, first, count, *, insert=False, scrollback=False):
        count = min(count, self.height - first)
        drop, at = (self.height - count, first) if insert else (first, self.height - count)
        if self.display:
            self.display.shift_lines(drop, at, count, scrollback)
        del self.lines[drop:drop + count]
        self.lines[at:at] = [[' '] * self.width for _ in range(count)]

    def _shift_chars(self, count, *, insert):
        count = min(count, self.width - self.column)
        drop, at = (self.width - count, self.column) if insert else (self.column, self.width - count)
        if self.display:
            self.display.erase(self.row, drop, drop + count)
            marks = self.display.rows[self.row]
            del marks[drop:drop + count]
            marks[at:at] = [None] * count
            self.display.wraps[self.row] = None
        line = self.lines[self.row]
        del line[drop:drop + count]
        line[at:at] = [' '] * count

    def down(self):
        if self.display:
            self.display.down(self.row, self.column, self.lines[self.row])
        if self.row == self.height - 1:
            self._shift_lines(0, 1, scrollback=True)
        else:
            self.row += 1
        self.wrap = False

    def control(self, seq, reply):
        if seq in ('\x1bD', '\x1bE', '\x1bM'):
            self.absolute_column = None
            if seq == '\x1bM':
                self.wrap = False
                if self.row:
                    self.row -= 1
                else:
                    self._shift_lines(0, 1, insert=True)
            else:
                if seq == '\x1bE':
                    self.column = 0
                self.down()
            return
        if not seq.startswith('\x1b['):
            return
        command, args = seq[-1], seq[2:-1]
        if args == '?25' and command in 'hl':
            self.cursor_visible = command == 'h'
            return
        if command == 'n' and args == '6' and reply:
            reply(f'\x1b[{self.row + 1};{self.column + 1}R')
            return
        if command not in 'ABCDEFGHdfJKX@PLMST' or not re.fullmatch(r'[0-9;]*', args):
            return
        values = [int(v or 0) for v in args.split(';')]
        n = values[0] or 1
        self.wrap = False
        if command in 'Hf':
            self.row = n - 1
            self.column = (values[1] or 1) - 1 if len(values) > 1 else 0
        elif command == 'G':
            self.column = n - 1
        elif command == 'd':
            self.row = n - 1
        elif command in 'CD':
            self.column += n if command == 'C' else -n
        elif command in 'ABEF':
            self.row += n if command in 'BE' else -n
            if command in 'EF':
                self.column = 0
        elif command in '@P':
            self._shift_chars(n, insert=command == '@')
        elif command in 'LMST':
            self._shift_lines(self.row if command in 'LM' else 0, n,
                              insert=command in 'LT', scrollback=command == 'S')
        elif command == 'X':
            self.erase(self.row, self.column, min(self.width, self.column + n))
        elif command == 'J' and values[0] == 3:
            if self.display:
                self.display.clear_scrollback()
        elif values[0] in (0, 1, 2):
            first = 0 if command == 'J' and values[0] != 0 else self.row
            last = self.height - 1 if command == 'J' and values[0] != 1 else self.row
            for row in range(first, last + 1):
                start = self.column if row == self.row and values[0] == 0 else 0
                end = self.column + 1 if row == self.row and values[0] == 1 else self.width
                self.erase(row, start, end)
        self.row = max(0, min(self.row, self.height - 1))
        self.column = max(0, min(self.column, self.width - 1))
        if command in 'HfG':
            self.absolute_column = self.column
        elif command in 'ABCDEFd':
            self.absolute_column = None

    def update(self, trace, reply=None):
        while self.consumed < len(trace):
            if isinstance(trace, TerminalTrace) and trace.check_frame is not None:
                end, remaining = trace.next_frame()
            else:
                end, remaining = len(trace), None
            self._feed(trace[self.consumed:end], reply)
            if remaining is None:
                return
            trace.check_frame(remaining)

    def _feed(self, chunk, reply):
        self.consumed += len(chunk)
        text = self.pending + self.decoder.decode(chunk)
        self.pending = ''
        i = 0
        while i < len(text):
            char = text[i]
            if char == '\x1b':
                seq = VT.match(text, i)
                if not seq:
                    self.pending = text[i:]
                    return
                self.control(seq.group(), reply)
                i = seq.end()
                continue
            i += 1
            if char == '\n':
                self.absolute_column = None
                self.down()
            elif char in '\r\b\t':
                self.absolute_column = None
                if char == '\t':
                    self.column = min(self.width - 1, (self.column // 8 + 1) * 8)
                else:
                    self.column = 0 if char == '\r' else max(0, self.column - 1)
                self.wrap = False
            elif char >= ' ' and char != '\x7f':
                self.absolute_column = None
                size = cells(char, self.mark_width)
                if not size:
                    pos = self.column if self.wrap else max(0, self.column - 1)
                    self.lines[self.row][pos] += char
                    if self.display:
                        self.display.erase(self.row, pos, pos + 1)
                    continue
                if self.wrap or self.column + size > self.width:
                    self.column = 0
                    self.down()
                if self.display:
                    self.display.write(self.row, self.column, size, char)
                self.lines[self.row][self.column] = char
                if size == 2:
                    self.lines[self.row][self.column + 1] = ''
                self.column += size
                self.wrap = self.column == self.width
                if self.wrap:
                    self.column -= 1

    def view(self, count):
        start = max(0, self.row + 1 - count)
        return {'row': self.row, 'column': self.column, 'cursor_visible': self.cursor_visible,
                'absolute_column': self.absolute_column,
                'lines': [''.join(line).rstrip(' ') for line in self.lines[start:self.row + 1]]}


def editor_view(name, mark_width=0):
    # In every fixture the caret and the remaining suffix fit on the last
    # visual row. Count the prompt only once on wraps, again after a real LF.
    _, line, cursor = CASES[name]
    lines = []
    for index, part in enumerate(line.split('\n')):
        text = PROMPT if index == 0 else '>> '
        width = len(text)
        for char in part:
            size = cells(char, mark_width)
            if width + size > WIDTH:
                lines.append(text.rstrip(' '))
                text, width = '', 0
            text += char
            width += size
        lines.append(text.rstrip(' '))
    return lines, width - len(line[cursor:])  # ASCII-only suffixes


def _counted_tail(lines, physical_column):
    # Only a caret at the end of this visual row can use this measurement.
    # Keep wide cells wide, but count a nonspacing mark in the host cursor.
    last = lines[-1]
    if physical_column == sum(map(cells, last)):
        return sum(max(1, cells(char)) for char in last)
    return None


def matches_screen(view, lines, physical_column, reference=None):
    if not (isinstance(view, dict) and view.get('lines') == lines and view.get('cursor_visible') is True
            and 'absolute_column' in view
            and type(view.get('row')) is int and len(lines) - 1 <= view['row'] < HEIGHT
            and type(view.get('column')) is int and 0 <= view['column'] < WIDTH):
        return False
    column = view['column']
    absolute = view['absolute_column']
    if absolute is not None and (type(absolute) is not int or absolute != column):
        return False
    if column != physical_column:
        # An editor may count a mark in the trailing caret even on a
        # zero-width host. Only explicit placement can move the VT caret.
        if absolute != column or column != _counted_tail(lines, physical_column):
            return False
    return reference is None or (view['row'], column) == (reference['row'], reference['column'])


def validate_host(state, pid, *, conpty=False):
    require(type(pid) is int and pid > 0 and type(state.get('pid')) is int and state['pid'] == pid,
            'console witness is not from the launched process')
    if state.get('input_redirected') is True or state.get('output_redirected') is True:
        raise Unsupported('redirected_console')
    if state.get('user_interactive') is False:
        raise Unsupported('noninteractive_desktop')
    require(state.get('input_redirected') is False and state.get('output_redirected') is False
            and state.get('user_interactive') is True, 'missing native console observations')
    require(state.get('host') == 'ConsoleHost' and state.get('version', '').startswith('7.')
            and type(state.get('width')) is int and state['width'] == WIDTH
            and type(state.get('height')) is int and state['height'] == HEIGHT,
            'expected a narrow PowerShell 7 ConsoleHost')
    if conpty:
        require(all(type(state.get(key)) is int and state[key] == 65001
                    for key in ('input_code_page', 'output_code_page')),
                'expected UTF-8 console input and output')
        columns = state.get('cell_columns')
        require(type(columns) is list and all(type(n) is int for n in columns)
                and columns in ([1, 3, 5], [1, 3, 6]), 'invalid ConPTY cell measurements')
    if state.get('psreadline') is None:
        raise Unsupported('psreadline_unavailable')
    require(isinstance(state['psreadline'], str) and state['psreadline'] and state.get('edit_mode') == 'Windows',
            'unexpected PSReadLine version or keyboard mode')
    return columns[-1] - 5 if conpty else None


def validate_control_host(state, pid, *, conpty=False):
    width = validate_host(state, pid, conpty=conpty)
    require(state.get('enter') == 'AcceptLine' and state.get('paste') == 'Paste'
            and all(key in state and state[key] is None for key in ('loaded', 'integration', 'status')),
            'expected unhooked PSReadLine')
    return width


def validate_console(state, pid, *, conpty=False):
    width = validate_host(state, pid, conpty=conpty)
    require(all(state.get(key) is True for key in ('unbound_refused', 'relative_refused', 'missing_refused')),
            'hook accepted activation without a usable absolute checker')
    require(state.get('candidate') is True and state.get('loaded') is True
            and state.get('integration') == 'pwsh' and state.get('status') == 'blocks'
            and state.get('enter') == state.get('paste') == 'CustomAction',
            'shipped hook did not install both handlers against the staged candidate')
    control = state.get('reference')
    require(isinstance(control, dict) and isinstance(control.get('console'), dict)
            and control.get('pid') != pid and control.get('final_effects') == [],
            'missing independent, effect-free editor control')
    reference_width = validate_control_host(control['console'], control.get('pid'), conpty=conpty)
    require(width == reference_width, 'editor control and hooked host cell measurements differ')
    require(all(control['console'][key] == state[key] for key in ('version', 'psreadline')),
            'editor control and hooked host versions differ')
    return width


def check_buffer(name, state, line, cursor, start, length):
    require(state.get('line') == line and type(state.get('cursor')) is int and state['cursor'] == cursor,
            name + ': PSReadLine buffer or cursor differs')
    require(type(state.get('selection_start')) is int and type(state.get('selection_length')) is int
            and (state['selection_start'], state['selection_length']) == (start, length),
            name + ': selection differs')


def validate_render(name, row, reference=None, *, conpty_mark=None):
    lines, physical = editor_view(name, conpty_mark or 0)
    view, column = row.get('screen'), row.get('column')
    error = name + ': terminal redraw or native screen cursor differs'
    require(not {'redraw_failure', 'probe_skipped', 'probe_failure'} & row.keys()
            and matches_screen(view, lines, physical, reference['screen'] if reference else None)
            and type(row.get('row')) is int and row['row'] == view['row']
            and type(column) is int and 0 <= column < WIDTH
            and (reference is None or column == reference['column']), error)
    if column != view['column']:
        # ConPTY can emit the glyphs without an absolute move even though
        # Console.CursorLeft counts the mark. Never infer a VT move from it.
        # The hooked sample must reproduce BOTH independent control readings.
        require(conpty_mark == 0 and view['absolute_column'] is None and view['column'] == physical
                and column == _counted_tail(lines, physical), error)


def validate_control(name, row, *, conpty_mark=None):
    generation, line, cursor = CASES[name]
    require(isinstance(row, dict) and row.get('case') == name
            and type(row.get('generation')) is int and row['generation'] == CONTROL_GENERATIONS.get(name, generation)
            and 'status' in row and row['status'] is None and row.get('effects') == []
            and type(row.get('clipboard_reads')) is int and row['clipboard_reads'] == 0
            and 'paste_request' in row and row['paste_request'] is None, name + ': invalid unhooked control')
    expected_display = [PROMPT.rstrip()] if name in CONTROL_PROMPTS else []
    require(row.get('display', []) == expected_display, name + ': missing or unexpected unhooked display')
    selection = (cursor, 1) if name in ('selection', 'selected-refusal') else (-1, 0)
    check_buffer(name + ' control', row, line, cursor, *selection)
    validate_render(name, row, conpty_mark=conpty_mark)


def validate_editor(rows, final_effects, *, conpty_mark=None):
    error = 'incomplete or out-of-order console evidence'
    require(type(rows) is list and len(rows) == len(CASES), error)
    reads = 0
    for name, row in zip(CASES, rows):
        require(type(row) is dict and row.get('case') == name, error)
        # Before a refusal and after it, the very same unhooked edit must
        # be visible. There is no refusal key to send to an unhooked shell.
        if name == 'refused-paste':
            require('reference' not in row, name + ': unexpected replacement control')
        else:
            reference = row.get('reference')
            validate_control(name, reference, conpty_mark=conpty_mark)
        generation, line, cursor = CASES[name]
        require(type(row.get('generation')) is int and row['generation'] == generation
                and row.get('status') == 'blocks',
                name + ': unexpected prompt or protection state')
        selection = (cursor, 1) if name in ('selection', 'selected-refusal') else (-1, 0)
        check_buffer(name, row, line, cursor, *selection)
        if name in PASTE_REQUESTS:
            reads += 1
            request = row.get('paste_request')
            require(isinstance(request, dict) and request.get('raw') is True, name + ': no raw paste request')
            check_buffer(name + ' before paste', request, *PASTE_REQUESTS[name])
        else:
            require('paste_request' in row and row['paste_request'] is None,
                    name + ': missing or unexpected paste observation')
        require(type(row.get('clipboard_reads')) is int and row['clipboard_reads'] == reads,
                name + ': unexpected clipboard reads')
        validate_render(name, row, reference, conpty_mark=conpty_mark)
        require(displayed(name, row.get('display', [])), name + ': unexpected, absent or out-of-order terminal output')
        expected = ['typed', 'pasted'] if name == 'paste-enter-once' else ['typed']
        require(row.get('effects') == expected, name + ': unexpected command effects')
    require(final_effects == ['typed', 'pasted'], 'unexpected effects at teardown')


def validate_interactions(rows):
    require(type(rows) is list and len(rows) == len(INTERACTIONS), 'incomplete interactions')
    fields = ('approval_prompts', 'ack_prompts', 'effects')
    keys = {'case', *fields}
    for row, expected in zip(rows, INTERACTIONS):
        require(type(row) is dict and row.keys() == keys and all(type(row[key]) is int for key in fields)
                and (row['case'], *(row[key] for key in fields)) == expected,
                expected[0] + ': wrong interaction, prompts or effects')


BUFFER_PROBE = r"""
function global:Get-ProbeBuffer {
    $line = $null; $cursor = 0; $start = -1; $length = 0
    [Microsoft.PowerShell.PSConsoleReadLine]::GetBufferState([ref]$line, [ref]$cursor)
    [Microsoft.PowerShell.PSConsoleReadLine]::GetSelectionState([ref]$start, [ref]$length)
    if ($length -le 0) { $start = -1; $length = 0 }
    @{ line = $line; cursor = $cursor; selection_start = $start; selection_length = $length }
}
"""

# The unhooked control never submits a fixture or sends Ctrl+V. Use the
# native insertion API on private text; only the final exit uses Enter.
CONTROL_SETUP = r"""
    Set-PSReadLineKeyHandler -Key Ctrl+o -ScriptBlock {
        $text = [IO.File]::ReadAllText([IO.Path]::Combine($global:ProbeRoot, 'clipboard.txt'))
        [Microsoft.PowerShell.PSConsoleReadLine]::Insert($text)
    }
"""

# The only input substitution is a private raw string. Enter and Ctrl+V
# belong to the shipped hook. Ctrl+C must never copy even a stray selection
# to the desktop. Ctrl+G samples the editor without asking it to repaint.
PROBE = BUFFER_PROBE + WRITE_PROBE + r"""
$ErrorActionPreference = 'Stop'
$global:ProbeRoot = $PSScriptRoot
function global:Get-Clipboard {
    param([switch]$Raw)
    $global:ProbeReads++
    $global:ProbeRequest = Get-ProbeBuffer
    $global:ProbeRequest.raw = [bool]$Raw
    [IO.File]::ReadAllText([IO.Path]::Combine($global:ProbeRoot, 'clipboard.txt'))
}
$ready = @{
    pid = $PID; host = $Host.Name; version = $PSVersionTable.PSVersion.ToString()
    user_interactive = [Environment]::UserInteractive
    input_redirected = [Console]::IsInputRedirected; output_redirected = [Console]::IsOutputRedirected
}
try {
    if (-not $ready.user_interactive -or $ready.input_redirected -or $ready.output_redirected) { return }
    $ready.width = [Console]::BufferWidth
    $ready.height = [Console]::BufferHeight
    if ($IsWindows) {
        # ConPTY transports UTF-8, but a full editor repaint can still lose
        # glyphs to the child's console code page before reaching the pipe.
        $probeUtf8 = [Text.UTF8Encoding]::new($false)
        [Console]::InputEncoding = $probeUtf8
        [Console]::OutputEncoding = $probeUtf8
        $ready.input_code_page = [Console]::InputEncoding.CodePage
        $ready.output_code_page = [Console]::OutputEncoding.CodePage
        if ($ready.input_code_page -ne 65001 -or $ready.output_code_page -ne 65001) {
            throw 'Expected UTF-8 console input and output'
        }
        # Measure the console before loading either editor. A nonspacing
        # mark occupies a cell in legacy console mode but not in wcwidth.
        $ready.cell_columns = @(
            foreach ($text in @('A', 'A界', "A界e`u{0301}Z")) {
                [Console]::Write("`r$text")
                [Console]::CursorLeft
            }
        )
    }
    Import-Module PSReadLine -ErrorAction Stop
    $ready.psreadline = (Get-Module PSReadLine).Version.ToString()
    Set-PSReadLineOption -EditMode Windows -HistorySaveStyle SaveNothing -HistorySavePath (Join-Path $PSScriptRoot 'history') -ContinuationPrompt '>> ' -PredictionSource None
    Set-PSReadLineKeyHandler -Key Ctrl+c -Function CancelLine
    __SETUP__
    $ready.edit_mode = (Get-PSReadLineOption).EditMode.ToString()
    $ready.loaded = $global:_TIRITH_PS_LOADED
    $ready.integration = $env:TIRITH_INTEGRATION_SHELL
    $ready.status = $global:TIRITH_STATUS
    $ready.enter = (Get-PSReadLineKeyHandler -Chord Enter).Function
    $ready.paste = (Get-PSReadLineKeyHandler -Chord Ctrl+v).Function
    $global:ProbeGeneration = 0
    # Sample 0 acknowledges the first empty editor before we send any case.
    $global:ProbeSample = -1
    $global:ProbeReads = 0
    $global:ProbeRequest = $null
    # Anchor both runs at the scroll boundary. Only the hooked run emits
    # diagnostics, so unrelated startup output must not offset the rows.
    [Console]::Write([Environment]::NewLine * $ready.height)
    function global:prompt {
        $global:ProbeGeneration++
        Write-Probe "prompt-${global:ProbeGeneration}" $global:ProbeGeneration
        'PROBE> '
    }
    Set-PSReadLineKeyHandler -Key Ctrl+g -ScriptBlock {
        $state = Get-ProbeBuffer
        $state.generation = $global:ProbeGeneration
        $state.status = $global:TIRITH_STATUS
        $state.column = [Console]::CursorLeft
        $state.row = [Console]::CursorTop
        $state.clipboard_reads = $global:ProbeReads
        $state.paste_request = $global:ProbeRequest
        $global:ProbeRequest = $null
        $global:ProbeSample++
        Write-Probe "sample-${global:ProbeSample}" $state
        # The probe file and ConPTY drain are independent channels. Fence the
        # VT stream after reading the caret, without moving it or repainting.
        if ($IsWindows -and $global:ProbeSample -gt 0) { [Console]::Title = "TirithProbe-${global:ProbeSample}" }
    }
} finally { Write-Probe ready $ready }
"""


HOOK_SETUP = r"""
    $exe = if ($IsWindows) { 'tirith.exe' } else { 'tirith' }
    $candidate = [IO.Path]::Combine($PSScriptRoot, 'bin', $exe)
    $enterBefore = (Get-PSReadLineKeyHandler -Chord Enter).Function
    $pasteBefore = (Get-PSReadLineKeyHandler -Chord Ctrl+v).Function
    function Test-InactiveHook {
        -not $global:_TIRITH_PS_LOADED -and -not $global:_TIRITH_BIN -and
            $global:TIRITH_STATUS -ceq 'off' -and -not $env:TIRITH_INTEGRATION_SHELL -and
            (Get-PSReadLineKeyHandler -Chord Enter).Function -eq $enterBefore -and
            (Get-PSReadLineKeyHandler -Chord Ctrl+v).Function -eq $pasteBefore
    }
    # The candidate is on PATH for all three negative controls. Then remove
    # that directory: the positive run must bind the explicit file alone.
    . __SHIPPED_HOOK__
    $ready.unbound_refused = Test-InactiveHook
    . __SHIPPED_HOOK__ -TirithExecutable ([IO.Path]::Combine('bin', $exe))
    $ready.relative_refused = Test-InactiveHook
    . __SHIPPED_HOOK__ -TirithExecutable ([IO.Path]::Combine($PSScriptRoot, 'absent', $exe))
    $ready.missing_refused = Test-InactiveHook
    $env:PATH = $env:PATH.Substring($env:PATH.IndexOf([IO.Path]::PathSeparator) + 1)
    . __SHIPPED_HOOK__ -TirithExecutable $candidate
    $ready.candidate = $global:_TIRITH_BIN -ceq $candidate
"""


# ConPTY can batch the prompt and the later redraw differently. In the
# disposable editor only, stop between the real Write and StartNew until
# the reader sees the complete prompt. Neither the hook nor its clock is
# replaced. A missing breakpoint must leave the case unprovable.
def approval_clock_probe(hook):
    lines = hook.read_text(encoding='utf-8-sig').splitlines()

    def site(statement):
        positions = [i for i, line in enumerate(lines) if line.strip() == statement]
        require(len(positions) == 1, 'ambiguous approval observation site')
        return positions[0]

    start = site('$clock = [Diagnostics.Stopwatch]::StartNew()')
    expiry = site("return 'timeout'")
    require(start == site('[Console]::Write($Prompt)') + 1 and expiry > start,
            'unexpected approval clock boundary')
    return r"""
    $global:ProbeWindow = 0
    $global:ProbeReleased = 0
    $null = Set-PSBreakpoint -Script __HOOK__ -Line __START__ -Action {
        if ($TimeoutSecs -eq 1) {
            $global:ProbeWindow++
            $n = $global:ProbeWindow
            $gate = [IO.Path]::Combine($global:ProbeRoot, "window-$n.resume")
            if (-not [IO.File]::Exists($gate)) {
                Write-Probe "window-$n-ready" $PID
                $waiting = [Diagnostics.Stopwatch]::StartNew()
                while ($waiting.Elapsed.TotalSeconds -lt 5) {
                    if ([IO.File]::Exists($gate)) {
                        $global:ProbeReleased = $n
                        break
                    }
                    [Threading.Thread]::Sleep(2)
                }
            }
        }
    }
    $null = Set-PSBreakpoint -Script __HOOK__ -Line __EXPIRY__ -Action {
        $ticks = $clock.ElapsedTicks
        $n = $global:ProbeWindow
        if ($TimeoutSecs -eq 1 -and $n -gt 0 -and $global:ProbeReleased -eq $n -and
            $false -eq $started -and $false -eq $available) {
            $global:ProbeReleased = 0
            Write-Probe "window-$n-expiry" @{
                pid = $PID; ordinal = $n; ticks = $ticks; frequency = [Diagnostics.Stopwatch]::Frequency
            }
        }
    }
""".replace('__START__', str(start + 1)).replace('__EXPIRY__', str(expiry + 1)).replace('__HOOK__', quote(hook))


def editor_fixture(root, name, pwsh, binary=None, hook=None, *, synchronize=False):
    path, env, executable = fixture(root, name, binary)
    if os.name == 'nt':
        env['PSModulePath'] = str(pwsh.parent / 'Modules')
    env['TIRITH_POLICY_ROOT'] = str(path / 'operator')
    setup = CONTROL_SETUP if hook is None else HOOK_SETUP.replace('__SHIPPED_HOOK__', quote(hook))
    if synchronize:
        setup += approval_clock_probe(hook)
    (path / 'init.ps1').write_text(PROBE.replace('__SETUP__', setup), encoding='utf-8')
    return path, env, executable


def effects(path):
    file = path / 'effects.txt'
    if not file.exists():
        return []
    require(file.stat().st_size <= 1024, 'oversized command effects')
    return read_fixture(file).splitlines()


class TerminalTrace(bytearray):
    """Time reads, not polls: one driver pump can consume several output chunks."""

    def __init__(self):
        super().__init__()
        self.lock = threading.Lock()
        self.last_read = self.check_frame = None

    def record(self, chunk, received):
        with self.lock:
            self.extend(chunk)
            self.last_read = received
            # Retain only unconsumed, pre-deadline read boundaries. Once the
            # window closes, later reads can be rendered together as usual.
            if self.check_frame is not None and received < self.deadline:
                self.early.append((len(self), self.deadline - received))

    def next_frame(self):
        with self.lock:
            return self.early.popleft() if self.early else (len(self), None)

    @contextmanager
    def window(self, consumed, timeout, check_frame, resume=None):
        # ConPTY drains on another thread. A racing read cannot be attributed
        # to either side of the pending-prompt observation.
        with self.lock:
            require(consumed == len(self) and self.last_read is not None, 'ambiguous approval frame')
            # Start *after* publication. A read racing the file creation keeps
            # its original timestamp and is checked when it acquires this lock.
            if resume is not None:
                resume.touch(exist_ok=False)
            self.deadline = (time.monotonic() if resume is not None else self.last_read) + timeout
            self.early = deque()
            self.check_frame = check_frame
        try:
            yield
        finally:
            with self.lock:
                self.check_frame = None
                self.early.clear()


def _observe_timeout(terminal, name, timeout, fallback, resume=None):
    screen, trace = terminal.screen, terminal.trace
    prompt = f'Approve? ({timeout} sec timeout) [y/N]'
    marker = f'approval timed out - fallback: {fallback}'.encode()

    def at_prompt():
        return screen.column >= len(prompt) and screen.view(1)['lines'] == [prompt]

    def pending():
        screen.update(trace)
        require(not screen.display.contains(b'approval timed out') and not screen.display.contains(b'warning(s)?'),
                name + ': no independently observed pending approval')
        if not screen.display.contains(prompt.encode()):
            return False
        require(at_prompt(), name + ': approval prompt no longer pending')
        return not screen.pending and not screen.decoder.getstate()[0]

    def still_pending(remaining):
        # The hook starts its clock after writing the prompt. A late read
        # and an early decision can look identical. Neither proves the window.
        origin = ('from prompt receipt (early decision or delayed prompt read)' if resume is None
                  else 'from observer release')
        require(at_prompt() and not screen.display.writes.strip(b'\0 '),
                f'{name}: inconclusive approval window: output changed {remaining:g}s before the full timeout {origin}')

    def expired():
        screen.update(trace)
        return screen.display.contains(marker)

    terminal.wait(pending, name + ': pending approval')
    with trace.window(screen.consumed, timeout, still_pending, resume):
        screen.begin_phase()
        terminal.wait(expired, f'{name}: {marker!r}')


APPROVAL_WINDOWS = ('timeout-reject-ack', 'timeout-and-ack', 'timeout-block')


def validate_approval_windows(windows, pid):
    require(type(windows) is list and len(windows) == len(APPROVAL_WINDOWS), 'missing approval windows')
    for ordinal, (row, name) in enumerate(zip(windows, APPROVAL_WINDOWS), 1):
        fields = ('pid', 'ordinal', 'ticks', 'frequency')
        require(type(row) is dict and row.keys() == {'case', *fields}
                and all(type(row[k]) is int and row[k] > 0 for k in fields)
                and row['case'] == name and row['pid'] == pid and row['ordinal'] == ordinal
                and row['frequency'] == windows[0]['frequency'] and row['ticks'] >= row['frequency'],
                name + ': invalid approval clock witness')


def exercise_interactions(terminal, observation, controls, report):
    """Cross real operator policy, typed answers and effects in the live editor."""
    path = terminal.path
    policy = path / 'operator/.tirith/policy.yaml'
    policy.parent.mkdir(parents=True)
    decisions = path / 'decisions.txt'
    expected = []
    windows = report.get('approval_windows')
    if windows is not None:
        require(not any(path.glob('window-*')), 'stale approval observation')
    generation = CASES['paste-enter-once'][0]

    def recorded():
        if not decisions.exists():
            return []
        require(decisions.stat().st_size <= 1024, 'oversized decision effects')
        return read_fixture(decisions).splitlines()

    # No URL is opened. Write-Output exposes the lookalike-TLD finding to the
    # real checker, while Add-Content distinguishes approval from execution.
    for name, severity, timeout, fallback, answer, ack, allow in (
        ('hard-block', 'high', 1, 'allow', None, None, False),
        ('reject', 'medium', 5, 'allow', 'n', None, False),
        ('grant-reject-ack', 'medium', 0, 'allow', 'yes', 'n', False),
        ('grant-and-ack', 'medium', 0, 'allow', 'y', 'yes', True),
        ('timeout-reject-ack', 'medium', 1, 'allow', None, 'n', False),
        ('timeout-and-ack', 'medium', 1, 'warn', None, 'y', True),
        ('timeout-block', 'medium', 1, 'block', None, None, False),
        ('ack-only', 'medium', None, None, None, 'y', True),
    ):
        text = f'paranoia: 3\nstrict_warn: true\nseverity_overrides:\n  lookalike_tld: {severity}\n'
        if timeout is not None:
            text += ('approval_rules:\n  - rule_ids: [lookalike_tld]\n'
                     f'    timeout_secs: {timeout}\n    fallback: {fallback}\n')
        policy.write_text(text, encoding='utf-8')
        screen = terminal.screen
        screen.update(terminal.trace)
        start = screen.consumed
        screen.begin_phase()
        terminal.send(f"Write-Output 'https://release.zip/{name}'; Add-Content decisions.txt {name}\r")

        def expect(marker):
            def visible():
                screen.update(terminal.trace)
                return screen.display.contains(marker)

            terminal.wait(visible, f'{name}: {marker!r}')

        if severity == 'high':
            expect(b'tirith: BLOCKED')
        elif timeout is not None:
            expect(b'Approve?')
            require(recorded() == expected, name + ': executed before approval')
            if answer is None:
                resume = None
                if windows is not None:
                    key = f'window-{len(windows) + 1}'
                    require(timeout == 1 and observation(key + '-ready') == report['pid'],
                            name + ': missing approval clock observation')
                    resume = path / (key + '.resume')
                _observe_timeout(terminal, name, timeout, fallback, resume)
                if windows is not None:
                    windows.append({'case': name, **observation(key + '-expiry')})
            else:
                terminal.send(answer + '\r')
                if answer == 'n':
                    expect(b'approval rejected')
        if ack is not None:
            expect(b'warning(s)?')
            require(recorded() == expected, name + ': executed before acknowledgement')
            terminal.send(ack + '\r')
            if ack == 'n':
                expect(b'warnings not acknowledged')
        if allow:
            expected.append(name)
        # Every diagnostic redraws. Only acceptance starts a new read as well.
        generation += 1 + int(allow)
        require(observation(f'prompt-{generation}') == generation, name + ': prompt not observed')
        expect(PROMPT.rstrip().encode())
        if severity == 'high':
            require(displayed('blocked-never', screen.display.tokens()), name + ': invalid block display')
        terminal.send('\x07')
        sample = observation(f'sample-{len(CASES) + len(controls) + 1}')
        check_buffer(name, sample, '', 0, -1, 0)
        require(sample.get('status') == 'blocks' and sample.get('generation') == generation,
                name + ': checker degraded or unexpected prompt')
        observed = recorded()
        require(observed == expected, name + ': unexpected execution')
        controls.append({'case': name, 'approval_prompts': terminal.trace.count(b'Approve?', start),
                         'ack_prompts': terminal.trace.count(b'warning(s)?', start), 'effects': len(observed)})


def _observe_redraw(row, wait_for_frame, is_running, probe):
    # Only a settled redraw can pass. On failure a live editor's buffer
    # can help explain the mismatch, but never let it replace the verdict.
    try:
        wait_for_frame()
    except (AssertionError, OSError, ValueError) as primary:
        row['redraw_failure'] = str(primary)
        try:
            if is_running():
                probe()
            else:
                row['probe_skipped'] = 'no live editor confirmed'
        except Exception as secondary:
            row['probe_failure'] = str(secondary)
        raise
    probe()


def _finish_editor(terminal, seconds=10):
    # Cleanup still owns the process group / Job even if the editor hangs.
    require(terminal.is_running(), 'PowerShell exited before the exit request')
    terminal.send('exit 0\r')
    terminal.wait_exit(seconds)


def _confirm_conpty_frame(terminal, row, sample):
    # The file can arrive before the drain thread sees the last placement.
    # Require this sample's complete, output-ordered OSC title, not silence
    # or a marker from an earlier sample. Screen ignores nonprinting titles.
    screen, trace = terminal.screen, terminal.trace
    start = screen.consumed
    fence = re.compile(rb'\x1b\](?:0|2);TirithProbe-%d(?:\x07|\x1b\\)' % sample)
    terminal.wait(lambda: fence.search(trace, start) is not None, row['case'] + ': ConPTY observation fence')
    screen.update(trace)
    count = len(row['screen']['lines'])
    require(not screen.pending and not screen.decoder.getstate()[0]
            and screen.view(count) == row['screen']
            and (screen.display is None or (screen.display.fresh_prompt(screen.row + 1 - count)
                                            and screen.display.tokens() == row['display'])),
            row['case'] + ': terminal frame changed during cursor probe')


def check_initial_editor(state, active, effects):
    check_buffer('initial editor', state, '', 0, -1, 0)
    require(type(state.get('generation')) is int and state['generation'] == 1
            and type(state.get('clipboard_reads')) is int and state['clipboard_reads'] == 0
            and 'paste_request' in state and state['paste_request'] is None
            and 'status' in state and state['status'] == ('blocks' if active else None)
            and not effects, 'unexpected initial editor state or effects')


def exercise_editor(terminal, report, pid, reference=None, *, conpty=False):
    path = terminal.path
    screen = terminal.screen
    active = reference is not None
    if active:
        controls = {row['case']: row for row in reference['results']}

    def observation(name):
        file = path / (name + '.json')
        terminal.wait(file.is_file, name)
        require(file.stat().st_size <= 16384, 'oversized console observation')
        return read_json(file)

    def sample(name, keys, clipboard=None):
        if clipboard is not None:
            (path / 'clipboard.txt').write_bytes(clipboard.encode('utf-8'))
        row = {'case': name}
        report['results'].append(row)
        control = None
        if active:
            control = controls['before-display' if name == 'refused-paste' else name]
            if name != 'refused-paste':
                row['reference'] = control
        prompt = name in (DISPLAYS if active else CONTROL_PROMPTS)
        # Consume any outstanding ConPTY bytes with the old phase. Keep the
        # real cursor, pending escapes and decoder across the boundary.
        screen.update(terminal.trace)
        observed = screen.consumed
        screen.begin_phase(prompt)
        screen.absolute_column = None
        terminal.send(keys)
        if prompt:
            generation = CASES[name][0]
            if not active:
                generation = CONTROL_GENERATIONS.get(name, generation)
            require(observation(f'prompt-{generation}') == generation, name + ': missing prompt invocation')
        lines, column = editor_view(name, screen.mark_width)
        ready = False

        def visible():
            nonlocal observed, ready
            screen.update(terminal.trace)
            if observed == screen.consumed:
                # Require a settled frame. In particular, the glyphs can
                # arrive before the host's final absolute cursor placement.
                return ready
            observed = screen.consumed
            row['screen'] = screen.view(len(lines))
            ready = (not screen.pending and not screen.decoder.getstate()[0]
                     and matches_screen(row['screen'], lines, column, control['screen'] if active else None))
            if prompt:
                # Use the same frame as the editor check, not a fresh read
                # from the ConPTY thread. The editor's own prompt must be new.
                row['display'] = screen.display.tokens()
                origin = screen.row + 1 - len(lines)
                ready = (ready and screen.display.fresh_prompt(origin)
                         and (displayed(name, row['display']) if active else row['display'] == [PROMPT.rstrip()]))
            return False

        def probe():
            terminal.send('\x07')
            row.update(observation(f"sample-{len(report['results'])}"))
            row['effects'] = effects(path)

        def wait_for_frame():
            terminal.wait(visible, name + ': terminal output and editor redraw')

        _observe_redraw(row, wait_for_frame, terminal.is_running, probe)
        if conpty:
            _confirm_conpty_frame(terminal, row, len(report['results']))
        if active:
            validate_render(name, row, control, conpty_mark=conpty_mark)
        else:
            validate_control(name, row, conpty_mark=conpty_mark)

    report['console'] = observation('ready')
    if active:
        report['console']['reference'] = {k: v for k, v in reference.items() if k != 'results'}
        conpty_mark = validate_console(report['console'], pid, conpty=conpty)
    else:
        conpty_mark = validate_control_host(report['console'], pid, conpty=conpty)
    if conpty:
        require(screen.consumed == 0, 'ConPTY output consumed before cell measurement')
        screen.mark_width = conpty_mark
    require(observation('prompt-1') == 1, 'missing first prompt invocation')

    def initial_prompt():
        screen.update(terminal.trace)
        return screen.view(1)['lines'] == [PROMPT.rstrip()] and screen.column == len(PROMPT)

    terminal.wait(initial_prompt, 'visible first prompt')
    # Displaying a prompt precedes PSReadLine taking ownership of input.
    # In particular, Ctrl+C can otherwise reach the terminal before CancelLine.
    terminal.send('\x07')
    check_initial_editor(observation('sample-0'), active, effects(path))
    enter = '\r' if active else '\x03'
    paste = '\x16' if active else '\x0f'
    sample('allowed-once', TYPED + enter)
    sample('wrapped-input', REFUSED + '\x1b[D')
    sample('blocked-never', enter)
    sample('edit-after-block', RETRY)
    sample('cancel-after-block', '\x03')
    sample('wide-input', WIDE)
    sample('combining-input', 'e\u0301')
    terminal.send(SUFFIX + '\x1b[D' * len(SUFFIX))
    sample('multiline-paste', paste, clipboard=MULTILINE)
    sample('selection', '\x1b[1;2D')
    sample('before-display', '\x1b[C')
    if active:
        sample('refused-paste', paste, clipboard=REFUSED)
    sample('edit-after-display', '!')
    sample('selected-refusal', '\x1b[1;2D' + (paste if active else ''), clipboard=REFUSED if active else None)
    sample('cancel-edit', '\x03')
    sample('paste-before-enter', paste, clipboard=PASTED)
    sample('paste-enter-once', enter)
    if active:
        report['interactions'] = []
        exercise_interactions(terminal, observation, report['interactions'], report)
    _finish_editor(terminal)


def _require_pty_observation():
    # Never fall back to reaping the leader before close() signals its group.
    required = ('P_PID', 'WEXITED', 'WNOHANG', 'WNOWAIT', 'CLD_EXITED')
    if not callable(getattr(os, 'waitid', None)) or not all(hasattr(os, name) for name in required):
        raise Unsupported('PTY checks require Python os.waitid with WNOWAIT (Python 3.13+ on macOS)')
    if signal.getsignal(signal.SIGCHLD) == signal.SIG_IGN:
        raise Unsupported('PTY checks require SIGCHLD to retain waitable children')


class Terminal:
    def __init__(self, pwsh, path, env, args, width=140, height=32):
        _require_pty_observation()
        import fcntl
        import pty
        import struct
        import termios
        self.path, self.trace = path, TerminalTrace()
        self.disconnected = False
        self.pid, self.fd = pty.fork()
        if self.pid == 0:
            os.chdir(path)
            os.execve(pwsh, [str(pwsh), '-NoLogo', '-NoProfile', *args], env)
        fcntl.ioctl(self.fd, termios.TIOCSWINSZ, struct.pack('HHHH', height, width, 0, 0))
        self.screen = Screen(width, height)

    def pump(self, seconds=.2):
        deadline = time.monotonic() + seconds
        while time.monotonic() < deadline:
            if not select.select([self.fd], [], [], min(.1, max(0, deadline-time.monotonic())))[0]:
                continue
            try:
                data = os.read(self.fd, 65536)
            except OSError as error:
                self.disconnected = True
                if error.errno == errno.EIO:  # Linux PTY end-of-file
                    return
                raise
            if not data:
                self.disconnected = True
                return
            self.trace.record(data, time.monotonic())
            assert len(self.trace) <= MAX_OUTPUT, 'native terminal output exceeded limit'
            self.screen.update(self.trace, self.send)

    def send(self, value):
        data = value if isinstance(value, bytes) else value.encode()
        require(os.write(self.fd, data) == len(data), 'short PTY input write')

    def _exit_event(self):
        # Leave the leader waitable: close() must retain ownership of the
        # group until after it has stopped any remaining descendants.
        event = os.waitid(os.P_PID, self.pid, os.WEXITED | os.WNOHANG | os.WNOWAIT)
        if event is not None and event.si_pid:
            require(event.si_pid == self.pid, 'unexpected terminal process')
            return event
        return None

    def is_running(self):
        return not self.disconnected and self._exit_event() is None

    def wait_exit(self, seconds=10):
        deadline = time.monotonic() + seconds
        while time.monotonic() < deadline:
            event = self._exit_event()
            if event is not None:
                require(event.si_code == os.CLD_EXITED and event.si_status == 0,
                        f'abnormal PowerShell exit: code {event.si_code}, status {event.si_status}')
                return
            # PTY EOF can precede a waitable exit; neither proves the other.
            if self.disconnected:
                time.sleep(.01)
            else:
                self.pump(.05)
        raise ValueError('PowerShell did not exit naturally')

    def wait(self, predicate, description, seconds=60):
        deadline = time.monotonic() + seconds
        while time.monotonic() < deadline:
            try:
                if predicate():
                    return
            except FileNotFoundError:
                pass
            if self.disconnected:
                raise AssertionError('PowerShell exited before ' + description)
            self.pump()
        raise AssertionError('native event not observed: ' + description)

    def output(self, text, start):
        self.wait(lambda: text in self.trace[start:], repr(text))

    def cancel(self):
        # A refusal prints its diagnostic before redrawing. Queue a buffer
        # read behind the handler so its redraw cannot count as cancellation.
        generation = self.buffer()['generation']
        self.send(b'\x03')
        self.wait(lambda: read_json(self.path / 'prompt.json')['generation'] > generation, 'fresh prompt')
        after = self.buffer()
        check_buffer('cancel', after, '', 0, -1, 0)
        require(after['generation'] == generation + 1, 'unexpected prompt count after cancellation')

    def buffer(self):
        result = self.path / 'buffer.json'
        result.unlink(missing_ok=True)
        self.send(b'\x07')
        self.wait(result.exists, 'buffer snapshot')
        return read_json(result)

    def close(self):
        deadline = time.monotonic() + 3
        try:
            while True:
                try:
                    os.killpg(self.pid, signal.SIGKILL)
                except (ProcessLookupError, PermissionError):
                    # Darwin can return EPERM while a PTY child is exiting,
                    # before it becomes waitable. Require our child's exit;
                    # a signal error alone never establishes cleanup.
                    pass
                if os.waitpid(self.pid, os.WNOHANG)[0] == self.pid:
                    break
                if time.monotonic() >= deadline:
                    raise AssertionError('native terminal cleanup was not confirmed')
                time.sleep(.01)
        finally:
            os.close(self.fd)
            (self.path / 'terminal.log').write_bytes(self.trace)


def inactive_terminal_cases(root, pwsh, binary, hook, results=None):
    if results is None:
        results = []
    for mode in ('noninteractive', 'command', 'file-payload-noexit', 'encoded', 'noexit-noninteractive'):
        path, env, executable = fixture(root, 'terminal-' + mode, binary)
        code = state_script(hook, executable, path / 'state.json')
        if mode == 'file-payload-noexit':
            (path / 'init.ps1').write_text(code)
            args = ['-File', str(path / 'init.ps1'), '-NoExit']
        elif mode == 'encoded':
            args = ['-EncodedCommand', base64.b64encode(code.encode('utf-16-le')).decode()]
        else:
            prefix = ['-NoExit', '-NonInteractive'] if mode == 'noexit-noninteractive' else ['-NonInteractive'] if mode == 'noninteractive' else []
            args = prefix + ['-Command', code + '; exit 0']
        tty = Terminal(pwsh, path, env, args)
        try:
            tty.wait((path / 'state.json').exists, 'inactive terminal state')
            state = read_json(path / 'state.json')
            assert state['input_redirected'] is False and state['output_redirected'] is False, state
            assert state['after'] == state['before'] and state['loaded'] is False, state
            assert state['paste_after'] == state['paste_before'], state
            assert state['status'] == 'off' and state['integration'] is None and state['session'] is None, state
            assert not (path / 'state/tirith/env_snapshot.json').exists()
            assert not hook_load_records(path), 'terminal-' + mode
            tty.wait_exit()
            results.append({'case': 'terminal-' + mode, 'passed': True, 'state': state})
        finally:
            tty.close()
    return results


def exercise_metadata_faults(tty, binary, executable, faults):
    """Negative controls only: corrupt real candidate records, not PSReadLine."""
    policy = tty.path / 'operator/.tirith/policy.yaml'
    policy.parent.mkdir(parents=True)
    policy.write_text('strict_warn: true\napproval_rules:\n  - rule_ids: [lookalike_tld]\n'
                      '    timeout_secs: 1\n    fallback: allow\n')
    command = "Write-Output 'https://release.zip/inert'; Add-Content invalid.txt ran\r"
    # Keep the real exit code and stderr. Mutate only a fresh pair in this
    # fixture, and never use a synthetic grant as a positive qualification.
    proxy = '''#!/bin/sh
response=$(''' + shlex.quote(str(binary)) + ''' "$@")
rc=$?
set -f
IFS='
'
set -- $response
[ "$rc" = 3 ] && [ "$#" = 2 ] || exit 1
case "$1" in "$TMPDIR"/tirith-approval-*.env) ;; *) exit 1 ;; esac
case "$2" in "$TMPDIR"/tirith-warnack-*.env) ;; *) exit 1 ;; esac
'''
    executable.unlink()
    try:
        for name, corrupt in (
            ('unreadable-approval', 'rm "$1"'),
            ('duplicate-approval', 'echo TIRITH_REQUIRES_APPROVAL=no >> "$1"'),
            ('missing-ack', 'rm "$2"'),
            ('conflicting-ack', 'echo TIRITH_WARN_ACK_REQUIRED=no >> "$2"'),
        ):
            executable.write_text(proxy + corrupt + ''' || exit 1
printf '%s\\n' "$response"
exit "$rc"
''')
            executable.chmod(0o700)
            start = len(tty.trace)
            tty.send(command)
            tty.wait(lambda: tty.trace.find(b'invalid or unavailable approval', start) >= 0,
                     name + ': metadata refusal', seconds=8)
            state = tty.buffer()
            check_buffer(name, state, '', 0, -1, 0)
            require(state.get('status') == 'degraded' and not (tty.path / 'invalid.txt').exists(),
                    name + ': corrupt response admitted')
            require(tty.trace.find(b'Approve?', start) < 0 and tty.trace.find(b'warning(s)?', start) < 0,
                    name + ': prompted on corrupt response')
            faults.append({'case': name, 'status': state['status'], 'effects': 0})
    finally:
        executable.unlink(missing_ok=True)
        executable.symlink_to(binary)


def interactive_case(root, pwsh, binary, hook, results=None, *, faults=None):
    if results is None:
        results = []
    path, env, executable = fixture(root, 'interactive', binary)
    env['TIRITH_POLICY_ROOT'] = str(path / 'operator')
    clip = path / 'clipboard.txt'
    clip.write_text('')
    code = 'function global:Get-Clipboard { param([switch]$Raw) if ($Raw) { Get-Content -Raw ' + quote(clip) + ' } else { Get-Content ' + quote(clip) + ' } }; '
    code += state_script(hook, executable, path / 'ready.json')
    code += BUFFER_PROBE + r"""
function global:prompt {
    $global:ProbeGeneration++
    Write-Probe prompt ([pscustomobject]@{generation=$global:ProbeGeneration;status=$global:TIRITH_STATUS;last_exit=$global:LASTEXITCODE}) -Replace
    'PROBE> '
}
Set-PSReadLineOption -HistorySaveStyle SaveNothing -HistorySavePath (Join-Path $PSScriptRoot 'history')
Set-PSReadLineKeyHandler -Key Ctrl+c -Function CancelLine
Set-PSReadLineKeyHandler -Key Ctrl+g -ScriptBlock {
    $state = Get-ProbeBuffer
    $state.generation = $global:ProbeGeneration
    $state.status = $global:TIRITH_STATUS
    $state.last_exit = $global:LASTEXITCODE
    Write-Probe buffer $state
}
"""
    code += "; Set-PSReadLineKeyHandler -Key Ctrl+t -ScriptBlock { if (Test-Path " + quote(path / 'temp-failure.flag') + ") { $env:TMPDIR=" + quote(path / 'unavailable-temp') + " } else { $env:TMPDIR=" + quote(path) + " }; [System.IO.File]::WriteAllText(" + quote(path / 'temp-control.txt') + ", 'configured') }"
    (path / 'init.ps1').write_text(code)
    tty = Terminal(pwsh, path, env, ['-NoExit', '-File', str(path / 'init.ps1')])
    try:
        tty.wait((path / 'ready.json').exists, 'interactive setup')
        tty.wait((path / 'prompt.json').exists, 'initial prompt')
        ready = read_json(path / 'ready.json')
        assert ready['after'] == ready['paste_after'] == 'CustomAction' and ready['loaded'] is True, ready
        assert ready['input_redirected'] is False and ready['output_redirected'] is False, ready
        initial = tty.buffer()
        check_buffer('initial hook', initial, '', 0, -1, 0)
        require(initial.get('status') == 'blocks', 'hook not ready in the first editor')
        tty.send('/usr/bin/true; Add-Content allowed.txt ran\r')
        tty.wait((path / 'allowed.txt').exists, 'allowed command')
        tty.wait(lambda: read_json(path / 'prompt.json')['generation'] >= 2, 'allowed prompt')
        assert (path / 'allowed.txt').read_text().splitlines() == ['ran']
        results.append({'case': 'allowed-once', 'passed': True})
        assert len(hook_load_records(path)) == 1, hook_load_records(path)
        # `status` may exit non-zero; /usr/bin/true keeps the later exit-code checks independent.
        tty.send('tirith status --json | Set-Content ' + quote(path / 'hook-status.json') + '; /usr/bin/true\r')
        tty.wait(lambda: read_json(path / 'prompt.json')['generation'] >= 3, 'hook freshness status prompt')
        freshness = read_json(path / 'hook-status.json')['hook_freshness']
        assert freshness['this_shell'] == 'current' and freshness['evidence'] == 'registered_hook_presence', freshness
        assert freshness['shell'] == 'pwsh' and freshness['blocking_proof'] is False, freshness
        results.append({'case': 'hook-load-recorded-current', 'passed': True, 'hook_freshness': freshness})
        tty.screen.begin_phase()
        tty.send("Write-Output 'Write-Output safe' | Invoke-Expression; Add-Content blocked.txt ran\r")
        tty.wait(lambda: tty.screen.display.contains(b'tirith: BLOCKED'), 'visible block diagnostic')
        state = tty.buffer()
        require(displayed('blocked-never', tty.screen.display.tokens()), 'invalid block display')
        tty.screen.begin_phase(False)
        check_buffer('blocked-never', state, '', 0, -1, 0)
        assert state['status'] == 'blocks', state
        tty.cancel()
        assert not (path / 'blocked.txt').exists()
        results.append({'case': 'blocked-never', 'passed': True, 'state': state})
        executable.unlink()
        start = len(tty.trace)
        tty.send('Add-Content missing-checker.txt ran\r')
        tty.output(b'checker or temporary storage unavailable', start)
        tty.cancel()
        state = read_json(path / 'prompt.json')
        assert not (path / 'missing-checker.txt').exists() and state['status'] == 'degraded', state
        assert state['last_exit'] == 0, state
        results.append({'case': 'missing-checker-no-execution', 'passed': True, 'state': state})
        executable.symlink_to(binary)
        tty.send('Add-Content recovered.txt ran\r')
        tty.wait((path / 'recovered.txt').exists, 'recovered command')
        tty.wait(lambda: read_json(path / 'prompt.json')['status'] == 'blocks', 'recovered status')
        assert (path / 'recovered.txt').read_text().splitlines() == ['ran']
        results.append({'case': 'checker-recovery', 'passed': True})
        executable.unlink()
        executable.write_text('#!/bin/sh\nexit 77\n')
        executable.chmod(0o700)
        tty.send('Add-Content unexpected.txt ran\r')
        tty.wait((path / 'unexpected.txt').exists, 'existing unexpected-exit fallback')
        tty.wait(lambda: read_json(path / 'prompt.json')['status'] == 'degraded', 'unexpected-exit degraded status')
        assert (path / 'unexpected.txt').read_text().splitlines() == ['ran']
        results.append({'case': 'unexpected-exit-existing-enter-fallback', 'passed': True})
        clip.write_text('Add-Content paste-unexpected.txt ran')
        start = len(tty.trace)
        tty.send(b'\x16')
        tty.output(b'paste blocked for safety', start)
        state = tty.buffer()
        check_buffer('unexpected-exit-paste-not-inserted', state, '', 0, -1, 0)
        assert state['status'] == 'degraded', state
        assert not (path / 'paste-unexpected.txt').exists()
        results.append({'case': 'unexpected-exit-paste-not-inserted', 'passed': True, 'state': state})
        executable.unlink()
        start = len(tty.trace)
        tty.send(b'\x16')
        tty.output(b'paste was not inserted', start)
        state = tty.buffer()
        check_buffer('missing-checker-paste-not-inserted', state, '', 0, -1, 0)
        assert state['status'] == 'degraded', state
        assert not (path / 'paste-unexpected.txt').exists()
        results.append({'case': 'missing-checker-paste-not-inserted', 'passed': True, 'state': state})
        executable.symlink_to(binary)
        clip.write_text('Add-Content paste-allowed.txt ran')
        tty.send(b'\x16')
        state = tty.buffer()
        text = clip.read_text()
        check_buffer('allowed paste insertion', state, text, len(text), -1, 0)
        assert state['status'] == 'blocks', state
        assert not (path / 'paste-allowed.txt').exists()
        tty.send(b'\r')
        tty.wait((path / 'paste-allowed.txt').exists, 'allowed pasted command')
        assert (path / 'paste-allowed.txt').read_text().splitlines() == ['ran']
        results.append({'case': 'paste-inserts-before-enter-executes-once', 'passed': True, 'state': state})
        tty.wait(lambda: read_json(path / 'prompt.json')['status'] == 'blocks', 'paste recovery status')
        clip.write_text('Add-Content multiline.txt first\nAdd-Content multiline.txt second')
        tty.send(b'\x16')
        state = tty.buffer()
        text = clip.read_text()
        check_buffer('exact multiline clipboard text', state, text, len(text), -1, 0)
        assert state['status'] == 'blocks', state
        assert not (path / 'multiline.txt').exists()
        tty.send(b'\r')
        tty.wait(lambda: (path / 'multiline.txt').read_text().splitlines() == ['first', 'second'], 'multiline execution')
        results.append({'case': 'multiline-paste-retains-exact-text', 'passed': True, 'state': state})
        tty.cancel()
        (path / 'temp-failure.flag').touch()
        tty.send(b'\x14')
        tty.wait((path / 'temp-control.txt').exists, 'temporary storage fault control')
        start = len(tty.trace)
        tty.send('Add-Content storage-unavailable.txt ran\r')
        tty.output(b'checker or temporary storage unavailable', start)
        tty.cancel()
        state = read_json(path / 'prompt.json')
        assert not (path / 'storage-unavailable.txt').exists() and state['status'] == 'degraded', state
        results.append({'case': 'missing-temporary-storage-no-execution', 'passed': True})
        (path / 'temp-failure.flag').unlink()
        (path / 'temp-control.txt').unlink()
        tty.send(b'\x14')
        tty.wait((path / 'temp-control.txt').exists, 'temporary storage restoration')
        tty.send('Add-Content storage-recovered.txt ran\r')
        tty.wait((path / 'storage-recovered.txt').exists, 'storage recovery command')
        tty.wait(lambda: read_json(path / 'prompt.json')['status'] == 'blocks', 'storage recovery status')
        assert (path / 'storage-recovered.txt').read_text().splitlines() == ['ran']
        results.append({'case': 'temporary-storage-recovery', 'passed': True})
        exercise_metadata_faults(tty, binary, executable, faults if faults is not None else [])
        _finish_editor(tty)
    finally:
        tty.close()
    return results


def native_editor_cases(root, pwsh, binary, hook, report):
    def run(data, reference=None):
        if reference is None:
            path, env, _ = editor_fixture(root, 'editor-reference', pwsh)
        else:
            path, env, _ = editor_fixture(root, 'editor', pwsh, binary, hook)
        tty = Terminal(pwsh, path, env, ['-NoExit', '-File', str(path / 'init.ps1')], WIDTH, HEIGHT)
        data['pid'] = tty.pid
        try:
            exercise_editor(tty, data, tty.pid, reference)
        finally:
            tty.close()
        data['final_effects'] = effects(path)

    reference = {'results': []}
    evidence = {'results': []}
    passed = False
    try:
        run(reference)
        run(evidence, reference)
        report['editor_final_effects'] = evidence['final_effects']
        validate_editor(evidence['results'], report['editor_final_effects'])
        validate_interactions(evidence['interactions'])
        passed = True
    finally:
        if not passed:
            report['editor_reference'] = reference
        report['editor_pid'] = evidence.get('pid')
        report['editor_console'] = evidence.get('console')
        report['interactions'] = evidence.get('interactions', [])
        for row in evidence['results']:
            row.update(case='editor-' + row['case'], passed=passed)
            report['results'].append(row)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--binary', type=Path, required=True)
    parser.add_argument('--powershell', type=Path, required=True)
    parser.add_argument('--hook', type=Path, required=True)
    parser.add_argument('--output', type=Path, required=True)
    group = parser.add_mutually_exclusive_group()
    group.add_argument('--noninteractive-only', action='store_true')
    group.add_argument('--interactive-only', action='store_true')
    args = parser.parse_args()
    binary, pwsh, hook = (p.resolve(strict=True) for p in (args.binary, args.powershell, args.hook))
    if not args.noninteractive_only and os.name != 'posix':
        parser.error('the interactive terminal runner currently requires a native POSIX PTY')
    args.output.mkdir(mode=0o700, parents=True, exist_ok=False)
    root = args.output.resolve(strict=True)
    report_path = root / 'report.json'
    report = {'schema_version': 1, 'platform': platform.platform(),
              'workflow_event_revision': os.environ.get('GITHUB_SHA'),
              'binary_sha256': digest(binary), 'powershell_sha256': digest(pwsh),
              'hook_sha256': digest(hook), 'harness_sha256': digest(Path(__file__)),
              'scope': 'posix-terminal-only' if args.interactive_only else 'noninteractive-only' if args.noninteractive_only else 'noninteractive-and-posix-terminal',
              'results': [], 'passed': False}
    try:
        if not args.noninteractive_only:
            _require_pty_observation()  # Refuse the full run before launching even the redirected cases.
        if not args.interactive_only:
            inactive_cases(root, pwsh, binary, hook, report['results'])
        if not args.noninteractive_only:
            if not args.interactive_only:
                inactive_terminal_cases(root, pwsh, binary, hook, report['results'])
            report['metadata_faults'] = []
            interactive_case(root, pwsh, binary, hook, report['results'], faults=report['metadata_faults'])
            native_editor_cases(root, pwsh, binary, hook, report)
        assert digest(binary) == report['binary_sha256'] and digest(pwsh) == report['powershell_sha256'] and digest(hook) == report['hook_sha256']
        report['passed'] = True
    except Exception as error:
        report['failure'] = str(error)
        report['failure_trace'] = traceback.format_exc(limit=8)
    finally:
        write_json(report_path, report)
    print(json.dumps({'passed': report['passed'], 'cases': len(report['results']),
                      'report': report_location(args.output, report_path)}))
    return 0 if report['passed'] else 1


if __name__ == '__main__':
    raise SystemExit(main())
