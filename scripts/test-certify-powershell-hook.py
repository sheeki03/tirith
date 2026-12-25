#!/usr/bin/env python3
"""Test terminal observation and native process bounds without requiring PowerShell."""
import importlib.util
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import time
from types import SimpleNamespace
import unittest
from unittest import mock

spec = importlib.util.spec_from_file_location(
    'powershell_certification', Path(__file__).with_name('certify-powershell-hook.py'))
harness = importlib.util.module_from_spec(spec)
spec.loader.exec_module(harness)


class TerminalObservation(unittest.TestCase):
    def test_first_prompt_needs_an_empty_effect_free_editor_in_both_hosts(self):
        for active in (False, True):
            initial = dict(line='', cursor=0, selection_start=-1, selection_length=0, generation=1,
                           clipboard_reads=0, paste_request=None, status='blocks' if active else None)
            harness.check_initial_editor(initial, active, [])
            for changed in (dict(line='leftover'), dict(cursor=1), dict(selection_start=0),
                            dict(selection_length=1), dict(generation=2), dict(generation=True),
                            dict(clipboard_reads=1), dict(paste_request={}), dict(status='degraded')):
                with self.subTest(active=active, changed=changed), self.assertRaises(ValueError):
                    harness.check_initial_editor(initial | changed, active, [])
            with self.assertRaises(ValueError):
                harness.check_initial_editor(initial, active, ['typed'])

    def test_split_cursor_queries_track_wide_combining_and_wrapped_input(self):
        screen = harness.Screen(10, 4)
        trace = bytearray()
        responses = []
        for byte in 'PROBE> 界e\u0301\x1b[6n!\x1b[6n\x1b[1;8H\x1b[6n'.encode():
            trace.append(byte)
            screen.update(trace, responses.append)
        self.assertEqual(responses, ['\x1b[1;10R', '\x1b[2;2R', '\x1b[1;8R'])
        self.assertEqual(screen.view(1), {'row': 0, 'column': 7, 'cursor_visible': True,
                                         'absolute_column': 7, 'lines': ['PROBE> 界e\u0301']})

    def test_host_placement_does_not_change_combining_cells_or_authorize_a_different_caret(self):
        screen = harness.Screen()
        lines, column = harness.editor_view('combining-input')
        trace = bytearray((harness.PROMPT + harness.PREFIX).encode())
        replies = []
        screen.update(trace)
        natural = screen.view(2)
        self.assertEqual((column, natural['column']), (11, 11))
        self.assertIsNone(natural['absolute_column'])
        for byte in b'\x1b[2;13H\x1b[?25h\x1b[6n':
            trace.append(byte)
            screen.update(trace, replies.append)
        control = screen.view(2)
        self.assertEqual(replies, ['\x1b[2;13R'])
        self.assertEqual(control['lines'], lines)
        self.assertEqual(control['absolute_column'], 12)
        self.assertTrue(harness.matches_screen(control, lines, column))
        self.assertFalse(harness.matches_screen(natural, lines, column, control))
        self.assertFalse(harness.matches_screen(control, lines, column, natural))
        trace.extend(b'\x1b[D\x1b[C')
        screen.update(trace)
        self.assertIsNone(screen.view(2)['absolute_column'])
        self.assertFalse(harness.matches_screen(screen.view(2), lines, column, control))
        trace.extend(b'\x1b[12G!')
        screen.update(trace)
        self.assertEqual(screen.view(2)['lines'][-1], "Output '界e\u0301!")
        self.assertIsNone(screen.view(2)['absolute_column'])

    def test_conpty_cursor_probe_cannot_reuse_a_pre_placement_frame(self):
        for late in (b'\x1b[40;13H', b'\x1b[12G', b'\x1b[40;', b'\xcc', b'\x1b[?25l'):
            with self.subTest(late=late):
                screen = harness.Screen()
                trace = bytearray(('\x1b[40;1H' + harness.PROMPT + harness.PREFIX).encode())
                screen.update(trace)
                row = {'case': 'combining-input', 'screen': screen.view(2)}
                def drain_after_file(ready, event):
                    self.assertFalse(ready())
                    trace.extend(late + b'\x1b]0;TirithProbe-7\x07')
                    self.assertTrue(ready())

                terminal = SimpleNamespace(screen=screen, trace=trace, wait=drain_after_file)
                with self.assertRaisesRegex(ValueError, 'frame changed'):
                    harness._confirm_conpty_frame(terminal, row, 7)

    def test_conpty_requires_this_complete_probe_after_the_sample(self):
        screen = harness.Screen()
        trace = bytearray(b'\x1b]0;TirithProbe-7\x07PROBE> ')
        screen.update(trace)
        row = {'case': 'cursor', 'screen': screen.view(1)}

        def drain(ready, event):
            self.assertFalse(ready())
            trace.extend(b'\x1b]0;TirithProbe-6\x07\x1b]2;TirithProbe-7')
            self.assertFalse(ready())
            trace.extend(b'\x1b\\')
            self.assertTrue(ready())

        terminal = SimpleNamespace(screen=screen, trace=trace, wait=drain)
        harness._confirm_conpty_frame(terminal, row, 7)
        self.assertEqual(screen.consumed, len(trace))
        self.assertEqual(screen.view(1), row['screen'])

    def test_screen_tracks_redraw_and_not_invisible_prompt_or_stale_tail(self):
        screen = harness.Screen(24, 4)
        trace = bytearray(b'\x1b]0;PROBE> hidden\x07PROBE> stale\r\n>> anchorend\'')
        screen.update(trace)
        self.assertEqual(screen.view(2)['lines'], ['PROBE> stale', ">> anchorend'"])
        trace.extend(b'\x1b[?25l\x1b[1A\r\x1b[2K\x1b[33mPROBE> \x1b[0m\x1b[J')
        screen.update(trace)
        self.assertEqual(screen.view(1), {'row': 0, 'column': 7, 'cursor_visible': False,
                                         'absolute_column': None, 'lines': ['PROBE>']})
        trace.extend(b'\x1b[?25h\x1b[2;1H\x1b[6n')
        positions = []
        screen.update(trace, positions.append)
        self.assertEqual(positions, ['\x1b[2;1R'])
        self.assertEqual(screen.view(2)['lines'], ['PROBE>', ''])
        self.assertTrue(screen.view(2)['cursor_visible'])

    def test_cursor_reports_follow_scroll_at_bottom_of_narrow_terminal(self):
        screen = harness.Screen(8, 2)
        positions = []
        screen.update(b'old\r\n12345678ab\x1b[6n\r\x1b[K>> last\x1b[2D\x1b[6n', positions.append)
        self.assertEqual(positions, ['\x1b[2;3R', '\x1b[2;6R'])
        self.assertEqual(screen.view(2), {'row': 1, 'column': 5, 'cursor_visible': True,
                                         'absolute_column': None, 'lines': ['12345678', '>> last']})


    def test_split_marker_requires_adjacent_rendered_cells(self):
        start = b'\x1b[33mpaste>\x1b[0m input\r\ntirith: BL'
        end = b'\x1b[1mOCKED\x1b[0m\r\nPROBE> '
        for gap in (b'\r\x1b[2K', b'\r', b'\b', b'\x1b[C', b'\x1b[2D', b'\x1b[E',
                    b'\x1b[5;1H', b'\t', b'\n', b'\r\n\r\n'):
            with self.subTest(gap=gap):
                tokens = harness.display_tokens(start + gap + end)
                self.assertEqual(tokens, ['paste>', 'PROBE>'])
                self.assertFalse(harness.displayed('refused-paste', tokens))
        for gap in (b'', b'\x1b[K', b'\r\n'):
            with self.subTest(gap=gap):
                self.assertTrue(harness.displayed('refused-paste', harness.display_tokens(start + gap + end)))

    def test_later_frame_can_remove_a_previously_complete_diagnostic(self):
        for change in (b'\x1b[A\r\x1b[2K', b'\x1b[2;9H\x1b[X', b'\x1b[2;10Hx',
                       b'\x1b[2;9H\x1b[P', b'\x1b[2;9H\x1b[@'):
            with self.subTest(change=change):
                screen = harness.Screen()
                screen.begin_phase()
                trace = bytearray(b'command> input\r\ntirith: BLOCKED\r\nPROBE> ')
                screen.update(trace)
                self.assertTrue(harness.displayed('blocked-never', screen.display.tokens()))
                trace.extend(change + b'\x1b[3;8H')
                screen.update(trace)
                self.assertEqual(screen.view(1)['lines'], ['PROBE>'])
                self.assertEqual(screen.display.tokens(), ['command>', 'PROBE>'])
                self.assertFalse(harness.displayed('blocked-never', screen.display.tokens()))

    def test_cursor_rewrites_cannot_change_the_visible_order_or_split_a_wrap(self):
        for trace in (b'\x1b[3;1Hcommand>\x1b[2;1Htirith: BLOCKED\x1b[1;1HPROBE> ',
                      b'\x1b[3;1HPROBE> \x1b[1;1Hcommand>\x1b[2;1Htirith: BLOCKED',
                      b'command>\r\ntirith: BL\r\nOCKED\r\nPROBE> \x1b[2;11Hmore\x1b[4;8H'):
            with self.subTest(trace=trace):
                self.assertFalse(harness.displayed('blocked-never', harness.display_tokens(trace)))

    def test_moved_lines_keep_their_own_cells_until_deleted(self):
        screen = harness.Screen(24, 4)
        screen.begin_phase()
        trace = bytearray(b'command> input\r\ntirith: BLOCKED\r\nPROBE> \x1b[2;1H\x1b[L\x1b[4;8H')
        screen.update(trace)
        self.assertEqual(screen.view(4)['lines'], ['command> input', '', 'tirith: BLOCKED', 'PROBE>'])
        self.assertTrue(harness.displayed('blocked-never', screen.display.tokens()))
        trace.extend(b'\x1b[3;1H\x1b[M\x1b[3;8H')
        screen.update(trace)
        self.assertEqual(screen.view(3)['lines'], ['command> input', '', 'PROBE>'])
        self.assertEqual(screen.display.tokens(), ['command>', 'PROBE>'])

    def test_soft_wrapped_marker_survives_scroll_but_not_scrollback_clear(self):
        screen = harness.Screen(10, 2)
        screen.begin_phase()
        trace = bytearray()
        for byte in b'command> \r\ntirith: BL\x1b[31mOCKED\x1b[0m\r\nPROBE> ':
            trace.append(byte)
            screen.update(trace)
        self.assertEqual(screen.view(2)['lines'], ['OCKED', 'PROBE>'])
        self.assertTrue(harness.displayed('blocked-never', screen.display.tokens()))
        trace.extend(b'\x1b[3J')
        screen.update(trace)
        self.assertEqual(screen.display.tokens(), ['PROBE>'])

    def test_phase_does_not_reuse_old_cells_or_expose_split_control_strings(self):
        screen = harness.Screen()
        trace = bytearray(b'PROBE> \r\ncommand> input\r\ntirith: BL\x1b]0;')
        screen.update(trace)
        screen.begin_phase()
        for byte in (b'tirith: BLOCKED\x07OCKED\r\n\x1bPpaste>\x1b\\\x1b_commend PROBE>\x1b\\'
                     b'\x1b[33mPROBE> \x1b[0m\x1b[1;8H'):
            trace.append(byte)
            screen.update(trace)
        self.assertEqual(screen.display.tokens(), ['PROBE>'])
        self.assertEqual(screen.view(1)['lines'], ['PROBE>'])
        self.assertFalse(screen.display.fresh_prompt(screen.row))
        trace.extend(b'\r\x1b[2KPROBE> \x1b[4;1H\x1b[2K\x1b[1;8H')
        screen.update(trace)
        self.assertTrue(screen.display.fresh_prompt(screen.row))
        self.assertEqual(screen.display.tokens(), ['PROBE>'])
        trace.extend(b'\x1b[2J')
        screen.update(trace)
        self.assertEqual(screen.display.tokens(), [])

    def test_scrolled_diagnostic_requires_a_fresh_prompt_at_the_cursor(self):
        screen = harness.Screen(16, 3)
        trace = bytearray(b'PROBE> wrapped input\r\ncommand> input\r\ntirith: BLOCKED\r\n'
                          b'first diagnostic\r\nsecond diagnostic\r\n')
        screen.update(trace)
        self.assertNotEqual(screen.view(1)['lines'], ['PROBE>'])
        self.assertFalse(harness.displayed('blocked-never', harness.display_tokens(trace)))
        phase = trace.index(b'command>')
        trace.extend(b'\x1b[3;1H\x1b[2KPROBE> \x1b[6n')
        positions = []
        screen.update(trace, positions.append)
        self.assertEqual(positions, ['\x1b[3;8R'])
        self.assertTrue(harness.displayed('blocked-never', harness.display_tokens(trace[phase:])))
        self.assertEqual(screen.view(1), {'row': 2, 'column': 7, 'cursor_visible': True,
                                         'absolute_column': None, 'lines': ['PROBE>']})


class ApprovalTimeout(unittest.TestCase):
    prompt = b'Approve? (1 sec timeout) [y/N] '
    fallback = b'\r\ntirith: approval timed out - fallback: allow\r\n'

    def replay(self, *frames, eager=False, resume=None):
        # Each poll can see multiple reads. Timestamps are when the driver
        # received bytes, not when a later poll noticed the finished text.
        trace = harness.TerminalTrace()
        screen = harness.Screen()
        screen.begin_phase()
        batches = iter(frames)

        def wait(predicate, description):
            while not predicate():
                batch = next(batches, None)
                self.assertIsNotNone(batch, description)
                for stamp, data in batch:
                    trace.record(data, stamp)
                    if eager:  # PTY renders during the pump; ConPTY drains before the poll.
                        screen.update(trace)

        terminal = SimpleNamespace(trace=trace, screen=screen, wait=wait)
        harness._observe_timeout(terminal, 'timeout-reject-ack', 1, 'allow', resume)
        return screen.display.tokens()

    def test_immediate_or_early_fallback_has_no_full_operator_window(self):
        for frames in (
                ([(20, self.prompt + self.fallback)],),
                ([(20, self.prompt), (21.2, self.fallback)],),
                ([(20, self.prompt)], [(20.999, self.fallback)]),
                ([(20, self.prompt)], [(20.8, self.fallback[:10]), (21.1, self.fallback[10:])]),
                ([(20, self.prompt[:8])], [(20.5, self.prompt[8:])], [(21, self.fallback)])):
            with self.subTest(frames=frames), self.assertRaisesRegex(ValueError, 'pending|full timeout'):
                self.replay(*frames)

    def test_short_receipt_window_cannot_distinguish_a_delayed_prompt_read(self):
        with self.assertRaisesRegex(ValueError, 'inconclusive approval window.*delayed prompt read'):
            self.replay([(20.25, self.prompt)], [(21, self.fallback)])

    def test_conpty_delay_never_counts_towards_the_operator_window(self):
        for eager in (False, True):
            with self.subTest(eager=eager), tempfile.TemporaryDirectory() as root:
                gate = Path(root) / 'window.resume'
                frames = ([(20, self.prompt)], [(20.016, b'\x1b[?25h')])
                with mock.patch.object(harness.time, 'monotonic', return_value=20.25):
                    with self.assertRaisesRegex(ValueError, 'observer release'):
                        self.replay(*frames, [(21.249, self.fallback)], eager=eager, resume=gate)
                    self.assertTrue(gate.is_file())
                    with self.assertRaises(FileExistsError):
                        self.replay(*frames, [(21.25, self.fallback)], eager=eager, resume=gate)
                    gate.unlink()
                    with self.assertRaisesRegex(ValueError, 'observer release'):
                        self.replay(*frames, [(21.249, self.fallback[:9]), (21.3, self.fallback[9:])],
                                    eager=eager, resume=gate)
                    gate.unlink()
                    self.replay(*frames, [(21.25, self.fallback)], eager=eager, resume=gate)

    def test_slow_gate_publication_does_not_shorten_the_window(self):
        for eager in (False, True):
            with self.subTest(eager=eager), tempfile.TemporaryDirectory() as root:
                gate = Path(root) / 'window.resume'
                with mock.patch.object(harness.time, 'monotonic',
                                       side_effect=lambda: 20.25 if gate.exists() else 20):
                    with self.assertRaisesRegex(ValueError, 'observer release'):
                        self.replay([(20, self.prompt)], [(21.1, self.fallback)], eager=eager, resume=gate)

    def test_coalesced_approval_does_not_release_clock(self):
        with tempfile.TemporaryDirectory() as root:
            gate = Path(root) / 'window.resume'
            with self.assertRaisesRegex(ValueError, 'pending'):
                self.replay([(20, self.prompt + self.fallback)], resume=gate)
            self.assertFalse(gate.exists())

    def test_cursor_updates_in_the_same_poll_do_not_date_the_fallback(self):
        for eager in (False, True):
            for start in (21, 21.05):
                with self.subTest(eager=eager, start=start):
                    tokens = self.replay([(20, self.prompt)],
                                         [(20.95, b'\x1b[?25h'), (start, self.fallback + b'PROBE> ')],
                                         eager=eager)
                    self.assertEqual(tokens, ['PROBE>'])

    def test_cursor_update_cannot_hide_a_partial_early_fallback(self):
        for eager in (False, True):
            with self.subTest(eager=eager), self.assertRaisesRegex(ValueError, 'full timeout'):
                self.replay([(20, self.prompt)],
                            [(20.95, b'\x1b[?25h'), (20.999, self.fallback[:10]), (21, self.fallback[10:])],
                            eager=eager)

    def test_delayed_fallback_keeps_the_fresh_redraw_after_expiry(self):
        for start in (21, 21.2):
            with self.subTest(start=start):
                tokens = self.replay([(20, self.prompt)], [(20.1, b'\x1b[?25h')],
                                     [(start, self.fallback[:10])], [(start + .01, self.fallback[10:] + b'PROBE> ')])
                self.assertEqual(tokens, ['PROBE>'])


class RedrawFailure(unittest.TestCase):
    def test_dead_editor_never_receives_a_diagnostic_keystroke(self):
        row = {'case': 'wrapped-input'}
        attempted = []

        def exited():
            raise ValueError('PowerShell exited before wrapped-input: terminal output and editor redraw')

        with self.assertRaisesRegex(ValueError, 'exited before wrapped-input') as failure:
            harness._observe_redraw(row, exited, lambda: False, lambda: attempted.append('Ctrl+G'))
        self.assertEqual(attempted, [])
        self.assertEqual(row['redraw_failure'], str(failure.exception))

    def test_failed_liveness_or_probe_cannot_replace_redraw_error(self):
        def redraw():
            raise AssertionError('wrapped-input: missing redraw')

        def unavailable():
            raise OSError('process handle unavailable')

        def broken_pipe():
            raise BrokenPipeError('Ctrl+G pipe closed')

        def no_sample():
            raise ValueError('sample not observed')

        for live, probe, secondary in ((unavailable, broken_pipe, 'process handle unavailable'),
                                       (lambda: True, broken_pipe, 'Ctrl+G pipe closed'),
                                       (lambda: True, no_sample, 'sample not observed')):
            with self.subTest(secondary=secondary):
                row = {'case': 'wrapped-input'}
                with self.assertRaisesRegex(AssertionError, 'wrapped-input: missing redraw'):
                    harness._observe_redraw(row, redraw, live, probe)
                self.assertEqual(row['probe_failure'], secondary)

    def test_live_diagnostic_cannot_turn_a_failed_frame_into_success(self):
        row = {'case': 'wrapped-input'}

        def redraw():
            raise ValueError('wrapped-input: missing redraw')

        with self.assertRaisesRegex(ValueError, 'wrapped-input: missing redraw'):
            harness._observe_redraw(row, redraw, lambda: True, lambda: row.update(line=harness.REFUSED))
        self.assertEqual(row['line'], harness.REFUSED)

        def no_sample():
            raise ValueError('sample not observed')

        with self.assertRaisesRegex(ValueError, 'sample not observed'):
            harness._observe_redraw({}, lambda: None, lambda: True, no_sample)


class NativeProcessBounds(unittest.TestCase):
    def setUp(self):
        self.directory = tempfile.TemporaryDirectory()
        self.addCleanup(self.directory.cleanup)
        self.root = Path(self.directory.name)

    def test_report_preserves_native_spelling_only_for_the_written_file(self):
        child = self.root / 'child'
        child.mkdir()
        requested = child / '..'
        written = requested.resolve(strict=True) / 'report.json'
        harness.write_json(written, {'passed': True})
        self.assertEqual(harness.report_location(requested, written), str(requested / 'report.json'))

        other = child / 'report.json'
        other.write_bytes(written.read_bytes())
        with self.assertRaisesRegex(ValueError, 'report destination changed'):
            harness.report_location(requested, other)

    def run_fixture(self, code, timeout=5):
        harness.run_bounded([sys.executable, '-I', '-c', code], self.root,
                            dict(os.environ), self.root / 'process.log', timeout)

    def test_fast_oversized_output_is_rejected_after_process_exit(self):
        with self.assertRaisesRegex(AssertionError, 'output limit'):
            self.run_fixture('import os; os.write(1, b"x" * 3145728)')

    def test_nonzero_native_exit_is_not_accepted(self):
        with self.assertRaisesRegex(AssertionError, 'native process exit 17'):
            self.run_fixture('raise SystemExit(17)')

    def test_stalled_native_process_is_bounded(self):
        start = time.monotonic()
        with self.assertRaisesRegex(AssertionError, 'time/output limit'):
            self.run_fixture('import time; time.sleep(30)', timeout=.1)
        self.assertLess(time.monotonic() - start, 5)

    @unittest.skipUnless(os.name == 'posix', 'native POSIX process-group contract')
    def test_background_descendant_is_stopped_when_direct_child_finishes(self):
        # The direct child exits normally; its descendant would write later if
        # the harness only cleaned up a still-running direct child.
        self.run_fixture(
            'import os, pathlib, time; child = os.fork(); '
            'os._exit(0) if child else None; time.sleep(.6); '
            'pathlib.Path("escaped.txt").write_text("ran")')
        time.sleep(.8)
        self.assertFalse((self.root / 'escaped.txt').exists())

    def test_existing_evidence_directory_is_never_overwritten(self):
        sentinel = self.root / 'sentinel'
        sentinel.write_text('retain me')
        process = subprocess.run([
            sys.executable, '-I', str(Path(harness.__file__)),
            '--binary', sys.executable, '--powershell', sys.executable,
            '--hook', str(sentinel), '--output', str(self.root),
            '--noninteractive-only'], capture_output=True, timeout=5)
        self.assertNotEqual(process.returncode, 0)
        self.assertEqual(sentinel.read_text(), 'retain me')
        self.assertFalse((self.root / 'report.json').exists())

    def test_missing_nonreaping_observation_refuses_before_pty_fork(self):
        with mock.patch.object(os, 'waitid', None, create=True), \
                mock.patch.dict(sys.modules, pty=SimpleNamespace(fork=self.fail)):
            with self.assertRaisesRegex(harness.Unsupported, 'waitid with WNOWAIT'):
                harness.Terminal(sys.executable, self.root, {}, [])

    @unittest.skipUnless(os.name == 'posix', 'native POSIX PTY contract')
    def test_completed_editor_cannot_pass_on_forced_cleanup_or_abnormal_exit(self):
        for finish, error in (('exit 0', None), ('exit 17', 'status 17'), ('read again', 'did not exit naturally')):
            with self.subTest(finish=finish):
                path = self.root / finish
                path.mkdir()
                child = path / 'editor'
                child.write_text('#!/bin/sh\necho ready\nIFS= read -r line\n'
                                 '[ "$line" = "exit 0" ] || exit 42\necho "$line" > request\n' + finish + '\n')
                child.chmod(0o700)
                terminal = harness.Terminal(child, path, {'PATH': '/usr/bin:/bin'}, [])
                try:
                    terminal.wait(lambda: b'ready' in terminal.trace, 'ready', seconds=3)
                    if error:
                        with self.assertRaisesRegex(ValueError, error):
                            harness._finish_editor(terminal, seconds=.5)
                    else:
                        harness._finish_editor(terminal, seconds=3)
                        self.assertFalse(terminal.is_running())
                finally:
                    terminal.close()
                self.assertEqual((path / 'request').read_text(), 'exit 0\n')
                with self.assertRaises(ChildProcessError):
                    os.waitpid(terminal.pid, os.WNOHANG)

    @unittest.skipUnless(os.name == 'posix', 'native POSIX PTY contract')
    def test_quick_exit_terminal_is_reaped_and_trace_is_retained(self):
        terminal = harness.Terminal('/usr/bin/true', self.root, dict(os.environ), [])
        try:
            terminal.wait(lambda: terminal.disconnected, 'quick child PTY EOF', seconds=5)
            # EOF makes is_running() false even before the child is waitable.
            terminal.wait_exit(seconds=5)
            event = os.waitid(os.P_PID, terminal.pid, os.WEXITED | os.WNOHANG | os.WNOWAIT)
            self.assertEqual((event.si_pid, event.si_code, event.si_status), (terminal.pid, os.CLD_EXITED, 0))
        finally:
            terminal.close()
        self.assertTrue((self.root / 'terminal.log').is_file())
        with self.assertRaises(ChildProcessError):
            os.waitpid(terminal.pid, os.WNOHANG)


if __name__ == '__main__':
    unittest.main()
