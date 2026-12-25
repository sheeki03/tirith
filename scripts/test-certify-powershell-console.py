#!/usr/bin/env python3
"""Pure launch and admission controls for Windows console evidence, not a native run."""
import importlib.util
from pathlib import Path
import tempfile
import unittest

spec = importlib.util.spec_from_file_location('console', Path(__file__).with_name('certify-powershell-console.py'))
console = importlib.util.module_from_spec(spec)
spec.loader.exec_module(console)
editor = console.hook


def observations(*, conpty=False):
    # Complete synthetic observations, independent of the driver's case table.
    # No PowerShell, Windows API, or fake shell is involved in these tests.
    reads = 0
    control_prompt = 1
    psreadline = '2.4.5' if conpty else '2.3.6'

    def request(line, cursor, start=-1, length=0):
        return {'raw': True, 'line': line, 'cursor': cursor,
                'selection_start': start, 'selection_length': length}

    def sample(case, generation, line='', cursor=0, column=7, selection=(-1, 0),
               display=(), paste=None, native_column=None):
        nonlocal reads, control_prompt
        if paste:
            reads += 1
        # All wrap boundaries are ASCII. On the two Unicode rows the wide
        # and combining characters balance before a wrap; columns below are
        # specified independently so one width error cannot mask the other.
        rendered = []
        for index, part in enumerate(line.split('\n')):
            part = ('>> ' if index else 'PROBE> ') + part
            rendered.extend(part[i:i + 48].rstrip(' ') for i in range(0, len(part), 48))
        row = {'case': case, 'status': 'blocks', 'generation': generation,
               'line': line, 'cursor': cursor, 'column': column if native_column is None else native_column, 'row': 39,
               'screen': {'row': 39, 'column': column, 'cursor_visible': True, 'lines': rendered,
                          'absolute_column': None},
               'selection_start': selection[0], 'selection_length': selection[1],
               'paste_request': paste, 'clipboard_reads': reads,
               'display': list(display), 'effects': ['typed', 'pasted'] if case == 'paste-enter-once' else ['typed']}
        if case != 'refused-paste':
            cancelled = case in ('allowed-once', 'blocked-never', 'cancel-after-block', 'cancel-edit', 'paste-enter-once')
            if cancelled:
                control_prompt += 1
            row['reference'] = dict(row, status=None, generation=control_prompt, paste_request=None,
                                    clipboard_reads=0, effects=[], display=['PROBE>'] if cancelled else [],
                                    screen=dict(row['screen'], lines=rendered.copy()))
        return row

    text = editor.PREFIX + editor.MULTILINE + editor.SUFFIX
    point = len(text) - len(editor.SUFFIX)
    edited = text[:point] + '!' + text[point:]
    wrapped = len(editor.REFUSED) - 1
    wide_column = (7 + len(editor.WIDE) + 1) % 48
    return {
        'pid': 42, 'terminal_bytes': 8192, 'terminal_sha256': '1' * 64,
        'console': {'pid': 42, 'host': 'ConsoleHost', 'version': '7.5.0', 'width': 48, 'height': 40,
                    'user_interactive': True, 'input_redirected': False, 'output_redirected': False,
                    'input_code_page': 65001, 'output_code_page': 65001, 'cell_columns': [1, 3, 5],
                    'psreadline': psreadline, 'edit_mode': 'Windows', 'loaded': True, 'candidate': True,
                    'integration': 'pwsh',
                    'reference': {
                        'pid': 41, 'final_effects': [], 'terminal_bytes': 4096, 'terminal_sha256': '2' * 64,
                        'cleanup': {'leader_reaped': True, 'job_empty': True, 'console_closed': True,
                                    'output_drained': True},
                        'console': {'pid': 41, 'host': 'ConsoleHost', 'version': '7.5.0', 'width': 48, 'height': 40,
                                    'user_interactive': True, 'input_redirected': False, 'output_redirected': False,
                                    'input_code_page': 65001, 'output_code_page': 65001, 'cell_columns': [1, 3, 5],
                                    'psreadline': psreadline, 'edit_mode': 'Windows', 'loaded': None,
                                    'integration': None, 'status': None, 'enter': 'AcceptLine', 'paste': 'Paste'}},
                    'unbound_refused': True, 'relative_refused': True, 'missing_refused': True,
                    'status': 'blocks', 'enter': 'CustomAction', 'paste': 'CustomAction'},
        'cleanup': {'leader_reaped': True, 'job_empty': True, 'console_closed': True, 'output_drained': True},
        'results': [
            sample('allowed-once', 2, display=('PROBE>',)),
            sample('wrapped-input', 2, editor.REFUSED, wrapped, (7 + wrapped) % 48),
            sample('blocked-never', 3, display=('command>', 'tirith: BLOCKED', 'PROBE>')),
            sample('edit-after-block', 3, editor.RETRY, len(editor.RETRY), 7 + len(editor.RETRY)),
            sample('cancel-after-block', 4, display=('PROBE>',)),
            sample('wide-input', 4, editor.WIDE, len(editor.WIDE), wide_column),
            sample('combining-input', 4, editor.PREFIX, len(editor.PREFIX), wide_column + 1,
                   native_column=12 if conpty else None),
            sample('multiline-paste', 4, text, point, 9,
                   paste=request(editor.PREFIX + editor.SUFFIX, len(editor.PREFIX))),
            sample('selection', 4, text, point - 1, 8, (point - 1, 1)),
            sample('before-display', 4, text, point, 9),
            sample('refused-paste', 5, text, point, 9, display=('paste>', 'tirith: BLOCKED', 'PROBE>'),
                   paste=request(text, point)),
            sample('edit-after-display', 5, edited, point + 1, 10),
            sample('selected-refusal', 6, edited, point, 9, (point, 1),
                   display=('paste>', 'tirith: BLOCKED', 'PROBE>'), paste=request(edited, point, point, 1)),
            sample('cancel-edit', 7, display=('PROBE>',)),
            sample('paste-before-enter', 7, editor.PASTED, len(editor.PASTED), 7 + len(editor.PASTED),
                   paste=request('', 0)),
            sample('paste-enter-once', 8, display=('PROBE>',)),
        ],
        'final_effects': ['typed', 'pasted'],
        'approval_windows': [
            {'case': name, 'pid': 42, 'ordinal': i, 'ticks': 1000, 'frequency': 1000}
            for i, name in enumerate(('timeout-reject-ack', 'timeout-and-ack', 'timeout-block'), 1)
        ],
        'interactions': [
            dict(case='hard-block', approval_prompts=0, ack_prompts=0, effects=0),
            dict(case='reject', approval_prompts=1, ack_prompts=0, effects=0),
            dict(case='grant-reject-ack', approval_prompts=1, ack_prompts=1, effects=0),
            dict(case='grant-and-ack', approval_prompts=1, ack_prompts=1, effects=1),
            dict(case='timeout-reject-ack', approval_prompts=1, ack_prompts=1, effects=1),
            dict(case='timeout-and-ack', approval_prompts=1, ack_prompts=1, effects=2),
            dict(case='timeout-block', approval_prompts=1, ack_prompts=0, effects=2),
            dict(case='ack-only', approval_prompts=0, ack_prompts=1, effects=3),
        ],
    }


class LaunchControls(unittest.TestCase):
    def test_failed_reference_reports_only_source_coordinates_and_progress(self):
        report = {'editor_reference': {'results': [{'case': 'allowed-once', 'line': 'private text'}]}}
        try:
            editor.check_buffer('private label', {'line': 'private text'}, '', 0, -1, 0)
        except ValueError as error:
            context = console.failure_context(error, report)
        else:
            self.fail('unexpected buffer accepted')
        self.assertGreater(context.pop('line'), 0)
        self.assertEqual(context, {'source': 'hook', 'reference': 1, 'interactions': 0})

    def test_input_drift_after_both_editors_retains_reference_progress(self):
        report = observations(conpty=True)
        report['editor_reference'] = {'results': [row['reference'] for row in report['results']
                                                  if 'reference' in row]}
        with tempfile.TemporaryDirectory() as directory:
            image = Path(directory) / 'candidate'
            staged = Path(directory) / 'staged'
            image.write_bytes(b'initial')
            staged.write_bytes(image.read_bytes())
            report['binary_sha256'] = console.digest(image)
            inputs = {'binary_sha256': image}
            for changed in (image, staged):
                with self.subTest(changed=changed.name):
                    changed.write_bytes(b'different')
                    with self.assertRaisesRegex(ValueError, 'native inputs changed') as failed:
                        console.finish_evidence(report, inputs, staged)
                    progress = console.failure_context(failed.exception, report)
                    self.assertEqual((progress['reference'], progress['interactions']), (15, 8))
                    changed.write_bytes(b'initial')
            console.finish_evidence(report, inputs, staged)
            self.assertNotIn('editor_reference', report)

    def test_redirected_parent_streams_are_restored_even_on_launch_failure(self):
        for original in ({-10: 8, -11: 12, -12: 12}, {-10: None, -11: 16, -12: 20}):
            with self.subTest(original=original):
                handles = original.copy()
                with self.assertRaisesRegex(OSError, 'launch failed'):
                    with console._console_stdio(handles.__getitem__, handles.__setitem__):
                        self.assertEqual(handles, {-10: None, -11: None, -12: None})
                        raise OSError('launch failed')
                self.assertEqual(handles, original)

    def test_partial_stream_setup_restores_already_detached_streams(self):
        handles = {-10: 8, -11: 12, -12: 16}

        def set_handle(slot, value):
            if slot == -12 and value is None:
                raise OSError('cannot detach stderr')
            handles[slot] = value

        with self.assertRaisesRegex(OSError, 'cannot detach stderr'):
            with console._console_stdio(handles.__getitem__, set_handle):
                self.fail('launched with a redirected stream')
        self.assertEqual(handles, {-10: 8, -11: 12, -12: 16})


class EvidenceControls(unittest.TestCase):
    def test_timeout_requires_three_distinct_complete_host_clock_witnesses(self):
        for change in (lambda w: w.clear(), lambda w: w.append(w[-1]), lambda w: w.reverse(),
                       lambda w: w[1].update(ordinal=1), lambda w: w[0].update(ordinal=True),
                       lambda w: w[2].update(ticks=999), lambda w: w[2].update(frequency=0),
                       lambda w: w[1].update(ticks=999, frequency=999), lambda w: w[2].update(pid=41)):
            report = observations()
            change(report['approval_windows'])
            with self.assertRaisesRegex(ValueError, 'approval'):
                console.validate_evidence(report)

    def test_redirected_unavailable_and_inactive_are_distinct(self):
        for field, value, reason in (('input_redirected', True, 'redirected_console'),
                                     ('output_redirected', True, 'redirected_console'),
                                     ('user_interactive', False, 'noninteractive_desktop'),
                                     ('psreadline', None, 'psreadline_unavailable')):
            for reference in (False, True):
                with self.subTest(field=field, reference=reference):
                    report = observations()
                    host = report['console']
                    if reference:
                        host = host['reference']['console']
                    host[field] = value
                    with self.assertRaisesRegex(editor.Unsupported, reason):
                        console.validate_evidence(report)
        for field, value in (('input_redirected', None), ('loaded', False), ('candidate', 1),
                             ('width', 120), ('height', None), ('pid', 43),
                             ('unbound_refused', False), ('relative_refused', 1), ('missing_refused', None),
                             ('enter', 'AcceptLine'), ('paste', 'Paste')):
            with self.subTest(field=field):
                report = observations()
                report['console'][field] = value
                with self.assertRaises(ValueError) as failure:
                    console.validate_evidence(report)
                self.assertNotIsInstance(failure.exception, editor.Unsupported)

    def test_utf8_console_observations_are_required_on_both_conpty_hosts_only(self):
        for control in (False, True):
            for key in ('input_code_page', 'output_code_page'):
                for value in (None, 437, '65001', 65001.0):
                    with self.subTest(control=control, key=key, value=value):
                        report = observations(conpty=True)
                        host = report['console']
                        if control:
                            host = host['reference']['console']
                        if value is None:
                            del host[key]
                        else:
                            host[key] = value
                        with self.assertRaisesRegex(ValueError, 'UTF-8') as failure:
                            console.validate_evidence(report)
                        self.assertNotIsInstance(failure.exception, editor.Unsupported)

        report = observations()
        for host in (report['console'], report['console']['reference']['console']):
            del host['input_code_page'], host['output_code_page']
        editor.validate_console(report['console'], report['pid'])
        with self.assertRaisesRegex(ValueError, 'UTF-8'):
            console.validate_evidence(report)

    def test_effects_must_appear_exactly_once_and_only_after_enter(self):
        console.validate_evidence(observations())
        for case, effects in (('allowed-once', []), ('allowed-once', ['typed', 'typed']),
                              ('blocked-never', ['typed', 'refused']), ('cancel-edit', ['typed', 'cancelled']),
                              ('edit-after-block', ['typed', 'retry']), ('selected-refusal', ['typed', 'refused']),
                              ('paste-before-enter', ['typed', 'pasted']), ('paste-enter-once', ['typed'])):
            self.reject(case, effects=effects)
        report = observations()
        report['final_effects'].append('pasted')
        with self.assertRaisesRegex(ValueError, 'teardown'):
            console.validate_evidence(report)

    def reject(self, case, **changes):
        with self.subTest(case=case, changes=changes):
            report = observations()
            next(row for row in report['results'] if row['case'] == case).update(changes)
            with self.assertRaisesRegex(ValueError, case):
                console.validate_evidence(report)

    def test_editor_and_screen_evidence_are_both_required(self):
        self.reject('wrapped-input', cursor=len(editor.REFUSED))
        self.reject('blocked-never', line=editor.REFUSED)
        self.reject('edit-after-block', line=editor.REFUSED + editor.RETRY)
        self.reject('wide-input', column=(7 + len(editor.WIDE)) % 48)
        self.reject('combining-input', column=(7 + len(editor.PREFIX) + 1) % 48)
        self.reject('multiline-paste', line=editor.BUFFER.replace('e\u0301', 'é'))
        self.reject('selection', selection_length=0)
        self.reject('selection', selection_length=True)
        self.reject('before-display', column=1)
        self.reject('refused-paste', cursor=0)
        self.reject('refused-paste', column=0)
        self.reject('refused-paste', line=editor.BUFFER + editor.REFUSED)
        self.reject('refused-paste', row=19)
        self.reject('edit-after-display', line=editor.BUFFER + '!')
        self.reject('cancel-edit', generation=6)
        self.reject('cancel-edit', column=0)
        self.reject('paste-before-enter', status='degraded')

    def test_requires_an_independent_matching_unhooked_host(self):
        for field, value in (('pid', 42), ('version', '7.5.1'), ('psreadline', '2.4.5'), ('width', 49),
                             ('edit_mode', 'Emacs'), ('loaded', True), ('paste', 'CustomAction'),
                             ('enter', 'CustomAction'), ('integration', 'pwsh')):
            with self.subTest(field=field):
                report = observations()
                report['console']['reference']['console'][field] = value
                with self.assertRaises(ValueError):
                    console.validate_evidence(report)
        for change in ({'final_effects': ['typed']}, {'cleanup': {}}, {'pid': 42}):
            with self.subTest(change=change):
                report = observations()
                report['console']['reference'].update(change)
                with self.assertRaises(ValueError):
                    console.validate_evidence(report)

    def test_raw_conpty_control_and_hook_corroborate_distinct_carets(self):
        report = observations(conpty=True)
        screen = editor.Screen()
        trace = bytearray(b'\x1b[40;1H')
        for name, text, cursor, native, vt in (
                ('wide-input', editor.PROMPT + editor.WIDE, 50, 10, 10),
                ('combining-input', 'e\u0301', 52, 12, 11)):
            row = next(r for r in report['results'] if r['case'] == name)
            for byte in text.encode():
                trace.append(byte)
                screen.update(trace)
            self.assertEqual(screen.view(2), row['reference']['screen'])
            self.assertEqual((screen.row, screen.column, screen.absolute_column), (39, vt, None))
            self.assertEqual((row['reference']['cursor'], row['reference']['column']), (cursor, native))
            editor.validate_control(name, row['reference'], conpty_mark=0)
        console.validate_evidence(report)
        with self.assertRaisesRegex(ValueError, 'combining-input'):
            editor.validate_editor(report['results'], report['final_effects'])

    def test_console_cell_measurement_precedes_and_constrains_the_entire_edit(self):
        report = observations(conpty=True)
        host = report['console']
        reference = host['reference']['console']
        for sample in (host, reference):
            for bad in (None, [True, 3, 5], [1, 3, 5.0], [1, 2, 5], [1, 3, 4], [1, 3, 6]):
                sample['cell_columns'] = bad
                with self.assertRaisesRegex(ValueError, 'cell measurements'):
                    console.validate_evidence(report)
            sample['cell_columns'] = [1, 3, 5]
        host['cell_columns'] = reference['cell_columns'] = [1, 3, 6]
        with self.assertRaisesRegex(ValueError, 'combining-input'):
            console.validate_evidence(report)
        for row in report['results']:
            for view in (row, row.get('reference')):
                if not view:
                    continue
                if row['case'] == 'combining-input':
                    view['screen']['column'] = 12
                if '\n' in view['line']:
                    view['screen']['lines'][1:3] = [
                        "Output '界e\u0301 wide 界 and combining e\u0301 across a w", 'rapped line']
        console.validate_evidence(report)
        # Native caret and buffer identity cannot excuse duplicated text.
        for view in (report['results'][7], report['results'][7]['reference']):
            view['screen']['lines'][1] += ' w'
        with self.assertRaisesRegex(ValueError, 'multiline-paste: terminal redraw'):
            console.validate_evidence(report)

    def test_conpty_absolute_repaint_uses_measured_cells_across_chunk_boundaries(self):
        # Repainting the final two cells must overwrite, not append to, ' w'.
        part = "Output '界e\u0301 wide 界 and combining e\u0301 across a w"
        trace = bytearray()
        console_cells = editor.Screen(mark_width=1)
        physical = editor.Screen()
        for byte in (part + '\x1b[47G w\r\nrapped line').encode():
            trace.append(byte)
            console_cells.update(trace)
            physical.update(trace)
        self.assertEqual(physical.view(2)['lines'], [part + ' w', 'rapped line'])
        self.assertEqual(console_cells.view(2)['lines'], [part, 'rapped line'])
        self.assertEqual(console_cells.view(2)['column'], 11)

    def test_multiline_repaint_cannot_substitute_glyphs_even_if_both_hosts_agree(self):
        # The observed lossy repaint preserved the wrap, caret and editor
        # buffer: the two wide glyphs and two nonspacing marks balance.
        for side in ('hook', 'control', 'both'):
            with self.subTest(side=side):
                report = observations(conpty=True)
                row = next(r for r in report['results'] if r['case'] == 'multiline-paste')
                for label, sample in (('hook', row), ('control', row['reference'])):
                    if side in (label, 'both'):
                        sample['screen']['lines'][1] = "Output '?e' wide ? and combining e' across a wra"
                        sample['screen']['absolute_column'] = 9
                with self.assertRaisesRegex(ValueError, 'multiline-paste: terminal redraw'):
                    console.validate_evidence(report)

    def test_raw_conpty_rejects_drift_and_mixed_cursor_provenance(self):
        for side in ('hook', 'control', 'both'):
            for name, native, vt in (
                    ('wide-input', {'column': 11}, {}),
                    ('combining-input', {'column': 13}, {}),
                    ('combining-input', {'column': 12.0}, {}),
                    ('combining-input', {}, {'column': 10}),
                    ('combining-input', {}, {'column': 12}),
                    ('combining-input', {}, {'absolute_column': 11}),
                    ('combining-input', {'row': 38}, {}),
                    ('combining-input', {}, {'row': 38}),
                    ('combining-input', {'cursor': 51}, {}),
                    ('combining-input', {'probe_skipped': 'no live editor confirmed'}, {}),
                    ('combining-input', {'redraw_failure': 'late cursor'}, {}),
                    ('multiline-paste', {'column': 10}, {})):
                with self.subTest(side=side, name=name, native=native, vt=vt):
                    report = observations(conpty=True)
                    row = next(r for r in report['results'] if r['case'] == name)
                    for label, sample in (('hook', row), ('control', row['reference'])):
                        if side in (label, 'both'):
                            sample.update(native)
                            sample['screen'].update(vt)
                    with self.assertRaisesRegex(ValueError, name):
                        console.validate_evidence(report)
        # All three placements are independently valid, never interchangeable.
        for control in (False, True):
            for native, vt, absolute in ((11, 11, None), (12, 12, 12)):
                with self.subTest(control=control, native=native, vt=vt):
                    report = observations(conpty=True)
                    row = next(r for r in report['results'] if r['case'] == 'combining-input')
                    sample = row['reference'] if control else row
                    sample['column'] = native
                    sample['screen'].update(column=vt, absolute_column=absolute)
                    with self.assertRaisesRegex(ValueError, 'combining-input'):
                        console.validate_evidence(report)

    def test_combining_caret_must_match_both_native_observations_exactly(self):
        report = observations()
        row = next(row for row in report['results'] if row['case'] == 'combining-input')
        control = row['reference']
        for sample in (control, row):
            sample['column'] = 12
            sample['screen'].update(column=12, absolute_column=12)
        console.validate_evidence(report)
        for sample in (control, row):
            for column, absolute in ((11, 11), (12, None), (13, 13)):
                with self.subTest(column=column, absolute=absolute):
                    sample['column'] = column
                    sample['screen'].update(column=column, absolute_column=absolute)
                    with self.assertRaisesRegex(ValueError, 'combining-input'):
                        console.validate_evidence(report)
            sample['column'] = 12
            sample['screen'].update(column=12, absolute_column=12)
        control['screen']['lines'][-1] = control['screen']['lines'][-1].replace('e\u0301', 'é')
        with self.assertRaisesRegex(ValueError, 'combining-input'):
            console.validate_evidence(report)

    def test_post_block_and_typed_edits_cannot_shift_from_the_unhooked_screen(self):
        for case in ('blocked-never', 'edit-after-block', 'refused-paste', 'edit-after-display', 'selected-refusal'):
            with self.subTest(case=case):
                report = observations()
                row = next(row for row in report['results'] if row['case'] == case)
                row['row'] -= 1
                row['screen']['row'] = row['row']
                with self.assertRaisesRegex(ValueError, case):
                    console.validate_evidence(report)
        self.reject('before-display', reference=None)
        self.reject('selection', reference=None)
        self.reject('refused-paste', reference={})
        report = observations()
        row = next(row for row in report['results'] if row['case'] == 'selected-refusal')
        row['reference'].update(selection_start=-1, selection_length=0)
        with self.assertRaisesRegex(ValueError, 'selected-refusal'):
            console.validate_evidence(report)

    def test_selection_must_survive_an_intercepted_raw_paste(self):
        self.reject('selected-refusal', selection_start=-1, selection_length=0)
        self.reject('selected-refusal', cursor=editor.INSERT + 1)
        self.reject('selected-refusal', line=editor.BUFFER)
        self.reject('selected-refusal', clipboard_reads=2)
        self.reject('selected-refusal', paste_request=None)
        self.reject('before-display', clipboard_reads=2)
        request = next(row['paste_request'] for row in observations()['results']
                       if row['case'] == 'selected-refusal')
        self.reject('selected-refusal', paste_request=dict(request, raw=False))
        self.reject('selected-refusal', paste_request=dict(request, selection_start=-1, selection_length=0))
        self.reject('selected-refusal', paste_request=dict(request, cursor=editor.INSERT + 1))

    def test_buffer_alone_cannot_certify_a_redraw(self):
        row = next(row for row in observations()['results'] if row['case'] == 'refused-paste')
        screen = row['screen']
        self.reject('refused-paste', screen=None)
        self.reject('refused-paste', screen=dict(screen, lines=screen['lines'][1:]))
        self.reject('refused-paste', screen=dict(screen, lines=screen['lines'][:-1] + ['>> anchor']))
        self.reject('refused-paste', screen=dict(screen, lines=[s.replace('界', '?') for s in screen['lines']]))
        self.reject('refused-paste', screen=dict(screen, column=10))
        self.reject('refused-paste', screen=dict(screen, row=19))
        self.reject('refused-paste', screen=dict(screen, cursor_visible=False))
        self.reject('blocked-never', screen={'row': 20, 'column': 7, 'cursor_visible': True,
                                             'lines': ['PROBE> stale']})

    def test_diagnostic_must_be_visible_in_its_own_phase(self):
        wrapped = b'\x1b[33mpaste>\x1b[0m\r\ntirith: BL\r\n\x1b[1mOCKED\x1b[0m'
        self.assertEqual(editor.display_tokens(wrapped), ['paste>', 'tirith: BLOCKED'])
        title = b'\x1b]0;tirith: BLOCKED\x07command> '
        self.assertEqual(editor.display_tokens(title), ['command>'])
        self.reject('blocked-never', display=editor.display_tokens(title))
        self.reject('blocked-never', display=['tirith: BLOCKED', 'command>', 'PROBE>'])
        self.reject('blocked-never', display=['command>', 'tirith: BLOCKED'])
        self.reject('blocked-never', display=['PROBE>', 'command>', 'tirith: BLOCKED'])
        self.reject('blocked-never', generation=2)
        self.reject('refused-paste', generation=4)
        self.reject('selected-refusal', generation=5)
        self.reject('selected-refusal', display=['paste>'])
        self.reject('selected-refusal', display=editor.display_tokens(b'paste>\x1b]0;tirith: BLOCKED'))
        self.reject('refused-paste', display=['command>', 'tirith: BLOCKED', 'PROBE>'])
        self.reject('refused-paste', display=['paste>', 'command>', 'tirith: BLOCKED', 'PROBE>'])
        self.reject('refused-paste', display='paste> tirith: BLOCKED')
        self.reject('cancel-edit', display=[])
        self.reject('cancel-after-block', display=[])
        self.reject('paste-enter-once', display=[])

    def test_missing_duplicated_or_reordered_observations_are_not_a_pass(self):
        for operation in ('remove', 'repeat', 'swap'):
            with self.subTest(operation=operation):
                report = observations()
                rows = report['results']
                if operation == 'remove':
                    rows.pop()
                elif operation == 'repeat':
                    rows.insert(1, rows[0])
                else:
                    rows[1], rows[2] = rows[2], rows[1]
                with self.assertRaisesRegex(ValueError, 'out-of-order'):
                    console.validate_evidence(report)

    def test_interactions_are_mandatory_ordered_and_typed(self):
        report = observations()
        rows = report.pop('interactions')
        with self.assertRaisesRegex(ValueError, 'interactions'):
            console.validate_evidence(report)
        for invalid in ([], rows[:-1], rows[::-1], [rows[0], *rows[:-1]], [None, *rows[1:]],
                        [dict(rows[0], unobserved=True), *rows[1:]]):
            with self.subTest(rows=invalid), self.assertRaises(ValueError):
                console.validate_evidence(dict(report, interactions=invalid))
        for field, value in (('effects', 0), ('effects', True), ('approval_prompts', 0),
                             ('ack_prompts', 1.0), ('case', 'reject')):
            with self.subTest(field=field, value=value), self.assertRaisesRegex(ValueError, 'grant-and-ack'):
                console.validate_evidence(dict(report, interactions=[
                    *rows[:3], dict(rows[3], **{field: value}), *rows[4:]]))

    def test_absence_is_not_a_null_editor_observation(self):
        for control in (False, True):
            for key in ('absolute_column', 'paste_request'):
                report = observations()
                row = report['results'][0]
                if control:
                    row = row['reference']
                del (row['screen'] if key == 'absolute_column' else row)[key]
                with self.subTest(control=control, key=key):
                    with self.assertRaisesRegex(ValueError, 'allowed-once'):
                        editor.validate_editor(report['results'], report['final_effects'])
                    with self.assertRaisesRegex(ValueError, 'allowed-once'):
                        console.validate_evidence(report)

    def test_unexpected_display_in_either_editor_stream_is_refused(self):
        for control in (False, True):
            report = observations()
            row = next(row for row in report['results'] if row['case'] == 'wrapped-input')
            (row['reference'] if control else row)['display'] = ['PROBE>']
            with self.subTest(control=control), self.assertRaisesRegex(ValueError, 'wrapped-input'):
                editor.validate_editor(report['results'], report['final_effects'])

    def test_only_a_brief_windows_refusal_is_read_again(self):
        class Shared:
            def __init__(self, refusals, error=PermissionError):
                self.refusals, self.error, self.reads = refusals, error, 0

            def read_text(self, encoding):
                self.reads += 1
                if self.reads <= self.refusals:
                    raise self.error('refused')
                return '{"generation":2}'

        brief = Shared(3)
        self.assertEqual(editor.read_fixture(brief, retry=True), '{"generation":2}')
        self.assertEqual(brief.reads, 4)
        lasting = Shared(10 ** 6)
        with self.assertRaises(PermissionError):
            editor.read_fixture(lasting, retry=True, seconds=.1)
        self.assertGreater(lasting.reads, 1)
        for file, retry in ((Shared(1), False), (Shared(1, FileNotFoundError), True)):
            with self.subTest(retry=retry), self.assertRaises(file.error):
                editor.read_fixture(file, retry=retry)
            self.assertEqual(file.reads, 1)

    def test_lingering_descendants_or_undrained_terminal_invalidate_results(self):
        for key in ('leader_reaped', 'job_empty', 'console_closed', 'output_drained'):
            with self.subTest(key=key):
                report = observations()
                report['cleanup'][key] = False
                with self.assertRaisesRegex(ValueError, 'cleanup'):
                    console.validate_evidence(report)


if __name__ == '__main__':
    unittest.main()
