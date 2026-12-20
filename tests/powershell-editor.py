#!/usr/bin/env python3
"""Native PSReadLine redraw and filtered-approval regressions in a private PTY."""
import argparse
import importlib.util
from pathlib import Path
import tempfile


ROOT = Path(__file__).resolve().parents[1]
SHIPPED = ROOT / 'crates/tirith/assets/shell/lib/powershell-hook.ps1'
spec = importlib.util.spec_from_file_location('hook', ROOT / 'scripts/certify-powershell-hook.py')
hook = importlib.util.module_from_spec(spec)
spec.loader.exec_module(hook)

FILTERED = '''paranoia: 2
strict_warn: true
severity_overrides:
  web3_network_policy_violation: low
web3_guard:
  action_unclassified_rpc: require_approval
  networks:
    - name: prod
      family: evm
      identity: {evm_chain_id: 1}
      endpoints: [{scheme: https, host: trusted.test}]
'''
COMMAND = 'cast call 0xabc --rpc-url https://unknown.test'
PREFIX = 'Add-Content effects.txt stale; '

# The command under review only records a local effect. Never launch an RPC client.
# Corrupt fresh checker responses for the negative controls, not the live prompts.
SETUP = r"""
function global:cast { Add-Content effects.txt approved }
$global:EditSignal = Join-Path $PSScriptRoot 'edit-on-redraw'
function global:prompt {
    if ([IO.File]::Exists($global:EditSignal)) {
        $prefix = [IO.File]::ReadAllText($global:EditSignal)
        [IO.File]::Delete($global:EditSignal)
        [Microsoft.PowerShell.PSConsoleReadLine]::Replace(0, 0, $prefix)
    }
    $global:ProbeGeneration++
    Write-Probe "prompt-${global:ProbeGeneration}" $global:ProbeGeneration
    'PROBE> '
}
# Even a clean verdict must publish one explicit "no". A different spelling
# of the very same file must neither be consumed nor deleted.
$clean = _tirith_check_input 'Write-Output ok'
if ($clean.Code -ne 0 -or $clean.Paths.Count -ne 1) { throw 'missing clean checker record' }
$record = $clean.Paths[0]
$physical = [IO.Path]::Combine($PSScriptRoot, 'temp store', [IO.Path]::GetFileName($record))
if (-not [IO.File]::Exists($physical)) { throw 'checker wrote outside the private temp directory' }
$refused = $false
try { $null = _tirith_read_requirements $clean.Code @($physical) } catch { $refused = $true }
if (-not $refused -or -not [IO.File]::Exists($record)) { throw 'consumed an alternate temp path' }
$fields = _tirith_read_requirements $clean.Code $clean.Paths
if ($fields.TIRITH_REQUIRES_APPROVAL -cne 'no' -or [IO.File]::Exists($record)) {
    throw 'clean checker record not consumed'
}
foreach ($missing in 'file', 'path') {
    if ($missing -eq 'path') { $clean.Paths = @() }
    try { $null = _tirith_read_requirements $clean.Code $clean.Paths } catch { continue }
    throw "accepted clean response with missing $missing"
}
foreach ($fault in 'no-approval', 'bad-severity', '00', '+0', '-1', '18446744073709551616',
                   'TIRITH_APPROVAL_DESCRIPTION', 'TIRITH_WARN_ACK_FINDINGS') {
    $response = _tirith_check_input __COMMAND__
    if ($response.Code -ne 3 -or $response.Paths.Count -ne 2) { throw 'missing checker records' }
    $approval, $ack = $response.Paths
    $record = [IO.File]::ReadAllText($ack)
    if ($fault -eq 'no-approval') {
        [IO.File]::WriteAllText($approval, "TIRITH_REQUIRES_APPROVAL=no`n")
    } elseif ($fault -eq 'bad-severity') {
        [IO.File]::WriteAllText($ack, $record.Replace('MAX_SEVERITY=LOW', 'MAX_SEVERITY=unknown'))
    } elseif ($fault.StartsWith('TIRITH_')) {
        # Empty descriptions and zero findings are valid; absent fields are not.
        $file = if ($fault -eq 'TIRITH_APPROVAL_DESCRIPTION') { $approval } else { $ack }
        $lines = [IO.File]::ReadAllLines($file)
        $kept = [string[]]($lines -cnotmatch "^$fault=")
        if ($kept.Count -ne $lines.Count - 1) { throw "expected one $fault record" }
        [IO.File]::WriteAllLines($file, $kept)
    } else {
        [IO.File]::WriteAllText($ack, $record.Replace('FINDINGS=0', "FINDINGS=$fault"))
    }
    try { $null = _tirith_read_requirements $response.Code $response.Paths } catch { continue }
    throw "accepted invalid metadata: $fault"
}
Write-Probe faults $true
"""


def activation_help(tty, ready, binary, env):
    # The unbound, relative and missing launches must stay off and offer
    # parseable alternatives. Run only the known arguments on our own image.
    for refusal in ('unbound_refused', 'relative_refused', 'missing_refused'):
        hook.require(ready[refusal] is True, refusal)
    owner = tty.path.parent / 'profile-owner'
    owner.mkdir(mode=0o700)  # Outside the fixture's .git boundary.
    private = dict(env, HOME=str(owner), USERPROFILE=str(owner), XDG_CONFIG_HOME=str(owner / 'config'))
    for command in ('setup shell --shell pwsh --force --dry-run', 'init --shell pwsh'):
        advice = f"'{command}'".encode()
        tty.wait(lambda: tty.trace.count(advice) == 3, 'activation advice: ' + command, seconds=8)
        args = command.split()
        hook.run_bounded([str(binary), *args], tty.path, private, tty.path / (args[0] + '.log'))
    hook.require(not (owner / 'config/powershell/Microsoft.PowerShell_profile.ps1').exists(),
                 'activation advice changed the profile')


def exercise(tty, binary, executable, env):
    path = tty.path
    policy = path / 'operator/.tirith/policy.yaml'
    signal = path / 'edit-on-redraw'
    expected = []
    generation = 1
    samples = 0

    def observe(name):
        file = path / (name + '.json')
        tty.wait(file.is_file, name, seconds=10)
        return hook.read_json(file)

    def expect(text, start):
        tty.wait(lambda: tty.trace.find(text, start) >= 0, repr(text), seconds=8)

    def sample(prompts, status='blocks'):
        nonlocal generation, samples
        generation += prompts
        observe(f'prompt-{generation}')
        tty.send('\x07')
        samples += 1
        row = observe(f'sample-{samples}')
        hook.require(row['generation'] == generation and row['status'] == status, str(row))
        hook.require(hook.effects(path) == expected, f'unexpected effects at sample {samples}')
        return row

    def cancel(status='blocks'):
        tty.send('\x03')
        hook.check_buffer('cancel', sample(1, status), '', 0, -1, 0)

    ready = observe('ready')
    hook.validate_host(ready, tty.pid)
    hook.require(ready['candidate'] and ready['enter'] == ready['paste'] == 'CustomAction', 'inactive hook')
    hook.require(observe('faults') is True, 'bad metadata was not rejected')
    observe('prompt-1')
    activation_help(tty, ready, binary, env)
    tty.send('Set-StrictMode -Version 3.0\r')
    hook.check_buffer('enable strict mode', sample(1), '', 0, -1, 0)
    # Prove the next input really runs under StrictMode. The same null
    # property read used to abort the handler before it could refuse.
    tty.send('try { $null = $null.Code } catch { Add-Content effects.txt strict }\r')
    expected.append('strict')
    hook.check_buffer('strict mode in effect', sample(1), '', 0, -1, 0)

    executable.unlink()
    start = len(tty.trace)
    tty.send('Add-Content effects.txt refused\r')
    expect(b'checker or temporary storage unavailable', start)
    hook.check_buffer('missing checker', sample(1, 'degraded'), '', 0, -1, 0)
    executable.symlink_to(binary)
    tty.send('Add-Content effects.txt recovered\r')
    expected.append('recovered')
    hook.check_buffer('checker recovery', sample(1), '', 0, -1, 0)

    clipboard = path / 'clipboard.txt'
    clipboard.write_text('safe')
    for unavailable in (executable, clipboard):
        unavailable.unlink()
        line = "Write-Output 'x'"
        cursor = len(line) - 2
        start = len(tty.trace)
        tty.send(line + '\x1b[D\x1b[1;2D\x16')
        expect(b'paste was not inserted', start)
        row = sample(1, 'degraded')
        hook.check_buffer('before failed paste', row['paste_request'], line, cursor, cursor, 1)
        hook.check_buffer('after failed paste', row, line, cursor, cursor, 1)
        cancel('degraded')
        if unavailable == executable:
            executable.symlink_to(binary)
        else:
            clipboard.write_text('safe')
        tty.send('\x16')
        hook.check_buffer('paste recovery', sample(0), 'safe', 4, -1, 0)
        cancel()

    for grant, ack, edit in [('n', None, False), ('y', 'n', False), ('n', None, True),
                             ('y', 'y', True), ('y', 'y', False)]:
        if edit:
            signal.write_text(PREFIX)
        start = len(tty.trace)
        tty.send(COMMAND + '\r')
        expect(b'Approve?', start)
        hook.require(hook.effects(path) == expected, 'executed before approval')
        tty.send(grant + '\r')
        if ack:
            expect(b'0 warning(s)?', start)
            hook.require(hook.effects(path) == expected, 'executed before acknowledgement')
            tty.send(ack + '\r')
        allowed = ack == 'y' and not edit
        if allowed:
            expected.append('approved')
        row = sample(1 + int(allowed))
        hook.require(tty.trace.count(b'warning(s)?', start) == int(bool(ack)), 'wrong acknowledgement count')
        if edit:
            hook.require(row['line'] == PREFIX + COMMAND, 'redraw edit lost on Enter')
            cancel()
        else:
            hook.check_buffer('decision', row, '', 0, -1, 0)

    policy.write_text('paranoia: 3\nseverity_overrides:\n  lookalike_tld: medium\n')
    warning = 'https://release.zip/advisory'
    (path / 'clipboard.txt').write_text(warning)
    line = "Write-Output 'x'"
    for selected in (False, True):
        cursor = len(line) - 1 - int(selected)
        for edit in (False, True):
            if edit:
                signal.write_text(PREFIX)
            start = len(tty.trace)
            tty.send(line + '\x1b[D' + ('\x1b[1;2D' if selected else '') + '\x16')
            expect(b'lookalike_tld', start)
            row = sample(1)
            hook.check_buffer('paste target', row['paste_request'], line, cursor,
                              cursor if selected else -1, int(selected))
            if edit:
                hook.require(row['line'] == PREFIX + line and row['cursor'] != cursor, 'stale paste or caret')
            else:
                hook.require(row['line'] == line[:cursor] + warning + "'" and
                             row['cursor'] == cursor + len(warning), 'advisory paste misplaced')
            cancel()

    # Both exit-0 paths must forward a real sanitized policy diagnostic, not raw input.
    policy.write_text('injection_seeds_custom: ["(private-invalid-seed"]\n')
    for paste in (False, True):
        command = 'Add-Content effects.txt ' + ('pasted' if paste else 'typed')
        if paste:
            (path / 'clipboard.txt').write_text(command)
            start = len(tty.trace)
            tty.send('\x16')
            expect(b'injection_seeds_custom[0]', start)
            hook.check_buffer('clean paste', sample(1), command, len(command), -1, 0)
        start = len(tty.trace)
        tty.send(('' if paste else command) + '\r')
        expect(b'injection_seeds_custom[0]', start)
        expected.append('pasted' if paste else 'typed')
        hook.check_buffer('clean Enter', sample(2), '', 0, -1, 0)
        hook.require(b'command>' not in tty.trace[start:], 'clean diagnostic echoed the command')
    hook.require(b'private-invalid-seed' not in tty.trace, 'raw policy value displayed')


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--binary', type=Path, required=True)
    parser.add_argument('--powershell', type=Path, required=True)
    args = parser.parse_args()
    binary, pwsh = (p.resolve(strict=True) for p in (args.binary, args.powershell))
    with tempfile.TemporaryDirectory() as tmp:
        path, env, executable = hook.editor_fixture(Path(tmp).resolve(), 'editor', pwsh, binary, SHIPPED)
        # Model a system temp alias without using or changing the host's temp profile.
        store = path / 'temp store'
        store.mkdir(mode=0o700)
        alias = path / 'temp profile'
        alias.symlink_to(store, target_is_directory=True)
        env['TMPDIR'] = str(alias)
        policy = path / 'operator/.tirith/policy.yaml'
        policy.parent.mkdir(parents=True)
        policy.write_text(FILTERED)
        init = path / 'init.ps1'
        with init.open('a') as stream:
            stream.write(SETUP.replace('__COMMAND__', hook.quote(COMMAND)))
        tty = hook.Terminal(pwsh, path, env, ['-NoExit', '-File', str(init)], hook.WIDTH, hook.HEIGHT)
        try:
            exercise(tty, binary, executable, env)
        finally:
            tty.close()


if __name__ == '__main__':
    main()
