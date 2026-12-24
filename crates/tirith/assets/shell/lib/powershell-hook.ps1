# tirith PowerShell hook
# Overrides Enter key via PSReadLine to check commands before execution.
# Overrides Ctrl+V to check pasted content.

# Guard against double-loading (session-local only).
# If inherited from environment (exported by attacker/parent), ignore it.
if ([Environment]::GetEnvironmentVariable('_TIRITH_PS_LOADED')) {
    [Environment]::SetEnvironmentVariable('_TIRITH_PS_LOADED', $null)
    $global:_TIRITH_PS_LOADED = $false
}
if ($global:_TIRITH_PS_LOADED) {
    return  # Set in this session - genuine double-source guard
}
$global:_TIRITH_PS_LOADED = $false

# A fresh load must not retain an inherited or failed integration label.
$env:TIRITH_INTEGRATION_VERSION = $null
$env:TIRITH_INTEGRATION_SHELL = $null

# UserInteractive describes the process desktop, not PowerShell's invocation:
# it is true even for `pwsh -NonInteractive -Command ...` on supported hosts.
# Check the native terminal and only startup options before any script payload.
# Unknown host forms remain inactive until explicitly supported.
$global:TIRITH_STATUS = 'off'
$_tirithInteractive = & {
    param([string[]]$InvocationArgs)
    try {
        if (-not [Environment]::UserInteractive -or [Console]::IsInputRedirected -or [Console]::IsOutputRedirected) { return $false }
    } catch { return $false }
    $noExit = $false
    for ($i = 1; $i -lt $InvocationArgs.Length; $i++) {
        $argument = $InvocationArgs[$i]
        if ($argument.Length -gt 256) { return $false }
        if (-not ($argument.StartsWith('-') -or $argument.StartsWith('/'))) { return $noExit }
        $option = $argument.TrimStart('-', '/').ToLowerInvariant()
        if ($option.Length -ge 4 -and 'noninteractive'.StartsWith($option)) { return $false }
        if ($option.Length -ge 3 -and 'noexit'.StartsWith($option)) { $noExit = $true; continue }
        if ($option -eq 'f' -or ($option.Length -ge 2 -and 'file'.StartsWith($option))) {
            # -File - with a terminal is documented as an ordinary session.
            return ($noExit -or ($i + 1 -lt $InvocationArgs.Length -and $InvocationArgs[$i + 1] -eq '-'))
        }
        if ($option -in @('c', 'cwa', 'e', 'ec', 'enc') -or
            ($option.Length -ge 2 -and 'command'.StartsWith($option)) -or
            ($option.Length -ge 8 -and 'commandwithargs'.StartsWith($option)) -or
            ($option.Length -ge 3 -and 'encodedcommand'.StartsWith($option))) { return $noExit }
        if ($option -in @('l', 'i', 'sta', 'mta') -or
            ($option.Length -ge 2 -and 'login'.StartsWith($option)) -or
            ($option.Length -ge 3 -and 'interactive'.StartsWith($option)) -or
            ($option.Length -ge 3 -and 'nologo'.StartsWith($option)) -or
            ($option.Length -ge 3 -and 'noprofile'.StartsWith($option)) -or
            ($option.Length -ge 10 -and 'noprofileloadtime'.StartsWith($option))) { continue }
        if ($option -in @('ex', 'ep', 'if', 'of', 'wd') -or
            ($option.Length -ge 3 -and 'executionpolicy'.StartsWith($option)) -or
            ($option.Length -ge 3 -and 'inputformat'.StartsWith($option)) -or
            ($option.Length -ge 3 -and 'outputformat'.StartsWith($option)) -or
            ($option.Length -ge 2 -and 'workingdirectory'.StartsWith($option)) -or
            ($option.Length -ge 2 -and 'windowstyle'.StartsWith($option))) {
            $i++
            if ($i -ge $InvocationArgs.Length) { return $false }
            continue
        }
        return $false
    }
    return $true
} ([Environment]::GetCommandLineArgs())
if (-not $_tirithInteractive) { return }

# Give each freshly loaded shell its own correlation session, even when its
# parent exported an ID. The double-source guard above preserves this value in
# the same live shell. PowerShell has no strict receipt channel. This value is
# the fallback; once the executable is resolved below, `tirith __session-id`
# replaces its time-based part with an unpredictable one.
$env:TIRITH_SESSION_ID = '{0:x}-{1:x}' -f $PID, [int][DateTimeOffset]::UtcNow.ToUnixTimeSeconds()
# M8 ch2 — surface "this shell is on the remote side of an SSH session" to
# `tirith prompt-status` (planned for M8 ch6) and any other downstream
# consumer. Set NOW so chunk 6 can read it without a follow-up hook patch.
# Standard SSH env vars: SSH_CONNECTION, SSH_CLIENT, SSH_TTY. PowerShell on
# Windows rarely sees these but PowerShell 7+ via OpenSSH does.
if ((-not $env:TIRITH_SSH_REMOTE) -and ($env:SSH_CONNECTION -or $env:SSH_CLIENT -or $env:SSH_TTY)) {
    $env:TIRITH_SSH_REMOTE = '1'
}

# Resolve the trusted executable once while the interactive hook is loaded.
# Repository-local PATH changes made by a later command must not redirect the
# security hook into an attacker-controlled `tirith` shim.
$tirithCommand = Get-Command tirith -CommandType Application -ErrorAction SilentlyContinue |
    Select-Object -First 1
if ($null -eq $tirithCommand -or [string]::IsNullOrWhiteSpace($tirithCommand.Source)) {
    Write-Host 'tirith: executable not found; PowerShell hooks disabled' -ForegroundColor Yellow
    $global:TIRITH_STATUS = 'off'
    return
}
$global:_TIRITH_BIN = [System.IO.Path]::GetFullPath($tirithCommand.Source)
try {
    $tirithSessionSuffix = [string](& $global:_TIRITH_BIN __session-id 2>$null)
    if ($LASTEXITCODE -eq 0 -and $tirithSessionSuffix -cmatch '^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$') {
        $env:TIRITH_SESSION_ID = '{0:x}-{1}' -f $PID, $tirithSessionSuffix
    }
} catch {
    # Keep the fallback ID; a session label must never break the shell.
}
Remove-Variable tirithSessionSuffix -ErrorAction SilentlyContinue

# Check for PSReadLine
$psrlModule = Get-Module PSReadLine -ErrorAction SilentlyContinue
if (-not $psrlModule) {
    Write-Host "tirith: PSReadLine not found, hooks disabled. Install PSReadLine for shell protection." -ForegroundColor Yellow
    # TIRITH_STATUS: opt-in prompt indicator (see docs/prompt-status.md). With
    # no PSReadLine, no key handler is installed and tirith intercepts nothing,
    # so the live protection level is `off`. Set as a session-scoped
    # `$global:` variable — deliberately NOT `$env:`, which would export it to
    # child processes that have no tirith protection of their own.
    $global:TIRITH_STATUS = 'off'
    return
}

# M9 ch4 — record a shell-start environment snapshot for `tirith env diff`.
# Start a background job that execs a hidden tirith subcommand; the child reads
# ITS OWN inherited environment and writes ONLY variable names + an 8-char
# value-hash prefix (never raw values, never a recoverable hash) to
# <state-dir>/env_snapshot.json. No value crosses an argv boundary or a temp
# file. Backgrounded via Start-Job so it never blocks the prompt; errors are
# swallowed so a missing binary never disrupts the shell. Runs once per session
# (this hook is sourced once per shell start).
try {
    Start-Job -ScriptBlock {
        param([string]$TirithBin)
        & $TirithBin env snapshot 2>$null 1>$null
    } -ArgumentList $global:_TIRITH_BIN | Out-Null
} catch {
    # Ignore — the snapshot is best-effort and must never break the shell.
}

function global:_tirith_escape_preview {
    param([string]$Text)
    if ($null -eq $Text) {
        return '""'
    }
    return (ConvertTo-Json -Compress -InputObject ([string]$Text))
}


function global:_tirith_parse_approval {
    param($FilePath)
    $script:_tirith_ap_required = "no"
    $script:_tirith_ap_timeout = 0
    $script:_tirith_ap_fallback = "block"
    $script:_tirith_ap_rule = ""
    $script:_tirith_ap_desc = ""

    if (-not (Test-Path $FilePath -ErrorAction SilentlyContinue)) {
        [Console]::Error.WriteLine("tirith: warning: approval file missing or unreadable, failing closed")
        Remove-Item $FilePath -Force -ErrorAction SilentlyContinue  # delete on all paths
        $script:_tirith_ap_required = "yes"
        $script:_tirith_ap_fallback = "block"
        return $false
    }

    $validKeys = 0
    try {
        foreach ($rawLine in [System.IO.File]::ReadAllLines($FilePath)) {
            $parts = $rawLine -split '=', 2
            if ($parts.Count -ge 2) {
                switch ($parts[0]) {
                    "TIRITH_REQUIRES_APPROVAL" { $script:_tirith_ap_required = $parts[1]; $validKeys++ }
                    "TIRITH_APPROVAL_TIMEOUT" {
                        $parsed = 0
                        if ([int]::TryParse($parts[1], [ref]$parsed)) {
                            $script:_tirith_ap_timeout = $parsed
                        } else {
                            [Console]::Error.WriteLine("tirith: warning: invalid approval timeout '$($parts[1])', using 0")
                        }
                    }
                    "TIRITH_APPROVAL_FALLBACK" { $script:_tirith_ap_fallback = $parts[1] }
                    "TIRITH_APPROVAL_RULE" { $script:_tirith_ap_rule = $parts[1] }
                    "TIRITH_APPROVAL_DESCRIPTION" { $script:_tirith_ap_desc = $parts[1] }
                }
            }
        }
    } catch {
        [Console]::Error.WriteLine("tirith: warning: approval file read failed: $_")
        $script:_tirith_ap_required = "yes"
        $script:_tirith_ap_fallback = "block"
        $validKeys = 0
    }

    Remove-Item $FilePath -Force -ErrorAction SilentlyContinue

    if ($validKeys -eq 0) {
        [Console]::Error.WriteLine("tirith: warning: approval file corrupt, failing closed")
        $script:_tirith_ap_required = "yes"
        $script:_tirith_ap_fallback = "block"
        return $false
    }
    return $true
}

# Read a single line with timeout using Console.KeyAvailable polling.
# Returns the user's input, or empty string on timeout.
function global:_tirith_read_with_timeout {
    param([int]$TimeoutSecs, [string]$Prompt)
    Write-Host -NoNewline $Prompt
    $deadline = [DateTime]::UtcNow.AddSeconds($TimeoutSecs)
    $buffer = ""
    while ([DateTime]::UtcNow -lt $deadline) {
        if ([Console]::KeyAvailable) {
            $key = [Console]::ReadKey($true)
            if ($key.Key -eq 'Enter') { break }
            if ($key.Key -eq 'Backspace') {
                if ($buffer.Length -gt 0) {
                    $buffer = $buffer.Substring(0, $buffer.Length - 1)
                    Write-Host -NoNewline "`b `b"
                }
                continue
            }
            $buffer += $key.KeyChar
            Write-Host -NoNewline $key.KeyChar
        }
        Start-Sleep -Milliseconds 50
    }
    Write-Host ""  # newline after input
    return $buffer
}


function global:_tirith_parse_warn_ack {
    param($FilePath)
    $script:_tirith_wa_findings = 0
    $script:_tirith_wa_max_severity = ""

    if (-not (Test-Path $FilePath -ErrorAction SilentlyContinue)) {
        Remove-Item $FilePath -Force -ErrorAction SilentlyContinue
        return $false
    }

    try {
        foreach ($rawLine in [System.IO.File]::ReadAllLines($FilePath)) {
            $parts = $rawLine -split '=', 2
            if ($parts.Count -ge 2) {
                switch ($parts[0]) {
                    "TIRITH_WARN_ACK_FINDINGS" {
                        $parsed = 0
                        if ([int]::TryParse($parts[1], [ref]$parsed)) {
                            $script:_tirith_wa_findings = $parsed
                        }
                    }
                    "TIRITH_WARN_ACK_MAX_SEVERITY" { $script:_tirith_wa_max_severity = $parts[1] }
                }
            }
        }
    } catch {
        $script:_tirith_wa_findings = 0
        $script:_tirith_wa_max_severity = ""
    }

    Remove-Item $FilePath -Force -ErrorAction SilentlyContinue
    return $true
}

# The checker's output is captured to a file and replayed with Write-Host, so
# tirith sees no TTY and would drop its severity colors. Ask for color only
# when this host renders ANSI sequences and the user has not set NO_COLOR.
function global:_tirith_terminal_supports_color {
    if ($null -ne [Environment]::GetEnvironmentVariable('NO_COLOR')) { return $false }
    try { return [bool]$Host.UI.SupportsVirtualTerminal } catch { return $false }
}

# Override Enter key
Set-PSReadLineKeyHandler -Key Enter -ErrorAction Stop -ScriptBlock {
    $line = $null
    $cursor = $null
    [Microsoft.PowerShell.PSConsoleReadLine]::GetBufferState([ref]$line, [ref]$cursor)

    # Empty input: pass through
    if ([string]::IsNullOrWhiteSpace($line)) {
        [Microsoft.PowerShell.PSConsoleReadLine]::AcceptLine()
        return
    }

    # Preserve the previous native result and never reuse it if invocation fails.
    $errfile = $null
    $approvalPath = $null
    $rc = -1
    $invocationFailed = $false
    $prevExitCode = $global:LASTEXITCODE
    $prevHook = $env:_TIRITH_HOOK
    $prevColorForce = $env:CLICOLOR_FORCE
    $prevLayout = $env:TIRITH_HUMAN_LAYOUT
    $prevColumns = $env:COLUMNS
    $prevRendering = if ($PSStyle) { $PSStyle.OutputRendering } else { $null }
    $prevErrorStyle = if ($PSStyle) { $PSStyle.Formatting.Error } else { $null }
    $prevOutputEncoding = [Console]::OutputEncoding
    $prevNativeErrorPreference = $PSNativeCommandUseErrorActionPreference
    $prevErrorPreference = $ErrorActionPreference
    $PSNativeCommandUseErrorActionPreference = $false
    $ErrorActionPreference = 'Continue'
    try {
        $errfile = [System.IO.Path]::GetTempFileName()
        $env:_TIRITH_HOOK = '1'
        # tirith writes UTF-8; decode it as such, not with the console code page.
        [Console]::OutputEncoding = [System.Text.UTF8Encoding]::new($false)
        # Summary table plus wrapped details, sized to this window.
        $env:TIRITH_HUMAN_LAYOUT = 'table'
        try { $env:COLUMNS = [string][Console]::WindowWidth } catch { }
        if (_tirith_terminal_supports_color) {
            $env:CLICOLOR_FORCE = '1'
            # pwsh 7 strips ANSI from redirected output unless rendering is Ansi,
            # and then wraps every redirected stderr line in the error style.
            if ($null -ne $prevRendering) {
                $PSStyle.OutputRendering = 'Ansi'
                $PSStyle.Formatting.Error = ''
            }
        }
        $approvalPath = & $global:_TIRITH_BIN check --approval-check --non-interactive --interactive --shell powershell -- $line 2>$errfile
        $rc = $LASTEXITCODE
    } catch {
        $invocationFailed = $true
    } finally {
        $global:LASTEXITCODE = $prevExitCode
        $PSNativeCommandUseErrorActionPreference = $prevNativeErrorPreference
        $ErrorActionPreference = $prevErrorPreference
        if ($null -eq $prevHook) { Remove-Item Env:\_TIRITH_HOOK -ErrorAction SilentlyContinue } else { $env:_TIRITH_HOOK = $prevHook }
        if ($null -eq $prevColorForce) { Remove-Item Env:\CLICOLOR_FORCE -ErrorAction SilentlyContinue } else { $env:CLICOLOR_FORCE = $prevColorForce }
        if ($null -eq $prevLayout) { Remove-Item Env:\TIRITH_HUMAN_LAYOUT -ErrorAction SilentlyContinue } else { $env:TIRITH_HUMAN_LAYOUT = $prevLayout }
        if ($null -eq $prevColumns) { Remove-Item Env:\COLUMNS -ErrorAction SilentlyContinue } else { $env:COLUMNS = $prevColumns }
        if ($null -ne $prevRendering) {
            $PSStyle.OutputRendering = $prevRendering
            $PSStyle.Formatting.Error = $prevErrorStyle
        }
        [Console]::OutputEncoding = $prevOutputEncoding
    }
    $output = ''
    if ($null -ne $errfile) {
        $output = Get-Content $errfile -Raw -ErrorAction SilentlyContinue
        Remove-Item $errfile -Force -ErrorAction SilentlyContinue
    }
    if ($invocationFailed) {
        $global:TIRITH_STATUS = 'degraded'
        Write-Host 'tirith: checker or temporary storage unavailable; command was not run. Restore the checker/storage and retry.' -ForegroundColor Yellow
        [Microsoft.PowerShell.PSConsoleReadLine]::RevertLine()
        return
    }
    if ($rc -in @(0, 1, 2, 3)) { $global:TIRITH_STATUS = 'blocks' }

    # Exit code 3 (WarnAck): stdout has two lines — approval path + warn-ack path.
    $warnAckPath = ""
    if ($rc -eq 3 -and $approvalPath -is [array]) {
        $warnAckPath = $approvalPath[1]
        $approvalPath = $approvalPath[0]
    } elseif ($rc -eq 3 -and -not [string]::IsNullOrWhiteSpace($approvalPath)) {
        $lines = $approvalPath -split "`n"
        if ($lines.Count -ge 2) {
            $approvalPath = $lines[0].Trim()
            $warnAckPath = $lines[1].Trim()
        }
    }

    if ($rc -eq 0) {
        # Allow: no output
    } elseif ($rc -eq 2 -or $rc -eq 3) {
        Write-Host "command> $(_tirith_escape_preview $line)"
        if (-not [string]::IsNullOrWhiteSpace($output)) { Write-Host $output }
    } elseif ($rc -eq 1) {
        Write-Host "command> $(_tirith_escape_preview $line)"
        if (-not [string]::IsNullOrWhiteSpace($output)) { Write-Host $output }
    } else {
        # Preserve this surface's existing unexpected-exit fallback, and make
        # the reduced protection visible until a subsequent check succeeds.
        $global:TIRITH_STATUS = 'degraded'
        if (-not [string]::IsNullOrWhiteSpace($output)) { Write-Host $output }
        Write-Host "tirith: unexpected exit code $rc - running unprotected"
        if (-not [string]::IsNullOrWhiteSpace($approvalPath)) {
            Remove-Item $approvalPath.Trim() -Force -ErrorAction SilentlyContinue
        }
        if (-not [string]::IsNullOrWhiteSpace($warnAckPath)) {
            Remove-Item $warnAckPath.Trim() -Force -ErrorAction SilentlyContinue
        }
        [Microsoft.PowerShell.PSConsoleReadLine]::AcceptLine()
        return
    }

    # Approval workflow: runs for ALL exit codes (0, 1, 2, 3).
    # For rc=1 (block), approval gives user a chance to override.
    if (-not [string]::IsNullOrWhiteSpace($approvalPath)) {
        _tirith_parse_approval $approvalPath.Trim()
        if ($script:_tirith_ap_required -eq "yes") {
            Write-Host "tirith: approval required for $($script:_tirith_ap_rule)"
            if (-not [string]::IsNullOrWhiteSpace($script:_tirith_ap_desc)) {
                Write-Host "  $($script:_tirith_ap_desc)"
            }
            if ($script:_tirith_ap_timeout -gt 0) {
                $response = _tirith_read_with_timeout -TimeoutSecs $script:_tirith_ap_timeout -Prompt "Approve? ($($script:_tirith_ap_timeout) sec timeout) [y/N] "
            } else {
                Write-Host -NoNewline "Approve? [y/N] "
                $response = Read-Host
            }
            if ($response -match '^[yY]') {
                # Approved: fall through to execute
            } else {
                switch ($script:_tirith_ap_fallback) {
                    "allow" {
                        Write-Host "tirith: approval not granted - fallback: allow"
                    }
                    "warn" {
                        Write-Host "tirith: approval not granted - fallback: warn"
                    }
                    default {
                        Write-Host "tirith: approval not granted - fallback: block"
                        if (-not [string]::IsNullOrWhiteSpace($warnAckPath)) {
                            Remove-Item $warnAckPath.Trim() -Force -ErrorAction SilentlyContinue
                        }
                        [Microsoft.PowerShell.PSConsoleReadLine]::RevertLine()
                        return
                    }
                }
            }
        } elseif ($rc -eq 1) {
            # Approval not required but command was blocked: honor block
            if (-not [string]::IsNullOrWhiteSpace($warnAckPath)) {
                Remove-Item $warnAckPath.Trim() -Force -ErrorAction SilentlyContinue
            }
            [Microsoft.PowerShell.PSConsoleReadLine]::RevertLine()
            return
        }
    } elseif ($rc -eq 1) {
        # No approval file: honor block
        [Microsoft.PowerShell.PSConsoleReadLine]::RevertLine()
        return
    }

    # Warn-ack workflow (exit code 3): strict_warn requires explicit acknowledgement
    if ($rc -eq 3 -and -not [string]::IsNullOrWhiteSpace($warnAckPath)) {
        _tirith_parse_warn_ack $warnAckPath.Trim()
        Write-Host -NoNewline "tirith: proceed with $($script:_tirith_wa_findings) warning(s)? [y/N] "
        $response = Read-Host
        if ($response -match '^[yY]') {
            # Acknowledged: fall through to execute
        } else {
            Write-Host "tirith: warnings not acknowledged - command blocked"
            [Microsoft.PowerShell.PSConsoleReadLine]::RevertLine()
            return
        }
    } elseif (-not [string]::IsNullOrWhiteSpace($warnAckPath)) {
        Remove-Item $warnAckPath.Trim() -Force -ErrorAction SilentlyContinue
    }

    [Microsoft.PowerShell.PSConsoleReadLine]::AcceptLine()
}

# Override Ctrl+V for paste interception
Set-PSReadLineKeyHandler -Key Ctrl+v -ErrorAction Stop -ScriptBlock {
    # Get clipboard content
    $pasted = Get-Clipboard -Raw -ErrorAction SilentlyContinue

    if ([string]::IsNullOrEmpty($pasted)) {
        return
    }

    # Capture failures without leaving a stale blocking or native-exit claim.
    $tmpfile = $null
    $rc = -1
    $invocationFailed = $false
    $prevExitCode = $global:LASTEXITCODE
    $prevHook = $env:_TIRITH_HOOK
    $prevColorForce = $env:CLICOLOR_FORCE
    $prevLayout = $env:TIRITH_HUMAN_LAYOUT
    $prevColumns = $env:COLUMNS
    $prevRendering = if ($PSStyle) { $PSStyle.OutputRendering } else { $null }
    $prevErrorStyle = if ($PSStyle) { $PSStyle.Formatting.Error } else { $null }
    $prevOutputEncoding = [Console]::OutputEncoding
    $prevNativeErrorPreference = $PSNativeCommandUseErrorActionPreference
    $prevErrorPreference = $ErrorActionPreference
    $PSNativeCommandUseErrorActionPreference = $false
    $ErrorActionPreference = 'Continue'
    try {
        $tmpfile = [System.IO.Path]::GetTempFileName()
        $env:_TIRITH_HOOK = '1'
        # tirith writes UTF-8; decode it as such, not with the console code page.
        [Console]::OutputEncoding = [System.Text.UTF8Encoding]::new($false)
        # Summary table plus wrapped details, sized to this window.
        $env:TIRITH_HUMAN_LAYOUT = 'table'
        try { $env:COLUMNS = [string][Console]::WindowWidth } catch { }
        if (_tirith_terminal_supports_color) {
            $env:CLICOLOR_FORCE = '1'
            # pwsh 7 strips ANSI from redirected output unless rendering is Ansi,
            # and then wraps every redirected stderr line in the error style.
            if ($null -ne $prevRendering) {
                $PSStyle.OutputRendering = 'Ansi'
                $PSStyle.Formatting.Error = ''
            }
        }
        $pasted | & $global:_TIRITH_BIN paste --shell powershell --interactive > $tmpfile 2>&1
        $rc = $LASTEXITCODE
    } catch {
        $invocationFailed = $true
    } finally {
        $global:LASTEXITCODE = $prevExitCode
        $PSNativeCommandUseErrorActionPreference = $prevNativeErrorPreference
        $ErrorActionPreference = $prevErrorPreference
        if ($null -eq $prevHook) { Remove-Item Env:\_TIRITH_HOOK -ErrorAction SilentlyContinue } else { $env:_TIRITH_HOOK = $prevHook }
        if ($null -eq $prevColorForce) { Remove-Item Env:\CLICOLOR_FORCE -ErrorAction SilentlyContinue } else { $env:CLICOLOR_FORCE = $prevColorForce }
        if ($null -eq $prevLayout) { Remove-Item Env:\TIRITH_HUMAN_LAYOUT -ErrorAction SilentlyContinue } else { $env:TIRITH_HUMAN_LAYOUT = $prevLayout }
        if ($null -eq $prevColumns) { Remove-Item Env:\COLUMNS -ErrorAction SilentlyContinue } else { $env:COLUMNS = $prevColumns }
        if ($null -ne $prevRendering) {
            $PSStyle.OutputRendering = $prevRendering
            $PSStyle.Formatting.Error = $prevErrorStyle
        }
        [Console]::OutputEncoding = $prevOutputEncoding
    }
    $output = ''
    if ($null -ne $tmpfile) {
        $output = Get-Content $tmpfile -Raw -ErrorAction SilentlyContinue
        Remove-Item $tmpfile -Force -ErrorAction SilentlyContinue
    }
    if ($invocationFailed) {
        $global:TIRITH_STATUS = 'degraded'
        Write-Host 'tirith: checker or temporary storage unavailable; paste was not inserted. Restore the checker/storage and retry.' -ForegroundColor Yellow
        return
    }
    if ($rc -in @(0, 1, 2)) { $global:TIRITH_STATUS = 'blocks' }

    if ($rc -eq 0) {
        # Allow: fall through to insert
    } elseif ($rc -eq 2) {
        if (-not [string]::IsNullOrWhiteSpace($output)) { Write-Host $output }
        # Warn: fall through to insert
    } else {
        # Block or unexpected: discard paste
        Write-Host "paste> $(_tirith_escape_preview $pasted)"
        if (-not [string]::IsNullOrWhiteSpace($output)) { Write-Host $output }
        if ($rc -ne 1) {
            $global:TIRITH_STATUS = 'degraded'
            Write-Host "tirith: unexpected exit code $rc - paste blocked for safety"
        }
        return
    }

    [Microsoft.PowerShell.PSConsoleReadLine]::Insert($pasted)
}

# TIRITH_STATUS: a small public contract a user can reference in their prompt
# function to surface tirith's live protection level (see
# docs/prompt-status.md). tirith prints NOTHING per-prompt — it only sets the
# variable; wiring it into a prompt is opt-in. The PowerShell hook overrides
# the Enter key handler, which can revert a blocked command, so its protection
# level is `blocks` after loading or a successful check. Invocation/storage
# failures and unexpected checker exits report `degraded` until recovery.
#
# Set as a session-scoped `$global:` variable, deliberately NOT `$env:`: a
# `prompt` function runs in THIS interactive session and reads a `$global:`
# variable fine, whereas an `$env:` variable is inherited by every child
# process — and a non-interactive child has no tirith protection, so an
# inherited status would misrepresent it. The hook above already returned
# early for a non-interactive session, so this only runs interactively.
$global:_TIRITH_PS_LOADED = $true
$global:TIRITH_STATUS = 'blocks'

# Report loaded code only after this fresh initialization reaches installation.
$env:TIRITH_INTEGRATION_VERSION = 'unknown'
if ($global:_TIRITH_INIT_VERSION) { $env:TIRITH_INTEGRATION_VERSION = $global:_TIRITH_INIT_VERSION }
$env:TIRITH_INTEGRATION_SHELL = if ($PSVersionTable.PSVersion.Major -ge 6) { 'pwsh' } else { 'powershell' }

# Record that this hook loaded, so `tirith status` and `tirith doctor` can say
# whether this terminal runs the hook of the current Tirith executable. The
# private record names this live process and that executable; it carries no
# secret and grants nothing. Unix only: on Windows the readout keeps the
# inherited, unverified integration version. Failure only leaves the readout
# `unregistered`, and the previous native exit code is kept.
if ($PSVersionTable.PSVersion.Major -ge 6 -and -not $IsWindows) {
    $_tirithPresenceExit = $global:LASTEXITCODE
    try {
        & $global:_TIRITH_BIN __hook-presence --family powershell --shell-pid $PID 2>$null 1>$null
    } catch {
        # Best effort: a load record must never break the shell.
    } finally {
        $global:LASTEXITCODE = $_tirithPresenceExit
    }
    Remove-Variable _tirithPresenceExit -ErrorAction SilentlyContinue
}

# ── tirith output wrap (M7 ch1) ─────────────────────────────────────────────
# Opt-in output-direction wrapper. Commented out by default in this embedded
# hook copy; `tirith output wrap on` writes an active copy of the function
# into the user's shell-profile separately. This block is kept here as the
# canonical source so a user reading the hook understands the surface area.
#
# Scope honesty: this wraps INDIVIDUAL commands invoked via `tirith-out
# <cmd>`. It does NOT intercept output from anything run outside the wrapper.
#
# function tirith-output-guard-wrap {
#     param([Parameter(ValueFromRemainingArguments=$true)]$Args)
#     if ($Args.Count -eq 0) {
#         Write-Error 'tirith-output-guard-wrap: usage: tirith-out <cmd> [args...]'
#         return
#     }
#     & $Args[0] $Args[1..($Args.Count-1)] 2>&1 | & tirith view --max-bytes 16777216 -
# }
# Set-Alias tirith-out tirith-output-guard-wrap
