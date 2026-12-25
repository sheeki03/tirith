# tirith PowerShell hook
# Overrides Enter key via PSReadLine to check commands before execution.
# Overrides Ctrl+V to check pasted content.
param([string]$TirithExecutable)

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

# Managed profiles load the embedded hook with the approved physical checker.
# Manual init supplies the executable that generated the script. A bare
# dot-source supplies neither: never infer identity from PATH or an old variable.
$_tirithShell = if ($PSVersionTable.PSVersion.Major -ge 6) { 'pwsh' } else { 'powershell' }
$global:_TIRITH_BIN = $null
if ($PSBoundParameters.ContainsKey('TirithExecutable') -and [IO.File]::Exists($TirithExecutable)) {
    # IsPathFullyQualified isn't available in Windows PowerShell 5.1. Exclude
    # drive-relative and current-drive-rooted names as well as relative paths.
    $_tirithAbsolute = if ([IO.Path]::DirectorySeparatorChar -eq '\') {
        $TirithExecutable -match '^(?:[a-z]:[\\/]|\\\\[^\\/]+\\[^\\/]+\\)' -and
            [IO.Path]::GetExtension($TirithExecutable) -eq '.exe'
    } else {
        $TirithExecutable.StartsWith('/')
    }
    if ($_tirithAbsolute) {
        $_tirithPath = [IO.Path]::GetFullPath($TirithExecutable)
        $_tirithApp = $ExecutionContext.InvokeCommand.GetCommand($_tirithPath, [System.Management.Automation.CommandTypes]::Application)
        if ($null -ne $_tirithApp -and $_tirithApp.Path -ceq $_tirithPath) {
            $global:_TIRITH_BIN = $_tirithPath
        }
    }
}
if (-not $global:_TIRITH_BIN) {
    Write-Host 'tirith: PowerShell hooks disabled: missing or invalid -TirithExecutable. Start with -NoProfile and use the verified native Tirith executable by absolute path.' -ForegroundColor Yellow
    Write-Host "Managed repair: preview 'setup shell --shell $_tirithShell --force --dry-run'. Review before applying without --dry-run, then reopen the console." -ForegroundColor Yellow
    Write-Host "Manual activation instead: run 'init --shell $_tirithShell'. Only on success, review and load the complete, nonempty stdout as one script." -ForegroundColor Yellow
    return
}

# Give each freshly loaded shell its own correlation session, even when its
# parent exported an ID. The double-source guard above preserves this value in
# the same live shell. PowerShell has no strict receipt channel. This value is
# the fallback; the selected checker's `__session-id` replaces its time-based
# part with an unpredictable one.
$env:TIRITH_SESSION_ID = '{0:x}-{1:x}' -f $PID, [int][DateTimeOffset]::UtcNow.ToUnixTimeSeconds()
# Let `tirith prompt-status` recognize the remote side of an SSH session.
if ((-not $env:TIRITH_SSH_REMOTE) -and ($env:SSH_CONNECTION -or $env:SSH_CLIENT -or $env:SSH_TTY)) {
    $env:TIRITH_SSH_REMOTE = '1'
}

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


# Use only the native application's result, never a previous command's exit
# code. Keep the preference changes local to this invocation.
function global:_tirith_check_input {
    param([string]$Text, [switch]$Paste)
    $previousExit = $global:LASTEXITCODE
    $previousHook = $env:_TIRITH_HOOK
    $PSNativeCommandUseErrorActionPreference = $false
    $ErrorActionPreference = 'Continue'
    $log = $null
    $paths = $null
    try {
        if (-not [IO.File]::Exists($global:_TIRITH_BIN)) { throw 'checker unavailable' }
        $log = [IO.Path]::GetTempFileName()
        $env:_TIRITH_HOOK = '1'
        $global:LASTEXITCODE = $null
        if ($Paste) {
            $Text | & $global:_TIRITH_BIN paste --shell powershell --interactive > $log 2>&1
        } else {
            # The checker prints tempfile's path verbatim. Give it the same
            # spelling we validate: .NET can expand a Windows short name, and
            # the Unix runtimes need not agree on a default without TMPDIR.
            $windowsTemp = [IO.Path]::DirectorySeparatorChar -eq '\'
            $previousTemp = if ($windowsTemp) { $env:TMP } else { $env:TMPDIR }
            try {
                if ($windowsTemp) { $env:TMP = [IO.Path]::GetTempPath() }
                elseif (-not $previousTemp) { $env:TMPDIR = [IO.Path]::GetTempPath() }
                $paths = @(& $global:_TIRITH_BIN check --approval-check --non-interactive --interactive --shell powershell -- $Text 2>$log)
            } finally {
                if ($windowsTemp) { $env:TMP = $previousTemp }
                elseif (-not $previousTemp) { $env:TMPDIR = $previousTemp }
            }
        }
        if ($null -eq $LASTEXITCODE) { throw 'checker did not return an exit code' }
        return @{ Code = $LASTEXITCODE; Output = [IO.File]::ReadAllText($log); Paths = $paths }
    } finally {
        $global:LASTEXITCODE = $previousExit
        $env:_TIRITH_HOOK = $previousHook
        if ($null -ne $log) { [IO.File]::Delete($log) }
    }
}

# Read the legacy --approval-check protocol as data, not shell expressions.
# Consume both records before prompting. Never turn a missing or malformed
# approval into "no", or a missing acknowledgement into an optional question.
function global:_tirith_read_requirements {
    param([int]$Code, [string[]]$Paths)
    if ($Paths.Count -gt 2) { throw 'too many metadata paths' }
    $files = @()
    try {
        foreach ($path in $Paths) {
            $name = [IO.Path]::GetFileName($path)
            if ($name -cnotmatch '\Atirith-(approval|warnack)-[a-zA-Z0-9]+\.env\z' -or
                -not [string]::Equals($path, [IO.Path]::Combine([IO.Path]::GetTempPath(), $name), [StringComparison]::Ordinal)) {
                throw 'unexpected metadata path'
            }
            $files += $path
        }
        # A block is final even if the checker also published an approval.
        if ($Code -in @(1, 4)) { return }
        if ($Code -notin @(0, 2, 3)) {
            if ($files.Count) { throw 'incomplete checker response' }
            return
        }
        $expected = if ($Code -eq 3) { 2 } else { 1 }
        if ($files.Count -ne $expected) { throw 'incorrect metadata count' }

        $fields = @{}
        for ($index = 0; $index -lt $expected; $index++) {
            $file = [IO.FileInfo]::new($files[$index])
            $prefix = if ($index -eq 0) { 'tirith-approval-' } else { 'tirith-warnack-' }
            if (-not $file.Name.StartsWith($prefix) -or -not $file.Exists -or
                ($file.Attributes -band [IO.FileAttributes]::ReparsePoint) -or
                $file.Length -eq 0 -or $file.Length -gt 1024) {
                throw 'invalid metadata file'
            }
            $previousCount = $fields.Count
            foreach ($entry in [IO.File]::ReadAllLines($file.FullName)) {
                if ($entry -cnotmatch '\A(TIRITH_[A-Z_]+)=(.*)\z' -or $fields.ContainsKey($Matches[1])) {
                    throw 'invalid or duplicate metadata key'
                }
                $fields[$Matches[1]] = $Matches[2]
            }
            if ($index -eq 0) {
                if ($fields.TIRITH_REQUIRES_APPROVAL -ceq 'no' -and $fields.Count -eq 1) { continue }
                if ($fields.TIRITH_REQUIRES_APPROVAL -cne 'yes' -or $fields.Count -ne 5 -or
                    $fields.TIRITH_APPROVAL_TIMEOUT -cnotmatch '\A[0-9]{1,20}\z' -or
                    $fields.TIRITH_APPROVAL_FALLBACK -cnotin @('allow', 'warn', 'block') -or
                    $fields.TIRITH_APPROVAL_RULE -cnotmatch '\A[a-z_]{1,64}\z' -or
                    -not $fields.ContainsKey('TIRITH_APPROVAL_DESCRIPTION') -or
                    $fields.TIRITH_APPROVAL_DESCRIPTION -cnotmatch "\A[A-Za-z0-9 .,_:/()'-]{0,200}\z") {
                    throw 'invalid approval'
                }
                $fields.TIRITH_APPROVAL_TIMEOUT = [uint64]::Parse($fields.TIRITH_APPROVAL_TIMEOUT)
            } else {
                # Filtering can hide every finding without removing a live
                # approval. Exit 3 still requires an independent acknowledgement.
                $count = $fields.TIRITH_WARN_ACK_FINDINGS
                if ($fields.TIRITH_WARN_ACK_REQUIRED -cne 'yes' -or
                    $count -cnotmatch '\A(?:0|[1-9][0-9]{0,19})\z' -or
                    ($count -ceq '0' -and $fields.TIRITH_REQUIRES_APPROVAL -cne 'yes') -or
                    $fields.TIRITH_WARN_ACK_MAX_SEVERITY -cnotmatch '\A(?:INFO|LOW|MEDIUM|HIGH|CRITICAL)\z' -or
                    $fields.Count -ne ($previousCount + 3)) {
                    throw 'invalid acknowledgement'
                }
                $fields.TIRITH_WARN_ACK_FINDINGS = [uint64]::Parse($count)
            }
        }
        return $fields
    } finally {
        foreach ($path in $files) { [IO.File]::Delete($path) }
    }
}

# Only expiry of an unanswered, finite prompt can select a timeout fallback.
# A partial answer, cancellation, explicit rejection or console failure cannot.
function global:_tirith_read_answer {
    param([string]$Prompt, [uint64]$TimeoutSecs = 0)
    if ([Console]::IsInputRedirected) { throw 'approval needs terminal input' }
    [Console]::Write($Prompt)
    $clock = [Diagnostics.Stopwatch]::StartNew()
    $answer = ''
    $started = $false
    try {
        while ($true) {
            if ($TimeoutSecs -gt 0) {
                $available = [Console]::KeyAvailable
                if ($clock.Elapsed.TotalSeconds -ge $TimeoutSecs) {
                    if ($started -or $available) { return 'rejected' }
                    return 'timeout'
                }
                if (-not $available) {
                    [Threading.Thread]::Sleep(20)
                    continue
                }
            }
            $key = [Console]::ReadKey($true)
            $started = $true
            if ($key.Key -eq 'Enter') {
                if ($answer -cmatch '\A[yY](?:[eE][sS])?\z') { return 'granted' }
                return 'rejected'
            }
            if ($key.Key -eq 'Backspace') {
                if ($answer.Length -gt 0) {
                    $answer = $answer.Substring(0, $answer.Length - 1)
                    [Console]::Write("`b `b")
                }
            } elseif ([char]::IsControl($key.KeyChar) -or $answer.Length -ge 64) {
                return 'rejected'
            } else {
                $answer += $key.KeyChar
                [Console]::Write($key.KeyChar)
            }
        }
    } finally {
        [Console]::WriteLine()
    }
}

function global:_tirith_confirm {
    param($Requirements, [bool]$WarnAck)
    if ($Requirements.TIRITH_REQUIRES_APPROVAL -ceq 'yes') {
        Write-Host "tirith: approval required for $($Requirements.TIRITH_APPROVAL_RULE)"
        if ($Requirements.TIRITH_APPROVAL_DESCRIPTION) {
            Write-Host "  $($Requirements.TIRITH_APPROVAL_DESCRIPTION)"
        }
        $timeout = $Requirements.TIRITH_APPROVAL_TIMEOUT
        $prompt = if ($timeout) { "Approve? ($timeout sec timeout) [y/N] " } else { 'Approve? [y/N] ' }
        $answer = _tirith_read_answer $prompt $timeout
        if ($answer -ceq 'timeout') {
            $fallback = $Requirements.TIRITH_APPROVAL_FALLBACK
            Write-Host "tirith: approval timed out - fallback: $fallback"
            if ($fallback -cnotin @('allow', 'warn')) { return $false }
        } elseif ($answer -cne 'granted') {
            Write-Host 'tirith: approval rejected - command blocked'
            return $false
        }
    }
    if ($WarnAck) {
        $answer = _tirith_read_answer "tirith: proceed with $($Requirements.TIRITH_WARN_ACK_FINDINGS) warning(s)? [y/N] "
        if ($answer -cne 'granted') {
            Write-Host 'tirith: warnings not acknowledged - command blocked'
            return $false
        }
    }
    return $true
}

function global:_tirith_same_edit {
    param([string]$Line, [int]$Cursor, [int]$Start, [int]$Length)
    $text = $null
    $position = $selectionStart = $selectionLength = 0
    [Microsoft.PowerShell.PSConsoleReadLine]::GetBufferState([ref]$text, [ref]$position)
    [Microsoft.PowerShell.PSConsoleReadLine]::GetSelectionState([ref]$selectionStart, [ref]$selectionLength)
    return ([string]::Equals($text, $Line, [StringComparison]::Ordinal) -and $position -eq $Cursor -and
        (($Length -le 0 -and $selectionLength -le 0) -or
         ($Length -eq $selectionLength -and $Start -eq $selectionStart)))
}

# Output can scroll the entire old editing area off a narrow screen. Finish
# the input row first; after the message, give PSReadLine the *new* prompt
# origin rather than trying to infer terminal cells from UTF-16 offsets.
function global:_tirith_restore_editor {
    param([string]$Line, [int]$Cursor, [int]$Start, [int]$Length, [switch]$Redraw)
    $expectedCursor = $Cursor
    $expectedStart = $Start
    $expectedLength = $Length
    if ($Redraw) {
        # Moving to the last row for output can move the selection endpoint.
        # InvokePrompt runs user code: never restore offsets over a new edit.
        $expectedCursor = $Line.Length
        [Microsoft.PowerShell.PSConsoleReadLine]::GetSelectionState([ref]$expectedStart, [ref]$expectedLength)
        [Microsoft.PowerShell.PSConsoleReadLine]::InvokePrompt($null, [Console]::CursorTop)
    }
    if (-not (_tirith_same_edit $Line $expectedCursor $expectedStart $expectedLength)) { return $false }
    if ($Length -gt 0) {
        # A non-selection key normally ends visual selection. Reestablish
        # the original anchor as well as the moving end, in either direction.
        $backward = $Cursor -eq $Start
        $anchor = if ($backward) { $Start + $Length } else { $Start }
        [Microsoft.PowerShell.PSConsoleReadLine]::SetCursorPosition($anchor)
        [Microsoft.PowerShell.PSConsoleReadLine]::SetMark($null, $null)
        if ($backward) {
            [Microsoft.PowerShell.PSConsoleReadLine]::SelectBackwardChar($null, $Length)
        } else {
            [Microsoft.PowerShell.PSConsoleReadLine]::SelectForwardChar($null, $Length)
        }
    } else {
        [Microsoft.PowerShell.PSConsoleReadLine]::SetCursorPosition($Cursor)
    }
    return $true
}

Set-PSReadLineKeyHandler -Key Enter -ErrorAction Stop -ScriptBlock {
    $line = $null
    $cursor = $length = 0
    $start = -1
    [Microsoft.PowerShell.PSConsoleReadLine]::GetBufferState([ref]$line, [ref]$cursor)
    if ([string]::IsNullOrWhiteSpace($line)) {
        [Microsoft.PowerShell.PSConsoleReadLine]::AcceptLine()
        return
    }

    [Microsoft.PowerShell.PSConsoleReadLine]::GetSelectionState([ref]$start, [ref]$length)
    # A failed invocation has no exit code. Keep it distinct from the legacy
    # unknown-exit fallback, even under Set-StrictMode.
    $failure = $code = $output = $null
    try {
        $check = _tirith_check_input $line
        if ($null -eq $check) { throw 'missing checker response' }
        $code = $check.Code
        $output = $check.Output
        $requirements = _tirith_read_requirements $code $check.Paths
    } catch {
        $failure = if ($null -eq $code) {
            'tirith: checker or temporary storage unavailable; command was not run. Restore the checker/storage and retry.'
        } else {
            'tirith: invalid or unavailable approval or acknowledgement metadata; command was not run.'
        }
    }
    $known = $code -in @(0, 1, 2, 3, 4)
    $global:TIRITH_STATUS = if ($known -and -not $failure) { 'blocks' } else { 'degraded' }
    if (-not (_tirith_same_edit $line $cursor $start $length)) { return }
    $clean = -not $failure -and $code -eq 0 -and $requirements.TIRITH_REQUIRES_APPROVAL -ceq 'no'
    $diagnostic = -not [string]::IsNullOrWhiteSpace($output)
    if ($clean -and -not $diagnostic) {
        [Microsoft.PowerShell.PSConsoleReadLine]::AcceptLine()
        return
    }

    $refused = $failure -or $code -in @(1, 4)
    if ($refused) {
        [Microsoft.PowerShell.PSConsoleReadLine]::RevertLine()
    } else {
        [Microsoft.PowerShell.PSConsoleReadLine]::SetCursorPosition($line.Length)
    }
    $accepted = $false
    try {
        [Console]::WriteLine()
        if ($known -and -not $clean) { Write-Host "command> $(_tirith_escape_preview $line)" }
        if ($diagnostic) { Write-Host $output }
        if ($failure) {
            Write-Host $failure -ForegroundColor Yellow
        } elseif (-not $known) {
            # Preserve the documented legacy fallback for unknown exits only.
            Write-Host "tirith: unexpected exit code $code - running unprotected"
            $accepted = $true
        } elseif (-not $refused) {
            $accepted = _tirith_confirm $requirements ($code -eq 3)
        }
    } catch {
        $global:TIRITH_STATUS = 'degraded'
        Write-Host 'tirith: approval or acknowledgement unavailable; command was not run.' -ForegroundColor Yellow
    } finally {
        if ($refused) {
            [Microsoft.PowerShell.PSConsoleReadLine]::InvokePrompt($null, [Console]::CursorTop)
        } else {
            $restored = _tirith_restore_editor $line $cursor $start $length -Redraw
        }
    }
    # A rejection must not erase an edit made by the prompt either.
    if ($refused -or -not $restored -or -not (_tirith_same_edit $line $cursor $start $length)) { return }
    if ($accepted) {
        [Microsoft.PowerShell.PSConsoleReadLine]::AcceptLine()
    } else {
        [Microsoft.PowerShell.PSConsoleReadLine]::RevertLine()
    }
}

Set-PSReadLineKeyHandler -Key Ctrl+v -ErrorAction Stop -ScriptBlock {
    $line = $null
    $cursor = $length = 0
    $start = -1
    [Microsoft.PowerShell.PSConsoleReadLine]::GetBufferState([ref]$line, [ref]$cursor)
    [Microsoft.PowerShell.PSConsoleReadLine]::GetSelectionState([ref]$start, [ref]$length)
    $output = $null
    try {
        $pasted = Get-Clipboard -Raw -ErrorAction Stop
        if ([string]::IsNullOrEmpty($pasted)) {
            if ($length -gt 0) { $null = _tirith_restore_editor $line $cursor $start $length }
            return
        }
        $check = _tirith_check_input $pasted -Paste
        if ($null -eq $check) { throw 'missing checker response' }
        $code = $check.Code
        $output = $check.Output
    } catch {
        $code = $null
    }
    $known = $code -in @(0, 1, 2)
    $global:TIRITH_STATUS = if ($known) { 'blocks' } else { 'degraded' }
    $diagnostic = -not [string]::IsNullOrWhiteSpace($output)
    if ($code -ne 0 -or $diagnostic) {
        if (-not (_tirith_same_edit $line $cursor $start $length)) { return }
        [Microsoft.PowerShell.PSConsoleReadLine]::SetCursorPosition($line.Length)
        try {
            [Console]::WriteLine()
            if ($null -eq $code) {
                Write-Host 'tirith: clipboard, checker or temporary storage unavailable; paste was not inserted. Restore the clipboard/checker/storage and retry.' -ForegroundColor Yellow
            } else {
                if ($code -notin @(0, 2)) { Write-Host "paste> $(_tirith_escape_preview $pasted)" }
                if ($diagnostic) { Write-Host $output }
                if (-not $known) { Write-Host "tirith: unexpected exit code $code - paste blocked for safety" }
            }
        } finally {
            $restored = _tirith_restore_editor $line $cursor $start $length -Redraw
        }
        if (-not $restored -or $code -notin @(0, 2)) { return }
    }
    if (-not (_tirith_same_edit $line $cursor $start $length)) { return }
    if ($length -gt 0) {
        [Microsoft.PowerShell.PSConsoleReadLine]::Replace($start, $length, $pasted)
    } else {
        [Microsoft.PowerShell.PSConsoleReadLine]::Insert($pasted)
    }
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
$env:TIRITH_INTEGRATION_SHELL = $_tirithShell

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

# `tirith output wrap on` installs a separate profile function. Only commands
# run through `tirith-out` have their output filtered, not every accepted line.
