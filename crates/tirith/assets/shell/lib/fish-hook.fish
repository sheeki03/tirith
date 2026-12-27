# tirith fish hook
# Binds Enter to check commands before execution.

# Guard against double-loading (session-local only).
# If inherited from environment (exported by attacker/parent), ignore it.
if set -q _TIRITH_FISH_LOADED
    if set -q -x _TIRITH_FISH_LOADED
        set -e _TIRITH_FISH_LOADED  # Inherited from env — ignore and load fresh
    else
        return  # Set in this session — genuine double-source guard
    end
end
set -gu _TIRITH_FISH_LOADED 1

# A child cannot recover its parent's receipts. Clear inherited exports before
# even the session-ID probe, but not on a second source by the same owner.
set -eg _TIRITH_UNRESOLVED_RECEIPT
set -eg _TIRITH_UNRESOLVED_RECEIPT_CWD
set -gu _TIRITH_RECEIPT_INSTANCE ""
set -gu _TIRITH_RECEIPT_REGISTER_ERROR ""
set -gu _TIRITH_RECEIPT_SHELL_PID "$fish_pid"
set -gu _TIRITH_RECEIPT_FAMILY fish

# A fresh load must not retain an inherited or failed integration label.
set -e TIRITH_INTEGRATION_VERSION; set -e TIRITH_INTEGRATION_SHELL

# Each freshly loaded shell owns its session, even when its parent exported
# an ID. The double-source guard preserves this value in the same live shell;
# ordinary child commands still inherit it for that shell's correlation.
# Keep this shell-built fallback until the startup probe or `__session-id`
# provides an unpredictable suffix.
set -gx TIRITH_SESSION_ID (builtin printf '%x-%x-%x-%x' \
    "$fish_pid" (builtin random) (builtin random) (builtin random))
# Pin the executable before any repository command can mutate PATH. Refuse an
# interactive hook when fish cannot resolve an absolute executable path.
if test (count $argv) -eq 2; and test "$argv[1]" = --tirith-executable
    # `tirith init` passes the native CLI as temporary source arguments. Do not
    # put an npm/version-manager launcher between the shell and its receipts.
    set -g _TIRITH_BIN "$argv[2]"
else
    set -g _TIRITH_BIN (command -s tirith 2>/dev/null)
end
if not string match -q '/*' -- "$_TIRITH_BIN"; or not test -f "$_TIRITH_BIN"; or not test -x "$_TIRITH_BIN"
    if status is-interactive
        printf '%s\n' 'tirith: executable not found; fish hooks disabled' >&2
        set -g TIRITH_STATUS off
        return
    end
    set -g _TIRITH_BIN tirith
end

function _tirith_legacy_session_id
    set -l fish_trace
    string match -q '/*' -- "$_TIRITH_BIN"; or return
    set -lu suffix (command "$_TIRITH_BIN" __session-id 2>/dev/null)
    if test (count $suffix) -eq 1
        and string match -qr '^[0-9a-f-]{36}$' -- "$suffix"
        set -gx TIRITH_SESSION_ID (builtin printf '%x-%s' "$fish_pid" "$suffix")
    end
end

# Protocol-v3 callbacks run after arbitrary commands may have changed PATH.
# Prefer system helpers, then search the source-time PATH for non-FHS systems
# (NixOS/Guix). Inspect files directly to ignore aliases, functions and command
# caches. Relative/empty PATH entries must never become helper pins.
function _tirith_resolve_helper
    set -l name "$argv[1]"
    for candidate in $argv[2..-1]
        if string match -q '/*' -- "$candidate"; and test -f "$candidate"; and test -x "$candidate"
            builtin printf '%s\n' "$candidate"
            return 0
        end
    end
    for directory in $PATH
        string match -q '/*' -- "$directory"; or continue
        set -l candidate "$directory/$name"
        if test -f "$candidate"; and test -x "$candidate"
            builtin printf '%s\n' "$candidate"
            return 0
        end
    end
    return 1
end

set -g _TIRITH_MKTEMP_BIN (_tirith_resolve_helper mktemp /usr/bin/mktemp /bin/mktemp)
set -g _TIRITH_RM_BIN (_tirith_resolve_helper rm /bin/rm /usr/bin/rm)
set -g _TIRITH_WC_BIN (_tirith_resolve_helper wc /usr/bin/wc /bin/wc)
set -g _TIRITH_SH_BIN (_tirith_resolve_helper sh /bin/sh /usr/bin/sh)
set -g _TIRITH_BASH_TIMEOUT_BIN (_tirith_resolve_helper bash /bin/bash /usr/bin/bash)
set -g _TIRITH_V3_HELPERS_READY 1
for helper in "$_TIRITH_MKTEMP_BIN" "$_TIRITH_RM_BIN" "$_TIRITH_WC_BIN" \
        "$_TIRITH_SH_BIN"
    if not string match -q '/*' -- "$helper"; or not test -f "$helper"; or not test -x "$helper"
        set -g _TIRITH_V3_HELPERS_READY 0
    end
end

# Legacy preflight also requires private capture files. If these prerequisites
# are absent at startup, leave Enter/paste bindings intact instead of installing
# a hook that discards every command. Runtime capture failures still block.
if status is-interactive
    and begin
        test -z "$_TIRITH_MKTEMP_BIN"; or test -z "$_TIRITH_RM_BIN"; or test -z "$_TIRITH_SH_BIN"
    end
    _tirith_legacy_session_id
    functions -e _tirith_legacy_session_id
    builtin printf '%s\n' 'tirith: mktemp, rm or sh unavailable; fish hooks disabled — install these helpers and restart the shell' >&2
    set -g TIRITH_STATUS off
    set -e _TIRITH_FISH_LOADED
    return 0
end

# Receipt protocol state. Registration itself happens further down, after the
# capture-file helpers are defined.
set -g _TIRITH_RECEIPT_PROTOCOL 0

# M8 ch2 — surface "this shell is on the remote side of an SSH session" to
# `tirith prompt-status` (planned for M8 ch6) and any other downstream
# consumer. Set NOW so chunk 6 can read it without a follow-up hook patch.
# Standard SSH env vars: SSH_CONNECTION, SSH_CLIENT, SSH_TTY.
if not set -q TIRITH_SSH_REMOTE
    and begin
        set -q SSH_CONNECTION
        or set -q SSH_CLIENT
        or set -q SSH_TTY
    end
    set -gx TIRITH_SSH_REMOTE 1
end

# Output helper: write to stderr by default.
# Override via TIRITH_OUTPUT=tty to write to /dev/tty instead.
function _tirith_output
    if test "$TIRITH_OUTPUT" = "tty"
        printf '%s\n' $argv >/dev/tty
    else
        printf '%s\n' $argv >&2
    end
end

function _tirith_escape_preview
    string escape -- $argv[1]
end

# One protocol-v3 receipt operation (consume, discard or reconcile):
#   _tirith_receipt_call <action> <token> <original-cwd> [<exact command>]
# The token, and consume's exact command, travel on stdin and never in argv or
# the environment. `--cwd` makes Tirith enter the receipt's working directory
# itself, so it stays this shell's direct child without an `sh -c cd` hop, and
# a successful operation also retires the receipt inside the same call.
function _tirith_receipt_call
    set -l fish_trace
    set -l action "$argv[1]"
    set -lu token "$argv[2]"
    set -lu original_cwd "$argv[3]"
    test $_TIRITH_V3_HELPERS_READY -eq 1; or return 1
    test -n "$token"; and test -n "$original_cwd"; or return 1
    switch "$action"
        case consume
            builtin printf '%s\n%s' "$token" "$argv[4]" | \
                _TIRITH_RECEIPT_INSTANCE="$_TIRITH_RECEIPT_INSTANCE" \
                _TIRITH_RECEIPT_SHELL_PID="$_TIRITH_RECEIPT_SHELL_PID" \
                _TIRITH_RECEIPT_FAMILY="$_TIRITH_RECEIPT_FAMILY" \
                command "$_TIRITH_BIN" __execution-receipt consume --cwd "$original_cwd" --channel fish \
                >/dev/null
        case discard reconcile
            builtin printf '%s' "$token" | \
                _TIRITH_RECEIPT_INSTANCE="$_TIRITH_RECEIPT_INSTANCE" \
                _TIRITH_RECEIPT_SHELL_PID="$_TIRITH_RECEIPT_SHELL_PID" \
                _TIRITH_RECEIPT_FAMILY="$_TIRITH_RECEIPT_FAMILY" \
                command "$_TIRITH_BIN" __execution-receipt "$action" --cwd "$original_cwd" --channel fish \
                >/dev/null 2>&1
        case '*'
            return 1
    end
end

function _tirith_unresolved_receipt_cleanup
    set -l fish_trace
    set -lu token "$_TIRITH_UNRESOLVED_RECEIPT"
    set -lu original_cwd "$_TIRITH_UNRESOLVED_RECEIPT_CWD"
    test "$original_cwd" = "$PWD"; and set original_cwd .
    test -n "$token"; or return 0
    if _tirith_receipt_call reconcile "$token" "$original_cwd"
        or _tirith_receipt_call discard "$token" "$original_cwd"
        set -eg _TIRITH_UNRESOLVED_RECEIPT
        set -eg _TIRITH_UNRESOLVED_RECEIPT_CWD
        return 0
    end
    return 1
end

function _tirith_receipt_discard_or_retain
    set -l fish_trace
    set -lu token "$argv[1]"
    set -lu original_cwd "$argv[2]"
    test -n "$token"; and test -n "$original_cwd"; or return 1
    if _tirith_receipt_call discard "$token" "$original_cwd"
        return 0
    end
    if not set -q _TIRITH_UNRESOLVED_RECEIPT; or test -z "$_TIRITH_UNRESOLVED_RECEIPT"
        set -gu _TIRITH_UNRESOLVED_RECEIPT "$token"
        # Tried again later, when `.` may be elsewhere. Only the name is left then.
        test "$original_cwd" = .; and set original_cwd "$PWD"
        set -gu _TIRITH_UNRESOLVED_RECEIPT_CWD "$original_cwd"
    end
    return 1
end

function _tirith_v3_new_capture_file
    if not string match -q '/*' -- "$_TIRITH_MKTEMP_BIN"; or \
            not string match -q '/*' -- "$_TIRITH_RM_BIN"; or \
            not string match -q '/*' -- "$_TIRITH_SH_BIN"
        return 1
    end
    set -l base "$TMPDIR"
    test -n "$base"; or set base /tmp
    builtin string match -rq '\A/[^\r\n]*\z' -- "$base"; and test -d "$base"; or return 1
    set -l prefix (builtin string replace -r '/?\z' /tmp -- "$base")
    set -l expected 1
    if test "$argv[1]" = pair
        set expected 2
    end

    # Keep the umask local to sh. Have it sequence ALL writes, including
    # the terminator: a Fish builtin writing to a piped block can overtake
    # buffered output from the external command. Never put mktemp's bytes
    # in a sh variable (it would lose NULs and trailing newlines).
    set -l frames (
        command "$_TIRITH_SH_BIN" -c '
            command umask 077 || exit 1
            if [ "$3" = 2 ]; then
                "$1" "$2" || exit 1
                command printf "\000" || exit 1
            fi
            "$1" "$2" || exit 1
            command printf "\000."
        ' tirith-capture "$_TIRITH_MKTEMP_BIN" "$prefix"XXXXXXXX "$expected" 2>/dev/null | builtin string split0
        builtin test "$pipestatus[1]" = 0
    )
    set -l create_status $status
    set -l valid 1
    # On failure the final field can itself be a created path. Drop only
    # the actual terminator and inspect every candidate for safe rollback.
    if test "$frames[-1]" = .
        set -e frames[-1]
    else
        set valid 0
    end
    if test $create_status -ne 0; or test (count $frames) -ne $expected
        set valid 0
    end
    set -l files
    for frame in $frames
        set -l lines (builtin string split -m1 \n -- "$frame")
        set -l file "$lines[1]"
        set -l suffix (builtin string sub -s -8 -- "$file")
        # Never redirect into or unlink an arbitrary path from the helper.
        if test "$file" != "$prefix$suffix"; or not builtin string match -rq '\A[a-zA-Z0-9_]{8}\z' -- "$suffix"
            set valid 0
            continue
        end
        if test -L "$file"
            set valid 0
        else if not test -f "$file"; or not test -O "$file"; or test -s "$file"
            set valid 0
            continue
        end
        set -a files "$file"
        if test "$frame" != "$file"\n; or not test -r "$file"; or not test -w "$file"
            set valid 0
        end
    end
    if test $expected -eq 2; and test $valid -eq 1
        # Fish 3.5 lacks test -ef. Keep the original bytes in Fish (a sh
        # substitution can strip NUL), then pass only validated paths to
        # the pinned shell. Require positive proof it understands -ef.
        if builtin string match -q '3.5.*' -- "$version"
            command "$_TIRITH_SH_BIN" -c '
                command -p test "$1" -ef "$1" &&
                command -p test "$2" -ef "$2" &&
                command -p test ! "$1" -ef "$2"
            ' tirith-identity "$files[1]" "$files[2]" >/dev/null 2>&1; or set valid 0
        else
            builtin test ! "$files[1]" -ef "$files[2]"; or set valid 0
        end
    end
    if test $valid -ne 1; or test (count $files) -ne $expected
        if test (count $files) -gt 0
            _tirith_v3_remove_capture_files $files >/dev/null 2>&1
        end
        return 1
    end
    builtin printf '%s\n' $files
end

function _tirith_v3_remove_capture_files
    if not string match -q '/*' -- "$_TIRITH_RM_BIN"; or test (count $argv) -eq 0
        return 1
    end
    command "$_TIRITH_RM_BIN" -f -- $argv; or return 1
    for file in $argv
        if test -e "$file"; or test -L "$file"
            return 1
        end
    end
    return 0
end

function _tirith_v3_cleanup_registration_files
    set -l captures
    for file in $argv
        test -z "$file"; or set -a captures "$file"
    end
    test (count $captures) -gt 0; or return 0
    _tirith_v3_remove_capture_files $captures >/dev/null 2>&1
end

# Reuse a private capture before registration or after reading diagnostics.
# Wait for the direct child before appending the terminator. This preserves
# even a final NUL or missing LF without mixing pipe writers or launching sh.
# -q checks the frame; -g returns only the session UUID captured by the regex.
function _tirith_v3_helper_matches
    set -l scratch "$argv[1]"
    test -f "$scratch"; and not test -L "$scratch"; and test -O "$scratch"; or return 1
    command $argv[4..-1] >"$scratch" 2>/dev/null; or return 1
    builtin printf '\000.' >>"$scratch"; or return 1
    set -lu fields (builtin string split0 < "$scratch")
    and test (count $fields) -eq 2
    and test "$fields[2]" = .
    and builtin true >"$scratch"
    and builtin string match -r "$argv[2]" "$argv[3]" -- "$fields[1]"
end

function _tirith_v3_counts_match
    LC_ALL=C _tirith_v3_helper_matches "$argv[2]" -q '\A[ \t]*'"$argv[3]"'[ \t]+'"$argv[4]"'[ \t]*\n\z' \
        "$_TIRITH_WC_BIN" -lc < "$argv[1]"
end

# Protocol-v3 registration. The Rust side binds the receipt capability to its
# immediate parent pid, so tirith must run as a direct child of this shell.
# Register with a plain redirected foreground command rather than a command
# substitution, matching the bash and zsh hooks, and keep the failure reason
# for the status warning below instead of discarding it.
# The probe passes `--require-cwd` because _tirith_receipt_call always sends
# `--cwd`: a pinned binary older than these hooks rejects the flag, so the hook
# stays in the legacy flow rather than failing every receipt operation.
# The empty function/block-local value suppresses fish tracing; "0" does not.
begin
    set -l fish_trace
    set -lu register_out
    set -lu register_err
    set -l combined 0
    if status is-interactive
        and test $_TIRITH_V3_HELPERS_READY -eq 1
        and set -lu captures (_tirith_v3_new_capture_file pair)
        and test (count $captures) -eq 2
        set register_out "$captures[1]"
        set register_err "$captures[2]"
        if set -lu suffix (_tirith_v3_helper_matches "$register_out" -g \
                '\ATIRITH_EXECUTION_RECEIPT_PROTOCOL=3 ([0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12})\n\z' \
                "$_TIRITH_BIN" __execution-receipt capability --require-cwd --new-session)
            and test (count $suffix) -eq 1
            set -gx TIRITH_SESSION_ID (builtin printf '%x-%s' "$fish_pid" "$suffix")
            set combined 1
        end
    end
    if test $combined -eq 0
        _tirith_legacy_session_id
    end
    functions -e _tirith_legacy_session_id

    # Background the `tirith env diff` snapshot only after exporting the
    # final session ID, before registration or installation of the hook.
    if status is-interactive
        command "$_TIRITH_BIN" env snapshot >/dev/null 2>&1 &
        disown 2>/dev/null
    end

if test -n "$register_out"
    if test $combined -eq 1
        or _tirith_v3_helper_matches "$register_out" -q '\ATIRITH_EXECUTION_RECEIPT_PROTOCOL=3\n\z' \
            "$_TIRITH_BIN" __execution-receipt capability --require-cwd
        # The binary may fail after writing the bearer. Require success and
        # exactly one 64-byte lowercase hex line, never just a usable prefix.
        if not command "$_TIRITH_BIN" __execution-receipt register \
                --family fish --shell-pid "$_TIRITH_RECEIPT_SHELL_PID" \
                >"$register_out" 2>"$register_err"
            IFS= builtin read -g -n 512 _TIRITH_RECEIPT_REGISTER_ERROR <"$register_err"
            if test -z "$_TIRITH_RECEIPT_REGISTER_ERROR"
                set -gu _TIRITH_RECEIPT_REGISTER_ERROR "tirith: shell receipt registration failed without a diagnostic"
            end
        else if _tirith_v3_counts_match "$register_out" "$register_err" 1 65
            and IFS= builtin read -g _TIRITH_RECEIPT_INSTANCE <"$register_out"
            and builtin string match -rq '\A[0-9a-f]{64}\z' -- "$_TIRITH_RECEIPT_INSTANCE"
            set -g _TIRITH_RECEIPT_PROTOCOL 3
        else
            set -gu _TIRITH_RECEIPT_INSTANCE ""
            set -gu _TIRITH_RECEIPT_REGISTER_ERROR "tirith: invalid protocol-v3 registration response"
        end
    end
    if not _tirith_v3_cleanup_registration_files "$register_out" "$register_err"
        set -g _TIRITH_RECEIPT_PROTOCOL 0
        set -gu _TIRITH_RECEIPT_INSTANCE ""
        set -gu _TIRITH_RECEIPT_REGISTER_ERROR "tirith: shell receipt registration capture cleanup failed"
    end
end
end

function _tirith_receipt_exit --on-event fish_exit
    _tirith_unresolved_receipt_cleanup
end


function _tirith_parse_approval
    set -g _tirith_ap_required "no"
    set -g _tirith_ap_timeout 0
    set -g _tirith_ap_fallback "block"
    set -g _tirith_ap_rule ""
    set -g _tirith_ap_desc ""

    if not test -r "$argv[1]"
        _tirith_output "tirith: warning: approval file missing or unreadable, failing closed"
        _tirith_v3_remove_capture_files "$argv[1]" >/dev/null 2>&1  # delete on all paths
        set -g _tirith_ap_required "yes"
        set -g _tirith_ap_fallback "block"
        return 1
    end

    set -l valid_keys 0
    while read -l line
        set -l parts (string split -m1 = "$line")
        if test (count $parts) -ge 2
            switch $parts[1]
                case TIRITH_REQUIRES_APPROVAL
                    set -g _tirith_ap_required $parts[2]
                    set valid_keys (math $valid_keys + 1)
                case TIRITH_APPROVAL_TIMEOUT
                    set -g _tirith_ap_timeout $parts[2]
                case TIRITH_APPROVAL_FALLBACK
                    set -g _tirith_ap_fallback $parts[2]
                case TIRITH_APPROVAL_RULE
                    set -g _tirith_ap_rule $parts[2]
                case TIRITH_APPROVAL_DESCRIPTION
                    set -g _tirith_ap_desc $parts[2]
            end
        end
    end < "$argv[1]"

    _tirith_v3_remove_capture_files "$argv[1]" >/dev/null 2>&1

    if test $valid_keys -eq 0
        _tirith_output "tirith: warning: approval file corrupt, failing closed"
        set -g _tirith_ap_required "yes"
        set -g _tirith_ap_fallback "block"
        return 1
    end
    return 0
end


function _tirith_parse_warn_ack
    set -g _tirith_wa_findings 0
    set -g _tirith_wa_max_severity ""

    if not test -r "$argv[1]"
        _tirith_v3_remove_capture_files "$argv[1]" >/dev/null 2>&1
        return 1
    end

    while read -l line
        set -l parts (string split -m1 = "$line")
        if test (count $parts) -ge 2
            switch $parts[1]
                case TIRITH_WARN_ACK_FINDINGS
                    set -g _tirith_wa_findings $parts[2]
                case TIRITH_WARN_ACK_MAX_SEVERITY
                    set -g _tirith_wa_max_severity $parts[2]
            end
        end
    end < "$argv[1]"

    _tirith_v3_remove_capture_files "$argv[1]" >/dev/null 2>&1
    return 0
end

# Save original key bindings function BEFORE defining our new one
if functions -q fish_user_key_bindings; and not functions -q _tirith_original_fish_user_key_bindings
    functions -c fish_user_key_bindings _tirith_original_fish_user_key_bindings
end

# Put checked text into the command line, as fish does with a paste.
function _tirith_insert_paste
    if functions -q __fish_paste
        __fish_paste "$argv[1]"
        return
    end
    # Fish 3 has this only inside fish_clipboard_paste, which would read the
    # clipboard again. In an open single quote the text stays one literal word.
    set -l lines (string split \r -- $argv[1] | string split \n)
    set -l quotes (__fish_tokenizer_state -- (commandline -ct | string collect))
    if contains -- "$quotes" single single-escaped
        set lines (string replace -a -- \\ \\\\ $lines | string replace -a -- "'" "\\'")
    else if set -q lines[2]
        # Fish indents by itself, so only text in quotes keeps its indentation.
        for index in (seq (count $lines))
            set -l line $lines[$index]
            if test $index -gt 1 -a "$quotes" = normal
                set lines[$index] (string trim -l -- $line)
            end
            set quotes (__fish_tokenizer_state -i "$quotes" -- $line)
        end
    end
    # A leading space would keep the command out of the history.
    if not string length -q -- (commandline -c)
        set lines[1] (string trim -l -- $lines[1])
    end
    commandline -i -- $lines
end

# Wrap fish_clipboard_paste to intercept clipboard paste operations
if functions -q fish_clipboard_paste; and not functions -q _tirith_original_fish_clipboard_paste
    functions -c fish_clipboard_paste _tirith_original_fish_clipboard_paste

    function fish_clipboard_paste
        set -l content (_tirith_original_fish_clipboard_paste | string collect)

        if test -z "$content"
            return
        end

        set -l tmpfile (_tirith_v3_new_capture_file)
        set -l capture_status $status
        if test $capture_status -ne 0
            _tirith_output "tirith: secure paste capture unavailable; paste blocked for safety. tirith: recovery: open a separate terminal with fish --no-config, inspect tirith doctor --quick, pinned helpers and writable TMPDIR, then restart and verify. Pre-binary hook failures cannot be repaired with TIRITH=0."
            commandline -f repaint
            return
        end
        set -lx _TIRITH_HOOK 1
        builtin printf '%s' "$content" \
            | command "$_TIRITH_BIN" paste --shell fish --interactive >$tmpfile 2>&1
        set -l rc $status
        set -l output (string collect < $tmpfile)
        if not _tirith_v3_remove_capture_files "$tmpfile" >/dev/null 2>&1
            _tirith_output "tirith: secure paste capture cleanup failed; paste blocked for safety"
            commandline -f repaint
            return
        end

        if test $rc -eq 0
            # Allow: fall through to insert
        else if test $rc -eq 2
            if test -n "$output"
                _tirith_output ""
                _tirith_output "$output"
                commandline -f repaint
            end
            # Warn: fall through to insert
        else
            # Block or unexpected: discard
            set -l escaped_content (_tirith_escape_preview "$content")
            _tirith_output ""
            _tirith_output "paste> $escaped_content"
            if test -n "$output"
                _tirith_output "$output"
            end
            if test $rc -ne 1
                _tirith_output "tirith: unexpected exit code $rc — paste blocked for safety"
            end
            commandline -f repaint
            return
        end

        # Like fish's own function: print only when redirected.
        if isatty stdout
            _tirith_insert_paste "$content"
        else
            builtin printf '%s' "$content"
        end
    end
end

function _tirith_check_command
    set -l fish_trace
    set -lu cmd (commandline | string collect)

    # Never create or deliver a second receipt while recovery of an older one is
    # unresolved. Reconciliation/discard runs in the original working directory.
    if test $_TIRITH_RECEIPT_PROTOCOL -eq 3; and not _tirith_unresolved_receipt_cleanup
        _tirith_output "tirith: execution receipt remains unresolved; command not accepted"
        commandline -f repaint
        return 1
    end

    # Empty input: execute normally
    if test -z "$cmd"
        commandline -f execute
        return
    end

    # Run tirith check with approval workflow (stdout=approval file path, stderr=human output).
    # Redirect both stdout and stderr to temp files instead of using command substitution —
    # fish 4.0+ changed terminal mode handling for external commands in key bindings,
    # and command substitution (set -l x (cmd)) can hang in that context.
    # The directory itself, not its name: $PWD names nothing, or another
    # directory, once this one was renamed, deleted or replaced (#303).
    set -lu receipt_cwd .
    set -l captures (_tirith_v3_new_capture_file pair)
    if test $status -ne 0; or test (count $captures) -ne 2
        set -l purpose preflight
        test $_TIRITH_RECEIPT_PROTOCOL -eq 3; and set purpose execution-receipt
        _tirith_output "tirith: secure $purpose capture unavailable; command blocked. tirith: recovery: open a separate terminal with fish --no-config, inspect tirith doctor --quick, pinned helpers and writable TMPDIR, then restart and verify. Pre-binary hook failures cannot be repaired with TIRITH=0."
        commandline -r ""
        commandline -f repaint
        return 1
    end
    set -l outfile "$captures[1]"
    set -l errfile "$captures[2]"
    set -lu check_args --approval-check --non-interactive --interactive --shell fish
    if test $_TIRITH_RECEIPT_PROTOCOL -eq 3
        set -a check_args --execution-receipt fish
    end
    set -a check_args -- "$cmd"
    if test $_TIRITH_RECEIPT_PROTOCOL -eq 3
        if string match -q "_tirith_verification_probe *" -- "$cmd"
            set -lu verification_capture (_tirith_verification_state | string collect)
            builtin printf '%s\n' "$verification_capture" | \
                _TIRITH_VERIFICATION_CAPTURE=1 _TIRITH_HOOK=1 \
                _TIRITH_RECEIPT_INSTANCE="$_TIRITH_RECEIPT_INSTANCE" \
                _TIRITH_RECEIPT_SHELL_PID="$_TIRITH_RECEIPT_SHELL_PID" \
                _TIRITH_RECEIPT_FAMILY="$_TIRITH_RECEIPT_FAMILY" \
                command "$_TIRITH_BIN" check $check_args >$outfile 2>$errfile
        else
            # `_TIRITH_RECEIPT_COMMIT` lets an allowed command without any message
            # consume its receipt inside this call. An older binary ignores it.
            _TIRITH_HOOK=1 _TIRITH_RECEIPT_COMMIT=1 _TIRITH_RECEIPT_INSTANCE="$_TIRITH_RECEIPT_INSTANCE" \
                _TIRITH_RECEIPT_SHELL_PID="$_TIRITH_RECEIPT_SHELL_PID" \
                _TIRITH_RECEIPT_FAMILY="$_TIRITH_RECEIPT_FAMILY" \
                command "$_TIRITH_BIN" check $check_args >$outfile 2>$errfile
        end
    else
        _TIRITH_HOOK=1 command "$_TIRITH_BIN" check $check_args >$outfile 2>$errfile
    end
    set -l rc $status
    set -lu output ""
    set -l read_failed 0
    if not test -f "$errfile"; or test -L "$errfile"; or not test -O "$errfile"
        set read_failed 1
    else if test -s "$errfile"
        set output (string collect < "$errfile"); or set read_failed 1
    end
    if not test -f "$outfile"; or test -L "$outfile"; or not test -O "$outfile"
        _tirith_v3_remove_capture_files "$outfile" "$errfile" >/dev/null 2>&1
        _tirith_output "tirith: invalid preflight capture; command blocked"
        commandline -r ""
        commandline -f repaint
        return 1
    end

    if test $_TIRITH_RECEIPT_PROTOCOL -eq 3
        set -l receipt_prefix "TIRITH_EXECUTION_RECEIPT="
        set -lu receipt_line ""
        set -lu receipt_token ""
        set -l counts_valid 0
        if test $rc -eq 1
            _tirith_v3_counts_match "$outfile" "$errfile" 0 0; and not test -s "$outfile"; and set counts_valid 1
        else
            _tirith_v3_counts_match "$outfile" "$errfile" 1 90; and set counts_valid 1
        end
        IFS= builtin read receipt_line < "$outfile"
        set -l first_line_status $status

        if string match -q "$receipt_prefix*" -- "$receipt_line"
            set -lu candidate_token (string replace "$receipt_prefix" "" -- "$receipt_line")
            if string match -rq '^[0-9a-f]{64}$' -- "$candidate_token"
                set receipt_token "$candidate_token"
            end
        end

        if not _tirith_v3_remove_capture_files "$outfile" "$errfile" >/dev/null 2>&1
            if test -n "$receipt_token"
                _tirith_receipt_discard_or_retain "$receipt_token" "$receipt_cwd" >/dev/null 2>&1
            end
            _tirith_output "tirith: execution-receipt capture cleanup failed; command blocked"
            commandline -f repaint
            return 1
        end
        if test "$rc" -eq 0
            and test $read_failed -eq 0
            and test $counts_valid -eq 1
            and test $first_line_status -eq 0
            and string match -rq '^TIRITH_COMMITTED_RECEIPT=[0-9a-f]{64}$' -- "$receipt_line"
            # Only the commit itself can have written something here.
            if test -n "$output"
                _tirith_output "$output"
            end
            set -lu committed_cmd (commandline | string collect)
            if test "$committed_cmd" != "$cmd"
                _tirith_output "tirith: command changed after receipt commit; command not executed with conservative unresolved line-acceptance evidence"
                commandline -f repaint
                return 1
            end
            commandline -f execute
            return
        end
        if builtin contains -- "$rc" 0 2
            and test $read_failed -eq 0
            and test $counts_valid -eq 1
            and test $first_line_status -eq 0
            and string match -rq '^TIRITH_EXECUTION_RECEIPT=[0-9a-f]{64}$' -- "$receipt_line"
            set -lu precommit_cmd (commandline | string collect)
            if test "$precommit_cmd" != "$cmd"
                _tirith_receipt_discard_or_retain "$receipt_token" "$receipt_cwd" >/dev/null 2>&1
                _tirith_output "tirith: command changed before receipt commit; command not executed — press Enter for a fresh check"
                commandline -f repaint
                return 1
            end
            if not _tirith_receipt_call consume "$receipt_token" "$receipt_cwd" "$cmd"
                if _tirith_receipt_call reconcile "$receipt_token" "$receipt_cwd"
                    _tirith_output "tirith: receipt recovery completed but cannot authorize replay; command not executed — press Enter for a fresh check"
                else
                    _tirith_receipt_discard_or_retain "$receipt_token" "$receipt_cwd" >/dev/null 2>&1
                    _tirith_output "tirith: execution receipt could not be committed; command not executed — press Enter for a fresh check"
                end
                commandline -f repaint
                return 1
            end
            if test $rc -eq 2
                set -l v3_escaped_cmd (_tirith_escape_preview "$cmd")
                _tirith_output ""
                _tirith_output "command> $v3_escaped_cmd"
                if test -n "$output"
                    _tirith_output "$output"
                end
            end
            set -lu postcommit_cmd (commandline | string collect)
            if test "$postcommit_cmd" != "$cmd"
                _tirith_output "tirith: command changed after receipt commit; command not executed with conservative unresolved line-acceptance evidence"
                commandline -f repaint
                return 1
            end
            commandline -f execute
            return
        end

        if test $rc -eq 1; and test $counts_valid -eq 1
            set -l v3_blocked_cmd (_tirith_escape_preview "$cmd")
            _tirith_output ""
            _tirith_output "command> $v3_blocked_cmd"
            if test -n "$output"
                _tirith_output "$output"
            end
            commandline -r ""
            commandline -f repaint
            return 1
        end

        # Any other status/stdout pairing is a malformed v3 frame. If its first
        # line contains a syntactically valid token, retire it before blocking.
        if test -n "$receipt_token"
            _tirith_receipt_discard_or_retain "$receipt_token" "$receipt_cwd" >/dev/null 2>&1
        end
        set -l v3_malformed_cmd (_tirith_escape_preview "$cmd")
        _tirith_output ""
        _tirith_output "command> $v3_malformed_cmd"
        if test -n "$output"
            _tirith_output "$output"
        end
        if test -x "$_TIRITH_BIN"
            _tirith_output "tirith: invalid execution-receipt response; command blocked"
        else
            _tirith_output "tirith: Tirith was updated or removed while this terminal was open; command blocked. Open a new terminal."
        end
        commandline -r ""
        commandline -f repaint
        return 1
    end

    # Legacy protocol-off behavior: stdout carries approval metadata paths, and
    # the shell owns the historical prompt/fallback workflow below.
    set -l approval_path ""
    set -l warn_ack_path ""
    if test -s $outfile
        set -l _stdout_lines (string split \n < $outfile)
        if test (count $_stdout_lines) -ge 1
            set approval_path $_stdout_lines[1]
        end
        if test (count $_stdout_lines) -ge 2
            set warn_ack_path $_stdout_lines[2]
        end
    end
    if not _tirith_v3_remove_capture_files "$outfile" "$errfile" >/dev/null 2>&1; or test $read_failed -ne 0
        _tirith_output "tirith: secure preflight capture cleanup failed; command blocked"
        commandline -r ""
        commandline -f repaint
        return 1
    end

    if test $rc -eq 0
        # Allow: no output
    else if test $rc -eq 2; or test $rc -eq 3
        set -l escaped_cmd (_tirith_escape_preview "$cmd")
        _tirith_output ""
        _tirith_output "command> $escaped_cmd"
        if test -n "$output"
            _tirith_output "$output"
        end
    else if test $rc -eq 1
        set -l escaped_cmd (_tirith_escape_preview "$cmd")
        _tirith_output ""
        _tirith_output "command> $escaped_cmd"
        if test -n "$output"
            _tirith_output "$output"
        end
    else
        # Unexpected rc: warn + execute (fail-open to avoid terminal breakage)
        _tirith_output ""
        if test -n "$output"
            _tirith_output "$output"
        end
        if test -x "$_TIRITH_BIN"
            _tirith_output "tirith: unexpected exit code $rc — running unprotected"
        else
            _tirith_output "tirith: Tirith was updated or removed while this terminal was open — running unprotected. Open a new terminal."
        end
        test -n "$approval_path"; and _tirith_v3_remove_capture_files "$approval_path" >/dev/null 2>&1
        test -n "$warn_ack_path"; and _tirith_v3_remove_capture_files "$warn_ack_path" >/dev/null 2>&1
        commandline -f execute
        return
    end

    # Approval workflow: runs for ALL exit codes (0, 1, 2, 3).
    # For rc=1 (block), approval gives user a chance to override.
    if test -n "$approval_path"
        _tirith_parse_approval "$approval_path"
        if test "$_tirith_ap_required" = "yes"
            _tirith_output "tirith: approval required for $_tirith_ap_rule"
            if test -n "$_tirith_ap_desc"
                _tirith_output "  $_tirith_ap_desc"
            end
            set -l response ""
            if test "$_tirith_ap_timeout" -gt 0
                # Fish read has no timeout flag; delegate to a pinned system Bash.
                set -l timeout_s $_tirith_ap_timeout
                if test -n "$_TIRITH_BASH_TIMEOUT_BIN"
                    set response (command "$_TIRITH_BASH_TIMEOUT_BIN" -c \
                        'read -r -t "$1" -p "Approve? (${1}s timeout) [y/N] " response </dev/tty 2>/dev/null && printf "%s\n" "$response" || :' \
                        tirith-approval "$timeout_s")
                else
                    # Fallback: blocking read (no timeout support without bash)
                    read -P "Approve? [y/N] " response
                end
            else
                read -P "Approve? [y/N] " response
            end
            if string match -qi 'y*' -- "$response"
                # Approved: fall through to execute
            else
                switch $_tirith_ap_fallback
                    case allow
                        _tirith_output "tirith: approval not granted — fallback: allow"
                    case warn
                        _tirith_output "tirith: approval not granted — fallback: warn"
                    case '*'
                        _tirith_output "tirith: approval not granted — fallback: block"
                        test -n "$warn_ack_path"; and _tirith_v3_remove_capture_files "$warn_ack_path" >/dev/null 2>&1
                        commandline -r ""
                        commandline -f repaint
                        return 1
                end
            end
        else if test $rc -eq 1
            # Approval not required but command was blocked: honor block
            test -n "$warn_ack_path"; and _tirith_v3_remove_capture_files "$warn_ack_path" >/dev/null 2>&1
            commandline -r ""
            commandline -f repaint
            return 1
        end
    else if test $rc -eq 1
        # No approval file: honor block
        commandline -r ""
        commandline -f repaint
        return 1
    end

    # Warn-ack workflow (exit code 3): strict_warn requires explicit acknowledgement
    if test $rc -eq 3; and test -n "$warn_ack_path"
        _tirith_parse_warn_ack "$warn_ack_path"
        set -l response ""
        read -P "tirith: proceed with $_tirith_wa_findings warning(s)? [y/N] " response
        if string match -qi 'y*' -- "$response"
            # Acknowledged: fall through to execute
        else
            _tirith_output "tirith: warnings not acknowledged — command blocked"
            commandline -r ""
            commandline -f repaint
            return 1
        end
    else if test -n "$warn_ack_path"
        _tirith_v3_remove_capture_files "$warn_ack_path" >/dev/null 2>&1
    end

    commandline -f execute
end

function _tirith_bind_enter
    # Fish 4 runs the line on these too, in a terminal that reports them.
    set -l reported
    if string match -qr '^([4-9]|[1-9]\d)\b' -- "$version"
        set reported ctrl-enter ctrl-m
    end
    # No -m insert, which freezes the input in Ghostty.
    for mode in default insert replace
        # Fish 4 names \r "enter", so \r covers it. Fish 3 reads that name as
        # five ordinary letters and would submit the line while one is typed.
        for key in \r \n
            builtin bind -M $mode $key _tirith_check_command 2>/dev/null
        end
        for key in $reported
            # A binding of the user stays, unless it runs the line.
            set -l own (builtin bind -M $mode --user $key 2>/dev/null)
            if test -z "$own"; or string match -q '*execute*' -- $own
                builtin bind -M $mode $key _tirith_check_command
            end
        end
    end
end

# Bind immediately
_tirith_bind_enter

# Hook into fish_user_key_bindings for any future rebinds
function fish_user_key_bindings
    if functions -q _tirith_original_fish_user_key_bindings
        _tirith_original_fish_user_key_bindings
    end
    _tirith_bind_enter
end

# TIRITH_STATUS: a small public contract a user can reference in their prompt
# (fish_prompt / fish_right_prompt) to surface tirith's live protection level
# (see docs/prompt-status.md). tirith prints NOTHING per-prompt — it only sets
# the variable; wiring it into a prompt is opt-in. The fish hook binds Enter to
# a check that can discard a blocked command. Without strict receipts the
# hook reports `degraded` at startup. Interactive-only, so a
# non-interactive `source` (a script, `fish -c`) sets no status var —
# conformance invariant (g).
#
# `set -g` (global) and deliberately NOT `set -gx` (global + exported): the
# prompt runs in THIS interactive shell, which reads a global variable fine,
# and a non-interactive child process has no tirith protection — so it must not
# inherit a status that would misrepresent it.
if status is-interactive
    if test $_TIRITH_RECEIPT_PROTOCOL -eq 3
        set -g TIRITH_STATUS blocks
    else
        set -g TIRITH_STATUS degraded
        _tirith_output "tirith: execution receipts unavailable; shell protection is running in legacy mode"
        if test -n "$_TIRITH_RECEIPT_REGISTER_ERROR"
            _tirith_output "$_TIRITH_RECEIPT_REGISTER_ERROR"
            if test "$_TIRITH_RECEIPT_REGISTER_ERROR" = "tirith: failed to register shell receipt hook: shell hook process already has a protocol-v3 registration"
                _tirith_output "  Open a new terminal or start a child shell; re-sourcing cannot restore receipts."
            else
                _tirith_output "  Fix the reported cause before retrying registration in a new shell."
            end
        end
    end
end
set -eg _TIRITH_RECEIPT_REGISTER_ERROR

# This capture stays in memory and includes the helper itself and native
# bindings. Only the internal binary hashes it; raw definitions are not saved.
function _tirith_verification_state
    builtin printf 'tirith-loaded-shell-v1\n'
    for name in (builtin functions --names --all)
        if string match -q '_tirith_*' -- "$name"
            builtin functions "$name"
        end
    end
    builtin functions fish_user_key_bindings
    builtin bind
    builtin printf 'protocol=%s protection=%s bypass=%s keybindings=%s\n' \
        "$_TIRITH_RECEIPT_PROTOCOL" "$TIRITH_STATUS" "$TIRITH" "$fish_key_bindings"
end

function _tirith_verification_probe
    set -l fish_trace
    set -l action
    set -l id_args
    if test (count $argv) -eq 1; and test "$argv[1]" = start
        set action start
    else if test (count $argv) -eq 2; and contains -- "$argv[2]" allowed blocked status
        set action "$argv[2]"
        set id_args --id "$argv[1]"
    else
        builtin printf '%s\n' 'tirith: use _tirith_verification_probe start, then its exact challenge commands' >&2
        return 2
    end
    if test "$_TIRITH_RECEIPT_PROTOCOL" != 3
        builtin printf '%s\n' 'tirith: authenticated shell verification requires the current protocol-v3 hook' >&2
        return 1
    end
    set -lu loaded_state (_tirith_verification_state | string collect)
    or return 1
    builtin printf '%s\n' "$loaded_state" | \
        _TIRITH_RECEIPT_INSTANCE="$_TIRITH_RECEIPT_INSTANCE" \
        _TIRITH_RECEIPT_SHELL_PID="$_TIRITH_RECEIPT_SHELL_PID" \
        _TIRITH_RECEIPT_FAMILY="$_TIRITH_RECEIPT_FAMILY" \
        command "$_TIRITH_BIN" __shell-verification "$action" --channel fish $id_args
end

# Report loaded code only after this fresh initialization reaches installation.
if status is-interactive
    set -gx TIRITH_INTEGRATION_VERSION unknown
    if set -q _TIRITH_INIT_VERSION; and test -n "$_TIRITH_INIT_VERSION"
        set -gx TIRITH_INTEGRATION_VERSION "$_TIRITH_INIT_VERSION"
    end
    set -gx TIRITH_INTEGRATION_SHELL fish
end

# ── tirith output wrap (M7 ch1) ─────────────────────────────────────────────
# Opt-in output-direction wrapper. Commented out by default in this embedded
# hook copy; `tirith output wrap on` writes an active copy of the function
# into the user's shell-profile separately. This block is kept here as the
# canonical source so a user reading the hook understands the surface area.
#
# Scope honesty: this wraps INDIVIDUAL commands invoked via `tirith-out
# <cmd>`. It does NOT intercept output from anything run outside the wrapper.
#
# function tirith-output-guard-wrap
#     if test (count $argv) -eq 0
#         echo 'tirith-output-guard-wrap: usage: tirith-out <cmd> [args...]' >&2
#         return 2
#     end
#     $argv 2>&1 | tirith view --max-bytes 16777216 -
# end
# alias tirith-out 'tirith-output-guard-wrap'
