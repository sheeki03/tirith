#!/usr/bin/env zsh
# tirith zsh hook
# Overrides accept-line widget to check commands before execution.
# Overrides bracketed-paste widget to check pasted content.

# Guard against double-loading (session-local only).
# If inherited from environment (exported by attacker/parent), ignore it.
if [[ -n "${_TIRITH_ZSH_LOADED:-}" && "${(t)_TIRITH_ZSH_LOADED}" != *export* ]]; then
  return  # Set in this session — genuine double-source guard
fi
# A source-level always scope restores the caller option on early return and
# interrupt as well as success. Explicit public exports remain intentional.
builtin unset _TIRITH_INIT_ALLEXPORT
_TIRITH_INIT_ALLEXPORT="${options[allexport]}"
{
builtin unsetopt allexport
builtin typeset +x _TIRITH_INIT_ALLEXPORT
# An empty inherited marker still carries its export attribute.
builtin unset _TIRITH_ZSH_LOADED
_TIRITH_ZSH_LOADED=1

# Only this live shell can own a registration or unfinished receipt. Clear
# inherited values and export attributes before even the session-ID probe.
builtin unset _TIRITH_UNRESOLVED_RECEIPT _TIRITH_UNRESOLVED_RECEIPT_CWD \
  _TIRITH_RECEIPT_INSTANCE _TIRITH_RECEIPT_REGISTER_ERROR \
  _TIRITH_RECEIPT_SHELL_PID _TIRITH_RECEIPT_FAMILY

# A fresh load must not retain an inherited or failed integration label.
unset TIRITH_INTEGRATION_VERSION TIRITH_INTEGRATION_SHELL

# Each freshly loaded shell owns its session. Inherited IDs from a parent
# shell or terminal multiplexer must not join independent receipt ledgers.
# The double-source guard above preserves this ID in the same live shell;
# ordinary child commands still inherit it for that shell's correlation.
# Use the shell-built fallback only until the pinned binary supplies a UUID.
builtin printf -v TIRITH_SESSION_ID '%x-%x-%x-%x' \
  "$$" "${SECONDS:-0}" "${RANDOM:-0}" "${RANDOM:-0}"
export TIRITH_SESSION_ID
# Pin the executable before any repository command can mutate PATH. All hook
# callbacks use this absolute path for the lifetime of the shell session.
if [[ "$#" -eq 2 && "$1" == "--tirith-executable" ]]; then
  # Bind native CLI source arguments from `tirith init`, bypassing launchers
  # that would otherwise break the direct-parent receipt registration.
  _TIRITH_BIN="$2"
  [[ "$_TIRITH_BIN" == /* && -f "$_TIRITH_BIN" && -x "$_TIRITH_BIN" ]] || _TIRITH_BIN=""
else
  _TIRITH_BIN="${commands[tirith]:-}"
fi
if [[ -n "$_TIRITH_BIN" ]]; then
  _TIRITH_BIN="${_TIRITH_BIN:A}"
fi
if [[ -z "$_TIRITH_BIN" || ! -x "$_TIRITH_BIN" ]]; then
  print -u2 -- "tirith: executable not found; zsh hooks disabled"
  TIRITH_STATUS=off
  return
fi

# Protocol-v3 callbacks run after arbitrary commands may have changed PATH.
# Prefer system helpers, then search the source-time PATH for non-FHS systems
# (NixOS/Guix). Inspect files directly to ignore stale command hashes, aliases
# and functions. Relative/empty PATH entries must never become helper pins.
_tirith_resolve_helper() {
  local name="$1" candidate directory
  shift
  for candidate in "$@"; do
    if [[ "$candidate" == /* && -f "$candidate" && -x "$candidate" ]]; then
      builtin print -r -- "$candidate"
      return 0
    fi
  done
  for directory in "${path[@]}"; do
    [[ "$directory" == /* ]] || continue
    candidate="${directory%/}/$name"
    if [[ -f "$candidate" && -x "$candidate" ]]; then
      builtin print -r -- "$candidate"
      return 0
    fi
  done
  return 1
}

_TIRITH_MKTEMP_BIN="$(_tirith_resolve_helper mktemp /usr/bin/mktemp /bin/mktemp)" || _TIRITH_MKTEMP_BIN=""
_TIRITH_RM_BIN="$(_tirith_resolve_helper rm /bin/rm /usr/bin/rm)" || _TIRITH_RM_BIN=""
_TIRITH_WC_BIN="$(_tirith_resolve_helper wc /usr/bin/wc /bin/wc)" || _TIRITH_WC_BIN=""
_TIRITH_V3_HELPERS_READY=1
for _tirith_helper in "$_TIRITH_MKTEMP_BIN" "$_TIRITH_RM_BIN" "$_TIRITH_WC_BIN"; do
  [[ "$_tirith_helper" == /* && -f "$_tirith_helper" && -x "$_tirith_helper" ]] \
    || _TIRITH_V3_HELPERS_READY=0
done
unset _tirith_helper

# zsh can create, read and remove the capture files itself, which saves four
# process starts per command. Load only these three calls, before any command can
# change the module path. The pinned helpers stay the fallback for every failure.
_TIRITH_V3_BUILTINS=0
if builtin zmodload -F zsh/system b:sysopen b:sysread 2>/dev/null \
   && builtin zmodload -F zsh/files b:zf_rm 2>/dev/null; then
  _TIRITH_V3_BUILTINS=1
fi

# Negotiate only the protocol and the public session ID here. Zsh preserves
# NUL; a final marker protects the exact LF from command substitution.
builtin unset _tirith_probe
_tirith_probe=0
() {
  builtin setopt localoptions casematch extendedglob noxtrace
  local -h +x reply suffix LC_ALL=C
  if [[ -o interactive && $_TIRITH_V3_HELPERS_READY == 1 ]] \
     && reply="$(command "$_TIRITH_BIN" __execution-receipt capability --require-cwd --new-session 2>/dev/null && builtin printf .)" \
     && [[ "$reply" == 'TIRITH_EXECUTION_RECEIPT_PROTOCOL=3 '[0-9a-f](#c8)-[0-9a-f](#c4)-4[0-9a-f](#c3)-[89ab][0-9a-f](#c3)-[0-9a-f](#c12)$'\n.' ]]; then
    suffix="${reply##* }"
    builtin printf -v TIRITH_SESSION_ID '%x-%s' "$$" "${suffix%$'\n.'}"
    _tirith_probe=3
    return
  fi

  # Older executables need the two independent probes. Never reuse a
  # partial response, or register against one that cannot consume --cwd.
  suffix="$(command "$_TIRITH_BIN" __session-id 2>/dev/null)" || suffix=""
  if [[ ${#suffix} -eq 36 && "$suffix" != *[^0-9a-f-]* ]]; then
    builtin printf -v TIRITH_SESSION_ID '%x-%s' "$$" "$suffix"
  fi
  if [[ -o interactive && $_TIRITH_V3_HELPERS_READY == 1 ]] \
     && reply="$(command "$_TIRITH_BIN" __execution-receipt capability --require-cwd 2>/dev/null && builtin printf .)" \
     && builtin test "$reply" = $'TIRITH_EXECUTION_RECEIPT_PROTOCOL=3\n.'; then
    _tirith_probe=3
  fi
}

# Legacy preflight also requires private capture files. If these prerequisites
# are absent at startup, leave the user's Enter/paste bindings intact instead
# of installing a hook that discards every command. Runtime capture failures
# still block: they must not provide a way to bypass an already-active hook.
if [[ -o interactive && ( -z "$_TIRITH_MKTEMP_BIN" || -z "$_TIRITH_RM_BIN" ) ]]; then
  builtin print -u2 -r -- "tirith: mktemp or rm unavailable; zsh hooks disabled — install these helpers and restart the shell"
  TIRITH_STATUS=off
  unset _TIRITH_ZSH_LOADED _tirith_probe
  return 0
fi

# One receipt protocol instance per sourced hook. It is deliberately
# non-exported; only individual Tirith subprocesses receive it. Older binaries
# fail the capability probe and keep the legacy check flow with an honest
# degraded status instead of misparsing the hidden flag. Registration itself
# happens further down, after the capture-file helpers are defined.
_TIRITH_RECEIPT_PROTOCOL=0
_TIRITH_RECEIPT_INSTANCE=""
_TIRITH_RECEIPT_REGISTER_ERROR=""
_TIRITH_RECEIPT_SHELL_PID="$$"
_TIRITH_RECEIPT_FAMILY="zsh"

# The shell-start environment baseline records variable names only. This is a
# best-effort background write; a snapshot is never protection evidence.
_tirith_env_snapshot_once() {
  builtin setopt localoptions noxtrace noallexport
  [[ "${_TIRITH_ENV_SNAPSHOT_PENDING:-0}" == 1 ]] || return 0
  _TIRITH_ENV_SNAPSHOT_PENDING=0
  command "$_TIRITH_BIN" env snapshot >/dev/null 2>&1 &!
  return 0
}
unset _TIRITH_ENV_SNAPSHOT_PENDING
builtin typeset -gi _TIRITH_ENV_SNAPSHOT_PENDING=0
[[ -o interactive ]] && _TIRITH_ENV_SNAPSHOT_PENDING=1

# M8 ch2 — surface "this shell is on the remote side of an SSH session" to
# `tirith prompt-status` (planned for M8 ch6) and any other downstream
# consumer. Set NOW so chunk 6 can read it without a follow-up hook patch.
# Standard SSH env vars: SSH_CONNECTION, SSH_CLIENT, SSH_TTY. Setting at
# every hook source is idempotent — if the parent already exported it
# (e.g. a nested sub-shell on the remote side), we keep the parent value.
if [[ -z "${TIRITH_SSH_REMOTE:-}" ]] \
   && { [[ -n "${SSH_CONNECTION:-}" ]] || [[ -n "${SSH_CLIENT:-}" ]] || [[ -n "${SSH_TTY:-}" ]]; }; then
  TIRITH_SSH_REMOTE=1
  export TIRITH_SSH_REMOTE
fi

# Output helper: write to stderr by default.
# Override via TIRITH_OUTPUT=tty to write to /dev/tty instead.
_tirith_output() {
  if [[ "${TIRITH_OUTPUT:-}" == "tty" ]]; then
    printf '%s\n' "$@" >/dev/tty
  else
    printf '%s\n' "$@" >&2
  fi
}

_tirith_escape_preview() {
  # zsh's printf takes no `--` after the format: it would print it as data.
  builtin printf '%q' "$1"
}

# One protocol-v3 receipt operation (consume, discard or reconcile):
#   _tirith_receipt_call <action> <token> <original-cwd> [<exact command>]
# The token, and consume's exact command, travel on stdin and never in argv or
# the environment. `--cwd` makes Tirith enter the receipt's working directory
# itself, so it stays this shell's direct child without an `sh -c cd` hop, and
# a successful operation also retires the receipt inside the same call.
_tirith_receipt_call() {
  builtin setopt localoptions noxtrace noallexport
  local -h +x action="$1" token="$2" original_cwd="$3" expected="${4-}"
  [[ $_TIRITH_V3_HELPERS_READY -eq 1 && -n "$token" && -n "$original_cwd" ]] \
    || return 1
  case "$action" in
    consume)
      builtin printf '%s\n%s' "$token" "$expected" | \
        _TIRITH_RECEIPT_INSTANCE="$_TIRITH_RECEIPT_INSTANCE" \
        _TIRITH_RECEIPT_SHELL_PID="$_TIRITH_RECEIPT_SHELL_PID" \
        _TIRITH_RECEIPT_FAMILY="$_TIRITH_RECEIPT_FAMILY" \
        command "$_TIRITH_BIN" __execution-receipt consume --cwd "$original_cwd" --channel zsh \
        >/dev/null
      ;;
    discard|reconcile)
      builtin printf '%s' "$token" | \
        _TIRITH_RECEIPT_INSTANCE="$_TIRITH_RECEIPT_INSTANCE" \
        _TIRITH_RECEIPT_SHELL_PID="$_TIRITH_RECEIPT_SHELL_PID" \
        _TIRITH_RECEIPT_FAMILY="$_TIRITH_RECEIPT_FAMILY" \
        command "$_TIRITH_BIN" __execution-receipt "$action" --cwd "$original_cwd" --channel zsh \
        >/dev/null 2>&1
      ;;
    *) return 1 ;;
  esac
}

_tirith_unresolved_receipt_cleanup() {
  builtin setopt localoptions noxtrace noallexport
  local -h +x token="${_TIRITH_UNRESOLVED_RECEIPT:-}"
  local -h +x original_cwd="${_TIRITH_UNRESOLVED_RECEIPT_CWD:-}"
  [[ "$original_cwd" == "$PWD" ]] && original_cwd="."
  [[ -n "$token" ]] || return 0
  if _tirith_receipt_call reconcile "$token" "$original_cwd" \
     || _tirith_receipt_call discard "$token" "$original_cwd"; then
    unset _TIRITH_UNRESOLVED_RECEIPT _TIRITH_UNRESOLVED_RECEIPT_CWD
    return 0
  fi
  return 1
}

_tirith_receipt_discard_or_retain() {
  builtin setopt localoptions noxtrace noallexport
  local -h +x token="$1" original_cwd="$2"
  [[ -n "$token" && -n "$original_cwd" ]] || return 1
  if _tirith_receipt_call discard "$token" "$original_cwd"; then
    return 0
  fi
  if [[ -z "${_TIRITH_UNRESOLVED_RECEIPT:-}" ]]; then
    builtin typeset -g +x _TIRITH_UNRESOLVED_RECEIPT="$token"
    # Tried again later, when `.` may be elsewhere. Only the name is left then.
    [[ "$original_cwd" == . ]] && original_cwd="$PWD"
    builtin typeset -g +x _TIRITH_UNRESOLVED_RECEIPT_CWD="$original_cwd"
  fi
  return 1
}

# A command may unload a module or disable a call later. Look before each use:
# zsh reports a missing builtin even when its error output is redirected.
_tirith_v3_has_builtins() {
  [[ "${_TIRITH_V3_BUILTINS:-0}" == 1 ]] \
    && (( ${+builtins[sysopen]} && ${+builtins[sysread]} && ${+builtins[zf_rm]} ))
}

# Create one private empty file per destination name and assign its path. Unique
# creation refuses an existing name or symlink, like mktemp. On any failure this
# leaves no file behind and the caller uses the pinned helpers.
_tirith_v3_builtin_capture_files() {
  builtin setopt localoptions casematch noksharrays noxtrace noallexport nomultibyte
  local -h +x prefix="$1" characters=abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789
  local -h +x bytes="" suffix file character
  local -h +x capture_fd="" i=0
  local -ha +x captures=()
  shift
  builtin sysread -s $(( 8 * $# )) bytes </dev/urandom 2>/dev/null || return 1
  (( ${#bytes} == 8 * $# )) || return 1
  while (( ${#captures[@]} < $# )); do
    suffix=""
    while (( ${#suffix} < 8 )); do
      (( ++i ))
      character="${bytes[i]}"
      suffix+="${characters[#character % 62 + 1]}"
    done
    file="$prefix$suffix"
    capture_fd=""
    builtin sysopen -w -o creat,excl,nofollow -m 600 -u capture_fd -- "$file" 2>/dev/null || break
    captures+=("$file")
    exec {capture_fd}>&- || break
    [[ -f "$file" && ! -L "$file" && -O "$file" && ! -s "$file" && -r "$file" && -w "$file" ]] || break
    builtin printf -v "${@[${#captures[@]}]}" '%s' "$file" || break
    (( ${#captures[@]} < $# )) || return 0
  done
  (( ! ${#captures[@]} )) || _tirith_v3_remove_capture_files "${captures[@]}" >/dev/null 2>&1
  return 1
}

# Print one private pathname, or assign one or two caller-local destinations.
# One umask subshell owns both mktemps. Zsh preserves NUL, so each response
# has an exact boundary and the final marker preserves even trailing LFs.
_tirith_v3_new_capture_file() {
  builtin setopt localoptions casematch noksharrays
  [[ "$_TIRITH_MKTEMP_BIN" == /* && "$_TIRITH_RM_BIN" == /* ]] || return 1
  local -h +x base="${TMPDIR:-/tmp}" batch frame file suffix create_rc=0 wanted=1 i
  [[ "$base" == /* && "$base" != *[$'\r\n']* && -d "$base" ]] || return 1
  local -h +x prefix="${base%/}/tmp"
  (( $# != 2 )) || wanted=2
  if _tirith_v3_has_builtins; then
    if (( ! $# )); then
      _tirith_v3_builtin_capture_files "$prefix" batch \
        && builtin print -r -- "$batch" && return 0
    elif _tirith_v3_builtin_capture_files "$prefix" "$@"; then
      return 0
    fi
  fi
  batch="$(
    builtin umask 077 || exit 1
    for ((i=0; i<wanted; i++)); do
      (( i == 0 )) || builtin printf '\000' || exit 1
      command "$_TIRITH_MKTEMP_BIN" "${prefix}XXXXXXXX" 2>/dev/null || create_rc=$?
      builtin printf . || exit 1
      (( create_rc == 0 )) || exit "$create_rc"
    done
  )" || create_rc=$?
  local -ha +x frames=("${(@0)batch}") captures=()
  (( ${#frames[@]} == wanted )) || create_rc=1
  for frame in "${frames[@]}"; do
    file="${frame%.}"
    file="${file%%$'\n'*}"
    suffix="${file#"$prefix"}"
    [[ "$file" == "$prefix"* && ${#suffix} -eq 8 && "$suffix" != *[^a-zA-Z0-9_]* ]] || continue
    # Keep only names safe to unlink, including a rejected symlink itself.
    if [[ -L "$file" ]]; then
      create_rc=1
    elif [[ ! -f "$file" || ! -O "$file" || -s "$file" ]]; then
      continue
    elif [[ "$frame" != "$file"$'\n.' || ! -r "$file" || ! -w "$file" ]]; then
      create_rc=1
    fi
    captures+=("$file")
  done
  if [[ $create_rc -eq 0 && ${#captures[@]} -eq $wanted \
        && ( $wanted -eq 1 || ! "${captures[1]}" -ef "${captures[2]}" ) ]]; then
    if (( ! $# )); then
      builtin print -r -- "${captures[1]}" && return 0
    elif builtin printf -v "$1" '%s' "${captures[1]}" \
         && { (( wanted == 1 )) || builtin printf -v "$2" '%s' "${captures[2]}"; }; then
      return 0
    fi
  fi
  if (( ${#captures[@]} )); then
    command "$_TIRITH_RM_BIN" -f -- "${captures[@]}" >/dev/null 2>&1
  fi
  return 1
}

_tirith_v3_remove_capture_files() {
  [[ "$_TIRITH_RM_BIN" == /* && "$#" -gt 0 ]] || return 1
  if ! _tirith_v3_has_builtins || ! builtin zf_rm -f -- "$@" 2>/dev/null; then
    command "$_TIRITH_RM_BIN" -f -- "$@" || return 1
  fi
  local file
  for file in "$@"; do
    [[ ! -e "$file" && ! -L "$file" ]] || return 1
  done
}

_tirith_v3_cleanup_registration_files() {
  local -a captures=()
  local file
  for file in "$@"; do
    [[ -z "$file" ]] || captures+=("$file")
  done
  (( ! ${#captures} )) || _tirith_v3_remove_capture_files "${captures[@]}" >/dev/null 2>&1
}

# Whether a file holds exactly $2 line feeds and $3 bytes, at both registration
# and submission. zsh reads at most one byte more than expected. Without its own
# read, match wc's two ASCII fields and one final LF: the marker preserves
# trailing LFs, and a failed wc cannot add it.
_tirith_v3_counts_match() {
  builtin setopt localoptions extendedglob noxtrace noallexport
  local -h +x counts
  if _tirith_v3_has_builtins; then
    builtin setopt nomultibyte
    local -h +x chunk capture_fd="" read_status=0
    counts=""
    if builtin sysopen -r -o nofollow -u capture_fd -- "$1" 2>/dev/null; then
      while (( ${#counts} <= $3 )); do
        chunk=""
        # Not a bare command: with ERR_RETURN its status 5 would end this check.
        builtin sysread -i "$capture_fd" -s $(( $3 + 1 - ${#counts} )) chunk 2>/dev/null || {
          read_status=$?
          break
        }
        counts+="$chunk"
      done
      exec {capture_fd}>&-
      # Status 5 is the end of the file. Anything else but a surplus byte is a
      # failed read, which the helper below repeats.
      if (( read_status == 5 || ${#counts} > $3 )); then
        (( ${#counts} == $3 )) || return 1
        counts="${counts//[^$'\n']/}"
        (( ${#counts} == $2 ))
        return
      fi
    fi
  fi
  counts="$(LC_ALL=C command "$_TIRITH_WC_BIN" -lc 2>/dev/null <"$1" && builtin printf .)" || return 1
  [[ "$counts" == [$' \t']#"$2"[$' \t']##"$3"[$' \t']#$'\n.' ]]
}

# Protocol-v3 registration. The Rust side binds the receipt capability to its
# immediate parent pid, so tirith MUST run as a direct child of this shell.
# A command substitution breaks that whenever zsh's exec optimization is
# suppressed (e.g. a prompt framework installed a WINCH trap earlier in the
# rc): the substitution then runs through an intermediate forked subshell and
# registration is rejected. Capture stdout/stderr through temp files from a
# plain foreground command instead, and keep the failure reason for the
# status warning below instead of discarding it.
_TIRITH_REGISTER_TRACE=0
if [[ -o xtrace ]]; then builtin unsetopt xtrace; _TIRITH_REGISTER_TRACE=1; fi
if [[ "$_tirith_probe" == 3 ]]; then
  _tirith_register_out=""
  _tirith_register_err=""
  if _tirith_v3_new_capture_file _tirith_register_out _tirith_register_err; then
    # Keep a rejected registration inside an explicit condition so a user's
    # ERR_EXIT setting cannot abort hook initialization before we record the
    # rejection and fall back honestly. The files already exist, so force the
    # redirects through a user's NOCLOBBER setting.
    # The binary may fail after writing the bearer. Require success and
    # exactly one 64-byte lowercase hex line, never just a usable prefix.
    if ! command "$_TIRITH_BIN" __execution-receipt register \
         --family zsh --shell-pid "$_TIRITH_RECEIPT_SHELL_PID" \
         >|"$_tirith_register_out" 2>|"$_tirith_register_err"; then
      IFS= builtin read -r _TIRITH_RECEIPT_REGISTER_ERROR <"$_tirith_register_err" || :
      _TIRITH_RECEIPT_REGISTER_ERROR="${_TIRITH_RECEIPT_REGISTER_ERROR:0:512}"
      [[ -n "$_TIRITH_RECEIPT_REGISTER_ERROR" ]] \
        || _TIRITH_RECEIPT_REGISTER_ERROR="tirith: shell receipt registration failed without a diagnostic"
    elif _tirith_v3_counts_match "$_tirith_register_out" 1 65 \
         && IFS= builtin read -r _TIRITH_RECEIPT_INSTANCE <"$_tirith_register_out" \
         && [[ ${#_TIRITH_RECEIPT_INSTANCE} -eq 64 && "$_TIRITH_RECEIPT_INSTANCE" != *[^0-9a-f]* ]]; then
      _TIRITH_RECEIPT_PROTOCOL=3
    else
      _TIRITH_RECEIPT_INSTANCE=""
      _TIRITH_RECEIPT_REGISTER_ERROR="tirith: invalid protocol-v3 registration response"
    fi
  fi
  if ! _tirith_v3_cleanup_registration_files "$_tirith_register_out" "$_tirith_register_err"; then
    _TIRITH_RECEIPT_PROTOCOL=0
    _TIRITH_RECEIPT_INSTANCE=""
    _TIRITH_RECEIPT_REGISTER_ERROR="tirith: shell receipt registration capture cleanup failed"
  fi
  unset _tirith_register_out _tirith_register_err
fi
unset _tirith_probe


if [[ $_TIRITH_REGISTER_TRACE == 1 ]]; then
  unset _TIRITH_REGISTER_TRACE
  builtin setopt xtrace
else
  unset _TIRITH_REGISTER_TRACE
fi

_tirith_parse_approval() {
  local file="$1"
  _tirith_ap_required="no"
  _tirith_ap_timeout=0
  _tirith_ap_fallback="block"
  _tirith_ap_rule=""
  _tirith_ap_desc=""

  if [[ ! -r "$file" ]]; then
    _tirith_output "tirith: warning: approval file missing or unreadable, failing closed"
    _tirith_v3_remove_capture_files "$file" >/dev/null 2>&1  # delete on all paths
    _tirith_ap_required="yes"
    _tirith_ap_fallback="block"
    _tirith_ap_timeout=0
    return 1
  fi

  local valid_keys=0
  while IFS='=' read -r key value; do
    case "$key" in
      TIRITH_REQUIRES_APPROVAL) _tirith_ap_required="$value"; valid_keys=$((valid_keys + 1)) ;;
      TIRITH_APPROVAL_TIMEOUT) _tirith_ap_timeout="$value" ;;
      TIRITH_APPROVAL_FALLBACK) _tirith_ap_fallback="$value" ;;
      TIRITH_APPROVAL_RULE) _tirith_ap_rule="$value" ;;
      TIRITH_APPROVAL_DESCRIPTION) _tirith_ap_desc="$value" ;;
    esac
  done < "$file"

  _tirith_v3_remove_capture_files "$file" >/dev/null 2>&1

  if [[ $valid_keys -eq 0 ]]; then
    _tirith_output "tirith: warning: approval file corrupt, failing closed"
    _tirith_ap_required="yes"
    _tirith_ap_fallback="block"
    return 1
  fi
  return 0
}


_tirith_parse_warn_ack() {
  local file="$1"
  _tirith_wa_findings=0
  _tirith_wa_max_severity=""

  if [[ ! -r "$file" ]]; then
    _tirith_v3_remove_capture_files "$file" >/dev/null 2>&1
    return 1
  fi

  while IFS='=' read -r key value; do
    case "$key" in
      TIRITH_WARN_ACK_FINDINGS) _tirith_wa_findings="$value" ;;
      TIRITH_WARN_ACK_MAX_SEVERITY) _tirith_wa_max_severity="$value" ;;
    esac
  done < "$file"

  _tirith_v3_remove_capture_files "$file" >/dev/null 2>&1
  return 0
}

# zsh runs the text after a word-start `#` unless `interactivecomments` is set,
# and it is unset by default: `echo hi #; cmd` prints `hi #` and runs `cmd`.
# Sets the caller's `comment_reading` to 0 then, so Tirith reads the line the
# way this shell runs it, and to 1 otherwise. Read at every check, because
# `setopt` can change the option mid-session. Callers pass it to the binary as
# `_TIRITH_INTERACTIVE_COMMENTS`, never as a flag: a pinned binary older than
# this hook ignores the variable and keeps its own reading, while it would
# reject an unknown flag (`paste`) or take it for the checked command (`check`).
_tirith_comment_reading() {
  comment_reading=1
  [[ -o interactivecomments ]] || comment_reading=0
}

# Save original accept-line widget if it exists
if (( $+widgets[accept-line] )); then
  zle -A accept-line _tirith_original_accept_line
fi

_tirith_accept_line() {
  builtin setopt localoptions noxtrace noallexport
  setopt localoptions clobber   # mktemp + redirect needs clobber
  local -h +x buf="$BUFFER"
  local -h +x comment_reading
  _tirith_comment_reading

  # Never create or deliver a second receipt while recovery of an older one is
  # unresolved. Reconciliation/discard runs in the original working directory.
  if [[ $_TIRITH_RECEIPT_PROTOCOL -eq 3 ]] \
     && ! _tirith_unresolved_receipt_cleanup; then
    _tirith_output "tirith: execution receipt remains unresolved; command not accepted"
    return
  fi

  # Empty input: pass through
  #
  # Protocol v3 calls the BUILTIN accept-line rather than a saved third-party
  # widget, here and after a receipt commit below. That is deliberate: a saved
  # widget runs with full control of $BUFFER, so on the commit path it executes
  # after the "command changed after receipt commit" check and could run
  # something the armed receipt does not cover, and on this empty-buffer path it
  # could synthesize a command that was never analyzed at all. The legacy
  # (protocol-off) path keeps delegating, because it has no receipt to bind.
  if [[ -z "$buf" ]]; then
    if [[ $_TIRITH_RECEIPT_PROTOCOL -eq 3 ]]; then
      zle .accept-line
    else
      zle _tirith_original_accept_line 2>/dev/null || zle .accept-line
    fi
    return
  fi

  # Protocol v3 returns only an already-armed receipt token on stdout. The
  # protocol-off path below retains the legacy approval temp-file workflow.
  local errfile=""
  local -h +x approval_path="" warn_ack_path="" receipt_token=""
  local -h +x check_stdout="" rc=1 output=""
  local -ha +x check_args=(--approval-check --non-interactive --interactive --shell posix)
  [[ $_TIRITH_RECEIPT_PROTOCOL -ne 3 ]] || check_args+=(--execution-receipt zsh)
  check_args+=(-- "$buf")
  if [[ $_TIRITH_RECEIPT_PROTOCOL -eq 3 ]]; then
    # The directory itself, not its name: $PWD names nothing, or another
    # directory, once this one was renamed, deleted or replaced (#303).
    local outfile="" receipt_cwd="."
    if ! _tirith_v3_new_capture_file errfile outfile; then
      [[ -n "$errfile" ]] && _tirith_v3_remove_capture_files "$errfile" >/dev/null 2>&1
      _tirith_output "tirith: secure execution-receipt capture unavailable; command blocked. tirith: recovery: open a separate terminal with zsh -f, inspect tirith doctor --quick, pinned helpers and writable TMPDIR, then restart and verify. Pre-binary hook failures cannot be repaired with TIRITH=0."
      BUFFER=""
      zle send-break
      return
    fi
    rc=0
    if [[ "$buf" == "_tirith_verification_probe "* ]]; then
      local -h +x verification_capture="$(_tirith_verification_state)"
      _TIRITH_VERIFICATION_CAPTURE=1 _TIRITH_HOOK=1 _TIRITH_RECEIPT_INSTANCE="$_TIRITH_RECEIPT_INSTANCE" \
        _TIRITH_RECEIPT_SHELL_PID="$_TIRITH_RECEIPT_SHELL_PID" \
        _TIRITH_RECEIPT_FAMILY="$_TIRITH_RECEIPT_FAMILY" \
        _TIRITH_INTERACTIVE_COMMENTS="$comment_reading" \
        command "$_TIRITH_BIN" check "${check_args[@]}" >"$outfile" 2>"$errfile" <<<"$verification_capture" || rc=$?
    else
      # `_TIRITH_RECEIPT_COMMIT` lets an allowed command without any message
      # consume its receipt inside this call. An older binary ignores it.
      _TIRITH_HOOK=1 _TIRITH_RECEIPT_COMMIT=1 _TIRITH_RECEIPT_INSTANCE="$_TIRITH_RECEIPT_INSTANCE" \
        _TIRITH_RECEIPT_SHELL_PID="$_TIRITH_RECEIPT_SHELL_PID" \
        _TIRITH_RECEIPT_FAMILY="$_TIRITH_RECEIPT_FAMILY" \
        _TIRITH_INTERACTIVE_COMMENTS="$comment_reading" \
        command "$_TIRITH_BIN" check "${check_args[@]}" >"$outfile" 2>"$errfile" || rc=$?
    fi
    if [[ ! -f "$errfile" || -L "$errfile" || ! -O "$errfile" ]] || ! output=$(<"$errfile"); then
      rc=125
    fi

    local -h +x receipt_prefix="TIRITH_EXECUTION_RECEIPT=" receipt_line="" candidate_token=""
    local first_line_status=1 counts_valid=0 committed=0
    builtin setopt casematch
    if [[ -f "$outfile" && ! -L "$outfile" && -O "$outfile" ]]; then
      if [[ $rc -eq 1 ]]; then
        _tirith_v3_counts_match "$outfile" 0 0 && [[ ! -s "$outfile" ]] && counts_valid=1
      else
        _tirith_v3_counts_match "$outfile" 1 90 && counts_valid=1
      fi
      if IFS= builtin read -r receipt_line <"$outfile"; then
        first_line_status=0
      fi
    fi
    if [[ "$receipt_line" == "${receipt_prefix}"* ]]; then
      candidate_token="${receipt_line#${receipt_prefix}}"
      if [[ ${#candidate_token} -eq 64 && "$candidate_token" != *[^0-9a-f]* ]]; then
        receipt_token="$candidate_token"
      fi
    elif [[ "$receipt_line" == "TIRITH_COMMITTED_RECEIPT="* ]]; then
      candidate_token="${receipt_line#*=}"
      [[ ${#candidate_token} -eq 64 && "$candidate_token" != *[^0-9a-f]* ]] && committed=1
    fi

    if ! _tirith_v3_remove_capture_files "$outfile" "$errfile" >/dev/null 2>&1; then
      if [[ -n "$receipt_token" ]]; then
        _tirith_receipt_discard_or_retain "$receipt_token" "$receipt_cwd" >/dev/null 2>&1 || :
      fi
      _tirith_output "tirith: execution-receipt capture cleanup failed; command blocked"
      zle redisplay
      return
    fi
    if [[ $rc -eq 0 && $counts_valid -eq 1 && $first_line_status -eq 0 && $committed -eq 1 ]]; then
      # Only the commit itself can have written something here.
      [[ -n "$output" ]] && _tirith_output "$output"
      if [[ "$BUFFER" != "$buf" ]]; then
        _tirith_output "tirith: command changed after receipt commit; command not executed with conservative unresolved line-acceptance evidence"
        zle redisplay
        return
      fi
      zle .accept-line
      return
    fi
    if [[ ( $rc -eq 0 || $rc -eq 2 ) && $counts_valid -eq 1 \
          && $first_line_status -eq 0 && -n "$receipt_token" \
          && "$receipt_line" == "${receipt_prefix}${receipt_token}" ]]; then
      if [[ "$BUFFER" != "$buf" ]]; then
        _tirith_receipt_discard_or_retain "$receipt_token" "$receipt_cwd" >/dev/null 2>&1
        _tirith_output "tirith: command changed before receipt commit; command not executed — press Enter for a fresh check"
        zle redisplay
        return
      fi
      if ! _tirith_receipt_call consume "$receipt_token" "$receipt_cwd" "$buf"; then
        if _tirith_receipt_call reconcile "$receipt_token" "$receipt_cwd"; then
          _tirith_output "tirith: receipt recovery completed but cannot authorize replay; command not executed — press Enter for a fresh check"
        else
          _tirith_receipt_discard_or_retain "$receipt_token" "$receipt_cwd" >/dev/null 2>&1
          _tirith_output "tirith: execution receipt could not be committed; command not executed — press Enter for a fresh check"
        fi
        zle redisplay
        return
      fi
      if [[ $rc -eq 2 ]]; then
        local -h +x v3_escaped_buf=$(_tirith_escape_preview "$buf")
        _tirith_output ""
        _tirith_output "command> $v3_escaped_buf"
        [[ -n "$output" ]] && _tirith_output "$output"
      fi
      if [[ "$BUFFER" != "$buf" ]]; then
        _tirith_output "tirith: command changed after receipt commit; command not executed with conservative unresolved line-acceptance evidence"
        zle redisplay
        return
      fi
      # Builtin accept-line, not _tirith_original_accept_line: a third-party
      # widget would run AFTER the buffer check directly above and could mutate
      # $BUFFER, executing a command the committed receipt does not describe.
      zle .accept-line
      return
    fi

    if [[ $rc -eq 1 && $counts_valid -eq 1 ]]; then
      local -h +x v3_blocked_buf=$(_tirith_escape_preview "$buf")
      _tirith_output ""
      _tirith_output "command> $v3_blocked_buf"
      [[ -n "$output" ]] && _tirith_output "$output"
      BUFFER=""
      zle send-break
      return
    fi

    # Any other status/stdout pairing is a malformed v3 frame. If its first
    # line contains a syntactically valid token, retire it before blocking.
    if [[ -n "$receipt_token" ]]; then
      _tirith_receipt_discard_or_retain "$receipt_token" "$receipt_cwd" >/dev/null 2>&1 || :
    fi
    local -h +x v3_malformed_buf=$(_tirith_escape_preview "$buf")
    _tirith_output ""
    _tirith_output "command> $v3_malformed_buf"
    [[ -n "$output" ]] && _tirith_output "$output"
    if [[ -x "$_TIRITH_BIN" ]]; then
      _tirith_output "tirith: invalid execution-receipt response; command blocked"
    else
      _tirith_output "tirith: Tirith was updated or removed while this terminal was open; command blocked. Open a new terminal."
    fi
    BUFFER=""
    zle send-break
    return
  fi

  # Legacy protocol-off behavior: stdout is the approval metadata path(s), and
  # the shell retains ownership of the historical prompt/fallback workflow.
  if ! _tirith_v3_new_capture_file errfile; then
    _tirith_output "tirith: secure preflight capture unavailable; command blocked. tirith: recovery: open a separate terminal with zsh -f, inspect tirith doctor --quick, pinned helpers and writable TMPDIR, then restart and verify. Pre-binary hook failures cannot be repaired with TIRITH=0."
    BUFFER=""
    zle send-break
    return
  fi
  rc=0
  check_stdout=$(_TIRITH_HOOK=1 _TIRITH_INTERACTIVE_COMMENTS="$comment_reading" \
    command "$_TIRITH_BIN" check "${check_args[@]}" 2>"$errfile") || rc=$?
  local read_failed=0
  [[ -f "$errfile" && ! -L "$errfile" && -O "$errfile" ]] && output=$(<"$errfile") || read_failed=1
  if ! _tirith_v3_remove_capture_files "$errfile" >/dev/null 2>&1 || (( read_failed )); then
    _tirith_output "tirith: secure preflight capture cleanup failed; command blocked"
    BUFFER=""
    zle send-break
    return
  fi

  approval_path="$check_stdout"
  if [[ $rc -eq 3 ]]; then
    local _lines=("${(f)approval_path}")
    approval_path="${_lines[1]}"
    warn_ack_path="${_lines[2]}"
  fi

  if [[ $rc -eq 0 ]]; then
    :  # Allow: no output
  elif [[ $rc -eq 2 || $rc -eq 3 ]]; then
    local -h +x escaped_buf=$(_tirith_escape_preview "$buf")
    _tirith_output ""
    _tirith_output "command> $escaped_buf"
    [[ -n "$output" ]] && _tirith_output "$output"
  elif [[ $rc -eq 1 ]]; then
    local -h +x escaped_buf=$(_tirith_escape_preview "$buf")
    _tirith_output ""
    _tirith_output "command> $escaped_buf"
    [[ -n "$output" ]] && _tirith_output "$output"
  else
    # Unexpected rc: warn + execute (fail-open to avoid terminal breakage)
    _tirith_output ""
    [[ -n "$output" ]] && _tirith_output "$output"
    if [[ -x "$_TIRITH_BIN" ]]; then
      _tirith_output "tirith: unexpected exit code $rc — running unprotected"
    else
      _tirith_output "tirith: Tirith was updated or removed while this terminal was open — running unprotected. Open a new terminal."
    fi
    [[ -n "$approval_path" ]] && _tirith_v3_remove_capture_files "$approval_path" >/dev/null 2>&1
    [[ -n "$warn_ack_path" ]] && _tirith_v3_remove_capture_files "$warn_ack_path" >/dev/null 2>&1
    zle _tirith_original_accept_line 2>/dev/null || zle .accept-line
    return
  fi

  # Approval workflow: runs for ALL exit codes (0, 1, 2, 3).
  # For rc=1 (block), approval gives user a chance to override.
  if [[ -n "$approval_path" ]]; then
    _tirith_parse_approval "$approval_path"
    if [[ "$_tirith_ap_required" == "yes" ]]; then
      _tirith_output "tirith: approval required for $_tirith_ap_rule"
      [[ -n "$_tirith_ap_desc" ]] && _tirith_output "  $_tirith_ap_desc"
      local response=""
      if [[ "$_tirith_ap_timeout" -gt 0 ]]; then
        read -t "$_tirith_ap_timeout" "response?Approve? (${_tirith_ap_timeout}s timeout) [y/N] " </dev/tty 2>/dev/null
      else
        read "response?Approve? [y/N] " </dev/tty 2>/dev/null
      fi
      if [[ "$response" == [yY]* ]]; then
        :  # Approved: fall through to execute
      else
        case "$_tirith_ap_fallback" in
          allow)
            _tirith_output "tirith: approval not granted — fallback: allow"
            ;;
          warn)
            _tirith_output "tirith: approval not granted — fallback: warn"
            ;;
          *)
            _tirith_output "tirith: approval not granted — fallback: block"
            [[ -n "$warn_ack_path" ]] && _tirith_v3_remove_capture_files "$warn_ack_path" >/dev/null 2>&1
            BUFFER=""
            zle send-break
            return
            ;;
        esac
      fi
    elif [[ $rc -eq 1 ]]; then
      # Approval not required but command was blocked: honor block
      [[ -n "$warn_ack_path" ]] && _tirith_v3_remove_capture_files "$warn_ack_path" >/dev/null 2>&1
      BUFFER=""
      zle send-break
      return
    fi
  elif [[ $rc -eq 1 ]]; then
    # No approval file: honor block
    BUFFER=""
    zle send-break
    return
  fi

  # Warn-ack workflow (exit code 3): strict_warn requires explicit acknowledgement
  if [[ $rc -eq 3 && -n "$warn_ack_path" ]]; then
    _tirith_parse_warn_ack "$warn_ack_path"
    local response=""
    read "response?tirith: proceed with ${_tirith_wa_findings} warning(s)? [y/N] " </dev/tty 2>/dev/null
    if [[ "$response" == [yY]* ]]; then
      :  # Acknowledged: fall through to execute
    else
      _tirith_output "tirith: warnings not acknowledged — command blocked"
      BUFFER=""
      zle send-break
      return
    fi
  elif [[ -n "$warn_ack_path" ]]; then
    # Clean up warn-ack file if present but not rc=3 (shouldn't happen, but be safe)
    _tirith_v3_remove_capture_files "$warn_ack_path" >/dev/null 2>&1
  fi

  # Execute (rc=0, rc=2, rc=3 acknowledged, or approval granted)
  zle _tirith_original_accept_line 2>/dev/null || zle .accept-line
}

zle -N accept-line _tirith_accept_line

# Bracketed paste interception
if (( $+widgets[bracketed-paste] )); then
  zle -A bracketed-paste _tirith_original_bracketed_paste
fi

_tirith_bracketed_paste() {
  builtin setopt localoptions noxtrace noallexport
  setopt localoptions clobber   # mktemp + redirect needs clobber
  # Read the pasted content into CUTBUFFER via the original widget
  local -h +x old_buffer="$BUFFER"
  local old_cursor="$CURSOR"
  zle _tirith_original_bracketed_paste 2>/dev/null || zle .bracketed-paste

  # The new content is what was added to BUFFER
  local -h +x new_buffer="$BUFFER"
  local -h +x pasted="${new_buffer:$old_cursor:$((${#new_buffer} - ${#old_buffer}))}"

  if [[ -n "$pasted" ]]; then
    # Pipe pasted content to tirith paste, use temp file to prevent tty leakage
    local -h +x tmpfile="" output="" rc=1
    if ! _tirith_v3_new_capture_file tmpfile; then
      BUFFER="$old_buffer"
      CURSOR=$old_cursor
      _tirith_output "tirith: secure paste capture unavailable; paste blocked for safety. tirith: recovery: open a separate terminal with zsh -f, inspect tirith doctor --quick, pinned helpers and writable TMPDIR, then restart and verify. Pre-binary hook failures cannot be repaired with TIRITH=0."
      zle send-break
      return
    fi
    local -h +x comment_reading
    _tirith_comment_reading
    builtin printf '%s' "$pasted" \
      | _TIRITH_HOOK=1 _TIRITH_INTERACTIVE_COMMENTS="$comment_reading" \
        command "$_TIRITH_BIN" paste --shell posix --interactive >"$tmpfile" 2>&1
    rc=$?
    output=$(<"$tmpfile")
    if ! _tirith_v3_remove_capture_files "$tmpfile" >/dev/null 2>&1; then
      BUFFER="$old_buffer"
      CURSOR=$old_cursor
      _tirith_output "tirith: secure paste capture cleanup failed; paste blocked for safety"
      zle send-break
      return
    fi

    if [[ $rc -eq 0 ]]; then
      # Allow: fall through to keep paste
      :
    elif [[ $rc -eq 2 ]]; then
      [[ -n "$output" ]] && { _tirith_output ""; _tirith_output "$output"; }
    else
      # Block or unexpected: revert paste
      BUFFER="$old_buffer"
      CURSOR=$old_cursor
      local -h +x escaped_paste=$(_tirith_escape_preview "$pasted")
      _tirith_output ""
      _tirith_output "paste> $escaped_paste"
      [[ -n "$output" ]] && _tirith_output "$output"
      [[ $rc -ne 1 ]] && _tirith_output "tirith: unexpected exit code $rc — paste blocked for safety"
      zle send-break
      return
    fi
  fi
}

zle -N bracketed-paste _tirith_bracketed_paste

# Exit summary: show session warnings on shell exit
_tirith_exit_summary() {
  _tirith_unresolved_receipt_cleanup >/dev/null 2>&1 || true
  [[ -n "${TIRITH_SESSION_ID:-}" ]] || return
  local _sd="${XDG_STATE_HOME:-$HOME/.local/state}/tirith"
  [[ -f "$_sd/sessions/$TIRITH_SESSION_ID.json" ]] || return
  command "$_TIRITH_BIN" warnings --summary
}
_TIRITH_RECEIPT_HOOKS_READY=0
if autoload -Uz add-zsh-hook 2>/dev/null \
   && add-zsh-hook zshexit _tirith_exit_summary; then
  _TIRITH_RECEIPT_HOOKS_READY=1
else
  # Never enable receipts unless unresolved-state exit cleanup is confirmed.
  if (( $+functions[add-zsh-hook] )); then
    add-zsh-hook -d zshexit _tirith_exit_summary 2>/dev/null || true
  fi
  _TIRITH_RECEIPT_PROTOCOL=0
fi

# TIRITH_STATUS: a small public contract a user can reference in their PS1 to
# surface tirith's live protection level in their prompt (see
# docs/prompt-status.md). tirith prints NOTHING per-prompt — it only sets the
# variable; wiring it into a prompt is opt-in. The zsh hook overrides the
# accept-line widget, which can abort a blocked command. Without strict
# receipts the hook reports `degraded` at startup. Interactive-only,
# so a non-interactive `source` (a script, `zsh -c`) sets no status var —
# conformance invariant (g).
#
# Deliberately NOT exported: the prompt runs in THIS interactive shell, which
# reads a plain shell variable fine, and a non-interactive child process has no
# tirith protection — so it must not inherit a status that would misrepresent
# it. (A `typeset -g` is unnecessary here: the hook is sourced at top level, so
# a bare assignment already creates the shell-global parameter.)
if [[ -o interactive ]]; then
  if [[ $_TIRITH_RECEIPT_PROTOCOL -eq 3 ]]; then
    TIRITH_STATUS="blocks"
  else
    TIRITH_STATUS="degraded"
    _tirith_output "tirith: execution receipts unavailable; shell protection is running in legacy mode"
    if [[ -n "$_TIRITH_RECEIPT_REGISTER_ERROR" ]]; then
      _tirith_output "$_TIRITH_RECEIPT_REGISTER_ERROR"
      if builtin test "$_TIRITH_RECEIPT_REGISTER_ERROR" = "tirith: failed to register shell receipt hook: shell hook process already has a protocol-v3 registration"; then
        _tirith_output "  Open a new terminal or start a child shell; re-sourcing cannot restore receipts."
      else
        _tirith_output "  Fix the reported cause before retrying registration in a new shell."
      fi
    fi
  fi
fi
unset _TIRITH_RECEIPT_REGISTER_ERROR

# Sample loaded definitions and native bindings in memory for explicit probes.
# Include the sampler/helper bodies so redefinition invalidates the challenge.
_tirith_verification_state() {
  local name
  builtin print -r -- tirith-loaded-shell-v1
  for name in ${(ok)functions}; do
    [[ "$name" == _tirith_* ]] && builtin functions "$name"
  done
  builtin typeset -p precmd_functions preexec_functions zshexit_functions 2>/dev/null
  builtin zle -l -L accept-line bracketed-paste 2>/dev/null
  builtin bindkey -M emacs '^M'
  builtin bindkey -M viins '^M'
  builtin bindkey -M vicmd '^M'
  builtin print -r -- "protocol=${_TIRITH_RECEIPT_PROTOCOL:-0} protection=${TIRITH_STATUS:-unknown} bypass=${TIRITH:-1}"
}

_tirith_verification_probe() {
  builtin setopt localoptions noxtrace noallexport
  local -h +x action id="" state
  if [[ "$#" -eq 1 && "$1" == start ]]; then
    action=start
  elif [[ "$#" -eq 2 && ( "$2" == allowed || "$2" == blocked || "$2" == status ) ]]; then
    id="$1"
    action="$2"
  else
    builtin print -ru2 -- 'tirith: use _tirith_verification_probe start, then its exact challenge commands'
    return 2
  fi
  if [[ "${_TIRITH_RECEIPT_PROTOCOL:-0}" != 3 ]]; then
    builtin print -ru2 -- 'tirith: authenticated shell verification requires the current protocol-v3 hook'
    return 1
  fi
  state="$(_tirith_verification_state)" || return 1
  local -a id_args=()
  [[ -n "$id" ]] && id_args=(--id "$id")
  _TIRITH_RECEIPT_INSTANCE="$_TIRITH_RECEIPT_INSTANCE" \
    _TIRITH_RECEIPT_SHELL_PID="$_TIRITH_RECEIPT_SHELL_PID" \
    _TIRITH_RECEIPT_FAMILY="$_TIRITH_RECEIPT_FAMILY" \
    command "$_TIRITH_BIN" __shell-verification "$action" --channel zsh "${id_args[@]}" <<<"$state"
}

# Record the shell-start environment baseline once per interactive shell.
_tirith_env_snapshot_once

# Report loaded code only after this fresh initialization reaches installation.
if [[ -o interactive ]]; then
  export TIRITH_INTEGRATION_VERSION="${_TIRITH_INIT_VERSION:-unknown}" TIRITH_INTEGRATION_SHELL=zsh
fi

# ── tirith output wrap (M7 ch1) ─────────────────────────────────────────────
# Opt-in output-direction wrapper. Commented out by default in this embedded
# hook copy; `tirith output wrap on` writes an active copy of the function
# into the user's shell-profile separately. This block is kept here as the
# canonical source so a user reading the hook understands the surface area.
#
# Scope honesty: this wraps INDIVIDUAL commands invoked via `tirith-out
# <cmd>`. It does NOT intercept output from anything run outside the wrapper.
#
# tirith-output-guard-wrap() {
#   if [[ "$#" -eq 0 ]]; then
#     printf 'tirith-output-guard-wrap: usage: tirith-out <cmd> [args...]\n' >&2
#     return 2
#   fi
#   "$@" 2>&1 | command tirith view --max-bytes 16777216 -
# }
# alias tirith-out='tirith-output-guard-wrap'

} always {
  if [[ "${_TIRITH_INIT_ALLEXPORT:-off}" == on ]]; then
    builtin unset _TIRITH_INIT_ALLEXPORT
    builtin setopt allexport
  else
    builtin unset _TIRITH_INIT_ALLEXPORT
    builtin unsetopt allexport
  fi
}
