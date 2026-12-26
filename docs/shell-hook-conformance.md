# Shell-Hook Conformance Contract

Tirith installs interactive shell hooks for bash, zsh, fish, PowerShell, and
nushell. On the modes that can intercept a command, the hook checks it before
the interactive shell accepts it. Non-interactive shells, direct `exec` calls,
and processes that did not load a hook are outside this contract. Within the
documented interactive surface, the hook must be correct about one thing above
all else: **delivering the command you typed — exactly the command, exactly
once, and only when it is allowed.**

A hook that gets delivery wrong is both a correctness bug and a safety bug:

- A **swallowed** command silently disappears — you press Enter and nothing
  happens (issue #111).
- A **duplicated** command runs twice — destructive operations run twice.
- A command that runs **despite a block** defeats the entire tool.
- A hook that loses its blocking ability and **does not say so** leaves you
  unprotected while you believe you are protected.

This document defines the **conformance contract**: the invariants every
tirith shell hook must satisfy. The Rust-native PTY harness in
`crates/tirith/tests/shell_conformance.rs` (driver:
`crates/tirith/tests/pty_support/mod.rs`) covers the modes listed below.
[PowerShell has separate console checks](#powershell-activation-and-editing).

## The contract

Every documented interactive hook mode must satisfy the applicable invariants
below; warn-only modes do not claim invariant (d), and shells without command
interception do not claim command-delivery coverage:

| # | Invariant | What it means |
|---|-----------|---------------|
| a | **Executes exactly once** | An *allowed* command runs once — never zero times, never twice. |
| b | **Not swallowed** | An *allowed* command is delivered to the shell; its output reaches the terminal. Pressing Enter always does something. |
| c | **No history duplication** | An executed command appears in shell history exactly once. |
| d | **A blocked command does not execute** | When the hook (in a blocking mode) blocks a command, the command's side effects never happen. |
| e | **A warned command executes once** | An advisory warning still delivers the command exactly once. Any required approval or warning acknowledgement must first succeed. |
| f | **Degradation is visible, not silent** | If the hook cannot deliver on its protection guarantee, it must say so — and (where applicable) persist a safe-mode flag — never quietly drop to a weaker mode. |
| g | **Non-interactive shells claim no protection or execution evidence** | A non-interactive shell (a script, `bash -c`, `BASH_ENV`, `fish -c`) must not arm or consume a receipt, install active command interception, or expose a protected `TIRITH_STATUS`. An explicitly sourced file may define inert helpers and session variables, but a process with no active interception must never appear protected or write execution evidence. |

### Execution evidence contract

Preflight delivery and durable execution evidence are separate claims. Bash,
zsh, and fish resolve and pin an absolute Tirith executable when the interactive
hook loads, then negotiate protocol v3. Registration creates one process-scoped
capability bound to the live parent PID and start identity, effective user,
shell family, session, and Tirith executable identity. The bearer is returned
only to that shell; its persistent record stores a hash, not the bearer. Nested
shells register independently and receive a fresh session ID when their hook
first loads. Re-sourcing an already loaded hook preserves its session ID;
ordinary commands launched by that shell inherit it. A terminal multiplexer or
nested shell cannot accidentally share a parent's strict execution ledger.
Tirith owns approval and warning-acknowledgement interaction before it returns
an armed receipt; hook code cannot assert either outcome after the decision.

Each receipt is one-shot and follows
`Prepared → Armed → Consuming → Committed | Conflict | Discarded`. The strict
ledger lock and generation check precede Consuming publication; a failed
pre-promotion acquisition remains discardable. Explicit reconciliation of a
Consuming receipt either recovers its exact durable commit or abandons a proven
missing transition. **Failed consumption stops delivery in blocking modes**,
even when reconciliation recovers a committed receipt. Recovery records
evidence, not permission. A new submission requires a fresh check. Warn-only
Bash preexec has no delivery gate.

Tirith refuses replay, command drift, expiry, a different shell family,
session or process, an executable replacement, or a durable identity mismatch.
Zsh and fish consume the receipt at the line-acceptance boundary before native
handoff; notification-only preexec events are never authorization gates.

For an allowed command, zsh and fish ask the check to consume its own receipt,
so that Tirith starts once instead of twice. The check does this only when it
wrote no message and nobody had to approve or acknowledge anything. It makes the
same fresh decision, with the current threat database and cloud contexts, and the
same durable transitions as a separate consumption, then answers `TIRITH_COMMITTED_RECEIPT=` instead of `TIRITH_EXECUTION_RECEIPT=`.
The hook runs the command only for that exact answer with exit code 0, after it
removed its capture files, and only if the line is still the checked one. In
every other case, including a failed consumption, the check returns the armed
receipt and the hook consumes it in a second start. Ctrl-C and a closing
terminal take effect only after the durable writes, so they leave no unfinished
receipt. A check that is killed outright gives no answer, and the hook runs
nothing. An older hook does not ask,
and an older binary ignores the request.

Bash delivers the command from `PROMPT_COMMAND`, after the check has ended. It
therefore asks for one start only while Tirith's entry comes first there. When
another entry runs before it, that entry could change the directory or the
policy, so the hook makes the decision again at delivery. Load Tirith last in the
startup file to keep its entry first.

An acceptance-boundary or Bash line-start
observation is still recorded as conservative
`ShellBoundaryUnresolved` evidence: it improves provenance but does not claim
that every component of a compound line executed. PowerShell deliberately has
PSReadLine preflight interception without strict receipts because mutable
history is not accepted as execution proof.

When zsh or fish cannot negotiate protocol v3 (an older pinned binary, missing
helper executables, or a rejected registration), the hook says so at load,
sets `TIRITH_STATUS` to `degraded`, and runs its legacy check flow. Legacy
checks still stop a blocked command, but the hook, not Tirith, runs the
approval and acknowledgement prompts. A checker exit code other than 0 to 3
is reported as `unexpected exit code ... running unprotected`, and the command
runs. PowerShell has its own exit and failure handling, described below.
Under protocol v3 a malformed response blocks the command instead, and bash
enter mode degrades to preexec.

Invariant (f) is the safety floor. A hook is allowed to *fail* — terminals are
varied and hostile environments exist — but it is never allowed to fail
*silently*. If blocking protection is lost, the user has to be told so they can
make an informed decision (restart the shell, switch modes, or accept
warn-only).

### PowerShell activation and editing

[Managed setup](user-journeys.md#protect-a-powershell-console) saves the
bundled hook in one console profile. Startup checks that the stable selection
(such as Scoop's `current`) resolves to the approved physical executable,
not merely another copy with identical bytes. It checks the SHA-256 of the
executable and the decoded hook. Only then does it load those same UTF-8
hook bytes with the physical executable as checker. If any check fails,
the block refuses activation without a `PATH` fallback. It neither starts
an `init` child nor evaluates process output. These checks do not monitor
a running shell or protect a profile that someone else can rewrite.

Direct `init --shell pwsh` or `init --shell powershell` is a separate manual
interface. It prints one script that supplies the absolute checker path via
`-TirithExecutable` and uses the embedded hook or an installed script whose
bytes match it at generation time. A legacy bare dot-source of the current
hook supplies no checker: a fresh interactive load stays `off` and installs
neither key handler. Re-sourcing an already loaded hook does not switch
checkers.

The managed block of 0.5.0 and 0.5.1 instead invoked `init` without authenticating
a replacement. [Review and repair that block](user-journeys.md#refresh-a-managed-powershell-profile)
before loading it against a changed installation, including after an
[undo](user-journeys.md#undo-a-powershell-profile-change).

An interactive terminal and a loaded PSReadLine module are required. The
handlers cover **Enter** and **Ctrl+V**, not every way a host can submit or
paste text. These are preflight checks, not execution evidence:

- A blocked command or rejected approval clears the line without executing
  it. After a diagnostic redraw the handler must not accept text that changed
  during the prompt. Unavailable checks, invalid approval metadata or failed
  prompts do not grant permission. An unexpected Enter exit with no metadata
  retains the legacy exception: it reports `degraded`, warns and runs
  unprotected. Exit 4 is a refusal, not that exception.
- An allowed or advisory paste inserts the raw text at the cursor or replaces
  the selection; it does not submit the line. A blocked paste, a clipboard or
  checker failure, or an unexpected exit must leave the buffer, cursor and
  selection intact. A redraw must leave the prompt and insertion point usable
  even when a diagnostic scrolls the old input off screen.

For issue #294, `scripts/certify-powershell-console.py` targets PowerShell 7
ConsoleHost in a narrow native Windows ConPTY. It shares editor cases with
`scripts/certify-powershell-hook.py` on Unix. They compare PSReadLine's
buffer, cursor and selection with the visible terminal rows and cursor for
wrapped and multiline edits, wide and combining characters, paste, refusal,
cancellation and subsequent edits. File effects distinguish a delivered line
from an echo. The clipboard input is private fixture text, not the desktop
clipboard. Before either Windows editor runs, measure ASCII, wide and
combining text at the native cursor. Both hosts must agree. Use that one
measurement for the entire session, including wrapped repaints. Never
select a different width to make a particular edit pass. A Unix pass, a
noninteractive script test or a profile setup test does **not** qualify
Windows editing. A native result applies only to its measured host,
versions and cases, not other hosts or PowerShell 5.1.

For the three unanswered approval cases, the disposable Windows fixture
pauses after the shipped hook writes the prompt and before its stopwatch
starts. The observer releases it only after seeing the complete pending
prompt. Require a full second without early output after release and a
separate one-second stopwatch observation at the unanswered timeout branch.
The synchronization wait counts toward neither interval. A short, missing
or mismatched observation fails the check. This tests approval and
acknowledgement behavior, not uninstrumented terminal latency.

## How the harness checks the contract

The harness drives a **disposable** shell through a real pseudo-terminal:

1. Spawn the shell through a PTY with a fully isolated environment
   (`HOME`, `XDG_STATE_HOME`, `XDG_DATA_HOME`, `XDG_CONFIG_HOME` all point at
   fresh temp dirs — a test never touches the developer's real tirith state).
2. Source the hook under `crates/tirith/assets/shell/lib/`, the single hook
   source the binary embeds and every package installs (the top-level `shell`
   path is a symlink to it, checked by the
   `repo_shell_path_is_the_embedded_hook_directory` test).
3. Send bytes — commands followed by a carriage return, the byte a real
   terminal delivers when you press Enter.
4. Read terminal output and assert the invariants.

The test **driver is Rust** — there is no dependency on the external `expect`
Tcl tool, which is flaky on macOS and silently sensitive to the bash version on
`PATH`.

### Ground truth: filesystem side effects, not terminal echo

Terminal output is noisy — it contains the keystroke echo, autosuggestions,
escape sequences, and the command's own output. To assert "executed exactly
once" the harness has the command append a line to a **marker file** and then
counts the lines. The filesystem side effect is unambiguous in a way terminal
text is not.

### Answering terminal-capability queries

Fish 4.x probes the terminal at startup (primary device attributes, cursor
position, the OSC 11 background-colour query, the kitty keyboard-protocol
query, XTGETTCAP). A real terminal emulator answers these; a bare PTY does
not, and fish blocks in startup forever. The harness installs a minimal,
honest auto-responder so the shell proceeds. It is harmless for bash, so it is
always on.

## Test tiers and graceful skipping

`cargo test --workspace` must stay green on any machine, including one with no
modern bash, no fish, no tmux and no SSH. The harness therefore **skips
cleanly** — never fails — when a prerequisite is missing:

- macOS ships an ancient `/bin/bash` 3.2. The harness locates a modern bash
  (>= 5, typically `/opt/homebrew/bin/bash` from Homebrew) and **skips** the
  bash tests entirely if none is found. To run them, put a modern bash first
  on `PATH`: `PATH=/opt/homebrew/bin:$PATH cargo test`.
- Fish tests **skip** when fish is not installed.
- zsh tests **skip** when zsh is not installed.
- PowerShell and nushell remain `#[ignore]`d in this Rust harness. Its
  results do not include the separate PowerShell console checks.

## Current coverage

Development test success is distinct from installed candidate certification.
`scripts/certify-shell-package.py` takes a release tar/zip, its extracted binary,
and the compiled `shell_conformance` harness. It verifies that the binary bytes
match the package, initializes only that binary's embedded hook bundle in a
disposable home, and runs the available native Bash/Zsh/Fish PTY suites. It fails
if initialization selects external hooks, any requested shell is unavailable,
a required test skips, or an assertion fails. Package, binary, harness, hook and
shell identities, OS details, test names and logs are recorded in the JSON report.

```sh
python3 scripts/certify-shell-package.py \
  --package /absolute/path/tirith-candidate.tar.gz \
  --binary /absolute/path/extracted/tirith \
  --harness /absolute/path/target/debug/deps/shell_conformance-HASH \
  --report /absolute/path/shell-certification.json
```

The harness accepts paired `TIRITH_CERTIFY_BINARY` and
`TIRITH_CERTIFY_HOOK_DIR` overrides for a prepared candidate; explicit invalid or
partial overrides fail. `TIRITH_CERTIFY_SHELLS` lists mandatory shell families,
with exact executable paths pinned by `TIRITH_CERTIFY_BASH`,
`TIRITH_CERTIFY_ZSH` and `TIRITH_CERTIFY_FISH`. These variables affect test code
only. Ordinary development runs retain optional prerequisites.

The resulting supported state applies only to the measured package and covered
interactive modes. Native Windows PowerShell, Unix PowerShell, Nushell and actual
agent-host invocation remain explicitly unavailable in this runner. Their
configuration files and mocked hook events cannot extend its certification.
The block fixtures use local inert pipelines plus allowed-once controls so
network failure cannot masquerade as successful interception.

| Shell / mode | Invariants covered | Status |
|--------------|--------------------|--------|
| bash — preexec (DEBUG-trap, warn-only) | a, b, c, e, g | Passing |
| bash — preexec with `TIRITH_BASH_PREEXEC_ENFORCE=1` | a, b, d, phase/receipt cardinality | Passing on Bash 3.2 harness + current-Bash PTY |
| bash: enter (guarded readline macro on Enter) | a, b, d, f | Passing |
| bash — #111 capability gate | a, b, d | Passing |
| fish | a, b, c, d, e, g | Passing |
| zsh — ZLE accept-line (protocol v3) | a, b, d, e | Passing |
| PowerShell | — | Follow-up |
| nushell | — | Follow-up |
| bash / zsh / fish protocol-v3 capability and receipt state | replay, identity, process-scoped one-time registration, terminal conflict, CLI-owned approval/ack | Unit and CLI integration passing; PTY delivery remains as above |

### Issue #111 — bash enter-mode delivery, and the capability gate

Bash *enter* mode used to rebind Enter directly to a shell function with
`bind -x`. A bare `bind -x` on `\C-m` runs the bound function but **does not
then accept the line**, so bash never returned to its command loop,
`PROMPT_COMMAND` never fired, and the pending command (captured into
`_TIRITH_PENDING_EVAL`) was never delivered. The command was silently eaten.
That is issue #111.

Since 0.4.1 (issue #224), enter mode binds `\C-m` and `\C-j` to a readline
MACRO that runs the checker (still a `bind -x` function) and then a GUARDED
accept-line. The accept sub-sequence is a no-op until `_tirith_enter` arms it,
and `_tirith_prompt_hook` re-disarms it at every prompt, so a line is accepted
only once the checker has decided to deliver it, and injected accept bytes on
their own can never accept a line. `operate-and-get-next` (`\C-o`), an
accept-line equivalent that skips the checker, is unbound while enter mode owns
delivery, and the prior per-keymap binding is restored on degrade. This
delivers and blocks on the stock GNU bash 5.2 and 5.3 builds it was verified
against.

Line acceptance remains a *capability* of the specific bash/readline build, not
a function of the bash version number, so tirith still does not decide
enter-vs-preexec by a version gate. The gate is **capability-based**:

- `tirith setup` and `tirith doctor` (and the explicit
  `tirith doctor --simulate-enter`) run a disposable-PTY **self-test**
  (`crates/tirith/src/cli/bash_capability.rs`). It spawns a throwaway bash,
  sources the real hook in enter mode, and verifies that an allowed command is
  delivered exactly once **and** that a command tirith would block is actually
  stopped.
- The self-test writes a small `key=value` **cache file**
  (`<state-dir>/bash-enter-capability`) recording the verdict. Freshness is
  keyed on the bash identity (`$BASH_VERSION` and the bash binary path)
  because line acceptance is a property of that specific bash/readline build,
  not of the tirith release. The cache `schema` number is
  the cross-tirith-version invalidator (any change to the probe semantics or
  cache format bumps it); the recorded `tirith_version` is diagnostic only.
- `tirith init --shell bash` must stay fast because Bash evaluates it on
  interactive startup, and the self-test is far too heavy to run there.
  The bash hook itself reads the cache file at startup (a single
  small-file read, which *is* init-safe): it selects enter mode only when the
  cache proves enter delivery works for the running bash, and otherwise falls
  back to the safe default, preexec. Two conditions select preexec before the
  cache is consulted: a persisted safe-mode flag from an earlier enter-mode
  failure, and an SSH session (`SSH_CONNECTION`, `SSH_TTY` or `SSH_CLIENT`
  set). An explicit `TIRITH_BASH_MODE` overrides all of these. Preexec is
  warn-only unless `TIRITH_BASH_PREEXEC_ENFORCE=1` is set.

The harness starts every test from an empty capability cache, so the
capability-correct behaviour there is the fallback to preexec. Its bare PTY is
no longer a broken-delivery environment: since the macro-dispatch fix the Enter
macro delivers there too. The regression tests still assert the
**capability-gated system contract** rather than a literal enter-mode contract,
because a literal "blocked command did not run" assertion passes *vacuously*
wherever a command is swallowed: a swallowed allowed command and a swallowed
blocked command are indistinguishable:

- `bash_enter_allowed_command_executes_exactly_once` — with no proven enter
  capability, the hook falls back to preexec and delivers an allowed command
  exactly once (0 = the #111 swallow; 2 = double-delivery).
- `bash_enter_blocked_command_does_not_execute` — with
  `TIRITH_BASH_PREEXEC_ENFORCE=1` the preexec fallback *blocks*. The test first
  runs an allowed command and asserts it executed (the **anti-vacuous guard**:
  commands are being delivered, not eaten), then asserts the blocked
  `curl … | bash` left no marker.
- `bash_capability_cache_steers_default_mode` — a seeded `works` verdict makes
  the hook choose enter; `broken` / stale verdicts make it choose preexec.
- `bash_enter_degradation_is_visible_not_silent` — `TIRITH_BASH_MODE=enter` is
  an explicit override that forces enter even when the gate would pick preexec;
  a forced-but-broken enter mode must still degrade *visibly* and persist the
  safe-mode flag (invariant f).
- `bash_enter_mode_delivers_and_blocks`: forces enter mode with no cached
  verdict and no preexec enforcement, then asserts an allowed command is
  delivered exactly once and a blocked one leaves no marker. This is the
  literal enter-mode contract, now that the macro makes it non-vacuous.
- `bash_enter_mode_protects_vi_keymaps_after_runtime_switch`: a `set -o vi`
  after the hook loaded must not expose an unguarded Enter; `vi-insert` and
  `vi-command` carry the same macro as `emacs-standard`.
- `bash_enter_degradation_restores_custom_ctrl_o_bindings`: a user's own
  `\C-o` binding is captured per keymap while enter mode unbinds it, and
  restored exactly on degrade.

The capability-cache reader's robustness against hostile bash history
configuration (`HISTCONTROL`, `HISTIGNORE`, `set +o history`, a pre-set `IFS`,
an already-enabled `extdebug`) is covered by the `capability_*` tests in
`crates/tirith/tests/bash_preexec_enforce.rs`.

### Issue #176 — preexec functions and prompt phases

Preexec enforcement keeps `extdebug` off for allowed lines and enables it
lazily only after a complete typed-line block decision. Exact prompt-boundary
guards execute an existing scalar as data inside a dedicated function frame,
and bracket Bash 5.1+ arrays, preserving their order and the previous command
status. Incomplete scalar syntax and heredocs are refused rather than spliced
into guard syntax; `return` cannot skip the end guard, and prompt mutation is
published as a downgrade before the next input boundary. Older Bash preserves
arrays unchanged and leaves interception off because it cannot execute both
guards. A sourced
hook truthfully reports protection `off` until the first prompt captures a
caller-owned DEBUG trap at top level; that prompt publishes `warn-only` (or
`blocks` for requested enforcement) before accepting more input. The
conformance test covers both sides of that transition, exact per-prompt trap
ownership records, noisy existing traps, and exact chaining. Startup first
purges security-critical imported Bash functions using POSIX special-builtin
precedence, so exported `unset`, `builtin`, `command`, `declare`, `type`, or
`shopt` functions cannot suppress initialization or fake a blocking state.
The DEBUG trampoline uses
structural call depth, not a function-name allowlist: prompt/startup execution
is excluded by phase, while nested fires reuse the top-level decision and do
not create receipts. Focused tests cover benign and blocked function lines,
prompt functions, pipelines, user-owned `extdebug`, readonly prompt state,
one-receipt-per-typed-line cardinality, and clean-output silence on Bash 3.2
and a modern Bash PTY.

## Follow-up

- **PowerShell / nushell in the Rust PTY harness.** The M0.1 follow-up
  concerns this harness, not the separate console checks above. PowerShell
  PTY coverage can validate preflight delivery, but cannot turn the
  intentionally unsupported strict receipt into an execution-proof claim.
- **Offline isolation.** The bash enter-mode hook shells out to `tirith check`.
  Setting `TIRITH_OFFLINE=1` in a harness session disables its background
  refresh and every runtime HTTP/DNS enrichment path; cached results remain
  usable and cache misses become explicit incomplete-verification findings.
