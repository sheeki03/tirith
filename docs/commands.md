# Command reference

Running `tirith` with no command (or `tirith -h`) prints a short list of common
tasks and the command for each. `tirith --help` prints that list followed by the
available top-level commands grouped by category, and `tirith <command> --help`
documents any one in detail.
The groups below mirror that built-in grouping. The [README](../README.md)
covers the everyday subset; this is the complete reference.
[Everyday workflows](user-journeys.md) walk through terminal and agent setup,
project review, interruptions, upgrade and removal.

## Scan & analyze

| Command | What it does |
|---------|-------------|
| `tirith review [--path FILE]` | Explicit offline review of selected project declarations, hooks, AI instructions and MCP configuration; retains identities, reports gaps and never runs project tooling (`--json`) |
| `tirith check -- <cmd>` | Analyze a command without executing it (JSON keeps schema 3 by default; `--format json --json-schema 4` adds typed recovery advice without changing the decision or exit; `--suggest` adds remediation and, only when fully verified on x86_64 Linux with the current Tirith binary at a fixed root-managed path, a typed pipe-runner command; `--defer` records a non-critical block as pending and exits 4 instead of blocking; `--no-interactive-comments`, which the bash and zsh hooks report as `_TIRITH_INTERACTIVE_COMMENTS=0` when their shell does not treat a word-start `#` as a comment, also analyzes interactive POSIX input the way that shell runs it) |
| `tirith paste` | Check pasted content (called by shell hooks; `--with-source` attributes the paste to its recorded clipboard origin; `--no-interactive-comments` or `_TIRITH_INTERACTIVE_COMMENTS=0` reads a word-start `#` as a word, as zsh does with `interactivecomments` unset) |
| `tirith scan [path]` | Scan files, directories, and configs (`--include`, `--exclude`, `--profile`, `--format sarif`, `--ci`) |
| `tirith run [--capsule] <url>` | Inspect a remote script (`--no-exec` on Unix); Linux live execution is contained and fail-closed by default and executes exact reviewed bytes from a sealed anonymous descriptor (`--capsule` is legacy-compatible) |
| `tirith fix -- <cmd>` | On x86_64 Linux with the current Tirith binary at a fixed root-managed path, interactively apply a fully verified typed pipe-runner command when available; all other findings remain guidance-only, and an accepted command prints to stdout for `$(tirith fix ...)` |
| `tirith view [file]` | Safe pager that neutralizes terminal-deception escape sequences before they reach your terminal |
| `tirith score <url>` | Break down a URL's trust signals (`--explain` for the factor-by-factor derivation) |
| `tirith diff <url>` | Byte-level view of where suspicious characters hide |
| `tirith fetch <url>` | Detect server-side cloaking; `--save <path>` downloads without executing and marks the file tainted (Unix) |
| `tirith preview -- <cmd>` | Simulate the filesystem blast radius of `rm` / `mv` / `chmod -R` / `rsync --delete` without running it |
| `tirith watch -- <cmd>` | Run a command, then diff its filesystem, `$PATH`, and shell-rc impact |
| `tirith temp-run -- <cmd>` | Run a command in a throwaway temp directory and diff its file impact (file isolation, not a sandbox) |
| `tirith capsule run --preset untrusted-project --project <dir> -- <cmd>` | Copy an untrusted project into a held ephemeral directory and run an exact argv inside a fail-closed OS capsule, emitting a signed receipt. Enforceable on native x86_64 and AArch64 Linux with usable Landlock and seccomp; hosts missing required controls refuse before anything is copied or spawned, and there is no degraded fallback |
| `tirith taint {list,explain,clear}` | Track files downloaded from risky sources; executing or sourcing a tainted file fires a finding |
| `tirith intend "<intent>" -- <cmd>` | Flag high-impact behavior the stated intent does not justify (advisory) |
| `tirith task check` | Preview. Diagnostically assess an untrusted task envelope (issue body, PDF, web page) and report which effects it would be allowed. Executes nothing, fetches nothing, resolves no package, writes nothing, and declares `enforceability: observe_only` (`--file`, `--adapter`, `--format json`) |
| `tirith lab` | Run the detection engine against a curated adversarial corpus to see what it catches (`--filter`, `--score`) |
| `tirith explain --rule <id>` | Rule docs, examples, remediation, and MITRE mapping (`--fix`, `--list --category`) |
| `tirith why` | Explain the last rule that triggered |
| `tirith visual-audit` | Test whether your terminal and font can distinguish confusable glyph pairs |

## Status & health

| Command | What it does |
|---------|-------------|
| `tirith status` | "Am I protected?": protection mode, hook health, whether this terminal's loaded hook is current, active policy, threat-DB freshness; exits non-zero when protection is provably reduced (`--json`) |
| `tirith doctor` | Diagnose install / hooks / policy. `--fix` auto-fixes, `--compat` is a static shell/terminal report, `--quick` is a pollable snapshot, and `--verify-shell` gives the actual caller-shell challenge. Use `--bundle --bundle-preview` to review selected diagnostics before private export (`--bundle-incident`, `--bundle-operation`) |
| `tirith prompt-status` | One-line protection and active-context indicator for your prompt (`--short`, `--json`; 30s cache) |
| `tirith dashboard` | Open authenticated loopback controls for personal setup, protection, exceptions, history, project review, copyable upgrade commands and a guarded ThreatDB refresh (`--no-browser --json` for headless access; each printed URL signs in once and expires after 2 minutes); `export` retains the static report route, and `serve` serves that report on a loopback-only HTTP server with an ephemeral token |
| `tirith warnings` | Session warnings (`--summary` for shell exit hooks, `--clear`, `--format json`) |
| `tirith receipt {last,list,verify}` | Track and verify scripts run through `tirith run` |
| `tirith logs {scan,summarize,redact}` | Review agent / CLI logs for injection seeds, secrets, and escape bytes (`summarize --safe-for-agent`) |
| `tirith baseline {learn,status,reset}` | Opt-in per-user anomaly baseline (off by default) |

## Setup & onboarding

| Command | What it does |
|---------|-------------|
| `tirith init` | Print the shell hook for your profile (`--prompt-status` adds the prompt snippet) |
| `tirith onboard` | Guided first-run wizard: show what is set up and one command for each missing step (your shell, the personal Balanced profile, coding agents, the threat database); `--apply` does them after one question each. A legacy template only with `--team` / `--ai-agent-heavy`. Also offers to block every agent-skill install, off by default |
| `tirith setup <tool>` | One-command setup for 19 named hosts: claude-code, cline, codex, copilot-cli, continue, cursor, fx, gemini-cli, grok-build, kiro, omp, openclaw, opencode, openhands, pi-cli, prime-agent, roo-code, vscode, and windsurf (`--scope`, `--with-mcp`, `--install-zshenv`, `--dry-run`, `--update-configs`, `--force`). Upgrading Tirith does not rewrite installed adapters: `tirith doctor` marks outdated ones STALE, and those that the agent's own settings do not start NOT STARTED; `tirith setup <host> --scope <scope> --force` repairs each one |
| `tirith setup recommended` | Apply one personal shell/profile plan (`--scope user --shell bash --profile balanced`); `--agent claude-code` also configures the Claude Code Bash hook in the same undoable plan (macOS and Linux); `--dry-run` writes nothing and `--plan-only` saves a review for later apply (`--json` for every detail) |
| `tirith setup shell` | Set up, repair (`--force`) or remove owned startup blocks (`--remove`) for an explicit `--shell`; activation and verified blocking are separate |
| `tirith install <backend> <args>` | Recorded, risk-analyzed install across npm / pip / cargo / apt / brew / dnf / yum / pacman / scoop / docker / go / url (`--online`, `--no-exec`, `--yes`, `--sha256`). With `--online` it also looks for known vulnerabilities of each exact version and for public copies of your internal package names. |
| `tirith verify-self` / `update` / `version --provenance` | Verify the running binary, signature-verified self-update, and build / install provenance |
| `tirith browser {host,install-extension}` | Install the Chrome native-messaging host that records clipboard provenance |
| `tirith browser audit` | Read-only integrity audit of installed Chromium-family extensions: tree digests, permissions, execution surfaces, install class, provenance, and drift against a baseline receipt (`--browser`, `--profile`, `--baseline`, `--write-baseline`) |
| `tirith devcontainer {guard,inject}` / `codespaces {setup,inject}` | Guard container operations and inject tirith into `devcontainer.json` |
| `tirith activate <key>` / `tirith license` | Activate a commercial license key, or show and manage license status (`license deactivate`, `license refresh`) |

## Policy, trust & rule authoring

| Command | What it does |
|---------|-------------|
| `tirith policy {init,validate,test,tune,effective}` | Scaffold (`--template`), validate, dry-run, suggest from audit, and inspect policy. `effective` defaults to a local-only diagnostic; `effective --runtime` uses the enforcement resolver, including configured remote policy and separate overlays ([coverage](internals.md#effective-policy-snapshot)) |
| `tirith policy {profile,setting,operation,simulate}` | Preview/apply typed personal changes, inspect/retry/cancel/undo saved operations, and compare effective decisions for a captured command without executing it |
| `tirith trust {add,expiry,revoke,migrate,list,explain,diff,remove,gc,prune,last,from-last-trigger,audit}` | Manage [trust grants](trust-grants.md) (narrow scope, 30-day TTL by default; `add` needs `--rule` or explicit `--all-rules`; `--scope project` binds one checkout); `migrate --scope user` moves legacy entries; `prune` is an alias for `gc`; `from-last-trigger` suggests targeted trust; only explicit `--apply` writes it, and other restrictions remain |
| `tirith policy rollout {prepare,show,activate,undo}` | Measure a profile against representative commands, then activate or undo it as one reviewed operation ([rollouts](policy-rollouts.md)) |
| `tirith policy team {connect,disconnect,status,enrollment,rollout}` | Optional self-hosted [team policy](team-policy.md): connection, explicit enrollment with background refresh and an offline grace period, reviewed publication, rollback and fleet reports |
| `tirith rule {test,validate,explain}` | Author and test custom detection rules (regex or the `when:` semantic DSL) |
| `tirith output wrap {on,off,status}` | Install or remove the `tirith-out` wrapper that runs a command's output through `tirith view` |

## Shell & system guards

| Command | What it does |
|---------|-------------|
| `tirith daemon {start,stop,status}` | Background daemon for faster checks and network enrichment (`start --detach`, Unix); after an update stop it and start it again, because only a daemon of the same version is used; `status` reports whether it is running and measures latency |
| `tirith hooks {scan,guard,explain}` | Inventory and classify git / husky / lefthook / pre-commit hooks |
| `tirith exec {check,provenance,guard}` | Report a binary's package owner, signature, permissions, and whether it shadows a system command |
| `tirith env {guard,diff,explain,graph}` | Monitor sensitive env-var lifecycle (values are never stored); `graph --installed <env>` shows the same read-only provenance graph as `pkg graph --installed` |
| `tirith path {audit,watch,which}` | Flag PATH-hijack risk (repo-local, `/tmp`, or writable-before-system directories) |
| `tirith sudo {guard,session,require-reason}` | Sudo-escalation gates with a reasoned session window |
| `tirith ssh {guard,label,bootstrap}` | Label SSH hosts; destructive commands on a labeled-prod host escalate. `bootstrap` is a deferred stub: it deploys nothing and exits 2 |
| `tirith context {status,guard,label}` | Label and guard active cloud / k8s contexts (prod-destructive escalation) |
| `tirith persistence {scan,diff,watch}` | Inventory and diff persistence footholds (rc files, authorized_keys, crontab, LaunchAgents) |
| `tirith hygiene {scan,fix}` | Scan `~/.ssh`, `~/.aws`, `~/.kube`, `.npmrc`, and more for loose permissions or plaintext tokens (`fix` is chmod-only) |
| `tirith aliases {scan,explain}` | Detect aliases that shadow critical commands, call the network, or read credentials |

## Supply-chain

| Command | What it does |
|---------|-------------|
| `tirith package {risk,explain,scan}` | Score a package's supply-chain risk (offline by default; `--online` adds registry provenance; `--installed` walks installed trees) |
| `tirith package inspect` | Inspect exact local npm tarballs, local wheels, a wheel set, or an installed Python environment without downloading or executing package content. [npm inspection](npm-inspection.md) reports bounded static signals and coverage; Python inspection reports structural, identity/RECORD/ownership and execution-chain evidence (`--artifact`, `--artifact-set`, `--installed`, `--ecosystem`, `--format json`) |
| `tirith ecosystem scan [path]` | Score every declared dependency in a project, slopsquat-aware (`--installed`, `--online`, `--format json`). With `--online` it also looks for known vulnerabilities of each exact version and for public copies of your internal package names. |
| `tirith threat-db {update,status,health,sources,explain,diff}` | Manage the signed local threat database (`threatdb` is an alias) |
| `tirith iac {guard,check-plan,require-plan-before-apply}` | Terraform / Pulumi / OpenTofu apply gates (saved-plan hash, no-plan-apply) |
| `tirith canary {create,status,list,prune,rotate}` | Plant synthetic honeytokens; a touch fires `canary_token_touched` |
| `tirith secret {triage,rotate,revoke}` | Guidance-only secret-rotation assistant for 11 providers (no network) |
| `tirith command-card {create,sign,verify,fetch}` | Ed25519-signed attestations that a known-good command is what it claims |
| `tirith commands {init,list,run,check}` | Repo command manifest (`.tirith/commands.yaml`): a bounded allowlist plus an elevation-only `dangerous[]` list |
| `tirith attest {build,verify-build,deployment,verify-deployment}` | Bind one source tree, one output tree, and one set of deployed routes into content-addressed point-in-time receipts, signed when this installation has an audit key. Not a reproducible-build claim and not continuous monitoring; `verify-deployment` re-checks the document and makes no network request |

## Package firewall

| Command | What it does |
|---------|-------------|
| `tirith pkg approve <backend> <spec>` | Currently disabled. Checks the native approval authority, then refuses with `private_input_execution_unqualified`; records no approval, because contained `pkg install` is disabled |
| `tirith pkg install <backend> <spec>` | Currently disabled on every host pending private-input qualification. Refuses with `private_input_execution_unqualified` before resolver, quarantine, checkpoint, or package execution; flags and elevation do not enable it |
| `tirith pkg inspect <artifact>...` | Inspect exact local npm tarballs or Python wheels without execution. [npm reports](npm-inspection.md) preserve captured hashes and explicit coverage; ambiguous `.tar.gz` files require `--ecosystem npm` for the npm reader (`--format json`, npm `--format sarif`) |
| `tirith pkg verify-env` | Verify an already-installed environment's RECORD integrity without installing anything |
| `tirith pkg trust-tool` | Record a canonical-path + SHA-256 pin for a fully static native Linux `uv` executable. The pin is not yet enforced: nothing in this release reads it, because contained `pkg install` is disabled. JSON output carries `"enforced": false` |
| `tirith pkg graph` | Compose a provenance graph (ownership / execution / payload) over a wheel set or an installed environment. Read model only |
| `tirith pkg diff <old> <new>` | Compare two local npm tarballs or Python wheels. [npm comparison](npm-inspection.md) retains exact artifact hashes and separates byte changes from analyzer/coverage changes; it grants no installation authority (`--ecosystem`, `--format json`, npm `--format sarif`) |
| `tirith pkg attest <wheel>` | Fetch a wheel's PyPI publish attestation and bind the attested subject digest to the wheel's SHA-256. Evidence only, never an auto-allow |
| `tirith pkg attest-npm` | Ask the project's own npm to verify its installed packages' registry signatures and provenance attestations, bound to the exact `package-lock.json` and `node_modules` inventory, and emit a signed receipt. Tirith does not download, inspect, or bind the tarball bytes npm installs (`--project`, `--require-provenance`, `--out`, `--format json`) |
| `tirith pkg receipt {list,last,show}` | List or show stored tamper-evident artifact-scan receipts |

## AI-agent integrations

| Command | What it does |
|---------|-------------|
| `tirith mcp-server` | Run tirith as an MCP server (six cross-platform tools, plus `tirith_fetch_cloaking` on Unix) over JSON-RPC stdio; tool/resource output is sanitized by default (`--unsafe-unsanitized-tool-output` restores legacy pass-through) |
| `tirith mcp {lock,verify,diff,explain,permissions,policy}` | Inventory and gate a repo's MCP servers into `.tirith/mcp.lock`, with per-server tool and per-capability views |
| `tirith gateway run` | MCP gateway proxy that intercepts AI-agent shell tool calls (`--filter-output`; Unix, refuses on Windows) |
| `tirith agent {sessions,explain,current,allow,block,policy}` | Caller-origin (human / agent / MCP / CI / IDE) governance; an `agent_rules.deny` match forces a block |
| `tirith ai {scan,diff,quarantine,explain-config,snapshot}` | AI-config workflow: scan, snapshot, detect drift or poisoning, and quarantine a suspect file |
| `tirith lsp` | Language server that surfaces tirith diagnostics inline in your editor |

## Forensics & response

| Command | What it does |
|---------|-------------|
| `tirith audit {recent,feedback,rotate,export-segment,delete-segment,export,stats,report,verify}` | Bounded recent history, intent annotations, reviewed retention/export/deletion and reports; deletion requires `--acknowledge-irreversible`, while `verify` checks the active tamper-evident chain |
| `tirith incident {start,stop,status,report}` | Declare an "under attack" posture: fail-closed, bypass disabled, key rules elevated |
| `tirith checkpoint {create,list,restore,diff,purge,watch}` | Snapshot files before risky operations in the private per-user state directory; `restore` sha256-verifies each blob and reports per-file outcomes. Releases before 0.4.0 may have left data under `/tmp/tirith/checkpoints`; inspect and remove that legacy directory manually. |
| `tirith pending {list,resolve,export}` | Pending-decision registry for deferred blocks, suppressed-finding rollups, and restore prompts |
| `tirith share --target <a>` / `tirith redact --audience <a>` | Audience-aware redaction before sharing (github-issue, slack, llm, public-paste) |
| `tirith clipboard {copy,scan,guard,watch}` | Clipboard with secret-shape gating and browser source attribution. `guard {install-service,uninstall-service,status}` manages an opt-in background service (launchd or systemd user unit; not supported on Windows) that runs the clipboard polling daemon; `install-service` only prints the unit unless `--apply` is given |
