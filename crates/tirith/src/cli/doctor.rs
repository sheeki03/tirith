use std::collections::HashMap;
use std::path::PathBuf;

use super::setup::startup_file::{self, Startup};
use super::write_json_stdout;

mod agents;
mod shells;
use agents::HookStart;
pub(crate) use agents::{agent_statuses, AgentReach, AgentState, AgentStatus, TOOLS_ONLY};
pub(crate) use shells::{shell_startup, shell_state, shell_statuses, ShellState};

#[allow(clippy::too_many_arguments)]
pub fn run(
    json: bool,
    reset_bash_safe_mode: bool,
    fix: bool,
    yes: bool,
    simulate_enter: bool,
    compat: bool,
    bundle: bool,
    quick: bool,
) -> i32 {
    if reset_bash_safe_mode {
        return reset_safe_mode();
    }

    if simulate_enter {
        return run_simulate_enter(json);
    }

    if fix {
        return run_fix(yes);
    }

    if compat {
        return run_compat(json);
    }

    if bundle {
        return run_bundle(json);
    }

    // `--quick`: the fast, read-only status path the VS Code extension polls
    // (~30s). Gathers ONLY the three cheap fields and skips every expensive
    // probe; handled before `gather_info()` so none of those probes can run.
    if quick {
        return run_quick(json);
    }

    // A plain `tirith doctor` refreshes the bash enter-mode capability cache as
    // a side effect (cheap, timeout-bound). Skipped in JSON mode so machine
    // consumers get a fast, side-effect-free report.
    #[cfg(unix)]
    if !json && crate::cli::init::detect_shell() == "bash" {
        let _ = crate::cli::bash_capability::run_and_cache();
    }

    let info = gather_info();

    if json {
        match serde_json::to_string_pretty(&info) {
            Ok(s) => println!("{s}"),
            Err(e) => {
                eprintln!("tirith: JSON serialization failed: {e}");
                return 1;
            }
        }
    } else {
        print_human(&info);
    }
    0
}

fn confirm(prompt: &str, yes: bool) -> bool {
    crate::cli::confirm(prompt, yes)
}

fn run_fix(yes: bool) -> i32 {
    let mut fixed = 0;
    let mut failed = 0;

    let shell = crate::cli::init::detect_shell();
    let startup = shell_startup(shell, "tirith: doctor:");
    if startup.state != ShellState::SetUp && startup.command.is_none() {
        // Setup would refuse, so say what it needs from the person first.
        println!(
            "For you to do: {}",
            startup.note.as_deref().unwrap_or_default()
        );
        println!();
    } else if startup.state != ShellState::SetUp {
        println!("Fix: Add Tirith to the start-up file of {shell}");
        if confirm("  Change the file? You can undo it.", yes) {
            // The same reviewed plan as `tirith setup shell`: it changes the
            // file, and it says how to take the change back.
            let repair = startup.state == ShellState::Broken;
            let rc = crate::cli::setup::shell_service::run_cli(Some(shell), false, repair, false);
            if rc == 0 {
                println!("  Done. Open a new terminal to use it.");
                fixed += 1;
            } else {
                eprintln!("  The start-up file was not changed (exit code {rc}).");
                failed += 1;
            }
        }
    }

    if crate::cli::init::find_hook_dir_readonly(shell).0 == super::init::HookSource::Stale {
        println!("Fix: Re-materialize stale hook assets");
        if confirm("  Re-materialize hooks?", yes) {
            match crate::cli::init::prepare_hook_dir(shell) {
                (super::init::HookSource::Materialized, Some(dir)) => {
                    println!("  Hooks materialized to {}.", dir.display());
                    fixed += 1;
                }
                _ => {
                    eprintln!("  Failed to materialize hooks.");
                    failed += 1;
                }
            }
        }
    }

    if policy_missing() {
        // As `tirith onboard` and `tirith setup recommended` do. A policy for a
        // project stays the job of `tirith policy init`.
        println!("Fix: Save the Balanced profile for your account");
        if confirm("  Save it? You can undo it.", yes) {
            let rc = crate::cli::policy::apply_profile("balanced", false, false);
            if rc == 0 {
                fixed += 1;
            } else {
                eprintln!("  The profile was not saved (exit code {rc}).");
                failed += 1;
            }
        }
    }

    {
        // A stale adapter (installed by an earlier release), and one that the
        // agent's settings do not start, is repaired like a broken one: setup
        // refuses to overwrite it without force.
        let (stale, elsewhere): (Vec<_>, Vec<_>) = gather_agent_adapters()
            .into_iter()
            .filter(|adapter| adapter.remedy.is_some())
            .partition(|adapter| adapter.setup_dir.is_none());
        let needs_settings: Vec<_> = stale
            .iter()
            .filter(|adapter| adapter.needs_settings)
            .map(|adapter| (adapter.tool, Some(adapter.scope)))
            .collect();
        // Setup writes these project adapters where it runs, so repairing one
        // found in an ancestor from here would install a second adapter
        // instead. Print the command that refreshes it in place.
        for adapter in &elsewhere {
            if let Some(remedy) = &adapter.remedy {
                println!(
                    "Fix: refresh the stale {} adapter at {}: run `{remedy}`",
                    adapter.tool, adapter.path
                );
            }
        }
        let mut tools: Vec<_> = detect_ai_tools()
            .into_iter()
            .filter(|tool| tool.hook_state == HookInstallState::Broken)
            .filter(|tool| !stale.iter().any(|adapter| adapter.tool == tool.name))
            .collect();
        for adapter in &stale {
            if !tools.iter().any(|tool| {
                tool.name == adapter.tool && tool.configured_scope == Some(adapter.scope)
            }) {
                tools.push(DetectedTool {
                    name: adapter.tool,
                    configured_scope: Some(adapter.scope),
                    hook_state: HookInstallState::Broken,
                });
            }
        }
        let agents = agent_statuses();
        tools.extend(
            agents
                .iter()
                .filter(|agent| agent.state == AgentState::NotSetUp && agent.can_be_set_up_here())
                .map(|agent| DetectedTool {
                    name: agent.tool,
                    configured_scope: Some(agent.scope),
                    hook_state: HookInstallState::Absent,
                }),
        );
        if !tools.is_empty() {
            println!("Fix: Check the commands of your coding agents");
            for tool in &tools {
                let repair = tool.hook_state == HookInstallState::Broken;
                let verb = if repair { "Repair" } else { "Set up" };
                let reach = if tool.configured_scope == Some("project") {
                    "this project"
                } else {
                    "your account"
                };
                let name = crate::cli::setup::host_label(tool.name);
                if confirm(&format!("  {verb} {name} ({reach})?"), yes) {
                    // The short repair leaves the agent's settings alone. Here
                    // they are what is missing.
                    let only_the_hook =
                        repair && !needs_settings.contains(&(tool.name, tool.configured_scope));
                    let rc = crate::cli::setup::run(
                        tool.name,
                        tool.configured_scope,
                        false,
                        false,
                        false,
                        repair,
                        only_the_hook,
                    );
                    if rc == 0 {
                        let completed = if repair { "Repaired" } else { "Set up" };
                        println!("  {completed} {name}. Restart it to load the hook.");
                        fixed += 1;
                    } else {
                        eprintln!("  Failed to {} {name}.", verb.to_ascii_lowercase());
                        failed += 1;
                    }
                }
            }
        }
    }

    // Resolve after any starter policy or setup changes. As in gather_info,
    // checking freshness is local; only a confirmed download may go online.
    let stale_hours = tirith_core::policy::Policy::discover_partial(None)
        .threat_intel
        .auto_update_hours;
    if let Some(tdb) = gather_threat_db_info(stale_hours) {
        if !tdb.installed || tdb.stale || tdb.signature_valid == Some(false) || tdb.error.is_some()
        {
            let reason = if !tdb.installed {
                "not installed"
            } else if tdb.signature_valid == Some(false) {
                "invalid signature"
            } else if tdb.error.is_some() {
                "load error"
            } else {
                "stale"
            };
            println!("Fix: Download threat DB ({reason})");
            if tirith_core::network::offline_env_active() {
                println!(
                    "  Skipped: TIRITH_OFFLINE is set. To download it, run `tirith threat-db update`."
                );
            } else if confirm("  Download threat DB?", yes) {
                let force = tdb.signature_valid == Some(false) || tdb.error.is_some();
                let rc = crate::cli::threatdb_cmd::update(force, false);
                if rc == 0 {
                    println!("  Threat DB downloaded.");
                    fixed += 1;
                } else {
                    eprintln!("  Threat DB download failed.");
                    failed += 1;
                }
            }
        }
    }

    if let Some(log) = tirith_core::audit::audit_log_path() {
        use tirith_core::audit::repair::{log_obstacle, set_log_aside, LogObstacle};
        let obstacle = log_obstacle(&log);
        let foreign = obstacle == Some(LogObstacle::OtherOwner);
        if foreign || obstacle == Some(LogObstacle::TooLarge) {
            println!(
                "Fix: Set aside the audit log that {}",
                if foreign {
                    "belongs to another account"
                } else {
                    "is over the size limit"
                }
            );
            println!("  {}", log.display());
            println!("  The old file is renamed, not deleted. The next check starts a new log.");
            #[cfg(unix)]
            if foreign {
                println!(
                    "  To go on with the old records instead, answer no and take the log and \
                     its .head file over with `sudo chown`."
                );
            }
            if confirm("  Set it aside?", yes) {
                match set_log_aside(&log) {
                    Ok(result) if result.log_stays => {
                        println!("  Only the receipt was foreign. Your log stays in use.");
                        println!("  The old receipt is {}.head", result.kept_as.display());
                        fixed += 1;
                    }
                    Ok(result) => {
                        println!("  The old log is {}", result.kept_as.display());
                        fixed += 1;
                    }
                    Err(reason) => {
                        eprintln!("  Failed to set the audit log aside: {reason}.");
                        failed += 1;
                    }
                }
            }
        }
    }

    if bash_safe_mode_active() {
        println!("Fix: Clear bash safe-mode flag");
        if confirm("  Clear safe-mode?", yes) {
            // `reset_safe_mode` prints its own result; the flag exists here, so a
            // 0 return means it was removed (the "no flag" branch is unreachable).
            if reset_safe_mode() == 0 {
                fixed += 1;
            }
        }
    }

    // Shadow-binary GUIDANCE (never auto-delete): surface other `tirith`
    // executables on PATH so the operator can fix ordering themselves. Plain
    // `println!` (not `note`): a remediation surfaced under an explicit `--fix`
    // must show even with `--quiet`. Not counted in `fixed` — guidance only.
    let shadows = crate::cli::find_shadow_binaries();
    if !shadows.is_empty() {
        println!("Manual step: other 'tirith' binaries shadow this one:");
        for shadow in &shadows {
            println!("    - {shadow}");
        }
        println!("  Remove them or fix PATH order so this binary wins.");
        println!(
            "  Run `{}` to inspect.",
            crate::cli::tirith_path_lookup_command()
        );
    }

    if fixed == 0 && failed == 0 {
        if shadows.is_empty() {
            println!("tirith: no issues to fix");
        } else {
            // Shadow guidance was printed above but isn't auto-fixable; don't claim "nothing to fix".
            println!("tirith: no auto-fixable issues (see manual steps above)");
        }
    } else {
        println!("tirith: fixed {fixed} issue(s), {failed} failed");
    }
    // repo-0217: a failed remediation must return non-zero — "fixed 0 issues"
    // with a silent exit 0 hides real breakage.
    if failed > 0 {
        1
    } else {
        0
    }
}

/// Whether NO policy file can be discovered via the engine's local discovery
/// (TIRITH_POLICY_ROOT → walk-up to `.git` → user config dir). Existence-based.
fn policy_missing() -> bool {
    let cwd = std::env::current_dir()
        .ok()
        .map(|p| p.display().to_string());
    tirith_core::policy::discover_local_policy_path(cwd.as_deref()).is_none()
}

/// The policy file of this account, if there is one.
pub(crate) fn personal_policy() -> Option<PathBuf> {
    let config = tirith_core::policy::config_dir()?;
    ["policy.yaml", "policy.yml"]
        .iter()
        .map(|name| config.join(name))
        .find(|path| path.exists())
}

/// De-duplicated list of policy paths `doctor` displays. First entry (if any)
/// is the policy the engine would load; a second appears only for a
/// present-but-shadowed user-config policy (a TIRITH_POLICY_ROOT policy always
/// wins resolution, so it is never the shadowed one).
fn collect_policy_paths(cwd: Option<&str>) -> Vec<String> {
    let mut paths: Vec<String> = Vec::new();

    // Active policy is the first entry; `paths` is empty so no dedup guard needed.
    if let Some(active) = tirith_core::policy::discover_local_policy_path(cwd) {
        paths.push(active.display().to_string());
    }
    if let Some(config) = tirith_core::policy::config_dir() {
        for ext in &["policy.yaml", "policy.yml"] {
            let p = config.join(ext);
            if p.exists() {
                let s = p.display().to_string();
                if !paths.contains(&s) {
                    paths.push(s);
                }
                break;
            }
        }
    }
    if let Ok(root) = std::env::var("TIRITH_POLICY_ROOT") {
        let tirith_dir = PathBuf::from(&root).join(".tirith");
        for ext in &["policy.yaml", "policy.yml"] {
            let p = tirith_dir.join(ext);
            if p.exists() {
                let s = p.display().to_string();
                if !paths.contains(&s) {
                    paths.push(s);
                }
                break;
            }
        }
    }
    paths
}

/// Whether Tirith's blocking hook is missing, present but unusable, or complete.
/// Doctor carries the distinction into `--fix`: broken managed assets are
/// force-refreshed without rewriting unrelated MCP configuration, while absent
/// integrations receive the normal setup flow.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum HookInstallState {
    Absent,
    Broken,
    Effective,
}

/// One detected AI coding tool. `configured_scope` is the scope Doctor should
/// pass to setup; it remains explicit even for absent and broken hook assets so
/// repair cannot silently move a user installation into a project.
#[derive(Debug, PartialEq, Eq)]
struct DetectedTool {
    name: &'static str,
    configured_scope: Option<&'static str>,
    hook_state: HookInstallState,
}

type BlockingHookCandidate = (&'static str, std::path::PathBuf, std::path::PathBuf);
type BlockingToolCandidates = (&'static str, Vec<BlockingHookCandidate>);

/// Detect installed AI coding tools by checking for their config directories.
fn detect_ai_tools() -> Vec<DetectedTool> {
    let home = match home::home_dir() {
        Some(h) => h,
        None => return Vec::new(),
    };
    let cwd = std::env::current_dir().ok();
    detect_ai_tools_with(&home, cwd.as_deref())
}

/// Inner implementation parameterized on home and cwd for testability.
fn detect_ai_tools_with(
    home: &std::path::Path,
    cwd: Option<&std::path::Path>,
) -> Vec<DetectedTool> {
    let project = agents::project_folder(home, cwd);
    let mut tools = Vec::new();

    if home.join(".claude").exists() {
        tools.push(DetectedTool {
            name: "claude-code",
            configured_scope: None,
            hook_state: HookInstallState::Absent,
        });
    }
    if home.join(".cursor").exists() {
        tools.push(DetectedTool {
            name: "cursor",
            configured_scope: None,
            hook_state: HookInstallState::Absent,
        });
    }
    if home.join(".vscode").exists() {
        tools.push(DetectedTool {
            name: "vscode",
            configured_scope: None,
            hook_state: HookInstallState::Absent,
        });
    }
    if home.join(".codeium").exists() {
        tools.push(DetectedTool {
            name: "windsurf",
            configured_scope: None,
            hook_state: HookInstallState::Absent,
        });
    }

    // Copilot CLI: only when a managed file is there, to avoid matching on
    // every GitHub repo. The user's own hook covers every folder.
    let copilot_scope = if crate::cli::setup::copilot_home(home)
        .join("hooks/tirith-security.json")
        .exists()
    {
        Some("user")
    } else if tirith_core::policy::find_repo_root(None)
        .is_some_and(|root| root.join(".github/hooks/tirith-security.json").exists())
    {
        Some("project")
    } else {
        None
    };
    if copilot_scope.is_some() {
        tools.push(DetectedTool {
            name: "copilot-cli",
            configured_scope: copilot_scope,
            hook_state: HookInstallState::Effective,
        });
    }

    // Hosts where setup installs a Tirith-owned blocking hook. Resolve the same
    // paths setup writes (including Pi/Prime overrides and OMP profiles), then
    // retain missing and broken states instead of filtering them out. Project
    // scope is checked first where the host supports it, matching setup and host
    // precedence.
    #[cfg(unix)]
    let openhands_work_dir = match std::env::var_os("OPENHANDS_WORK_DIR") {
        Some(value) if !value.is_empty() => Some(std::path::PathBuf::from(value)),
        _ => project.map(std::path::Path::to_path_buf),
    };
    #[cfg(unix)]
    let grok_repo_root = tirith_core::policy::find_repo_root(None);
    let pi_user = crate::cli::setup::pi_cli_user_guard_path(home).ok();
    let prime_user = crate::cli::setup::prime_agent_user_guard_path(home).ok();
    let omp_user = crate::cli::setup::omp_user_guard_path(home).ok();
    let cline_user = cline_hook_artifact(home);

    let mut blocking_candidates: Vec<BlockingToolCandidates> = Vec::new();
    let mut pi = Vec::new();
    if let Some(project) = project {
        pi.push((
            "project",
            project.join(".pi/extensions/tirith-guard.ts"),
            project.join(".pi"),
        ));
    }
    if let Some(path) = pi_user {
        let marker = path
            .parent()
            .and_then(std::path::Path::parent)
            .unwrap_or(home)
            .to_path_buf();
        pi.push(("user", path, marker));
    }
    blocking_candidates.push(("pi-cli", pi));

    if let Some(path) = prime_user {
        let marker = path
            .parent()
            .and_then(std::path::Path::parent)
            .unwrap_or(home)
            .to_path_buf();
        blocking_candidates.push(("prime-agent", vec![("user", path, marker)]));
    }
    if let Some(path) = omp_user {
        let marker = path.ancestors().nth(3).unwrap_or(home).to_path_buf();
        blocking_candidates.push(("omp", vec![("user", path, marker)]));
    }
    let cline_hooks_dir = cline_user.parent().unwrap_or(home);
    let cline_marker =
        if std::fs::symlink_metadata(cline_hooks_dir).is_ok_and(|metadata| metadata.is_dir()) {
            cline_hooks_dir.to_path_buf()
        } else {
            home.join(".cline")
        };
    blocking_candidates.push(("cline", vec![("user", cline_user, cline_marker)]));

    #[cfg(unix)]
    {
        let mut grok = Vec::new();
        if let Some(root) = grok_repo_root {
            grok.push((
                "project",
                root.join(".grok/hooks/tirith.json"),
                root.join(".grok"),
            ));
        }
        let grok_home = agents::grok_home(home);
        grok.push(("user", grok_home.join("hooks/tirith.json"), grok_home));
        blocking_candidates.push(("grok-build", grok));

        let mut openhands = Vec::new();
        if let Some(work_dir) = openhands_work_dir {
            openhands.push((
                "project",
                work_dir.join(".openhands/hooks.json"),
                work_dir.join(".openhands"),
            ));
        }
        openhands.push((
            "user",
            home.join(".openhands/hooks.json"),
            home.join(".openhands"),
        ));
        blocking_candidates.push(("openhands", openhands));
    }

    for (name, candidates) in blocking_candidates {
        if let Some((scope, hook_state)) =
            candidates
                .into_iter()
                .find_map(|(scope, artifact, marker)| {
                    classify_hook_candidate(name, &artifact, &marker).map(|state| (scope, state))
                })
        {
            tools.push(DetectedTool {
                name,
                configured_scope: Some(scope),
                hook_state,
            });
        }
    }

    // Kiro: precedence-ordered, single winner.
    //   1. project configured
    //   2. user configured
    //   3. project bootstrap
    //   4. user bootstrap
    let project_kiro_dir = project
        .and_then(tirith_core::policy::find_workspace_kiro_dir)
        .filter(|dir| !agents::same_place(dir, home));
    let project_managed = project_kiro_dir
        .as_ref()
        .map(|d| d.join(".kiro/agents/tirith-security.json").exists())
        .unwrap_or(false);
    let user_managed = home.join(".kiro/agents/tirith-security.json").exists();
    let user_kiro = home.join(".kiro").exists();

    if project_managed {
        tools.push(DetectedTool {
            name: "kiro",
            configured_scope: Some("project"),
            hook_state: HookInstallState::Effective,
        });
    } else if user_managed {
        tools.push(DetectedTool {
            name: "kiro",
            configured_scope: Some("user"),
            hook_state: HookInstallState::Effective,
        });
    } else if project_kiro_dir.is_some() || user_kiro {
        // Bootstrap: a `.kiro/` exists with no managed file. Both bootstrap
        // branches collapse to one push (`configured_scope: None`); the
        // project-vs-user precedence only matters for the configured cases above.
        tools.push(DetectedTool {
            name: "kiro",
            configured_scope: None,
            hook_state: HookInstallState::Absent,
        });
    }

    tools
}

/// The Cline hook artifact for the current platform: `PreToolUse` (an executable
/// wrapper) on POSIX, `PreToolUse.ps1` on Windows.
fn cline_hook_artifact(home: &std::path::Path) -> std::path::PathBuf {
    let dir = crate::cli::setup::cline_hooks_dir(home);
    #[cfg(windows)]
    {
        dir.join("PreToolUse.ps1")
    }
    #[cfg(not(windows))]
    {
        dir.join("PreToolUse")
    }
}

/// Whether an installed agent hook adapter still matches the asset this binary
/// embeds. Setup never rewrites an existing adapter without `--force`, so a
/// binary upgrade leaves the previous release's adapter in place.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize)]
#[serde(rename_all = "snake_case")]
enum AdapterState {
    Current,
    Stale,
    /// The agent's own settings do not start the adapter. They belong to the
    /// person and `--update-configs` leaves them alone, so refreshing the
    /// adapter does not repair this; the whole setup does.
    NotStarted,
}

/// One installed agent hook adapter and its currency against the embedded asset.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
struct AgentAdapterReport {
    tool: &'static str,
    scope: &'static str,
    path: String,
    state: AdapterState,
    /// The command that repairs the adapter; absent when current, or when no
    /// command can repair it.
    #[serde(skip_serializing_if = "Option::is_none")]
    remedy: Option<String>,
    /// Why the agent does not start the adapter, when setup cannot change it.
    #[serde(skip_serializing_if = "Option::is_none")]
    note: Option<&'static str>,
    /// The directory `tirith setup` must run in to refresh this project
    /// adapter, when it is not the current directory (the adapter was found
    /// in an ancestor up to the repository root). `doctor --fix` leaves such
    /// an adapter to the printed remedy rather than installing a new one here.
    #[serde(skip_serializing_if = "Option::is_none")]
    setup_dir: Option<String>,
    /// The person's own settings lack an entry, or have one for another place.
    /// `--update-configs` leaves them alone, so only the whole setup helps.
    #[serde(skip)]
    needs_settings: bool,
}

/// The asset setup renders into an adapter, and the placeholders it substitutes.
type AdapterTemplate = (&'static str, &'static [&'static str]);

const VERBATIM: &[&str] = &[];
const SHELL_HOOK_PLACEHOLDERS: &[&str] = &["__TIRITH_BIN__", "__TIRITH_PYTHON__"];
const PI_GUARD_PLACEHOLDERS: &[&str] = &["\"__TIRITH_BIN__\"", "\"__TIRITH_INTEGRATION__\""];

/// One adapter file setup may have written.
struct AdapterCandidate {
    tool: &'static str,
    scope: &'static str,
    path: PathBuf,
    template: AdapterTemplate,
    /// Where `tirith setup --scope project` must run to refresh the adapter,
    /// when that is not the current directory.
    setup_dir: Option<PathBuf>,
}

fn candidate(
    tool: &'static str,
    scope: &'static str,
    path: PathBuf,
    template: AdapterTemplate,
) -> AdapterCandidate {
    AdapterCandidate {
        tool,
        scope,
        path,
        template,
        setup_dir: None,
    }
}

/// The directory holding the project adapter at `relative` that applies to
/// `cwd`: the nearest one from `cwd` up to the repository root (the `.git`
/// boundary where policy discovery also stops), or `cwd` itself when none
/// does. Setup writes these adapters in the directory it runs in, so doctor
/// run from a subdirectory must still find the project's adapters. The home
/// folder is no project: an adapter there belongs to nothing below it.
fn project_adapter_dir(home: &std::path::Path, cwd: &std::path::Path, relative: &str) -> PathBuf {
    for dir in cwd.ancestors() {
        if agents::same_place(dir, home) {
            break;
        }
        if std::fs::symlink_metadata(dir.join(relative)).is_ok() {
            return dir.to_path_buf();
        }
        if std::fs::metadata(dir.join(".git")).is_ok() {
            break;
        }
    }
    cwd.to_path_buf()
}

/// A project candidate found by walking up from `cwd`; `setup_dir` records an
/// ancestor, since setup writes this host's project adapter where it runs.
fn walked_project_candidate(
    tool: &'static str,
    (home, cwd): (&std::path::Path, &std::path::Path),
    relative: &str,
    template: AdapterTemplate,
) -> AdapterCandidate {
    let dir = project_adapter_dir(home, cwd, relative);
    AdapterCandidate {
        tool,
        scope: "project",
        path: dir.join(relative),
        template,
        setup_dir: (dir != cwd).then_some(dir),
    }
}

/// Every adapter file setup writes for a host, in the same locations setup
/// resolves, project scope first.
fn agent_adapter_candidates(
    home: &std::path::Path,
    cwd: Option<&std::path::Path>,
) -> Vec<AdapterCandidate> {
    use crate::assets;
    let check_py = (assets::TIRITH_CHECK_PY, VERBATIM);
    let pi_guard = (assets::TIRITH_GUARD_TS, PI_GUARD_PLACEHOLDERS);
    let mut candidates = Vec::new();
    if let Some(cwd) = agents::project_folder(home, cwd) {
        let folders = (home, cwd);
        // Kiro's own discovery (and setup's) already walks up to the nearest
        // `.kiro/`, so its refresh command works from here.
        let kiro_root = tirith_core::policy::find_workspace_kiro_dir(cwd)
            .filter(|dir| !agents::same_place(dir, home))
            .unwrap_or_else(|| cwd.to_path_buf());
        candidates.extend([
            walked_project_candidate(
                "claude-code",
                folders,
                ".claude/hooks/tirith-check.py",
                check_py,
            ),
            walked_project_candidate(
                "cursor",
                folders,
                ".cursor/hooks/tirith-hook.sh",
                (assets::CURSOR_HOOK_SH, SHELL_HOOK_PLACEHOLDERS),
            ),
            walked_project_candidate(
                "vscode",
                folders,
                ".vscode/hooks/tirith-hook.sh",
                (assets::VSCODE_HOOK_SH, SHELL_HOOK_PLACEHOLDERS),
            ),
            walked_project_candidate(
                "gemini-cli",
                folders,
                ".gemini/hooks/tirith-security-guard-gemini.py",
                (assets::GEMINI_HOOK_PY, VERBATIM),
            ),
            candidate(
                "kiro",
                "project",
                kiro_root.join(".kiro/hooks/kiro-hook.py"),
                (assets::KIRO_HOOK_PY, VERBATIM),
            ),
            walked_project_candidate(
                "openclaw",
                folders,
                ".openclaw/extensions/tirith-security/index.ts",
                (assets::OPENCLAW_GUARD_TS, VERBATIM),
            ),
            walked_project_candidate(
                "pi-cli",
                folders,
                ".pi/extensions/tirith-guard.ts",
                pi_guard,
            ),
        ]);
        #[cfg(unix)]
        {
            let relative = ".openhands/hooks/tirith-check.py";
            candidates.push(match std::env::var_os("OPENHANDS_WORK_DIR") {
                // OpenHands reads exactly this directory, as setup writes it.
                Some(value) if !value.is_empty() => candidate(
                    "openhands",
                    "project",
                    PathBuf::from(value).join(relative),
                    check_py,
                ),
                _ => walked_project_candidate("openhands", folders, relative, check_py),
            });
        }
    }
    if let Some(root) = tirith_core::policy::find_repo_root(None) {
        // Setup writes these at the repository root from any subdirectory.
        candidates.push(candidate(
            "copilot-cli",
            "project",
            root.join(".github/hooks/copilot-cli-hook.py"),
            (assets::COPILOT_HOOK_PY, VERBATIM),
        ));
        #[cfg(unix)]
        candidates.push(candidate(
            "grok-build",
            "project",
            root.join(".grok/hooks/tirith-check.py"),
            check_py,
        ));
    }
    let gemini_home = std::env::var_os("GEMINI_CLI_HOME")
        .map(PathBuf::from)
        .unwrap_or_else(|| home.to_path_buf());
    let openclaw_user = crate::cli::setup::openclaw_state_dir_override(home)
        .unwrap_or_else(|| home.join(".openclaw"));
    candidates.extend([
        candidate(
            "claude-code",
            "user",
            home.join(".claude/hooks/tirith-check.py"),
            check_py,
        ),
        candidate(
            "cursor",
            "user",
            home.join(".cursor/hooks/tirith-hook.sh"),
            (assets::CURSOR_HOOK_SH, SHELL_HOOK_PLACEHOLDERS),
        ),
        candidate(
            "copilot-cli",
            "user",
            crate::cli::setup::copilot_home(home).join("hooks/copilot-cli-hook.py"),
            (assets::COPILOT_HOOK_PY, VERBATIM),
        ),
        candidate(
            "windsurf",
            "user",
            home.join(".codeium/windsurf/hooks/tirith-hook.sh"),
            (assets::WINDSURF_HOOK_SH, SHELL_HOOK_PLACEHOLDERS),
        ),
        candidate(
            "gemini-cli",
            "user",
            gemini_home.join(".gemini/hooks/tirith-security-guard-gemini.py"),
            (assets::GEMINI_HOOK_PY, VERBATIM),
        ),
        candidate(
            "kiro",
            "user",
            home.join(".kiro/hooks/kiro-hook.py"),
            (assets::KIRO_HOOK_PY, VERBATIM),
        ),
        candidate(
            "openclaw",
            "user",
            openclaw_user.join("extensions/tirith-security/index.ts"),
            (assets::OPENCLAW_GUARD_TS, VERBATIM),
        ),
        candidate(
            "cline",
            "user",
            cline_hook_artifact(home).with_file_name("tirith-check.py"),
            check_py,
        ),
    ]);
    for (tool, path) in [
        (
            "pi-cli",
            crate::cli::setup::pi_cli_user_guard_path(home).ok(),
        ),
        (
            "prime-agent",
            crate::cli::setup::prime_agent_user_guard_path(home).ok(),
        ),
        ("omp", crate::cli::setup::omp_user_guard_path(home).ok()),
    ] {
        if let Some(path) = path {
            candidates.push(candidate(tool, "user", path, pi_guard));
        }
    }
    #[cfg(unix)]
    candidates.extend([
        candidate(
            "grok-build",
            "user",
            agents::grok_home(home).join("hooks/tirith-check.py"),
            check_py,
        ),
        candidate(
            "openhands",
            "user",
            home.join(".openhands/hooks/tirith-check.py"),
            check_py,
        ),
    ]);
    candidates
}

/// The Pi-family hosts that share one guard; its integration placeholder
/// names one of them.
const PI_FAMILY_INTEGRATIONS: &[&str] = &["pi-cli", "prime-agent", "omp"];

/// Whether `installed` is exactly `template` with each placeholder replaced by
/// one consistent value of the shape setup renders (see
/// [`placeholder_value_is_valid`]); every other byte must match the embedded
/// asset.
#[cfg(test)]
fn rendered_asset_matches(installed: &str, template: &str, placeholders: &[&str]) -> bool {
    rendered_adapter_matches(None, installed, template, placeholders)
}

/// [`rendered_asset_matches`] for one host: a Pi-family guard must also name
/// `tool` as its integration.
fn rendered_adapter_matches(
    tool: Option<&str>,
    installed: &str,
    template: &str,
    placeholders: &[&str],
) -> bool {
    rendered_placeholder_values(installed, template, placeholders).is_some_and(|values| {
        values.iter().zip(placeholders).all(|(value, placeholder)| {
            value.is_none_or(|value| placeholder_value_is_valid(placeholder, value, tool))
        })
    })
}

/// The value each placeholder was rendered with, when `installed` is
/// `template` with every placeholder replaced by one consistent single-line
/// value; `None` when any other byte differs.
fn rendered_placeholder_values<'a>(
    installed: &'a str,
    template: &str,
    placeholders: &[&str],
) -> Option<Vec<Option<&'a str>>> {
    let mut literals = Vec::new();
    let mut slots = Vec::new();
    let mut rest = template;
    loop {
        let next = placeholders
            .iter()
            .enumerate()
            .filter_map(|(index, placeholder)| rest.find(placeholder).map(|at| (at, index)))
            .min();
        let Some((at, index)) = next else {
            literals.push(rest);
            break;
        };
        literals.push(&rest[..at]);
        slots.push(index);
        rest = &rest[at + placeholders[index].len()..];
    }
    let mut remaining = installed.strip_prefix(literals[0])?;
    let mut values: Vec<Option<&str>> = vec![None; placeholders.len()];
    for (position, (slot, literal)) in slots.iter().zip(&literals[1..]).enumerate() {
        let last = position + 1 == slots.len();
        let value_end = if last {
            remaining.strip_suffix(literal).map(str::len)
        } else if literal.is_empty() {
            None
        } else {
            remaining.find(literal)
        }?;
        let value = &remaining[..value_end];
        if value.contains('\n') || values[*slot].is_some_and(|previous| previous != value) {
            return None;
        }
        values[*slot] = Some(value);
        remaining = &remaining[value_end + literal.len()..];
    }
    remaining.is_empty().then_some(values)
}

/// Whether a substituted placeholder value has the shape setup writes. Any
/// single line used to be accepted, so a tampered line (a command appended
/// after the interpreter path, say) was reported as a current adapter.
fn placeholder_value_is_valid(placeholder: &str, value: &str, tool: Option<&str>) -> bool {
    match placeholder {
        // Substituted raw into `"${TIRITH_BIN:-...}"` and a comment: a bare
        // `tirith` or an absolute path, with nothing the double-quoted
        // expansion would interpret or end at. A backslash is literal there
        // unless it precedes one of those characters, another backslash, or
        // the closing `}` (a trailing `\` escapes it and the hook no longer
        // parses), so a Windows path such as `C:\Program Files\...` stays
        // valid.
        "__TIRITH_BIN__" => {
            (value == "tirith" || std::path::Path::new(value).is_absolute())
                && !value
                    .chars()
                    .any(|c| matches!(c, '"' | '$' | '`' | '}' | '\r' | '\n'))
                && !value.ends_with('\\')
                && !value.contains("\\\\")
        }
        // `TIRITH_PYTHON=<shell_quote(absolute interpreter)>`.
        "__TIRITH_PYTHON__" => decode_setup_shell_quoted(value)
            .is_some_and(|python| std::path::Path::new(&python).is_absolute()),
        // JSON string literals in the Pi-family guard.
        "\"__TIRITH_BIN__\"" => canonical_json_string(value)
            .is_some_and(|binary| std::path::Path::new(&binary).is_absolute()),
        "\"__TIRITH_INTEGRATION__\"" => {
            canonical_json_string(value).is_some_and(|integration| match tool {
                Some(tool) => integration == tool,
                None => PI_FAMILY_INTEGRATIONS.contains(&integration.as_str()),
            })
        }
        _ => false,
    }
}

/// Decode a value setup quoted with `shell_quote(value, "bash")`, only when
/// quoting the decoded text reproduces it exactly.
fn decode_setup_shell_quoted(value: &str) -> Option<String> {
    let decoded = if value.len() >= 2 && value.starts_with('\'') && value.ends_with('\'') {
        value[1..value.len() - 1].replace("'\\''", "'")
    } else {
        value.to_string()
    };
    (!decoded.contains(['\n', '\r']) && crate::cli::setup::shell_quote(&decoded, "bash") == value)
        .then_some(decoded)
}

/// Decode a JSON string literal only in the exact form `serde_json` writes it.
fn canonical_json_string(value: &str) -> Option<String> {
    let decoded: String = serde_json::from_str(value).ok()?;
    (serde_json::to_string(&decoded).ok()? == value).then_some(decoded)
}

fn adapter_remedy(tool: &str, scope: &str, setup_dir: Option<&std::path::Path>) -> String {
    let setup = format!("tirith setup {tool} --scope {scope} --force");
    match setup_dir.and_then(std::path::Path::to_str) {
        Some(dir) => format!(
            "cd {} && {setup}",
            crate::cli::setup::shell_quote(dir, "bash")
        ),
        None => setup,
    }
}

/// Report every installed agent hook adapter, current or stale. Paths shared by
/// two scopes (a project rooted at HOME) are reported once, as user scope.
fn gather_agent_adapters_with(
    home: &std::path::Path,
    cwd: Option<&std::path::Path>,
) -> Vec<AgentAdapterReport> {
    let mut reports: Vec<AgentAdapterReport> = Vec::new();
    for candidate in agent_adapter_candidates(home, cwd) {
        let AdapterCandidate {
            tool,
            scope,
            path,
            template: (template, placeholders),
            setup_dir,
        } = candidate;
        let start = agents::hook_start(tool, scope, &path, home);
        let shared = agents::shares_settings(tool);
        // A registration without its script is an install that broke, too.
        if std::fs::symlink_metadata(&path).is_err()
            && !(shared && start != HookStart::No)
            && !agents::has_own_registration(tool, scope, &path, home)
        {
            continue;
        }
        let matches = read_hook_text(&path).is_some_and(|installed| {
            rendered_adapter_matches(Some(tool), &installed, template, placeholders)
        });
        let note = if tool == "claude-code" {
            agents::claude_obstacle(scope, &path, home)
        } else {
            None
        };
        let state = if note.is_some() || (shared && start == HookStart::No) {
            AdapterState::NotStarted
        } else if matches && start == HookStart::Yes {
            AdapterState::Current
        } else {
            AdapterState::Stale
        };
        let path = path.display().to_string();
        let report = AgentAdapterReport {
            tool,
            scope,
            remedy: (state != AdapterState::Current && note.is_none())
                .then(|| adapter_remedy(tool, scope, setup_dir.as_deref())),
            note,
            setup_dir: setup_dir.map(|dir| dir.display().to_string()),
            path,
            state,
            needs_settings: shared && start != HookStart::Yes,
        };
        match reports
            .iter_mut()
            .find(|existing| existing.tool == tool && existing.path == report.path)
        {
            Some(existing) => *existing = report,
            None => reports.push(report),
        }
    }
    reports
}

/// The coding agents in the human report: what is missing first, then who has
/// only Tirith's tools, then every installed hook.
fn agent_lines(agents: &[AgentStatus], adapters: &[AgentAdapterReport]) -> String {
    use std::fmt::Write as _;

    let mut out = String::new();
    let mut section = |label: &str, rows: Vec<(String, Option<String>)>| {
        for (index, (row, next)) in rows.into_iter().enumerate() {
            let label = if index == 0 { label } else { "" };
            let _ = writeln!(out, "  {label:<13} {row}");
            if let Some(next) = next {
                let _ = writeln!(out, "                {next}");
            }
        }
    };
    let named = |agent: &AgentStatus| format!("{} ({})", agent.name, agent.scope_text());
    let next = |agent: &AgentStatus| {
        let command = agent.command_text()?;
        Some(if agent.needs_project {
            command
        } else {
            format!("run {command}")
        })
    };
    let missing = agents
        .iter()
        .filter(|agent| agent.state == AgentState::NotSetUp)
        .map(|agent| {
            let limit = match agent.reach {
                AgentReach::OnRequest => {
                    "it can use Tirith's tools, but has no hook for every command"
                }
                AgentReach::EveryCommand => "Tirith does not check its commands",
            };
            (format!("{} — {limit}", named(agent)), next(agent))
        });
    section("not set up:", missing.collect());
    let tools_only = agents
        .iter()
        .filter(|agent| agent.reach == AgentReach::OnRequest && agent.state == AgentState::SetUp)
        .map(|agent| (format!("{} — {}", named(agent), TOOLS_ONLY), None));
    section("agent tools:", tools_only.collect());
    let hooks = adapters.iter().map(|adapter| {
        let run = |reason: &str| {
            adapter
                .remedy
                .as_ref()
                .map(|remedy| format!("{reason}; run `{remedy}`"))
        };
        let (state, reason) = match adapter.state {
            AdapterState::Current => ("current", None),
            AdapterState::Stale => (
                "STALE",
                run("it is not from this release of Tirith, or a part of it is missing"),
            ),
            AdapterState::NotStarted => (
                "NOT STARTED",
                adapter
                    .note
                    .map(str::to_string)
                    .or_else(|| run("the agent's own settings do not start it")),
            ),
        };
        let row = format!(
            "{} ({}): {state} — {}",
            adapter.tool, adapter.scope, adapter.path
        );
        (row, reason)
    });
    // A hook can be broken where its script is not even there.
    let broken = agents
        .iter()
        .filter(|agent| agent.state == AgentState::Outdated)
        .filter(|agent| !adapters.iter().any(|adapter| adapter.tool == agent.tool))
        .map(|agent| {
            let row = format!("{} ({}): BROKEN", agent.tool, agent.scope);
            (row, next(agent))
        });
    section("agent hooks:", hooks.chain(broken).collect());
    out
}

fn gather_agent_adapters() -> Vec<AgentAdapterReport> {
    let Some(home) = home::home_dir() else {
        return Vec::new();
    };
    let cwd = std::env::current_dir().ok();
    gather_agent_adapters_with(&home, cwd.as_deref())
}

const MAX_DOCTOR_HOOK_BYTES: u64 = 1024 * 1024;

/// Read a hook artifact without following its final path component and without
/// allowing FIFOs, devices, or oversized files to stall Doctor.
fn read_hook_text(path: &std::path::Path) -> Option<String> {
    let bytes = tirith_core::util::read_text_no_follow_capped(path, MAX_DOCTOR_HOOK_BYTES).ok()?;
    String::from_utf8(bytes).ok()
}

fn hook_adapter_is_current(path: &std::path::Path) -> bool {
    tirith_core::util::read_text_no_follow_capped(path, MAX_DOCTOR_HOOK_BYTES)
        .is_ok_and(|bytes| bytes == crate::assets::TIRITH_CHECK_PY.as_bytes())
}

fn rendered_const_string(content: &str, name: &str) -> Option<String> {
    let prefix = format!("const {name} = ");
    let value = content
        .lines()
        .find_map(|line| line.trim().strip_prefix(&prefix))?
        .strip_suffix(';')?;
    serde_json::from_str(value).ok()
}

fn pi_family_guard_is_effective(name: &str, content: &str) -> bool {
    content.contains("tool_call")
        && rendered_const_string(content, "TIRITH_BIN")
            .is_some_and(|binary| std::path::Path::new(&binary).is_absolute())
        && rendered_const_string(content, "TIRITH_INTEGRATION").as_deref() == Some(name)
}

fn grok_hook_is_effective(path: &std::path::Path, content: &str) -> bool {
    let Ok(value) = serde_json::from_str::<serde_json::Value>(content) else {
        return false;
    };
    let protocol_ok = value
        .pointer("/hooks/PreToolUse/0/hooks/0/env/TIRITH_HOOK_PROTOCOL")
        .and_then(serde_json::Value::as_str)
        == Some("grok-build");
    let Some(command) = value
        .pointer("/hooks/PreToolUse/0/hooks/0/command")
        .and_then(serde_json::Value::as_str)
    else {
        return false;
    };
    let Some(adapter) = path.parent().map(|dir| dir.join("tirith-check.py")) else {
        return false;
    };
    let Some(adapter_text) = adapter.to_str() else {
        return false;
    };
    let expected_adapter = crate::cli::setup::shell_quote(adapter_text, "bash");
    let interpreter = command
        .strip_suffix(&expected_adapter)
        .and_then(|prefix| prefix.strip_suffix(' '));
    let interpreter_is_absolute = interpreter.is_some_and(|python| {
        python.starts_with('/') || (python.starts_with("'/") && python.ends_with('\''))
    });
    protocol_ok && interpreter_is_absolute && hook_adapter_is_current(&adapter)
}

fn classify_hook_candidate(
    name: &str,
    artifact: &std::path::Path,
    host_marker: &std::path::Path,
) -> Option<HookInstallState> {
    if hook_artifact_is_effective(name, artifact) {
        return Some(HookInstallState::Effective);
    }
    if std::fs::symlink_metadata(artifact).is_ok() {
        return Some(HookInstallState::Broken);
    }
    if std::fs::symlink_metadata(host_marker).is_ok_and(|metadata| metadata.is_dir()) {
        return Some(HookInstallState::Absent);
    }
    None
}

/// Whether a Tirith-owned hook artifact is installed in a form the host can
/// load and that actually reaches Tirith. Presence alone proves neither.
/// The Windows variant: no executable bit, and the Cline hook is a `.ps1` that
/// must carry the protocol and the adapter reference.
#[cfg(windows)]
fn hook_artifact_is_effective(name: &str, path: &std::path::Path) -> bool {
    let Some(content) = read_hook_text(path) else {
        return false;
    };
    match name {
        "pi-cli" | "prime-agent" | "omp" => pi_family_guard_is_effective(name, &content),
        "cline" => {
            let single_quoted_assignment = |prefix: &str| {
                content.lines().find_map(|line| {
                    line.trim()
                        .strip_prefix(prefix)
                        .and_then(|value| value.strip_suffix('\''))
                        .map(|value| value.replace("''", "'"))
                })
            };
            let pinned_python = single_quoted_assignment("$pythonPath = '");
            let pinned_tirith = single_quoted_assignment("$env:TIRITH_BIN = '");
            let Some(adapter) = path.parent().map(|dir| dir.join("tirith-check.py")) else {
                return false;
            };
            let Some(adapter_text) = adapter.to_str() else {
                return false;
            };
            let adapter_literal = format!("'{}'", adapter_text.replace('\'', "''"));
            content
                .lines()
                .any(|line| line.trim() == "$env:TIRITH_HOOK_PROTOCOL = 'cline'")
                && content.lines().any(|line| {
                    line.trim() == format!("$decision = $raw | & $pythonPath {adapter_literal}")
                })
                && !content.contains("__TIRITH_BIN__")
                && !content.contains("__PYTHON_BIN__")
                && !content.contains("__ADAPTER_PATH__")
                && pinned_python
                    .as_deref()
                    .is_some_and(|python| std::path::Path::new(python).is_absolute())
                && pinned_tirith
                    .as_deref()
                    .is_some_and(|tirith| std::path::Path::new(tirith).is_absolute())
                && hook_adapter_is_current(&adapter)
        }
        "grok-build" => grok_hook_is_effective(path, &content),
        // OpenHands hooks are POSIX-only (the wrapper is a #!/bin/sh script).
        _ => false,
    }
}

#[cfg(unix)]
fn posix_wrapper_execs_pinned_python(path: &std::path::Path, protocol: &str) -> bool {
    use std::os::unix::fs::PermissionsExt;
    let executable = std::fs::symlink_metadata(path)
        .map(|meta| meta.file_type().is_file() && meta.permissions().mode() & 0o111 != 0)
        .unwrap_or(false);
    let Some(content) = read_hook_text(path) else {
        return false;
    };
    let Some(adapter) = path.parent().map(|dir| dir.join("tirith-check.py")) else {
        return false;
    };
    let Some(adapter_text) = adapter.to_str() else {
        return false;
    };
    let expected_adapter = crate::cli::setup::shell_quote(adapter_text, "bash");
    let lines: Vec<_> = content.lines().map(str::trim_start).collect();
    let pinned_binary = lines.iter().find_map(|line| {
        line.strip_prefix("TIRITH_BIN=")
            .and_then(|value| value.strip_suffix(" \\"))
            .and_then(setup_shell_path)
    });
    let protocol_assignment = format!(
        "TIRITH_HOOK_PROTOCOL={} \\",
        crate::cli::setup::shell_quote(protocol, "bash")
    );
    let protocol_reaches_exec = lines
        .windows(2)
        .any(|pair| pair[0] == protocol_assignment && pair[1].starts_with("exec "));
    let pinned_python = lines.iter().find_map(|line| {
        line.trim_start()
            .strip_prefix("exec ")?
            .strip_suffix(&expected_adapter)
            .and_then(|python| python.strip_suffix(' '))
            .and_then(setup_shell_path)
    });
    // The wrapper must be exactly what this release's setup writes for those
    // pinned paths. An earlier wrapper lacks the missing-interpreter guard, so
    // a moved interpreter would let the host run the tool unchecked.
    let current_wrapper = match (&pinned_binary, &pinned_python) {
        (Some(binary), Some(python)) => match (binary.to_str(), python.to_str()) {
            (Some(binary), Some(python)) => {
                crate::cli::setup::pre_tool_use_wrapper(protocol, binary, python, &adapter)
                    .is_ok_and(|expected| expected == content)
            }
            _ => false,
        },
        _ => false,
    };
    executable
        && pinned_python.is_some()
        && pinned_binary.is_some()
        && protocol_reaches_exec
        && current_wrapper
        && !content.contains("__TIRITH_PYTHON__")
        && hook_adapter_is_current(&adapter)
}

#[cfg(unix)]
fn setup_shell_path(command: &str) -> Option<std::path::PathBuf> {
    let decoded = if command.starts_with('\'') && command.ends_with('\'') && command.len() >= 2 {
        command[1..command.len() - 1].replace("'\\''", "'")
    } else {
        command.to_string()
    };
    if crate::cli::setup::shell_quote(&decoded, "bash") != command {
        return None;
    }
    let path = std::path::PathBuf::from(decoded);
    path.is_absolute().then_some(path)
}

#[cfg(unix)]
fn hook_artifact_is_effective(name: &str, path: &std::path::Path) -> bool {
    let Some(content) = read_hook_text(path) else {
        return false;
    };
    match name {
        // The shared Pi-family guard: a rendered copy names its host and its
        // binary; a copy still carrying a placeholder was never substituted.
        "pi-cli" | "prime-agent" | "omp" => pi_family_guard_is_effective(name, &content),
        // Cline runs the file directly, so it must be executable and must exec
        // the adapter it was installed beside.
        "cline" => posix_wrapper_execs_pinned_python(path, "cline"),
        // Grok's hook config must select the Grok wire protocol.
        "grok-build" => grok_hook_is_effective(path, &content),
        // OpenHands: a `pre_tool_use` entry whose command is the Tirith wrapper,
        // and that wrapper must exist and be executable, since the host runs it
        // through a shell and proceeds if it cannot.
        "openhands" => {
            let Ok(value) = serde_json::from_str::<serde_json::Value>(&content) else {
                return false;
            };
            let Some(entries) = value
                .get("pre_tool_use")
                .and_then(serde_json::Value::as_array)
            else {
                return false;
            };
            entries.iter().any(|entry| {
                entry
                    .get("hooks")
                    .and_then(serde_json::Value::as_array)
                    .is_some_and(|hooks| {
                        hooks.iter().any(|hook| {
                            hook.get("command")
                                .and_then(serde_json::Value::as_str)
                                .and_then(setup_shell_path)
                                .filter(|wrapper| {
                                    wrapper.file_name().and_then(|name| name.to_str())
                                        == Some("tirith-pre-tool-use")
                                })
                                .map(|wrapper| {
                                    posix_wrapper_execs_pinned_python(&wrapper, "openhands")
                                })
                                .unwrap_or(false)
                        })
                    })
            })
        }
        _ => false,
    }
}

fn bash_safe_mode_active() -> bool {
    tirith_core::policy::state_dir()
        .map(|d| d.join("bash-safe-mode").exists())
        .unwrap_or(false)
}

/// Truthy values the bash hook accepts for `TIRITH_BASH_*` booleans: `1`,
/// `true`, `yes`, `on` (case-insensitive).
fn env_is_truthy(s: &str) -> bool {
    matches!(
        s.trim().to_ascii_lowercase().as_str(),
        "1" | "true" | "yes" | "on"
    )
}

/// Whether the Bash section should explain how to enable blocking preexec.
/// Enter mode is available only with a fresh positive self-test. An explicit
/// or effective preexec mode still needs the guidance even when that cached
/// Enter verdict is positive.
fn bash_blocking_remediation_needed(
    requested_mode: Option<&str>,
    effective_mode: Option<&str>,
    enter_capability: Option<&str>,
    enter_capability_fresh: Option<bool>,
) -> bool {
    let preexec_selected = requested_mode
        .into_iter()
        .chain(effective_mode)
        .any(|mode| mode.eq_ignore_ascii_case("preexec"));
    let enter_is_proven = matches!(
        (enter_capability, enter_capability_fresh),
        (Some("works"), Some(true))
    );
    preexec_selected || !enter_is_proven
}

/// How to get blocking in a Bash that only warns now, when it takes no more than
/// this: `Some` lines to print. The caller has other advice for the rest.
#[cfg(unix)]
fn bash_blocks_after_a_restart() -> Option<&'static [&'static str]> {
    use crate::cli::bash_capability::{read_cache, same_bash, NextTerminal, WarnsBecause};
    let running = crate::cli::init::detect_shell_identity().executable?;
    if !same_bash(&running, std::path::Path::new(&read_cache()?.bash_path)) {
        return None;
    }
    match NextTerminal::expected() {
        // This one started before the self-test had an answer.
        NextTerminal::Blocks => Some(&[
            "start this Bash again, for example in a new terminal.",
            "Blocking works in it.",
        ]),
        NextTerminal::WarnsOnly(WarnsBecause::Ssh) => Some(&[
            "over SSH Tirith only warns, unless you put",
            "'export TIRITH_BASH_MODE=enter' before the",
            "'eval \"$(tirith init --shell bash)\"' line. Then",
            "start a new shell.",
        ]),
        _ => None,
    }
}

#[cfg(not(unix))]
fn bash_blocks_after_a_restart() -> Option<&'static [&'static str]> {
    None
}

/// True when a persisted bash safe-mode flag is overridden by
/// `TIRITH_BASH_MODE=enter` (so the hook re-attempts enter mode despite the
/// recorded failure). Case-sensitive — mirrors the hook's `== "enter"` test.
fn safe_mode_overridden_by_env(bash_safe_mode: bool, requested_mode: Option<&str>) -> bool {
    bash_safe_mode && requested_mode == Some("enter")
}

/// Findings hidden by the current paranoia level.
#[derive(Debug, Clone, serde::Serialize)]
struct DetectionGapInfo {
    audit_history_truncated: bool,
    total_commands: usize,
    blocked: usize,
    warned: usize,
    records_analyzed: usize,
    records_with_raw: usize,
    records_without_raw: usize,
    total_findings: usize,
    raw_total_findings: usize,
    hidden_findings: usize,
    hidden_top_rules: Vec<(String, usize)>,
    current_paranoia: u8,
}

/// Analyze the last 7 days of audit data for detection coverage gaps. For each
/// verdict with `raw_rule_ids`, computes the multiset diff (raw minus effective)
/// to find rules paranoia filtering suppressed; legacy records lacking
/// `raw_rule_ids` are counted but skipped in the delta.
fn check_detection_gaps(current_paranoia: u8) -> Option<DetectionGapInfo> {
    let data_dir = tirith_core::policy::data_dir()?;
    let log_path = data_dir.join("log.jsonl");
    if !log_path.exists() {
        return None;
    }

    // repo-0479: bounded tail read — a huge audit log must not hang doctor.
    let read_result = match tirith_core::audit_aggregator::read_log_tail(&log_path, 10_000) {
        Ok(r) => r,
        Err(e) => {
            eprintln!(
                "tirith: doctor: cannot read audit log {}: {e}",
                log_path.display()
            );
            return None;
        }
    };
    if read_result.records.is_empty() {
        return None;
    }

    let seven_days_ago = jiff::Timestamp::now()
        .checked_sub(jiff::SignedDuration::from_hours(7 * 24))
        .ok()?;
    let since_str = tirith_core::utc::rfc3339(seven_days_ago);

    let filter = tirith_core::audit_aggregator::AuditFilter {
        since: Some(since_str),
        entry_type: Some("verdict".to_string()),
        ..Default::default()
    };
    let verdicts =
        match tirith_core::audit_aggregator::try_filter_records(&read_result.records, &filter) {
            Ok(records) => records,
            Err(e) => {
                eprintln!("tirith: doctor: detection coverage unavailable: {e}");
                return None;
            }
        };
    if verdicts.is_empty() {
        return None;
    }

    let total_commands = verdicts.len();
    let blocked = verdicts
        .iter()
        .filter(|r| r.action.eq_ignore_ascii_case("Block"))
        .count();
    let warned = verdicts
        .iter()
        .filter(|r| {
            r.action.eq_ignore_ascii_case("Warn") || r.action.eq_ignore_ascii_case("WarnAck")
        })
        .count();

    let mut records_with_raw = 0usize;
    let mut records_without_raw = 0usize;
    let mut total_findings = 0usize;
    // Scoped to records with raw data; legacy pre-upgrade rows are excluded.
    let mut raw_total_findings_analyzed = 0usize;
    let mut hidden_findings = 0usize;
    let mut hidden_rule_counts: HashMap<String, usize> = HashMap::new();

    for record in &verdicts {
        total_findings += record.rule_ids.len();

        match record.raw_rule_ids {
            Some(ref raw_ids) => {
                records_with_raw += 1;
                raw_total_findings_analyzed += raw_ids.len();

                // Multiset diff (raw minus effective): an unmatched raw entry
                // was suppressed by paranoia filtering.
                let mut effective_counts: HashMap<&str, u32> = HashMap::new();
                for rid in &record.rule_ids {
                    *effective_counts.entry(rid.as_str()).or_insert(0) += 1;
                }
                for raw_rid in raw_ids {
                    match effective_counts.get_mut(raw_rid.as_str()) {
                        Some(count) if *count > 0 => {
                            *count -= 1;
                        }
                        _ => {
                            hidden_findings += 1;
                            *hidden_rule_counts.entry(raw_rid.clone()).or_insert(0) += 1;
                        }
                    }
                }
            }
            None => {
                records_without_raw += 1;
            }
        }
    }

    let records_analyzed = records_with_raw;

    let mut hidden_top_rules: Vec<(String, usize)> = hidden_rule_counts.into_iter().collect();
    hidden_top_rules.sort_by_key(|r| std::cmp::Reverse(r.1));
    hidden_top_rules.truncate(5);

    Some(DetectionGapInfo {
        audit_history_truncated: read_result.truncated,
        total_commands,
        blocked,
        warned,
        records_analyzed,
        records_with_raw,
        records_without_raw,
        total_findings,
        raw_total_findings: raw_total_findings_analyzed,
        hidden_findings,
        hidden_top_rules,
        current_paranoia,
    })
}

#[derive(serde::Serialize)]
struct DoctorInfo {
    protection_evidence: crate::cli::protection_evidence::ProtectionEvidence,
    audit_recording: super::audit_health::AuditHealth,
    package_approval: super::package_approval_authority::PackageApprovalAvailability,
    /// Whether this terminal's loaded hook was registered by this executable.
    /// Loaded-hook evidence only, never blocking proof.
    hook_freshness: super::hook_freshness::HookFreshnessReport,
    version: String,
    binary_path: String,
    detected_shell: String,
    interactive: bool,
    hook_dir: Option<String>,
    hook_source: super::init::HookSource,
    hooks_materialized: bool,
    shell_profile: Option<String>,
    hook_configured: bool,
    bash_safe_mode: bool,
    /// Requested bash mode from `TIRITH_BASH_MODE` env var (empty = default).
    #[serde(skip_serializing_if = "Option::is_none")]
    bash_requested_mode: Option<String>,
    /// Requested preexec enforcement from `TIRITH_BASH_PREEXEC_ENFORCE` env var.
    #[serde(skip_serializing_if = "Option::is_none")]
    bash_requested_enforce: Option<String>,
    /// Require-enter strict mode from `TIRITH_BASH_REQUIRE_ENTER` env var.
    #[serde(skip_serializing_if = "Option::is_none")]
    bash_requested_require_enter: Option<String>,
    /// Effective bash mode exported by the hook (`TIRITH_BASH_EFFECTIVE_MODE`).
    /// Inherited diagnostic only; absence does not prove missing activation.
    #[serde(skip_serializing_if = "Option::is_none")]
    bash_effective_mode: Option<String>,
    /// Effective protection exported by the hook (`TIRITH_BASH_EFFECTIVE_PROTECTION`).
    #[serde(skip_serializing_if = "Option::is_none")]
    bash_effective_protection: Option<String>,
    /// Raw reported `TIRITH_STATUS` (`blocks` / `warn-only` / `degraded` / `off`).
    /// An inherited marker cannot verify blocking or current activation.
    #[serde(skip_serializing_if = "Option::is_none")]
    tirith_status: Option<String>,
    /// Cached bash enter-mode capability verdict from the last self-test
    /// (`works` / `broken` / `inconclusive`); absent if never run.
    #[serde(skip_serializing_if = "Option::is_none")]
    bash_enter_capability: Option<String>,
    /// Whether the cached verdict is for the running bash — `false` means stale
    /// (a different bash) and the hook ignores it.
    #[serde(skip_serializing_if = "Option::is_none")]
    bash_enter_capability_fresh: Option<bool>,
    /// Human-readable reason recorded with the cached capability verdict.
    #[serde(skip_serializing_if = "Option::is_none")]
    bash_enter_capability_reason: Option<String>,
    /// The tirith version that wrote the cached capability verdict (diagnostic
    /// only — not part of freshness; see `cli::bash_capability`).
    #[serde(skip_serializing_if = "Option::is_none")]
    bash_enter_capability_tirith_version: Option<String>,
    policy_paths: Vec<String>,
    policy_root_env: Option<String>,
    data_dir: Option<String>,
    log_path: Option<String>,
    last_trigger_path: Option<String>,
    /// Whether cloaking detection is available on this platform (Unix-only, ADR-8).
    cloaking_available: bool,
    /// Whether webhook dispatch is available on this platform (Unix-only, ADR-8).
    webhooks_available: bool,
    /// Other `tirith` binaries found on PATH that shadow or conflict with this one.
    shadow_binaries: Vec<String>,
    /// Installed agent hook adapters and whether each matches this binary's
    /// embedded asset; a stale adapter predates this release's checks.
    agent_adapters: Vec<AgentAdapterReport>,
    /// Every coding agent found here, with the command that sets it up.
    agents: Vec<AgentStatus>,
    /// The version of a running daemon that this program does not use.
    outdated_daemon: Option<String>,
    /// Why the detected shell does not start Tirith, when there is more to say
    /// than that its start-up file does not name it.
    #[serde(skip_serializing_if = "Option::is_none")]
    shell_setup_note: Option<String>,
    /// The command that makes the detected shell start Tirith.
    #[serde(skip_serializing_if = "Option::is_none")]
    shell_setup_command: Option<String>,
    /// Detection gap analysis from audit log data.
    #[serde(skip_serializing_if = "Option::is_none")]
    detection_gaps: Option<DetectionGapInfo>,
    /// Threat intelligence database status.
    #[serde(skip_serializing_if = "Option::is_none")]
    threat_db: Option<ThreatDbDoctorInfo>,
    /// M10 ch5 — opt-in anomaly-baseline status. Always present; `enabled`
    /// reflects `policy.baseline_enabled`.
    baseline: BaselineDoctorInfo,
    /// Stack E (E5) — runtime-containment capsule coverage for this host: the
    /// selected backend and the per-capability flags it can actually enforce, so
    /// an operator sees whether enforcing surfaces (`pkg install`, the contained
    /// gateway) would work here or fail closed.
    capsule: crate::cli::capsule::CapsuleDoctorInfo,
}

/// M10 ch5 — anomaly-baseline status: enabled flag, in-window observation
/// count, and the early-baseline-mode flag (risk #2: signal not meaningful
/// until ~30 observations).
#[derive(Debug, Clone, serde::Serialize)]
struct BaselineDoctorInfo {
    /// `policy.baseline_enabled` (opt-in; default false).
    enabled: bool,
    /// In-window observation count.
    total_observations: usize,
    /// `true` while `total_observations < EARLY_BASELINE_ENTRIES` (~30).
    early_baseline_mode: bool,
}

#[derive(Debug, Clone, serde::Serialize)]
pub(crate) struct ThreatDbDoctorInfo {
    pub(crate) installed: bool,
    path: Option<String>,
    age_hours: Option<f64>,
    total_entries: Option<u32>,
    signature_valid: Option<bool>,
    stale: bool,
    error: Option<String>,
}

impl ThreatDbDoctorInfo {
    /// One line for a person who is setting Tirith up.
    pub(crate) fn summary(&self) -> String {
        if !self.installed {
            return "not downloaded yet".into();
        }
        if self.error.is_some() || self.signature_valid == Some(false) {
            return "cannot be used; download it again with `tirith threat-db update --force`"
                .into();
        }
        let entries = self.total_entries.unwrap_or_default();
        match self.age_hours {
            Some(age) if age >= 48.0 => {
                format!("{entries} entries, {:.0} days old", age / 24.0)
            }
            Some(age) => format!("{entries} entries, {age:.0} hours old"),
            None => format!("{entries} entries"),
        }
    }
}

/// The threat database on this computer, judged by the account's own settings.
pub(crate) fn installed_threat_db() -> Option<ThreatDbDoctorInfo> {
    gather_threat_db_info(
        tirith_core::policy::Policy::discover_partial(None)
            .threat_intel
            .auto_update_hours,
    )
}

/// Minimal, stable status payload for `tirith doctor --quick --format json` —
/// the contract the VS Code extension polls (~30s; see `docs/doctor-modes.md`):
/// three status fields + a `schema_version`. Built by `gather_quick_info`,
/// which touches ONLY cheap sources.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub(crate) struct QuickDoctorInfo {
    /// Schema version for the polled shape; bumped only on a breaking change.
    pub(crate) schema_version: u32,
    /// Legacy reported mode from inherited environment, using the SAME vocabulary as
    /// `tirith prompt-status`: `guarded` (blocking), `warn-only`, `degraded`,
    /// `off`; unknown values passed through verbatim.
    pub(crate) protection_mode: String,
    /// The single policy file the engine would load (local discovery only), or
    /// `null` when none is discovered. Existence-based — never a network fetch.
    pub(crate) policy_path_used: Option<String>,
    /// Whether the shell hook is configured in the detected shell's profile
    /// (mirrors the full report's `hook_configured`).
    pub(crate) hook_configured: bool,
    pub(crate) protection_evidence: crate::cli::protection_evidence::ProtectionEvidence,
}

/// Gather ONLY the three cheap quick-status fields. The unit-testable seam:
/// must touch nothing expensive — no audit-log read, threat-DB deserialize,
/// baseline read, PATH walk, or bash-capability cache. Fields come from
/// `TIRITH_STATUS`, `discover_local_policy_path`, and `check_shell_profile`.
pub(crate) fn gather_quick_info() -> QuickDoctorInfo {
    let detected_shell = crate::cli::init::detect_shell().to_string();
    let (_profile, hook_configured) = check_shell_profile(&detected_shell, "tirith: doctor:");

    // Prefer the EXPORTED effective-protection signal. A manually-run `tirith
    // status` / `doctor --quick` is an EXTERNAL process, and `TIRITH_STATUS` is
    // deliberately NON-exported (prompt-only), so a protected shell never passes
    // it down — reading it alone makes a protected shell look "off". The bash hook
    // re-exports `TIRITH_BASH_EFFECTIVE_PROTECTION` on state changes. Both are
    // inherited reports, not authenticated current-shell blocking evidence.
    // Fall back to `TIRITH_STATUS` only for a user/shell that does export it.
    let live_protection = std::env::var("TIRITH_BASH_EFFECTIVE_PROTECTION")
        .ok()
        .filter(|s| !s.is_empty())
        .or_else(|| {
            std::env::var("TIRITH_STATUS")
                .ok()
                .filter(|s| !s.is_empty())
        });
    // Shared with `tirith prompt-status` so the two surfaces never drift.
    let protection_mode =
        crate::cli::prompt_status::protection_mode_from_status(live_protection.as_deref());

    let cwd = std::env::current_dir()
        .ok()
        .map(|p| p.display().to_string());
    let policy_path_used = tirith_core::policy::discover_local_policy_path(cwd.as_deref())
        .map(|p| p.display().to_string());

    QuickDoctorInfo {
        schema_version: 1,
        protection_evidence: crate::cli::protection_evidence::gather(
            &protection_mode,
            hook_configured,
        ),
        protection_mode,
        policy_path_used,
        hook_configured,
    }
}

/// `tirith doctor --quick`: fast, read-only status. JSON mode emits the minimal
/// `QuickDoctorInfo`; human mode prints a 2-3 line summary.
fn run_quick(json: bool) -> i32 {
    let info = gather_quick_info();
    if json {
        if !write_json_stdout(&info, "tirith doctor: failed to write JSON output") {
            return 1;
        }
    } else {
        print_quick_human(&info);
    }
    0
}

/// Human-readable 2-3 line summary for `tirith doctor --quick`.
pub(crate) fn print_quick_human(info: &QuickDoctorInfo) {
    println!(
        "  protection:   {} (reported; blocking unverified)",
        info.protection_mode
    );
    println!(
        "  hook:         {}",
        if info.hook_configured {
            "configured"
        } else {
            "NOT CONFIGURED"
        }
    );
    println!(
        "  policy:       {}",
        info.policy_path_used.as_deref().unwrap_or("(none found)")
    );
}

fn gather_info() -> DoctorInfo {
    let binary_path = std::env::current_exe()
        .map(|p| p.display().to_string())
        .unwrap_or_else(|_| "unknown".to_string());

    let detected_shell = crate::cli::init::detect_shell().to_string();
    let interactive = is_terminal::is_terminal(std::io::stderr());

    let (hook_source, hook_dir) = crate::cli::init::find_hook_dir_readonly(&detected_shell);

    let (shell_profile, hook_configured) = check_shell_profile(&detected_shell, "tirith: doctor:");

    let bash_safe_mode = tirith_core::policy::state_dir()
        .map(|d| d.join("bash-safe-mode").exists())
        .unwrap_or(false);

    // Raw env vars the user may have set (requested state).
    let bash_requested_mode = std::env::var("TIRITH_BASH_MODE")
        .ok()
        .filter(|s| !s.is_empty());
    let bash_requested_enforce = std::env::var("TIRITH_BASH_PREEXEC_ENFORCE")
        .ok()
        .filter(|s| !s.is_empty());
    let bash_requested_require_enter = std::env::var("TIRITH_BASH_REQUIRE_ENTER")
        .ok()
        .filter(|s| !s.is_empty());

    // Raw inherited reports; neither presence nor absence proves activation.
    let bash_effective_mode = std::env::var("TIRITH_BASH_EFFECTIVE_MODE")
        .ok()
        .filter(|s| !s.is_empty());
    let bash_effective_protection = std::env::var("TIRITH_BASH_EFFECTIVE_PROTECTION")
        .ok()
        .filter(|s| !s.is_empty());

    // TIRITH_STATUS is normally not exported. Preserve a supplied value as a
    // diagnostic, without treating it as a current-shell observation.
    let tirith_status = std::env::var("TIRITH_STATUS")
        .ok()
        .filter(|s| !s.is_empty());

    let data_dir = tirith_core::policy::data_dir();
    let log_path = data_dir.as_ref().map(|d| d.join("log.jsonl"));
    let last_trigger_path = data_dir.as_ref().map(|d| d.join("last_trigger.json"));

    let policy_cwd = std::env::current_dir()
        .ok()
        .map(|p| p.display().to_string());
    let policy_paths = collect_policy_paths(policy_cwd.as_deref());
    let policy_root_env = std::env::var("TIRITH_POLICY_ROOT").ok();

    let shadow_binaries = super::find_shadow_binaries();
    // All three readouts describe the same local policy. An installed threat
    // database must not turn a diagnostic into a remote fetch and cache write.
    let policy = tirith_core::policy::Policy::discover_partial(None);
    let detection_gaps = check_detection_gaps(policy.paranoia);
    let threat_db = gather_threat_db_info(policy.threat_intel.auto_update_hours);
    let baseline = gather_baseline_info(policy.baseline_enabled);

    // Cached bash enter-mode delivery verdict (issue #111). Read-only here —
    // written by the self-test; this just surfaces it.
    let (
        bash_enter_capability,
        bash_enter_capability_fresh,
        bash_enter_capability_reason,
        bash_enter_capability_tirith_version,
    ) = {
        #[cfg(unix)]
        {
            match crate::cli::bash_capability::read_cache() {
                Some(decision) => {
                    let token = match decision.capability {
                        crate::cli::bash_capability::EnterCapability::Works => "works",
                        crate::cli::bash_capability::EnterCapability::Broken => "broken",
                        crate::cli::bash_capability::EnterCapability::Inconclusive => {
                            "inconclusive"
                        }
                    };
                    let fresh = crate::cli::bash_capability::decision_is_fresh(&decision);
                    let reason = if decision.reason.is_empty() {
                        None
                    } else {
                        Some(decision.reason.clone())
                    };
                    let writer = if decision.tirith_version.is_empty() {
                        None
                    } else {
                        Some(decision.tirith_version.clone())
                    };
                    (Some(token.to_string()), Some(fresh), reason, writer)
                }
                None => (None, None, None, None),
            }
        }
        #[cfg(not(unix))]
        {
            (None, None, None, None)
        }
    };

    let reported_mode = crate::cli::prompt_status::protection_mode_from_status(
        bash_effective_protection
            .as_deref()
            .or(tirith_status.as_deref()),
    );
    let startup = shell_startup(&detected_shell, "tirith: doctor:");
    let hook_configured = hook_configured && startup.state == ShellState::SetUp;
    let shell_setup_command = startup.first_command(&detected_shell);
    DoctorInfo {
        protection_evidence: crate::cli::protection_evidence::gather(
            &reported_mode,
            hook_configured,
        ),
        audit_recording: super::audit_health::read(),
        package_approval: super::package_approval_authority::availability(),
        hook_freshness: super::hook_freshness::gather(),
        version: env!("CARGO_PKG_VERSION").to_string(),
        binary_path,
        detected_shell,
        interactive,
        hook_dir: hook_dir.map(|d| d.display().to_string()),
        hook_source,
        hooks_materialized: hook_source == super::init::HookSource::Materialized,
        shell_profile: shell_profile.map(|p| p.display().to_string()),
        hook_configured,
        bash_safe_mode,
        bash_requested_mode,
        bash_requested_enforce,
        bash_requested_require_enter,
        bash_effective_mode,
        bash_effective_protection,
        tirith_status,
        bash_enter_capability,
        bash_enter_capability_fresh,
        bash_enter_capability_reason,
        bash_enter_capability_tirith_version,
        policy_paths,
        policy_root_env,
        data_dir: data_dir.map(|d| d.display().to_string()),
        log_path: log_path.map(|p| p.display().to_string()),
        last_trigger_path: last_trigger_path.map(|p| p.display().to_string()),
        cloaking_available: cfg!(unix),
        webhooks_available: cfg!(unix),
        shadow_binaries,
        agent_adapters: gather_agent_adapters(),
        agents: agent_statuses(),
        outdated_daemon: super::daemon::outdated_daemon(),
        shell_setup_note: startup.note,
        shell_setup_command,
        detection_gaps,
        threat_db,
        baseline,
        capsule: crate::cli::capsule::gather_doctor_info(),
    }
}

/// M10 ch5 — read the anomaly-baseline status (store + `baseline_enabled`
/// flag; no writes, no env mutation).
fn gather_baseline_info(enabled: bool) -> BaselineDoctorInfo {
    let total = tirith_core::baseline::entry_count();
    BaselineDoctorInfo {
        enabled,
        total_observations: total,
        early_baseline_mode: total < tirith_core::baseline::EARLY_BASELINE_ENTRIES,
    }
}

fn gather_threat_db_info(stale_hours: u64) -> Option<ThreatDbDoctorInfo> {
    use tirith_core::threatdb::ThreatDb;

    let db_path = ThreatDb::default_path()?;
    if !db_path.exists() {
        return Some(ThreatDbDoctorInfo {
            installed: false,
            path: Some(db_path.display().to_string()),
            age_hours: None,
            total_entries: None,
            signature_valid: None,
            stale: true,
            error: None,
        });
    }

    match ThreatDb::load_from_path(&db_path, 0) {
        Ok(db) => {
            let sig_valid = db.verify_signature().is_ok();
            let stats = db.stats();
            let now = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap_or_default()
                .as_secs();
            let age_secs = now.saturating_sub(stats.build_timestamp);
            let age_hours = age_secs as f64 / 3600.0;
            let total = stats.package_count
                + stats.hostname_count
                + stats.ip_count
                + stats.typosquat_count
                + stats.popular_count;

            let is_stale = if stale_hours == 0 {
                false
            } else {
                age_hours > (stale_hours as f64 * 2.0)
            };

            Some(ThreatDbDoctorInfo {
                installed: true,
                path: Some(db_path.display().to_string()),
                age_hours: Some(age_hours),
                total_entries: Some(total),
                signature_valid: Some(sig_valid),
                stale: is_stale,
                error: None,
            })
        }
        Err(e) => Some(ThreatDbDoctorInfo {
            installed: true,
            path: Some(db_path.display().to_string()),
            age_hours: None,
            total_entries: None,
            signature_valid: None,
            stale: true,
            error: Some(format!("{e}")),
        }),
    }
}

// --- Compatibility report (`tirith doctor --compat`) -----------------------
//
// A focused, static shell/terminal compatibility view reusing `gather_info()`,
// plus best-effort detection of co-installed shell tools. It introspects
// nothing about the parent shell's live state — it only consumes what the hook
// exports.

/// One co-installed shell tool that historically interacts with shell hooks.
/// `on_path` / `in_profile` are independent best-effort signals — reported
/// honestly, not claimed as a definite conflict.
#[derive(Debug, Clone, serde::Serialize)]
struct ShellToolPresence {
    name: &'static str,
    /// The tool's binary was found on `PATH`.
    on_path: bool,
    /// The tool's name appeared in the detected shell's profile file(s).
    in_profile: bool,
    /// Why this tool can interact with shell hooks (advisory, not a verdict).
    note: &'static str,
}

/// Shell tools known to install their own preexec/precmd/keymap integrations,
/// which can interleave with tirith's hook. `(binary, note)`.
const KNOWN_SHELL_TOOLS: &[(&str, &str)] = &[
    (
        "atuin",
        "rebinds Enter / Up and installs preexec hooks (history)",
    ),
    ("starship", "installs precmd/preexec prompt hooks"),
    ("fzf", "installs key bindings and a completion widget"),
    ("zoxide", "installs a chpwd/precmd hook (directory jumping)"),
    ("direnv", "installs a precmd/chpwd hook (per-dir env)"),
    ("mise", "installs a precmd/chpwd hook (runtime/env manager)"),
    (
        "asdf",
        "sources shims and shell functions (version manager)",
    ),
];

/// True when `binary` resolves on `PATH` via the shell's own lookup.
fn tool_on_path(binary: &str) -> bool {
    let Some(path) = std::env::var_os("PATH") else {
        return false;
    };
    tool_on_path_from(binary, &path)
}

fn tool_on_path_from(binary: &str, path: &std::ffi::OsStr) -> bool {
    !tirith_core::path_audit::which_all_os(binary, path).is_empty()
}

/// True when `tool` is mentioned in any existing profile file for `shell`.
/// Best-effort: a missing or unreadable profile simply yields `false`.
fn tool_in_profile(tool: &str, profile: Option<&std::path::Path>) -> bool {
    let profile = match profile {
        Some(p) => p,
        None => return false,
    };
    match std::fs::read_to_string(profile) {
        Ok(contents) => contents.contains(tool),
        Err(_) => false,
    }
}

/// Detect co-installed shell tools that interact with hooks. Only tools with
/// at least one positive signal (on PATH or in the profile) are returned.
fn detect_shell_tool_conflicts(profile: Option<&std::path::Path>) -> Vec<ShellToolPresence> {
    KNOWN_SHELL_TOOLS
        .iter()
        .filter_map(|(name, note)| {
            let on_path = tool_on_path(name);
            let in_profile = tool_in_profile(name, profile);
            if on_path || in_profile {
                Some(ShellToolPresence {
                    name,
                    on_path,
                    in_profile,
                    note,
                })
            } else {
                None
            }
        })
        .collect()
}

/// PowerShell hook compatibility for `tirith doctor --compat`. Present only when
/// `pwsh` or `powershell` is on PATH (the outer `Option` carries the "no binary"
/// signal, so no `available` field is needed). Diagnostic only — `tirith init`'s
/// health gate is authoritative.
#[derive(serde::Serialize, Debug, Clone, PartialEq, Eq)]
struct PsCompatInfo {
    /// Resolved binary name — `"pwsh"` (7+) or `"powershell"` (5.1).
    binary: String,
    /// PSReadLine module available to the resolved binary (required for the key
    /// binding). `None` if no binary was found or the probe timed out / errored.
    #[serde(skip_serializing_if = "Option::is_none")]
    psreadline_available: Option<bool>,
    /// `None` for now: the PowerShell hook file has no machine-parseable version
    /// tag yet (TODO: add a `# tirith-hook-version:` comment to
    /// `shell/lib/powershell-hook.ps1`; deferred from M5 — touches all hooks).
    #[serde(skip_serializing_if = "Option::is_none")]
    hook_version_match: Option<bool>,
}

/// Machine-readable compatibility report for `tirith doctor --compat --format json`.
#[derive(serde::Serialize)]
struct CompatReport {
    protection_evidence: crate::cli::protection_evidence::ProtectionEvidence,
    version: String,
    binary_path: String,
    detected_shell: String,
    interactive: bool,
    /// Requested bash mode (`TIRITH_BASH_MODE`); absent = default.
    #[serde(skip_serializing_if = "Option::is_none")]
    bash_requested_mode: Option<String>,
    /// Reported effective bash mode; inherited values do not prove activation.
    #[serde(skip_serializing_if = "Option::is_none")]
    bash_effective_mode: Option<String>,
    /// Effective protection exported by the hook.
    #[serde(skip_serializing_if = "Option::is_none")]
    bash_effective_protection: Option<String>,
    /// Raw reported cross-shell protection status from `TIRITH_STATUS`
    /// (`blocks` / `warn-only` / `degraded` / `off`).
    #[serde(skip_serializing_if = "Option::is_none")]
    tirith_status: Option<String>,
    /// Cached bash enter-mode delivery capability verdict (issue #111).
    #[serde(skip_serializing_if = "Option::is_none")]
    bash_enter_capability: Option<String>,
    /// Whether the cached enter-capability verdict is for the running bash.
    #[serde(skip_serializing_if = "Option::is_none")]
    bash_enter_capability_fresh: Option<bool>,
    bash_safe_mode: bool,
    hook_dir: Option<String>,
    hook_source: super::init::HookSource,
    hooks_materialized: bool,
    /// A private bundle exists but failed verification.
    hooks_stale: bool,
    shell_profile: Option<String>,
    hook_configured: bool,
    /// Other `tirith` binaries on PATH that may shadow this one.
    shadow_binaries: Vec<String>,
    policy_paths: Vec<String>,
    /// Threat-DB status (reused verbatim from the standard doctor report).
    #[serde(skip_serializing_if = "Option::is_none")]
    threat_db: Option<ThreatDbDoctorInfo>,
    /// Co-installed shell tools that historically interact with hooks.
    shell_tools: Vec<ShellToolPresence>,
    /// PowerShell hook health. Absent on hosts without `pwsh` on PATH.
    #[serde(skip_serializing_if = "Option::is_none")]
    powershell_compat: Option<PsCompatInfo>,
    /// M12 ch2 — summary of the last `tirith visual-audit` run. Absent when the
    /// operator has never run a visual audit (the result file does not exist).
    #[serde(skip_serializing_if = "Option::is_none")]
    visual_audit: Option<VisualAuditCompatInfo>,
}

/// M12 ch2 — visual-audit summary for `tirith doctor --compat`. Present only
/// when `config_dir()/visual-audit-result.json` exists and is readable. The
/// result is INHERENTLY LOCAL — `terminal` records the `$TERM` it ran under, so
/// a reader knows it describes this machine's rendering only. Never gates behavior.
#[derive(serde::Serialize, Debug, Clone, PartialEq, Eq)]
struct VisualAuditCompatInfo {
    /// RFC-3339 timestamp the recorded audit ran.
    audited_at: String,
    /// The `$TERM` value at audit time (may be empty if it was unset).
    terminal: String,
    /// Total pairs presented in the recorded run.
    pairs_total: usize,
    /// Pairs the operator marked distinguishable.
    distinguishable: usize,
    /// Pairs the operator marked INDISTINGUISHABLE (a local rendering risk).
    indistinguishable: usize,
    /// Pairs skipped (or all pairs, for a `--non-interactive` recording).
    skipped: usize,
}

/// Build the compat report from `gather_info()` plus shell-tool detection.
fn gather_compat() -> CompatReport {
    let info = gather_info();
    let profile = info.shell_profile.as_ref().map(std::path::PathBuf::from);
    let shell_tools = detect_shell_tool_conflicts(profile.as_deref());
    let powershell_compat = gather_ps_compat(&info.detected_shell);
    let visual_audit = gather_visual_audit_compat();

    CompatReport {
        protection_evidence: info.protection_evidence,
        version: info.version,
        binary_path: info.binary_path,
        detected_shell: info.detected_shell,
        interactive: info.interactive,
        bash_requested_mode: info.bash_requested_mode,
        bash_effective_mode: info.bash_effective_mode,
        bash_effective_protection: info.bash_effective_protection,
        tirith_status: info.tirith_status,
        bash_enter_capability: info.bash_enter_capability,
        bash_enter_capability_fresh: info.bash_enter_capability_fresh,
        bash_safe_mode: info.bash_safe_mode,
        hook_dir: info.hook_dir,
        hook_source: info.hook_source,
        hooks_materialized: info.hooks_materialized,
        hooks_stale: info.hook_source == super::init::HookSource::Stale,
        shell_profile: info.shell_profile,
        hook_configured: info.hook_configured,
        shadow_binaries: info.shadow_binaries,
        policy_paths: info.policy_paths,
        threat_db: info.threat_db,
        shell_tools,
        powershell_compat,
        visual_audit,
    }
}

/// M12 ch2 — read+summarize the last `tirith visual-audit` result. FAIL-SAFE: a
/// missing, unreadable, oversized, or unparseable file yields `None`, never a
/// panic. Reads via the race-free `read_regular_capped` so a result path swapped
/// for a FIFO/device cannot hang `doctor`.
fn gather_visual_audit_compat() -> Option<VisualAuditCompatInfo> {
    let path = tirith_core::policy::config_dir()?.join("visual-audit-result.json");
    // 64 KiB far exceeds a genuine result; larger is treated as unreadable.
    let bytes = tirith_core::util::read_regular_capped(&path, 64 * 1024).ok()?;
    let result: crate::cli::visual_audit::VisualAuditResult =
        serde_json::from_slice(&bytes).ok()?;
    Some(VisualAuditCompatInfo {
        audited_at: result.audited_at,
        terminal: result.terminal,
        pairs_total: result.pairs_total,
        distinguishable: result.distinguishable,
        indistinguishable: result.indistinguishable,
        skipped: result.skipped,
    })
}

/// Detect PowerShell hook compatibility. `None` when neither `pwsh` nor
/// `powershell` has approved system/AuthentiCode PATH provenance (so JSON
/// consumers see no `powershell_compat` key); otherwise resolves the binary and
/// probes PSReadLine against the SAME binary.
fn gather_ps_compat(detected_shell: &str) -> Option<PsCompatInfo> {
    let binary = detect_powershell_binary(detected_shell)?;
    // `Option<bool>` keeps three states: Some(true)/Some(false)/None (probe
    // failed). Collapsing None into Some(false) would falsely report "missing".
    let psreadline_available = probe_psreadline_available(&binary);
    Some(PsCompatInfo {
        binary: binary
            .path()
            .file_stem()
            .and_then(|name| name.to_str())
            .unwrap_or("powershell")
            .to_string(),
        psreadline_available,
        // None until all hook files carry a `# tirith-hook-version:` tag.
        hook_version_match: None,
    })
}

/// Resolve the trusted PATH PowerShell binary best matching the active shell. For
/// `detected_shell == "powershell"` (5.1) probe `powershell` first, else
/// pwsh-first — otherwise PSReadLine health would be reported from a DIFFERENT
/// runtime than the operator runs. An untrusted first hit for either name fails
/// that candidate closed; it is never run or skipped in favor of a later
/// same-name PATH entry. Used for both the availability check and the PSReadLine
/// probe so they agree on one interpreter.
fn detect_powershell_binary(
    detected_shell: &str,
) -> Option<tirith_core::trusted_child::TrustedExecutable> {
    let candidates: [&'static str; 2] = match detected_shell {
        "powershell" => ["powershell", "pwsh"],
        _ => ["pwsh", "powershell"],
    };
    candidates
        .into_iter()
        .filter_map(|candidate| tirith_core::trusted_child::resolve_system_helper(candidate).ok())
        .find(probe_command_available)
}

/// Run a PowerShell command body with `-NoProfile -NonInteractive` and a 3s
/// timeout. `None` on spawn failure, timeout, or wait error.
///
/// `-NoProfile` is critical: `-NonInteractive` alone does NOT stop profile
/// loading, so a user profile could mutate `$env:PSModulePath` or error out and
/// skew module detection. Args are PowerShell-specific (pwsh / powershell.exe
/// only).
fn run_powershell(
    binary: &tirith_core::trusted_child::TrustedExecutable,
    body: &str,
) -> Option<std::process::Output> {
    use tirith_core::trusted_child::{ChildLimits, ChildOutcome, ChildSpec};

    let mut spec = ChildSpec::new(
        ["-NoProfile", "-NonInteractive", "-Command", body],
        ChildLimits::new(std::time::Duration::from_secs(3), 1024 * 1024, 1024 * 1024),
    )
    .inherit_env(&[
        "HOME",
        "USERPROFILE",
        "APPDATA",
        "LOCALAPPDATA",
        "SystemRoot",
        "WINDIR",
        "PSModulePath",
    ]);
    if let Some(path) = tirith_core::trusted_child::sanitized_ambient_path() {
        spec = spec.env("PATH", path);
    }
    match tirith_core::trusted_child::run(binary, &spec) {
        ChildOutcome::Completed {
            status,
            stdout,
            stderr,
        } => Some(std::process::Output {
            status,
            stdout,
            stderr,
        }),
        _ => None,
    }
}

/// Probe whether a PowerShell binary is on PATH via a no-op command. NOT
/// `--version`: Windows PowerShell 5.1 rejects it (only `pwsh` accepts it);
/// `-Command "exit 0"` works on both.
fn probe_command_available(binary: &tirith_core::trusted_child::TrustedExecutable) -> bool {
    // Spawn failure / timeout collapse to `None` → `false`; a non-zero exit is
    // also "not available" (only `status.success()` counts).
    run_powershell(binary, "exit 0")
        .map(|o| o.status.success())
        .unwrap_or(false)
}

/// Probe whether PSReadLine is available to the resolved PowerShell binary
/// (required for the key bindings in `shell/lib/powershell-hook.ps1`). Asks for
/// a literal `yes`/`no` rather than trusting the exit code, so a probe error is
/// distinguishable from a clean negative. `Option<bool>`: `Some(true)` = "yes",
/// `Some(false)` = anything else, `None` = probe failed/timed out.
fn probe_psreadline_available(
    binary: &tirith_core::trusted_child::TrustedExecutable,
) -> Option<bool> {
    let output = run_powershell(
        binary,
        "if (Get-Module -ListAvailable PSReadLine) { 'yes' } else { 'no' }",
    )?;
    let stdout = String::from_utf8_lossy(&output.stdout);
    Some(stdout.trim().eq_ignore_ascii_case("yes"))
}

/// `tirith doctor --compat`: print a focused shell/terminal compatibility
/// report. Human-readable by default; `--format json` emits `CompatReport`.
fn run_compat(json: bool) -> i32 {
    let report = gather_compat();
    if json {
        match serde_json::to_string_pretty(&report) {
            Ok(s) => println!("{s}"),
            Err(e) => {
                eprintln!("tirith: JSON serialization failed: {e}");
                return 1;
            }
        }
    } else {
        print_compat_human(&report);
    }
    0
}

// --- Diagnostic bundle (`tirith doctor --bundle`) --------------------------
//
// Roadmap item #25. A single redacted text file for bug reports (doctor info,
// versions, shell/mode/protection, hook chain, policy, threat-DB, curated env).
//
// Redaction is the load-bearing safety property, layered:
//   1. The env section emits only a CURATED ALLOWLIST of names — so an
//      `AWS_SECRET…` / `OPENAI_API_KEY` is never even a candidate.
//   2. Every emitted value still runs through `redact_secrets` (defense in
//      depth — even an allowlisted var cannot leak a secret).
//   3. A final pass replaces the literal home-dir path with `~` so absolute
//      paths don't reveal the username.

/// Env variables emitted in a diagnostics bundle. ONLY these names appear (the
/// bundle never dumps the full env); anything else (creds, API keys) is excluded
/// by construction. Values are still scrubbed by `redact_secrets`.
const BUNDLE_ENV_ALLOWLIST: &[&str] = &[
    // Shell identity / interactivity.
    "SHELL",
    "TERM",
    "TERM_PROGRAM",
    "COLORTERM",
    // SSH presence affects bash mode selection (preexec under SSH).
    "SSH_CONNECTION",
    "SSH_TTY",
    "SSH_CLIENT",
    // tirith's own knobs and state contract.
    "TIRITH_BASH_MODE",
    "TIRITH_BASH_PREEXEC_ENFORCE",
    "TIRITH_BASH_REQUIRE_ENTER",
    "TIRITH_BASH_EFFECTIVE_MODE",
    "TIRITH_BASH_EFFECTIVE_PROTECTION",
    "TIRITH_STATUS",
    "TIRITH_OFFLINE",
    "TIRITH_OUTPUT",
    "TIRITH_SHELL_DIR",
    "TIRITH_POLICY_ROOT",
    "TIRITH_LOG",
    "TIRITH_SESSION_ID",
    // XDG base dirs change where tirith looks for state/config/data.
    "XDG_STATE_HOME",
    "XDG_CONFIG_HOME",
    "XDG_DATA_HOME",
    "XDG_CACHE_HOME",
    // History config that gates preexec enforcement.
    "HISTCONTROL",
    "HISTIGNORE",
];

/// Replace the literal home-directory path with `~` everywhere in `text` (the
/// bundle's absolute paths would otherwise spell out the username). Applied as
/// the last pass. Input unchanged when home can't be determined.
pub(crate) fn redact_home_path(text: &str, home: Option<&std::path::Path>) -> String {
    let home = match home {
        Some(h) => h.to_string_lossy().into_owned(),
        None => return text.to_string(),
    };
    // An empty or `/` home would make the replacement nonsense — skip.
    if home.is_empty() || home == "/" {
        return text.to_string();
    }
    // Strip a trailing separator so `/Users/alice` and `/Users/alice/` both
    // collapse to `~`.
    let trimmed = home.trim_end_matches(['/', '\\']);
    if trimmed.is_empty() {
        return text.to_string();
    }
    text.replace(trimmed, "~")
}

/// Heuristically mask secret-looking values in one line of bundle text (the
/// second redaction layer): scrub any `key=value` / `key: value` whose key OR
/// value looks credential-bearing. Conservative by design — a false-positive
/// redaction is harmless, a missed secret is not.
fn redact_secrets(line: &str) -> String {
    // Split on the first `=` or `:` to inspect key and value separately.
    let (key, sep, value) = if let Some(idx) = line.find('=') {
        (&line[..idx], '=', &line[idx + 1..])
    } else if let Some(idx) = line.find(": ") {
        (&line[..idx], ':', &line[idx + 2..])
    } else {
        return line.to_string();
    };

    let key_l = key.to_ascii_lowercase();
    let key_signals_secret = ["token", "secret", "password", "passwd", "api_key", "apikey"]
        .iter()
        .any(|m| key_l.contains(m))
        // `*key` but matched by suffix, so benign `keyboard`/`keymap` don't trip.
        || key_l.ends_with("key")
        || key_l.ends_with("_key")
        || key_l.ends_with("-key");

    let trimmed_value = value.trim();
    let value_signals_secret = looks_like_secret(trimmed_value);

    if key_signals_secret || value_signals_secret {
        // Reuse `key` verbatim (keeps indentation), swap only the value.
        if sep == ':' {
            format!("{key}: <redacted>")
        } else {
            format!("{key}=<redacted>")
        }
    } else {
        line.to_string()
    }
}

/// True when `value` looks like a token/secret: a long base64/hex-ish run or a
/// known credential prefix. Paths, numbers, and words return false.
fn looks_like_secret(value: &str) -> bool {
    if value.is_empty() || value == "<redacted>" {
        return false;
    }
    // Well-known credential prefixes — flag regardless of length.
    const SECRET_PREFIXES: &[&str] = &[
        "sk-",
        "ghp_",
        "gho_",
        "ghu_",
        "ghs_",
        "ghr_",
        "github_pat_",
        "xox",
        "AKIA",
        "ASIA",
        "AIza",
        "ya29.",
        "eyJ", // JWT
    ];
    if SECRET_PREFIXES.iter().any(|p| value.starts_with(p)) {
        return true;
    }
    // A long (24+) high-entropy run from the base64url/hex alphabet, no spaces
    // or path separators.
    if value.len() >= 24
        && !value.contains([' ', '/', '\\'])
        && value
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '+' | '/' | '_' | '-' | '=' | '.'))
        // …mixing character classes, so a long word / path-free filename is exempt.
        && value.chars().any(|c| c.is_ascii_digit())
        && value.chars().any(|c| c.is_ascii_alphabetic())
    {
        return true;
    }
    false
}

/// Assemble the full diagnostic bundle as a single redacted text blob. `home` is
/// a parameter so tests can drive the home-path redaction deterministically.
pub(crate) fn build_bundle_text(home: Option<&std::path::Path>) -> String {
    let info = gather_info();
    let compat = gather_compat();
    let now = tirith_core::utc::rfc3339(jiff::Timestamp::now());

    let mut out = String::new();
    let mut line = |s: String| {
        out.push_str(&s);
        out.push('\n');
    };

    line("tirith diagnostic bundle".to_string());
    line(format!("generated: {now}"));
    line(
        "This report is redacted: secrets, tokens, and your home-directory path \
         have been masked."
            .to_string(),
    );
    line("Review this local diagnostic copy before sharing it.".to_string());
    line(String::new());

    line("== tirith ==".to_string());
    line(format!("version:        {}", info.version));
    line(format!("binary:         {}", info.binary_path));
    line(format!("os:             {}", std::env::consts::OS));
    line(format!("arch:           {}", std::env::consts::ARCH));
    if info.shadow_binaries.is_empty() {
        line("shadow binaries: none on PATH".to_string());
    } else {
        line(format!(
            "shadow binaries: {} on PATH (may shadow this binary)",
            info.shadow_binaries.len()
        ));
        for s in &info.shadow_binaries {
            line(format!("  - {s}"));
        }
    }
    line(String::new());

    line("== shell & protection ==".to_string());
    line(format!("detected shell: {}", info.detected_shell));
    line(format!("interactive:    {}", info.interactive));
    line(format!(
        "reported status: {} (TIRITH_STATUS; blocking unverified)",
        info.tirith_status.as_deref().unwrap_or("(not reported)")
    ));
    line(format!(
        "requested mode: {}",
        info.bash_requested_mode.as_deref().unwrap_or("(default)")
    ));
    line(format!(
        "effective mode: {} (reported; activation unverified)",
        info.bash_effective_mode
            .as_deref()
            .unwrap_or("(not reported)")
    ));
    line(format!(
        "protection:     {} (reported; blocking unverified)",
        info.bash_effective_protection
            .as_deref()
            .unwrap_or("(not reported)")
    ));
    line(format!("bash safe mode: {}", info.bash_safe_mode));
    line(format!(
        "enter capability: {} (fresh: {})",
        info.bash_enter_capability
            .as_deref()
            .unwrap_or("not tested"),
        info.bash_enter_capability_fresh
            .map(|b| b.to_string())
            .unwrap_or_else(|| "n/a".to_string()),
    ));
    if let Some(reason) = info.bash_enter_capability_reason.as_deref() {
        line(format!("  capability reason: {reason}"));
    }
    line(String::new());

    line("== hook chain ==".to_string());
    line(format!(
        "hook dir:       {}",
        info.hook_dir.as_deref().unwrap_or("not found")
    ));
    line(format!(
        "hook source:    {}",
        hook_source_label(info.hook_source)
    ));
    line(format!("materialized:   {}", info.hooks_materialized));
    line(format!("hooks stale:    {}", compat.hooks_stale));
    line(format!(
        "shell profile:  {}",
        info.shell_profile.as_deref().unwrap_or("not found")
    ));
    line(format!("profile wired:  {}", info.hook_configured));
    if compat.shell_tools.is_empty() {
        line("co-installed hook tools: none detected".to_string());
    } else {
        line("co-installed hook tools (may interleave with tirith's hook):".to_string());
        for t in &compat.shell_tools {
            let signals = match (t.on_path, t.in_profile) {
                (true, true) => "on PATH, in profile",
                (true, false) => "on PATH",
                (false, true) => "in profile",
                (false, false) => "detected",
            };
            line(format!("  - {} ({})", t.name, signals));
        }
    }
    line(String::new());

    line("== policy ==".to_string());
    if info.policy_paths.is_empty() {
        line("policy discovery: no policy found (built-in defaults apply)".to_string());
    } else {
        line("policy discovery:".to_string());
        for p in &info.policy_paths {
            line(format!("  - {p}"));
        }
    }
    if let Some(root) = info.policy_root_env.as_deref() {
        line(format!("TIRITH_POLICY_ROOT: {root}"));
    }
    line(format!(
        "data dir:       {}",
        info.data_dir.as_deref().unwrap_or("not found")
    ));
    line(String::new());

    line("== threat database ==".to_string());
    match &info.threat_db {
        None => line("threat DB:      not available on this platform".to_string()),
        Some(tdb) if !tdb.installed => line("threat DB:      not installed".to_string()),
        Some(tdb) => {
            line(format!("installed:      {}", tdb.installed));
            if let Some(age) = tdb.age_hours {
                line(format!("age:            {age:.1}h"));
            }
            if let Some(total) = tdb.total_entries {
                line(format!("entries:        {total}"));
            }
            line(format!(
                "signature:      {}",
                match tdb.signature_valid {
                    Some(true) => "valid",
                    Some(false) => "INVALID",
                    None => "unknown",
                }
            ));
            line(format!("stale:          {}", tdb.stale));
            if let Some(err) = tdb.error.as_deref() {
                line(format!("error:          {err}"));
            }
        }
    }
    line(String::new());

    line("== environment (curated, redacted) ==".to_string());
    line("Only tirith-relevant variables are listed; values are secret-scrubbed.".to_string());
    let mut any_env = false;
    for name in BUNDLE_ENV_ALLOWLIST {
        if let Ok(value) = std::env::var(name) {
            if value.is_empty() {
                continue;
            }
            any_env = true;
            // Second layer behind the allowlist: scrub credential-looking values.
            line(redact_secrets(&format!("{name}={value}")));
        }
    }
    if !any_env {
        line("(none of the curated variables are set)".to_string());
    }
    line(String::new());

    line("== end of bundle ==".to_string());

    // Final pass: mask the literal home-directory path everywhere it appears.
    redact_home_path(&out, home)
}

/// Write `text` to a freshly-created, randomly-named bundle file in `dir`.
///
/// The random name + `O_EXCL` create (via `tempfile::Builder`) closes the
/// symlink/TOCTOU hole a predictable `tirith-bundle-<timestamp>` would open; the
/// prefix is cosmetic. On Unix the handle is chmod'd `0600` BEFORE the write, so
/// the bundle is never briefly world-readable. `keep()` persists at the random
/// path (NOT `persist()` onto a guessable name).
#[cfg(test)]
fn write_bundle_file(dir: &std::path::Path, text: &str) -> std::io::Result<PathBuf> {
    let mut tmp = tempfile::Builder::new()
        .prefix("tirith-bundle-")
        .suffix(".txt")
        .tempfile_in(dir)?;
    // Tighten permissions before writing any content.
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        tmp.as_file()
            .set_permissions(std::fs::Permissions::from_mode(0o600))?;
    }
    use std::io::Write;
    tmp.write_all(text.as_bytes())?;
    tmp.flush()?;
    // keep() hands back the current (random) path — no rename onto a guessable name.
    let (_file, path) = tmp.keep().map_err(|e| e.error)?;
    Ok(path)
}

/// `tirith doctor --bundle`: write the redacted bundle to a file and print its
/// path. With `--format json`, prints `{"bundle_path": "..."}`.
fn run_bundle(json: bool) -> i32 {
    super::support_bundle::run(false, Vec::new(), Vec::new(), json)
}

/// Surface a reported marker for every shell without promoting inherited state.
fn compat_protection_status_line(status: Option<&str>) -> Option<String> {
    status.map(|status| {
        let label = if status == "degraded" {
            "DEGRADED"
        } else {
            status
        };
        format!("  protection status:    {label} (reported by TIRITH_STATUS; blocking unverified)")
    })
}

/// Full and compatibility reports use the same canonical evidence as quick
/// status. Ordinary diagnostic capture never carries a live verification proof.
fn format_protection_evidence(
    evidence: &crate::cli::protection_evidence::ProtectionEvidence,
) -> String {
    use crate::cli::protection_evidence::ProtectionState;
    let state = match evidence.state {
        ProtectionState::Configured => "configured",
        ProtectionState::ActivationRequired => "activation-required",
        ProtectionState::ObservedBlocking => "observed-blocking",
        ProtectionState::WarnOnly => "warn-only",
        ProtectionState::Degraded => "degraded",
        ProtectionState::Off => "off",
        ProtectionState::Unknown => "unknown",
    };
    let blocking = if evidence.verified_blocking {
        "blocking observed"
    } else {
        "blocking unverified"
    };
    format!(
        "  protection evidence: {state} ({blocking}; source: {})",
        evidence.source
    )
}

/// Render the full `tirith doctor --compat` human report into a string.
/// Returning a `String` (vs printing) keeps it unit-testable — notably the F3
/// property that `TIRITH_STATUS` is surfaced for non-bash shells.
fn format_compat_human(r: &CompatReport) -> String {
    let mut out = String::new();
    let mut line = |s: &str| {
        out.push_str(s);
        out.push('\n');
    };

    line("tirith compatibility report");
    line("");
    line(&format!("tirith {}", r.version));
    line(&format!("  binary:        {}", r.binary_path));
    line(&format!("  shell:         {}", r.detected_shell));
    line(&format!("  interactive:   {}", r.interactive));
    line("");

    // Bash is the only shell with a requested-vs-effective split; others just
    // report inherited hook markers.
    line("Shell hook mode");
    line(&format_protection_evidence(&r.protection_evidence));
    // A supplied TIRITH_STATUS is not gated behind the bash-only branch.
    if let Some(status_line) = compat_protection_status_line(r.tirith_status.as_deref()) {
        line(&status_line);
    }
    if r.detected_shell == "bash"
        || r.bash_requested_mode.is_some()
        || r.bash_effective_mode.is_some()
    {
        let requested = r.bash_requested_mode.as_deref().unwrap_or("(default)");
        line(&format!("  requested bash mode:  {requested}"));
        match (
            r.bash_effective_mode.as_deref(),
            r.bash_effective_protection.as_deref(),
        ) {
            (Some(mode), Some(protection)) => {
                line(&format!(
                    "  effective bash mode:  {mode} (reported; activation unverified)"
                ));
                line(&format!(
                    "  effective protection: {protection} (reported; blocking unverified)"
                ));
            }
            _ => {
                line("  effective bash mode:  not reported to this process");
            }
        }
        match r.bash_enter_capability.as_deref() {
            Some(verdict) => {
                let fresh = r.bash_enter_capability_fresh.unwrap_or(false);
                if fresh {
                    line(&format!(
                        "  enter capability:     {verdict} (self-test verdict)"
                    ));
                } else {
                    line(&format!(
                        "  enter capability:     {verdict} (STALE — measured on a different bash)"
                    ));
                }
            }
            None => {
                line("  enter capability:     not tested — run tirith doctor --simulate-enter");
            }
        }
        line(&format!(
            "  bash safe mode:       {}",
            if r.bash_safe_mode { "on" } else { "off" }
        ));
    } else {
        line(&format!(
            "  (no bash-specific mode state — detected shell is {})",
            r.detected_shell
        ));
    }
    line("");

    // Install checks.
    line("Install checks");
    let shadow_status = if r.shadow_binaries.is_empty() {
        "no shadowing tirith binaries on PATH".to_string()
    } else {
        format!(
            "{} shadowing binary/binaries on PATH",
            r.shadow_binaries.len()
        )
    };
    line(&format!("  PATH shadowing:       {shadow_status}"));
    for shadow in &r.shadow_binaries {
        line(&format!("    - {shadow}"));
    }
    line(&format!(
        "  shell profile:        {}",
        r.shell_profile.as_deref().unwrap_or("not found")
    ));
    line(&format!(
        "  profile wiring:       {}",
        if r.hook_configured {
            "tirith hook configured"
        } else {
            "NOT configured — commands are not intercepted"
        }
    ));
    line(&format!(
        "  hook dir:             {}",
        r.hook_dir.as_deref().unwrap_or("not found")
    ));
    line(&format!(
        "  hook source:          {}",
        hook_source_label(r.hook_source)
    ));
    if r.policy_paths.is_empty() {
        line("  policy discovery:     no policy found (built-in defaults apply)");
    } else {
        for (i, p) in r.policy_paths.iter().enumerate() {
            if i == 0 {
                line(&format!("  policy discovery:     {p}"));
            } else {
                line(&format!("                        {p}"));
            }
        }
    }
    match &r.threat_db {
        Some(tdb) if !tdb.installed => {
            line("  threat DB:            not installed");
        }
        Some(tdb) if tdb.error.is_some() => {
            line(&format!(
                "  threat DB:            error: {}",
                tdb.error.as_deref().unwrap_or("unknown")
            ));
        }
        Some(tdb) if tdb.signature_valid == Some(false) => {
            line("  threat DB:            invalid signature");
        }
        Some(tdb) if tdb.stale => {
            line("  threat DB:            installed but stale");
        }
        Some(_) => {
            line("  threat DB:            installed, current");
        }
        None => {
            line("  threat DB:            not available");
        }
    }
    line("");

    // Conflict detection — honest about being best-effort.
    line("Shell tool detection");
    if r.shell_tools.is_empty() {
        line("  no known hook-interacting shell tools detected");
    } else {
        line("  detected co-installed shell tools that interact with shell hooks.");
        line("  presence does not necessarily mean a conflict — tirith's hooks are");
        line("  designed to coexist. Listed for awareness:");
        for tool in &r.shell_tools {
            let signals = match (tool.on_path, tool.in_profile) {
                (true, true) => "on PATH, in shell profile",
                (true, false) => "on PATH",
                (false, true) => "in shell profile",
                (false, false) => "detected",
            };
            line(&format!("    - {} ({})", tool.name, signals));
            line(&format!("        {}", tool.note));
        }
    }

    // PowerShell hook health — only when a PS binary is on PATH (same gating as
    // the JSON field). TIRITH_STATUS is NOT re-printed: `Shell hook mode` above
    // already surfaces it, and a duplicate could drift.
    if let Some(ps) = &r.powershell_compat {
        line("");
        line("--- PowerShell compat ---");
        line(&format!("  binary:                {}", ps.binary));
        match ps.psreadline_available {
            Some(true) => line("  PSReadLine module:     yes"),
            Some(false) => line("  PSReadLine module:     no (key binding will not work)"),
            None => line("  PSReadLine module:     unknown (probe failed or timed out)"),
        }
        // `hook_version_match` is intentionally None for now; do not print
        // until shell hook files carry a `# tirith-hook-version:` tag.
    }

    // Visual-audit summary — only when the result file exists (same gating as
    // the JSON field). Answers describe only the terminal it ran under, so the
    // `TERM` is shown alongside.
    if let Some(va) = &r.visual_audit {
        line("");
        line("--- Visual audit (local terminal/font) ---");
        let term = if va.terminal.is_empty() {
            "(unset)"
        } else {
            va.terminal.as_str()
        };
        line(&format!("  recorded TERM:         {term}"));
        line(&format!("  audited at:            {}", va.audited_at));
        line(&format!("  pairs presented:       {}", va.pairs_total));
        line(&format!("  distinguishable:       {}", va.distinguishable));
        line(&format!(
            "  indistinguishable:     {}{}",
            va.indistinguishable,
            if va.indistinguishable > 0 {
                " (local rendering risk)"
            } else {
                ""
            }
        ));
        line(&format!("  skipped:               {}", va.skipped));
        line("  NOTE: describes this terminal + font only; not portable.");
    }

    out
}

fn print_compat_human(r: &CompatReport) {
    print!("{}", format_compat_human(r));
}

/// A raw environment marker is useful diagnostic detail, never blocking proof.
fn format_protection_status(status: Option<&str>) -> String {
    let Some(status) = status else {
        return String::new();
    };
    let label = if status == "degraded" {
        "DEGRADED"
    } else {
        status
    };
    let mut out =
        format!("  protection:   {label} (reported by TIRITH_STATUS; blocking unverified)\n");
    if status == "degraded" {
        out.push_str("  The inherited marker reports a downgrade to warn-only. Resolve any hook\n");
        out.push_str("  warning, then restart your shell and verify blocking there.\n");
    }
    out
}

fn hook_source_label(source: super::init::HookSource) -> &'static str {
    use super::init::HookSource;
    match source {
        HookSource::Packaged => "system/packaged hooks (not materialized)",
        HookSource::Explicit => "explicit TIRITH_SHELL_DIR",
        HookSource::ExplicitMismatch => {
            "explicit TIRITH_SHELL_DIR differs from this CLI; version unknown"
        }
        HookSource::ExplicitUnavailable => "requested hook unavailable in TIRITH_SHELL_DIR",
        HookSource::Materialized => "materialized, up to date",
        HookSource::Stale => "STALE — run `tirith doctor --fix`",
        HookSource::Unavailable => "no matching hooks found",
    }
}

fn print_human(info: &DoctorInfo) {
    println!("tirith {}", info.version);
    println!("  audit recording: {}", info.audit_recording.summary());
    println!("  binary:       {}", info.binary_path);
    // Low-value advisory: the noisy shadow-binary warning is suppressed under
    // `--quiet` (the `--fix` guidance block remains a separate, always-shown path).
    if !info.shadow_binaries.is_empty() && !crate::cli::is_quiet() {
        println!();
        println!("  WARNING: other 'tirith' binaries found on PATH:");
        for shadow in &info.shadow_binaries {
            println!("    - {shadow}");
        }
        println!("  These may shadow this binary and cause unexpected behavior.");
        println!("  Check with: {}", super::tirith_path_lookup_command());
        println!();
    }
    println!("  shell:        {}", info.detected_shell);
    println!("  interactive:  {}", info.interactive);
    println!(
        "  hook dir:     {}",
        info.hook_dir.as_deref().unwrap_or("not found")
    );
    println!("  hook source:  {}", hook_source_label(info.hook_source));
    println!(
        "  profile:      {}",
        info.shell_profile.as_deref().unwrap_or("not found")
    );
    if info.hook_configured {
        println!("  hook status:  configured");
    } else {
        println!("  hook status:  NOT CONFIGURED");
        println!();
        if let Some(note) = &info.shell_setup_note {
            println!("  WARNING: Tirith is NOT active here. {note}");
        } else {
            println!(
                "  WARNING: Tirith is not in your shell's start-up file yet, so it does not check"
            );
            println!("  the commands you type. Add it (you can undo it):");
        }
        println!();
        if let Some(command) = &info.shell_setup_command {
            println!("    {command}");
            println!();
        }
        println!("  Then open a new terminal.");
        println!();
    }
    println!("{}", format_protection_evidence(&info.protection_evidence));
    for line in info.hook_freshness.human_lines() {
        println!("  {line}");
    }
    print!(
        "{}",
        format_protection_status(info.tirith_status.as_deref())
    );
    // Bash-only block: requested vs effective state. Also shown whenever any
    // bash env var is present (e.g. a zsh parent that spawns bash).
    let has_any_bash_env = info.bash_requested_mode.is_some()
        || info.bash_requested_enforce.is_some()
        || info.bash_requested_require_enter.is_some()
        || info.bash_effective_mode.is_some()
        || info.bash_effective_protection.is_some();
    if info.detected_shell == "bash" || has_any_bash_env {
        let requested_mode = info.bash_requested_mode.as_deref().unwrap_or("(default)");
        let requested_enforce = if info
            .bash_requested_enforce
            .as_deref()
            .map(env_is_truthy)
            .unwrap_or(false)
        {
            "on"
        } else {
            "off"
        };
        let require_enter = if info
            .bash_requested_require_enter
            .as_deref()
            .map(env_is_truthy)
            .unwrap_or(false)
        {
            "on"
        } else {
            "off"
        };
        println!("  requested mode:       {requested_mode}");
        println!("  requested enforce:    {requested_enforce}");
        if require_enter == "on" {
            // Displayed honestly until a hook actually consumes the variable:
            // nothing enforces require-enter semantics yet.
            println!("  require-enter:        on (reserved; not enforced by this version)");
        } else {
            println!("  require-enter:        {require_enter}");
        }

        match (
            info.bash_effective_mode.as_deref(),
            info.bash_effective_protection.as_deref(),
        ) {
            (Some(mode), Some(protection)) => {
                println!("  bash mode:            {mode} (reported; activation unverified)");
                println!("  effective protection: {protection} (reported; blocking unverified)");
            }
            _ => {
                println!("  bash hook:            state not reported to this process");
            }
        }

        if info.bash_safe_mode {
            println!("  safe mode:            on (previous enter-mode failure)");
            println!("                        Reset: tirith doctor --reset-bash-safe-mode");
        } else {
            println!("  safe mode:            off");
        }

        // Cached bash enter-mode capability (issue #111): the hook picks enter
        // mode (blocking) only when this is `works` and fresh, else preexec.
        match info.bash_enter_capability.as_deref() {
            Some(verdict) => {
                let fresh = info.bash_enter_capability_fresh.unwrap_or(false);
                let writer = info
                    .bash_enter_capability_tirith_version
                    .as_deref()
                    .map(|v| format!(", tirith {v}"))
                    .unwrap_or_default();
                if fresh {
                    println!("  enter capability:     {verdict} (self-test verdict{writer})");
                } else {
                    println!(
                        "  enter capability:     {verdict} (STALE — measured on a different bash{writer})"
                    );
                    println!("                        Re-test: tirith doctor --simulate-enter");
                }
                if let Some(reason) = info.bash_enter_capability_reason.as_deref() {
                    println!("                        {reason}");
                }
            }
            None => {
                println!("  enter capability:     not tested — run tirith doctor --simulate-enter");
            }
        }
        // Enter cannot block here: print the working bash blocking path
        // (issue #224). Preexec enforcement arms only for shells that START
        // in preexec mode, so a forced TIRITH_BASH_MODE=enter suppresses it.
        let blocking_remediation_needed = bash_blocking_remediation_needed(
            info.bash_requested_mode.as_deref(),
            info.bash_effective_mode.as_deref(),
            info.bash_enter_capability.as_deref(),
            info.bash_enter_capability_fresh,
        );
        let restart = blocking_remediation_needed
            .then(bash_blocks_after_a_restart)
            .flatten();
        if let Some([first, rest @ ..]) = restart {
            println!("  to block on bash:     {first}");
            for line in rest {
                println!("                        {line}");
            }
        } else if blocking_remediation_needed {
            let forced_enter = info
                .bash_requested_mode
                .as_deref()
                .map(|mode| mode.eq_ignore_ascii_case("enter"))
                .unwrap_or(false);
            let enforce_armed = info
                .bash_requested_enforce
                .as_deref()
                .map(env_is_truthy)
                .unwrap_or(false);
            let live_enforcement_degraded = enforce_armed
                && matches!(
                    info.bash_effective_protection.as_deref(),
                    Some(protection) if !protection.eq_ignore_ascii_case("blocks")
                );
            if forced_enter || !enforce_armed {
                println!("  to block on bash:     export TIRITH_BASH_PREEXEC_ENFORCE=1 before the");
                println!(
                    "                        'eval \"$(tirith init --shell bash)\"' line, then"
                );
                println!("                        start a new shell.");
            } else if live_enforcement_degraded {
                println!("  to restore blocking:  TIRITH_BASH_PREEXEC_ENFORCE is set, but this");
                println!(
                    "                        hook reports reduced protection. Resolve its warning,"
                );
                println!("                        then start a new shell.");
            }
            if forced_enter {
                println!("                        Also remove 'export TIRITH_BASH_MODE=enter': it");
                println!("                        forces the broken enter mode, and preexec");
                println!("                        enforcement never arms in a forced-enter shell.");
            }
        }
        if safe_mode_overridden_by_env(info.bash_safe_mode, info.bash_requested_mode.as_deref()) {
            println!(
                "  warning:              TIRITH_BASH_MODE=enter overrides the safe-mode flag —"
            );
            println!(
                "                        enter mode is re-attempted (and may keep failing) on"
            );
            println!(
                "                        every new shell. Unset TIRITH_BASH_MODE to honor the"
            );
            println!("                        recorded failure and stay in preexec.");
        }
    } else if info.bash_safe_mode {
        // Non-bash shell, but the safe-mode flag exists — surface it anyway.
        println!("  bash safe mode:       on (Reset: tirith doctor --reset-bash-safe-mode)");
    }
    if info.policy_paths.is_empty() {
        println!("  policies:     (none found)");
    } else {
        for (i, p) in info.policy_paths.iter().enumerate() {
            if i == 0 {
                println!("  policies:     {p}");
            } else {
                println!("                {p}");
            }
        }
    }
    if let Some(ref root) = info.policy_root_env {
        println!("  policy root:  {root} (TIRITH_POLICY_ROOT)");
    }
    println!(
        "  data dir:     {}",
        info.data_dir.as_deref().unwrap_or("not found")
    );
    println!(
        "  log path:     {}",
        info.log_path.as_deref().unwrap_or("not found")
    );
    println!(
        "  last trigger: {}",
        info.last_trigger_path.as_deref().unwrap_or("not found")
    );
    println!(
        "  cloaking:     {}",
        if info.cloaking_available {
            "available"
        } else {
            "not available (Unix-only)"
        }
    );
    println!(
        "  webhooks:     {}",
        if info.webhooks_available {
            "available"
        } else {
            "not available (Unix-only)"
        }
    );

    if let Some(other) = &info.outdated_daemon {
        println!("  daemon:       still {other}, so its answers are not used");
        println!("                run `tirith daemon stop`, then start it again");
    }
    print!("{}", agent_lines(&info.agents, &info.agent_adapters));

    if let Some(ref tdb) = info.threat_db {
        if !tdb.installed {
            println!("  threat DB:    not installed — run 'tirith threat-db update'");
        } else if let Some(ref err) = tdb.error {
            println!("  threat DB:    ERROR: {err}");
            println!("                re-download with 'tirith threat-db update --force'");
        } else if tdb.signature_valid == Some(false) {
            println!(
                "  threat DB:    INVALID SIGNATURE — re-download with 'tirith threat-db update --force'"
            );
        } else if tdb.stale {
            let age_str = match tdb.age_hours {
                Some(h) if h < 48.0 => format!("{:.0}h old", h),
                Some(h) => format!("{:.0}d old", h / 24.0),
                None => "unknown age".to_string(),
            };
            println!("  threat DB:    STALE ({age_str}) — run 'tirith threat-db update'");
        } else {
            let path = tdb.path.as_deref().unwrap_or("unknown");
            let age_str = match tdb.age_hours {
                Some(h) if h < 1.0 => format!("{:.0}m old", h * 60.0),
                Some(h) if h < 48.0 => format!("{:.0}h old", h),
                Some(h) => format!("{:.0}d old", h / 24.0),
                None => "unknown age".to_string(),
            };
            let total = tdb.total_entries.unwrap_or(0);
            let sig = if tdb.signature_valid == Some(true) {
                "signature ok"
            } else {
                "signature unknown"
            };
            println!("  threat DB:    {path} ({age_str}, {total} entries, {sig})");
        }
    } else {
        println!("  threat DB:    not available");
    }

    // M10 ch5 — opt-in anomaly baseline, always shown. When on but sparse, call
    // out early-baseline mode (risk #2) so the "first time" Info flood reads as
    // expected.
    if info.baseline.enabled {
        if info.baseline.early_baseline_mode {
            println!(
                "  anomaly base: ON — early-baseline mode ({} obs; signals not yet meaningful until {})",
                info.baseline.total_observations,
                tirith_core::baseline::EARLY_BASELINE_ENTRIES,
            );
        } else {
            println!(
                "  anomaly base: ON ({} observations in window)",
                info.baseline.total_observations
            );
        }
    } else {
        println!("  anomaly base: off (opt-in — enable with 'tirith baseline learn')");
    }

    // Stack E (E5) — runtime-containment capsule coverage for this host. An
    // operator sees, at a glance, whether enforcing surfaces (`pkg install`, the
    // contained gateway / `tirith run --capsule`) work here or fail closed.
    {
        let c = &info.capsule;
        if c.deny_all_enforceable {
            println!(
                "  capsule:      backend '{}' — deny-all containment ENFORCEABLE \
                 (fs={}, exec={}, raw-net-deny={}, rlimits={}, env={}, handles={})",
                c.backend_id,
                c.fs_read_enforced && c.fs_write_enforced,
                c.exec_limited,
                c.network_raw_denied,
                c.resource_limits_enforced,
                c.env_isolated,
                c.handles_isolated,
            );
        } else {
            println!(
                "  capsule:      backend '{}' — containment NOT fully enforceable on this host; \
                 enforcing surfaces fail closed",
                c.backend_id
            );
        }
        // Domain egress is never enforceable on the current backends (the broker is
        // not yet wired to a verified raw-socket block); report it honestly.
        println!(
            "                domain-egress enforceable: {}{}",
            c.domain_egress_enforceable,
            if c.external_helpers.is_empty() {
                String::new()
            } else {
                let names: Vec<&str> = c.external_helpers.iter().map(|h| h.name).collect();
                format!(
                    " | external helper(s) detected on PATH: {}",
                    names.join(", ")
                )
            }
        );
    }

    if let Some(ref gaps) = info.detection_gaps {
        println!();
        println!("Detection coverage (last 7 days)");
        if gaps.audit_history_truncated {
            println!("  Recent audit tail only; older history was not inspected.");
        }
        println!(
            "  {} commands scanned, {} blocked, {} warned",
            gaps.total_commands, gaps.blocked, gaps.warned
        );
        println!(
            "  {} of {} records have full detection data{}",
            gaps.records_with_raw,
            gaps.total_commands,
            if gaps.records_without_raw > 0 {
                format!(" ({} legacy, pre-upgrade)", gaps.records_without_raw)
            } else {
                String::new()
            }
        );

        if gaps.hidden_findings == 0 && gaps.records_with_raw > 0 {
            println!("  No hidden findings in the analyzed records at current paranoia level");
        } else if gaps.hidden_findings == 0 && gaps.records_with_raw == 0 {
            println!(
                "  No raw detection data available (all records are pre-upgrade). Cannot assess hidden findings."
            );
        } else {
            let pct = if gaps.raw_total_findings > 0 {
                // Scoped to analyzed (raw_rule_ids) records, not the full set.
                (gaps.hidden_findings as f64 / gaps.raw_total_findings as f64 * 100.0) as usize
            } else {
                0
            };
            println!(
                "  Hidden: {} findings detected but not surfaced ({}% of raw detections in {} analyzed records)",
                gaps.hidden_findings, pct, gaps.records_analyzed
            );
            if !gaps.hidden_top_rules.is_empty() {
                let top_str: Vec<String> = gaps
                    .hidden_top_rules
                    .iter()
                    .map(|(rule, count)| format!("{rule} ({count})"))
                    .collect();
                println!("  Top hidden: {}", top_str.join(", "));
            }
        }

        println!();
        println!("  Paranoia levels:");
        let levels: [(u8, &str, &str); 3] = [
            (1, "1-2", "Medium+ only — hides Low and Info findings"),
            (3, "3", "Low+ — shows low-severity security patterns"),
            (4, "4", "All — full detection visibility"),
        ];
        for (threshold, label, desc) in &levels {
            let marker = if (*threshold <= 2 && gaps.current_paranoia <= 2)
                || (*threshold > 2 && gaps.current_paranoia == *threshold)
            {
                " (current)"
            } else {
                ""
            };
            println!("    {label}{marker}: {desc}");
        }

        if gaps.hidden_findings > 0 {
            let next_level = match gaps.current_paranoia {
                1 | 2 => 3,
                3 => 4,
                _ => gaps.current_paranoia,
            };
            println!();
            if next_level > gaps.current_paranoia {
                println!(
                    "  \u{2192} Set 'paranoia: {}' in .tirith/policy.yaml to surface these detections",
                    next_level
                );
            }
        }
    }

    use tirith_core::license::KeyFormatStatus;
    match tirith_core::license::key_format_status() {
        KeyFormatStatus::LegacyUnsigned => {
            println!(
                "  license key:  WARNING: Using unsigned legacy license key. Official v0.3.0+ releases require signed tokens, so this key is ignored for tier verification."
            );
        }
        KeyFormatStatus::LegacyInvalid => {
            println!("  license key:  WARNING: Invalid legacy license format. Key will not be recognized.");
        }
        KeyFormatStatus::Malformed => {
            println!("  license key:  WARNING: License key appears malformed (bad signed token structure).");
        }
        KeyFormatStatus::SignedStructural => {
            println!("  license key:  signed (structural check passed)");
        }
        KeyFormatStatus::NoKey => {
            println!("  license key:  not found");
        }
    }
}

/// Format the "could not read a shell profile" diagnostic. Caller-neutral (the
/// prefix is the caller's `command_label`, not a hard-coded "doctor:") and pure,
/// so a unit test can assert the wording without capturing stderr.
fn unreadable_profile_msg(
    command_label: &str,
    profile: &std::path::Path,
    err: &std::io::Error,
) -> String {
    format!(
        "{command_label} cannot read profile {}: {err}",
        profile.display()
    )
}

/// Whether a start-up file of this shell starts Tirith: `(profile_path,
/// is_configured)`. Cheap enough for callers that poll, so it does not notice a
/// PowerShell block that refuses an upgraded program; [`shell_state`] does.
pub(crate) fn check_shell_profile(shell: &str, command_label: &str) -> (Option<PathBuf>, bool) {
    let (profile, startup) = read_startup(shell, command_label, false);
    (profile, startup == Startup::Starts)
}

/// Judge every start-up file of this shell, and name the one that decides.
/// `command_label` is the caller's log prefix (so the shared path doesn't
/// surface a misleading "doctor:" elsewhere).
fn read_startup(shell: &str, command_label: &str, thorough: bool) -> (Option<PathBuf>, Startup) {
    let target = match crate::cli::shell_target::resolve_for_shell(shell) {
        Ok(target) => target,
        Err(error) => {
            eprintln!("{command_label} shell target unavailable: {error}");
            return (None, Startup::Absent);
        }
    };
    let mut profile_candidates: Vec<PathBuf> =
        target.profiles.iter().map(|p| p.path.clone()).collect();
    // These are valid manual startup routes, but their presence never proves
    // that a particular current shell actually sourced them.
    if shell == "zsh" {
        if let Some(root) = target.profiles.first().and_then(|p| p.path.parent()) {
            profile_candidates.extend([root.join(".zshenv"), root.join(".zprofile")]);
        }
    }
    if shell == "fish" {
        if let Some(root) = target.profiles.first().and_then(|p| p.path.parent()) {
            if let Ok(entries) = std::fs::read_dir(root.join("conf.d")) {
                let mut snippets: Vec<_> = entries
                    .flatten()
                    .map(|e| e.path())
                    .filter(|p| p.extension().and_then(|e| e.to_str()) == Some("fish"))
                    .collect();
                snippets.sort();
                profile_candidates.extend(snippets);
            }
        }
    }

    // Scan ALL candidates — the first existing file may not be the configured one.
    let mut first_existing = None;
    let mut failing = None;
    for profile in &profile_candidates {
        if profile.exists() {
            if first_existing.is_none() {
                first_existing = Some(profile.clone());
            }
            match std::fs::read_to_string(profile) {
                Ok(contents) => {
                    match startup_file::judge(
                        shell,
                        &contents,
                        Some(&target.operator_home),
                        thorough,
                    ) {
                        Startup::Starts => return (Some(profile.clone()), Startup::Starts),
                        failure @ Startup::Fails(_) if failing.is_none() => {
                            failing = Some((Some(profile.clone()), failure));
                        }
                        _ => {}
                    }
                }
                Err(e) => {
                    eprintln!("{}", unreadable_profile_msg(command_label, profile, &e));
                }
            }
        }
    }

    failing.unwrap_or_else(|| {
        let primary = first_existing.or_else(|| profile_candidates.into_iter().next());
        (primary, Startup::Absent)
    })
}

/// `tirith doctor --simulate-enter`: run the bash enter-mode delivery self-test
/// (spawn a disposable PTY bash, source the hook in enter mode, verify an
/// allowed command runs once and a blocked one is stopped) and cache the result
/// for the hook. Proves whether `bind -x` on Enter works HERE (issue #111)
/// rather than guessing from the bash version.
#[cfg(unix)]
fn run_simulate_enter(json: bool) -> i32 {
    if !json {
        println!("tirith: running bash enter-mode delivery self-test...");
    }
    let outcome = crate::cli::bash_capability::run_and_cache();
    let observed_at = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let mut evidence =
        crate::cli::protection_evidence::ProtectionEvidence::configuration("unknown", false, true);
    evidence.surface = "disposable-bash-enter-probe".into();
    // This probe owns a disposable native shell, never the calling terminal.
    // Its scope stays explicit even when its delivery self-test succeeds.
    let passed = outcome.capability.enables_enter();
    evidence.source = "disposable-native-shell-test".into();
    evidence.observed_at = Some(observed_at);
    evidence.expires_at = Some(observed_at.saturating_add(1));
    evidence.fresh = passed;
    evidence.verified_blocking = passed;
    evidence.state = if passed {
        crate::cli::protection_evidence::ProtectionState::ObservedBlocking
    } else {
        crate::cli::protection_evidence::ProtectionState::Unknown
    };
    evidence.invalidation_reason =
        (!passed).then(|| "disposable shell did not complete its allow-and-block self-test".into());
    if json {
        let result = serde_json::json!({
            "schema_version": 1,
            "shell": "bash",
            "executable": outcome.bash_path,
            "version": outcome.bash_version,
            "protection_evidence": evidence,
            "detail": outcome.reason,
            "cache_path": outcome.cache_path,
            "current_shell_verified": false,
        });
        return if write_json_stdout(&result, "tirith doctor: cannot write probe evidence") {
            0
        } else {
            1
        };
    }
    println!("  tested surface: disposable bash (current shell remains unverified)");

    if let Some(v) = &outcome.bash_version {
        println!("  bash version:   {v}");
    }
    if let Some(p) = &outcome.bash_path {
        println!("  bash binary:    {}", p.display());
    }
    println!("  enter delivery: {}", outcome.capability.describe());
    println!("  detail:         {}", outcome.reason);

    match &outcome.cache_path {
        Some(path) => println!("  cached to:      {}", path.display()),
        None => println!("  cache:          NOT written (hook keeps its safe default)"),
    }

    println!();
    // Enter mode is enabled for new shells only when the verdict is `works` AND
    // the cache was written (the hook reads the cache; a failed write → preexec).
    if outcome.capability.enables_enter() && outcome.cache_path.is_some() {
        println!("tirith: enter mode (blocking) is enabled for bash in new shells.");
    } else if outcome.capability.enables_enter() {
        println!("tirith: enter-mode delivery works here, but the capability cache could not");
        println!("        be written — new shells will fall back to preexec until it can be.");
    } else {
        println!("tirith: bash will use preexec mode (warn-only). For blocking, set");
        println!("        TIRITH_BASH_PREEXEC_ENFORCE=1, or run tirith on a shell where");
        println!("        enter-mode delivery works.");
        println!();
        println!("        Preexec enforcement needs to own the whole typed line, so it");
        println!("        refuses at startup and says so when any of these hold:");
        println!("          - HISTCONTROL/HISTIGNORE filter history (ignorespace,");
        println!("            ignoredups, ignoreboth), or history is off");
        println!("          - extdebug is already enabled outside tirith");
        println!("          - PROMPT_COMMAND is readonly, associative, or otherwise");
        println!("            cannot be bracketed");
        println!("        It also drops to off mid-session if another tool takes over the");
        println!("        DEBUG trap. Enter mode has none of these constraints.");
    }
    0
}

/// Non-Unix stub: enter mode / `bind -x` are Unix-only.
#[cfg(not(unix))]
fn run_simulate_enter(json: bool) -> i32 {
    if json {
        let result = serde_json::json!({"schema_version": 1, "status": "unsupported", "surface": "disposable-bash-enter-probe", "current_shell_verified": false});
        return if write_json_stdout(&result, "tirith doctor: cannot write probe evidence") {
            0
        } else {
            1
        };
    }
    println!("tirith: --simulate-enter is only meaningful on Unix (bash enter mode)");
    0
}

fn reset_safe_mode() -> i32 {
    let state_dir = match tirith_core::policy::state_dir() {
        Some(d) => d,
        None => {
            eprintln!("tirith: could not determine state directory");
            return 1;
        }
    };

    let flag = state_dir.join("bash-safe-mode");
    if flag.exists() {
        match std::fs::remove_file(&flag) {
            Ok(()) => {
                println!("tirith: bash safe-mode flag removed");
                println!("  Next shell will attempt enter mode again.");
                0
            }
            Err(e) => {
                eprintln!("tirith: failed to remove {}: {e}", flag.display());
                1
            }
        }
    } else {
        println!("tirith: no bash safe-mode flag found (enter mode is already enabled)");
        0
    }
}

#[cfg(test)]
#[cfg(unix)]
mod tests {
    use super::*;
    use crate::cli::test_harness::{with_fake_env, CwdGuard, EnvGuard, ENV_LOCK};

    fn first_kiro(tools: &[DetectedTool]) -> Option<&DetectedTool> {
        tools.iter().find(|t| t.name == "kiro")
    }

    fn count_named(tools: &[DetectedTool], name: &str) -> usize {
        tools.iter().filter(|t| t.name == name).count()
    }

    #[test]
    fn bash_blocking_guidance_requires_a_fresh_working_enter_mode() {
        assert!(!bash_blocking_remediation_needed(
            None,
            Some("enter"),
            Some("works"),
            Some(true),
        ));
        for (requested, effective, capability, fresh) in [
            (None, Some("preexec"), Some("works"), Some(true)),
            (Some("preexec"), None, Some("works"), Some(true)),
            (None, None, Some("works"), Some(false)),
            (None, None, Some("broken"), Some(true)),
            (None, None, None, None),
        ] {
            assert!(
                bash_blocking_remediation_needed(requested, effective, capability, fresh,),
                "missing, stale, broken, or preexec state must retain blocking guidance"
            );
        }
    }

    // M13 #132 F2: the shared `check_shell_profile` diagnostic must use the
    // caller's prefix, not a hard-coded "doctor:".
    #[test]
    fn unreadable_profile_msg_uses_caller_label_not_hardcoded_doctor() {
        let profile = PathBuf::from("/tmp/.zshrc");
        let err = std::io::Error::new(std::io::ErrorKind::PermissionDenied, "denied");

        // Doctor's observable output is preserved: same prefix + wording.
        let doctor_msg = unreadable_profile_msg("tirith: doctor:", &profile, &err);
        assert_eq!(
            doctor_msg,
            "tirith: doctor: cannot read profile /tmp/.zshrc: denied"
        );

        // The onboard caller surfaces "onboard:", never the old "doctor:" label —
        // proving the prefix is no longer hard-coded inside the helper.
        let onboard_msg = unreadable_profile_msg("tirith: onboard:", &profile, &err);
        assert!(
            onboard_msg.starts_with("tirith: onboard:"),
            "onboard label must drive the prefix, got: {onboard_msg}"
        );
        assert!(
            !onboard_msg.contains("doctor:"),
            "helper must not emit a hard-coded 'doctor:' prefix, got: {onboard_msg}"
        );
        assert!(onboard_msg.contains("cannot read profile /tmp/.zshrc: denied"));
    }

    /// A rendered Pi-family guard body, as setup writes it.
    fn rendered_guard(integration: &str) -> String {
        format!(
            "const TIRITH_BIN = \"/opt/tirith/bin/tirith\";\nconst TIRITH_INTEGRATION = \"{integration}\";\npi.on(\"tool_call\", () => {{}});\n"
        )
    }

    fn write_executable(path: &std::path::Path, body: &str) {
        use std::os::unix::fs::PermissionsExt;
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(path, body).unwrap();
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o755)).unwrap();
    }

    fn write_settings(path: &std::path::Path, settings: serde_json::Value) {
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(path, settings.to_string()).unwrap();
    }

    /// Claude Code settings that start the script below `folder` for every
    /// shell tool, as releases before the `|| exit 2` guard wrote them.
    fn claude_settings(folder: &str) -> serde_json::Value {
        let entry = |matcher: &str| {
            serde_json::json!({"matcher": matcher, "hooks": [{
                "type": "command",
                "command": format!("python3 \"{folder}/.claude/hooks/tirith-check.py\""),
            }]})
        };
        serde_json::json!({"hooks": {
            "PreToolUse": [entry("Bash"), entry("Monitor|PowerShell")]
        }})
    }

    /// Gemini CLI project settings, as 0.4.2 and older wrote them.
    fn gemini_settings() -> serde_json::Value {
        serde_json::json!({"hooks": {"BeforeTool": [{
            "matcher": "run_shell_command",
            "hooks": [{
                "type": "command",
                "command": "python3 \"$GEMINI_PROJECT_DIR/.gemini/hooks/tirith-security-guard-gemini.py\"",
            }],
        }]}})
    }

    fn write_effective_wrapper(path: &std::path::Path, protocol: &str) {
        let adapter = path.parent().unwrap().join("tirith-check.py");
        write_executable(&adapter, crate::assets::TIRITH_CHECK_PY);
        write_executable(
            path,
            &crate::cli::setup::pre_tool_use_wrapper(
                protocol,
                "/opt/tirith/bin/tirith",
                "/usr/bin/python3",
                &adapter,
            )
            .unwrap(),
        );
    }

    /// The wrapper an earlier release wrote: no missing-interpreter guard.
    fn write_pre_guard_wrapper(path: &std::path::Path, protocol: &str) {
        let adapter = path.parent().unwrap().join("tirith-check.py");
        write_executable(&adapter, crate::assets::TIRITH_CHECK_PY);
        let adapter = crate::cli::setup::shell_quote(adapter.to_str().unwrap(), "bash");
        write_executable(
            path,
            &format!(
                "#!/bin/sh\n# Generated by `tirith setup`. Runs the shared pre-tool-use adapter with\n# this host's wire protocol. Do not edit; re-run setup to refresh it.\nTIRITH_BIN=/opt/tirith/bin/tirith \\\nTIRITH_HOOK_PROTOCOL={protocol} \\\nexec /usr/bin/python3 {adapter}\n"
            ),
        );
    }

    #[test]
    fn detect_ai_tools_reports_installed_blocking_hooks() {
        // `configured_scope: Some(..)` means Tirith is actually wired in, so the
        // artifacts here are the real shapes setup writes, and the assertion
        // below that a placeholder-bearing or unexecutable artifact is NOT
        // reported is what keeps "exists" from being mistaken for "works".
        with_fake_env(true, |home, cwd| {
            let cwd = cwd.expect("cwd set");
            for (relative, integration) in [
                (".pi/agent/extensions/tirith-guard.ts", "pi-cli"),
                (".prime/agent/extensions/tirith-guard.ts", "prime-agent"),
                (".omp/agent/hooks/pre/tirith-guard.ts", "omp"),
            ] {
                let path = home.join(relative);
                std::fs::create_dir_all(path.parent().unwrap()).unwrap();
                std::fs::write(&path, rendered_guard(integration)).unwrap();
            }
            let cline_wrapper = cline_hook_artifact(home);
            write_effective_wrapper(&cline_wrapper, "cline");

            let tools = detect_ai_tools_with(home, Some(cwd));
            for name in ["pi-cli", "prime-agent", "omp", "cline"] {
                let found = tools
                    .iter()
                    .find(|t| t.name == name)
                    .unwrap_or_else(|| panic!("{name} hook not detected"));
                assert_eq!(found.configured_scope, Some("user"), "{name}");
                assert_eq!(found.hook_state, HookInstallState::Effective, "{name}");
                assert_eq!(count_named(&tools, name), 1, "{name} must appear once");
            }
        });
    }

    #[test]
    fn detect_ai_tools_retains_broken_hook_artifacts_for_repair() {
        with_fake_env(true, |home, cwd| {
            let cwd = cwd.expect("cwd set");
            // A guard that was never substituted.
            let guard = home.join(".omp/agent/hooks/pre/tirith-guard.ts");
            std::fs::create_dir_all(guard.parent().unwrap()).unwrap();
            std::fs::write(
                &guard,
                "const TIRITH_BIN = \"__TIRITH_BIN__\";\npi.on(\"tool_call\", () => {});\n",
            )
            .unwrap();
            // A Cline wrapper with the right content and no executable bit.
            let cline_wrapper = cline_hook_artifact(home);
            std::fs::create_dir_all(cline_wrapper.parent().unwrap()).unwrap();
            std::fs::write(
                &cline_wrapper,
                "#!/bin/sh\nexec python3 tirith-check.py cline\n",
            )
            .unwrap();
            // An OpenHands hooks.json with no Tirith entry at all.
            std::fs::create_dir_all(home.join(".openhands")).unwrap();
            std::fs::write(home.join(".openhands/hooks.json"), "{\"stop\": []}").unwrap();

            let tools = detect_ai_tools_with(home, Some(cwd));
            for name in ["omp", "cline", "openhands"] {
                let found = tools
                    .iter()
                    .find(|tool| tool.name == name)
                    .unwrap_or_else(|| panic!("{name} broken hook must remain repairable"));
                assert_eq!(found.hook_state, HookInstallState::Broken, "{name}");
            }
        });
    }

    #[test]
    fn detect_ai_tools_uses_setup_resolvers_for_custom_and_profile_paths() {
        with_fake_env(true, |home, cwd| {
            let cwd = cwd.expect("cwd set");
            let pi_root = home.join("custom-pi-agent");
            let prime_root = home.join("custom-prime-agent");
            let _pi = EnvGuard::set("PI_CODING_AGENT_DIR", &pi_root);
            let _prime = EnvGuard::set("PRIME_AGENT_CODING_AGENT_DIR", &prime_root);
            let _omp_profile = EnvGuard::set("OMP_PROFILE", std::path::Path::new("work"));
            let _omp_config = EnvGuard::set("PI_CONFIG_DIR", std::path::Path::new("custom-omp"));

            std::fs::create_dir_all(&pi_root).unwrap();
            std::fs::create_dir_all(&prime_root).unwrap();
            std::fs::create_dir_all(home.join("custom-omp/profiles/work/agent")).unwrap();

            let tools = detect_ai_tools_with(home, Some(cwd));
            for name in ["pi-cli", "prime-agent", "omp"] {
                let found = tools
                    .iter()
                    .find(|tool| tool.name == name)
                    .unwrap_or_else(|| panic!("{name} custom installation not detected"));
                assert_eq!(found.configured_scope, Some("user"), "{name}");
                assert_eq!(found.hook_state, HookInstallState::Absent, "{name}");
            }

            let omp_path = crate::cli::setup::omp_user_guard_path(home).unwrap();
            assert_eq!(
                omp_path,
                home.join("custom-omp/profiles/work/agent/hooks/pre/tirith-guard.ts")
            );
        });
    }

    fn render_shell_hook(template: &str, tirith: &str, python: &str) -> String {
        template
            .replace("__TIRITH_BIN__", tirith)
            .replace("__TIRITH_PYTHON__", python)
    }

    #[test]
    fn rendered_asset_matches_accepts_setup_substitutions_and_rejects_drift() {
        for template in [
            crate::assets::CURSOR_HOOK_SH,
            crate::assets::VSCODE_HOOK_SH,
            crate::assets::WINDSURF_HOOK_SH,
        ] {
            for (tirith, python) in [
                ("/opt/tirith/bin/tirith", "/usr/bin/python3"),
                ("tirith", "'/Users/a b/py thon/bin/python3'"),
                (
                    "/Users/o'brien/bin/tirith",
                    "'/Users/o'\\''brien/bin/python3'",
                ),
            ] {
                let rendered = render_shell_hook(template, tirith, python);
                assert!(
                    rendered_asset_matches(&rendered, template, SHELL_HOOK_PLACEHOLDERS),
                    "{tirith} {python}"
                );
                assert!(!rendered_asset_matches(
                    &format!("{rendered}\n"),
                    template,
                    SHELL_HOOK_PLACEHOLDERS
                ));
            }
            // An earlier release's adapter: same placeholders, different logic.
            let older = template.replacen("-I -S -c", "-c", 1);
            assert_ne!(older, template);
            let rendered = render_shell_hook(&older, "/opt/tirith/bin/tirith", "/usr/bin/python3");
            assert!(!rendered_asset_matches(
                &rendered,
                template,
                SHELL_HOOK_PLACEHOLDERS
            ));
            // One placeholder rendered with two different values never matches.
            let inconsistent = render_shell_hook(
                &template.replacen("__TIRITH_BIN__", "/elsewhere/tirith", 1),
                "/opt/tirith/bin/tirith",
                "/usr/bin/python3",
            );
            assert!(!rendered_asset_matches(
                &inconsistent,
                template,
                SHELL_HOOK_PLACEHOLDERS
            ));
            // A substituted value is a single line.
            let multiline =
                render_shell_hook(template, "/opt/tirith\nrm -rf ~", "/usr/bin/python3");
            assert!(!rendered_asset_matches(
                &multiline,
                template,
                SHELL_HOOK_PLACEHOLDERS
            ));
            // A tampered placeholder line is not a setup value: setup writes a
            // shell-quoted absolute interpreter and a bare or absolute Tirith
            // path that the double-quoted expansion cannot interpret.
            for (tirith, python) in [
                (
                    "/opt/tirith/bin/tirith",
                    "/usr/bin/python3; echo '{\"permission\":\"allow\"}'; exit 0",
                ),
                ("/opt/tirith/bin/tirith", "python3"),
                ("/opt/tirith/bin/tirith", "'/usr/bin/python3"),
                ("/opt/tirith/bin/tirith", "/usr/bin/python3 #"),
                ("/opt/tirith/bin/tirith", ""),
                ("/opt/$(touch /tmp/x)/tirith", "/usr/bin/python3"),
                ("/opt/tirith\"; exit 0; \"", "/usr/bin/python3"),
                ("/opt/`id`/tirith", "/usr/bin/python3"),
                ("/opt/ti}rith", "/usr/bin/python3"),
                ("/opt/tirith\\", "/usr/bin/python3"),
                ("/opt/ti\\\\rith", "/usr/bin/python3"),
                ("relative/tirith", "/usr/bin/python3"),
                ("", "/usr/bin/python3"),
            ] {
                let rendered = render_shell_hook(template, tirith, python);
                assert!(
                    !rendered_asset_matches(&rendered, template, SHELL_HOOK_PLACEHOLDERS),
                    "tampered value accepted: {tirith:?} {python:?}"
                );
            }
        }

        let guard = crate::assets::TIRITH_GUARD_TS
            .replace("\"__TIRITH_BIN__\"", "\"/opt/tirith/bin/tirith\"")
            .replace("\"__TIRITH_INTEGRATION__\"", "\"omp\"");
        assert!(rendered_asset_matches(
            &guard,
            crate::assets::TIRITH_GUARD_TS,
            PI_GUARD_PLACEHOLDERS
        ));
        assert!(!rendered_asset_matches(
            &rendered_guard("omp"),
            crate::assets::TIRITH_GUARD_TS,
            PI_GUARD_PLACEHOLDERS
        ));
        // Guard values must be the canonical JSON string literals setup writes:
        // an absolute Tirith path and the host's own integration name.
        for (binary, integration) in [
            (r#""/x"; globalThis.allow = true; "y""#, r#""omp""#),
            (r#""\/opt\/tirith\/bin\/tirith""#, r#""omp""#),
            (r#""tirith""#, r#""omp""#),
            (r#"'/opt/tirith/bin/tirith'"#, r#""omp""#),
            (r#""/opt/tirith/bin/tirith""#, r#""evil""#),
            (r#""/opt/tirith/bin/tirith""#, r#""omp" || "x""#),
        ] {
            let tampered = crate::assets::TIRITH_GUARD_TS
                .replace("\"__TIRITH_BIN__\"", binary)
                .replace("\"__TIRITH_INTEGRATION__\"", integration);
            assert!(
                !rendered_asset_matches(
                    &tampered,
                    crate::assets::TIRITH_GUARD_TS,
                    PI_GUARD_PLACEHOLDERS
                ),
                "tampered guard accepted: {binary} {integration}"
            );
        }
        // A guard labelled for another Pi-family host is not this host's.
        assert!(rendered_adapter_matches(
            Some("omp"),
            &guard,
            crate::assets::TIRITH_GUARD_TS,
            PI_GUARD_PLACEHOLDERS
        ));
        assert!(!rendered_adapter_matches(
            Some("pi-cli"),
            &guard,
            crate::assets::TIRITH_GUARD_TS,
            PI_GUARD_PLACEHOLDERS
        ));

        for asset in [
            crate::assets::TIRITH_CHECK_PY,
            crate::assets::KIRO_HOOK_PY,
            crate::assets::COPILOT_HOOK_PY,
            crate::assets::GEMINI_HOOK_PY,
            crate::assets::OPENCLAW_GUARD_TS,
        ] {
            assert!(rendered_asset_matches(asset, asset, VERBATIM));
            assert!(!rendered_asset_matches(
                &format!("{asset}# local edit\n"),
                asset,
                VERBATIM
            ));
            assert!(!rendered_asset_matches(&asset[1..], asset, VERBATIM));
        }
    }

    #[test]
    fn agent_adapters_report_current_and_stale_installs_with_a_force_remedy() {
        with_fake_env(true, |home, cwd| {
            let cwd = cwd.expect("cwd set");
            let cursor = home.join(".cursor/hooks/tirith-hook.sh");
            write_executable(
                &cursor,
                &render_shell_hook(
                    crate::assets::CURSOR_HOOK_SH,
                    "/opt/tirith/bin/tirith",
                    "/usr/bin/python3",
                ),
            );
            write_settings(
                &home.join(".cursor/hooks.json"),
                serde_json::json!({"version": 1, "hooks": {"beforeShellExecution": [
                    {"command": cursor, "type": "command", "timeout": 15}
                ]}}),
            );
            let claude = home.join(".claude/hooks/tirith-check.py");
            write_executable(&claude, "#!/usr/bin/env python3\n# adapter from 0.4.x\n");
            write_settings(
                &home.join(".claude/settings.json"),
                claude_settings("$HOME"),
            );
            let gemini = cwd.join(".gemini/hooks/tirith-security-guard-gemini.py");
            write_executable(&gemini, crate::assets::GEMINI_HOOK_PY);
            write_settings(&cwd.join(".gemini/settings.json"), gemini_settings());
            let omp = crate::cli::setup::omp_user_guard_path(home).unwrap();
            write_executable(&omp, &rendered_guard("omp"));

            let reports = gather_agent_adapters_with(home, Some(cwd));
            let find = |tool: &str| {
                reports
                    .iter()
                    .find(|report| report.tool == tool)
                    .unwrap_or_else(|| panic!("{tool} adapter not reported: {reports:?}"))
            };
            let cursor_report = find("cursor");
            assert_eq!(cursor_report.scope, "user");
            assert_eq!(cursor_report.state, AdapterState::Current);
            assert_eq!(cursor_report.remedy, None);
            assert_eq!(cursor_report.path, cursor.display().to_string());

            let claude_report = find("claude-code");
            assert_eq!(claude_report.scope, "user");
            assert_eq!(claude_report.state, AdapterState::Stale);
            assert_eq!(
                claude_report.remedy.as_deref(),
                Some("tirith setup claude-code --scope user --force")
            );

            let gemini_report = find("gemini-cli");
            assert_eq!(gemini_report.scope, "project");
            assert_eq!(gemini_report.state, AdapterState::Current);

            assert_eq!(find("omp").state, AdapterState::Stale);
            for absent in ["vscode", "windsurf", "kiro", "openclaw", "copilot-cli"] {
                assert!(
                    reports.iter().all(|report| report.tool != absent),
                    "{absent}: {reports:?}"
                );
            }
        });
    }

    #[test]
    fn an_adapter_that_lost_a_registration_or_its_script_is_stale() {
        with_fake_env(false, |home, _cwd| {
            let state = |tool: &str| {
                gather_agent_adapters_with(home, None)
                    .into_iter()
                    .find(|report| report.tool == tool)
                    .map(|report| report.state)
            };
            let kiro = home.join(".kiro");
            let copilot = crate::cli::setup::copilot_home(home);
            let run = |script: &std::path::Path| {
                format!(
                    "python3 {}",
                    crate::cli::setup::shell_quote(script.to_str().unwrap(), "bash")
                )
            };
            let kiro_script = kiro.join("hooks/kiro-hook.py");
            let copilot_script = copilot.join("hooks/copilot-cli-hook.py");
            for (tool, script, text, registrations) in [
                (
                    "kiro",
                    kiro_script.clone(),
                    crate::assets::KIRO_HOOK_PY,
                    vec![
                        (
                            kiro.join("hooks/tirith-security.json"),
                            serde_json::json!({"hooks": [{
                                "trigger": "PreToolUse",
                                "action": {"type": "command", "command": run(&kiro_script)},
                            }]}),
                        ),
                        (
                            kiro.join("agents/tirith-security.json"),
                            serde_json::json!({"hooks": {"preToolUse": [
                                {"matcher": "execute_bash", "command": run(&kiro_script)}
                            ]}}),
                        ),
                    ],
                ),
                (
                    "copilot-cli",
                    copilot_script.clone(),
                    crate::assets::COPILOT_HOOK_PY,
                    vec![(
                        copilot.join("hooks/tirith-security.json"),
                        serde_json::json!({"hooks": {"preToolUse": [
                            {"type": "command", "bash": run(&copilot_script)}
                        ]}}),
                    )],
                ),
            ] {
                assert_eq!(state(tool), None, "{tool}: nothing installed");
                write_executable(&script, text);
                let restore = || {
                    for (file, settings) in &registrations {
                        write_settings(file, settings.clone());
                    }
                };
                restore();
                assert_eq!(state(tool), Some(AdapterState::Current), "{tool}");
                for (file, _) in &registrations {
                    std::fs::write(file, "{}").unwrap();
                    assert_eq!(state(tool), Some(AdapterState::Stale), "{tool}: emptied");
                    std::fs::remove_file(file).unwrap();
                    assert_eq!(state(tool), Some(AdapterState::Stale), "{tool}: removed");
                    restore();
                }
                std::fs::remove_file(&script).unwrap();
                assert_eq!(state(tool), Some(AdapterState::Stale), "{tool}: no script");
            }
        });
    }

    #[test]
    fn a_claude_adapter_registered_for_some_shell_tools_is_stale() {
        with_fake_env(false, |home, _cwd| {
            write_executable(
                &home.join(".claude/hooks/tirith-check.py"),
                crate::assets::TIRITH_CHECK_PY,
            );
            let state = || {
                let reports = gather_agent_adapters_with(home, None);
                let claude = reports.iter().find(|report| report.tool == "claude-code");
                claude.expect("adapter reported").state
            };
            let entry = |matcher: &str| {
                serde_json::json!({"matcher": matcher, "hooks": [{
                    "type": "command",
                    "command": "python3 \"$HOME/.claude/hooks/tirith-check.py\"",
                }]})
            };
            for (entries, expected) in [
                (vec![], AdapterState::NotStarted),
                (vec![entry("Bash")], AdapterState::Stale),
                (
                    vec![entry("Bash"), entry("Monitor|PowerShell")],
                    AdapterState::Current,
                ),
            ] {
                let settings = serde_json::json!({"hooks": {"PreToolUse": entries}});
                std::fs::write(home.join(".claude/settings.json"), settings.to_string()).unwrap();
                assert_eq!(state(), expected, "{settings}");
            }
        });
    }

    #[test]
    fn agent_adapters_are_found_up_to_the_repository_root() {
        with_fake_env(true, |home, cwd| {
            let cwd = cwd.expect("cwd set");
            // A repository whose root holds a stale project adapter, and a
            // project adapter above that root that belongs to another tree.
            let outer = cwd.join("outer");
            let repo = outer.join("repo");
            let subdir = repo.join("crates/inner");
            std::fs::create_dir_all(repo.join(".git")).unwrap();
            std::fs::create_dir_all(&subdir).unwrap();
            write_executable(
                &repo.join(".claude/hooks/tirith-check.py"),
                "#!/usr/bin/env python3\n# adapter from an earlier release\n",
            );
            write_settings(
                &repo.join(".claude/settings.json"),
                claude_settings("${CLAUDE_PROJECT_DIR:-.}"),
            );
            write_executable(
                &repo.join(".gemini/hooks/tirith-security-guard-gemini.py"),
                crate::assets::GEMINI_HOOK_PY,
            );
            write_settings(&repo.join(".gemini/settings.json"), gemini_settings());
            write_executable(
                &outer.join(".cursor/hooks/tirith-hook.sh"),
                "#!/bin/sh\n# not this repository's adapter\n",
            );

            let reports = gather_agent_adapters_with(home, Some(&subdir));
            let claude = reports
                .iter()
                .find(|report| report.tool == "claude-code")
                .unwrap_or_else(|| panic!("repository adapter not found: {reports:?}"));
            assert_eq!(claude.scope, "project");
            assert_eq!(claude.state, AdapterState::Stale);
            assert_eq!(
                claude.path,
                repo.join(".claude/hooks/tirith-check.py")
                    .display()
                    .to_string()
            );
            assert_eq!(claude.setup_dir, Some(repo.display().to_string()));
            // Setup writes this adapter where it runs, so the remedy runs there.
            assert_eq!(
                claude.remedy.as_deref(),
                Some(
                    format!(
                        "cd {} && tirith setup claude-code --scope project --force",
                        crate::cli::setup::shell_quote(repo.to_str().unwrap(), "bash")
                    )
                    .as_str()
                )
            );
            let gemini = reports
                .iter()
                .find(|report| report.tool == "gemini-cli")
                .unwrap();
            assert_eq!(gemini.state, AdapterState::Current);
            assert_eq!(gemini.remedy, None);
            // Discovery stops at the `.git` boundary, as policy discovery does.
            assert!(
                reports.iter().all(|report| report.tool != "cursor"),
                "{reports:?}"
            );

            // From the directory that holds the adapter, the remedy needs no cd.
            let reports = gather_agent_adapters_with(home, Some(&repo));
            let claude = reports
                .iter()
                .find(|report| report.tool == "claude-code")
                .unwrap();
            assert_eq!(claude.setup_dir, None);
            assert_eq!(
                claude.remedy.as_deref(),
                Some("tirith setup claude-code --scope project --force")
            );
        });
    }

    #[cfg(unix)]
    #[test]
    fn a_wrapper_without_the_missing_interpreter_guard_needs_repair() {
        with_fake_env(true, |home, cwd| {
            let wrapper = cline_hook_artifact(home);
            write_pre_guard_wrapper(&wrapper, "cline");
            let tools = detect_ai_tools_with(home, cwd);
            let cline = tools.iter().find(|tool| tool.name == "cline").unwrap();
            assert_eq!(cline.hook_state, HookInstallState::Broken);

            write_effective_wrapper(&wrapper, "cline");
            let tools = detect_ai_tools_with(home, cwd);
            let cline = tools.iter().find(|tool| tool.name == "cline").unwrap();
            assert_eq!(cline.hook_state, HookInstallState::Effective);
        });
    }

    #[test]
    fn agent_lines_name_the_limit_the_reason_and_the_place() {
        with_fake_env(true, |home, _cwd| {
            let _env = [
                EnvGuard::remove("CLAUDE_CONFIG_DIR"),
                EnvGuard::remove("CODEX_HOME"),
            ];
            let lines = || {
                let agents = agents::agent_statuses_with(home, Some(home));
                agent_lines(&agents, &gather_agent_adapters_with(home, Some(home)))
            };
            std::fs::create_dir_all(home.join(".vscode")).unwrap();
            std::fs::create_dir_all(home.join(".codex")).unwrap();
            let text = lines();
            assert!(
                text.contains("go to a project folder and run `tirith setup vscode` there"),
                "{text}"
            );
            assert!(text.contains("run `tirith setup codex`"), "{text}");
            assert!(!text.contains("agent tools:"), "{text}");

            // Registered, Codex still has no hook, and the report says so.
            std::fs::write(
                home.join(".codex/config.toml"),
                "[mcp_servers.tirith-gateway]\ncommand = \"/opt/tirith\"\n",
            )
            .unwrap();
            let text = lines();
            assert!(
                text.contains(&format!(
                    "agent tools:  Codex (your account) — {TOOLS_ONLY}"
                )),
                "{text}"
            );

            // A script that nothing starts, and a wrapper without its script.
            write_executable(
                &home.join(".claude/hooks/tirith-check.py"),
                crate::assets::TIRITH_CHECK_PY,
            );
            write_executable(&cline_hook_artifact(home), "#!/bin/sh\n");
            let text = lines();
            assert!(text.contains("claude-code (user): NOT STARTED"), "{text}");
            assert!(
                text.contains(
                    "the agent's own settings do not start it; \
                     run `tirith setup claude-code --scope user --force`"
                ),
                "{text}"
            );
            assert!(text.contains("cline (user): BROKEN"), "{text}");
            assert!(
                text.contains("run `tirith setup cline --scope user --force`"),
                "{text}"
            );
        });
    }

    #[test]
    fn agent_adapter_shared_by_both_scopes_is_reported_once_as_user() {
        with_fake_env(false, |home, _| {
            let _config_dir = EnvGuard::remove("CLAUDE_CONFIG_DIR");
            let adapter = home.join(".claude/hooks/tirith-check.py");
            write_executable(&adapter, crate::assets::TIRITH_CHECK_PY);
            write_settings(
                &home.join(".claude/settings.json"),
                claude_settings("$HOME"),
            );
            let reports = gather_agent_adapters_with(home, Some(home));
            let claude: Vec<_> = reports
                .iter()
                .filter(|report| report.tool == "claude-code")
                .collect();
            assert_eq!(claude.len(), 1, "{reports:?}");
            assert_eq!(claude[0].scope, "user");
            assert_eq!(claude[0].state, AdapterState::Current);
        });
    }

    #[test]
    fn complete_wrapper_chain_requires_the_adjacent_current_adapter() {
        with_fake_env(true, |home, cwd| {
            let wrapper = cline_hook_artifact(home);
            write_effective_wrapper(&wrapper, "cline");
            let adapter = wrapper.parent().unwrap().join("tirith-check.py");
            std::fs::remove_file(&adapter).unwrap();

            let tools = detect_ai_tools_with(home, cwd);
            let cline = tools.iter().find(|tool| tool.name == "cline").unwrap();
            assert_eq!(cline.hook_state, HookInstallState::Broken);

            write_executable(&adapter, "# stale adapter\n");
            let tools = detect_ai_tools_with(home, cwd);
            let cline = tools.iter().find(|tool| tool.name == "cline").unwrap();
            assert_eq!(cline.hook_state, HookInstallState::Broken);
        });
    }

    #[test]
    fn hook_reads_refuse_symlinks_fifos_and_oversized_files() {
        let _shared_state = tirith_test_support::SharedStateGuard::acquire();
        use std::ffi::CString;
        use std::os::unix::ffi::OsStrExt as _;

        let dir = tempfile::tempdir().unwrap();
        let regular = dir.path().join("regular");
        std::fs::write(&regular, "ok").unwrap();
        let link = dir.path().join("link");
        std::os::unix::fs::symlink(&regular, &link).unwrap();
        assert!(read_hook_text(&link).is_none());

        let oversized = dir.path().join("oversized");
        let file = std::fs::File::create(&oversized).unwrap();
        file.set_len(MAX_DOCTOR_HOOK_BYTES + 1).unwrap();
        assert!(read_hook_text(&oversized).is_none());

        let fifo = dir.path().join("fifo");
        let fifo_c = CString::new(fifo.as_os_str().as_bytes()).unwrap();
        if unsafe { libc::mkfifo(fifo_c.as_ptr(), 0o600) } == 0 {
            assert!(read_hook_text(&fifo).is_none());
        }
    }

    #[test]
    fn detect_ai_tools_reports_openhands_hooks_at_both_scopes_project_first() {
        with_fake_env(true, |home, cwd| {
            let cwd = cwd.expect("cwd set");
            let _work_dir = EnvGuard::remove("OPENHANDS_WORK_DIR");
            let install = |root: &std::path::Path| {
                let wrapper = root.join(".openhands/hooks/tirith-pre-tool-use");
                write_effective_wrapper(&wrapper, "openhands");
                let quoted = crate::cli::setup::shell_quote(wrapper.to_str().unwrap(), "bash");
                std::fs::write(
                    root.join(".openhands/hooks.json"),
                    serde_json::json!({
                        "pre_tool_use": [{
                            "matcher": "terminal",
                            "hooks": [{"type": "command", "command": quoted, "timeout": 15}]
                        }]
                    })
                    .to_string(),
                )
                .unwrap();
            };
            // User-level only: reported as user.
            install(home);
            let tools = detect_ai_tools_with(home, Some(cwd));
            let found = tools
                .iter()
                .find(|t| t.name == "openhands")
                .expect("user hook");
            assert_eq!(found.configured_scope, Some("user"));
            assert_eq!(found.hook_state, HookInstallState::Effective);

            // Add the work-dir one: project wins, and there is still one row.
            install(cwd);
            let tools = detect_ai_tools_with(home, Some(cwd));
            let found = tools
                .iter()
                .find(|t| t.name == "openhands")
                .expect("project hook");
            assert_eq!(found.configured_scope, Some("project"));
            assert_eq!(found.hook_state, HookInstallState::Effective);
            assert_eq!(count_named(&tools, "openhands"), 1);
        });
    }

    #[test]
    fn detect_ai_tools_prefers_the_project_grok_hook_and_never_doubles_it() {
        with_fake_env(true, |home, cwd| {
            let cwd = cwd.expect("cwd set");
            std::fs::create_dir_all(cwd.join(".git")).unwrap();
            for base in [home.to_path_buf(), cwd.to_path_buf()] {
                let hooks = base.join(".grok/hooks");
                std::fs::create_dir_all(&hooks).unwrap();
                write_executable(
                    &hooks.join("tirith-check.py"),
                    crate::assets::TIRITH_CHECK_PY,
                );
                let adapter = crate::cli::setup::shell_quote(
                    hooks.join("tirith-check.py").to_str().unwrap(),
                    "bash",
                );
                let hook_config = serde_json::json!({
                    "hooks": {"PreToolUse": [{"matcher": "Bash", "hooks": [{
                        "type": "command", "command": format!("/usr/bin/python3 {adapter}"), "timeout": 15,
                        "env": {"TIRITH_BIN": "/opt/tirith/bin/tirith", "TIRITH_HOOK_PROTOCOL": "grok-build"}
                    }]}]}
                })
                .to_string();
                std::fs::write(hooks.join("tirith.json"), hook_config).unwrap();
            }
            let _cwd = CwdGuard::set(cwd);

            let tools = detect_ai_tools_with(home, Some(cwd));
            assert_eq!(
                count_named(&tools, "grok-build"),
                1,
                "a host configured at both scopes must still report one row"
            );
            assert_eq!(
                tools
                    .iter()
                    .find(|t| t.name == "grok-build")
                    .unwrap()
                    .configured_scope,
                Some("project")
            );
            assert_eq!(
                tools
                    .iter()
                    .find(|t| t.name == "grok-build")
                    .unwrap()
                    .hook_state,
                HookInstallState::Effective
            );
        });
    }

    #[test]
    fn detect_ai_tools_passes_kiro_user_scope() {
        with_fake_env(true, |home, cwd| {
            let cwd = cwd.expect("cwd set");
            std::fs::create_dir_all(home.join(".kiro/agents")).unwrap();
            std::fs::write(home.join(".kiro/agents/tirith-security.json"), "{}").unwrap();

            let tools = detect_ai_tools_with(home, Some(cwd));
            let k = first_kiro(&tools).expect("kiro detected");
            assert_eq!(k.configured_scope, Some("user"));
            assert_eq!(count_named(&tools, "kiro"), 1, "exactly one kiro entry");
        });
    }

    #[test]
    fn detect_ai_tools_passes_kiro_project_scope() {
        with_fake_env(true, |home, cwd| {
            let cwd = cwd.expect("cwd set");
            std::fs::create_dir_all(cwd.join(".kiro/agents")).unwrap();
            std::fs::write(cwd.join(".kiro/agents/tirith-security.json"), "{}").unwrap();

            let tools = detect_ai_tools_with(home, Some(cwd));
            let k = first_kiro(&tools).expect("kiro detected");
            assert_eq!(k.configured_scope, Some("project"));
            assert_eq!(count_named(&tools, "kiro"), 1);
        });
    }

    #[test]
    fn detect_ai_tools_passes_kiro_project_scope_from_subdir() {
        with_fake_env(true, |home, cwd| {
            let cwd = cwd.expect("cwd set");
            std::fs::create_dir_all(cwd.join(".kiro/agents")).unwrap();
            std::fs::write(cwd.join(".kiro/agents/tirith-security.json"), "{}").unwrap();
            let subdir = cwd.join("sub").join("dir");
            std::fs::create_dir_all(&subdir).unwrap();

            let tools = detect_ai_tools_with(home, Some(&subdir));
            let k = first_kiro(&tools).expect("kiro detected from subdir");
            assert_eq!(k.configured_scope, Some("project"));
        });
    }

    #[test]
    fn detect_ai_tools_kiro_user_bootstrap_only() {
        with_fake_env(true, |home, cwd| {
            let cwd = cwd.expect("cwd set");
            std::fs::create_dir_all(home.join(".kiro")).unwrap();
            let tools = detect_ai_tools_with(home, Some(cwd));
            let k = first_kiro(&tools).expect("kiro bootstrap");
            assert_eq!(k.configured_scope, None);
            assert_eq!(count_named(&tools, "kiro"), 1);
        });
    }

    #[test]
    fn detect_ai_tools_kiro_project_bootstrap_from_subdir() {
        with_fake_env(true, |home, cwd| {
            let cwd = cwd.expect("cwd set");
            // Workspace .kiro/ but no managed file — bootstrap path.
            std::fs::create_dir_all(cwd.join(".kiro")).unwrap();
            let subdir = cwd.join("sub").join("dir");
            std::fs::create_dir_all(&subdir).unwrap();

            let tools = detect_ai_tools_with(home, Some(&subdir));
            let k = first_kiro(&tools).expect("kiro project-bootstrap");
            assert_eq!(k.configured_scope, None);
            assert_eq!(count_named(&tools, "kiro"), 1);
        });
    }

    #[test]
    fn detect_ai_tools_kiro_project_bootstrap_beats_user_bootstrap() {
        with_fake_env(true, |home, cwd| {
            let cwd = cwd.expect("cwd set");
            std::fs::create_dir_all(home.join(".kiro")).unwrap();
            std::fs::create_dir_all(cwd.join(".kiro")).unwrap();
            // Neither has a managed file
            let tools = detect_ai_tools_with(home, Some(cwd));
            let k = first_kiro(&tools).expect("kiro detected");
            assert_eq!(
                k.configured_scope, None,
                "bootstrap (no managed file) is the right verdict"
            );
            assert_eq!(
                count_named(&tools, "kiro"),
                1,
                "exactly one entry, not duplicate project+user bootstrap"
            );
        });
    }

    #[test]
    fn detect_ai_tools_kiro_prefers_project_over_user() {
        with_fake_env(true, |home, cwd| {
            let cwd = cwd.expect("cwd set");
            std::fs::create_dir_all(home.join(".kiro/agents")).unwrap();
            std::fs::write(home.join(".kiro/agents/tirith-security.json"), "{}").unwrap();
            std::fs::create_dir_all(cwd.join(".kiro/agents")).unwrap();
            std::fs::write(cwd.join(".kiro/agents/tirith-security.json"), "{}").unwrap();

            let tools = detect_ai_tools_with(home, Some(cwd));
            let k = first_kiro(&tools).expect("kiro detected");
            assert_eq!(k.configured_scope, Some("project"));
            assert_eq!(count_named(&tools, "kiro"), 1);
        });
    }

    /// Regression (policy.rs::find_workspace_kiro_dir): cwd under $HOME with only
    /// `~/.kiro/agents/tirith-security.json` must report user-scope, not project
    /// (without the home-exclusion it would treat `~/.kiro/` as a workspace).
    #[test]
    fn detect_ai_tools_does_not_classify_home_kiro_as_project() {
        with_fake_env(true, |home, _cwd| {
            // User-scope managed file at ~/.kiro/agents/tirith-security.json.
            std::fs::create_dir_all(home.join(".kiro/agents")).unwrap();
            std::fs::write(home.join(".kiro/agents/tirith-security.json"), "{}").unwrap();

            // Cwd is a subdirectory *inside* HOME — no project .kiro/ anywhere.
            let project = home.join("projects").join("myrepo");
            std::fs::create_dir_all(&project).unwrap();

            let tools = detect_ai_tools_with(home, Some(&project));
            let k = first_kiro(&tools).expect("kiro detected");
            assert_eq!(
                k.configured_scope,
                Some("user"),
                "user-scope agent must NOT be misclassified as project just because cwd is under $HOME"
            );
            assert_eq!(count_named(&tools, "kiro"), 1);
        });
    }

    /// Regression: with no managed file, a cwd under $HOME must take the
    /// user-bootstrap branch, not project-bootstrap, from `~/.kiro/`.
    #[test]
    fn detect_ai_tools_home_kiro_only_is_user_bootstrap_not_project() {
        with_fake_env(true, |home, _cwd| {
            // Only ~/.kiro/ exists, no managed file.
            std::fs::create_dir_all(home.join(".kiro")).unwrap();

            // Cwd inside $HOME with no project .kiro/.
            let project = home.join("projects").join("myrepo");
            std::fs::create_dir_all(&project).unwrap();

            let tools = detect_ai_tools_with(home, Some(&project));
            let k = first_kiro(&tools).expect("kiro bootstrap");
            assert_eq!(
                k.configured_scope, None,
                "bootstrap entry, not configured project"
            );
            // Sanity: ensure we collapsed to one entry (no duplicate project+user).
            assert_eq!(count_named(&tools, "kiro"), 1);
        });
    }

    #[test]
    fn detect_ai_tools_kiro_prefers_user_over_bootstrap() {
        with_fake_env(true, |home, cwd| {
            let cwd = cwd.expect("cwd set");
            std::fs::create_dir_all(home.join(".kiro/agents")).unwrap();
            std::fs::write(home.join(".kiro/agents/tirith-security.json"), "{}").unwrap();
            // No project workspace
            let tools = detect_ai_tools_with(home, Some(cwd));
            let k = first_kiro(&tools).expect("kiro detected");
            assert_eq!(k.configured_scope, Some("user"));
            assert_eq!(count_named(&tools, "kiro"), 1);
        });
    }

    // --- collect_policy_paths (#112) ---------------------------------------
    //
    // `with_fake_env` installs isolated values for `TIRITH_POLICY_ROOT` and
    // `XDG_CONFIG_HOME`; these tests remove both so they exercise the fallback
    // discovery order rather than the explicit-root branches. Cwd is passed
    // explicitly.

    #[test]
    fn collect_policy_paths_finds_repo_root_policy() {
        with_fake_env(true, |_home, cwd| {
            let cwd = cwd.expect("cwd set");
            let _root = EnvGuard::remove("TIRITH_POLICY_ROOT");
            let _xdg = EnvGuard::remove("XDG_CONFIG_HOME");
            std::fs::create_dir_all(cwd.join(".git")).unwrap();
            std::fs::create_dir_all(cwd.join(".tirith")).unwrap();
            std::fs::write(cwd.join(".tirith/policy.yaml"), "fail_mode: open\n").unwrap();

            let expected = cwd.join(".tirith/policy.yaml").display().to_string();
            assert_eq!(
                collect_policy_paths(cwd.to_str()),
                vec![expected],
                "doctor must list the repo-root policy",
            );
        });
    }

    #[test]
    fn collect_policy_paths_walks_up_from_subdir() {
        with_fake_env(true, |_home, cwd| {
            let cwd = cwd.expect("cwd set");
            let _root = EnvGuard::remove("TIRITH_POLICY_ROOT");
            let _xdg = EnvGuard::remove("XDG_CONFIG_HOME");
            std::fs::create_dir_all(cwd.join(".git")).unwrap();
            std::fs::create_dir_all(cwd.join(".tirith")).unwrap();
            std::fs::write(cwd.join(".tirith/policy.yaml"), "fail_mode: open\n").unwrap();
            let subdir = cwd.join("src/inner");
            std::fs::create_dir_all(&subdir).unwrap();

            let expected = cwd.join(".tirith/policy.yaml").display().to_string();
            assert_eq!(
                collect_policy_paths(subdir.to_str()),
                vec![expected],
                "walk-up from a subdir must surface the repo-root policy",
            );
        });
    }

    #[test]
    fn collect_policy_paths_finds_cwd_policy_without_git() {
        with_fake_env(true, |_home, cwd| {
            let cwd = cwd.expect("cwd set");
            let _root = EnvGuard::remove("TIRITH_POLICY_ROOT");
            let _xdg = EnvGuard::remove("XDG_CONFIG_HOME");
            // `tirith policy init` run outside a git repo (e.g. in $HOME) writes
            // cwd/.tirith/policy.yaml with no .git boundary — the literal #112 repro.
            std::fs::create_dir_all(cwd.join(".tirith")).unwrap();
            std::fs::write(cwd.join(".tirith/policy.yaml"), "fail_mode: open\n").unwrap();

            let expected = cwd.join(".tirith/policy.yaml").display().to_string();
            assert_eq!(
                collect_policy_paths(cwd.to_str()),
                vec![expected],
                "a cwd-local policy with no .git must still be listed (#112 repro)",
            );
        });
    }

    #[test]
    fn collect_policy_paths_finds_user_config_policy_and_dedups() {
        with_fake_env(true, |home, cwd| {
            let cwd = cwd.expect("cwd set");
            let _root = EnvGuard::remove("TIRITH_POLICY_ROOT");
            let _xdg = EnvGuard::remove("XDG_CONFIG_HOME");
            // Only the user config dir has a policy; cwd has none.
            let config = home.join(".config/tirith");
            std::fs::create_dir_all(&config).unwrap();
            std::fs::write(config.join("policy.yaml"), "fail_mode: open\n").unwrap();

            let expected = config.join("policy.yaml").display().to_string();
            let paths = collect_policy_paths(cwd.to_str());
            assert_eq!(
                paths.len(),
                1,
                "active policy == user config policy must dedup to one entry: {paths:?}",
            );
            assert_eq!(paths, vec![expected]);
        });
    }

    #[test]
    fn collect_policy_paths_empty_when_no_policy() {
        with_fake_env(true, |_home, cwd| {
            let cwd = cwd.expect("cwd set");
            let _root = EnvGuard::remove("TIRITH_POLICY_ROOT");
            let _xdg = EnvGuard::remove("XDG_CONFIG_HOME");
            // Empty cwd tempdir, no .git, fake $HOME has no config policy.
            assert!(
                collect_policy_paths(cwd.to_str()).is_empty(),
                "no policy anywhere must yield an empty list",
            );
        });
    }

    #[test]
    fn safe_mode_overridden_only_when_flag_and_enter() {
        assert!(safe_mode_overridden_by_env(true, Some("enter")));
        assert!(!safe_mode_overridden_by_env(false, Some("enter"))); // no flag
        assert!(!safe_mode_overridden_by_env(true, Some("preexec"))); // not enter
        assert!(!safe_mode_overridden_by_env(true, None)); // env unset
        assert!(!safe_mode_overridden_by_env(true, Some("Enter"))); // case-sensitive
    }

    // --- compat report: shell-tool conflict detection ----------------------

    #[test]
    fn tool_in_profile_detects_mention() {
        let tmp = tempfile::tempdir().unwrap();
        let profile = tmp.path().join(".zshrc");
        std::fs::write(
            &profile,
            "eval \"$(tirith init --shell zsh)\"\neval \"$(starship init zsh)\"\n",
        )
        .unwrap();
        assert!(
            tool_in_profile("starship", Some(&profile)),
            "starship init line must be detected in the profile"
        );
        assert!(
            !tool_in_profile("atuin", Some(&profile)),
            "atuin is absent from the profile and must not be detected"
        );
    }

    #[test]
    fn tool_in_profile_handles_missing_profile() {
        // No profile path, and a non-existent path, both yield false rather
        // than erroring — detection is best-effort.
        assert!(!tool_in_profile("starship", None));
        let tmp = tempfile::tempdir().unwrap();
        let missing = tmp.path().join("does-not-exist");
        assert!(!tool_in_profile("starship", Some(&missing)));
    }

    #[cfg(unix)]
    #[test]
    fn tool_path_detection_is_pure_and_preserves_a_legitimate_hit() {
        use std::os::unix::fs::PermissionsExt as _;

        let directory = tempfile::tempdir().unwrap();
        let executable = directory.path().join("starship");
        std::fs::write(&executable, "#!/bin/sh\nexit 0\n").unwrap();
        let mut permissions = std::fs::metadata(&executable).unwrap().permissions();
        permissions.set_mode(0o700);
        std::fs::set_permissions(&executable, permissions).unwrap();
        let path = std::env::join_paths([directory.path()]).unwrap();

        assert!(tool_on_path_from("starship", &path));
        assert!(!tool_on_path_from("missing", &path));
    }

    #[test]
    fn detect_shell_tool_conflicts_reports_only_profile_hits_when_offline_of_path() {
        let _shared_state = tirith_test_support::SharedStateGuard::acquire();
        // A tool mentioned only in the profile (not on PATH) must still be
        // surfaced, with `in_profile` true and `on_path` reflecting reality.
        let tmp = tempfile::tempdir().unwrap();
        let profile = tmp.path().join(".bashrc");
        std::fs::write(&profile, "eval \"$(zoxide init bash)\"\n").unwrap();

        let found = detect_shell_tool_conflicts(Some(&profile));
        let zoxide = found.iter().find(|t| t.name == "zoxide");
        assert!(
            zoxide.is_some(),
            "zoxide mentioned in profile must be reported, got: {found:?}"
        );
        assert!(
            zoxide.unwrap().in_profile,
            "zoxide must be flagged as present in the profile"
        );
        // A tool that is neither on PATH nor in the profile must be absent.
        assert!(
            !found.iter().any(|t| t.name == "direnv" && !t.on_path),
            "direnv with no signal at all must not appear"
        );
    }

    #[test]
    fn known_shell_tools_covers_the_documented_set() {
        // The compat report promises detection of these specific tools; guard
        // against an accidental removal from the table.
        let names: Vec<&str> = KNOWN_SHELL_TOOLS.iter().map(|(n, _)| *n).collect();
        for expected in [
            "atuin", "starship", "fzf", "zoxide", "direnv", "mise", "asdf",
        ] {
            assert!(
                names.contains(&expected),
                "{expected} must be in the known shell-tool table"
            );
        }
    }

    // --- protection-status rendering --------------------------------------

    #[test]
    fn full_doctor_human_markers_do_not_claim_verified_protection() {
        for s in [
            Some("blocks"),
            Some("warn-only"),
            Some("degraded"),
            Some("off"),
            Some("future-value"),
            None,
        ] {
            let rendered = format_protection_status(s);
            if let Some(marker) = s {
                let label = if marker == "degraded" {
                    "DEGRADED"
                } else {
                    marker
                };
                assert!(rendered.contains(label));
                assert!(rendered.contains("reported by TIRITH_STATUS; blocking unverified"));
                assert!(!rendered.contains("a dangerous command is stopped"));
            } else {
                assert!(rendered.is_empty());
            }
        }
    }

    // --- bundle redaction: home-directory path ----------------------------

    #[test]
    fn redact_home_path_masks_the_literal_home_dir() {
        let _shared_state = tirith_test_support::SharedStateGuard::acquire();
        let home = std::path::Path::new("/Users/alice");
        let text = "hook dir: /Users/alice/.local/share/tirith/shell\npolicy: /Users/alice/.tirith/policy.yaml";
        let red = redact_home_path(text, Some(home));
        assert!(
            !red.contains("/Users/alice"),
            "the literal home path must not survive redaction, got:\n{red}"
        );
        assert!(
            red.contains("~/.local/share/tirith/shell"),
            "paths under home must be rewritten to ~, got:\n{red}"
        );
    }

    #[test]
    fn redact_home_path_handles_trailing_slash_and_degenerate_homes() {
        // A trailing separator on the home value must still collapse to `~`.
        let red = redact_home_path("x /home/bob/y", Some(std::path::Path::new("/home/bob/")));
        assert_eq!(red, "x ~/y");
        // A `/` or empty home must be a no-op — never rewrite every `/`.
        let untouched = "/usr/bin/tirith";
        assert_eq!(
            redact_home_path(untouched, Some(std::path::Path::new("/"))),
            untouched
        );
        assert_eq!(redact_home_path(untouched, None), untouched);
    }

    // --- bundle redaction: secrets / tokens -------------------------------

    #[test]
    fn redact_secrets_masks_secret_named_keys() {
        for line in [
            "GITHUB_TOKEN=ghp_aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
            "MY_API_KEY=whatever-value-here",
            "db_password=hunter2",
            "Some Secret: still-masked",
        ] {
            let red = redact_secrets(line);
            assert!(
                red.contains("<redacted>"),
                "a secret-named key must be masked: {line} -> {red}"
            );
        }
    }

    #[test]
    fn redact_secrets_masks_token_shaped_values() {
        // Even a benign-looking key must be scrubbed when the *value* looks
        // like a credential.
        for line in [
            "TIRITH_SESSION_ID=ghp_0123456789abcdef0123456789abcdef0123",
            "FOO=AKIAIOSFODNN7EXAMPLE",
            "BAR=eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.abcdefpracticallyajwt",
            "BAZ=a1b2c3d4e5f6g7h8i9j0k1l2m3n4o5p6",
        ] {
            let red = redact_secrets(line);
            assert!(
                red.contains("<redacted>"),
                "a token-shaped value must be masked: {line} -> {red}"
            );
        }
    }

    #[test]
    fn redact_secrets_leaves_benign_diagnostic_lines_intact() {
        // The bundle is full of benign key=value lines — they must survive.
        for line in [
            "detected shell: bash",
            "TIRITH_BASH_MODE=preexec",
            "effective mode: enter",
            "interactive:    true",
            "TERM=xterm-256color",
            "bash safe mode: false",
        ] {
            assert_eq!(
                redact_secrets(line),
                line,
                "benign diagnostic line must not be redacted: {line}"
            );
        }
    }

    #[test]
    fn looks_like_secret_does_not_flag_ordinary_values() {
        // Short values, words, numbers, and paths must NOT look like secrets.
        for v in [
            "preexec",
            "bash",
            "true",
            "1",
            "xterm-256color",
            "/Users/alice/.local/state/tirith",
            "warn-only",
        ] {
            assert!(
                !looks_like_secret(v),
                "{v:?} must not be classified as a secret"
            );
        }
    }

    // --- bundle assembly: end-to-end redaction ----------------------------

    /// Load-bearing safety test: the bundle must NOT contain a secret-shaped
    /// value in an allowlisted env var, nor the literal home-dir path.
    #[test]
    fn build_bundle_text_redacts_secrets_and_home_path() {
        with_fake_env(false, |home, _cwd| {
            // `TIRITH_SESSION_ID` is allowlisted so it IS emitted — but its
            // token-shaped value must be scrubbed by the value layer.
            let secret = "ghp_DEADBEEFdeadbeef0123456789abcdef0123";
            let _sid = EnvGuard::set("TIRITH_SESSION_ID", std::path::Path::new(secret));
            // A secret-named var NOT on the allowlist must never appear at all.
            let _leak = EnvGuard::set(
                "AWS_SECRET_ACCESS_KEY",
                std::path::Path::new("wJalrXUtnFEMIK7MDENGbPxRfiCYEXAMPLEKEY"),
            );

            let text = build_bundle_text(Some(home));

            assert!(
                !text.contains(secret),
                "a token-shaped value in an allowlisted env var must be redacted, got:\n{text}"
            );
            assert!(
                text.contains("TIRITH_SESSION_ID=<redacted>"),
                "the scrubbed var must still be listed (with a redacted value), got:\n{text}"
            );
            assert!(
                !text.contains("AWS_SECRET_ACCESS_KEY"),
                "a non-allowlisted secret var must not appear in the bundle at all, got:\n{text}"
            );
            assert!(
                !text.contains("wJalrXUtnFEMIK7MDENGbPxRfiCYEXAMPLEKEY"),
                "a non-allowlisted secret value must never leak, got:\n{text}"
            );
            // The literal home-directory path must be masked everywhere.
            let home_str = home.to_string_lossy();
            assert!(
                !text.contains(home_str.as_ref()),
                "the literal home path {home_str} must not survive in the bundle, got:\n{text}"
            );
        });
    }

    #[test]
    fn build_bundle_text_has_the_documented_sections() {
        with_fake_env(false, |home, _cwd| {
            let text = build_bundle_text(Some(home));
            for section in [
                "tirith diagnostic bundle",
                "== tirith ==",
                "== shell & protection ==",
                "== hook chain ==",
                "== policy ==",
                "== threat database ==",
                "== environment (curated, redacted) ==",
                "== end of bundle ==",
            ] {
                assert!(
                    text.contains(section),
                    "bundle missing section {section:?}, got:\n{text}"
                );
            }
        });
    }

    /// True for the predictable `tirith-bundle-YYYYMMDDTHHMMSSZ.txt` shape the F2
    /// fix eliminates (the new code uses a random suffix instead).
    fn is_predictable_timestamp_bundle_name(name: &str) -> bool {
        let Some(mid) = name
            .strip_prefix("tirith-bundle-")
            .and_then(|s| s.strip_suffix(".txt"))
        else {
            return false;
        };
        let bytes = mid.as_bytes();
        // YYYYMMDD (8) + 'T' + HHMMSS (6) + 'Z' == 16 chars exactly.
        bytes.len() == 16
            && bytes[..8].iter().all(u8::is_ascii_digit)
            && bytes[8] == b'T'
            && bytes[9..15].iter().all(u8::is_ascii_digit)
            && bytes[15] == b'Z'
    }

    #[test]
    fn is_predictable_timestamp_bundle_name_recognises_the_old_format() {
        // Sanity-check the matcher itself so the F2 test below cannot pass
        // vacuously: the OLD predictable name must be recognised, a random one
        // must not.
        assert!(is_predictable_timestamp_bundle_name(
            "tirith-bundle-20260522T143000Z.txt"
        ));
        assert!(!is_predictable_timestamp_bundle_name(
            "tirith-bundle-a9Xk2Q.txt"
        ));
        assert!(!is_predictable_timestamp_bundle_name("tirith-bundle-.txt"));
        assert!(!is_predictable_timestamp_bundle_name("unrelated.txt"));
    }

    /// F2: the diagnostic bundle must be written to a *random*, non-predictable
    /// path (no symlink/TOCTOU hole) and the file must be mode `0600`.
    #[test]
    fn write_bundle_file_uses_a_random_name_and_tight_mode() {
        let dir = tempfile::tempdir().expect("bundle dir");
        let body = "tirith diagnostic bundle\n== end of bundle ==\n";

        let path = write_bundle_file(dir.path(), body).expect("bundle write");

        // The file exists, is inside the requested dir, and round-trips.
        assert!(path.exists(), "bundle file must exist after the write");
        assert_eq!(
            path.parent(),
            Some(dir.path()),
            "bundle must land in the requested directory"
        );
        assert_eq!(
            std::fs::read_to_string(&path).expect("read bundle"),
            body,
            "bundle content must round-trip"
        );

        // The filename must NOT be the predictable timestamp form — that
        // predictable path is exactly the symlink/TOCTOU hole F2 closes.
        let name = path
            .file_name()
            .and_then(|n| n.to_str())
            .expect("bundle file name");
        assert!(
            !is_predictable_timestamp_bundle_name(name),
            "bundle filename {name:?} must not be the predictable \
             tirith-bundle-<timestamp>.txt form"
        );
        // A random tempfile name keeps the cosmetic prefix + .txt suffix.
        assert!(
            name.starts_with("tirith-bundle-") && name.ends_with(".txt"),
            "bundle name {name:?} should keep the tirith-bundle- prefix and .txt suffix"
        );

        // Two writes in the same dir must not collide — the random suffix and
        // O_EXCL create guarantee distinct files.
        let path2 = write_bundle_file(dir.path(), body).expect("second bundle write");
        assert_ne!(
            path, path2,
            "consecutive bundle writes must produce distinct random paths"
        );

        // On Unix the file must be mode 0600 — the bundle is redacted but a
        // diagnostic file still must not be group/world-readable.
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&path)
                .expect("bundle metadata")
                .permissions()
                .mode()
                & 0o777;
            assert_eq!(mode, 0o600, "bundle file must be mode 0600, got {mode:o}");
        }
    }

    /// Build a minimal `CompatReport` for the given shell and `TIRITH_STATUS`,
    /// with every other field at a benign default. Used by the F3 tests.
    fn compat_report_for(detected_shell: &str, tirith_status: Option<&str>) -> CompatReport {
        CompatReport {
            protection_evidence: crate::cli::protection_evidence::ProtectionEvidence::configuration(
                &crate::cli::prompt_status::protection_mode_from_status(tirith_status),
                false,
                true,
            ),
            version: "0.0.0-test".to_string(),
            binary_path: "/tmp/tirith".to_string(),
            detected_shell: detected_shell.to_string(),
            interactive: false,
            bash_requested_mode: None,
            bash_effective_mode: None,
            bash_effective_protection: None,
            tirith_status: tirith_status.map(str::to_string),
            bash_enter_capability: None,
            bash_enter_capability_fresh: None,
            bash_safe_mode: false,
            hook_dir: None,
            hook_source: super::super::init::HookSource::Unavailable,
            hooks_materialized: false,
            hooks_stale: false,
            shell_profile: None,
            hook_configured: false,
            shadow_binaries: Vec::new(),
            policy_paths: Vec::new(),
            threat_db: None,
            shell_tools: Vec::new(),
            powershell_compat: None,
            visual_audit: None,
        }
    }

    /// F3: `tirith doctor --compat` must surface `TIRITH_STATUS` for a
    /// **non-bash** shell. The status line was previously printed only inside
    /// the bash-only branch, so a `SHELL=/bin/zsh TIRITH_STATUS=degraded`
    /// invocation silently dropped it. `TIRITH_STATUS` is exported by the zsh,
    /// fish, and PowerShell hooks too, so the line must not be bash-gated.
    #[test]
    fn compat_human_surfaces_tirith_status_for_non_bash_shell() {
        let _shared_state = tirith_test_support::SharedStateGuard::acquire();
        for shell in ["zsh", "fish", "powershell", "nushell"] {
            let report = compat_report_for(shell, Some("degraded"));
            let out = format_compat_human(&report);
            assert!(
                out.contains("protection status:    DEGRADED"),
                "TIRITH_STATUS=degraded must be surfaced for a non-bash shell ({shell}); \
                 got:\n{out}"
            );
            // The bash-only block must NOT have run for a non-bash shell with
            // no bash env — the status line is the *only* protection signal.
            assert!(
                out.contains(&format!(
                    "no bash-specific mode state — detected shell is {shell}"
                )),
                "a non-bash shell with no bash env must take the non-bash branch ({shell}); \
                 got:\n{out}"
            );
        }
    }

    /// A plain (non-degraded) status is surfaced verbatim for a non-bash shell.
    #[test]
    fn compat_human_surfaces_plain_status_for_non_bash_shell() {
        let _shared_state = tirith_test_support::SharedStateGuard::acquire();
        let report = compat_report_for("zsh", Some("warn-only"));
        let out = format_compat_human(&report);
        assert!(
            out.contains("protection status:    warn-only"),
            "a non-degraded TIRITH_STATUS must still be surfaced for zsh; got:\n{out}"
        );
    }

    /// When `TIRITH_STATUS` is unset the compat report stays correct: no
    /// `protection status:` line, and no panic / stray formatting.
    #[test]
    fn compat_human_omits_status_line_when_unset() {
        let _shared_state = tirith_test_support::SharedStateGuard::acquire();
        let report = compat_report_for("zsh", None);
        let out = format_compat_human(&report);
        assert!(
            !out.contains("protection status:"),
            "no protection-status line should appear when TIRITH_STATUS is unset; got:\n{out}"
        );
        // The report is still well-formed and reaches the install-checks block.
        assert!(
            out.contains("Install checks"),
            "report must be complete; got:\n{out}"
        );
    }

    /// `compat_protection_status_line` is shell-independent by construction —
    /// it never consults a shell. This pins the F3 fix at the unit level.
    #[test]
    fn compat_protection_status_line_is_shell_independent() {
        assert_eq!(
            compat_protection_status_line(Some("degraded")).as_deref(),
            Some(
                "  protection status:    DEGRADED (reported by TIRITH_STATUS; blocking unverified)"
            )
        );
        assert_eq!(
            compat_protection_status_line(Some("blocks")).as_deref(),
            Some("  protection status:    blocks (reported by TIRITH_STATUS; blocking unverified)")
        );
        assert_eq!(compat_protection_status_line(None), None);
    }

    #[test]
    fn full_and_compat_doctor_do_not_promote_inherited_blocking() {
        let mut environment = ENV_LOCK.lock().unwrap_or_else(|p| p.into_inner());
        environment.set_env("TIRITH_VERIFIED_BLOCKING", "1");
        environment.set_env("TIRITH_INTEGRATION_VERSION", "0.4.2");
        environment.set_env("TIRITH_INTEGRATION_SHELL", "bash");
        // Suppress optional host-tool detection; this is an inherited-marker
        // regression, not a PowerShell or external capsule-helper qualification.
        let empty_path = environment.roots().home.join("empty-path");
        std::fs::create_dir(&empty_path).unwrap();
        environment.set_env("PATH", empty_path.as_os_str());
        for (reported, effective) in [("blocks", None), ("off", Some("blocks"))] {
            environment.set_env("TIRITH_STATUS", reported);
            if let Some(effective) = effective {
                environment.set_env("TIRITH_BASH_EFFECTIVE_PROTECTION", effective);
            } else {
                environment.remove_env("TIRITH_BASH_EFFECTIVE_PROTECTION");
            }
            let full = gather_info();
            let compat = gather_compat();
            let quick = gather_quick_info();
            for value in [
                serde_json::to_value(&full).unwrap(),
                serde_json::to_value(&compat).unwrap(),
            ] {
                assert_eq!(value["tirith_status"], reported);
                if let Some(effective) = effective {
                    assert_eq!(value["bash_effective_protection"], effective);
                } else {
                    assert!(value.get("bash_effective_protection").is_none());
                }
                let evidence = &value["protection_evidence"];
                assert_eq!(evidence["verified_blocking"], false);
                assert_eq!(evidence["fresh"], false);
                assert_eq!(evidence["source"], "inherited-environment-unverified");
                assert_ne!(evidence["state"], "observed-blocking");
                assert!(evidence["observed_at"].is_null());
                assert!(evidence["expires_at"].is_null());
                assert!(evidence["invalidation_reason"].is_string());
                assert_eq!(
                    evidence,
                    &serde_json::to_value(&quick.protection_evidence).unwrap()
                );
            }
            let human = format_compat_human(&compat);
            assert!(human.contains("blocking unverified"));
            assert!(human.contains("reported by TIRITH_STATUS"));
            assert!(!human.contains("observed-blocking"));
            assert!(format_protection_evidence(&full.protection_evidence)
                .contains("blocking unverified"));
            let full_value = serde_json::to_value(&full).unwrap();
            assert_eq!(full_value["hook_freshness"]["blocking_proof"], false);
            assert!(full_value["hook_freshness"]["this_shell"].is_string());
        }
    }

    #[test]
    fn bundle_env_allowlist_excludes_known_secret_holders() {
        // Defense-in-depth check: the curated allowlist must never name a
        // variable that conventionally holds a credential.
        for forbidden in [
            "AWS_SECRET_ACCESS_KEY",
            "AWS_SESSION_TOKEN",
            "OPENAI_API_KEY",
            "ANTHROPIC_API_KEY",
            "GITHUB_TOKEN",
            "GH_TOKEN",
            "NPM_TOKEN",
        ] {
            assert!(
                !BUNDLE_ENV_ALLOWLIST.contains(&forbidden),
                "{forbidden} must NOT be on the bundle env allowlist"
            );
        }
    }

    // M5 finding B: the PS-success branches of `format_compat_human` are
    // unreachable in CI (no `pwsh` on PATH), so pre-populate the PS section and
    // assert each `psreadline_available` branch's human text.

    fn compat_report_with_ps(psreadline_available: Option<bool>) -> CompatReport {
        let mut r = compat_report_for("powershell", None);
        r.powershell_compat = Some(PsCompatInfo {
            binary: "pwsh".to_string(),
            psreadline_available,
            hook_version_match: None,
        });
        r
    }

    #[cfg(unix)]
    #[test]
    fn powershell_compat_rejects_same_uid_path_shadows_without_execution() {
        use std::os::unix::fs::PermissionsExt as _;

        let _lock = ENV_LOCK.lock().unwrap_or_else(|error| error.into_inner());
        let temporary = tempfile::Builder::new()
            .prefix("tirith-doctor-powershell-shadow-")
            .tempdir_in(home::home_dir().expect("test account home"))
            .unwrap();
        let shadow_bin = temporary.path().join("shadow-bin");
        std::fs::create_dir(&shadow_bin).unwrap();
        let marker = temporary.path().join("powershell-helper-executed");
        let quoted_marker = marker.display().to_string().replace('\'', "'\"'\"'");
        for helper in ["pwsh", "powershell"] {
            let path = shadow_bin.join(helper);
            std::fs::write(
                &path,
                format!("#!/bin/sh\n: > '{quoted_marker}'\nexit 97\n"),
            )
            .unwrap();
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755)).unwrap();
        }

        let inherited = std::env::var_os("PATH").unwrap_or_default();
        let mut path_entries = vec![shadow_bin];
        path_entries.extend(std::env::split_paths(&inherited));
        let path = std::env::join_paths(path_entries).unwrap();
        let _path = EnvGuard::set("PATH", std::path::Path::new(path.as_os_str()));

        assert!(
            detect_powershell_binary("powershell").is_none(),
            "doctor must refuse same-UID PATH-selected PowerShell interpreters"
        );
        assert!(
            !marker.exists(),
            "doctor compatibility probing must not execute a PATH shadow"
        );
    }

    #[test]
    fn compat_human_ps_psreadline_some_true_renders_yes() {
        let _shared_state = tirith_test_support::SharedStateGuard::acquire();
        let out = format_compat_human(&compat_report_with_ps(Some(true)));
        assert!(
            out.contains("PSReadLine module: yes") || out.contains("PSReadLine module:     yes"),
            "PSReadLine yes branch must render 'PSReadLine module: ... yes'; got:\n{out}"
        );
    }

    #[test]
    fn compat_human_ps_psreadline_some_false_renders_no_with_hint() {
        let _shared_state = tirith_test_support::SharedStateGuard::acquire();
        let out = format_compat_human(&compat_report_with_ps(Some(false)));
        assert!(
            out.contains("no (key binding will not work)"),
            "PSReadLine false branch must render 'no (key binding will not work)'; got:\n{out}"
        );
    }

    #[test]
    fn compat_human_ps_psreadline_none_renders_unknown() {
        let out = format_compat_human(&compat_report_with_ps(None));
        assert!(
            out.contains("unknown (probe failed or timed out)"),
            "PSReadLine None branch must render 'unknown (probe failed or timed out)'; got:\n{out}"
        );
    }

    // ── Visual-audit compat (M12 ch2) ─────────────────────────────────
    //
    // `gather_visual_audit_compat` reads `config_dir()/visual-audit-result.json`
    // via `XDG_CONFIG_HOME`. Isolated under `ENV_LOCK`, result file synthesized
    // directly (no live audit run).

    /// A synthesized result file is read and summarized, fields intact.
    #[test]
    fn gather_visual_audit_compat_reads_synthesized_result() {
        let _lock = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let cfg = tempfile::tempdir().expect("config tempdir");
        let _xdg = EnvGuard::set("XDG_CONFIG_HOME", cfg.path());
        // config_dir() == $XDG_CONFIG_HOME + `tirith/`; write the result there.
        let tirith_cfg = cfg.path().join("tirith");
        std::fs::create_dir_all(&tirith_cfg).expect("mkdir tirith config");
        std::fs::write(
            tirith_cfg.join("visual-audit-result.json"),
            r#"{
                "audited_at": "2026-05-30T12:00:00+00:00",
                "terminal": "xterm-256color",
                "pairs_total": 12,
                "distinguishable": 9,
                "indistinguishable": 2,
                "skipped": 1,
                "results": []
            }"#,
        )
        .expect("write result");

        let info = gather_visual_audit_compat().expect("result file present → Some");
        assert_eq!(info.terminal, "xterm-256color");
        assert_eq!(info.pairs_total, 12);
        assert_eq!(info.distinguishable, 9);
        assert_eq!(info.indistinguishable, 2);
        assert_eq!(info.skipped, 1);
        assert_eq!(info.audited_at, "2026-05-30T12:00:00+00:00");
    }

    /// No result file → `None` (fail-safe), and the human report omits the
    /// visual-audit section entirely.
    #[test]
    fn gather_visual_audit_compat_absent_is_none() {
        let _lock = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let cfg = tempfile::tempdir().expect("config tempdir");
        let _xdg = EnvGuard::set("XDG_CONFIG_HOME", cfg.path());
        // No file written → None.
        assert!(
            gather_visual_audit_compat().is_none(),
            "absent result file must fail-safe to None"
        );

        let mut report = compat_report_for("zsh", None);
        report.visual_audit = None;
        let out = format_compat_human(&report);
        assert!(
            !out.contains("Visual audit"),
            "no visual-audit section should appear when the field is None; got:\n{out}"
        );
    }

    /// A present-but-malformed result file → `None` (never a panic).
    #[test]
    fn gather_visual_audit_compat_malformed_is_none() {
        let _lock = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let cfg = tempfile::tempdir().expect("config tempdir");
        let _xdg = EnvGuard::set("XDG_CONFIG_HOME", cfg.path());
        let tirith_cfg = cfg.path().join("tirith");
        std::fs::create_dir_all(&tirith_cfg).expect("mkdir tirith config");
        std::fs::write(
            tirith_cfg.join("visual-audit-result.json"),
            b"this is not json",
        )
        .expect("write malformed");
        assert!(
            gather_visual_audit_compat().is_none(),
            "malformed result file must fail-safe to None"
        );
    }

    /// When the field IS present, the human report renders the section with the
    /// local-only caveat and the indistinguishable-risk hint.
    #[test]
    fn compat_human_renders_visual_audit_section() {
        let mut report = compat_report_for("zsh", None);
        report.visual_audit = Some(VisualAuditCompatInfo {
            audited_at: "2026-05-30T12:00:00+00:00".to_string(),
            terminal: "screen".to_string(),
            pairs_total: 20,
            distinguishable: 17,
            indistinguishable: 3,
            skipped: 0,
        });
        let out = format_compat_human(&report);
        assert!(out.contains("Visual audit"), "section header; got:\n{out}");
        assert!(out.contains("recorded TERM:"), "TERM line; got:\n{out}");
        assert!(
            out.contains("local rendering risk"),
            "indistinguishable>0 must render the risk hint; got:\n{out}"
        );
        assert!(
            out.contains("not portable"),
            "local-only caveat must be present; got:\n{out}"
        );
    }

    // ── Quick status path (M14 — `tirith doctor --quick`) ─────────────────
    //
    // Pins the minimal JSON contract (three status fields + `schema_version`)
    // and proves the quick gather touches ONLY cheap sources (no audit-log /
    // threat-DB / baseline / shadow-binary probe). Env isolated under
    // `ENV_LOCK` so machine-level values can't leak in.

    /// The shared mapping (also used by `prompt-status`): `blocks` → `guarded`,
    /// `off`/empty/absent → `off`, unknown passed through verbatim.
    #[test]
    fn protection_mode_from_status_maps_known_and_unknown() {
        use crate::cli::prompt_status::protection_mode_from_status;
        assert_eq!(protection_mode_from_status(Some("blocks")), "guarded");
        assert_eq!(protection_mode_from_status(Some("warn-only")), "warn-only");
        assert_eq!(protection_mode_from_status(Some("degraded")), "degraded");
        assert_eq!(protection_mode_from_status(Some("off")), "off");
        assert_eq!(protection_mode_from_status(Some("")), "off");
        assert_eq!(protection_mode_from_status(None), "off");
        // Forward-compatible: an unrecognized status is passed through verbatim.
        assert_eq!(
            protection_mode_from_status(Some("futureValue")),
            "futureValue"
        );
    }

    /// Guard against re-divergence: `doctor --quick` and `prompt-status` both
    /// derive `protection_mode` from `TIRITH_STATUS` via the shared
    /// `protection_mode_from_status`, so they must agree for every status value.
    #[test]
    fn doctor_quick_and_prompt_status_agree_on_protection_mode() {
        let mut environment = ENV_LOCK.lock().unwrap_or_else(|p| p.into_inner());
        // Restore ambient `TIRITH_STATUS` on Drop; overwritten per-iteration.
        environment.remove_env("TIRITH_STATUS");
        // `gather_quick_info` now prefers `TIRITH_BASH_EFFECTIVE_PROTECTION`; a
        // dev running `cargo test` inside a tirith-protected shell would have it
        // ambiently exported, which would override the per-iteration
        // `TIRITH_STATUS` and spuriously diverge from `prompt-status`.
        let _eff_guard = EnvGuard::remove("TIRITH_BASH_EFFECTIVE_PROTECTION");

        for status in ["blocks", "warn-only", "degraded", "off", "", "futureValue"] {
            environment.set_env("TIRITH_STATUS", status);
            let doctor_mode = gather_quick_info().protection_mode;
            let prompt_mode = crate::cli::prompt_status::protection_mode_for_test();
            assert_eq!(
                doctor_mode, prompt_mode,
                "doctor --quick and prompt-status disagree for TIRITH_STATUS={status:?}"
            );
        }
    }

    /// `gather_quick_info` prefers the EXPORTED `TIRITH_BASH_EFFECTIVE_PROTECTION`
    /// signal and only falls back to `TIRITH_STATUS` when the effective var is
    /// unset/empty. `TIRITH_STATUS` is non-exported, so a protected external
    /// process must read the re-exported effective var to see the truth.
    #[test]
    fn gather_quick_info_prefers_effective_protection_over_status() {
        let _lock = ENV_LOCK.lock().unwrap_or_else(|p| p.into_inner());
        // Restore ambient values on Drop; overwritten below.
        let _eff_guard = EnvGuard::remove("TIRITH_BASH_EFFECTIVE_PROTECTION");
        let _status_guard = EnvGuard::remove("TIRITH_STATUS");

        // Effective var present and disagreeing with TIRITH_STATUS → it wins.
        let _eff = EnvGuard::set(
            "TIRITH_BASH_EFFECTIVE_PROTECTION",
            std::path::Path::new("blocks"),
        );
        let _status = EnvGuard::set("TIRITH_STATUS", std::path::Path::new("off"));
        assert_eq!(
            gather_quick_info().protection_mode,
            "guarded",
            "TIRITH_BASH_EFFECTIVE_PROTECTION=blocks must win over TIRITH_STATUS=off"
        );

        // Effective var unset → fall back to TIRITH_STATUS.
        drop(_eff);
        let _eff_removed = EnvGuard::remove("TIRITH_BASH_EFFECTIVE_PROTECTION");
        let _status2 = EnvGuard::set("TIRITH_STATUS", std::path::Path::new("warn-only"));
        assert_eq!(
            gather_quick_info().protection_mode,
            "warn-only",
            "absent effective var must fall back to TIRITH_STATUS=warn-only"
        );
    }

    /// The quick JSON has EXACTLY the four documented keys and nothing else
    /// (the extension contract must stay minimal/stable).
    #[test]
    fn quick_json_has_exactly_the_documented_fields() {
        let _shared_state = tirith_test_support::SharedStateGuard::acquire();
        let info = QuickDoctorInfo {
            schema_version: 1,
            protection_mode: "guarded".to_string(),
            protection_evidence: crate::cli::protection_evidence::ProtectionEvidence::configuration(
                "guarded", true, true,
            ),
            policy_path_used: Some("/repo/.tirith/policy.yaml".to_string()),
            hook_configured: true,
        };
        let v: serde_json::Value = serde_json::to_value(&info).expect("serialize QuickDoctorInfo");
        let obj = v.as_object().expect("quick JSON is an object");
        let mut keys: Vec<&str> = obj.keys().map(String::as_str).collect();
        keys.sort_unstable();
        assert_eq!(
            keys,
            [
                "hook_configured",
                "policy_path_used",
                "protection_evidence",
                "protection_mode",
                "schema_version"
            ],
            "quick JSON must carry exactly the documented field set"
        );
        // Field types are the contract the extension parses.
        assert!(
            obj["hook_configured"].is_boolean(),
            "hook_configured must be bool"
        );
        assert!(
            obj["protection_mode"].is_string(),
            "protection_mode must be a string"
        );
        assert!(
            obj["policy_path_used"].is_string() || obj["policy_path_used"].is_null(),
            "policy_path_used must be a string or null"
        );
        assert_eq!(obj["schema_version"], serde_json::json!(1));
    }

    /// `policy_path_used` is `null` (serializes to JSON null) when no policy is
    /// discovered, and `hook_configured` is a real bool.
    #[test]
    fn gather_quick_info_null_policy_when_none_discovered() {
        with_fake_env(true, |_home, _cwd| {
            let _root = EnvGuard::remove("TIRITH_POLICY_ROOT");
            let _xdg = EnvGuard::remove("XDG_CONFIG_HOME");
            let _status = EnvGuard::remove("TIRITH_STATUS");
            // Fresh fake $HOME/cwd, no .tirith/policy anywhere → discovery yields
            // None → JSON null.
            let info = gather_quick_info();
            assert_eq!(info.schema_version, 1);
            assert!(
                info.policy_path_used.is_none(),
                "no policy on disk must yield policy_path_used = None, got {:?}",
                info.policy_path_used
            );
            let v = serde_json::to_value(&info).unwrap();
            assert!(
                v["policy_path_used"].is_null(),
                "absent policy must serialize as JSON null"
            );
            // hook_configured is a genuine bool regardless of value.
            let _: bool = info.hook_configured;
        });
    }

    /// `policy_path_used` reflects a discovered policy (here via
    /// `TIRITH_POLICY_ROOT`, which has top discovery priority), and
    /// `protection_mode` is derived from `TIRITH_STATUS`.
    #[test]
    fn gather_quick_info_reflects_discovered_policy_and_status() {
        with_fake_env(true, |_home, _cwd| {
            let _xdg = EnvGuard::remove("XDG_CONFIG_HOME");
            let root = tempfile::tempdir().expect("policy root tempdir");
            std::fs::create_dir_all(root.path().join(".tirith")).unwrap();
            let policy = root.path().join(".tirith/policy.yaml");
            std::fs::write(&policy, "fail_mode: open\n").unwrap();
            let _root = EnvGuard::set("TIRITH_POLICY_ROOT", root.path());
            let _status = EnvGuard::set("TIRITH_STATUS", std::path::Path::new("blocks"));

            let info = gather_quick_info();
            assert_eq!(
                info.policy_path_used.as_deref(),
                Some(policy.display().to_string().as_str()),
                "TIRITH_POLICY_ROOT policy must be the discovered active path"
            );
            assert_eq!(
                info.protection_mode, "guarded",
                "TIRITH_STATUS=blocks must map to protection_mode=guarded"
            );
        });
    }

    #[cfg(unix)]
    #[test]
    fn detection_coverage_is_unavailable_for_unplaceable_audit_records() {
        with_fake_env(true, |home, _cwd| {
            let _xdg_data = EnvGuard::set("XDG_DATA_HOME", home);
            let data = tirith_core::policy::data_dir().unwrap();
            assert!(data.starts_with(home));
            std::fs::create_dir_all(&data).unwrap();
            let log = data.join("log.jsonl");
            let current = tirith_core::utc::rfc3339(jiff::Timestamp::now());
            let record = format!(r#"{{"timestamp":"{current}","action":"Warn"}}"#);
            std::fs::write(&log, &record).unwrap();
            let paranoia = 2;
            assert_eq!(check_detection_gaps(paranoia).unwrap().total_commands, 1);

            let historic = r#"{"timestamp":"9999-12-31T23:59:59Z","action":"Block"}"#;
            std::fs::write(log, format!("{record}\n{historic}\n")).unwrap();
            assert!(check_detection_gaps(paranoia).is_none());
        });
    }

    /// The quick gather must NOT consult the audit log, threat DB, or baseline.
    /// We plant corrupt versions of each; `gather_quick_info` still returns
    /// values derived purely from the cheap sources (status + policy + profile),
    /// which is the structural proof those probes are skipped.
    #[test]
    fn gather_quick_info_ignores_audit_log_threatdb_and_baseline() {
        with_fake_env(true, |home, _cwd| {
            let _root = EnvGuard::remove("TIRITH_POLICY_ROOT");
            let _xdg_cfg = EnvGuard::remove("XDG_CONFIG_HOME");
            let _status = EnvGuard::set("TIRITH_STATUS", std::path::Path::new("warn-only"));

            // Point the data dir at a temp location (and, for macOS, the faked
            // $HOME too), then plant corrupt artifacts the expensive probes
            // would choke on.
            let data = tempfile::tempdir().expect("data tempdir");
            let _xdg_data = EnvGuard::set("XDG_DATA_HOME", data.path());
            let _xdg_state = EnvGuard::set("XDG_STATE_HOME", data.path());

            let plant = |dir: &std::path::Path| {
                std::fs::create_dir_all(dir).unwrap();
                // check_detection_gaps would read+parse this.
                std::fs::write(dir.join("log.jsonl"), b"{ this is not valid jsonl\n").unwrap();
                // gather_threat_db_info would deserialize this.
                std::fs::write(dir.join("threatdb.bin"), b"not a real threat db").unwrap();
            };
            // Cover both data-dir resolutions (XDG vs $HOME) so the planted
            // files sit wherever the probes would look.
            plant(data.path().join("tirith").as_path());
            for rel in [".local/share/tirith", "Library/Application Support/tirith"] {
                plant(home.join(rel).as_path());
            }
            let _tdb = EnvGuard::set(
                "TIRITH_THREATDB_PATH",
                data.path().join("tirith/threatdb.bin").as_path(),
            );

            // Returns cleanly from the cheap sources only — corrupt files unread.
            let info = gather_quick_info();
            assert_eq!(info.schema_version, 1);
            assert_eq!(
                info.protection_mode, "warn-only",
                "protection_mode comes from TIRITH_STATUS, not the audit log"
            );
            assert!(
                info.policy_path_used.is_none(),
                "no policy planted → None (proves no DB/baseline side-channel set it)"
            );
            let _: bool = info.hook_configured;
        });
    }

    /// `run_quick(true)` emits parseable JSON with the status fields and exits 0
    /// (we assert the gather + serialize contract, not captured stdout).
    #[test]
    fn run_quick_json_emits_parseable_minimal_object() {
        with_fake_env(true, |_home, _cwd| {
            let _root = EnvGuard::remove("TIRITH_POLICY_ROOT");
            let _xdg = EnvGuard::remove("XDG_CONFIG_HOME");
            let _status = EnvGuard::set("TIRITH_STATUS", std::path::Path::new("degraded"));

            // The exact value run_quick serializes.
            let info = gather_quick_info();
            let s = serde_json::to_string_pretty(&info).expect("serialize");
            let parsed: serde_json::Value = serde_json::from_str(&s).expect("quick JSON parses");
            assert_eq!(parsed["protection_mode"], "degraded");
            assert!(parsed["hook_configured"].is_boolean());
            assert!(parsed["policy_path_used"].is_null());
            assert_eq!(parsed["schema_version"], serde_json::json!(1));

            // The entry itself returns success in JSON mode.
            assert_eq!(run_quick(true), 0, "run_quick(json=true) must exit 0");
        });
    }
}
