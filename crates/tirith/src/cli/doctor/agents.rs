//! Which coding agents are on this computer, and did setup reach them?
//!
//! One answer for `tirith onboard`, `tirith doctor` and the dashboard. "Set up"
//! means that the files Tirith writes for an agent are there, belong to this
//! release, and that the agent's own settings start the hook. It never means
//! that the agent loaded them: only the agent knows.

use super::*;
use crate::cli::setup::{host_label, suggested_setup};
use serde_json::Value;
use std::path::Path;

/// In the order a person should deal with them.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, serde::Serialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum AgentState {
    Outdated,
    NotSetUp,
    SetUp,
}

/// What the integration can do for this agent.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum AgentReach {
    /// A hook that the agent calls before it runs a command.
    EveryCommand,
    /// Tools that the agent may call. It is free not to.
    OnRequest,
}

/// The limit of an [`AgentReach::OnRequest`] agent, for a person.
pub(crate) const TOOLS_ONLY: &str = "has Tirith's tools; Tirith does not check every command";

#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub(crate) struct AgentStatus {
    /// The word `tirith setup` takes.
    pub tool: &'static str,
    pub name: &'static str,
    pub state: AgentState,
    /// `user` for every project, `project` for one folder.
    pub scope: &'static str,
    pub reach: AgentReach,
    /// What to run next; absent when there is nothing to do.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub command: Option<String>,
    /// Why the agent does not start the hook, when no command can change it.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub note: Option<&'static str>,
    /// `command` works for one project, and the current folder is the home
    /// folder: the person has to go to a project first.
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub needs_project: bool,
    /// The integration lives in a parent folder, and `command` goes there first.
    #[serde(skip)]
    pub elsewhere: bool,
    /// The agent's own settings do not start the hook.
    #[serde(skip)]
    pub not_started: bool,
    /// They do not start it for every shell tool. A refresh leaves those
    /// settings alone, so only the whole setup repairs this.
    #[serde(skip)]
    pub needs_settings: bool,
}

impl AgentStatus {
    fn new(
        tool: &'static str,
        scope: &'static str,
        reach: AgentReach,
        state: AgentState,
        command: Option<String>,
    ) -> Self {
        Self {
            tool,
            name: host_label(tool),
            state,
            scope,
            reach,
            command,
            note: None,
            needs_project: false,
            elsewhere: false,
            not_started: false,
            needs_settings: false,
        }
    }

    fn not_set_up(tool: &'static str, reach: AgentReach) -> Self {
        let (scope, command) = suggested_setup(tool);
        Self::new(tool, scope, reach, AgentState::NotSetUp, Some(command))
    }

    /// Whether `tirith setup` can reach every command of this agent from the
    /// current folder. It writes a project integration into that folder, and
    /// the home folder is no project.
    pub(crate) fn can_be_set_up_here(&self) -> bool {
        self.command.is_some()
            && !self.elsewhere
            && !self.needs_project
            && self.reach == AgentReach::EveryCommand
    }

    /// The command to run next, for a person.
    pub(crate) fn command_text(&self) -> Option<String> {
        let command = self.command.as_ref()?;
        Some(if self.needs_project {
            format!("go to a project folder and run `{command}` there")
        } else {
            format!("`{command}`")
        })
    }

    /// Run `tirith setup` for this agent and return its exit code.
    pub(crate) fn set_up(&self) -> i32 {
        let repair = self.state == AgentState::Outdated;
        crate::cli::setup::run(
            self.tool,
            Some(self.scope),
            false,
            false,
            false,
            repair,
            repair && !self.needs_settings,
        )
    }

    /// Where the integration applies, for a person.
    pub(crate) fn scope_text(&self) -> &'static str {
        if self.scope == "user" {
            "your account"
        } else if self.needs_project {
            "one project at a time"
        } else {
            "this project"
        }
    }
}

/// Every agent found for this account and the current folder, most urgent first.
pub(crate) fn agent_statuses() -> Vec<AgentStatus> {
    let Some(home) = home::home_dir() else {
        return Vec::new();
    };
    let cwd = std::env::current_dir().ok();
    agent_statuses_with(&home, cwd.as_deref())
}

pub(super) fn agent_statuses_with(home: &Path, cwd: Option<&Path>) -> Vec<AgentStatus> {
    use AgentReach::{EveryCommand, OnRequest};

    let detected = detect_ai_tools_with(home, cwd);
    let mut agents: Vec<AgentStatus> = gather_agent_adapters_with(home, cwd)
        .into_iter()
        .map(|adapter| {
            // The adapter can be current while the file that starts it is not.
            let broken = detected.iter().any(|tool| {
                tool.name == adapter.tool
                    && tool.configured_scope == Some(adapter.scope)
                    && tool.hook_state == HookInstallState::Broken
            });
            let state = if broken || adapter.state != AdapterState::Current {
                AgentState::Outdated
            } else {
                AgentState::SetUp
            };
            let command = adapter
                .remedy
                .or_else(|| broken.then(|| adapter_remedy(adapter.tool, adapter.scope, None)));
            AgentStatus {
                note: adapter.note,
                elsewhere: adapter.setup_dir.is_some(),
                not_started: adapter.state == AdapterState::NotStarted,
                needs_settings: adapter.needs_settings,
                ..AgentStatus::new(adapter.tool, adapter.scope, EveryCommand, state, command)
            }
        })
        .collect();
    for tool in detected {
        if agents.iter().any(|agent| agent.tool == tool.name) {
            continue;
        }
        let scope = tool.configured_scope.unwrap_or("user");
        agents.push(match tool.hook_state {
            HookInstallState::Broken => AgentStatus::new(
                tool.name,
                scope,
                EveryCommand,
                AgentState::Outdated,
                Some(adapter_remedy(tool.name, scope, None)),
            ),
            HookInstallState::Effective => {
                AgentStatus::new(tool.name, scope, EveryCommand, AgentState::SetUp, None)
            }
            HookInstallState::Absent => AgentStatus::not_set_up(tool.name, EveryCommand),
        });
    }
    // Hosts that `detect_ai_tools` reports only once their hook is installed.
    for (tool, folder) in [
        ("copilot-cli", crate::cli::setup::copilot_home(home)),
        (
            "gemini-cli",
            env_dir("GEMINI_CLI_HOME", home).join(".gemini"),
        ),
        (
            "openclaw",
            crate::cli::setup::openclaw_state_dir_override(home)
                .unwrap_or_else(|| home.join(".openclaw")),
        ),
    ] {
        if folder.is_dir() && !agents.iter().any(|agent| agent.tool == tool) {
            agents.push(AgentStatus::not_set_up(tool, EveryCommand));
        }
    }
    for host in on_request_hosts(home, cwd) {
        if let Some(scope) = host.registered_scope() {
            agents.push(AgentStatus::new(
                host.tool,
                scope,
                OnRequest,
                AgentState::SetUp,
                None,
            ));
        } else if host.markers.iter().any(|marker| marker.is_dir()) {
            agents.push(AgentStatus::not_set_up(host.tool, OnRequest));
        }
    }
    let in_a_project = project_folder(home, cwd).is_some();
    for agent in &mut agents {
        agent.needs_project =
            agent.state == AgentState::NotSetUp && agent.scope == "project" && !in_a_project;
    }
    agents.sort_by_key(|agent| (agent.state, agent.name.to_ascii_lowercase(), agent.scope));
    agents
}

/// The current folder, unless it is the home folder, which is no project.
pub(super) fn project_folder<'a>(home: &Path, cwd: Option<&'a Path>) -> Option<&'a Path> {
    cwd.filter(|cwd| !same_place(cwd, home))
}

/// Whether two paths lead to the same file or folder. The home folder may be a
/// link, and the current folder is then known by its real path.
pub(super) fn same_place(one: &Path, other: &Path) -> bool {
    one == other
        || std::fs::canonicalize(one)
            .is_ok_and(|one| std::fs::canonicalize(other).is_ok_and(|other| one == other))
}

/// Grok Build's own directory: `$GROK_HOME`, or `~/.grok`.
#[cfg(unix)]
pub(super) fn grok_home(home: &Path) -> PathBuf {
    env_dir("GROK_HOME", &home.join(".grok"))
}

/// Whether an agent's settings start Tirith's hook.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum HookStart {
    Yes,
    /// For some of the shell tools, or from one of two files.
    Partly,
    No,
}

/// One list of hooks in an agent's settings.
struct HookSettings {
    file: PathBuf,
    /// The JSON pointer of the hooks that run before a command.
    event: &'static str,
}

/// Where setup registers the hook `script`. Empty for a host that finds the
/// script in a fixed folder or that is judged by its own file.
fn hook_settings(tool: &str, scope: &str, script: &Path, home: &Path) -> Vec<HookSettings> {
    let hooks = script.parent().unwrap_or(script);
    let config = hooks.parent().unwrap_or(hooks);
    let files = match tool {
        "claude-code" if scope == "user" => vec![(
            claude_config_dir(home).join("settings.json"),
            "/hooks/PreToolUse",
        )],
        // Claude Code adds the personal file of a project to the shared one.
        "claude-code" => vec![
            (config.join("settings.json"), "/hooks/PreToolUse"),
            (config.join("settings.local.json"), "/hooks/PreToolUse"),
        ],
        "cursor" => vec![(config.join("hooks.json"), "/hooks/beforeShellExecution")],
        "windsurf" => vec![(config.join("hooks.json"), "/hooks/pre_run_command")],
        "gemini-cli" => vec![(config.join("settings.json"), "/hooks/BeforeTool")],
        "copilot-cli" => vec![(hooks.join("tirith-security.json"), "/hooks/preToolUse")],
        // Releases up to 0.5.1 wrote no such file, and current VS Code reads
        // hooks from nowhere else in a project: without it the script never runs.
        "vscode" => vec![(
            config
                .with_file_name(".github")
                .join("hooks/tirith-vscode.json"),
            "/hooks/PreToolUse",
        )],
        // The hook file is for every agent of Kiro CLI 3, the agent for Kiro CLI 2.
        "kiro" => vec![
            (hooks.join("tirith-security.json"), "/hooks"),
            (
                config.join("agents/tirith-security.json"),
                "/hooks/preToolUse",
            ),
        ],
        "openhands" => vec![(config.join("hooks.json"), "/pre_tool_use")],
        _ => Vec::new(),
    };
    files
        .into_iter()
        .map(|(file, event)| HookSettings { file, event })
        .collect()
}

/// Whether the hook is registered in a file that belongs to the person, next to
/// other settings. A refresh of the hook does not touch these files.
pub(super) fn shares_settings(tool: &str) -> bool {
    matches!(tool, "claude-code" | "cursor" | "windsurf" | "gemini-cli")
}

/// Whether one of the files that setup writes only for this hook is there.
pub(super) fn has_own_registration(tool: &str, scope: &str, script: &Path, home: &Path) -> bool {
    matches!(tool, "copilot-cli" | "vscode" | "kiro")
        && hook_settings(tool, scope, script, home)
            .iter()
            .any(|settings| std::fs::symlink_metadata(&settings.file).is_ok())
}

/// Whether the agent's own settings start this very script. A file that does
/// not parse starts nothing.
pub(super) fn hook_start(tool: &str, scope: &str, script: &Path, home: &Path) -> HookStart {
    let either = |starts: bool| {
        if starts {
            HookStart::Yes
        } else {
            HookStart::No
        }
    };
    let settings = hook_settings(tool, scope, script, home);
    let ours = |target: &Path, settings: &HookSettings| -> Vec<Value> {
        let Some(document) = read_settings(&settings.file) else {
            return Vec::new();
        };
        // Cursor needs this version, and setup refuses a file without it.
        if tool == "cursor" && document.get("version") != Some(&Value::from(1)) {
            return Vec::new();
        }
        document
            .pointer(settings.event)
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
            .filter(|entry| runs(entry, &|command| names_script(command, target, scope, home)))
            .cloned()
            .collect()
    };
    match tool {
        "claude-code" => {
            let entries: Vec<Value> = settings.iter().flat_map(|one| ours(script, one)).collect();
            if entries.is_empty() {
                return HookStart::No;
            }
            let registered = serde_json::json!({"hooks": {"PreToolUse": entries}}).to_string();
            if crate::cli::setup::unregistered_claude_shell_matchers(&registered)
                .is_ok_and(|missing| missing.is_empty())
            {
                HookStart::Yes
            } else {
                HookStart::Partly
            }
        }
        "gemini-cli" => either(
            settings
                .iter()
                .flat_map(|one| ours(script, one))
                .any(|entry| covers_gemini_shell(entry.get("matcher"))),
        ),
        "cline" => either(hook_artifact_is_effective(
            tool,
            &script.with_file_name(if cfg!(windows) {
                "PreToolUse.ps1"
            } else {
                "PreToolUse"
            }),
        )),
        "grok-build" => either(hook_artifact_is_effective(
            tool,
            &script.with_file_name("tirith.json"),
        )),
        // `hooks.json` starts a wrapper, and the wrapper starts the script.
        "openhands" => {
            let wrapper = script.with_file_name("tirith-pre-tool-use");
            either(settings.iter().all(|one| {
                hook_artifact_is_effective(tool, &one.file) && !ours(&wrapper, one).is_empty()
            }))
        }
        _ => {
            let missing = settings
                .iter()
                .filter(|one| ours(script, one).is_empty())
                .count();
            match missing {
                0 => HookStart::Yes,
                some if some < settings.len() => HookStart::Partly,
                _ => HookStart::No,
            }
        }
    }
}

/// Gemini CLI reads a matcher as a regular expression for the tool's name. An
/// absent or empty one stands for every tool.
fn covers_gemini_shell(matcher: Option<&Value>) -> bool {
    match matcher {
        None => true,
        Some(Value::String(names)) => {
            names.is_empty()
                || names == "*"
                || regex::Regex::new(names).is_ok_and(|names| names.is_match("run_shell_command"))
        }
        Some(_) => false,
    }
}

/// Claude Code's own directory: `$CLAUDE_CONFIG_DIR`, or `~/.claude`.
fn claude_config_dir(home: &Path) -> PathBuf {
    env_dir("CLAUDE_CONFIG_DIR", &home.join(".claude"))
}

/// Why Claude Code starts no hook, when `tirith setup` cannot change it.
pub(super) fn claude_obstacle(scope: &str, script: &Path, home: &Path) -> Option<&'static str> {
    let account = claude_config_dir(home);
    let mut files: Vec<PathBuf> = hook_settings("claude-code", scope, script, home)
        .into_iter()
        .map(|settings| settings.file)
        .collect();
    // The personal file of a project wins over the shared one, and both win
    // over the settings of the account.
    files.reverse();
    if scope != "user" {
        files.push(account.join("settings.json"));
    }
    let off = files
        .iter()
        .find_map(|file| read_settings(file)?.get("disableAllHooks")?.as_bool());
    if off == Some(true) {
        return Some("its settings turn every hook off (disableAllHooks)");
    }
    (scope == "user"
        && !same_place(&account, &home.join(".claude"))
        && hook_start("claude-code", scope, script, home) == HookStart::No)
        .then_some(
            "it reads its settings from the folder in CLAUDE_CONFIG_DIR, and \
             `tirith setup` writes only to `.claude` in your home folder",
        )
}

/// Whether a hook entry has a command that `ours` recognizes.
fn runs(entry: &Value, ours: &dyn Fn(&str) -> bool) -> bool {
    // Copilot CLI has one key for each platform and ignores the other one.
    let platform = if cfg!(windows) { "powershell" } else { "bash" };
    match entry {
        Value::Object(fields) => fields.iter().any(|(key, value)| match value {
            Value::String(command) => (key == "command" || key == platform) && ours(command),
            nested => runs(nested, ours),
        }),
        Value::Array(items) => items.iter().any(|item| runs(item, ours)),
        _ => false,
    }
}

/// Whether a command from an agent's settings names this very script.
fn names_script(command: &str, script: &Path, scope: &str, home: &Path) -> bool {
    let Some(name) = script.file_name().and_then(std::ffi::OsStr::to_str) else {
        return false;
    };
    let config = script.parent().and_then(Path::parent);
    let project = config.and_then(Path::parent).filter(|_| scope != "user");
    let variable = |name: &str| match name {
        "HOME" => home.to_str().map(str::to_string),
        // Only a hook of the project itself is reached through these.
        "CLAUDE_PROJECT_DIR" | "GEMINI_PROJECT_DIR" => {
            project.and_then(Path::to_str).map(str::to_string)
        }
        _ => std::env::var(name).ok(),
    };
    // Setup gives Cursor and Windsurf the bare path, spaces included.
    std::iter::once(command.trim().to_string())
        .chain(shell_words(command, &variable))
        .filter(|word| word.ends_with(name))
        .any(|word| {
            // Hosts run a project's hooks from the project's own folder, and
            // Cursor runs a person's hooks from `~/.cursor`.
            project
                .or(config)
                .is_some_and(|folder| same_place(&folder.join(&word), script))
        })
}

/// The words of a shell command, without quotes and with variables filled in.
/// It knows as much of the shell as the hook commands of the agents need.
fn shell_words(command: &str, variable: &dyn Fn(&str) -> Option<String>) -> Vec<String> {
    let mut words = vec![String::new()];
    let mut quote = None;
    let mut rest = command.chars().peekable();
    while let Some(c) = rest.next() {
        let word = words.last_mut().expect("starts with one word");
        match c {
            _ if quote == Some(c) => quote = None,
            '\'' | '"' if quote.is_none() => quote = Some(c),
            // On Windows a backslash separates the parts of a path.
            '\\' if quote != Some('\'') && !cfg!(windows) => {
                let next = rest.next();
                if quote.is_some() && !next.is_some_and(|next| "$`\"\\".contains(next)) {
                    word.push(c);
                }
                word.extend(next);
            }
            '$' if quote != Some('\'') => {
                let braced = rest.next_if_eq(&'{').is_some();
                let mut name = String::new();
                while let Some(c) = rest.next_if(|c| c.is_ascii_alphanumeric() || *c == '_') {
                    name.push(c);
                }
                let mut otherwise = String::new();
                if braced {
                    let tail: String = rest.by_ref().take_while(|c| *c != '}').collect();
                    if let Some((_, default)) = tail.split_once('-') {
                        otherwise = default.to_string();
                    }
                }
                if name.is_empty() {
                    word.push(c);
                } else {
                    word.push_str(
                        &variable(&name)
                            .filter(|value| !value.is_empty())
                            .unwrap_or(otherwise),
                    );
                }
            }
            '~' if quote.is_none()
                && word.is_empty()
                && rest.peek().is_none_or(|next| *next == '/') =>
            {
                word.push_str(&variable("HOME").unwrap_or_default());
            }
            c if quote.is_none() && (c.is_whitespace() || ";&|()<>".contains(c)) => {
                words.push(String::new());
            }
            c => word.push(c),
        }
    }
    words
}

/// An agent's settings, with or without comments.
fn read_settings(path: &Path) -> Option<Value> {
    let text = read_settings_text(path)?;
    let text = tirith_core::devcontainer_writer::strip_jsonc_comments(&text);
    serde_json::from_str(&text).ok()
}

/// People keep these files as links into a dotfiles folder, so unlike a hook
/// script they may be symlinks. A file that is not a regular one or is too
/// large is not read.
fn read_settings_text(path: &Path) -> Option<String> {
    let file = std::fs::metadata(path).ok()?;
    if !file.is_file() || file.len() > MAX_DOCTOR_HOOK_BYTES {
        return None;
    }
    std::fs::read_to_string(path).ok()
}

fn env_dir(name: &str, otherwise: &Path) -> PathBuf {
    std::env::var_os(name)
        .map(PathBuf::from)
        .filter(|path| path.is_absolute())
        .unwrap_or_else(|| otherwise.to_path_buf())
}

/// How a settings file names Tirith's tools.
#[derive(Clone, Copy)]
enum Registration {
    /// `[mcp_servers.<name>]`
    Toml(&'static str),
    /// `<key>.tirith` in JSON or JSONC.
    Json(&'static str),
    /// Tirith owns the whole file.
    OwnFile,
}

/// A host that setup gives Tirith's tools, but no hook.
struct OnRequestHost {
    tool: &'static str,
    /// Any of these folders shows that the host is in use.
    markers: Vec<PathBuf>,
    settings: Vec<(&'static str, PathBuf, Registration)>,
}

impl OnRequestHost {
    fn registered_scope(&self) -> Option<&'static str> {
        self.settings
            .iter()
            .find(|(_, path, registration)| names_tirith(path, *registration))
            .map(|(scope, _, _)| *scope)
    }
}

fn on_request_hosts(home: &Path, cwd: Option<&Path>) -> Vec<OnRequestHost> {
    use Registration::{Json, OwnFile, Toml};

    let codex = env_dir("CODEX_HOME", &home.join(".codex"));
    let fx = home.join(".fx");
    let opencode = env_dir("XDG_CONFIG_HOME", &home.join(".config")).join("opencode");
    let mut opencode_settings: Vec<_> = ["opencode.jsonc", "opencode.json", "config.json"]
        .into_iter()
        .map(|file| ("user", opencode.join(file), Json("mcp")))
        .collect();
    let mut opencode_markers = vec![opencode];
    let mut hosts = vec![
        OnRequestHost {
            tool: "codex",
            settings: vec![("user", codex.join("config.toml"), Toml("tirith-gateway"))],
            markers: vec![codex],
        },
        OnRequestHost {
            tool: "fx",
            settings: vec![("user", fx.join("mcp.json"), Json("mcp"))],
            markers: vec![fx],
        },
    ];
    let project = project_folder(home, cwd);
    if let Some(project) = project {
        for file in [
            "opencode.jsonc",
            "opencode.json",
            ".opencode/opencode.jsonc",
            ".opencode/opencode.json",
        ] {
            opencode_settings.push(("project", project.join(file), Json("mcp")));
        }
    }
    if let Some(cwd) = cwd {
        opencode_markers.push(cwd.join(".opencode"));
        let in_project = |file: &str, registration| {
            project
                .map(|project| ("project", project.join(file), registration))
                .into_iter()
                .collect()
        };
        hosts.push(OnRequestHost {
            tool: "continue",
            markers: vec![home.join(".continue"), cwd.join(".continue")],
            settings: in_project(".continue/mcpServers/tirith.yaml", OwnFile),
        });
        hosts.push(OnRequestHost {
            tool: "roo-code",
            markers: vec![cwd.join(".roo")],
            settings: in_project(".roo/mcp.json", Json("mcpServers")),
        });
    }
    hosts.push(OnRequestHost {
        tool: "opencode",
        markers: opencode_markers,
        settings: opencode_settings,
    });
    hosts
}

/// Whether a host's own settings name Tirith. A file that cannot be read or
/// does not parse counts as "no".
fn names_tirith(path: &Path, registration: Registration) -> bool {
    let Some(text) = read_settings_text(path) else {
        return false;
    };
    match registration {
        Registration::Toml(name) => text.parse::<toml::Table>().is_ok_and(|root| {
            root.get("mcp_servers")
                .and_then(|servers| servers.get(name))
                .is_some()
        }),
        Registration::Json(key) => {
            crate::cli::setup::settings_name_mcp_server(path, &text, key, "tirith")
        }
        Registration::OwnFile => text.contains("mcp-server"),
    }
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use crate::cli::test_harness::{with_fake_env, EnvGuard};

    /// Variables a developer's machine may set, which move an agent's folder.
    fn no_overrides() -> Vec<EnvGuard> {
        [
            "CLAUDE_CONFIG_DIR",
            "CODEX_HOME",
            "COPILOT_HOME",
            "GEMINI_CLI_HOME",
            "GROK_HOME",
            "OPENHANDS_WORK_DIR",
            "OPENCLAW_STATE_DIR",
            "CLAWDBOT_STATE_DIR",
            "XDG_CONFIG_HOME",
        ]
        .into_iter()
        .map(EnvGuard::remove)
        .collect()
    }

    fn write(path: PathBuf, text: &str) {
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(path, text).unwrap();
    }

    fn find<'a>(agents: &'a [AgentStatus], tool: &str) -> &'a AgentStatus {
        agents
            .iter()
            .find(|agent| agent.tool == tool)
            .unwrap_or_else(|| panic!("{tool} is missing: {agents:?}"))
    }

    #[test]
    fn an_agent_without_a_hook_comes_with_the_command_that_sets_it_up() {
        with_fake_env(true, |home, cwd| {
            let _env = no_overrides();
            assert_eq!(agent_statuses_with(home, cwd), []);
            for folder in [
                ".claude", ".codex", ".gemini", ".copilot", ".vscode", ".codeium",
            ] {
                std::fs::create_dir_all(home.join(folder)).unwrap();
            }
            let agents = agent_statuses_with(home, cwd);
            assert_eq!(agents.len(), 6, "{agents:?}");
            for (tool, scope, reach, command) in [
                (
                    "claude-code",
                    "user",
                    AgentReach::EveryCommand,
                    "tirith setup claude-code --scope user",
                ),
                ("codex", "user", AgentReach::OnRequest, "tirith setup codex"),
                (
                    "gemini-cli",
                    "user",
                    AgentReach::EveryCommand,
                    "tirith setup gemini-cli --scope user",
                ),
                (
                    "copilot-cli",
                    "user",
                    AgentReach::EveryCommand,
                    "tirith setup copilot-cli --scope user",
                ),
                (
                    "vscode",
                    "project",
                    AgentReach::EveryCommand,
                    "tirith setup vscode",
                ),
                (
                    "windsurf",
                    "user",
                    AgentReach::EveryCommand,
                    "tirith setup windsurf",
                ),
            ] {
                let agent = find(&agents, tool);
                assert_eq!(agent.state, AgentState::NotSetUp, "{tool}");
                assert_eq!((agent.scope, agent.reach), (scope, reach), "{tool}");
                assert_eq!(agent.command.as_deref(), Some(command), "{tool}");
            }
        });
    }

    #[test]
    fn outdated_hooks_come_first_and_a_current_one_needs_no_command() {
        with_fake_env(true, |home, cwd| {
            let _env = no_overrides();
            write(
                home.join(".claude/hooks/tirith-check.py"),
                crate::assets::TIRITH_CHECK_PY,
            );
            write(home.join(".claude/settings.json"), &claude("$HOME"));
            write(
                home.join(".cursor/hooks/tirith-hook.sh"),
                "#!/bin/sh\n# from an earlier release\n",
            );
            std::fs::create_dir_all(home.join(".codex")).unwrap();
            let agents = agent_statuses_with(home, cwd);
            let order: Vec<_> = agents
                .iter()
                .map(|agent| (agent.tool, agent.state))
                .collect();
            assert_eq!(
                order,
                [
                    ("cursor", AgentState::Outdated),
                    ("codex", AgentState::NotSetUp),
                    ("claude-code", AgentState::SetUp),
                ]
            );
            assert_eq!(
                agents[0].command.as_deref(),
                Some("tirith setup cursor --scope user --force")
            );
            assert_eq!(agents[2].command, None);
        });
    }

    /// Claude Code settings that start `folder/.claude/hooks/tirith-check.py`.
    fn claude(folder: &str) -> String {
        let command = format!("python3 \"{folder}/.claude/hooks/tirith-check.py\" || exit 2");
        let entry = |matcher: &str| {
            serde_json::json!({
                "matcher": matcher,
                "hooks": [{"type": "command", "command": command}],
            })
        };
        serde_json::json!({"hooks": {
            "PreToolUse": [entry("Bash"), entry("Monitor|PowerShell")]
        }})
        .to_string()
    }

    fn shell_hook(template: &str) -> String {
        template
            .replace("__TIRITH_BIN__", "/opt/tirith/bin/tirith")
            .replace("__TIRITH_PYTHON__", "/usr/bin/python3")
    }

    /// The script alone checks nothing: the agent has to start it.
    #[test]
    fn a_script_that_the_agents_settings_do_not_start_is_outdated() {
        with_fake_env(true, |home, cwd| {
            let _env = no_overrides();
            let cwd = cwd.expect("cwd set");
            let cursor = home.join(".cursor/hooks/tirith-hook.sh");
            let windsurf = home.join(".codeium/windsurf/hooks/tirith-hook.sh");
            let gemini = home.join(".gemini/hooks/tirith-security-guard-gemini.py");
            for (tool, script, asset, settings, ours) in [
                (
                    "claude-code",
                    home.join(".claude/hooks/tirith-check.py"),
                    crate::assets::TIRITH_CHECK_PY.to_string(),
                    home.join(".claude/settings.json"),
                    claude("$HOME"),
                ),
                (
                    "cursor",
                    cursor.clone(),
                    shell_hook(crate::assets::CURSOR_HOOK_SH),
                    home.join(".cursor/hooks.json"),
                    serde_json::json!({"version": 1, "hooks": {
                        "beforeShellExecution": [{"command": cursor}]
                    }})
                    .to_string(),
                ),
                (
                    "windsurf",
                    windsurf.clone(),
                    shell_hook(crate::assets::WINDSURF_HOOK_SH),
                    home.join(".codeium/windsurf/hooks.json"),
                    serde_json::json!({"hooks": {
                        "pre_run_command": [{"command": windsurf, "show_output": true}]
                    }})
                    .to_string(),
                ),
                (
                    "gemini-cli",
                    gemini.clone(),
                    crate::assets::GEMINI_HOOK_PY.to_string(),
                    home.join(".gemini/settings.json"),
                    serde_json::json!({"hooks": {"BeforeTool": [{
                        "matcher": "run_shell_command",
                        "hooks": [{"type": "command", "command": format!(
                            "if [ -x /usr/bin/python3 ]; then exec /usr/bin/python3 {}; fi; exit 2",
                            crate::cli::setup::shell_quote(gemini.to_str().unwrap(), "bash")
                        )}],
                    }]}})
                    .to_string(),
                ),
            ] {
                let status = || find(&agent_statuses_with(home, Some(cwd)), tool).clone();
                write(script.clone(), &asset);
                let expect_outdated = |what: &str| {
                    let agent = status();
                    assert_eq!(agent.state, AgentState::Outdated, "{tool}: {what}");
                    assert!(agent.not_started, "{tool}: {what}");
                    assert!(agent.can_be_set_up_here(), "{tool}: {what}");
                    assert_eq!(
                        agent.command,
                        Some(format!("tirith setup {tool} --scope user --force")),
                        "{tool}: {what}"
                    );
                };
                expect_outdated("no settings");
                let event = ours.split('"').find(|word| {
                    [
                        "PreToolUse",
                        "beforeShellExecution",
                        "pre_run_command",
                        "BeforeTool",
                    ]
                    .contains(word)
                });
                let name = script.file_name().unwrap().to_str().unwrap();
                for (what, text) in [
                    ("other settings", "{\"theme\": \"dark\"}".to_string()),
                    ("not JSON", format!("{ours} broken")),
                    (
                        "another event",
                        ours.replace(event.unwrap(), "SessionStart"),
                    ),
                    ("another script", ours.replace(name, &format!("old-{name}"))),
                    (
                        "another folder",
                        ours.replace("/hooks/", "/hooks/disabled/"),
                    ),
                    ("only a comment", format!("{{\"version\": 1}} // {ours}")),
                ] {
                    write(settings.clone(), &text);
                    expect_outdated(what);
                }
                for (what, text) in [
                    ("as setup writes it", ours.clone()),
                    (
                        "with comments",
                        format!("// mine\n{} /* end */", ours.replacen('{', "{ // a\n", 1)),
                    ),
                ] {
                    write(settings.clone(), &text);
                    let agent = status();
                    assert_eq!(agent.state, AgentState::SetUp, "{tool}: {what}");
                    assert_eq!(agent.command, None, "{tool}: {what}");
                }

                // Settings are often a link into a dotfiles folder.
                let dotfile = home.join("dotfiles").join(tool);
                write(dotfile.clone(), &ours);
                std::fs::remove_file(&settings).unwrap();
                std::os::unix::fs::symlink(&dotfile, &settings).unwrap();
                assert_eq!(status().state, AgentState::SetUp, "{tool}: link");

                // The settings start a script that is gone.
                std::fs::remove_file(&script).unwrap();
                let agent = status();
                assert_eq!(agent.state, AgentState::Outdated, "{tool}: no script");
                assert!(!agent.not_started, "{tool}: a refresh is enough");
            }
        });
    }

    /// Where the system, or Termux, keeps `python3`.
    const SYSTEM_PATH: &str = if cfg!(target_os = "android") {
        "/data/data/com.termux/files/usr/bin"
    } else {
        "/usr/bin:/bin"
    };

    /// A refresh would leave the person's settings alone and repair nothing.
    #[test]
    fn repairing_a_hook_that_is_not_started_registers_it_again() {
        with_fake_env(true, |home, cwd| {
            let _env = no_overrides();
            // Setup keeps only an interpreter that the system manages.
            let _path = EnvGuard::set("PATH", Path::new(SYSTEM_PATH));
            let status = || find(&agent_statuses_with(home, cwd), "cursor").clone();
            std::fs::create_dir_all(home.join(".cursor")).unwrap();
            let new = status();
            assert_eq!(new.state, AgentState::NotSetUp);
            assert_eq!(new.set_up(), 0);
            assert_eq!(status().state, AgentState::SetUp);

            write(
                home.join(".cursor/hooks.json"),
                r#"{"version": 1, "hooks": {"stop": [{"command": "mine"}]}}"#,
            );
            let lost = status();
            assert_eq!(lost.state, AgentState::Outdated);
            assert_eq!(lost.set_up(), 0);
            assert_eq!(status().state, AgentState::SetUp);
            let hooks = std::fs::read_to_string(home.join(".cursor/hooks.json")).unwrap();
            assert!(hooks.contains("mine"), "{hooks}");
        });
    }

    /// Claude Code has one entry for each shell tool. One that names a script in
    /// another place looks registered to a refresh.
    #[test]
    fn repairing_a_half_registered_claude_hook_corrects_the_old_entry() {
        with_fake_env(true, |home, cwd| {
            let _env = no_overrides();
            let _path = EnvGuard::set("PATH", Path::new(SYSTEM_PATH));
            let status = || find(&agent_statuses_with(home, cwd), "claude-code").clone();
            std::fs::create_dir_all(home.join(".claude")).unwrap();
            assert_eq!(status().set_up(), 0);
            assert_eq!(status().state, AgentState::SetUp);

            let file = home.join(".claude/settings.json");
            let read = || -> Value {
                serde_json::from_str(&std::fs::read_to_string(&file).unwrap()).unwrap()
            };
            let mut settings = read();
            let entries = settings["hooks"]["PreToolUse"].as_array_mut().unwrap();
            assert!(entries.len() > 1, "{entries:?}");
            let last = entries.last_mut().unwrap();
            last["hooks"][0]["command"] = "python3 /old/location/tirith-check.py".into();
            write(file.clone(), &settings.to_string());

            let half = status();
            assert_eq!(half.state, AgentState::Outdated);
            assert!(half.needs_settings && !half.not_started);
            assert_eq!(half.set_up(), 0);
            assert_eq!(status().state, AgentState::SetUp, "{}", read());
            assert!(!read().to_string().contains("/old/location"));
        });
    }

    /// Grok Build, OpenHands and Cline start the shared script through a file
    /// of their own.
    /// Up to 0.5.3 setup registered a path below `.cursor`. Cursor looks for it
    /// in the project's folder, finds nothing and runs the command.
    #[test]
    fn a_cursor_project_that_names_the_script_below_dot_cursor_is_outdated() {
        with_fake_env(true, |home, cwd| {
            let _env = no_overrides();
            let project = cwd.unwrap();
            let script = project.join(".cursor/hooks/tirith-hook.sh");
            write(script, &shell_hook(crate::assets::CURSOR_HOOK_SH));
            let state = |command: &str| {
                let hooks = serde_json::json!({"version": 1, "hooks": {
                    "beforeShellExecution": [{"command": command}]
                }});
                write(project.join(".cursor/hooks.json"), &hooks.to_string());
                let agents = agent_statuses_with(home, cwd);
                let agent = find(&agents, "cursor");
                (agent.state, agent.not_started, agent.command.clone())
            };
            assert_eq!(
                state("hooks/tirith-hook.sh"),
                (
                    AgentState::Outdated,
                    true,
                    Some("tirith setup cursor --scope project --force".into())
                )
            );
            assert_eq!(
                state(".cursor/hooks/tirith-hook.sh"),
                (AgentState::SetUp, false, None)
            );
        });
    }

    #[test]
    fn a_shared_script_without_the_file_that_starts_it_is_outdated() {
        with_fake_env(true, |home, cwd| {
            let _env = no_overrides();
            let grok = home.join("grok");
            let _grok_home = EnvGuard::set("GROK_HOME", &grok);
            let cline = crate::cli::setup::cline_hooks_dir(home);
            for (tool, hooks) in [
                ("grok-build", grok.join("hooks")),
                ("openhands", home.join(".openhands/hooks")),
                ("cline", cline),
            ] {
                write(
                    hooks.join("tirith-check.py"),
                    crate::assets::TIRITH_CHECK_PY,
                );
                let agents = agent_statuses_with(home, cwd);
                let agent = find(&agents, tool);
                assert_eq!(agent.state, AgentState::Outdated, "{tool}");
                assert_eq!(
                    agent.command,
                    Some(format!("tirith setup {tool} --scope user --force")),
                    "{tool}"
                );
            }
        });
    }

    #[test]
    fn a_project_hook_counts_from_either_settings_file_of_claude_code() {
        with_fake_env(true, |home, cwd| {
            let _env = no_overrides();
            let cwd = cwd.expect("cwd set");
            let script = cwd.join(".claude/hooks/tirith-check.py");
            write(script, crate::assets::TIRITH_CHECK_PY);
            let state = || find(&agent_statuses_with(home, Some(cwd)), "claude-code").state;
            let shared = cwd.join(".claude/settings.json");
            let personal = cwd.join(".claude/settings.local.json");
            // The settings of another script: the one in the account.
            write(shared.clone(), &claude("$HOME"));
            assert_eq!(state(), AgentState::Outdated);
            for folder in [
                "${CLAUDE_PROJECT_DIR:-.}",
                "$CLAUDE_PROJECT_DIR",
                ".",
                cwd.to_str().unwrap(),
            ] {
                write(shared.clone(), &claude(folder));
                assert_eq!(state(), AgentState::SetUp, "{folder}");
            }
            std::fs::remove_file(&shared).unwrap();
            assert_eq!(state(), AgentState::Outdated);
            write(personal, &claude("$CLAUDE_PROJECT_DIR"));
            assert_eq!(state(), AgentState::SetUp);
        });
    }

    #[test]
    fn claude_code_that_reads_no_hook_gets_a_reason_and_no_useless_command() {
        with_fake_env(true, |home, cwd| {
            let _env = no_overrides();
            write(
                home.join(".claude/hooks/tirith-check.py"),
                crate::assets::TIRITH_CHECK_PY,
            );
            let status = || find(&agent_statuses_with(home, cwd), "claude-code").clone();
            let off = claude("$HOME").replacen('{', "{\"disableAllHooks\": true, ", 1);
            write(home.join(".claude/settings.json"), &off);
            let agent = status();
            assert_eq!(agent.state, AgentState::Outdated);
            assert_eq!(agent.command, None);
            assert!(agent.note.unwrap().contains("disableAllHooks"));
            assert!(!agent.can_be_set_up_here());

            write(home.join(".claude/settings.json"), &claude("$HOME"));
            assert_eq!(status().state, AgentState::SetUp);

            // Claude Code reads another folder, which does not start the hook.
            let elsewhere = home.join("claude");
            let _config_dir = EnvGuard::set("CLAUDE_CONFIG_DIR", &elsewhere);
            let agent = status();
            assert_eq!(agent.state, AgentState::Outdated);
            assert_eq!(agent.command, None);
            assert!(agent.note.unwrap().contains("CLAUDE_CONFIG_DIR"));
            write(elsewhere.join("settings.json"), &claude("$HOME"));
            assert_eq!(status().state, AgentState::SetUp);
        });
    }

    /// The home folder may be a link: `cd` then reports the real path.
    #[test]
    fn the_home_folder_is_no_project() {
        with_fake_env(true, |home, _| {
            let _env = no_overrides();
            for folder in [".vscode", ".continue"] {
                std::fs::create_dir_all(home.join(folder)).unwrap();
            }
            let link = home.with_file_name("home-link");
            std::os::unix::fs::symlink(home, &link).unwrap();
            let real = std::fs::canonicalize(home).unwrap();
            let project = real.join("projects/site");
            std::fs::create_dir_all(&project).unwrap();
            let suggestion = "go to a project folder and run `tirith setup vscode` there";
            for installed in [false, true] {
                if installed {
                    // What `tirith setup vscode` wrote when it ran there.
                    write(
                        home.join(".vscode/hooks/tirith-hook.sh"),
                        &shell_hook(crate::assets::VSCODE_HOOK_SH),
                    );
                    write(
                        home.join(".github/hooks/tirith-vscode.json"),
                        r#"{"hooks":{"PreToolUse":[{"command":".vscode/hooks/tirith-hook.sh"}]}}"#,
                    );
                    write(
                        home.join(".continue/mcpServers/tirith.yaml"),
                        "mcpServers:\n- args: [mcp-server]\n",
                    );
                }
                for (home, cwd) in [(home, home), (&link, &real)] {
                    let agents = agent_statuses_with(home, Some(cwd));
                    for tool in ["vscode", "continue"] {
                        let agent = find(&agents, tool);
                        assert_eq!(agent.state, AgentState::NotSetUp, "{tool} {installed}");
                        assert!(agent.needs_project, "{tool} {installed}");
                        assert!(!agent.can_be_set_up_here(), "{tool} {installed}");
                    }
                    assert_eq!(
                        find(&agents, "vscode").command_text().as_deref(),
                        Some(suggestion)
                    );
                    assert_eq!(
                        find(&agents, "vscode").scope_text(),
                        "one project at a time"
                    );
                }
                // Below it, there is no hook either, and setup works here.
                for home in [home, &link] {
                    let agents = agent_statuses_with(home, Some(&project));
                    let agent = find(&agents, "vscode");
                    assert_eq!(agent.state, AgentState::NotSetUp, "{installed}");
                    assert!(agent.can_be_set_up_here(), "{installed}");
                    assert_eq!(
                        agent.command_text().as_deref(),
                        Some("`tirith setup vscode`")
                    );
                }
            }
        });
    }

    #[test]
    fn hook_commands_are_read_as_a_shell_reads_them() {
        let variable = |name: &str| (name == "HOME").then(|| "/home/me".to_string());
        for (command, expected) in [
            ("python3 \"$HOME/a b.py\" || exit 2", "/home/me/a b.py"),
            (
                "exec '/usr/bin/python3' '/o'\\''neil/a.py'; fi",
                "/o'neil/a.py",
            ),
            ("python3 ${HOME}/a.py;exit", "/home/me/a.py"),
            ("python3 ~/a.py", "/home/me/a.py"),
            ("python3 \"${DIR:-.}/a.py\"", "./a.py"),
            ("python3 \"$DIR/a.py\"", "/a.py"),
            ("python3 '$HOME/a.py'", "$HOME/a.py"),
            ("python3 /with\\ space/a.py", "/with space/a.py"),
        ] {
            let words = shell_words(command, &variable);
            assert!(
                words.iter().any(|word| word == expected),
                "{command}: {words:?}"
            );
        }
    }

    #[test]
    fn a_vscode_script_that_nothing_starts_is_outdated() {
        with_fake_env(true, |home, cwd| {
            let _env = no_overrides();
            let cwd = cwd.expect("cwd set");
            let script = crate::assets::VSCODE_HOOK_SH
                .replace("__TIRITH_BIN__", "/opt/tirith/bin/tirith")
                .replace("__TIRITH_PYTHON__", "/usr/bin/python3");
            write(cwd.join(".vscode/hooks/tirith-hook.sh"), &script);
            let state = || find(&agent_statuses_with(home, Some(cwd)), "vscode").state;
            assert_eq!(state(), AgentState::Outdated, "no registration");
            write(
                cwd.join(".github/hooks/tirith-vscode.json"),
                r#"{"hooks":{"PreToolUse":[{"command":".vscode/hooks/tirith-hook.sh"}]}}"#,
            );
            assert_eq!(state(), AgentState::SetUp);
        });
    }

    #[test]
    fn a_host_that_only_gets_tools_is_read_from_its_own_settings() {
        with_fake_env(true, |home, cwd| {
            let _env = no_overrides();
            let cwd = cwd.expect("cwd set");
            for (tool, scope, path, other, ours) in [
                (
                    "codex",
                    "user",
                    home.join(".codex/config.toml"),
                    "model = \"x\"\n",
                    "[mcp_servers.tirith-gateway]\ncommand = \"/opt/tirith\"\n",
                ),
                (
                    "opencode",
                    "user",
                    home.join(".config/opencode/opencode.jsonc"),
                    "{ // mine\n \"mcp\": {\"other\": {}}}",
                    "{ // mine\n \"mcp\": {\"tirith\": {\"type\": \"local\"}}}",
                ),
                (
                    "fx",
                    "user",
                    home.join(".fx/mcp.json"),
                    "{}",
                    r#"{"mcp":{"tirith":{"type":"stdio"}}}"#,
                ),
                (
                    "continue",
                    "project",
                    cwd.join(".continue/mcpServers/tirith.yaml"),
                    "",
                    "mcpServers:\n- args: [mcp-server]\n",
                ),
                (
                    "roo-code",
                    "project",
                    cwd.join(".roo/mcp.json"),
                    "not json",
                    r#"{"mcpServers":{"tirith":{"type":"stdio"}}}"#,
                ),
            ] {
                write(path.clone(), other);
                let agents = agent_statuses_with(home, Some(cwd));
                assert_eq!(find(&agents, tool).state, AgentState::NotSetUp, "{tool}");
                write(path, ours);
                let agents = agent_statuses_with(home, Some(cwd));
                let agent = find(&agents, tool);
                assert_eq!(agent.state, AgentState::SetUp, "{tool}");
                assert_eq!(agent.scope, scope, "{tool}");
                assert_eq!(agent.reach, AgentReach::OnRequest, "{tool}");
                assert_eq!(agent.command, None, "{tool}");
            }
        });
    }

    #[test]
    fn a_settings_file_that_is_no_regular_file_never_stalls_the_list() {
        with_fake_env(true, |home, cwd| {
            let _env = no_overrides();
            let settings = home.join(".codex/config.toml");
            std::fs::create_dir_all(settings.parent().unwrap()).unwrap();
            let path = std::ffi::CString::new(settings.to_str().unwrap()).unwrap();
            // SAFETY: the path is a valid C string that outlives the call.
            assert_eq!(unsafe { libc::mkfifo(path.as_ptr(), 0o600) }, 0);
            let agents = agent_statuses_with(home, cwd);
            assert_eq!(find(&agents, "codex").state, AgentState::NotSetUp);
        });
    }
}
