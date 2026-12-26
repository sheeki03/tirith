use std::path::PathBuf;

use tirith_core::engine::AnalysisContext;
use tirith_core::extract::ScanContext;
use tirith_core::policy::Policy;
use tirith_core::policy_validate::{self, IssueLevel};
use tirith_core::scan;
use tirith_core::tokenize::ShellType;
use tirith_core::verdict::Severity;

const FULL_TEMPLATE: &str = r#"# Tirith security policy
# Documentation: https://tirith.sh/docs/policy/
#
# This file belongs to the project. It can only make checks stricter. These keys
# have no effect in a project file: allowlist, allowlist_rules,
# severity_overrides, scan.trusted_mcp_servers, scan.ignore_patterns and
# threat_intel. Your own choices go to your personal policy,
# ~/.config/tirith/policy.yaml: run `tirith dashboard` or `tirith policy setting`.

# Fail mode: "open" (allow on error) or "closed" (block on error)
fail_mode: open

# Paranoia level (1-4): higher = more sensitive detection
paranoia: 1

# Allow TIRITH=0 bypass in interactive terminals.
# In a project file this line turns the bypass OFF, whatever its value. Remove it
# to leave the choice to each person's own policy.
allow_bypass_env: true

# Require explicit acknowledgement for warn findings in interactive mode
strict_warn: false

# Severity overrides per rule (e.g., shortened_url: LOW)
severity_overrides: {}

# URL patterns to always allow
allowlist: []

# URL patterns to always block (overrides allowlist)
blocklist: []

# Force specific rules to block (upgrade only, cannot downgrade)
# action_overrides:
#   shortened_url: block

# Escalation: upgrade warnings to blocks based on session history
# escalation:
#   - trigger: repeat_count    # block after N warnings for the same rule
#     rule_ids: ["*"]          # "*" = any rule, or list specific rule IDs
#     threshold: 5
#     window_minutes: 60
#     action: block
#   - trigger: multi_medium    # block when N+ medium findings on one command
#     min_findings: 3
#     action: block

# Optional switches, all off by default. Remove the # to turn one on.
# block_skill_installs: true            # refuse every agent skill install
# audit_flush_to_disk: true             # macOS: wait until the drive has each log entry
# iac_require_plan_before_apply: true   # terraform, tofu, pulumi: apply only a checked plan
# env_guard_enabled: true               # stop piped install scripts while secrets are set
# exec_guard_enabled: true              # report programs in /tmp or inside the project
# hooks_guard_enabled: true             # check repository hooks before they run

# Scan configuration overrides.
scan:
  # Glob patterns to ignore during scan (no effect in a project file)
  ignore_patterns: []

  # Exact MCP server identities you trust. Each mcp:v1 key binds source path,
  # name, and transport; bare names intentionally match nothing. Trust suppresses
  # per-server config findings and ordinary drift, but never structural ambiguity
  # or an explicit tool-policy violation. Run `tirith mcp policy init` to scaffold
  # these keys from `.tirith/mcp.lock`. This list has no effect in a project
  # file: put it in your personal or organization policy.
  # trusted_mcp_servers:
  #   - "mcp:v1:<sha256>"

  # Per-server allowed tools. Keys are the same exact identities; values are the
  # tool names that server may expose. An explicit entry requires an approved
  # live descriptor baseline and checks both static and live names. Servers not
  # listed here are unconstrained.
  # mcp_allowed_tools:
  #   "mcp:v1:<sha256>":
  #     - read_only

# Per-agent governance rules — M4 item 8 (enforcement).
#
# `agent_rules` lets a policy declare which AgentOrigin variants it
# allows or denies, where `AgentOrigin` is the recorded caller — Human,
# Agent, Mcp, Gateway, Ci, or Ide. A `deny` match forces the verdict to
# Block and appends an `agent_denied_by_policy` finding naming the
# matched origin and policy file; a `deny` entry beats any matching
# `allow` entry, mirroring how `blocklist` beats `allowlist`. `allow`
# is NOT a bypass — a verdict the engine already blocked stays blocked
# even if the caller is on the allow list. See `rule_explanations.toml`
# (`agent_denied_by_policy`) for the operator-facing description.
#
# Enforcement scope: `apply_agent_rules` runs on every analysis path —
# `tirith check`, the gateway request / notification paths, `tirith
# paste`, `tirith install`, `tirith ecosystem scan`, and all MCP
# `tools/call_check_*` handlers (`call_check_command`, `call_check_url`,
# `call_check_paste`). The interactive `TIRITH=0` bypass currently
# skips `apply_agent_rules` (pinned by
# `agent_rules_deny_skipped_under_tirith_bypass_today`); revisit that
# semantic in M5.
#
# Trust caveat: every signal feeding AgentOrigin is OPERATOR-TRUST,
# never adversary-resistant — TIRITH_INTEGRATION, MCP clientInfo, CI
# env vars are all settable by any process running as the user. Use
# `agent_rules` for operator-trust scoping ("I do not run my MCP
# server's commands on traffic my CI ran"), not adversarial security;
# layer real authentication elsewhere if the decision must withstand a
# hostile environment.
#
# Run `tirith agent policy init` to scaffold this block from the local
# audit log's observed origins.
# agent_rules:
#   allow:
#     - kind: agent
#       name: claude-code
#     - kind: human
#   deny:
#     - kind: agent
#       name: untrusted-tool
"#;

const MINIMAL_TEMPLATE: &str = r#"# Tirith project policy. It can only make checks stricter.
# Documentation: https://tirith.sh/docs/policy/
fail_mode: open
paranoia: 1
allowlist: []
blocklist: []
"#;

/// Mandatory privacy boundary for policy CLI diagnostics. Policy paths and
/// parser/validation errors may contain local identities, credentials, Tirith
/// canaries, or bare private-key scalars, so project them before any human or
/// JSON presenter extracts individual fields.
fn project_policy_cli_text(value: &str) -> String {
    let share_safe = tirith_core::redact::redact_for_audience(
        value,
        tirith_core::redact::ShareAudience::PublicPaste,
    )
    .redacted_content;
    tirith_core::redact::redact_blocked_output(&share_safe)
}

fn project_policy_cli_json(value: &mut serde_json::Value) {
    match value {
        serde_json::Value::String(text) => *text = project_policy_cli_text(text),
        serde_json::Value::Array(values) => {
            for value in values {
                project_policy_cli_json(value);
            }
        }
        serde_json::Value::Object(values) => {
            for value in values.values_mut() {
                project_policy_cli_json(value);
            }
        }
        serde_json::Value::Null | serde_json::Value::Bool(_) | serde_json::Value::Number(_) => {}
    }
}

/// `individual` — defaults for a single developer (fail-open, paranoia 1, the
/// noisiest pipe-to-shell rule escalated, empty allowlist). Body lives in
/// `assets/policy_templates/individual.yaml`, resolved via `include_str!` so the
/// on-disk `.yaml` is the single source of truth (shared with the validity test).
const TEMPLATE_INDIVIDUAL: &str = include_str!(concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/assets/policy_templates/individual.yaml"
));

/// `ci-strict` — locked-down CI settings: fail-closed, no bypass, strict warn.
/// (`tirith scan` does not read `scan.fail_on`; its comment names `--fail-on`.)
const TEMPLATE_CI_STRICT: &str = include_str!(concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/assets/policy_templates/ci-strict.yaml"
));

/// `ai-agent-heavy` — for environments where AI agents run many commands.
/// Fail-open (so an agent isn't wedged by an internal error) but raised
/// paranoia, no non-interactive bypass, approval for the highest-risk rules, and
/// escalation on repeated warnings.
const TEMPLATE_AI_AGENT_HEAVY: &str = include_str!(concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/assets/policy_templates/ai-agent-heavy.yaml"
));

/// `oss-maintainer` — for a public OSS repo maintainer. Moderate (paranoia 2,
/// fail-open) with the untrusted-contributor threat model in focus: typosquat,
/// install-script, and untrusted-registry rules escalated.
const TEMPLATE_OSS_MAINTAINER: &str = include_str!(concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/assets/policy_templates/oss-maintainer.yaml"
));

/// `startup` — for a small fast team: a notch stricter than `individual`
/// (paranoia 2, strict-warn on, noisiest pipe-to-shell rules escalated) but not
/// fail-closed.
const TEMPLATE_STARTUP: &str = include_str!(concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/assets/policy_templates/startup.yaml"
));

/// `enterprise` — strict, audit-friendly defaults: fail-closed, no bypass,
/// paranoia 3, and (uniquely) an ACTIVE `package_policy:` block with strict
/// supply-chain thresholds out of the box.
const TEMPLATE_ENTERPRISE: &str = include_str!(concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/assets/policy_templates/enterprise.yaml"
));

/// `mcp-strict` — locked-down for MCP-heavy environments: fail-closed,
/// paranoia 3, every MCP config rule (insecure / untrusted / overly-permissive /
/// suspicious-args / drift) escalated.
const TEMPLATE_MCP_STRICT: &str = include_str!(concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/assets/policy_templates/mcp-strict.yaml"
));

/// A curated starter policy selected via `tirith policy init --template`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PolicyTemplate {
    Individual,
    CiStrict,
    AiAgentHeavy,
    OssMaintainer,
    Startup,
    Enterprise,
    McpStrict,
}

impl PolicyTemplate {
    /// Every variant, in canonical display order. The single source of truth for
    /// "which templates exist" (R20): the `--template` help list is built from
    /// this via [`PolicyTemplate::canonical_name`], so it can never go stale.
    pub const ALL: &'static [PolicyTemplate] = &[
        Self::Individual,
        Self::CiStrict,
        Self::AiAgentHeavy,
        Self::OssMaintainer,
        Self::Startup,
        Self::Enterprise,
        Self::McpStrict,
    ];

    /// Comma-separated canonical template names for help/error text, derived from
    /// [`PolicyTemplate::ALL`] so it stays in lock-step with the enum.
    fn names_csv() -> String {
        Self::ALL
            .iter()
            .map(|t| t.canonical_name())
            .collect::<Vec<_>>()
            .join(", ")
    }

    /// Parse a `--template` value (`None` if unrecognized). `personal` is an alias
    /// for `individual` (the shipping name); both resolve to the same body.
    pub fn parse(name: &str) -> Option<Self> {
        match name.trim().to_ascii_lowercase().as_str() {
            "individual" | "personal" => Some(Self::Individual),
            "ci-strict" | "ci_strict" => Some(Self::CiStrict),
            "ai-agent-heavy" | "ai_agent_heavy" => Some(Self::AiAgentHeavy),
            "oss-maintainer" | "oss_maintainer" => Some(Self::OssMaintainer),
            "startup" => Some(Self::Startup),
            "enterprise" => Some(Self::Enterprise),
            "mcp-strict" | "mcp_strict" => Some(Self::McpStrict),
            _ => None,
        }
    }

    /// The canonical hyphenated name. Round-trips through [`PolicyTemplate::parse`]
    /// so `tirith onboard` can pass it to `policy init --template <name>`. The
    /// `personal` alias maps to `Individual`, so its canonical name is `individual`.
    pub fn canonical_name(self) -> &'static str {
        match self {
            Self::Individual => "individual",
            Self::CiStrict => "ci-strict",
            Self::AiAgentHeavy => "ai-agent-heavy",
            Self::OssMaintainer => "oss-maintainer",
            Self::Startup => "startup",
            Self::Enterprise => "enterprise",
            Self::McpStrict => "mcp-strict",
        }
    }

    /// The YAML body this template writes.
    fn body(self) -> &'static str {
        match self {
            Self::Individual => TEMPLATE_INDIVIDUAL,
            Self::CiStrict => TEMPLATE_CI_STRICT,
            Self::AiAgentHeavy => TEMPLATE_AI_AGENT_HEAVY,
            Self::OssMaintainer => TEMPLATE_OSS_MAINTAINER,
            Self::Startup => TEMPLATE_STARTUP,
            Self::Enterprise => TEMPLATE_ENTERPRISE,
            Self::McpStrict => TEMPLATE_MCP_STRICT,
        }
    }
}

pub fn init(force: bool, minimal: bool, template: Option<&str>) -> i32 {
    // Resolve the template before touching the filesystem so a typo fails fast.
    let selected_template = match template {
        Some(name) => match PolicyTemplate::parse(name) {
            Some(t) => Some(t),
            None => {
                eprintln!("tirith policy init: unknown template '{name}'");
                // Derived from `PolicyTemplate::ALL` so it can't drift (R20).
                eprintln!("  valid templates: {}", PolicyTemplate::names_csv());
                eprintln!("  ('personal' is accepted as an alias of 'individual')");
                return 1;
            }
        },
        None => None,
    };

    if selected_template.is_some() && minimal {
        eprintln!("tirith policy init: --template and --minimal cannot be combined");
        return 1;
    }

    init_with_template(force, minimal, selected_template)
}

fn init_with_template(force: bool, minimal: bool, template: Option<PolicyTemplate>) -> i32 {
    let cwd = std::env::current_dir()
        .ok()
        .map(|p| p.display().to_string());
    let repo_root = match tirith_core::policy::find_repo_root(cwd.as_deref()) {
        Some(r) => r,
        None => {
            // No git repo — fall back to cwd.
            match std::env::current_dir() {
                Ok(d) => d,
                Err(e) => {
                    eprintln!("tirith policy init: cannot determine working directory: {e}");
                    return 1;
                }
            }
        }
    };

    let tirith_dir = repo_root.join(".tirith");
    let policy_path = tirith_dir.join("policy.yaml");

    if policy_path.exists() && !force {
        eprintln!(
            "tirith policy init: {} already exists (use --force to overwrite)",
            policy_path.display()
        );
        return 1;
    }

    let template_body = match (template, minimal) {
        (Some(t), _) => t.body(),
        (None, true) => MINIMAL_TEMPLATE,
        (None, false) => FULL_TEMPLATE,
    };

    // Write the policy ATOMICALLY (temp → fsync → rename → parent fsync), so a
    // crash mid-write never loses the prior policy. Without `--force`,
    // `overwrite=false` makes it no-clobber, so a policy created in the race window
    // after the `exists()` check surfaces as a write error instead of being lost.
    //
    // C12: writing Tirith's own policy is a policy change at a Tirith-owned
    // boundary, so it goes through the gated, single-use permit. The operator
    // policy is discovered offline: a repository being initialised must not get
    // to authorise the write that creates its own policy.
    let operator_policy = tirith_core::policy::Policy::discover_local_only(cwd.as_deref());
    if let Err(e) = super::write_config_file_permitted_with_parent_creation(
        &repo_root,
        &policy_path,
        template_body.as_bytes(),
        force,
        &operator_policy,
        true,
        true,
    ) {
        eprintln!(
            "tirith policy init: cannot write {}: {e}",
            policy_path.display()
        );
        return 1;
    }

    let label = match template {
        Some(PolicyTemplate::Individual) => " (individual template)",
        Some(PolicyTemplate::CiStrict) => " (ci-strict template)",
        Some(PolicyTemplate::AiAgentHeavy) => " (ai-agent-heavy template)",
        Some(PolicyTemplate::OssMaintainer) => " (oss-maintainer template)",
        Some(PolicyTemplate::Startup) => " (startup template)",
        Some(PolicyTemplate::Enterprise) => " (enterprise template)",
        Some(PolicyTemplate::McpStrict) => " (mcp-strict template)",
        None if minimal => " (minimal template)",
        None => "",
    };
    eprintln!(
        "tirith policy init: created {}{label}",
        policy_path.display()
    );
    eprintln!(
        "  This is a project policy. It can only make checks stricter. For your own choices \
         run `tirith dashboard` or `tirith policy setting`."
    );
    0
}

pub fn validate(path: Option<&str>, json: bool) -> i32 {
    let policy_path = match resolve_policy_path(path) {
        Some(p) => p,
        None => {
            eprintln!("tirith policy validate: no policy file found");
            eprintln!("  run `tirith policy init` to create one");
            return 1;
        }
    };

    let yaml = match std::fs::read_to_string(&policy_path) {
        Ok(s) => s,
        Err(e) => {
            let display_path = bounded_human_value(&policy_path.display().to_string(), 512);
            let error = bounded_human_value(&e.to_string(), 512);
            eprintln!("tirith policy validate: cannot read {display_path}: {error}");
            return 1;
        }
    };

    let issues = policy_validate::validate(&yaml);

    if json {
        print_validate_json(&policy_path, &issues);
    } else {
        print_validate_human(&policy_path, &yaml, &issues);
    }

    if issues.iter().any(|i| i.level == IssueLevel::Error) {
        1
    } else {
        0
    }
}

fn print_validate_json(path: &std::path::Path, issues: &[policy_validate::PolicyIssue]) {
    #[derive(serde::Serialize)]
    struct Output<'a> {
        path: String,
        valid: bool,
        error_count: usize,
        warning_count: usize,
        issues: &'a [policy_validate::PolicyIssue],
    }

    let error_count = issues
        .iter()
        .filter(|i| i.level == IssueLevel::Error)
        .count();
    let warning_count = issues
        .iter()
        .filter(|i| i.level == IssueLevel::Warning)
        .count();

    let output = Output {
        path: path.display().to_string(),
        valid: error_count == 0,
        error_count,
        warning_count,
        issues,
    };

    let mut output = match serde_json::to_value(&output) {
        Ok(output) => output,
        Err(error) => {
            let error = bounded_human_value(&error.to_string(), 512);
            eprintln!("tirith policy validate: failed to construct JSON output: {error}");
            return;
        }
    };
    project_policy_cli_json(&mut output);

    if let Err(error) = serde_json::to_writer_pretty(std::io::stdout().lock(), &output) {
        let error = bounded_human_value(&error.to_string(), 512);
        eprintln!("tirith policy validate: failed to write JSON output: {error}");
    }
    println!();
}

fn print_validate_human(
    path: &std::path::Path,
    yaml: &str,
    issues: &[policy_validate::PolicyIssue],
) {
    let display_path = bounded_human_value(&path.display().to_string(), 512);
    if issues.is_empty() {
        eprintln!(
            "tirith policy validate: {} — valid, no issues",
            display_path
        );
        return;
    }

    let error_count = issues
        .iter()
        .filter(|i| i.level == IssueLevel::Error)
        .count();
    let warning_count = issues
        .iter()
        .filter(|i| i.level == IssueLevel::Warning)
        .count();

    eprintln!(
        "tirith policy validate: {} — {} error(s), {} warning(s)",
        display_path, error_count, warning_count
    );

    for (index, issue) in issues.iter().enumerate() {
        let s = tirith_core::style::Stream::Stderr;
        let prefix = match issue.level {
            IssueLevel::Error => tirith_core::style::red("error", s),
            IssueLevel::Warning => tirith_core::style::yellow("warning", s),
        };
        eprintln!(
            "  {prefix}: {}",
            human_validation_issue(&with_yaml_position(issue, yaml), index.saturating_add(1))
        );
    }
}

/// The policy is read in two steps, and the second one, which checks the types,
/// has no positions. Read the text once more to find the line of such a mistake.
fn with_yaml_position(
    issue: &policy_validate::PolicyIssue,
    yaml: &str,
) -> policy_validate::PolicyIssue {
    let mut issue = issue.clone();
    let Some(reason) = issue.message.strip_prefix("YAML parse error: ") else {
        return issue;
    };
    if reason.contains(" at line ") {
        return issue;
    }
    if let Err(error) = serde_yaml::from_str::<Policy>(yaml) {
        // An old schema can fail here for another reason, at another line.
        // `clone` applies the same redaction as `validate`.
        let again = policy_validate::PolicyIssue {
            level: issue.level,
            message: error.to_string(),
            field: None,
        }
        .clone()
        .message;
        if let Some(place) = error.location().filter(|_| again.contains(reason)) {
            issue.message = format!(
                "{} at line {} column {}",
                issue.message,
                place.line(),
                place.column()
            );
        }
    }
    issue
}

/// Render a validation issue: the field, the kind of mistake and the reason.
/// The file can come from somebody else, so its own text appears only where it
/// is a plain name. Everything else becomes `…`; `--json` has the projected text.
fn human_validation_issue(issue: &policy_validate::PolicyIssue, ordinal: usize) -> String {
    let field = issue.field.as_deref().and_then(plain_field);
    let field = field.map(|field| field + ": ").unwrap_or_default();
    let category = human_validation_category(issue);
    let reason = human_validation_reason(issue);
    let reason = reason
        .map(|reason| format!(": {reason}"))
        .unwrap_or_default();
    format!("{field}{category}{reason} (issue #{ordinal}; details available with --json)")
}

fn human_validation_category(issue: &policy_validate::PolicyIssue) -> &'static str {
    if issue.message.starts_with("YAML parse error") {
        "YAML parse error"
    } else if issue.message.starts_with("Policy migration error") {
        "policy migration error"
    } else if issue.message.contains("invalid regex") {
        "invalid regular expression"
    } else if issue.message.starts_with("unknown field") {
        "unknown policy field"
    } else if is_dead_list_entry(issue) {
        if issue.message.contains("'*'") {
            "allowlist or blocklist entry never matches: its '*' is not a wildcard there; \
             list the bare host instead"
        } else {
            "allowlist entry never matches"
        }
    } else if issue.message.contains("too long") || issue.message.contains("maximum") {
        "policy value exceeds its allowed size"
    } else {
        match issue.level {
            IssueLevel::Error => "invalid policy value",
            IssueLevel::Warning => "policy validation warning",
        }
    }
}

/// Why the value is wrong, without the value. `None` when the category says all.
fn human_validation_reason(issue: &policy_validate::PolicyIssue) -> Option<String> {
    let message = issue.message.as_str();
    let field = issue.field.as_deref().unwrap_or_default();
    if is_dead_list_entry(issue) || message.starts_with("unknown field") {
        return None;
    }
    let reason = if let Some(reason) = message.strip_prefix("Policy migration error: ") {
        // Names schema keys and never a value (see `MigrationError`).
        let named = format!("policy `{field}` ");
        reason.strip_prefix(&named).unwrap_or(reason).to_string()
    } else if let Some(reason) = message.strip_prefix("YAML parse error: ") {
        // The one text in double quotes that is a name.
        let twice = reason.strip_prefix("duplicate entry with key \"");
        match twice.and_then(|key| key.strip_suffix('"')) {
            Some(key) if is_plain_name(key) => format!("duplicate entry with key `{key}`"),
            _ => hide_values(reason),
        }
    } else if message.contains("invalid regex") {
        // The regex error repeats the pattern; only its last part is the reason.
        // A long message is cut, and then that part is missing.
        let (_, reason) = message.rsplit_once("error: ")?;
        Some(reason)
            .filter(|reason| !reason.ends_with("..."))?
            .to_string()
    } else {
        // Most messages repeat the field or the start of it.
        let mut path = field;
        let rest = loop {
            if let Some(rest) = message
                .strip_prefix(path)
                .and_then(|m| m.strip_prefix(": "))
            {
                break rest;
            }
            match path.rsplit_once('.') {
                Some((parent, _)) => path = parent,
                // The ID of a custom rule stands in the message without quotes.
                None if message.starts_with("custom_rules.") => return None,
                None => break message,
            }
        };
        hide_values(rest)
    };
    Some(bounded_human_value(&reason, 512)).filter(|reason| !reason.is_empty())
}

/// A name that a policy can use for a key, a rule or an option.
fn is_plain_name(text: &str) -> bool {
    (1..=48).contains(&text.len())
        && text
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'-'))
}

/// A field path with `…` for each part that is not a plain name.
fn plain_field(field: &str) -> Option<String> {
    let parts: Vec<_> = field
        .split('.')
        .map(|part| {
            let name =
                part.trim_end_matches(|c: char| c.is_ascii_digit() || matches!(c, '[' | ']'));
            let plain = is_plain_name(part) || (part.ends_with(']') && is_plain_name(name));
            if plain {
                part
            } else {
                "…"
            }
        })
        .collect();
    parts
        .iter()
        .any(|part| *part != "…")
        .then(|| parts.join("."))
}

/// Replaces quoted text of the policy by `…`. Text in double quotes is always a
/// value; the other quotes also hold rule IDs and options, which stay.
fn hide_values(text: &str) -> String {
    let mut shown = String::new();
    let mut rest = text;
    while let Some(start) = rest.find(['"', '\'', '`']) {
        let quote = rest.as_bytes()[start] as char;
        let inner = &rest[start + 1..];
        let after_word = rest[..start].ends_with(|c: char| c.is_alphanumeric());
        // An apostrophe is no quote, and a value can hold the quote character.
        let end = (!after_word).then(|| {
            inner
                .match_indices(quote)
                .map(|(index, _)| index)
                .find(|index| {
                    !inner[..*index].ends_with('\\')
                        && !inner[index + 1..].starts_with(|c: char| c.is_alphanumeric())
                })
                .unwrap_or(inner.len())
        });
        shown.push_str(&rest[..start]);
        let Some(end) = end else {
            shown.push(quote);
            rest = inner;
            continue;
        };
        let quoted = rest.get(start..start + end + 2);
        match quoted.filter(|_| quote != '"' && is_plain_name(&inner[..end])) {
            Some(name) => shown.push_str(name),
            None => shown.push('…'),
        }
        rest = inner.get(end + 1..).unwrap_or_default();
    }
    shown + rest
}

/// An allowlist, `allowlist_rules` or blocklist entry the runtime can never
/// match (CORE-5). Only fixed text is shown for it; the entry and its
/// replacement stay in the `--json` projection.
fn is_dead_list_entry(issue: &policy_validate::PolicyIssue) -> bool {
    issue.level == IssueLevel::Warning
        && issue.message.contains(" never matches: ")
        && issue.field.as_deref().is_some_and(|field| {
            field == "allowlist" || field == "blocklist" || field.starts_with("allowlist_rules.")
        })
}

fn bounded_human_value(value: &str, max_chars: usize) -> String {
    let projected = project_policy_cli_text(value);
    let safe = super::sanitize_for_human_output(&projected, false);
    if safe.chars().count() <= max_chars {
        return safe;
    }
    let mut bounded = safe.chars().take(max_chars).collect::<String>();
    bounded.push('…');
    bounded
}

pub fn test(command: Option<&str>, file: Option<&str>, json: bool) -> i32 {
    if command.is_none() && file.is_none() {
        eprintln!("tirith policy test: specify a command or --file <path>");
        return 1;
    }

    if let Some(file_path) = file {
        return test_file(file_path, json);
    }

    test_command(command.unwrap(), json)
}

pub fn apply_profile(name: &str, dry_run: bool, json: bool) -> i32 {
    super::profile::apply(name, dry_run, json)
}

fn test_command(command: &str, json: bool) -> i32 {
    let cwd = std::env::current_dir()
        .ok()
        .map(|p| p.display().to_string());

    let ctx = AnalysisContext {
        input: command.to_string(),
        shell: ShellType::Posix,
        scan_context: ScanContext::Exec,
        raw_bytes: None,
        interactive: false,
        cwd: cwd.clone(),
        file_path: None,
        repo_root: None,
        is_config_override: false,
        clipboard_html: None,
        card_ref: None,
        clipboard_source: tirith_core::clipboard::ClipboardSourceState::Unread,
        python_inspect_inherited: tirith_core::engine::python_inspect_env_active(),
        cdpath_inherited: tirith_core::engine::cdpath_env_active(),
        interactive_comments: true,
    };

    let snapshot = tirith_core::policy_snapshot::EffectivePolicySnapshot::resolve(
        cwd.as_deref(),
        tirith_core::policy_snapshot::ResolutionMode::Runtime,
    );
    let frozen = tirith_core::evaluation::FrozenEvaluation::capture(
        ctx,
        &snapshot,
        tirith_core::escalation::CallerContext::Cli,
        None,
        tirith_core::evaluation::SessionEvidence::Unavailable,
    );
    let result = frozen.evaluate_current();
    let verdict = result.verdict;
    let policy = snapshot.policy;

    let trace = build_policy_trace(command, &policy);

    if json {
        print_test_command_json(command, &verdict, &policy, &trace, &result.explanation);
    } else {
        print_test_command_human(command, &verdict, &policy, &trace);
        eprintln!("  preview only; shell: posix; interaction: noninteractive; runtime/session coverage is incomplete");
    }

    verdict.action.exit_code()
}

fn test_file(file_path: &str, json: bool) -> i32 {
    let path = PathBuf::from(file_path);
    if !path.exists() {
        let file_path = bounded_human_value(file_path, 512);
        eprintln!("tirith policy test: file not found: {file_path}");
        return 1;
    }

    // Guarded so a crafted file that panics a rule reports an error instead of
    // crashing the process.
    use scan::{GuardedScanOutcome, ScanFileOutcome};
    let result = match scan::scan_single_file_guarded(&path) {
        GuardedScanOutcome::Completed(ScanFileOutcome::Scanned(r)) => r,
        GuardedScanOutcome::Completed(ScanFileOutcome::Skipped(gap)) => {
            let file_path = bounded_human_value(file_path, 512);
            eprintln!(
                "tirith policy test: could not analyze {file_path}: coverage gap ({})",
                gap.kind.as_str()
            );
            return 1;
        }
        GuardedScanOutcome::RulePanic(_) => {
            let file_path = bounded_human_value(file_path, 512);
            eprintln!("tirith policy test: internal error scanning {file_path}: a rule panicked");
            return 1;
        }
    };

    let cwd = std::env::current_dir()
        .ok()
        .map(|p| p.display().to_string());
    let policy = Policy::discover(cwd.as_deref());

    if json {
        print_test_file_json(file_path, &result, &policy);
    } else {
        print_test_file_human(file_path, &result, &policy);
    }

    if result.findings.is_empty() {
        0
    } else if result.findings.iter().any(|f| f.severity >= Severity::High) {
        1 // block-equivalent
    } else {
        2 // warn-equivalent
    }
}

/// Run `tirith policy tune --from-audit`: roll up per-rule audit-log statistics
/// and print deterministic tuning suggestions. Never edits the policy.
/// Hypothetical comparison only. No result from this route is an execution
/// permit or a policy-write authorization.
pub fn simulate(
    command: &str,
    shell: ShellType,
    interactive: bool,
    proposed_path: Option<&str>,
    session_id: Option<&str>,
    json: bool,
) -> i32 {
    use tirith_core::evaluation::{FrozenEvaluation, SessionEvidence};
    use tirith_core::policy_snapshot::{EffectivePolicySnapshot, ResolutionMode};
    let _diagnostics = tirith_core::policy::PolicyDiagnosticCapture::start();
    let cwd = std::env::current_dir()
        .ok()
        .map(|p| p.display().to_string());
    let snapshot = EffectivePolicySnapshot::resolve(cwd.as_deref(), ResolutionMode::Runtime);
    let proposed = if let Some(path) = proposed_path {
        let bytes = match tirith_core::util::read_text_no_follow_capped(
            std::path::Path::new(path),
            1024 * 1024,
        ) {
            Ok(bytes) => bytes,
            Err(_) => {
                eprintln!("tirith policy simulate: proposed policy is unreadable, non-regular, or exceeds 1 MiB");
                return 1;
            }
        };
        let yaml = match std::str::from_utf8(&bytes) {
            Ok(yaml) => yaml,
            Err(_) => {
                eprintln!("tirith policy simulate: proposed policy must be UTF-8 YAML");
                return 1;
            }
        };
        if policy_validate::validate(yaml)
            .iter()
            .any(|issue| issue.level == IssueLevel::Error)
        {
            eprintln!("tirith policy simulate: proposed policy is invalid; run policy validate for details");
            return 1;
        }
        Policy::load_from_yaml(yaml, Some(path))
    } else {
        snapshot.policy.clone()
    };
    let (session, session_availability) = match session_id {
        Some(id) => {
            let read = tirith_core::session_warnings::read_snapshot(id);
            (
                read.session
                    .map(|s| SessionEvidence::Captured(Box::new(s)))
                    .unwrap_or(SessionEvidence::Unavailable),
                read.availability,
            )
        }
        None => (
            SessionEvidence::Unavailable,
            tirith_core::session_warnings::SnapshotAvailability::Unavailable,
        ),
    };
    let frozen = FrozenEvaluation::capture(
        AnalysisContext {
            input: command.into(),
            shell,
            scan_context: ScanContext::Exec,
            raw_bytes: None,
            interactive,
            cwd: cwd.clone(),
            file_path: None,
            repo_root: None,
            is_config_override: false,
            clipboard_html: None,
            card_ref: None,
            clipboard_source: tirith_core::clipboard::ClipboardSourceState::AbsentOrInvalid,
            python_inspect_inherited: tirith_core::engine::python_inspect_env_active(),
            cdpath_inherited: tirith_core::engine::cdpath_env_active(),
            interactive_comments: true,
        },
        &snapshot,
        tirith_core::escalation::CallerContext::Cli,
        None,
        session,
    );
    let before = frozen.evaluate_current();
    let after = frozen.evaluate(&proposed);
    let mut patterns = snapshot.policy.dlp_custom_patterns.clone();
    patterns.extend(proposed.dlp_custom_patterns.iter().cloned());
    let compiled = tirith_core::redact::CompiledCustomPatterns::new(&patterns);
    for diagnostic in tirith_core::policy::drain_captured_policy_diagnostics_for_output(&compiled) {
        eprintln!("{diagnostic}");
    }
    let before_display = super::prepare_verdict_presentation(&before.verdict, &compiled);
    let after_display = super::prepare_verdict_presentation(&after.verdict, &compiled);
    let stale = snapshot.revalidate_inputs().is_err();
    if json {
        let output = serde_json::json!({
            "schema_version": 1, "preview_only": true, "execution_permitted": false,
            "snapshot_identity": frozen.identity, "policy_identity": snapshot.identity,
            "captured_at": tirith_core::utc::rfc3339_z(frozen.captured_at),
            "policy_changed_during_capture": stale,
            "context": { "shell": shell, "interactive": interactive, "caller": "cli", "origin": "unspecified",
                "cwd": cwd.map(|v| tirith_core::redact::redact_with_compiled(&v, &compiled)), "session_evidence": session_availability },
            "command": tirith_core::redact::redact_command_text_with_compiled(command, &compiled),
            "proposed_policy_is_hypothetical": true,
            "before": { "verdict": before_display.verdict, "explanation": before.explanation },
            "after": { "verdict": after_display.verdict, "explanation": after.explanation },
        });
        if !super::write_json_stdout(
            &output,
            "tirith policy simulate: failed to write JSON output",
        ) {
            return 1;
        }
    } else {
        eprintln!(
            "tirith policy simulate: {:?} → {:?}",
            before.explanation.decision, after.explanation.decision
        );
        eprintln!(
            "  shell: {shell:?}; interactive: {interactive}; session: {session_availability:?}"
        );
        eprintln!("  preview only; proposed policy is hypothetical and does not authorize execution or changes");
        for restriction in &after.explanation.restrictions {
            eprintln!(
                "  {}: {:?}{}",
                restriction.rule_id,
                restriction.severity,
                if restriction.individually_blocks {
                    " (remaining blocker)"
                } else {
                    ""
                }
            );
        }
        for gap in &after.explanation.gaps {
            eprintln!("  evidence gap: {gap:?}");
        }
        if stale {
            eprintln!("  policy changed during capture; refresh this preview");
        }
    }
    if stale {
        1
    } else {
        after.verdict.action.exit_code()
    }
}

pub fn tune(from_audit: bool, json: bool) -> i32 {
    super::tuning::run(from_audit, json)
}

/// Diagnostic data captured from one resolver invocation. Source and scope come
/// from the resulting policy, never from a second filesystem discovery.
struct EffectivePolicy {
    source_path: Option<String>,
    scope: tirith_core::policy::PolicyScope,
    policy: Policy,
    resolution_mode: tirith_core::policy_snapshot::ResolutionMode,
    snapshot: tirith_core::policy_snapshot::EffectivePolicySnapshot,
}

fn scope_label(scope: tirith_core::policy::PolicyScope) -> &'static str {
    scope.as_str()
}

fn gather_effective(cwd: Option<&str>, runtime: bool) -> EffectivePolicy {
    use tirith_core::policy_snapshot::{EffectivePolicySnapshot, ResolutionMode};
    let snapshot = EffectivePolicySnapshot::resolve(
        cwd,
        if runtime {
            ResolutionMode::Runtime
        } else {
            ResolutionMode::LocalOnly
        },
    );
    EffectivePolicy {
        source_path: snapshot.policy.path.clone(),
        scope: snapshot.policy.scope,
        policy: snapshot.policy.clone(),
        resolution_mode: snapshot.resolution_mode,
        snapshot,
    }
}

/// Keep the historic network-free default, but label its limited coverage.
/// `--runtime` uses exactly the engine's resolver, including remote resolution
/// and read-only overlays; neither mode analyzes or executes a command.
pub fn effective(json: bool, runtime: bool) -> i32 {
    let _diagnostics = tirith_core::policy::PolicyDiagnosticCapture::start();
    let cwd = std::env::current_dir()
        .ok()
        .map(|p| p.display().to_string());
    let info = gather_effective(cwd.as_deref(), runtime);
    // Diagnostics are projected with the resolved policy's custom patterns.
    // stdout remains one machine-readable document, even on remote failure.
    let patterns =
        tirith_core::policy::captured_policy_dlp_patterns_or(&info.policy.dlp_custom_patterns);
    let compiled = tirith_core::redact::CompiledCustomPatterns::new(&patterns);
    for message in tirith_core::policy::drain_captured_policy_diagnostics_for_output(&compiled) {
        eprintln!("{message}");
    }
    if json {
        print_effective_json(&info)
    } else {
        print_effective_human(&info)
    }
}

/// The legacy `policy` field is a display projection, not a document to apply.
/// Credentials have field-owned redaction even when their contents do not look
/// like a known secret. Protocol metadata is built separately below.
pub(crate) fn effective_policy_display(
    policy: &Policy,
    compiled: &tirith_core::redact::CompiledCustomPatterns,
) -> Result<serde_json::Value, serde_json::Error> {
    let mut display_policy = policy.clone();
    if display_policy.policy_server_api_key.is_some() {
        display_policy.policy_server_api_key = Some("[REDACTED]".into());
    }
    for webhook in &mut display_policy.webhooks {
        for value in webhook.headers.values_mut() {
            *value = "[REDACTED]".into();
        }
    }
    let mut value = serde_json::to_value(&display_policy)?;
    project_policy_cli_json(&mut value);
    tirith_core::redact::redact_json_strings(&mut value, compiled);
    // These objects are user-named maps, unlike static serde field names.
    // Project their keys too; otherwise aliases and header names bypass DLP.
    for pointer in [
        "/severity_overrides",
        "/action_overrides",
        "/context_destructive_verbs",
        "/context_labels",
        "/ssh_host_labels",
        "/scan/mcp_allowed_tools",
        "/scan/profiles",
    ] {
        if let Some(map) = value.pointer_mut(pointer) {
            redact_policy_map_keys(map, compiled);
        }
    }
    if let Some(webhooks) = value
        .get_mut("webhooks")
        .and_then(serde_json::Value::as_array_mut)
    {
        for webhook in webhooks {
            if let Some(headers) = webhook.get_mut("headers") {
                redact_policy_map_keys(headers, compiled);
            }
        }
    }
    if let Some(aliases) = value.pointer_mut("/web3_guard/selector_aliases") {
        if let Some(tools) = aliases.as_object_mut() {
            for entries in tools.values_mut() {
                redact_policy_map_keys(entries, compiled);
            }
        }
        redact_policy_map_keys(aliases, compiled);
    }
    Ok(value)
}

fn redact_policy_map_keys(
    value: &mut serde_json::Value,
    compiled: &tirith_core::redact::CompiledCustomPatterns,
) {
    let Some(map) = value.as_object_mut() else {
        return;
    };
    let mut entries: Vec<_> = std::mem::take(map).into_iter().collect();
    entries.sort_by(|left, right| left.0.cmp(&right.0));
    let mut next_suffix = std::collections::BTreeMap::<String, usize>::new();
    for (key, value) in entries {
        let projected = tirith_core::redact::redact_sanitize_redact_with_compiled(
            &project_policy_cli_text(&key),
            compiled,
        );
        let mut unique = projected.clone();
        let suffix = next_suffix.entry(projected.clone()).or_insert(2);
        while map.contains_key(&unique) {
            unique = format!("{projected} [display entry {suffix}]");
            *suffix += 1;
        }
        // Keep every display entry when multiple private keys redact alike.
        // The ordinal is not an identifier and confers no configuration scope.
        map.insert(unique, value);
    }
}

fn effective_json(info: &EffectivePolicy) -> Result<serde_json::Value, serde_json::Error> {
    let patterns =
        tirith_core::policy::captured_policy_dlp_patterns_or(&info.policy.dlp_custom_patterns);
    let compiled = tirith_core::redact::CompiledCustomPatterns::new(&patterns);
    effective_snapshot_display(&info.snapshot, &compiled)
}

/// Redacted display from an already captured resolution. Callers supply the
/// monotonic DLP union captured alongside it; this never resolves policy again.
/// Protocol identities and statuses are preserved independently of content.
pub(crate) fn effective_snapshot_display(
    snapshot: &tirith_core::policy_snapshot::EffectivePolicySnapshot,
    compiled: &tirith_core::redact::CompiledCustomPatterns,
) -> Result<serde_json::Value, serde_json::Error> {
    use tirith_core::policy_snapshot::ResolutionMode;
    let policy = effective_policy_display(&snapshot.policy, compiled)?;
    let project = |value: &str| {
        tirith_core::redact::redact_sanitize_redact_with_compiled(
            &project_policy_cli_text(value),
            compiled,
        )
    };
    let source = snapshot.policy.path.as_deref().map(project);
    let mut fields = serde_json::to_value(&snapshot.field_provenance)?;
    if let Some(fields) = fields.as_object_mut() {
        for field in fields.values_mut() {
            project_snapshot_source(&mut field["effective_source"], compiled);
            if let Some(contributions) = field["contributions"].as_array_mut() {
                for contribution in contributions {
                    project_snapshot_source(&mut contribution["source"], compiled);
                }
            }
        }
    }
    redact_policy_map_keys(&mut fields, compiled);
    let mut inputs = serde_json::to_value(&snapshot.input_revisions)?;
    if let Some(inputs) = inputs.as_array_mut() {
        for input in inputs {
            project_snapshot_source(&mut input["source"], compiled);
        }
    }
    let mut neutralized = serde_json::to_value(&snapshot.neutralized_settings)?;
    if let Some(settings) = neutralized.as_array_mut() {
        for setting in settings {
            project_snapshot_source(&mut setting["source"], compiled);
        }
    }
    let mut targets = serde_json::to_value(&snapshot.operator_targets)?;
    if let Some(targets) = targets.as_array_mut() {
        for target in targets {
            if let Some(path) = target["path"].as_str() {
                target["path"] = project(path).into();
            }
        }
    }
    let mut remote = serde_json::to_value(&snapshot.remote)?;
    for key in ["server_date", "etag", "last_modified"] {
        if let Some(value) = remote[key].as_str() {
            remote[key] = project(value).into();
        }
    }
    let mut display = serde_json::json!({
        "schema_version": 1,
        "source_path": source,
        "scope": scope_label(snapshot.policy.scope),
        "neutralized_fields": snapshot.policy.neutralized_fields,
        "policy": policy,
        "resolution": {
            "mode": snapshot.resolution_mode,
            "remote_configuration_resolved": snapshot.resolution_mode == ResolutionMode::Runtime,
            "separate_overlay_loading_enabled": snapshot.resolution_mode == ResolutionMode::Runtime,
            "policy_posture_sha256": snapshot.policy_posture_sha256,
            "snapshot_schema_version": snapshot.schema_version,
            "snapshot_identity": snapshot.identity,
            "primary_input_revision": snapshot.primary_input_revision,
            "input_revisions": inputs,
            "field_provenance": fields,
            "neutralized_settings": neutralized,
            "operator_targets": targets,
            "trust_generation": snapshot.trust_generation,
            "next_trust_expiry": snapshot.next_trust_expiry,
            "requested_profile": snapshot.requested_profile,
            "effective_profile": snapshot.policy.protection_profile,
            "custom_profile_overrides": snapshot.custom_profile_overrides,
            "remote": remote,
            "effective_fail_mode": snapshot.policy.fail_mode,
            "effective_allow_bypass_env": snapshot.policy.allow_bypass_env,
            "effective_allow_bypass_env_noninteractive": snapshot.policy.allow_bypass_env_noninteractive,
            "policy_is_redacted_display": true
        }
    });
    if snapshot.resolution_mode == ResolutionMode::Runtime {
        display["personal_controls"] = PersonalControlDisplay::new(snapshot, compiled).all();
    }
    Ok(display)
}

/// Field-specific display evidence from one captured resolver result. This is
/// neither a writable-field allowlist nor authority to apply a change. In
/// particular, a repository or incident contribution does not disable the
/// operator's personal preference; the mutation service revalidates authority.
pub(crate) struct PersonalControlDisplay<'a> {
    snapshot: &'a tirith_core::policy_snapshot::EffectivePolicySnapshot,
    compiled: &'a tirith_core::redact::CompiledCustomPatterns,
    policy: serde_json::Value,
    authority: serde_json::Value,
}

pub(super) const PERSONAL_CONTROL_FIELDS: &[&str] = &[
    "strict_warn",
    "allow_bypass_env",
    "allow_bypass_env_noninteractive",
    "scan.require_complete",
    "env_guard_enabled",
    "context_guard_enabled",
    "exec_guard_enabled",
    "hooks_guard_enabled",
    "block_skill_installs",
    "audit_flush_to_disk",
    "iac_require_plan_before_apply",
    "threat_intel.osv_enabled",
    "threat_intel.deps_dev_enabled",
    "threat_intel.auto_update_hours",
    "baseline_enabled",
    "mcp_redact_injection",
    "fail_mode",
    "paranoia",
];

impl<'a> PersonalControlDisplay<'a> {
    pub(crate) fn new(
        snapshot: &'a tirith_core::policy_snapshot::EffectivePolicySnapshot,
        compiled: &'a tirith_core::redact::CompiledCustomPatterns,
    ) -> Self {
        let mut display = Self {
            snapshot,
            compiled,
            // Serialize once for all fields. Only selected typed values or
            // freshly redacted display content can leave this private value.
            policy: serde_json::to_value(&snapshot.policy).unwrap_or_default(),
            authority: serde_json::Value::Null,
        };
        display.authority = display.project_authority();
        display
    }

    fn text(&self, value: &str, limit: usize) -> String {
        let redacted = tirith_core::redact::redact_sanitize_redact_with_compiled(
            &project_policy_cli_text(value),
            self.compiled,
        );
        let flattened = super::sanitize_for_human_output(&redacted, false);
        // Removing row breaks can reconstitute a protected value. Reapply the
        // frozen DLP plan to the exact flattened text before bounding it.
        let safe =
            tirith_core::redact::redact_sanitize_redact_with_compiled(&flattened, self.compiled);
        if safe.chars().count() <= limit {
            return safe;
        }
        let mut bounded = safe.chars().take(limit).collect::<String>();
        bounded.push('…');
        bounded
    }

    fn source(&self, source: &tirith_core::policy_snapshot::PolicySource) -> serde_json::Value {
        serde_json::json!({"kind":source.kind,
            "path":source.path.as_deref().map(|path|self.text(path, 160))})
    }

    fn project_authority(&self) -> serde_json::Value {
        use tirith_core::policy::PolicyScope;
        use tirith_core::policy_snapshot::ResolutionMode;
        let target = self
            .snapshot
            .operator_targets
            .iter()
            .find(|target| target.scope == "user");
        let (state, source, reason) = if self.snapshot.resolution_mode != ResolutionMode::Runtime {
            (
                "unknown",
                serde_json::Value::Null,
                "This diagnostic does not establish the current runtime authority.",
            )
        } else if self.snapshot.policy.path.as_deref() == Some("fail-closed") {
            ("unknown", serde_json::Value::Null,
                "The configured effective policy could not be validated; inspect its failure evidence.")
        } else if let Some(target) = target {
            if target.effective {
                ("effective", serde_json::Value::Null, target.reason.as_str())
            } else if self.snapshot.policy.scope == PolicyScope::Remote {
                // Actual remote replacement, not merely a configured server
                // or a failed fetch that fell back to the personal baseline.
                let source = self.snapshot.field_provenance.values().find_map(|field| {
                    std::iter::once(&field.effective_source)
                        .chain(field.contributions.iter().rev().map(|part| &part.source))
                        .find(|source| matches!(source.kind.as_str(), "remote" | "remote_cache"))
                });
                (
                    "overridden",
                    source
                        .map(|source| self.source(source))
                        .unwrap_or_else(|| serde_json::json!({"kind":"remote","path":null})),
                    target.reason.as_str(),
                )
            } else if let Some(org) = self
                .snapshot
                .operator_targets
                .iter()
                .find(|target| target.scope == "org" && target.effective)
            {
                // An omitted organization field can have a default source;
                // the selected organization authority still replaces personal
                // preferences for that field.
                (
                    "overridden",
                    serde_json::json!({"kind":"org","path":self.text(&org.path,160)}),
                    target.reason.as_str(),
                )
            } else {
                ("unknown", serde_json::Value::Null,
                    "The personal destination is ineffective, but its governing authority is unavailable.")
            }
        } else {
            (
                "unknown",
                serde_json::Value::Null,
                "The resolver did not establish a personal policy destination.",
            )
        };
        serde_json::json!({"state":state,"governing_source":source,"reason":self.text(reason,160)})
    }

    pub(crate) fn field(&self, field: &str) -> serde_json::Value {
        let rule_field = ["severity_overrides.", "action_overrides."]
            .iter()
            .find_map(|prefix| {
                field.strip_prefix(*prefix).and_then(|id| {
                    serde_json::from_value::<tirith_core::verdict::RuleId>(serde_json::json!(id))
                        .ok()
                        .map(|rule| (*prefix, rule))
                })
            });
        let canonical = PERSONAL_CONTROL_FIELDS.contains(&field)
            || rule_field.is_some()
            || field == "approval_rules";
        let mut effective = field
            .split('.')
            .try_fold(&self.policy, |value, key| value.get(key))
            .cloned()
            .unwrap_or_default();
        if !PERSONAL_CONTROL_FIELDS.contains(&field) && rule_field.is_none() {
            // Profile-owned compound values can include sensitive rule text.
            project_policy_cli_json(&mut effective);
            tirith_core::redact::redact_json_strings(&mut effective, self.compiled);
        }
        let effective_value_omitted =
            serde_json::to_vec(&effective).map_or(true, |bytes| bytes.len() > 16 * 1024);
        if effective_value_omitted {
            effective = serde_json::Value::Null;
        }
        let provenance = self.snapshot.field_provenance.get(field);
        let effective_source = provenance.map(|value|self.source(&value.effective_source))
            .unwrap_or_else(||serde_json::json!({"kind":if rule_field.is_some() && effective.is_null() {"not_set"} else {"unknown"},"path":null}));
        let mut contributions: Vec<_> = provenance.into_iter()
            .flat_map(|value|value.contributions.iter())
            .map(|value|serde_json::json!({"source":self.source(&value.source),
                "reason":self.text(&value.reason,160),"changed_effective_value":value.changed_effective_value}))
            .collect();
        let mut neutralized: Vec<_> = self
            .snapshot
            .neutralized_settings
            .iter()
            .filter(|value| {
                value.field == field
                    || field
                        .strip_prefix(value.field.as_str())
                        .is_some_and(|suffix| suffix.starts_with('.'))
            })
            .map(|value| {
                serde_json::json!({"field":self.text(&value.field,128),
                "source":self.source(&value.source),"reason":self.text(&value.reason,160)})
            })
            .collect();
        let mut contributions_omitted = contributions.len().saturating_sub(4);
        if contributions_omitted > 0 {
            contributions.drain(..contributions_omitted);
        }
        let mut neutralized_omitted = neutralized.len().saturating_sub(2);
        neutralized.truncate(2);
        let mut value = serde_json::json!({"field":if canonical {field.to_owned()} else {self.text(field,128)},
            "effective_value":effective,"effective_source":effective_source,
            "personal_authority":self.authority,"contributions":contributions,
            "neutralized_settings":neutralized,"contributions_omitted":contributions_omitted,
            "neutralized_settings_omitted":neutralized_omitted,
            "effective_after":{"availability":"unavailable","reason":"requires_apply_and_fresh_readback"}});
        if effective_value_omitted {
            value["effective_value_omitted"] = true.into();
        }
        // Keep the all-rule control inventory bounded independently of policy
        // size. Omitted history remains explicitly counted; newest evidence is
        // retained first. Compound profile values have a separate 16 KiB bound
        // so the full approval list cannot be duplicated in every policy read.
        if PERSONAL_CONTROL_FIELDS.contains(&field) || rule_field.is_some() {
            while serde_json::to_vec(&value).is_ok_and(|bytes| bytes.len() > 1024) {
                if let Some(items) = value["contributions"]
                    .as_array_mut()
                    .filter(|items| !items.is_empty())
                {
                    items.remove(0);
                    contributions_omitted += 1;
                    value["contributions_omitted"] = contributions_omitted.into();
                } else if let Some(items) = value["neutralized_settings"]
                    .as_array_mut()
                    .filter(|items| !items.is_empty())
                {
                    items.pop();
                    neutralized_omitted += 1;
                    value["neutralized_settings_omitted"] = neutralized_omitted.into();
                } else {
                    // Escaping can expand even bounded hostile source names.
                    // Preserve source kinds without an unbounded path copy.
                    value["effective_source"]["path"] = serde_json::Value::Null;
                    if !value["personal_authority"]["governing_source"].is_null() {
                        value["personal_authority"]["governing_source"]["path"] =
                            serde_json::Value::Null;
                    }
                    value["source_paths_omitted"] = true.into();
                    break;
                }
            }
        }
        value
    }

    fn all(&self) -> serde_json::Value {
        let mut fields = serde_json::Map::new();
        for field in PERSONAL_CONTROL_FIELDS {
            fields.insert((*field).into(), self.field(field));
        }
        // The generated explanation inventory is checked against RuleId at
        // build time. Unset known rules report no policy override, never an
        // invented default rule severity or provenance.
        for rule in tirith_core::rule_explanations::list_all() {
            let field = format!("severity_overrides.{}", rule.id);
            fields.insert(field.clone(), self.field(&field));
        }
        // Profile changes also own compound approval rules and selected action
        // overrides. Keep their apply/undo readback as complete as the preview.
        use tirith_core::protection_profiles::{definition, ProtectionProfile, PROFILE_VERSION};
        for profile in ProtectionProfile::ALL {
            if let Ok(definition) = definition(profile, PROFILE_VERSION) {
                for field in definition.settings.keys() {
                    fields
                        .entry(field.clone())
                        .or_insert_with(|| self.field(field));
                }
            }
        }
        fields.into()
    }
}

/// Project only owned human content. Opaque revisions, source kinds, status
/// codes, timestamps and protocol field names must survive broad DLP regexes.
fn project_snapshot_source(
    source: &mut serde_json::Value,
    compiled: &tirith_core::redact::CompiledCustomPatterns,
) {
    if source["kind"] == "environment" {
        return;
    }
    if let Some(path) = source["path"].as_str() {
        source["path"] = tirith_core::redact::redact_sanitize_redact_with_compiled(
            &project_policy_cli_text(path),
            compiled,
        )
        .into();
    }
}

fn print_effective_json(info: &EffectivePolicy) -> i32 {
    match effective_json(info) {
        Ok(output)
            if super::write_json_stdout(
                &output,
                "tirith policy effective: failed to write JSON output",
            ) =>
        {
            0
        }
        _ => {
            eprintln!("tirith policy effective: could not render policy");
            1
        }
    }
}

fn print_effective_human(info: &EffectivePolicy) -> i32 {
    use tirith_core::policy_snapshot::ResolutionMode;
    match info.resolution_mode {
        ResolutionMode::Runtime => {
            eprintln!("tirith policy effective: runtime resolution (configured remote policy and separate overlays evaluated)");
        }
        ResolutionMode::LocalOnly => {
            eprintln!("tirith policy effective: local-only diagnostic (remote policy and separate overlays excluded)");
            eprintln!("  Use `tirith policy effective --runtime` to resolve the policy used by enforcement.");
        }
        ResolutionMode::TeamPreview => {
            eprintln!("tirith policy effective: team document preview (local restrictions evaluated; activation and current server revision unverified)");
        }
    }
    let patterns =
        tirith_core::policy::captured_policy_dlp_patterns_or(&info.policy.dlp_custom_patterns);
    let source = info.source_path.as_deref().map(|path| {
        tirith_core::output::sanitize_human_field(&project_policy_cli_text(path), &patterns)
    });
    eprintln!(
        "  primary source: {}",
        source
            .as_deref()
            .unwrap_or("(no source path; defaults or failure policy)")
    );
    eprintln!("  primary scope: {}", scope_label(info.scope));
    eprintln!(
        "  fail mode: {:?}; interactive bypass permitted: {}; noninteractive bypass permitted: {}",
        info.policy.fail_mode,
        info.policy.allow_bypass_env,
        info.policy.allow_bypass_env_noninteractive
    );
    let compiled = tirith_core::redact::CompiledCustomPatterns::new(&patterns);
    let display = match effective_policy_display(&info.policy, &compiled) {
        Ok(display) => display,
        Err(_) => {
            eprintln!("tirith policy effective: could not render policy");
            return 1;
        }
    };
    match serde_yaml::to_string(&display) {
        Ok(yaml) => {
            eprintln!("  policy (redacted display; do not apply this output as configuration):");
            for line in yaml.lines() {
                eprintln!("    {line}");
            }
        }
        Err(_) => {
            eprintln!("tirith policy effective: could not render policy");
            return 1;
        }
    }
    let neutralized = &info.policy.neutralized_fields;
    if !neutralized.is_empty() {
        eprintln!(
            "  Neutralized repository fields (tightening-only): {}",
            neutralized.join(", ")
        );
    }
    eprintln!(
        "  snapshot: {}; {} captured inputs",
        info.snapshot.identity,
        info.snapshot.input_revisions.len()
    );
    if let Some(profile) = &info.snapshot.requested_profile {
        eprintln!(
            "  requested protection profile: {} v{}",
            profile.name.as_str(),
            profile.version
        );
        if !info.snapshot.custom_profile_overrides.is_empty() {
            eprintln!(
                "  effective custom or constrained profile fields: {}",
                info.snapshot.custom_profile_overrides.join(", ")
            );
        }
    }
    eprintln!(
        "  remote policy: {}; freshness: {}",
        info.snapshot.remote.availability, info.snapshot.remote.freshness
    );
    if let Some(age) = info.snapshot.remote.cache_age_seconds {
        eprintln!("  cached policy fetch age: {age}s");
    }
    if let Some(expiry) = &info.snapshot.next_trust_expiry {
        eprintln!("  next trust expiry: {expiry}");
    }
    eprintln!("  field sources and constraints:");
    for (field, provenance) in &info.snapshot.field_provenance {
        if provenance.effective_source.kind != "default" || provenance.contributions.len() > 1 {
            let field = tirith_core::output::sanitize_human_field(
                &project_policy_cli_text(field),
                &patterns,
            );
            let path = provenance.effective_source.path.as_deref().map(|path| {
                tirith_core::output::sanitize_human_field(&project_policy_cli_text(path), &patterns)
            });
            eprintln!(
                "    {field}: {}{}",
                provenance.effective_source.kind,
                path.map(|path| format!(" ({path})")).unwrap_or_default()
            );
            for contribution in &provenance.contributions {
                if contribution.source.kind != provenance.effective_source.kind
                    || !contribution.changed_effective_value
                {
                    eprintln!(
                        "      {}: {}",
                        contribution.source.kind, contribution.reason
                    );
                }
            }
        }
    }
    for target in &info.snapshot.operator_targets {
        let path = tirith_core::output::sanitize_human_field(
            &project_policy_cli_text(&target.path),
            &patterns,
        );
        eprintln!(
            "  {} target: {path} ({}, effective: {})",
            target.scope, target.allowed_operation, target.effective
        );
    }
    0
}

#[derive(serde::Serialize)]
struct PolicyTrace {
    policy_path: Option<String>,
    allowlist_checked: Vec<AllowBlockMatch>,
    blocklist_checked: Vec<AllowBlockMatch>,
}

#[derive(serde::Serialize)]
struct AllowBlockMatch {
    pattern: String,
    matched: bool,
}

fn build_policy_trace(input: &str, policy: &Policy) -> PolicyTrace {
    let input_lower = input.to_lowercase();
    let allowlist_checked: Vec<AllowBlockMatch> = policy
        .allowlist
        .iter()
        .map(|pattern| AllowBlockMatch {
            pattern: pattern.clone(),
            matched: tirith_core::policy::allowlist_pattern_matches(pattern, input),
        })
        .collect();

    let blocklist_checked: Vec<AllowBlockMatch> = policy
        .blocklist
        .iter()
        .map(|pattern| AllowBlockMatch {
            pattern: pattern.clone(),
            matched: input_lower.contains(&pattern.to_lowercase()),
        })
        .collect();

    PolicyTrace {
        policy_path: policy.path.clone(),
        allowlist_checked,
        blocklist_checked,
    }
}

fn print_test_command_json(
    command: &str,
    verdict: &tirith_core::verdict::Verdict,
    policy: &Policy,
    trace: &PolicyTrace,
    explanation: &tirith_core::evaluation::DecisionExplanation,
) {
    #[derive(serde::Serialize)]
    struct Output<'a> {
        command: &'a str,
        action: &'a tirith_core::verdict::Action,
        finding_count: usize,
        findings: &'a [tirith_core::verdict::Finding],
        policy_trace: &'a PolicyTrace,
    }

    let output = Output {
        command,
        action: &verdict.action,
        finding_count: verdict.findings.len(),
        findings: &verdict.findings,
        policy_trace: trace,
    };

    let mut output = match serde_json::to_value(&output) {
        Ok(output) => output,
        Err(error) => {
            let error = bounded_human_value(&error.to_string(), 512);
            eprintln!("tirith policy test: failed to construct JSON output: {error}");
            return;
        }
    };
    let compiled = tirith_core::redact::CompiledCustomPatterns::new(&policy.dlp_custom_patterns);
    let presentation = super::prepare_verdict_presentation(verdict, &compiled);
    project_policy_cli_json(&mut output);
    tirith_core::redact::redact_json_strings(&mut output, &compiled);
    output["action"] = serde_json::to_value(verdict.action).unwrap();
    output["findings"] = serde_json::to_value(&presentation.verdict.findings).unwrap();
    output["explanation"] = serde_json::to_value(explanation).unwrap();

    if let Err(error) = serde_json::to_writer_pretty(std::io::stdout().lock(), &output) {
        let error = bounded_human_value(&error.to_string(), 512);
        eprintln!("tirith policy test: failed to write JSON output: {error}");
    }
    println!();
}

fn print_test_file_json(file_path: &str, result: &scan::FileScanResult, _policy: &Policy) {
    #[derive(serde::Serialize)]
    struct Output<'a> {
        file: &'a str,
        finding_count: usize,
        findings: &'a [tirith_core::verdict::Finding],
    }

    let output = Output {
        file: file_path,
        finding_count: result.findings.len(),
        findings: &result.findings,
    };

    let mut output = match serde_json::to_value(&output) {
        Ok(output) => output,
        Err(error) => {
            let error = bounded_human_value(&error.to_string(), 512);
            eprintln!("tirith policy test: failed to construct JSON output: {error}");
            return;
        }
    };
    project_policy_cli_json(&mut output);

    if let Err(error) = serde_json::to_writer_pretty(std::io::stdout().lock(), &output) {
        let error = bounded_human_value(&error.to_string(), 512);
        eprintln!("tirith policy test: failed to write JSON output: {error}");
    }
    println!();
}

fn print_test_command_human(
    command: &str,
    verdict: &tirith_core::verdict::Verdict,
    _policy: &Policy,
    trace: &PolicyTrace,
) {
    let command = bounded_human_value(command, 2 * 1024);
    let policy_path = trace
        .policy_path
        .as_deref()
        .map(|path| bounded_human_value(path, 512))
        .unwrap_or_else(|| "(default — no policy file)".to_string());
    eprintln!("tirith policy test: command = {:?}", command);
    eprintln!("  policy: {policy_path}");
    eprintln!("  action: {:?}", verdict.action);
    eprintln!("  findings: {}", verdict.findings.len());

    for finding in &verdict.findings {
        let sev = tirith_core::style::severity_label(
            &finding.severity,
            tirith_core::style::Stream::Stderr,
        );
        let title = bounded_human_value(&finding.title, 2 * 1024);
        eprintln!("    {} {} — {}", sev, finding.rule_id, title);
    }

    if !trace.allowlist_checked.is_empty() || !trace.blocklist_checked.is_empty() {
        eprintln!();
        eprintln!("  policy trace:");
        for entry in &trace.allowlist_checked {
            let mark = if entry.matched { "MATCH" } else { "no match" };
            let pattern = bounded_human_value(&entry.pattern, 2 * 1024);
            eprintln!("    allowlist: {pattern:?} -> {mark}");
        }
        for entry in &trace.blocklist_checked {
            let mark = if entry.matched { "MATCH" } else { "no match" };
            let pattern = bounded_human_value(&entry.pattern, 2 * 1024);
            eprintln!("    blocklist: {pattern:?} -> {mark}");
        }
    }
}

fn print_test_file_human(file_path: &str, result: &scan::FileScanResult, _policy: &Policy) {
    // The tested file path is the untrusted scan subject; a crafted name could
    // carry escapes/newlines into this label.
    let file_path = bounded_human_value(file_path, 512);
    if result.findings.is_empty() {
        eprintln!("tirith policy test: {file_path} — no findings");
        return;
    }

    eprintln!(
        "tirith policy test: {file_path} — {} finding(s)",
        result.findings.len()
    );

    for finding in &result.findings {
        let sev = tirith_core::style::severity_label(
            &finding.severity,
            tirith_core::style::Stream::Stderr,
        );
        let title = bounded_human_value(&finding.title, 2 * 1024);
        let description = bounded_human_value(&finding.description, 4 * 1024);
        eprintln!("  {} {} — {}", sev, finding.rule_id, title);
        eprintln!("    {description}");
    }
}

fn resolve_policy_path(explicit: Option<&str>) -> Option<PathBuf> {
    if let Some(p) = explicit {
        let path = PathBuf::from(p);
        if path.exists() {
            return Some(path);
        }
        let path = bounded_human_value(p, 512);
        eprintln!("tirith policy validate: specified path does not exist: {path}");
        return None;
    }

    // Existence-based local discovery (same resolver engine/`doctor` use).
    // `Policy::discover` would drop the path on a parse error, so `validate` could
    // not locate a corrupt policy to report on, and could resolve a `remote:` URL.
    tirith_core::policy::discover_local_policy_path(None)
}

#[cfg(test)]
mod tests {
    use super::*;
    use tirith_core::policy_validate::{self, IssueLevel};

    fn control_snapshot(
        state: &tirith_test_support::GlobalStateGuard,
    ) -> tirith_core::policy_snapshot::EffectivePolicySnapshot {
        tirith_core::policy_snapshot::EffectivePolicySnapshot::resolve(
            state.roots().cwd.to_str(),
            tirith_core::policy_snapshot::ResolutionMode::Runtime,
        )
    }

    #[test]
    fn personal_control_org_omitted_field_is_overridden_even_with_default_source() {
        let state = tirith_test_support::GlobalStateGuard::new().unwrap();
        let org = state.roots().policy.join(".tirith");
        std::fs::create_dir_all(&org).unwrap();
        std::fs::write(org.join("policy.yaml"), "paranoia: 2\n").unwrap();
        let snapshot = control_snapshot(&state);
        let compiled = tirith_core::redact::CompiledCustomPatterns::new_silent(&[]);
        let value = PersonalControlDisplay::new(&snapshot, &compiled).field("strict_warn");
        assert_eq!(value["effective_source"]["kind"], "default");
        assert_eq!(value["personal_authority"]["state"], "overridden");
        assert_eq!(
            value["personal_authority"]["governing_source"]["kind"],
            "org"
        );
        assert_eq!(value["effective_after"]["availability"], "unavailable");
        assert!(value["personal_authority"]["governing_source"]["path"]
            .as_str()
            .unwrap()
            .ends_with("policy.yaml"));
    }

    #[test]
    fn personal_control_repository_evidence_does_not_lock_personal_authority() {
        let mut state = tirith_test_support::GlobalStateGuard::new().unwrap();
        state.remove_env("TIRITH_POLICY_ROOT");
        let config = tirith_core::policy::config_dir().unwrap();
        std::fs::create_dir_all(&config).unwrap();
        std::fs::write(
            config.join("policy.yaml"),
            "paranoia: 2\nstrict_warn: true\n",
        )
        .unwrap();
        let cwd = &state.roots().cwd;
        std::fs::create_dir_all(cwd.join(".git")).unwrap();
        std::fs::create_dir_all(cwd.join(".tirith")).unwrap();
        std::fs::write(
            cwd.join(".tirith/policy.yaml"),
            "paranoia: 4\nstrict_warn: true\nallow_bypass_env_noninteractive: true\n",
        )
        .unwrap();
        let snapshot = tirith_core::policy_snapshot::EffectivePolicySnapshot::resolve(
            cwd.to_str(),
            tirith_core::policy_snapshot::ResolutionMode::Runtime,
        );
        let compiled = tirith_core::redact::CompiledCustomPatterns::new_silent(&[]);
        let controls = PersonalControlDisplay::new(&snapshot, &compiled);
        let paranoia = controls.field("paranoia");
        assert_eq!(paranoia["effective_value"], 4);
        assert_eq!(paranoia["effective_source"]["kind"], "repo");
        assert_eq!(paranoia["personal_authority"]["state"], "effective");
        let warning = controls.field("strict_warn");
        assert_eq!(warning["effective_source"]["kind"], "user");
        assert_eq!(warning["personal_authority"]["state"], "effective");
        assert!(warning["contributions"]
            .as_array()
            .unwrap()
            .iter()
            .any(
                |item| item["source"]["kind"] == "repo" && item["changed_effective_value"] == false
            ));
        let unrelated = controls.field("env_guard_enabled");
        assert_eq!(unrelated["personal_authority"]["state"], "effective");
        assert!(!unrelated["contributions"]
            .as_array()
            .unwrap()
            .iter()
            .any(|item| item["source"]["kind"] == "repo"));
        let bypass = controls.field("allow_bypass_env_noninteractive");
        assert_eq!(bypass["personal_authority"]["state"], "effective");
        assert!(bypass["neutralized_settings"]
            .as_array()
            .unwrap()
            .iter()
            .any(|item| item["source"]["kind"] == "repo"));
    }

    #[test]
    fn personal_control_incident_constraints_are_field_specific_and_not_authority() {
        let mut state = tirith_test_support::GlobalStateGuard::new().unwrap();
        state.remove_env("TIRITH_POLICY_ROOT");
        tirith_core::incident::invalidate_cache();
        tirith_core::incident::start("personal control fixture").unwrap();
        let snapshot = control_snapshot(&state);
        tirith_core::incident::stop().unwrap();
        let compiled = tirith_core::redact::CompiledCustomPatterns::new_silent(&[]);
        let controls = PersonalControlDisplay::new(&snapshot, &compiled);
        let bypass = controls.field("allow_bypass_env");
        assert_eq!(bypass["effective_value"], false);
        assert_eq!(bypass["personal_authority"]["state"], "effective");
        assert!(bypass["contributions"]
            .as_array()
            .unwrap()
            .iter()
            .any(|item| item["source"]["kind"] == "incident"));
        let unrelated = controls.field("env_guard_enabled");
        assert!(!unrelated["contributions"]
            .as_array()
            .unwrap()
            .iter()
            .any(|item| item["source"]["kind"] == "incident"));
    }

    #[test]
    fn personal_control_remote_local_fallback_is_not_a_managed_lock() {
        let mut state = tirith_test_support::GlobalStateGuard::new().unwrap();
        state.remove_env("TIRITH_POLICY_ROOT");
        let config = tirith_core::policy::config_dir().unwrap();
        std::fs::create_dir_all(&config).unwrap();
        std::fs::write(
            config.join("policy.yaml"),
            "policy_fetch_fail_mode: open\nparanoia: 2\n",
        )
        .unwrap();
        // Transport validation refuses this URL without opening a connection.
        state.set_env("TIRITH_SERVER_URL", "http://127.0.0.1:1");
        state.set_env("TIRITH_API_KEY", "fixture-key");
        let snapshot = control_snapshot(&state);
        assert_eq!(snapshot.remote.fallback.as_deref(), Some("local"));
        let compiled = tirith_core::redact::CompiledCustomPatterns::new_silent(&[]);
        let value = PersonalControlDisplay::new(&snapshot, &compiled).field("paranoia");
        assert_eq!(value["effective_value"], 2);
        assert_eq!(value["personal_authority"]["state"], "effective");
        assert!(value["personal_authority"]["governing_source"].is_null());
    }

    #[test]
    fn personal_control_source_redacts_custom_values_after_row_flattening() {
        let state = tirith_test_support::GlobalStateGuard::new().unwrap();
        let mut snapshot = control_snapshot(&state);
        let compiled =
            tirith_core::redact::CompiledCustomPatterns::new_silent(&["project-private".into()]);
        for separator in ["\n", "\r\n", "\x1b[0m\n"] {
            snapshot
                .field_provenance
                .get_mut("strict_warn")
                .unwrap()
                .effective_source
                .path = Some(format!("/workspace/project-{separator}private/policy.yaml"));
            let control = PersonalControlDisplay::new(&snapshot, &compiled).field("strict_warn");
            let path = control["effective_source"]["path"].as_str().unwrap();
            assert!(!path.contains("project-private"));
            assert!(!path.chars().any(char::is_control));
            assert!(path.ends_with("/policy.yaml"));
            assert!(path.contains("REDACTED"));
        }
    }

    #[test]
    fn personal_control_rule_inventory_and_dlp_preserve_typed_identity_with_bounded_output() {
        let state = tirith_test_support::GlobalStateGuard::new().unwrap();
        let org = state.roots().policy.join(".tirith");
        std::fs::create_dir_all(&org).unwrap();
        std::fs::write(
            org.join("policy.yaml"),
            "severity_overrides:\n  non_standard_port: HIGH\n",
        )
        .unwrap();
        let snapshot = control_snapshot(&state);
        let compiled = tirith_core::redact::CompiledCustomPatterns::new_silent(&[".+".into()]);
        let value = effective_snapshot_display(&snapshot, &compiled).unwrap();
        let controls = &value["personal_controls"];
        let selected = &controls["severity_overrides.non_standard_port"];
        assert_eq!(selected["field"], "severity_overrides.non_standard_port");
        assert_eq!(selected["effective_value"], "HIGH");
        assert_eq!(selected["effective_source"]["kind"], "org");
        assert_eq!(selected["personal_authority"]["state"], "overridden");
        assert!(!value.to_string().contains(&org.display().to_string()));
        assert_eq!(controls["fail_mode"]["effective_value"], "open");
        for rule in tirith_core::rule_explanations::list_all() {
            let key = format!("severity_overrides.{}", rule.id);
            let control = &controls[&key];
            assert_eq!(control["field"], key);
            assert!(serde_json::to_vec(control).unwrap().len() <= 1024);
        }
        use tirith_core::protection_profiles::{definition, ProtectionProfile, PROFILE_VERSION};
        let display = PersonalControlDisplay::new(&snapshot, &compiled);
        for profile in ProtectionProfile::ALL {
            for field in definition(profile, PROFILE_VERSION)
                .unwrap()
                .settings
                .keys()
            {
                assert_eq!(controls[field]["field"], *field);
                assert_eq!(controls[field], display.field(field));
            }
        }
        let unset = &controls["severity_overrides.curl_pipe_shell"];
        assert!(unset["effective_value"].is_null());
        assert_eq!(unset["effective_source"]["kind"], "not_set");
        assert!(unset["contributions"].as_array().unwrap().is_empty());
        assert!(serde_json::to_vec(&value).unwrap().len() < 512 * 1024);
        let unredacted = tirith_core::redact::CompiledCustomPatterns::new_silent(&[]);
        assert!(
            serde_json::to_vec(&effective_snapshot_display(&snapshot, &unredacted).unwrap())
                .unwrap()
                .len()
                < 512 * 1024
        );
    }

    #[test]
    fn personal_control_large_approval_list_is_not_duplicated_into_policy_response() {
        let state = tirith_test_support::GlobalStateGuard::new().unwrap();
        let mut snapshot = control_snapshot(&state);
        snapshot.policy.approval_rules = vec![
            tirith_core::policy::ApprovalRule {
                rule_ids: vec!["credential_in_command".into()],
                timeout_secs: 30,
                fallback: "block".into(),
            };
            3600
        ];
        let compiled = tirith_core::redact::CompiledCustomPatterns::new_silent(&[]);
        let value = effective_snapshot_display(&snapshot, &compiled).unwrap();
        let policy_bytes = serde_json::to_vec(&value["policy"]).unwrap().len();
        assert!(policy_bytes > 256 * 1024 && policy_bytes < 360 * 1024);
        assert_eq!(
            value["policy"]["approval_rules"].as_array().unwrap().len(),
            3600
        );
        let control = &value["personal_controls"]["approval_rules"];
        assert_eq!(control["effective_value_omitted"], true);
        assert!(control["effective_value"].is_null());
        assert_eq!(control["field"], "approval_rules");
        assert!(serde_json::to_vec(control).unwrap().len() < 4096);
        assert!(serde_json::to_vec(&value).unwrap().len() < 512 * 1024);
        snapshot.policy.approval_rules.truncate(1);
        let small = PersonalControlDisplay::new(&snapshot, &compiled).field("approval_rules");
        assert!(small.get("effective_value_omitted").is_none());
        assert_eq!(small["effective_value"].as_array().unwrap().len(), 1);
    }

    #[test]
    fn effective_projection_uses_captured_snapshot_and_explicit_privacy_union() {
        let state = tirith_test_support::GlobalStateGuard::new().unwrap();
        let org = state.roots().policy.join(".tirith");
        std::fs::create_dir_all(&org).unwrap();
        let path = org.join("policy.yaml");
        std::fs::write(&path, "paranoia: 2\nallowlist: [private.example]\n").unwrap();
        let snapshot = tirith_core::policy_snapshot::EffectivePolicySnapshot::resolve(
            None,
            tirith_core::policy_snapshot::ResolutionMode::Runtime,
        );
        std::fs::write(&path, "paranoia: 4\n").unwrap();
        let patterns = tirith_core::redact::CompiledCustomPatterns::new(&[".+".into()]);
        let value = effective_snapshot_display(&snapshot, &patterns).unwrap();
        assert_eq!(value["policy"]["paranoia"], 2);
        assert_eq!(value["resolution"]["snapshot_identity"], snapshot.identity);
        assert_eq!(value["resolution"]["mode"], "runtime");
        assert_eq!(value["scope"], "org");
        assert!(!value.to_string().contains("private.example"));
        assert!(!value.to_string().contains(&path.display().to_string()));
        assert!(snapshot.revalidate_inputs().is_err());
    }

    #[test]
    fn human_validation_issue_never_echoes_policy_values_or_controls() {
        let issue = policy_validate::PolicyIssue {
            level: IssueLevel::Error,
            message: "custom_rules.secret: invalid regex 'TOKEN-42\x1b]52;c;YQ==\x07\nFORGED'"
                .to_string(),
            field: Some("custom_rules.TOKEN-42\u{202e}\nFORGED.pattern".to_string()),
        };
        let rendered = human_validation_issue(&issue, 7);
        assert!(
            rendered.contains("invalid regular expression"),
            "{rendered:?}"
        );
        assert!(rendered.contains("issue #7"), "{rendered:?}");
        assert!(!rendered.contains("TOKEN-42"), "{rendered:?}");
        assert!(!rendered.contains('\x1b'), "{rendered:?}");
        assert!(!rendered.contains('\n'), "{rendered:?}");
        assert!(!rendered.contains('\u{202e}'), "{rendered:?}");
    }

    fn plain_validation(yaml: &str) -> Vec<String> {
        policy_validate::validate(yaml)
            .iter()
            .map(|issue| human_validation_issue(&with_yaml_position(issue, yaml), 1))
            .collect()
    }

    /// The dashboard sends people with an unreadable policy to this output.
    #[test]
    fn human_validation_names_the_place_and_the_reason_of_a_mistake() {
        for (yaml, expected) in [
            (
                "package_policy:\n  internal_package_names: [\"\"]\n",
                "package_policy.internal_package_names[0]: policy migration error: must be ",
            ),
            (
                "fail_mode: open\nallowlist: [a,\n",
                "YAML parse error: did not find expected node content at line 3 column 1",
            ),
            (
                "fail_mode: open\nparanoia: high\n",
                "YAML parse error: invalid type: string …, expected u8 at line 2 column 11",
            ),
            (
                "fail_mode: opne\n",
                "YAML parse error: unknown variant `opne`, expected `open` or `closed` at line 1 column 12",
            ),
            (
                "paranoia: 2\nparanoia: 3\n",
                "YAML parse error: duplicate entry with key `paranoia` (issue",
            ),
            (
                "paranoia: 9\n",
                "paranoia: invalid policy value: paranoia must be 1-4, got 9",
            ),
            (
                "severity_overrides:\n  curl_pipe_shel: HIGH\n",
                "severity_overrides.curl_pipe_shel: invalid policy value: unknown rule ID 'curl_pipe_shel'",
            ),
            (
                "custom_rules:\n  - {id: my-rule, title: x, pattern: \"(foo\", context: [exec]}\n",
                "custom_rules.my-rule.pattern: invalid regular expression: unclosed group",
            ),
            (
                "network_deny: [\"exa mple.org/99\"]\n",
                "network_deny[0]: invalid policy value: … is not a valid hostname or CIDR",
            ),
            ("paranioa: 2\n", "paranioa: unknown policy field"),
            (
                "allowlist: [\"registry.example.com/*\"]\n",
                "allowlist: allowlist or blocklist entry never matches: its '*' is not a wildcard there",
            ),
        ] {
            let shown = plain_validation(yaml);
            assert_eq!(shown.len(), 1, "{yaml}: {shown:?}");
            assert!(shown[0].starts_with(expected), "{yaml}: {}", shown[0]);
            assert!(
                shown[0].ends_with(" (issue #1; details available with --json)"),
                "{}",
                shown[0]
            );
        }
    }

    #[test]
    fn human_validation_hides_every_value_that_is_not_a_plain_name() {
        for yaml in [
            "paranoia: \"FORGED \\\"x\\\" \\e[31m\\nFORGED\"\n",
            "fail_mode: \"FOR`GED FORGED\"\n",
            "severity_overrides: {\"FORGED: \\u202eFORGED\": HIGH}\n",
            "\"FORGED\\nFORGED\": 1\n",
            "network_deny: [\"FORGED's FORGED\"]\n",
            "custom_rules:\n  - {id: \"FORGED: x.FORGED y\", title: x, pattern: \"(FORGED error: FORGED\", context: [exec, \"FORGED FORGED\"]}\n",
        ] {
            let shown = plain_validation(yaml);
            assert!(!shown.is_empty(), "{yaml}");
            for line in shown {
                assert!(!line.contains("FOR"), "{yaml}: {line}");
                assert!(!line.contains(char::is_control), "{yaml}: {line:?}");
            }
        }
    }

    #[test]
    fn validation_presenters_project_paths_and_nested_json_before_rendering() {
        let canary = format!("ghp_canary_{}", "A".repeat(30));
        let private_scalar = format!("{}1", "0".repeat(63));
        let local_path = format!("/Users/alice/{canary}/policy.yaml");
        let projected = bounded_human_value(
            &format!("{local_path} command-private-key={private_scalar}"),
            512,
        );
        assert!(!projected.contains(&canary), "{projected:?}");
        assert!(!projected.contains(&private_scalar), "{projected:?}");
        assert!(!projected.contains("/Users/alice"), "{projected:?}");

        let mut json = serde_json::json!({
            "path": local_path,
            "command": private_scalar.clone(),
            "nested": [{"error": format!("cannot read {canary}")}],
            "valid": false,
            "error_count": 1,
        });
        project_policy_cli_json(&mut json);
        let rendered = serde_json::to_string(&json).unwrap();
        assert!(!rendered.contains(&canary), "{rendered}");
        assert!(!rendered.contains(&private_scalar), "{rendered}");
        assert!(!rendered.contains("/Users/alice"), "{rendered}");
        assert_eq!(json["valid"], serde_json::Value::Bool(false));
        assert_eq!(json["error_count"], serde_json::json!(1));

        assert_eq!(bounded_human_value("policy.yaml", 512), "policy.yaml");
    }

    /// Every curated template must validate cleanly — no errors AND no warnings
    /// (warnings include the unknown-field typo guard, so this proves every key
    /// is a real schema key).
    fn assert_template_valid(name: &str, body: &str) {
        let issues = policy_validate::validate(body);
        let errors: Vec<_> = issues
            .iter()
            .filter(|i| i.level == IssueLevel::Error)
            .collect();
        let warnings: Vec<_> = issues
            .iter()
            .filter(|i| i.level == IssueLevel::Warning)
            .collect();
        assert!(
            errors.is_empty(),
            "{name} template must have no validation errors: {errors:?}"
        );
        assert!(
            warnings.is_empty(),
            "{name} template must have no validation warnings \
             (unknown/typo keys are warnings): {warnings:?}"
        );
    }

    #[test]
    fn individual_template_validates() {
        assert_template_valid("individual", TEMPLATE_INDIVIDUAL);
    }

    // R20: the help/error list is derived from `PolicyTemplate::ALL`, so assert
    // the CSV contains every canonical name and each round-trips through `parse`.
    #[test]
    fn template_names_csv_covers_every_variant() {
        let csv = PolicyTemplate::names_csv();
        for t in PolicyTemplate::ALL {
            let name = t.canonical_name();
            assert!(
                csv.split(", ").any(|n| n == name),
                "names_csv ({csv:?}) must list the canonical name {name:?} for {t:?}"
            );
        }
        // Every comma-separated entry is a real, parseable canonical name.
        for entry in csv.split(", ") {
            assert!(
                PolicyTemplate::parse(entry).is_some(),
                "names_csv entry {entry:?} must parse back to a PolicyTemplate variant"
            );
        }
        // The count matches: no duplicates, no extras.
        assert_eq!(
            csv.split(", ").count(),
            PolicyTemplate::ALL.len(),
            "names_csv must have exactly one entry per variant"
        );
    }

    #[test]
    fn ci_strict_template_validates() {
        assert_template_valid("ci-strict", TEMPLATE_CI_STRICT);
    }

    #[test]
    fn ai_agent_heavy_template_validates() {
        assert_template_valid("ai-agent-heavy", TEMPLATE_AI_AGENT_HEAVY);
    }

    #[test]
    fn oss_maintainer_template_validates() {
        assert_template_valid("oss-maintainer", TEMPLATE_OSS_MAINTAINER);
    }

    #[test]
    fn startup_template_validates() {
        assert_template_valid("startup", TEMPLATE_STARTUP);
    }

    #[test]
    fn enterprise_template_validates() {
        assert_template_valid("enterprise", TEMPLATE_ENTERPRISE);
    }

    #[test]
    fn mcp_strict_template_validates() {
        assert_template_valid("mcp-strict", TEMPLATE_MCP_STRICT);
    }

    #[test]
    fn builtin_full_and_minimal_templates_validate() {
        // Guards the unchanged default + minimal templates alongside the new ones.
        assert_template_valid("full", FULL_TEMPLATE);
        assert_template_valid("minimal", MINIMAL_TEMPLATE);
    }

    /// Every template names the working documentation page and says what a
    /// project file cannot do.
    #[test]
    fn templates_say_that_a_project_policy_only_tightens() {
        for body in PolicyTemplate::ALL
            .iter()
            .map(|template| template.body())
            .chain([FULL_TEMPLATE, MINIMAL_TEMPLATE])
        {
            assert!(
                body.contains("# Documentation: https://tirith.sh/docs/policy/\n"),
                "{body}"
            );
            assert!(!body.contains("tirith.dev"), "{body}");
            assert!(body.contains("can only make checks stricter"), "{body}");
        }
        for body in PolicyTemplate::ALL
            .iter()
            .map(|template| template.body())
            .chain([FULL_TEMPLATE])
        {
            assert!(body.contains("have no effect in a project file"), "{body}");
            // Trust is given to an exact identity; a plain name matches nothing.
            assert!(!body.contains("MCP server names"), "{body}");
            assert!(body.contains("#   - \"mcp:v1:<sha256>\""), "{body}");
        }
    }

    /// The commented switches are real keys: with the `#` removed, each template
    /// is still valid and every switch is on.
    #[test]
    fn optional_switches_of_every_template_work_when_uncommented() {
        const SWITCHES: [&str; 6] = [
            "block_skill_installs",
            "audit_flush_to_disk",
            "iac_require_plan_before_apply",
            "env_guard_enabled",
            "exec_guard_enabled",
            "hooks_guard_enabled",
        ];
        for body in PolicyTemplate::ALL
            .iter()
            .map(|template| template.body())
            .chain([FULL_TEMPLATE])
        {
            let off: tirith_core::policy::Policy = serde_yaml::from_str(body).unwrap();
            let mut edited = body.to_string();
            for switch in SWITCHES {
                let commented = format!("\n# {switch}: true ");
                assert_eq!(edited.matches(&commented).count(), 1, "{switch}: {body}");
                edited = edited.replace(&commented, &format!("\n{switch}: true "));
            }
            assert_template_valid("with switches", &edited);
            let on: tirith_core::policy::Policy = serde_yaml::from_str(&edited).unwrap();
            let switches = |policy: &tirith_core::policy::Policy| {
                [
                    policy.block_skill_installs,
                    policy.audit_flush_to_disk,
                    policy.iac_require_plan_before_apply,
                    policy.env_guard_enabled,
                    policy.exec_guard_enabled,
                    policy.hooks_guard_enabled,
                ]
            };
            assert_eq!(switches(&off), [false; 6], "{body}");
            assert_eq!(switches(&on), [true; 6], "{body}");
        }
    }

    #[test]
    fn template_parse_accepts_canonical_and_underscore_names() {
        assert_eq!(
            PolicyTemplate::parse("individual"),
            Some(PolicyTemplate::Individual)
        );
        assert_eq!(
            PolicyTemplate::parse("ci-strict"),
            Some(PolicyTemplate::CiStrict)
        );
        assert_eq!(
            PolicyTemplate::parse("CI-STRICT"),
            Some(PolicyTemplate::CiStrict)
        );
        assert_eq!(
            PolicyTemplate::parse("ai-agent-heavy"),
            Some(PolicyTemplate::AiAgentHeavy)
        );
        assert_eq!(
            PolicyTemplate::parse(" ai_agent_heavy "),
            Some(PolicyTemplate::AiAgentHeavy)
        );
        // M13 ch2 — the four new templates.
        assert_eq!(
            PolicyTemplate::parse("oss-maintainer"),
            Some(PolicyTemplate::OssMaintainer)
        );
        assert_eq!(
            PolicyTemplate::parse("oss_maintainer"),
            Some(PolicyTemplate::OssMaintainer)
        );
        assert_eq!(
            PolicyTemplate::parse("startup"),
            Some(PolicyTemplate::Startup)
        );
        assert_eq!(
            PolicyTemplate::parse("Enterprise"),
            Some(PolicyTemplate::Enterprise)
        );
        assert_eq!(
            PolicyTemplate::parse("mcp-strict"),
            Some(PolicyTemplate::McpStrict)
        );
        assert_eq!(
            PolicyTemplate::parse("mcp_strict"),
            Some(PolicyTemplate::McpStrict)
        );
    }

    #[test]
    fn template_parse_personal_is_alias_for_individual() {
        // `personal` is the spec word; `individual` is the shipping name. The
        // alias resolves to the same variant — and therefore the same body.
        assert_eq!(
            PolicyTemplate::parse("personal"),
            Some(PolicyTemplate::Individual)
        );
        assert_eq!(
            PolicyTemplate::parse(" PERSONAL "),
            Some(PolicyTemplate::Individual)
        );
        // The alias' canonical name is the shipping name, so `tirith onboard`
        // never emits `personal`.
        assert_eq!(
            PolicyTemplate::parse("personal").unwrap().canonical_name(),
            "individual"
        );
        // Byte-for-byte: the alias writes exactly the individual body.
        assert_eq!(
            PolicyTemplate::parse("personal").unwrap().body(),
            TEMPLATE_INDIVIDUAL
        );
        assert_eq!(
            PolicyTemplate::Individual.body(),
            PolicyTemplate::parse("personal").unwrap().body()
        );
    }

    #[test]
    fn template_parse_rejects_unknown_and_deferred_names() {
        assert_eq!(PolicyTemplate::parse("fintech"), None);
        assert_eq!(PolicyTemplate::parse("windows-enterprise"), None);
        assert_eq!(PolicyTemplate::parse(""), None);
        assert_eq!(PolicyTemplate::parse("default"), None);
    }

    /// Every template body must deserialize through the same
    /// `serde_yaml::from_str::<Policy>` path `Policy::load` uses (not just the
    /// validator).
    #[test]
    fn all_templates_deserialize_into_policy() {
        // Iterate `PolicyTemplate::ALL` (R20) so a new template is auto-covered.
        for t in PolicyTemplate::ALL {
            let body = t.body();
            let parsed: Result<tirith_core::policy::Policy, _> = serde_yaml::from_str(body);
            assert!(
                parsed.is_ok(),
                "{} template must deserialize into Policy: {:?}",
                t.canonical_name(),
                parsed.err()
            );
        }
    }

    #[test]
    fn oss_maintainer_template_is_moderate_fail_open() {
        // Contract of oss-maintainer: moderate (paranoia 2), still fail-open,
        // and a human may bypass interactively.
        let p: tirith_core::policy::Policy = serde_yaml::from_str(TEMPLATE_OSS_MAINTAINER).unwrap();
        assert_eq!(p.fail_mode, tirith_core::policy::FailMode::Open);
        assert_eq!(p.paranoia, 2);
        assert!(p.allow_bypass_env);
        assert!(!p.allow_bypass_env_noninteractive);
    }

    #[test]
    fn startup_template_is_balanced_strict_warn() {
        // Contract of startup: a notch stricter than individual — paranoia 2,
        // strict-warn on, fail-open, no non-interactive bypass.
        let p: tirith_core::policy::Policy = serde_yaml::from_str(TEMPLATE_STARTUP).unwrap();
        assert_eq!(p.fail_mode, tirith_core::policy::FailMode::Open);
        assert_eq!(p.paranoia, 2);
        assert!(p.strict_warn);
        assert!(!p.allow_bypass_env_noninteractive);
    }

    #[test]
    fn enterprise_template_is_strict_with_active_package_policy() {
        // Contract of enterprise: fail-closed, no bypass at all, AND an
        // ACTIVE (uncommented) package_policy block with strict defaults.
        // This is the M13 ch2 acceptance pin (M6_TO_M14_PLAN.md).
        let p: tirith_core::policy::Policy = serde_yaml::from_str(TEMPLATE_ENTERPRISE).unwrap();
        assert_eq!(p.fail_mode, tirith_core::policy::FailMode::Closed);
        assert!(!p.allow_bypass_env);
        assert!(!p.allow_bypass_env_noninteractive);
        // The active package_policy block — not defaults, real strict values.
        assert!(
            p.package_policy.block_not_found,
            "enterprise must ship block_not_found: true"
        );
        assert_eq!(
            p.package_policy.block_osv_min_cvss,
            Some(7.0),
            "enterprise must ship block_osv_min_cvss: 7.0"
        );
        assert_eq!(p.package_policy.block_newer_than_days, Some(7));
        assert_eq!(p.package_policy.block_typosquat_distance, Some(1));
        assert!(p.package_policy.block_repo_mismatch);
    }

    #[test]
    fn mcp_strict_template_escalates_mcp_rules() {
        // Contract of mcp-strict: fail-closed and every MCP config rule
        // escalated; the two highest-risk MCP rules are forced to block.
        let p: tirith_core::policy::Policy = serde_yaml::from_str(TEMPLATE_MCP_STRICT).unwrap();
        assert_eq!(p.fail_mode, tirith_core::policy::FailMode::Closed);
        for rule in [
            "mcp_insecure_server",
            "mcp_untrusted_server",
            "mcp_overly_permissive",
            "mcp_suspicious_args",
            "mcp_server_drift",
        ] {
            assert!(
                p.severity_overrides.contains_key(rule),
                "mcp-strict must escalate {rule}"
            );
        }
        assert_eq!(
            p.action_overrides
                .get("mcp_untrusted_server")
                .map(String::as_str),
            Some("block")
        );
    }

    #[test]
    fn ci_strict_template_is_fail_closed_no_bypass() {
        // The contract of ci-strict: fail-closed and no bypass at all.
        let p: tirith_core::policy::Policy = serde_yaml::from_str(TEMPLATE_CI_STRICT).unwrap();
        assert_eq!(p.fail_mode, tirith_core::policy::FailMode::Closed);
        assert!(!p.allow_bypass_env);
        assert!(!p.allow_bypass_env_noninteractive);
    }

    #[test]
    fn ai_agent_heavy_template_blocks_agent_bypass() {
        // An AI agent runs non-interactively; it must not be able to bypass.
        let p: tirith_core::policy::Policy = serde_yaml::from_str(TEMPLATE_AI_AGENT_HEAVY).unwrap();
        assert!(!p.allow_bypass_env_noninteractive);
        assert!(!p.approval_rules.is_empty());
        assert!(!p.escalation.is_empty());
    }

    #[test]
    fn effective_display_large_key_collision_group_retains_every_entry() {
        let mut values = serde_json::Map::new();
        // Include an original key which already occupies a generated display
        // suffix: the collision resolver must retain it and advance past it.
        values.insert(
            "[REDACTED:custom] [display entry 2]".into(),
            serde_json::json!(-1),
        );
        for index in 0..5_000 {
            values.insert(format!("customer-{index:06}"), serde_json::json!(index));
        }
        let mut value = serde_json::Value::Object(values);
        let compiled =
            tirith_core::redact::CompiledCustomPatterns::new_silent(&["customer-[0-9]+".into()]);
        redact_policy_map_keys(&mut value, &compiled);
        let map = value.as_object().unwrap();
        assert_eq!(map.len(), 5_001);
        assert_eq!(map["[REDACTED:custom] [display entry 2]"], -1);
        assert_eq!(map["[REDACTED:custom]"], 0);
        assert_eq!(map["[REDACTED:custom] [display entry 5001]"], 4_999);
        assert!(map.keys().all(|key| !key.contains("customer-")));
    }

    /// `policy effective` transparency contract: for a REPO-scoped policy that
    /// declares a weakening field (a non-empty `allowlist`), the gathered data
    /// must name the source path, classify the scope as `repo`, and list
    /// `allowlist` among the neutralized fields (repo policies are tightening-
    /// only). Drives [`gather_effective`] directly so no stdout capture is
    /// needed — the renderer is a thin function of these fields.
    #[test]
    fn effective_repo_scope_lists_neutralized_allowlist() {
        use crate::cli::test_harness::{with_fake_env, EnvGuard};

        with_fake_env(true, |_home, cwd| {
            let cwd = cwd.expect("cwd set");
            // Isolate machine-level policy sources so only our repo policy is
            // discovered (these are not faked by `with_fake_env`).
            let _root = EnvGuard::remove("TIRITH_POLICY_ROOT");
            let _xdg = EnvGuard::remove("XDG_CONFIG_HOME");

            // A repo checkout: `.git` makes the walk-up stamp PolicyScope::Repo,
            // which triggers repo-scope sanitization of the weakening `allowlist`.
            std::fs::create_dir_all(cwd.join(".git")).unwrap();
            std::fs::create_dir_all(cwd.join(".tirith")).unwrap();
            std::fs::write(
                cwd.join(".tirith").join("policy.yaml"),
                "fail_mode: open\nallowlist:\n  - evil.example\n",
            )
            .unwrap();

            let info = gather_effective(cwd.to_str(), false);

            // Source path: the repo-root policy we just wrote.
            let expected_path = cwd
                .join(".tirith")
                .join("policy.yaml")
                .display()
                .to_string();
            assert_eq!(
                info.source_path.as_deref(),
                Some(expected_path.as_str()),
                "effective must name the repo-root policy as the source",
            );

            // Scope: repo (and its lowercase label).
            assert_eq!(info.scope, tirith_core::policy::PolicyScope::Repo);
            assert_eq!(scope_label(info.scope), "repo");

            // The weakening `allowlist` was neutralized AND recorded — this is the
            // drop list `policy effective` surfaces.
            assert!(
                info.policy.neutralized_fields.contains(&"allowlist"),
                "allowlist must be listed as neutralized for a repo policy; got {:?}",
                info.policy.neutralized_fields,
            );
            // And the value itself was actually reset to tightening-only default.
            assert!(
                info.policy.allowlist.is_empty(),
                "the repo allowlist must be reset (neutralized), not honored",
            );
        });
    }
}
