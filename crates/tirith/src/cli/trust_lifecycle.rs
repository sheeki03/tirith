//! Stable trust grants and CLI projections over the shared policy/mutation
//! services. Filesystem paths and edits are derived here, never from UI payloads.
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use jiff::Timestamp;
use serde::Serialize;
use serde_json::{json, Value};
use tirith_core::policy::{Policy, PolicyDiagnosticCapture};
use tirith_core::policy_snapshot::{EffectivePolicySnapshot, ResolutionMode};
use tirith_core::redact::CompiledCustomPatterns;
use tirith_core::trust_grants::{
    self, Expiry, GrantScope, GrantState, ProjectIdentity, TrustGrant, TrustGrantStore,
};
use tirith_core::utc;

use super::setup::change_plan::{
    Edit, JobState, MutationService, OperationKind, OperationStatus, PlanRequest, RequestedChange,
};

struct Context {
    snapshot: EffectivePolicySnapshot,
    project: Option<ProjectIdentity>,
    config: PathBuf,
    patterns: CompiledCustomPatterns,
    cwd: Option<String>,
    plan_only: Option<String>,
    intent: Option<Value>,
}

impl Context {
    fn capture() -> Result<Self, String> {
        Self::capture_at(None)
    }

    fn capture_at(cwd: Option<&str>) -> Result<Self, String> {
        Self::capture_at_with(cwd, |cwd| {
            EffectivePolicySnapshot::resolve(cwd, ResolutionMode::Runtime)
        })
    }

    fn capture_at_with(
        cwd: Option<&str>,
        resolve: impl FnOnce(Option<&str>) -> EffectivePolicySnapshot,
    ) -> Result<Self, String> {
        if cwd.is_some_and(|value| !Path::new(value).is_absolute()) {
            return Err("trust service project scope must be absolute".into());
        }
        let resolved_cwd = cwd
            .map(str::to_string)
            .or_else(|| {
                std::env::current_dir()
                    .ok()
                    .map(|path| path.display().to_string())
            })
            .ok_or("cannot resolve the trust operation working directory")?;
        let cwd = Some(resolved_cwd.as_str());
        let config =
            tirith_core::policy::config_dir().ok_or("cannot locate operator configuration")?;
        let snapshot = resolve(cwd);
        let project = ProjectIdentity::capture(cwd).ok();
        let patterns =
            CompiledCustomPatterns::new(&tirith_core::policy::captured_policy_dlp_patterns_or(
                &snapshot.policy.dlp_custom_patterns,
            ));
        Ok(Self {
            snapshot,
            project,
            config,
            patterns,
            cwd: cwd.map(str::to_string),
            plan_only: None,
            intent: None,
        })
    }

    fn refresh(&mut self) {
        if self.plan_only.is_some() {
            return;
        }
        self.snapshot =
            EffectivePolicySnapshot::resolve(self.cwd.as_deref(), ResolutionMode::Runtime);
        self.project = ProjectIdentity::capture(self.cwd.as_deref()).ok();
        self.patterns =
            CompiledCustomPatterns::new(&tirith_core::policy::captured_policy_dlp_patterns_or(
                &self.snapshot.policy.dlp_custom_patterns,
            ));
    }

    fn redact(&self, text: &str) -> String {
        tirith_core::redact::redact_sanitize_redact_with_compiled(text, &self.patterns)
    }
}

/// High-level inputs for CLI/browser planning. No member can select a file,
/// JSON pointer, policy source, or arbitrary write payload.
#[derive(Serialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum GrantTarget {
    User,
    Project,
}

#[derive(Serialize)]
pub(crate) struct AddGrantRequest {
    pub pattern: String,
    pub rule: Option<String>,
    pub ttl: Option<String>,
    pub permanent: bool,
    pub broad: bool,
    pub all_rules: bool,
    pub reason: Option<String>,
    pub scope: GrantTarget,
}

#[derive(Serialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum TrustChange {
    Add(AddGrantRequest),
    Expiry {
        id: String,
        ttl: Option<String>,
        permanent: bool,
    },
    Revoke {
        id: String,
    },
    MigrateUser,
}

/// Construct per request using the service's fixed project scope. A read never
/// writes history or applies a plan. Diagnostics are retained as projected data.
pub(crate) struct TrustService {
    context: Context,
    pub diagnostics: Vec<String>,
}

impl TrustService {
    pub(crate) fn capture(cwd: Option<&str>) -> Result<Self, String> {
        let _capture = PolicyDiagnosticCapture::start();
        let context = Context::capture_at(cwd)?;
        let diagnostics =
            tirith_core::policy::drain_captured_policy_diagnostics_for_output(&context.patterns);
        Ok(Self {
            context,
            diagnostics,
        })
    }

    /// For read-only callers (list, explain) that already resolved the policy
    /// without a network request. Output is redacted with the snapshot's DLP
    /// patterns plus `extra_patterns`. Only a fully resolving `capture` may
    /// back a prepare or apply.
    pub(crate) fn capture_read_only(
        cwd: Option<&str>,
        snapshot: EffectivePolicySnapshot,
        extra_patterns: &[String],
    ) -> Result<Self, String> {
        let _capture = PolicyDiagnosticCapture::start();
        tirith_core::policy::freeze_captured_policy_dlp_patterns(
            &snapshot.policy.dlp_custom_patterns,
        );
        tirith_core::policy::freeze_captured_policy_dlp_patterns(extra_patterns);
        let context = Context::capture_at_with(cwd, |_| snapshot)?;
        let diagnostics =
            tirith_core::policy::drain_captured_policy_diagnostics_for_output(&context.patterns);
        Ok(Self {
            context,
            diagnostics,
        })
    }

    pub(crate) fn list(
        &mut self,
        rule: Option<&str>,
        include_inactive: bool,
        scope: &str,
    ) -> Result<Value, String> {
        list_value(&mut self.context, rule, include_inactive, scope)
            .map_err(|error| self.context.redact(&error))
    }

    pub(crate) fn explain(&mut self, target: &str, scope: &str) -> Result<Value, String> {
        explain_value(&mut self.context, target, scope).map_err(|error| self.context.redact(&error))
    }

    /// Persist a reviewable plan; the apply endpoint accepts only its stored ID.
    /// Identical caller intent returns the original immutable TTL/UUID payload,
    /// including after a lost response or concurrent preparation.
    pub(crate) fn prepare(
        &mut self,
        operation_id: &str,
        change: TrustChange,
    ) -> Result<Value, String> {
        uuid::Uuid::parse_str(operation_id).map_err(|_| "operation ID must be a UUID")?;
        let service = MutationService::current()?;
        let kind = match &change {
            TrustChange::Revoke { .. } => OperationKind::RevokeTrust,
            _ => OperationKind::AddTrust,
        };
        let intent = serde_json::to_value((&self.context.cwd, &change))
            .map_err(|_| "cannot bind trust request intent")?;
        if let Some(status) = service
            .status_for_intent(operation_id, kind, &intent)
            .map_err(|error| self.context.redact(&error))?
        {
            return self.project_plan(&status);
        }
        self.context.plan_only = Some(operation_id.into());
        self.context.intent = Some(intent.clone());
        let result = match change {
            TrustChange::Add(request) => add_value(
                &mut self.context,
                &request.pattern,
                request.rule.as_deref(),
                request.ttl.as_deref(),
                request.permanent,
                request.broad,
                request.all_rules,
                request.reason.as_deref(),
                match request.scope {
                    GrantTarget::User => "user",
                    GrantTarget::Project => "project",
                },
            ),
            TrustChange::Expiry { id, ttl, permanent } => {
                change_expiry_value(&mut self.context, &id, ttl.as_deref(), permanent)
            }
            TrustChange::Revoke { id } => revoke_value(&mut self.context, &id),
            TrustChange::MigrateUser => migrate_value(&mut self.context, "user"),
        };
        self.context.plan_only = None;
        self.context.intent = None;
        let value = result.map_err(|error| self.context.redact(&error))?;
        if value.get("operation_id").and_then(Value::as_str) != Some(operation_id) {
            if value.get("no_op").and_then(Value::as_bool) != Some(true) {
                return Err("trust preparation did not produce an operation outcome".into());
            }
            let status = PlanRequest::no_op(kind)
                .intent(&intent)
                .and_then(|request| service.submit(operation_id, &self.context.snapshot, request))
                .map_err(|error| self.context.redact(&error))?;
            return self.project_plan(&status);
        }
        let status = service
            .status(operation_id)
            .map_err(|error| self.context.redact(&error))?;
        self.project_plan(&status)
    }

    fn project_plan(&self, status: &OperationStatus) -> Result<Value, String> {
        let mut value =
            serde_json::to_value(status).map_err(|_| "cannot serialize operation status")?;
        if let Some(detail) = value
            .get("detail")
            .and_then(Value::as_str)
            .map(str::to_string)
        {
            value["detail"] = Value::String(self.context.redact(&detail));
        }
        for step in value
            .get_mut("steps")
            .and_then(Value::as_array_mut)
            .into_iter()
            .flatten()
        {
            for key in ["target", "description"] {
                if let Some(text) = step.get(key).and_then(Value::as_str) {
                    let projected = self.context.redact(text);
                    step[key] = Value::String(projected);
                }
            }
        }
        Ok(
            json!({"schema_version":1,"kind":"trust_plan","applied":false,"operation":value,"diagnostics":self.diagnostics}),
        )
    }
}

fn run(json_output: bool, operation: impl FnOnce(&mut Context) -> Result<Value, String>) -> i32 {
    let _diagnostics = PolicyDiagnosticCapture::start();
    let mut context = match Context::capture() {
        Ok(context) => context,
        Err(_) => {
            eprintln!("tirith trust: cannot resolve operator configuration");
            return 1;
        }
    };
    let result = operation(&mut context);
    for line in tirith_core::policy::drain_captured_policy_diagnostics_for_output(&context.patterns)
    {
        eprintln!("{line}");
    }
    match result {
        Ok(value) if json_output => {
            if super::write_json_stdout(&value, "tirith trust: output write failed") {
                0
            } else {
                1
            }
        }
        Ok(value) => {
            show_human(&value);
            0
        }
        Err(error) => {
            if json_output {
                let _ = super::write_json_stdout(
                    &json!({"schema_version":1,"kind":"trust_error","error":context.redact(&error)}),
                    "tirith trust: output write failed",
                );
            } else {
                eprintln!("tirith trust: {}", context.redact(&error));
            }
            1
        }
    }
}

fn human_expiry(row: &Value) -> &str {
    if row["state_reason"] == "invalid_expiry" {
        return "invalid or unsupported (inactive)";
    }
    match row["expires_at"].as_str() {
        Some(deadline) => deadline,
        None if row["state"] == "invalid" => "unavailable (inactive)",
        None => "permanent",
    }
}

fn show_human(value: &Value) {
    if let Some(rows) = value.get("grants").and_then(Value::as_array) {
        if rows.is_empty() {
            eprintln!("No trust grants found.");
        }
        for row in rows {
            eprintln!(
                "{}  {}  {}  rule={}  {}",
                row["id"].as_str().unwrap_or("legacy/no-id"),
                row["state"].as_str().unwrap_or("invalid"),
                row["pattern"].as_str().unwrap_or("[invalid record]"),
                row["rule_id"].as_str().unwrap_or("all rules"),
                row["source"].as_str().unwrap_or("unknown")
            );
            eprintln!(
                "  {}; expiry={}",
                row["state_reason"].as_str().unwrap_or("unknown"),
                human_expiry(row)
            );
            if row["requires_migration"] == true {
                eprintln!("  Legacy grant has no stable ID; use tirith trust migrate --scope user before editing expiry.");
            }
            if let Some(remedy) = row["remedy"].as_str() {
                eprintln!("  {remedy}.");
            }
        }
        if let Some(issue) = value["target_issue"].as_str() {
            eprintln!("Target pattern: {issue}");
        }
    } else {
        eprintln!(
            "Trust operation: {}",
            value["state"].as_str().unwrap_or("completed")
        );
        if let Some(id) = value["grant_id"].as_str() {
            eprintln!("Grant ID: {id}");
        }
        if let Some(id) = value["operation_id"].as_str() {
            eprintln!("Operation ID: {id}");
        }
        if let Some(count) = value["remaining_grants"].as_array().map(Vec::len) {
            eprintln!("{count} remaining applicable grant(s) cover this target; other policy blockers may still apply.");
            for row in value["remaining_grants"].as_array().into_iter().flatten() {
                eprintln!(
                    "  {}  {}  rule={}",
                    row["id"].as_str().unwrap_or("legacy/no-id"),
                    row["pattern"].as_str().unwrap_or("[redacted]"),
                    row["rule_id"].as_str().unwrap_or("all rules")
                );
            }
        }
        if let Some(skipped) = value["skipped"].as_array().filter(|rows| !rows.is_empty()) {
            eprintln!(
                "{} legacy entr{} left in place (migration does not convert them):",
                skipped.len(),
                if skipped.len() == 1 { "y" } else { "ies" }
            );
            for row in skipped {
                eprintln!(
                    "  {}  rule={}  {}",
                    row["pattern"].as_str().unwrap_or("[invalid record]"),
                    row["rule_id"].as_str().unwrap_or("all rules"),
                    row["state_reason"].as_str().unwrap_or("unknown")
                );
                if let Some(remedy) = row["remedy"].as_str() {
                    eprintln!("    {remedy}.");
                }
            }
        }
        if let Some(note) = value["note"].as_str() {
            eprintln!("{note}");
        }
    }
}

fn read_text(path: &Path) -> Result<Option<String>, String> {
    match tirith_core::util::read_text_no_follow_capped(path, trust_grants::STORE_READ_CAP) {
        Ok(bytes) => String::from_utf8(bytes)
            .map(Some)
            .map_err(|_| "trust store is not UTF-8".into()),
        Err(tirith_core::util::OpenRegularError::NotFound) => Ok(None),
        Err(_) => Err("trust store is unreadable, non-regular, linked, or oversized".into()),
    }
}

fn read_store(config: &Path) -> Result<(PathBuf, Option<String>, TrustGrantStore), String> {
    let path = config.join(trust_grants::STORE_FILE);
    let text = read_text(&path)?;
    let store = text
        .as_deref()
        .map(|text| TrustGrantStore::parse(text.as_bytes()))
        .transpose()?
        .unwrap_or_default();
    Ok((path, text, store))
}

fn legacy_path(context: &Context, scope: &str) -> Result<(PathBuf, PathBuf), String> {
    match scope {
        "user" => Ok((context.config.join("trust.json"), context.config.clone())),
        "repo" => {
            let root = tirith_core::policy::find_repo_root(context.cwd.as_deref())
                .ok_or("not inside a Git repository")?;
            Ok((root.join(".tirith/trust.json"), root))
        }
        _ => Err("legacy scope must be user or repo".into()),
    }
}

fn legacy_document(text: Option<&str>) -> Result<Value, String> {
    let value: Value = text
        .map(serde_json::from_str)
        .transpose()
        .map_err(|_| "legacy trust store is invalid JSON")?
        .unwrap_or_else(|| json!({"version":1,"entries":[]}));
    if value.get("entries").and_then(Value::as_array).is_none() {
        return Err("legacy trust store has no entries array".into());
    }
    Ok(value)
}

fn same_rule(left: Option<&str>, right: Option<&str>) -> bool {
    match (left, right) {
        (Some(left), Some(right)) => left.eq_ignore_ascii_case(right),
        (None, None) => true,
        _ => false,
    }
}

fn matching_grant_error(reason: &str) -> String {
    let issue = match reason {
        "invalid_record_timestamp" => "invalid or unsupported creation timestamp",
        "invalid_expiry" => {
            return "cannot change a matching grant (invalid or unsupported expiry); review trust-grants.json and use tirith trust expiry or tirith trust revoke with its grant ID before retrying".into();
        }
        _ => reason,
    };
    format!("cannot change a matching grant ({issue}); review and repair the affected record in trust-grants.json before retrying")
}

/// `trust remove` selection: no `--rule` selects every rule of the pattern;
/// `--rule` selects that rule with the same case-insensitive identity as `add`.
fn removal_rule_matches(own: Option<&str>, requested: Option<&str>) -> bool {
    requested.is_none() || same_rule(own, requested)
}

/// Make a revocation fit the trust store size cap. Revoking normally keeps the
/// record as a tombstone (`revoked_at`), which grows the store; when even the
/// compact form would then pass the read cap, the newly revoked records are
/// deleted instead, so a revocation is never refused: the store was read under
/// the same cap, and `perform` writes a shrinking change compactly when the
/// indented form would not fit.
fn fit_revocations(store: &mut TrustGrantStore, revoked: &[usize]) {
    let fits = serde_json::to_string(&*store)
        .is_ok_and(|text| text.len() as u64 <= trust_grants::STORE_READ_CAP);
    if fits {
        return;
    }
    let mut revoked = revoked.to_vec();
    revoked.sort_unstable();
    revoked.dedup();
    for index in revoked.into_iter().rev() {
        if index < store.grants.len() {
            store.grants.remove(index);
        }
    }
}

/// Serialize a trust store for writing. Stores are written indented; a
/// revocation, `remove` or `gc` (which only ever shrink the store) falls back to
/// the compact form when the indented one would pass the 1 MiB read cap, so a
/// store kept compact on disk can always be revoked from or pruned.
fn store_text(after: &Value, shrinking: bool) -> Result<Option<String>, String> {
    let fits = |text: &String| text.len() as u64 <= trust_grants::STORE_READ_CAP;
    let pretty = serde_json::to_string_pretty(after).map_err(|_| "cannot serialize grant edit")?;
    if fits(&pretty) {
        return Ok(Some(pretty));
    }
    if shrinking {
        let compact = serde_json::to_string(after).map_err(|_| "cannot serialize grant edit")?;
        if fits(&compact) {
            return Ok(Some(compact));
        }
    }
    Ok(None)
}

fn perform(
    context: &Context,
    kind: OperationKind,
    changes: Vec<(PathBuf, PathBuf, Option<String>, Value)>,
) -> Result<String, String> {
    let operator = super::shell_target::resolve_for_shell("unknown")?;
    super::shell_target::require_personal_writer(&operator)?;
    let mut expected = BTreeMap::new();
    let mut requests = Vec::new();
    for (target, root, before, after) in changes {
        // Every trust store is read with a 1 MiB cap; a larger file would make
        // the whole store unreadable, so refuse instead of writing it.
        let Some(text) = store_text(&after, matches!(kind, OperationKind::RevokeTrust))? else {
            return Err(format!(
                "trust store {} would exceed its 1 MiB size limit; run tirith trust gc --scope all to prune expired grants and old revocations, or revoke grants you no longer need",
                target
                    .file_name()
                    .map(|name| name.to_string_lossy().into_owned())
                    .unwrap_or_default()
            ));
        };
        super::preflight_config_write_authorization(
            &root,
            &target,
            true,
            &context.snapshot.policy,
            true,
        )
        .map_err(|error| error.to_string())?;
        expected.insert(target.clone(), before);
        requests.push(RequestedChange {
            target,
            scope_root: root,
            edit: Edit::WholeFile(text),
            activation: true,
            description: "Update selected operator trust grants".into(),
        });
    }
    let service = MutationService::current()?;
    let id = context
        .plan_only
        .clone()
        .unwrap_or_else(|| uuid::Uuid::new_v4().to_string());
    let mut request = PlanRequest::change(kind, requests).preimages(expected);
    if let Some(intent) = &context.intent {
        request = request.intent(intent)?;
    }
    service.submit(&id, &context.snapshot, request)?;
    if context.plan_only.is_some() {
        return Ok(id);
    }
    let status = service.apply(&id, &context.snapshot)?;
    if status.state != JobState::Completed {
        return Err(format!(
            "trust operation {} requires attention: {:?}; inspect tirith policy operation status",
            id, status.state
        ));
    }
    Ok(id)
}

#[derive(Serialize)]
struct Row {
    id: Option<String>,
    pattern: Option<String>,
    rule_id: Option<String>,
    source: &'static str,
    scope: &'static str,
    project_root: Option<String>,
    expires_at: Option<String>,
    state: GrantState,
    state_reason: &'static str,
    requires_migration: bool,
    broad: bool,
    reason: Option<String>,
    /// What the operator can run or edit to replace an entry that never
    /// matches (CORE-5). Never applied automatically.
    remedy: Option<String>,
}

impl Row {
    fn project(&self, context: &Context) -> Value {
        let expires_at = self
            .expires_at
            .as_deref()
            .filter(|value| value.parse::<utc::GrantDeadline>().is_ok());
        json!({"id":self.id,"pattern":self.pattern.as_deref().map(|v| context.redact(v)),"rule_id":self.rule_id.as_deref().map(|v| context.redact(v)),"source":self.source,"scope":self.scope,"project_root":self.project_root.as_deref().map(|v| context.redact(v)),"expires_at":expires_at,"state":self.state,"state_reason":self.state_reason,"requires_migration":self.requires_migration,"broad":self.broad,"reason":self.reason.as_deref().map(|v| context.redact(v)),"remedy":self.projected_remedy(context)})
    }
    /// The remedy as printed. Output is redacted, so a remedy that embeds a
    /// pattern holding redacted text (`http://user:pw@host/*`) would name an
    /// entry that does not exist; such a remedy names the store to edit
    /// instead, and keeps only the parts that survive redaction unchanged.
    fn projected_remedy(&self, context: &Context) -> Option<String> {
        let remedy = self.remedy.as_deref()?;
        let pattern = self.pattern.as_deref()?;
        if context.redact(pattern) == pattern {
            return Some(context.redact(remedy));
        }
        Some(redacted_wildcard_remedy(
            pattern,
            self.rule_id.as_deref(),
            self.source,
            context,
        ))
    }
    /// Whether this row still trusts `target` for the queried rule. Unlike the
    /// runtime [`TrustGrant::matches`] (one finding, one rule), callers here
    /// list residual trust: `rule = None` means "any rule", so a rule-scoped
    /// row that covers the target is included. Rule IDs compare
    /// case-insensitively.
    fn matches(&self, target: &str, rule: Option<&str>) -> bool {
        self.pattern
            .as_deref()
            .is_some_and(|pattern| tirith_core::policy::allowlist_pattern_matches(pattern, target))
            && self
                .rule_id
                .as_deref()
                .is_none_or(|own| rule.is_none_or(|rule| own.eq_ignore_ascii_case(rule)))
    }
}

fn grant_row(grant: &TrustGrant, context: &Context) -> Row {
    let status = grant.status(
        context.project.as_ref(),
        Some(&context.snapshot.policy),
        Timestamp::now(),
    );
    let (scope, project_root) = match &grant.scope {
        GrantScope::User => ("user", None),
        GrantScope::Project { project } => (
            "project",
            Some(project.canonical_root.display().to_string()),
        ),
    };
    Row {
        id: Some(grant.id.clone()),
        pattern: Some(grant.pattern.clone()),
        rule_id: grant.rule_id.clone(),
        source: "operator_grant",
        scope,
        project_root,
        expires_at: grant.expires_at.clone(),
        state: status.state,
        state_reason: status.reason,
        requires_migration: false,
        broad: tirith_core::policy::classify_trust_pattern(&grant.pattern).is_broad()
            || grant.rule_id.is_none(),
        reason: grant.reason.clone(),
        remedy: None,
    }
}

/// The replacement for a legacy entry whose pattern has a `*` outside a
/// leading `*.` label (#271). 0.4.x stored such patterns, but they never
/// matched anything, so nothing is converted automatically: the operator
/// removes the dead entry and, if wanted, adds the host grant explicitly.
///
/// Repository content (`.tirith/trust.json`, `.tirith/allowlist`) is inactive
/// and attacker-influenced, so its remedy only removes the entry and never
/// suggests a grant for a host the repository chose.
fn misplaced_wildcard_remedy(pattern: &str, rule_id: Option<&str>, source: &str) -> Option<String> {
    use tirith_core::safe_command::shell_single_quote as quote;
    if !tirith_core::policy::has_misplaced_wildcard(pattern) {
        return None;
    }
    let host = tirith_core::policy::misplaced_wildcard_host(pattern);
    let lead = "'*' is a wildcard only as a leading '*.' label, so this entry never matched";
    let rule_arg = match rule_id {
        Some(rule) => format!(" --rule {}", quote(rule)?),
        None => String::new(),
    };
    match source {
        "legacy_user" => {}
        "legacy_repo" => {
            return Some(format!(
                "{lead}; remove it with `tirith trust remove {}{rule_arg} --scope repo` \
                 (repository trust is inactive; add an operator grant with --scope project \
                 only for a host you chose)",
                quote(pattern)?
            ));
        }
        "repository_allowlist" => {
            return Some(format!(
                "{lead}; repository allowlists are ignored, so remove it from .tirith/allowlist"
            ));
        }
        // Operator policy (user or organization policy, user allowlist file).
        _ => {
            return Some(match host {
                Some(host) => format!(
                    "{lead}; replace '{pattern}' with '{host}' (that host and its subdomains) \
                     where it is listed, or list the exact URL or image"
                ),
                None => format!(
                    "{lead}; replace '{pattern}' with the host or the exact URL or image where \
                     it is listed"
                ),
            });
        }
    }
    let remove = format!(
        "tirith trust remove {}{rule_arg} --scope user",
        quote(pattern)?
    );
    Some(match host {
        Some(host) => {
            let add_rule = match rule_id {
                Some(rule) => format!("--rule {}", quote(rule)?),
                None => "--rule RULE_ID".to_string(),
            };
            let all_rules = if rule_id.is_none() {
                " (the old entry covered every rule; --all-rules in place of --rule keeps that)"
            } else {
                ""
            };
            format!(
                "{lead}; remove it with `{remove}`, then trust the host with \
                 `tirith trust add {} --broad {add_rule}`{all_rules}",
                quote(host)?
            )
        }
        None => format!(
            "{lead}; remove it with `{remove}`, then trust the exact URL or image, or a host \
             with --broad"
        ),
    })
}

/// [`misplaced_wildcard_remedy`] for a pattern that output redaction changes:
/// no printed command can name the entry, so it says which store to edit. A
/// host grant is offered only when the host and rule print unchanged.
fn redacted_wildcard_remedy(
    pattern: &str,
    rule_id: Option<&str>,
    source: &str,
    context: &Context,
) -> String {
    use tirith_core::safe_command::shell_single_quote as quote;
    let lead = "'*' is a wildcard only as a leading '*.' label, so this entry never matched; \
                its pattern holds text Tirith redacts in output, so no command here can name it";
    let host = tirith_core::policy::misplaced_wildcard_host(pattern)
        .filter(|host| context.redact(host) == *host);
    let printable_rule = rule_id.filter(|rule| context.redact(rule) == *rule);
    match source {
        "legacy_user" => {
            let grant = host.and_then(|host| {
                let rule = match (rule_id, printable_rule) {
                    (Some(_), Some(rule)) => format!("--rule {}", quote(rule)?),
                    _ => "--rule RULE_ID".to_string(),
                };
                Some(format!(
                    ", then trust the host with `tirith trust add {} --broad {rule}`",
                    quote(host)?
                ))
            });
            format!(
                "{lead}; delete it from trust.json in the Tirith config directory{}",
                grant.unwrap_or_default()
            )
        }
        "legacy_repo" => format!(
            "{lead}; delete it from .tirith/trust.json (repository trust is inactive; add an \
             operator grant with --scope project only for a host you chose)"
        ),
        "repository_allowlist" => format!(
            "{lead}; repository allowlists are ignored, so remove it from .tirith/allowlist"
        ),
        _ => match host {
            Some(host) => format!(
                "{lead}; replace it with '{host}' (that host and its subdomains) where it is \
                 listed, or list the exact URL or image"
            ),
            None => format!(
                "{lead}; replace it with the host or the exact URL or image where it is listed"
            ),
        },
    }
}

fn legacy_row(value: &Value, source: &'static str, scope: &'static str, policy: &Policy) -> Row {
    let pattern = value
        .get("pattern")
        .and_then(Value::as_str)
        .map(str::to_string);
    let rule_id = value
        .get("rule_id")
        .and_then(Value::as_str)
        .map(str::to_string);
    let expires_at = value
        .get("ttl_expires")
        .and_then(Value::as_str)
        .map(str::to_string);
    let valid_rule = match value.get("rule_id") {
        None | Some(Value::Null) => true,
        Some(Value::String(rule)) => tirith_core::policy::validate_trust_pattern(rule).is_ok(),
        _ => false,
    };
    let valid = valid_rule
        && pattern
            .as_deref()
            .is_some_and(|pattern| tirith_core::policy::validate_trust_pattern(pattern).is_ok());
    // A 0.4.x `host/*` entry is invalid for one specific, fixable reason.
    let remedy = pattern
        .as_deref()
        .filter(|_| valid_rule)
        .and_then(|pattern| misplaced_wildcard_remedy(pattern, rule_id.as_deref(), source));
    let (state, state_reason) = if !valid {
        if remedy.is_some() {
            (GrantState::Invalid, "wildcard_never_matches")
        } else {
            (GrantState::Invalid, "invalid_pattern_or_rule")
        }
    } else {
        match trust_grants::expiry_value(value.get("ttl_expires"), Timestamp::now()) {
            Expiry::Invalid => (GrantState::Invalid, "invalid_expiry"),
            Expiry::Expired => (GrantState::Expired, "deadline_reached"),
            _ if scope == "repo" => (
                GrantState::Recorded,
                "repository_content_cannot_authorize_trust",
            ),
            _ if pattern
                .as_ref()
                .is_some_and(|pattern| policy.is_blocklisted(pattern)) =>
            {
                (GrantState::Overridden, "target_matches_blocklist")
            }
            _ => (
                GrantState::Effective,
                "eligible_exception_other_blockers_may_remain",
            ),
        }
    };
    Row {
        id: None,
        broad: pattern
            .as_deref()
            .is_some_and(|pattern| tirith_core::policy::classify_trust_pattern(pattern).is_broad())
            || rule_id.is_none(),
        pattern,
        rule_id,
        source,
        scope,
        project_root: None,
        expires_at,
        state,
        state_reason,
        // Only effective user entries receive a stable ID during migration.
        requires_migration: source == "legacy_user" && state == GrantState::Effective,
        reason: value
            .get("reason")
            .and_then(Value::as_str)
            .map(str::to_string),
        remedy,
    }
}

fn rows(context: &Context, scope: &str) -> Result<Vec<Row>, String> {
    if !matches!(scope, "user" | "project" | "repo" | "all") {
        return Err("scope must be user, project, repo, or all".into());
    }
    let mut rows = Vec::new();
    if scope != "repo" {
        let (_, _, store) = read_store(&context.config)?;
        for record in store.records() {
            match record {
                Ok(grant) => {
                    let row = grant_row(&grant, context);
                    if scope == "all" || row.scope == scope {
                        rows.push(row);
                    }
                }
                Err(reason) => rows.push(Row {
                    id: None,
                    pattern: None,
                    rule_id: None,
                    source: "operator_grant",
                    scope: "unknown",
                    project_root: None,
                    expires_at: None,
                    state: GrantState::Invalid,
                    state_reason: reason,
                    requires_migration: false,
                    broad: false,
                    reason: None,
                    remedy: None,
                }),
            }
        }
    }
    for (which, source) in [("user", "legacy_user"), ("repo", "legacy_repo")] {
        if scope != "all" && scope != which {
            continue;
        }
        let Ok((path, _)) = legacy_path(context, which) else {
            if scope == "all" {
                continue;
            }
            return Err("not inside a Git repository".into());
        };
        if let Some(text) = read_text(&path)? {
            let document = legacy_document(Some(&text))?;
            for value in document["entries"]
                .as_array()
                .expect("validated legacy entries")
            {
                rows.push(legacy_row(value, source, which, &context.snapshot.policy));
            }
        }
    }
    if scope == "all" {
        for pattern in &context.snapshot.policy.allowlist {
            if !rows.iter().any(|row| {
                row.state == GrantState::Effective
                    && row.rule_id.is_none()
                    && row.pattern.as_ref() == Some(pattern)
            }) {
                rows.push(legacy_row(
                    &json!({"pattern":pattern}),
                    "resolved_policy",
                    "policy",
                    &context.snapshot.policy,
                ));
            }
        }
        for rule in &context.snapshot.policy.allowlist_rules {
            for pattern in &rule.patterns {
                if !rows.iter().any(|row| {
                    row.state == GrantState::Effective
                        && row.rule_id.as_ref() == Some(&rule.rule_id)
                        && row.pattern.as_ref() == Some(pattern)
                }) {
                    rows.push(legacy_row(
                        &json!({"pattern":pattern,"rule_id":rule.rule_id}),
                        "resolved_policy",
                        "policy",
                        &context.snapshot.policy,
                    ));
                }
            }
        }
        // The repository flat allowlist is recorded but deliberately inactive.
        if let Some(root) = tirith_core::policy::find_repo_root(context.cwd.as_deref()) {
            if let Ok(Some(text)) = read_text(&root.join(".tirith/allowlist")) {
                for line in text
                    .lines()
                    .map(str::trim)
                    .filter(|line| !line.is_empty() && !line.starts_with('#'))
                {
                    rows.push(legacy_row(
                        &json!({"pattern":line}),
                        "repository_allowlist",
                        "repo",
                        &context.snapshot.policy,
                    ));
                }
            }
        }
    }
    context
        .snapshot
        .revalidate_inputs()
        .map_err(|_| "trust or policy changed while reading; refresh the list")?;
    Ok(rows)
}

fn remaining(context: &Context, target: &str, rule: Option<&str>) -> Result<Vec<Value>, String> {
    Ok(rows(context, "all")?
        .into_iter()
        .filter(|row| row.state == GrantState::Effective && row.matches(target, rule))
        .map(|row| row.project(context))
        .collect())
}

pub fn list(rule: Option<&str>, include_inactive: bool, scope: &str, json_output: bool) -> i32 {
    run(json_output, |context| {
        list_value(context, rule, include_inactive, scope)
    })
}

#[allow(clippy::too_many_arguments)]
fn list_value(
    context: &mut Context,
    rule: Option<&str>,
    include_inactive: bool,
    scope: &str,
) -> Result<Value, String> {
    let grants: Vec<Value> = rows(context, scope)?
        .into_iter()
        .filter(|row| {
            include_inactive || !matches!(row.state, GrantState::Expired | GrantState::Revoked)
        })
        .filter(|row| {
            rule.is_none_or(|rule| {
                row.rule_id
                    .as_deref()
                    .is_none_or(|own| own.eq_ignore_ascii_case(rule))
            })
        })
        .map(|row| row.project(context))
        .collect();
    Ok(
        json!({"schema_version":1,"kind":"trust_list","grants":grants,"policy_identity":context.snapshot.identity,"next_expiry":context.snapshot.next_trust_expiry}),
    )
}

pub fn explain(target: &str, scope: &str, json_output: bool) -> i32 {
    run(json_output, |context| explain_value(context, target, scope))
}

#[allow(clippy::too_many_arguments)]
fn explain_value(context: &mut Context, target: &str, scope: &str) -> Result<Value, String> {
    if !matches!(scope, "user" | "project" | "repo" | "all") {
        return Err("scope must be user, project, repo, or all".into());
    }
    let all_rows = rows(context, "all")?;
    // Resolve a stable ID to its private input in the service. Displayed DLP
    // text must never be sent back as the identity of the underlying grant.
    let selected = if uuid::Uuid::parse_str(target).is_ok() {
        Some(
            all_rows
                .iter()
                .find(|row| {
                    row.id.as_deref() == Some(target) && (scope == "all" || row.scope == scope)
                })
                .ok_or("grant ID is not present in the selected scope")?,
        )
    } else {
        None
    };
    let pattern = selected
        .and_then(|row| row.pattern.as_deref())
        .unwrap_or(target);
    let rule = selected.and_then(|row| row.rule_id.as_deref());
    let grants: Vec<Value> = all_rows
        .iter()
        .filter(|row| scope == "all" || row.scope == scope)
        .filter(|row| {
            row.id.as_deref() == Some(target)
                || row.pattern.as_deref() == Some(pattern)
                || row.matches(pattern, rule)
        })
        .map(|row| row.project(context))
        .collect();
    let effective_grants: Vec<Value> = all_rows
        .iter()
        .filter(|row| row.state == GrantState::Effective && row.matches(pattern, rule))
        .map(|row| row.project(context))
        .collect();
    // A pattern `trust add` would refuse (for example `host/*`) gets the same
    // explanation here, even when no recorded entry carries it.
    let target_issue = selected
        .is_none()
        .then(|| tirith_core::policy::validate_trust_pattern(pattern).err())
        .flatten()
        .map(|issue| context.redact(&issue));
    Ok(json!({"schema_version":1,"kind":"trust_explanation",
            "selected_grant_id":selected.and_then(|row| row.id.as_deref()),
            "target":context.redact(pattern),"rule_id":rule.map(|rule| context.redact(rule)),
            "target_issue":target_issue,
            "grants":grants,"matching_effective_grants":effective_grants,
            "target_matches_blocklist":context.snapshot.policy.is_blocklisted(pattern),
            "semantics":"trust_eligibility_only","command_evaluated":false,
            "independent_command_blockers_may_remain":true,
            "policy_identity":context.snapshot.identity}))
}

#[allow(clippy::too_many_arguments)]
pub fn add(
    pattern: &str,
    rule: Option<&str>,
    ttl: Option<&str>,
    permanent: bool,
    broad: bool,
    all_rules: bool,
    reason: Option<&str>,
    scope: &str,
    json_output: bool,
) -> i32 {
    run(json_output, |context| {
        add_value(
            context, pattern, rule, ttl, permanent, broad, all_rules, reason, scope,
        )
    })
}

#[allow(clippy::too_many_arguments)]
fn add_value(
    context: &mut Context,
    pattern: &str,
    rule: Option<&str>,
    ttl: Option<&str>,
    permanent: bool,
    broad: bool,
    all_rules: bool,
    reason: Option<&str>,
    scope: &str,
) -> Result<Value, String> {
    if permanent && ttl.is_some() {
        return Err("--permanent cannot be combined with --ttl".into());
    }
    if rule.is_none() && !all_rules {
        return Err("select --rule for a narrow grant, or explicitly pass --all-rules; existing scripts must add this opt-in".into());
    }
    if rule.is_some() && all_rules {
        return Err("--rule cannot be combined with --all-rules".into());
    }
    tirith_core::policy::validate_trust_pattern(pattern)?;
    if let Some(rule) = rule {
        tirith_core::policy::validate_trust_pattern(rule)?;
    }
    if reason.is_some_and(|reason| {
        tirith_core::mcp::output_filter::sanitize_for_display(reason) != reason
    }) {
        return Err("reason contains unsafe display characters".into());
    }
    if context.snapshot.policy.is_blocklisted(pattern) {
        return Err("target is blocklisted; trust cannot override this blocker".into());
    }
    if tirith_core::policy::classify_trust_pattern(pattern).is_broad() && !broad {
        return Err(
            "domain or wildcard trust requires explicit --broad; prefer the exact URL and --rule"
                .into(),
        );
    }
    let expiry = if permanent {
        None
    } else {
        Some(trust_grants::expiry_from_ttl(
            ttl.unwrap_or("30d"),
            Timestamp::now(),
        )?)
    };
    if scope == "repo" {
        let (path, root) = legacy_path(context, scope)?;
        let before = read_text(&path)?;
        let mut document = legacy_document(before.as_deref())?;
        let entries = document["entries"]
            .as_array_mut()
            .expect("validated legacy entries");
        entries.retain(|entry| {
            !(entry["pattern"].as_str() == Some(pattern)
                && entry.get("rule_id").and_then(Value::as_str) == rule)
        });
        entries.push(json!({"pattern":pattern,"rule_id":rule,"ttl_expires":expiry,"added":utc::rfc3339(Timestamp::now()),"source":"cli","reason":reason}));
        let operation_id = perform(
            context,
            OperationKind::AddTrust,
            vec![(path, root, before, document)],
        )?;
        return Ok(
            json!({"schema_version":1,"kind":"trust_change","state":"recorded","operation_id":operation_id,"note":"Repository trust is inactive. Use --scope project to create an operator-owned checkout grant."}),
        );
    }
    let grant_scope = match scope {
        "user" => GrantScope::User,
        "project" => GrantScope::Project {
            project: context.project.clone().ok_or(
                "project trust requires a Git checkout with supported filesystem identity",
            )?,
        },
        _ => return Err("scope must be user, project, or repo".into()),
    };
    // Legacy duplicates could keep a supposedly shortened grant permanent.
    // Require an explicit migration first, preserving old-client behavior
    // until the operator chooses the documented transition.
    if scope == "user" {
        let (path, _) = legacy_path(context, "user")?;
        if let Some(text) = read_text(&path)? {
            let document = legacy_document(Some(&text))?;
            let mut conflict = None;
            for entry in document["entries"].as_array().unwrap() {
                if entry["pattern"].as_str() != Some(pattern)
                    || !same_rule(entry["rule_id"].as_str(), rule)
                {
                    continue;
                }
                // An invalid duplicate stays behind even if another match
                // migrates. Never promise an ID for a row migration skips.
                let row = legacy_row(entry, "legacy_user", "user", &context.snapshot.policy);
                match row.state {
                    GrantState::Invalid => {
                        let issue = if row.state_reason == "invalid_expiry" {
                            "an invalid or unsupported expiry"
                        } else {
                            "an invalid pattern or rule"
                        };
                        return Err(format!("a matching legacy grant has {issue}; review and repair the entry in trust.json before retrying"));
                    }
                    GrantState::Expired => {
                        conflict.get_or_insert("a matching legacy grant has expired; run tirith trust migrate --scope user to drop expired entries, then retry");
                    }
                    _ => {
                        conflict = Some("a matching legacy grant exists; run tirith trust migrate --scope user, then update its stable grant ID");
                    }
                }
            }
            if let Some(message) = conflict {
                return Err(message.into());
            }
        }
    }
    let (path, before, mut store) = read_store(&context.config)?;
    let matches = store
        .matching_unrevoked(pattern, |scope, own| {
            scope == &grant_scope && same_rule(own, rule)
        })
        .map_err(matching_grant_error)?;
    if matches.len() > 1 {
        return Err(
            "multiple matching grants exist; update or revoke each identified grant explicitly"
                .into(),
        );
    }
    let id = if let Some((index, mut grant)) = matches.into_iter().next() {
        grant.expires_at = expiry;
        grant.reason = reason.map(str::to_string).or(grant.reason);
        store.replace(index, &grant)?;
        grant.id
    } else {
        let grant = TrustGrant {
            id: uuid::Uuid::new_v4().to_string(),
            pattern: pattern.into(),
            rule_id: rule.map(str::to_string),
            scope: grant_scope,
            created_at: utc::rfc3339(Timestamp::now()),
            expires_at: expiry,
            revoked_at: None,
            reason: reason.map(str::to_string),
        };
        store.insert(&grant)?;
        grant.id
    };
    let operation_id = perform(
        context,
        OperationKind::AddTrust,
        vec![(
            path,
            context.config.clone(),
            before,
            serde_json::to_value(&store).unwrap(),
        )],
    )?;
    context.refresh();
    let current = store.find(&id)?.1;
    Ok(
        json!({"schema_version":1,"kind":"trust_change","state":current.status(context.project.as_ref(),Some(&context.snapshot.policy),Timestamp::now()).state,"grant_id":id,"operation_id":operation_id,"remaining_grants":remaining(context,pattern,rule)?,"note":"Trust is an eligible exception; other policy blockers may still apply. Older clients ignore the new grant store."}),
    )
}

pub fn change_expiry(id: &str, ttl: Option<&str>, permanent: bool, json_output: bool) -> i32 {
    run(json_output, |context| {
        change_expiry_value(context, id, ttl, permanent)
    })
}

#[allow(clippy::too_many_arguments)]
fn change_expiry_value(
    context: &mut Context,
    id: &str,
    ttl: Option<&str>,
    permanent: bool,
) -> Result<Value, String> {
    if ttl.is_none() == !permanent {
        return Err("select exactly one of --ttl or --permanent".into());
    }
    let (path, before, mut store) = read_store(&context.config)?;
    let (index, mut grant) = store.find(id)?;
    if grant.revoked_at.is_some() {
        return Err("revoked grants cannot be renewed; add a new grant explicitly".into());
    }
    grant.expires_at = if permanent {
        None
    } else {
        Some(trust_grants::expiry_from_ttl(
            ttl.unwrap(),
            Timestamp::now(),
        )?)
    };
    store.replace(index, &grant)?;
    let operation_id = perform(
        context,
        OperationKind::AddTrust,
        vec![(
            path,
            context.config.clone(),
            before,
            serde_json::to_value(store).unwrap(),
        )],
    )?;
    context.refresh();
    Ok(
        json!({"schema_version":1,"kind":"trust_expiry_change","state":grant.status(context.project.as_ref(),Some(&context.snapshot.policy),Timestamp::now()).state,"grant_id":grant.id,"expires_at":grant.expires_at,"operation_id":operation_id,"remaining_grants":remaining(context,&grant.pattern,grant.rule_id.as_deref())?}),
    )
}

pub fn revoke(id: &str, json_output: bool) -> i32 {
    run(json_output, |context| revoke_value(context, id))
}

#[allow(clippy::too_many_arguments)]
fn revoke_value(context: &mut Context, id: &str) -> Result<Value, String> {
    let (path, before, mut store) = read_store(&context.config)?;
    let (index, mut grant) = store.find(id)?;
    if grant.revoked_at.is_some() {
        return Ok(
            json!({"schema_version":1,"kind":"trust_revocation","state":"revoked","no_op":true,"grant_id":grant.id,"remaining_grants":remaining(context,&grant.pattern,grant.rule_id.as_deref())?}),
        );
    }
    grant.revoked_at = Some(utc::rfc3339(Timestamp::now()));
    store.replace(index, &grant)?;
    fit_revocations(&mut store, &[index]);
    let operation_id = perform(
        context,
        OperationKind::RevokeTrust,
        vec![(
            path,
            context.config.clone(),
            before,
            serde_json::to_value(store).unwrap(),
        )],
    )?;
    context.refresh();
    Ok(
        json!({"schema_version":1,"kind":"trust_revocation","state":"revoked","grant_id":grant.id,"operation_id":operation_id,"remaining_grants":remaining(context,&grant.pattern,grant.rule_id.as_deref())?}),
    )
}

pub fn migrate(scope: &str, json_output: bool) -> i32 {
    run(json_output, |context| migrate_value(context, scope))
}

#[allow(clippy::too_many_arguments)]
fn migrate_value(context: &mut Context, scope: &str) -> Result<Value, String> {
    if scope != "user" {
        return Err("only operator-owned user grants may be migrated; repository trust is inactive and requires individual --scope project enrolment".into());
    }
    let (legacy_path, legacy_root) = legacy_path(context, scope)?;
    let legacy_before = read_text(&legacy_path)?;
    let mut legacy = legacy_document(legacy_before.as_deref())?;
    let (path, before, store) = read_store(&context.config)?;
    let mut imports = Vec::new();
    // Every entry left behind is reported, with its remedy when it has one,
    // so a dead 0.4.x `host/*` grant is not left in place silently.
    let mut skipped = Vec::new();
    let mut invalid_retained = 0usize;
    let mut overridden_retained = 0usize;
    let mut expired_dropped = 0usize;
    legacy["entries"].as_array_mut().unwrap().retain(|value| {
        let row = legacy_row(value, "legacy_user", "user", &context.snapshot.policy);
        match row.state {
            GrantState::Effective => {
                imports.push(TrustGrant {
                    id: uuid::Uuid::new_v4().to_string(),
                    pattern: row.pattern.unwrap(),
                    rule_id: row.rule_id,
                    scope: GrantScope::User,
                    created_at: utc::rfc3339(Timestamp::now()),
                    expires_at: row.expires_at,
                    revoked_at: None,
                    reason: row.reason,
                });
                false
            }
            GrantState::Expired => {
                expired_dropped += 1;
                false
            }
            _ => {
                if row.state == GrantState::Overridden {
                    overridden_retained += 1;
                } else {
                    invalid_retained += 1;
                }
                skipped.push(row.project(context));
                true
            }
        }
    });
    // A prior reader may still honor an unreadable matching grant. Refuse
    // before planning either edit, without comparing imports to each other.
    let store = store
        .with_migrated_users(&imports)
        .map_err(matching_grant_error)?;
    let migrated: Vec<_> = imports.into_iter().map(|grant| grant.id).collect();
    if migrated.is_empty() && expired_dropped == 0 {
        return Ok(
            json!({"schema_version":1,"kind":"trust_migration","state":"unchanged","no_op":true,"migrated_ids":migrated,"invalid_retained":invalid_retained,"overridden_retained":overridden_retained,"expired_dropped":0,"skipped":skipped}),
        );
    }
    // Remove legacy applicability before activating the new envelope. An
    // interrupted migration can temporarily narrow trust, never globalize
    // or extend a project/expiring grant. The journal supports recovery.
    let mut changes = vec![(legacy_path, legacy_root, legacy_before, legacy)];
    if !migrated.is_empty() {
        changes.push((
            path,
            context.config.clone(),
            before,
            serde_json::to_value(store).unwrap(),
        ));
    }
    let operation_id = perform(context, OperationKind::AddTrust, changes)?;
    Ok(
        json!({"schema_version":1,"kind":"trust_migration","state":"completed","operation_id":operation_id,"migrated_ids":migrated,"invalid_retained":invalid_retained,"overridden_retained":overridden_retained,"expired_dropped":expired_dropped,"skipped":skipped,"note":"Migrated grants keep user-global scope and expiry. 0.4.2 ignores them; downgrade removes these exceptions rather than broadening them."}),
    )
}

pub fn remove(pattern: &str, rule: Option<&str>, scope: &str) -> i32 {
    run(false, |context| {
        if !matches!(scope, "user" | "repo" | "project") {
            return Err("scope must be user, project, or repo".into());
        }
        let mut changes = Vec::new();
        let mut removed = 0usize;
        if scope != "repo" {
            let (path, before, mut store) = read_store(&context.config)?;
            let matches = store
                .matching_unrevoked(pattern, |grant_scope, own| {
                    removal_rule_matches(own, rule)
                        && match (grant_scope, scope) {
                            (GrantScope::User, "user") => true,
                            (GrantScope::Project { project }, "project") => {
                                Some(project) == context.project.as_ref()
                            }
                            _ => false,
                        }
                })
                .map_err(matching_grant_error)?;
            let mut revoked = Vec::with_capacity(matches.len());
            for (index, mut grant) in matches {
                grant.revoked_at = Some(utc::rfc3339(Timestamp::now()));
                store.replace(index, &grant)?;
                revoked.push(index);
                removed += 1;
            }
            if removed > 0 {
                fit_revocations(&mut store, &revoked);
                changes.push((
                    path,
                    context.config.clone(),
                    before,
                    serde_json::to_value(store).unwrap(),
                ));
            }
        }
        if scope != "project" {
            let (path, root) = legacy_path(context, scope)?;
            let before = read_text(&path)?;
            if before.is_some() {
                let mut document = legacy_document(before.as_deref())?;
                let entries = document["entries"].as_array_mut().unwrap();
                let len = entries.len();
                entries.retain(|entry| {
                    !(entry["pattern"].as_str() == Some(pattern)
                        && removal_rule_matches(entry["rule_id"].as_str(), rule))
                });
                let count = len - entries.len();
                removed += count;
                if count > 0 {
                    changes.push((path, root, before, document));
                }
            }
        }
        if removed == 0 {
            return Err("no matching trust grant found".into());
        }
        let operation_id = perform(context, OperationKind::RevokeTrust, changes)?;
        context.refresh();
        Ok(
            json!({"schema_version":1,"kind":"trust_removal","state":"completed","removed":removed,"operation_id":operation_id,"remaining_grants":remaining(context,pattern,rule)?}),
        )
    })
}

/// Revoked records stay as tombstones this long, so a retried `trust revoke`
/// or `trust explain <id>` still resolves them; later `trust gc` prunes them.
const REVOKED_RETENTION_DAYS: u32 = 30;
/// `trust gc` compacts the grant store to at most this size (three quarters
/// of the read cap) by also pruning the oldest younger tombstones.
const STORE_COMPACT_BYTES: usize = trust_grants::STORE_READ_CAP as usize / 4 * 3;

/// Raw records `trust gc` keeps, and how many it pruned. Among the selected
/// valid grants it prunes expired ones and revocations older than the
/// retention window; while the store is still above [`STORE_COMPACT_BYTES`]
/// it also prunes the oldest remaining revocations. Active grants and
/// undecodable records are never pruned.
fn prune_grants(
    store: &TrustGrantStore,
    now: Timestamp,
    selected: impl Fn(&TrustGrant) -> bool,
) -> (Vec<Value>, usize) {
    let now = utc::GrantDeadline::from(now);
    let mut keep = Vec::new();
    let mut tombstones = Vec::new();
    let mut pruned = 0usize;
    for (raw, decoded) in store.grants.iter().zip(store.records()) {
        let Some(grant) = decoded.ok().filter(|grant| selected(grant)) else {
            keep.push(Some(raw.clone()));
            continue;
        };
        if matches!(
            trust_grants::expiry(grant.expires_at.as_deref(), now),
            Expiry::Expired
        ) {
            pruned += 1;
            continue;
        }
        let revoked = grant
            .revoked_at
            .as_deref()
            .and_then(|value| value.parse::<utc::GrantDeadline>().ok());
        match revoked {
            Some(revoked)
                if revoked
                    .checked_add_elapsed_days(REVOKED_RETENTION_DAYS)
                    .is_some_and(|end| end <= now) =>
            {
                pruned += 1;
            }
            Some(revoked) => {
                tombstones.push((revoked, keep.len()));
                keep.push(Some(raw.clone()));
            }
            None => keep.push(Some(raw.clone())),
        }
    }
    let size = |records: &[Option<Value>]| {
        let grants: Vec<&Value> = records.iter().flatten().collect();
        serde_json::to_string_pretty(
            &json!({"schema_version":store.schema_version,"grants":grants}),
        )
        .map_or(usize::MAX, |text| text.len())
    };
    let mut excess = size(&keep).saturating_sub(STORE_COMPACT_BYTES);
    if excess > 0 {
        tombstones.sort();
        for (_, index) in tombstones {
            if excess == 0 {
                break;
            }
            // A record's standalone size never exceeds what removing it
            // saves from the indented store, so this cannot undershoot.
            let saved = keep[index]
                .take()
                .and_then(|raw| serde_json::to_string_pretty(&raw).ok())
                .map_or(0, |text| text.len());
            excess = excess.saturating_sub(saved);
            pruned += 1;
        }
    }
    (keep.into_iter().flatten().collect(), pruned)
}

pub fn gc(scope: &str, json_output: bool) -> i32 {
    run(json_output, |context| {
        if !matches!(scope, "user" | "repo" | "project" | "all") {
            return Err("scope must be user, project, repo, or all".into());
        }
        let mut changes = Vec::new();
        let mut pruned = 0usize;
        if scope != "repo" {
            let (path, before, mut store) = read_store(&context.config)?;
            let (keep, count) = prune_grants(&store, Timestamp::now(), |grant| {
                scope == "all"
                    || match (&grant.scope, scope) {
                        (GrantScope::User, "user") => true,
                        (GrantScope::Project { project }, "project") => {
                            Some(project) == context.project.as_ref()
                        }
                        _ => false,
                    }
            });
            if count > 0 {
                pruned += count;
                store.grants = keep;
                changes.push((
                    path,
                    context.config.clone(),
                    before,
                    serde_json::to_value(store).unwrap(),
                ));
            }
        }
        for selected in ["user", "repo"] {
            if scope != "all" && scope != selected {
                continue;
            }
            let Ok((path, root)) = legacy_path(context, selected) else {
                if scope == "all" {
                    continue;
                }
                return Err("not inside a Git repository".into());
            };
            let before = read_text(&path)?;
            if before.is_none() {
                continue;
            }
            let mut document = legacy_document(before.as_deref())?;
            let entries = document["entries"].as_array_mut().unwrap();
            let len = entries.len();
            entries.retain(|entry| {
                !matches!(
                    trust_grants::expiry_value(entry.get("ttl_expires"), Timestamp::now()),
                    Expiry::Expired
                )
            });
            let count = len - entries.len();
            pruned += count;
            if count > 0 {
                changes.push((path, root, before, document));
            }
        }
        if changes.is_empty() {
            return Ok(
                json!({"schema_version":1,"kind":"trust_gc","state":"unchanged","pruned":0}),
            );
        }
        let operation_id = perform(context, OperationKind::RevokeTrust, changes)?;
        Ok(
            json!({"schema_version":1,"kind":"trust_gc","state":"completed","operation_id":operation_id,"pruned":pruned}),
        )
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use jiff::SignedDuration;
    use tirith_test_support::GlobalStateGuard;

    fn saved() -> TrustGrantStore {
        read_store(&tirith_core::policy::config_dir().unwrap())
            .unwrap()
            .2
    }

    #[test]
    fn service_prepares_without_applying_and_retries_preserve_the_original_plan() {
        let state = GlobalStateGuard::new().unwrap();
        let id = uuid::Uuid::new_v4().to_string();
        let request = |pattern: &str| {
            TrustChange::Add(AddGrantRequest {
                pattern: pattern.into(),
                rule: Some("shortened_url".into()),
                ttl: Some("1h".into()),
                permanent: false,
                broad: false,
                all_rules: false,
                reason: None,
                scope: GrantTarget::User,
            })
        };
        let mut service = TrustService::capture(state.roots().cwd.to_str()).unwrap();
        let first = service
            .prepare(&id, request("https://mirror.example/x"))
            .unwrap();
        assert_eq!(first["operation"]["state"], "planned");
        assert_eq!(first["operation"]["operation_id"], id);
        assert_eq!(first["applied"], false);
        assert!(!service
            .context
            .config
            .join(trust_grants::STORE_FILE)
            .exists());
        let retry = service
            .prepare(&id, request("https://mirror.example/x"))
            .unwrap();
        assert_eq!(first["operation"], retry["operation"]);
        assert!(service
            .prepare(&id, request("https://other.example/x"))
            .is_err());
        assert!(service.list(None, true, "all").unwrap()["grants"]
            .as_array()
            .unwrap()
            .is_empty());
    }

    #[test]
    fn empty_migration_retry_keeps_its_durable_noop_after_legacy_drift() {
        let state = GlobalStateGuard::new().unwrap();
        let id = uuid::Uuid::new_v4().to_string();
        let mut service = TrustService::capture(state.roots().cwd.to_str()).unwrap();
        let first = service.prepare(&id, TrustChange::MigrateUser).unwrap();
        assert_eq!(first["operation"]["state"], "completed");
        assert_eq!(first["operation"]["no_op"], true);
        assert!(first["operation"]["steps"].as_array().unwrap().is_empty());
        let config = tirith_core::policy::config_dir().unwrap();
        std::fs::create_dir_all(&config).unwrap();
        let legacy = json!({"version":1,"entries":[{"pattern":"https://mirror.example/later","rule_id":"shortened_url"}]}).to_string();
        std::fs::write(config.join("trust.json"), &legacy).unwrap();
        let mut retry_service = TrustService::capture(state.roots().cwd.to_str()).unwrap();
        let retry = retry_service
            .prepare(&id, TrustChange::MigrateUser)
            .unwrap();
        assert_eq!(first["operation"], retry["operation"]);
        assert_eq!(
            std::fs::read_to_string(config.join("trust.json")).unwrap(),
            legacy
        );
        assert!(!config.join(trust_grants::STORE_FILE).exists());
        assert!(retry_service
            .prepare(
                &id,
                TrustChange::Revoke {
                    id: uuid::Uuid::new_v4().to_string()
                }
            )
            .is_err());
    }

    #[test]
    fn revoked_grant_retry_cannot_become_a_new_revocation_after_state_drift() {
        let state = GlobalStateGuard::new().unwrap();
        let config = tirith_core::policy::config_dir().unwrap();
        std::fs::create_dir_all(&config).unwrap();
        let mut grant = TrustGrant {
            id: uuid::Uuid::new_v4().to_string(),
            pattern: "https://mirror.example/revoked".into(),
            rule_id: Some("shortened_url".into()),
            scope: GrantScope::User,
            created_at: utc::rfc3339(Timestamp::now()),
            expires_at: None,
            revoked_at: Some(utc::rfc3339(Timestamp::now())),
            reason: None,
        };
        let write = |grant: &TrustGrant| {
            let mut store = TrustGrantStore::default();
            store.insert(grant).unwrap();
            std::fs::write(
                config.join(trust_grants::STORE_FILE),
                serde_json::to_vec(&store).unwrap(),
            )
            .unwrap();
        };
        write(&grant);
        let id = uuid::Uuid::new_v4().to_string();
        let mut service = TrustService::capture(state.roots().cwd.to_str()).unwrap();
        let first = service
            .prepare(
                &id,
                TrustChange::Revoke {
                    id: grant.id.clone(),
                },
            )
            .unwrap();
        assert_eq!(first["operation"]["state"], "completed");
        assert_eq!(first["operation"]["no_op"], true);
        grant.revoked_at = None;
        write(&grant);
        let mut retry_service = TrustService::capture(state.roots().cwd.to_str()).unwrap();
        let retry = retry_service
            .prepare(
                &id,
                TrustChange::Revoke {
                    id: grant.id.clone(),
                },
            )
            .unwrap();
        assert_eq!(first["operation"], retry["operation"]);
        assert!(saved().decode(0).unwrap().revoked_at.is_none());
        assert!(retry_service
            .prepare(
                &id,
                TrustChange::Revoke {
                    id: uuid::Uuid::new_v4().to_string()
                }
            )
            .is_err());
    }

    #[test]
    fn undo_of_first_grant_restores_an_empty_readable_store() {
        let state = GlobalStateGuard::new().unwrap();
        let id = uuid::Uuid::new_v4().to_string();
        let mut service = TrustService::capture(state.roots().cwd.to_str()).unwrap();
        service
            .prepare(
                &id,
                TrustChange::Add(AddGrantRequest {
                    pattern: "https://mirror.example/x".into(),
                    rule: Some("shortened_url".into()),
                    ttl: Some("1h".into()),
                    permanent: false,
                    broad: false,
                    all_rules: false,
                    reason: None,
                    scope: GrantTarget::User,
                }),
            )
            .unwrap();
        let writer = MutationService::current().unwrap();
        writer.apply(&id, &service.context.snapshot).unwrap();
        let refreshed = service.context.snapshot.refresh_runtime();
        writer.undo(&id, &refreshed).unwrap();
        let mut after = TrustService::capture(state.roots().cwd.to_str()).unwrap();
        assert!(after.list(None, true, "all").unwrap()["grants"]
            .as_array()
            .unwrap()
            .is_empty());
        assert!(saved().grants.is_empty());
        assert!(!after
            .context
            .snapshot
            .policy
            .is_allowlisted_for_rule("shortened_url", "https://mirror.example/x"));
    }

    #[test]
    fn typed_add_expiry_and_revocation_keep_one_id_and_reveal_broader_trust() {
        let _state = GlobalStateGuard::new().unwrap();
        let target = "https://mirror.example/install.sh";
        assert_eq!(
            add(
                target,
                Some("pipe_to_interpreter"),
                None,
                true,
                false,
                false,
                None,
                "user",
                true
            ),
            0
        );
        let original = saved().decode(0).unwrap();
        assert!(original.expires_at.is_none());
        assert_eq!(change_expiry(&original.id, Some("1h"), false, true), 0);
        assert_eq!(saved().grants.len(), 1);
        let timed = saved().decode(0).unwrap();
        assert_eq!(timed.id, original.id);
        assert!(timed.expires_at.is_some());
        assert_eq!(
            change_expiry(&original.id, Some("99999999999999h"), false, true),
            1
        );
        assert_eq!(saved().decode(0).unwrap(), timed);
        assert_eq!(
            add(
                target,
                Some("PIPE_TO_INTERPRETER"),
                Some("1h"),
                false,
                false,
                false,
                None,
                "user",
                true
            ),
            0
        );
        assert_eq!(
            saved().grants.len(),
            1,
            "rule matching must use enforcement's case-insensitive identity"
        );
        assert_eq!(saved().decode(0).unwrap().id, original.id);
        assert_eq!(
            add(
                "mirror.example",
                None,
                Some("7d"),
                false,
                true,
                true,
                None,
                "user",
                true
            ),
            0
        );
        assert_eq!(revoke(&original.id, true), 0);
        let context = Context::capture().unwrap();
        let remaining = remaining(&context, target, Some("pipe_to_interpreter")).unwrap();
        assert!(remaining
            .iter()
            .any(|row| row["pattern"] == "mirror.example" && row["rule_id"].is_null()));
        assert!(!saved()
            .applicable(None, Timestamp::now())
            .iter()
            .any(|grant| grant.id == original.id));
        assert_eq!(change_expiry(&original.id, Some("1d"), false, true), 1);
    }

    #[test]
    fn prior_grant_ttl_shortening_refuses_unsupported_creation_before_writing() {
        let _state = GlobalStateGuard::new().unwrap();
        let config = tirith_core::policy::config_dir().unwrap();
        std::fs::create_dir_all(&config).unwrap();
        let path = config.join(trust_grants::STORE_FILE);
        let target = "https://mirror.example/install.sh";
        let mut prior = user_grant(target, Some("shortened_url"));
        let live = user_grant(target, Some("pipe_to_interpreter"));
        let shorten = |rule| {
            add_value(
                &mut Context::capture().unwrap(),
                target,
                Some(rule),
                Some("1h"),
                false,
                false,
                false,
                None,
                "user",
            )
        };
        for created in ["2016-12-31T23:59:61Z", "9999-12-31T23:59:59-00:01", "bad"] {
            prior.created_at = created.into();
            let before = serde_json::to_vec(&json!({
                "schema_version": trust_grants::STORE_VERSION, "grants": [prior, live]
            }))
            .unwrap();
            std::fs::write(&path, &before).unwrap();
            let error = shorten("SHORTENED_URL").unwrap_err();
            assert!(error.contains("invalid or unsupported creation timestamp"));
            assert!(!error.contains(target));
            assert_eq!(std::fs::read(&path).unwrap(), before);
            assert!(!tirith_core::policy::state_dir()
                .unwrap()
                .join("operations")
                .exists());
        }
        let changed = shorten("PIPE_TO_INTERPRETER").unwrap();
        assert_eq!(changed["grant_id"], live.id);
        let store = saved();
        assert_eq!(store.grants.len(), 2);
        assert_eq!(store.grants[0], json!(prior));
        assert!(store.find(&live.id).unwrap().1.expires_at.is_some());

        for created in ["2016-12-31T23:59:60Z", "9999-12-31T23:59:59Z"] {
            prior.created_at = created.into();
            write_grants(&[prior.clone(), live.clone()]);
            let changed = shorten("SHORTENED_URL").unwrap();
            assert_eq!(changed["grant_id"], prior.id);
            let store = saved();
            let timed = store.find(&prior.id).unwrap().1;
            assert_eq!(timed.created_at, created);
            assert!(timed.expires_at.is_some());
            assert_eq!(store.grants[1], json!(live));
        }
    }

    #[test]
    fn ambiguous_matching_grant_prevents_partial_removal_or_migration() {
        let _state = GlobalStateGuard::new().unwrap();
        let config = tirith_core::policy::config_dir().unwrap();
        std::fs::create_dir_all(&config).unwrap();
        let target = "https://mirror.example/install.sh";
        let legacy = json!({"version":1,"entries":[
            {"pattern":"https://mirror.example/earlier"},
            {"pattern":target,"ttl_expires":"2099-01-01T00:00:00Z"},
            {"pattern":target,"ttl_expires":"2099-02-01T00:00:00Z"}
        ]})
        .to_string();
        let path = config.join(trust_grants::STORE_FILE);
        let legacy_path = config.join("trust.json");
        std::fs::write(&legacy_path, &legacy).unwrap();
        let journal = tirith_core::policy::state_dir().unwrap().join("operations");
        for (prior, issue) in [
            (
                TrustGrant {
                    created_at: "9999-12-31T23:59:59-00:01".into(),
                    ..user_grant(target, None)
                },
                "invalid or unsupported creation timestamp",
            ),
            (
                TrustGrant {
                    expires_at: Some("9999-12-31T23:59:61Z".into()),
                    ..user_grant(target, None)
                },
                "invalid or unsupported expiry",
            ),
        ] {
            let grants = json!({"schema_version":trust_grants::STORE_VERSION,"grants":[
                {"pattern":"unrelated.example","scope":{"kind":"user"}},
                user_grant(target, None), prior
            ]})
            .to_string();
            std::fs::write(&path, &grants).unwrap();
            let error = migrate_value(&mut Context::capture().unwrap(), "user").unwrap_err();
            assert!(error.contains(issue), "{error}");
            assert!(!error.contains(target));
            assert_eq!(remove(target, None, "user"), 1);
            assert_eq!(std::fs::read_to_string(&path).unwrap(), grants);
            assert_eq!(std::fs::read_to_string(&legacy_path).unwrap(), legacy);
            assert!(!journal.exists());
        }
    }

    #[test]
    fn unsupported_operator_expiry_allows_only_explicit_id_repair_or_revocation() {
        let _state = GlobalStateGuard::new().unwrap();
        let invalid = |target| TrustGrant {
            expires_at: Some("9999-12-31T23:59:61Z".into()),
            ..user_grant(target, Some("shortened_url"))
        };
        let repair = invalid("https://mirror.example/repair");
        let revoke = invalid("https://mirror.example/revoke");
        write_grants(&[repair.clone(), revoke.clone()]);
        let mut context = Context::capture().unwrap();
        let error = add_value(
            &mut context,
            &repair.pattern,
            Some("SHORTENED_URL"),
            None,
            true,
            false,
            false,
            None,
            "user",
        )
        .unwrap_err();
        assert!(error.contains("invalid or unsupported expiry"));
        assert!(saved().applicable(None, Timestamp::now()).is_empty());
        change_expiry_value(&mut context, &repair.id, Some("1h"), false).unwrap();
        revoke_value(&mut context, &revoke.id).unwrap();
        let store = saved();
        assert_eq!(store.applicable(None, Timestamp::now())[0].id, repair.id);
        assert!(store.find(&revoke.id).unwrap().1.revoked_at.is_some());
    }

    #[test]
    fn unsupported_legacy_expiry_requires_repair_instead_of_repeated_migration() {
        let _state = GlobalStateGuard::new().unwrap();
        let config = tirith_core::policy::config_dir().unwrap();
        std::fs::create_dir_all(&config).unwrap();
        let target = "https://mirror.example/private";
        let deadline = "9999-12-31T23:59:61Z";
        let invalid = json!({"pattern":target,"rule_id":"SHORTENED_URL",
            "ttl_expires":deadline,"future":{"preserve":true}});
        let legacy = json!({"version":1,"entries":[invalid]}).to_string();
        let path = config.join("trust.json");
        std::fs::write(&path, &legacy).unwrap();
        let add = || {
            add_value(
                &mut Context::capture().unwrap(),
                target,
                Some("shortened_url"),
                Some("1h"),
                false,
                false,
                false,
                None,
                "user",
            )
            .unwrap_err()
        };
        let error = add();
        assert!(error.contains("invalid or unsupported expiry"));
        assert!(error.contains("repair") && error.contains("trust.json"));
        for private in [target, deadline, "SHORTENED_URL", "migrate", "grant ID"] {
            assert!(!error.contains(private), "{error}");
        }
        let result = migrate_value(&mut Context::capture().unwrap(), "user").unwrap();
        assert_eq!(result["state"], "unchanged");
        assert_eq!(result["migrated_ids"], json!([]));
        assert_eq!(result["skipped"][0]["state_reason"], "invalid_expiry");
        assert_eq!(result["skipped"][0]["requires_migration"], false);
        assert_eq!(add(), error);
        assert_eq!(std::fs::read_to_string(&path).unwrap(), legacy);
        assert!(!config.join(trust_grants::STORE_FILE).exists());
        assert!(!tirith_core::policy::state_dir()
            .unwrap()
            .join("operations")
            .exists());

        // A migratable first match must not hide the invalid duplicate.
        let mixed = json!({"version":1,"entries":[
            {"pattern":target,"rule_id":"shortened_url"}, invalid
        ]});
        std::fs::write(&path, mixed.to_string()).unwrap();
        assert_eq!(add(), error);
    }

    #[test]
    fn migration_keeps_repeated_user_identities_and_ignores_unrelated_invalid_records() {
        let _state = GlobalStateGuard::new().unwrap();
        let config = tirith_core::policy::config_dir().unwrap();
        std::fs::create_dir_all(&config).unwrap();
        let target = "https://mirror.example/repeated";
        let deadlines = ["2099-01-01T00:00:00Z", "2099-02-01T01:00:00+01:00"];
        let rules = ["shortened_url", "SHORTENED_URL"];
        let unknown = json!({"future":{"preserve":true}});
        let legacy = json!({"version":1,"entries":[
            {"pattern":target,"rule_id":rules[0],"ttl_expires":deadlines[0]},
            unknown,
            {"pattern":target,"rule_id":rules[1],"ttl_expires":deadlines[1]}
        ]});
        let path = config.join("trust.json");
        std::fs::write(&path, legacy.to_string()).unwrap();
        let revoked = TrustGrant {
            expires_at: Some("9999-12-31T23:59:61Z".into()),
            revoked_at: Some("2026-01-01T00:00:00Z".into()),
            ..user_grant(target, Some(rules[0]))
        };
        let records = json!([
            {"pattern":target,"rule_id":"other","scope":{"kind":"user"}},
            {"pattern":target,"scope":{"kind":"user"}},
            revoked
        ]);
        let original = json!({"schema_version":trust_grants::STORE_VERSION,"grants":records});
        std::fs::write(config.join(trust_grants::STORE_FILE), original.to_string()).unwrap();
        let result = migrate_value(&mut Context::capture().unwrap(), "user").unwrap();
        let ids = result["migrated_ids"].as_array().unwrap();
        assert_eq!(ids.len(), 2);
        assert_ne!(ids[0], ids[1]);
        let store = saved();
        assert_eq!(&store.grants[..3], records.as_array().unwrap());
        for (index, id) in ids.iter().enumerate() {
            let (position, grant) = store.find(id.as_str().unwrap()).unwrap();
            assert_eq!(position, 3 + index);
            assert_eq!(grant.pattern, target);
            assert_eq!(grant.rule_id.as_deref(), Some(rules[index]));
            assert_eq!(grant.expires_at.as_deref(), Some(deadlines[index]));
        }
        let retained: Value = serde_json::from_slice(&std::fs::read(path).unwrap()).unwrap();
        assert_eq!(retained["entries"], json!([unknown]));
    }

    #[test]
    fn rule_and_broadness_opt_ins_precede_all_store_side_effects() {
        let _state = GlobalStateGuard::new().unwrap();
        assert_eq!(
            add(
                "https://mirror.example/x",
                None,
                None,
                false,
                false,
                false,
                None,
                "user",
                true
            ),
            1
        );
        assert_eq!(
            add(
                "mirror.example",
                Some("shortened_url"),
                None,
                false,
                false,
                false,
                None,
                "user",
                true
            ),
            1
        );
        assert!(!tirith_core::policy::config_dir()
            .unwrap()
            .join(trust_grants::STORE_FILE)
            .exists());
        assert!(!tirith_core::policy::state_dir()
            .unwrap()
            .join("operations")
            .exists());
    }

    #[test]
    fn project_grant_applies_only_to_enrolled_checkout_and_next_read_sees_removal() {
        let state = GlobalStateGuard::new().unwrap();
        std::fs::create_dir(state.roots().cwd.join(".git")).unwrap();
        let target = "https://mirror.example/x";
        assert_eq!(
            add(
                target,
                Some("shortened_url"),
                None,
                false,
                false,
                false,
                None,
                "project",
                true
            ),
            0
        );
        let snapshot = EffectivePolicySnapshot::resolve(None, ResolutionMode::Runtime);
        assert!(snapshot
            .policy
            .is_allowlisted_for_rule("shortened_url", target));
        let other = state.roots().cwd.join("nested");
        std::fs::create_dir_all(other.join(".git")).unwrap();
        let outside = EffectivePolicySnapshot::resolve(other.to_str(), ResolutionMode::Runtime);
        assert!(!outside
            .policy
            .is_allowlisted_for_rule("shortened_url", target));
        std::fs::remove_file(
            tirith_core::policy::config_dir()
                .unwrap()
                .join(trust_grants::STORE_FILE),
        )
        .unwrap();
        assert!(snapshot.revalidate_inputs().is_err());
        let refreshed = EffectivePolicySnapshot::resolve(None, ResolutionMode::Runtime);
        assert!(!refreshed
            .policy
            .is_allowlisted_for_rule("shortened_url", target));
    }

    #[test]
    fn malformed_expiry_agrees_across_legacy_display_and_runtime() {
        let _state = GlobalStateGuard::new().unwrap();
        let config = tirith_core::policy::config_dir().unwrap();
        std::fs::create_dir_all(&config).unwrap();
        let values = [
            json!("bad"),
            json!(42),
            json!(false),
            json!({}),
            json!("2099-01-01T00:00:00"),
            json!("2099-01-01T00:00:00Z[UTC]"),
            json!("2099-01-01T00:00:61Z"),
            json!("9999-12-31T23:59:59+24:00"),
        ];
        let entries: Vec<_> = values
            .iter()
            .enumerate()
            .map(|(i, expiry)| json!({"pattern":format!("https://mirror.example/{i}"),"ttl_expires":expiry}))
            .collect();
        std::fs::write(
            config.join("trust.json"),
            serde_json::to_vec(&json!({"version":1,"entries":entries})).unwrap(),
        )
        .unwrap();
        let context = Context::capture().unwrap();
        assert!(context.snapshot.policy.allowlist.is_empty());
        let records = rows(&context, "user").unwrap();
        assert_eq!(records.len(), values.len());
        for row in records {
            assert_eq!(row.state, GrantState::Invalid);
            let projected = row.project(&context);
            assert!(projected["expires_at"].is_null());
            assert_eq!(projected["state_reason"], "invalid_expiry");
            assert_eq!(
                human_expiry(&projected),
                "invalid or unsupported (inactive)"
            );
        }
    }

    #[test]
    fn listed_deadlines_distinguish_unsupported_permanent_and_timed_grants() {
        let _state = GlobalStateGuard::new().unwrap();
        let unsupported = "9999-12-31T23:59:61Z";
        let timed = "2099-01-01T00:00:00Z";
        let expired = "2016-12-31T23:59:60Z";
        write_grants(&[
            TrustGrant {
                expires_at: Some(unsupported.into()),
                ..user_grant("https://mirror.example/invalid", None)
            },
            user_grant("https://mirror.example/permanent", None),
            TrustGrant {
                expires_at: Some(timed.into()),
                ..user_grant("https://mirror.example/timed", None)
            },
            TrustGrant {
                expires_at: Some(expired.into()),
                ..user_grant("https://mirror.example/expired", None)
            },
        ]);
        let listed = list_value(&mut Context::capture().unwrap(), None, true, "user").unwrap();
        let grants = listed["grants"].as_array().unwrap();
        assert_eq!(grants[0]["state"], "invalid");
        assert_eq!(grants[0]["state_reason"], "invalid_expiry");
        assert!(grants[0]["expires_at"].is_null());
        assert!(!listed.to_string().contains(unsupported));
        assert_eq!(
            human_expiry(&grants[0]),
            "invalid or unsupported (inactive)"
        );
        assert_eq!(human_expiry(&grants[1]), "permanent");
        assert_eq!(human_expiry(&grants[2]), timed);
        assert_eq!(grants[3]["state"], "expired");
        assert_eq!(human_expiry(&grants[3]), expired);
    }

    #[test]
    fn leap_and_terminal_deadlines_survive_reporting_migration_and_pattern_edits() {
        let _state = GlobalStateGuard::new().unwrap();
        let unrelated = user_grant("https://mirror.example/untouched", None);
        write_grants(std::slice::from_ref(&unrelated));
        let cases = [
            (
                "https://mirror.example/leap",
                "2099-12-31T18:59:60.1250-05:00",
            ),
            ("https://mirror.example/limit", "9999-12-31T23:59:59Z"),
        ];
        let entries = cases.map(|(pattern, deadline)| {
            json!({"pattern":pattern,"rule_id":"shortened_url","ttl_expires":deadline})
        });
        let config = tirith_core::policy::config_dir().unwrap();
        std::fs::write(
            config.join("trust.json"),
            serde_json::to_vec(&json!({"version":1,"entries":entries})).unwrap(),
        )
        .unwrap();
        let mut context = Context::capture().unwrap();
        for (pattern, deadline) in cases {
            let explained = explain_value(&mut context, pattern, "user").unwrap();
            let row = &explained["matching_effective_grants"][0];
            assert_eq!(row["requires_migration"], true);
            assert_eq!(human_expiry(row), deadline);
        }

        let migrated = migrate_value(&mut context, "user").unwrap();
        let ids = migrated["migrated_ids"].as_array().unwrap();
        assert_eq!(ids.len(), cases.len());
        context.refresh();
        let mut expected = saved();
        assert_eq!(expected.grants[0], json!(unrelated));
        for ((pattern, deadline), id) in cases.into_iter().zip(ids) {
            let (index, mut grant) = expected.find(id.as_str().unwrap()).unwrap();
            assert_eq!(grant.pattern, pattern);
            assert_eq!(grant.expires_at.as_deref(), Some(deadline));
            let listed = list_value(&mut context, None, false, "user").unwrap();
            let row = &listed["grants"][index];
            assert_eq!(row["id"], *id);
            assert_eq!(row["state"], "effective");
            assert_eq!(human_expiry(row), deadline);
            let next = listed["next_expiry"].as_str().unwrap();
            assert_eq!(
                next.parse::<utc::GrantDeadline>().unwrap(),
                deadline.parse::<utc::GrantDeadline>().unwrap()
            );

            // Clearing the earlier deadline makes the terminal instant the next one.
            let changed = add_value(
                &mut context,
                pattern,
                Some("SHORTENED_URL"),
                None,
                true,
                false,
                false,
                None,
                "user",
            )
            .unwrap();
            assert_eq!(changed["grant_id"], *id);
            grant.expires_at = None;
            expected.grants[index] = json!(grant);
            assert_eq!(saved().grants, expected.grants);
        }
    }

    #[test]
    fn legacy_migration_preserves_expiry_scope_and_invalid_records_and_downgrade_is_narrower() {
        let _state = GlobalStateGuard::new().unwrap();
        let config = tirith_core::policy::config_dir().unwrap();
        std::fs::create_dir_all(&config).unwrap();
        let expiry = trust_grants::expiry_from_ttl("7d", Timestamp::now()).unwrap();
        std::fs::write(config.join("trust.json"), serde_json::to_vec(&json!({"version":1,"entries":[{"pattern":"https://mirror.example/x","rule_id":"shortened_url","ttl_expires":expiry},{"pattern":"https://invalid.example/x","ttl_expires":false}]})).unwrap()).unwrap();
        assert_eq!(migrate("user", true), 0);
        let legacy: Value =
            serde_json::from_str(&std::fs::read_to_string(config.join("trust.json")).unwrap())
                .unwrap();
        assert_eq!(legacy["entries"].as_array().unwrap().len(), 1);
        assert_eq!(legacy["entries"][0]["ttl_expires"], false);
        let grant = saved().decode(0).unwrap();
        assert_eq!(grant.expires_at.as_deref(), Some(expiry.as_str()));
        assert_eq!(grant.scope, GrantScope::User);
        let new: Value = serde_json::to_value(saved()).unwrap();
        assert!(new.get("entries").is_none());
        assert_eq!(migrate("user", true), 0);
        assert_eq!(saved().grants.len(), 1);
    }

    #[test]
    fn projection_redacts_content_without_destroying_ids_states_and_sources() {
        let _state = GlobalStateGuard::new().unwrap();
        let mut context = Context::capture().unwrap();
        context.patterns = CompiledCustomPatterns::new(&[".+".into()]);
        let grant = TrustGrant {
            id: uuid::Uuid::new_v4().to_string(),
            pattern: "https://mirror.example/private".into(),
            rule_id: Some("secret_rule".into()),
            scope: GrantScope::User,
            created_at: utc::rfc3339(Timestamp::now()),
            expires_at: None,
            revoked_at: None,
            reason: Some("private reason".into()),
        };
        let row = grant_row(&grant, &context).project(&context);
        assert_eq!(row["id"], grant.id);
        assert_eq!(row["state"], "effective");
        assert_eq!(row["source"], "operator_grant");
        let text = serde_json::to_string(&row).unwrap();
        for private in ["mirror.example", "secret_rule", "private reason"] {
            assert!(!text.contains(private));
        }
    }

    #[test]
    fn explain_resolves_private_grant_id_and_reports_broader_user_eligibility() {
        let state = GlobalStateGuard::new().unwrap();
        std::fs::create_dir_all(state.roots().cwd.join(".git")).unwrap();
        let config = tirith_core::policy::config_dir().unwrap();
        std::fs::create_dir_all(&config).unwrap();
        let project = ProjectIdentity::capture(state.roots().cwd.to_str()).unwrap();
        let selected = TrustGrant {
            id: uuid::Uuid::new_v4().to_string(),
            pattern: "https://mirror.example/private".into(),
            rule_id: Some("shortened_url".into()),
            scope: GrantScope::Project { project },
            created_at: utc::rfc3339(Timestamp::now()),
            expires_at: None,
            revoked_at: Some(utc::rfc3339(Timestamp::now())),
            reason: None,
        };
        let broader = TrustGrant {
            id: uuid::Uuid::new_v4().to_string(),
            pattern: "mirror.example".into(),
            rule_id: None,
            scope: GrantScope::User,
            revoked_at: None,
            ..selected.clone()
        };
        let store = TrustGrantStore {
            schema_version: trust_grants::STORE_VERSION,
            grants: vec![
                serde_json::to_value(&selected).unwrap(),
                serde_json::to_value(&broader).unwrap(),
            ],
        };
        std::fs::write(
            config.join(trust_grants::STORE_FILE),
            serde_json::to_vec(&store).unwrap(),
        )
        .unwrap();
        let mut context = Context::capture_at(state.roots().cwd.to_str()).unwrap();
        context.patterns = CompiledCustomPatterns::new(&[".+".into()]);
        let value = explain_value(&mut context, &selected.id, "project").unwrap();
        assert_eq!(value["selected_grant_id"], selected.id);
        assert_eq!(value["grants"][0]["state"], "revoked");
        assert_eq!(value["matching_effective_grants"][0]["id"], broader.id);
        assert_eq!(value["matching_effective_grants"][0]["scope"], "user");
        assert_eq!(value["semantics"], "trust_eligibility_only");
        assert_eq!(value["command_evaluated"], false);
        assert!(!value.to_string().contains("mirror.example"));
        assert!(explain_value(&mut context, &selected.id, "user").is_err());
    }

    fn user_grant(pattern: &str, rule: Option<&str>) -> TrustGrant {
        TrustGrant {
            id: uuid::Uuid::new_v4().to_string(),
            pattern: pattern.into(),
            rule_id: rule.map(str::to_string),
            scope: GrantScope::User,
            created_at: utc::rfc3339(Timestamp::now()),
            expires_at: None,
            revoked_at: None,
            reason: None,
        }
    }

    fn write_grants(grants: &[TrustGrant]) {
        let config = tirith_core::policy::config_dir().unwrap();
        std::fs::create_dir_all(&config).unwrap();
        let mut store = TrustGrantStore::default();
        for grant in grants {
            store.insert(grant).unwrap();
        }
        std::fs::write(
            config.join(trust_grants::STORE_FILE),
            serde_json::to_vec(&store).unwrap(),
        )
        .unwrap();
    }

    #[test]
    fn residual_trust_listings_include_rule_scoped_grants_for_any_rule_queries() {
        let _state = GlobalStateGuard::new().unwrap();
        let target = "https://mirror.example/install.sh";
        let all_rules = user_grant(target, None);
        let broad = user_grant("mirror.example", Some("pipe_to_interpreter"));
        write_grants(&[all_rules.clone(), broad.clone()]);
        let ids = |value: &Value| -> Vec<String> {
            value
                .as_array()
                .unwrap()
                .iter()
                .filter_map(|row| row["id"].as_str().map(str::to_string))
                .collect()
        };

        // Rows: `None` asks "any rule", a named rule compares case-insensitively.
        let context = Context::capture().unwrap();
        let row = grant_row(&broad, &context);
        assert!(row.matches(target, None));
        assert!(row.matches(target, Some("PIPE_TO_INTERPRETER")));
        assert!(!row.matches(target, Some("shortened_url")));

        // Revoking the all-rules grant still reports the rule-scoped broad grant.
        let revoked = revoke_value(&mut Context::capture().unwrap(), &all_rules.id).unwrap();
        assert_eq!(
            ids(&revoked["remaining_grants"]),
            vec![broad.id.clone()],
            "{revoked}"
        );
        // `trust remove` without --rule reports it too.
        let mut context = Context::capture().unwrap();
        assert_eq!(
            ids(&Value::Array(remaining(&context, target, None).unwrap())),
            vec![broad.id.clone()]
        );
        // `trust explain <url>` lists the broad grant that covers the URL.
        let explained =
            explain_value(&mut context, "https://mirror.example/other.sh", "all").unwrap();
        assert_eq!(
            ids(&explained["matching_effective_grants"]),
            vec![broad.id.clone()],
            "{explained}"
        );
        assert!(ids(&explained["grants"]).contains(&broad.id));
    }

    #[test]
    fn revocation_is_never_refused_by_the_store_size_cap() {
        let _state = GlobalStateGuard::new().unwrap();
        let config = tirith_core::policy::config_dir().unwrap();
        let store_path = config.join(trust_grants::STORE_FILE);
        let compact_len = |grants: &[TrustGrant]| {
            let mut store = TrustGrantStore::default();
            for grant in grants {
                store.insert(grant).unwrap();
            }
            serde_json::to_vec(&store).unwrap().len()
        };
        let cap = trust_grants::STORE_READ_CAP as usize;
        // Only active grants, written compactly (hand-edited, `jq -c`, config
        // management): just under the cap, so the indented form is far over
        // it and there is no room for a `revoked_at` tombstone either way.
        let mut grants = Vec::new();
        let mut estimate = compact_len(&[]);
        while estimate < cap - 4_000 {
            let grant = TrustGrant {
                reason: Some("x".repeat(100)),
                ..user_grant(
                    &format!("https://mirror.example/{}", grants.len()),
                    Some("shortened_url"),
                )
            };
            estimate += serde_json::to_vec(&grant).unwrap().len() + 1;
            grants.push(grant);
        }
        let pad = cap - 10 - compact_len(&grants);
        grants.last_mut().unwrap().reason = Some("x".repeat(100 + pad));
        assert_eq!(compact_len(&grants), cap - 10);
        let first = grants[0].clone();
        let second = grants[1].clone();
        let third = grants[2].clone();
        let present = |id: &str| {
            saved()
                .records()
                .into_iter()
                .flatten()
                .find(|grant| grant.id == id)
        };
        let effective = |target: &str| {
            let explained = explain_value(&mut Context::capture().unwrap(), target, "all").unwrap();
            // The target itself is still trusted by an effective grant.
            usize::from(
                explained["matching_effective_grants"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .any(|row| row["pattern"] == target),
            )
        };
        let size = || std::fs::metadata(&store_path).unwrap().len();

        // `trust remove` at the cap: the record is deleted instead of tombstoned.
        write_grants(&grants);
        assert_eq!(effective(&third.pattern), 1);
        assert_eq!(remove(&third.pattern, None, "user"), 0);
        assert!(present(&third.id).is_none());
        assert_eq!(effective(&third.pattern), 0);
        assert!(size() <= trust_grants::STORE_READ_CAP, "{}", size());

        // `trust revoke` at the cap, same store again.
        write_grants(&grants);
        let revoked = revoke_value(&mut Context::capture().unwrap(), &first.id).unwrap();
        assert_eq!(revoked["state"], "revoked", "{revoked}");
        assert!(
            present(&first.id).is_none(),
            "a revocation that cannot fit as a tombstone deletes the record"
        );
        assert_eq!(effective(&first.pattern), 0);
        assert!(size() <= trust_grants::STORE_READ_CAP, "{}", size());
        // With room again, a revocation keeps its tombstone.
        let revoked = revoke_value(&mut Context::capture().unwrap(), &second.id).unwrap();
        assert_eq!(revoked["state"], "revoked", "{revoked}");
        assert!(present(&second.id).unwrap().revoked_at.is_some());
        assert_eq!(effective(&second.pattern), 0);
        assert!(size() <= trust_grants::STORE_READ_CAP, "{}", size());

        // `trust gc` prunes an expired grant from the same compact store.
        // (Shorten the last reason by the bytes the expiry adds, so the
        // written store stays at cap - 10.)
        let mut expiring = grants.clone();
        expiring[3].expires_at = Some("2020-01-01T00:00:00Z".into());
        let grown = compact_len(&expiring) - (cap - 10);
        let last = expiring.last_mut().unwrap();
        let reason = last.reason.as_mut().unwrap();
        reason.truncate(reason.len() - grown);
        assert_eq!(compact_len(&expiring), cap - 10);
        write_grants(&expiring);
        assert_eq!(gc("user", true), 0);
        assert!(present(&expiring[3].id).is_none());
        assert!(present(&first.id).is_some());
        assert!(size() <= trust_grants::STORE_READ_CAP, "{}", size());

        // A compact legacy trust.json near the cap: `trust remove` succeeds.
        std::fs::remove_file(&store_path).unwrap();
        let legacy = config.join("trust.json");
        let entry = |index: usize| json!({"pattern":format!("https://legacy.example/{index}"),"rule_id":"shortened_url","added":"2026-01-01T00:00:00Z","source":"cli"});
        let mut entries = Vec::new();
        let mut estimate = 0;
        while estimate < cap - 1_000 {
            estimate += serde_json::to_vec(&entry(entries.len())).unwrap().len() + 1;
            entries.push(entry(entries.len()));
        }
        let written = serde_json::to_vec(&json!({"version":1,"entries":entries})).unwrap();
        assert!(written.len() <= cap, "{}", written.len());
        std::fs::write(&legacy, &written).unwrap();
        assert_eq!(effective("https://legacy.example/5"), 1);
        assert_eq!(remove("https://legacy.example/5", None, "user"), 0);
        assert_eq!(effective("https://legacy.example/5"), 0);
        assert_eq!(effective("https://legacy.example/6"), 1);
        let legacy_size = std::fs::metadata(&legacy).unwrap().len();
        assert!(legacy_size <= trust_grants::STORE_READ_CAP, "{legacy_size}");
    }

    #[test]
    fn remove_matches_rules_case_insensitively_like_add() {
        let _state = GlobalStateGuard::new().unwrap();
        let config = tirith_core::policy::config_dir().unwrap();
        let target = "https://mirror.example/install.sh";
        write_grants(&[user_grant(target, Some("pipe_to_interpreter"))]);
        std::fs::write(
            config.join("trust.json"),
            serde_json::to_vec(&json!({"version":1,"entries":[{"pattern":"https://mirror.example/legacy","rule_id":"shortened_url","added":"2026-01-01T00:00:00Z","source":"cli"}]})).unwrap(),
        )
        .unwrap();
        assert_eq!(remove(target, Some("PIPE_TO_INTERPRETER"), "user"), 0);
        assert!(saved().decode(0).unwrap().revoked_at.is_some());
        assert_eq!(
            remove(
                "https://mirror.example/legacy",
                Some("Shortened_URL"),
                "user"
            ),
            0
        );
        let legacy: Value =
            serde_json::from_str(&std::fs::read_to_string(config.join("trust.json")).unwrap())
                .unwrap();
        assert!(legacy["entries"].as_array().unwrap().is_empty());
        assert_eq!(remove(target, Some("shortened_url"), "user"), 1);
    }

    #[test]
    fn migration_skips_expired_and_blocklisted_legacy_entries() {
        let _state = GlobalStateGuard::new().unwrap();
        let config = tirith_core::policy::config_dir().unwrap();
        std::fs::create_dir_all(&config).unwrap();
        std::fs::write(
            config.join("policy.yaml"),
            "blocklist:\n  - blocked.example\n",
        )
        .unwrap();
        let active = trust_grants::expiry_from_ttl("7d", Timestamp::now()).unwrap();
        let blocked = json!({"pattern":"https://blocked.example/x","rule_id":"shortened_url"});
        std::fs::write(
            config.join("trust.json"),
            serde_json::to_vec(&json!({"version":1,"entries":[
                {"pattern":"https://mirror.example/active","rule_id":"shortened_url","ttl_expires":active},
                {"pattern":"https://mirror.example/expired","rule_id":"shortened_url","ttl_expires":"2020-01-01T00:00:00Z"},
                blocked,
            ]}))
            .unwrap(),
        )
        .unwrap();
        let mut context = Context::capture().unwrap();
        assert!(context
            .snapshot
            .policy
            .is_blocklisted("https://blocked.example/x"));
        let value = migrate_value(&mut context, "user").unwrap();
        assert_eq!(value["state"], "completed");
        assert_eq!(value["migrated_ids"].as_array().unwrap().len(), 1);
        assert_eq!(value["expired_dropped"], 1);
        assert_eq!(value["overridden_retained"], 1);
        assert_eq!(value["invalid_retained"], 0);
        let store = saved();
        assert_eq!(store.grants.len(), 1);
        assert_eq!(
            store.decode(0).unwrap().pattern,
            "https://mirror.example/active"
        );
        let legacy: Value =
            serde_json::from_str(&std::fs::read_to_string(config.join("trust.json")).unwrap())
                .unwrap();
        assert_eq!(legacy["entries"], json!([blocked]));
        // Only the retained blocklisted entry is left: a second run changes nothing.
        let again = migrate_value(&mut Context::capture().unwrap(), "user").unwrap();
        assert_eq!(again["state"], "unchanged");
        assert_eq!(saved().grants.len(), 1);
    }

    /// CORE-5: a 0.4.x `host/*` entry never matched. List, explain and migrate
    /// name the exact remedy instead of a generic "invalid" plus a pointer to
    /// a migration that leaves the entry behind, and nothing converts it to a
    /// broader grant on the operator's behalf.
    #[test]
    fn legacy_wildcard_entries_report_the_remedy_and_are_never_converted() {
        let _state = GlobalStateGuard::new().unwrap();
        let config = tirith_core::policy::config_dir().unwrap();
        std::fs::create_dir_all(&config).unwrap();
        let entries = json!({"version":1,"entries":[
            {"pattern":"registry.example.com/*","rule_id":"docker_untrusted_registry"},
            {"pattern":"https://cdn.example.org/team/*","rule_id":null},
            {"pattern":"*registry.example.net","rule_id":"docker_untrusted_registry"},
            {"pattern":"https://mirror.example/x","rule_id":"shortened_url"},
        ]});
        std::fs::write(
            config.join("trust.json"),
            serde_json::to_vec(&entries).unwrap(),
        )
        .unwrap();

        let mut context = Context::capture().unwrap();
        let listed = list_value(&mut context, None, true, "user").unwrap();
        let row = |pattern: &str| {
            listed["grants"]
                .as_array()
                .unwrap()
                .iter()
                .find(|row| row["pattern"] == pattern)
                .unwrap_or_else(|| panic!("{pattern}: {listed}"))
                .clone()
        };
        let registry = row("registry.example.com/*");
        assert_eq!(registry["state"], "invalid");
        assert_eq!(registry["state_reason"], "wildcard_never_matches");
        assert_eq!(registry["requires_migration"], false);
        let remedy = registry["remedy"].as_str().unwrap();
        assert!(
            remedy.contains(
                "`tirith trust remove 'registry.example.com/*' --rule 'docker_untrusted_registry' --scope user`"
            ),
            "{remedy}"
        );
        assert!(
            remedy.contains(
                "`tirith trust add 'registry.example.com' --broad --rule 'docker_untrusted_registry'`"
            ),
            "{remedy}"
        );
        let cdn = row("https://cdn.example.org/team/*");
        let remedy = cdn["remedy"].as_str().unwrap();
        assert!(
            remedy.contains("`tirith trust remove 'https://cdn.example.org/team/*' --scope user`"),
            "{remedy}"
        );
        assert!(
            remedy.contains("`tirith trust add 'cdn.example.org' --broad --rule RULE_ID`"),
            "{remedy}"
        );
        assert!(remedy.contains("--all-rules"), "{remedy}");
        let no_host = row("*registry.example.net");
        assert_eq!(no_host["state_reason"], "wildcard_never_matches");
        let remedy = no_host["remedy"].as_str().unwrap();
        assert!(
            remedy.contains("then trust the exact URL or image"),
            "{remedy}"
        );
        assert!(!remedy.contains("trust add"), "{remedy}");
        let valid = row("https://mirror.example/x");
        assert_eq!(valid["state"], "effective");
        assert_eq!(valid["requires_migration"], true);
        assert!(valid["remedy"].is_null());

        let explained = explain_value(&mut context, "registry.example.com/*", "all").unwrap();
        assert!(explained["grants"]
            .as_array()
            .unwrap()
            .iter()
            .any(|row| row["state_reason"] == "wildcard_never_matches"
                && row["remedy"].as_str().is_some()));
        assert!(explained["target_issue"]
            .as_str()
            .unwrap()
            .contains("'registry.example.com' with --broad"));
        let clean = explain_value(&mut context, "https://mirror.example/x", "all").unwrap();
        assert!(clean["target_issue"].is_null());

        let migrated = migrate_value(&mut context, "user").unwrap();
        assert_eq!(migrated["state"], "completed");
        assert_eq!(migrated["migrated_ids"].as_array().unwrap().len(), 1);
        assert_eq!(migrated["invalid_retained"], 3);
        let skipped = migrated["skipped"].as_array().unwrap();
        assert_eq!(skipped.len(), 3, "{migrated}");
        assert!(skipped.iter().all(|row| row["remedy"].as_str().is_some()));
        // Nothing was widened: the new store holds only the valid exact grant,
        // and the dead entries stay where the operator can remove them.
        let store = saved();
        assert_eq!(store.grants.len(), 1);
        assert_eq!(store.decode(0).unwrap().pattern, "https://mirror.example/x");
        let legacy: Value =
            serde_json::from_str(&std::fs::read_to_string(config.join("trust.json")).unwrap())
                .unwrap();
        assert_eq!(legacy["entries"].as_array().unwrap().len(), 3);

        // A repeat migration is a no-op that still names what it left behind.
        let again = migrate_value(&mut Context::capture().unwrap(), "user").unwrap();
        assert_eq!(again["state"], "unchanged");
        assert_eq!(again["skipped"].as_array().unwrap().len(), 3);
    }

    /// A pattern that output redaction changes cannot appear in a printed
    /// command: the remedy names the store to edit, and keeps the host grant.
    #[test]
    fn wildcard_remedy_never_prints_a_redacted_pattern_as_a_command() {
        let _state = GlobalStateGuard::new().unwrap();
        let config = tirith_core::policy::config_dir().unwrap();
        std::fs::create_dir_all(&config).unwrap();
        let entries = json!({"version":1,"entries":[
            {"pattern":"http://user:pw@mirror.example.net:8443/pkgs/*","rule_id":"plain_http_to_sink"},
            {"pattern":"registry.example.com/*","rule_id":"docker_untrusted_registry"},
        ]});
        std::fs::write(
            config.join("trust.json"),
            serde_json::to_vec(&entries).unwrap(),
        )
        .unwrap();
        let mut context = Context::capture().unwrap();
        let listed = list_value(&mut context, None, true, "user").unwrap();
        let rows = listed["grants"].as_array().unwrap();
        let credential = rows
            .iter()
            .find(|row| row["rule_id"] == "plain_http_to_sink")
            .unwrap_or_else(|| panic!("{listed}"));
        assert_eq!(credential["state_reason"], "wildcard_never_matches");
        let pattern = credential["pattern"].as_str().unwrap();
        assert!(!pattern.contains("pw"), "{pattern}");
        let remedy = credential["remedy"].as_str().unwrap();
        assert!(!remedy.contains("trust remove"), "{remedy}");
        assert!(!remedy.contains("pw"), "{remedy}");
        assert!(remedy.contains("trust.json"), "{remedy}");
        assert!(
            remedy.contains(
                "`tirith trust add 'mirror.example.net' --broad --rule 'plain_http_to_sink'`"
            ),
            "{remedy}"
        );
        // A pattern redaction leaves alone keeps the exact commands.
        let plain = rows
            .iter()
            .find(|row| row["pattern"] == "registry.example.com/*")
            .unwrap_or_else(|| panic!("{listed}"));
        assert!(plain["remedy"]
            .as_str()
            .unwrap()
            .contains("tirith trust remove 'registry.example.com/*'"));
    }

    /// Repository and policy rows get a remedy that fits where they live.
    #[test]
    fn wildcard_remedy_follows_the_entry_source() {
        let policy = Policy::default();
        let repo = legacy_row(
            &json!({"pattern":"registry.example.com/*","rule_id":"docker_untrusted_registry"}),
            "legacy_repo",
            "repo",
            &policy,
        );
        let remedy = repo.remedy.unwrap();
        assert!(
            remedy.contains(
                "`tirith trust remove 'registry.example.com/*' --rule 'docker_untrusted_registry' --scope repo`"
            ),
            "{remedy}"
        );
        // Repository content never gets a ready-made grant for its own host.
        assert!(!remedy.contains("trust add"), "{remedy}");
        assert!(!repo.requires_migration);
        let repo_list = legacy_row(
            &json!({"pattern":"registry.example.com/*"}),
            "repository_allowlist",
            "repo",
            &policy,
        );
        let remedy = repo_list.remedy.unwrap();
        assert!(
            remedy.contains("remove it from .tirith/allowlist"),
            "{remedy}"
        );
        assert!(!remedy.contains("'registry.example.com'"), "{remedy}");
        let resolved = legacy_row(
            &json!({"pattern":"registry.example.com/*"}),
            "resolved_policy",
            "policy",
            &policy,
        );
        let remedy = resolved.remedy.unwrap();
        assert!(
            remedy.contains("replace 'registry.example.com/*' with 'registry.example.com'"),
            "{remedy}"
        );
        assert!(!remedy.contains("tirith trust"), "{remedy}");
        // An invalid rule keeps the generic reason: the pattern is not the
        // only defect, so the host grant would not be the whole fix.
        let bad_rule = legacy_row(
            &json!({"pattern":"registry.example.com/*","rule_id":7}),
            "legacy_user",
            "user",
            &policy,
        );
        assert_eq!(bad_rule.state_reason, "invalid_pattern_or_rule");
        assert!(bad_rule.remedy.is_none());
        // A quote in a hand-edited pattern cannot break out of the command.
        let quoted = legacy_row(
            &json!({"pattern":"registry.example.com/it's/*","rule_id":"docker_untrusted_registry"}),
            "legacy_user",
            "user",
            &policy,
        );
        assert!(quoted
            .remedy
            .unwrap()
            .contains("remove 'registry.example.com/it'\\''s/*'"));
    }

    #[test]
    fn gc_honors_exact_stored_deadlines_and_retention_near_the_date_limit() {
        let store = TrustGrantStore::parse(
            br#"{"schema_version":1,"grants":[
                {"id":"00000000-0000-4000-8000-000000000001","scope":{"kind":"user"},
                 "pattern":"https://mirror.example/timed","created_at":"9999-12-01T00:00:00+00:00",
                 "expires_at":"9999-12-29T05:30:00.123456789+05:30"},
                {"id":"00000000-0000-4000-8000-000000000002","scope":{"kind":"user"},
                 "pattern":"https://mirror.example/revoked","created_at":"9999-11-01T00:00:00Z",
                 "revoked_at":"9999-12-01T00:00:00+00:00"}
            ]}"#,
        )
        .unwrap();
        let deadline = utc::parse_rfc3339("9999-12-29T00:00:00.123456789Z").unwrap();
        let before = deadline - SignedDuration::from_nanos(1);
        assert_eq!(store.applicable(None, before).len(), 1);
        assert_eq!(prune_grants(&store, before, |_| true).0, store.grants);
        assert!(store.applicable(None, deadline).is_empty());
        // The revocation is only 28 days old, even though adding 30 days to
        // its timestamp would exceed the representable date range.
        let (kept, pruned) = prune_grants(&store, deadline, |_| true);
        assert_eq!(pruned, 1);
        assert_eq!(kept, store.grants[1..]);
    }

    #[test]
    fn gc_keeps_leap_revocations_until_the_exact_elapsed_retention_boundary() {
        let mut revoked = user_grant("https://mirror.example/revoked", None);
        revoked.revoked_at = Some("2017-01-01T05:29:60.1250+05:30".into());
        let mut last = user_grant("https://mirror.example/last", None);
        last.revoked_at = Some("9999-12-31T23:59:59Z".into());
        let mut store = TrustGrantStore::default();
        store.insert(&revoked).unwrap();
        store.insert(&last).unwrap();
        let end = utc::parse_rfc3339("2017-01-30T23:59:59.125Z").unwrap();
        let tick = SignedDuration::from_nanos(1);
        let (kept, count) = prune_grants(&store, end - tick, |_| true);
        assert_eq!(count, 0);
        assert_eq!(kept, store.grants);
        for now in [end, end + tick, Timestamp::MAX] {
            let (kept, count) = prune_grants(&store, now, |_| true);
            assert_eq!(count, 1);
            assert_eq!(kept, [json!(last)]);
        }
    }

    #[test]
    fn compaction_orders_actual_revocations_not_their_retention_deadlines() {
        let mut store = TrustGrantStore::default();
        for revoked in [
            "2016-12-31T23:59:60Z",
            "2017-01-01T00:00:00Z",
            "2016-12-31T23:59:59.999999999Z",
        ] {
            let mut grant = user_grant("https://mirror.example/previous", None);
            grant.created_at = "2016-01-01T00:00:00Z".into();
            grant.revoked_at = Some(revoked.into());
            grant.reason = Some("x".repeat(STORE_COMPACT_BYTES / 3));
            store.insert(&grant).unwrap();
        }
        let now = utc::parse_rfc3339("2017-01-01T00:00:01Z").unwrap();
        let (kept, count) = prune_grants(&store, now, |_| true);
        assert_eq!(count, 1);
        assert_eq!(kept, store.grants[..2]);
    }

    #[test]
    fn gc_prunes_old_revocations_and_keeps_recent_tombstones_and_active_grants() {
        let _state = GlobalStateGuard::new().unwrap();
        let now = Timestamp::now();
        let ago = |days: u32| utc::rfc3339(now - SignedDuration::from_hours(24 * i64::from(days)));
        let active = user_grant("https://mirror.example/active", Some("shortened_url"));
        let recent = TrustGrant {
            revoked_at: Some(ago(1)),
            ..user_grant("https://mirror.example/recent", Some("shortened_url"))
        };
        let old = TrustGrant {
            revoked_at: Some(ago(REVOKED_RETENTION_DAYS + 1)),
            ..user_grant("https://mirror.example/old", Some("shortened_url"))
        };
        let expired = TrustGrant {
            expires_at: Some(ago(1)),
            ..user_grant("https://mirror.example/expired", Some("shortened_url"))
        };
        write_grants(&[active.clone(), recent.clone(), old, expired]);
        assert_eq!(gc("user", true), 0);
        let ids: Vec<String> = saved()
            .records()
            .into_iter()
            .map(|grant| grant.unwrap().id)
            .collect();
        assert_eq!(ids, vec![active.id.clone(), recent.id.clone()]);
        // A recent tombstone still answers an idempotent revoke.
        assert_eq!(revoke(&recent.id, true), 0);
        let stored: Value = serde_json::to_value(saved()).unwrap();
        assert!(
            stored.get("entries").is_none(),
            "0.4.2 readers must still see no global entries"
        );
    }

    #[test]
    fn near_cap_store_is_compacted_by_gc_and_never_written_past_the_read_cap() {
        let _state = GlobalStateGuard::new().unwrap();
        let now = Timestamp::now();
        let active = user_grant("https://mirror.example/active", Some("shortened_url"));
        let mut grants = vec![active.clone()];
        let mut serialized = 0usize;
        let mut minutes = 0i64;
        while serialized <= trust_grants::STORE_READ_CAP as usize - 2_000 {
            minutes += 1;
            let grant = TrustGrant {
                revoked_at: Some(utc::rfc3339(now - SignedDuration::from_mins(minutes))),
                reason: Some("x".repeat(400)),
                ..user_grant(
                    &format!("https://mirror.example/{minutes}"),
                    Some("shortened_url"),
                )
            };
            serialized += serde_json::to_string_pretty(&grant).unwrap().len() + 8;
            grants.push(grant);
        }
        write_grants(&grants);
        let config = tirith_core::policy::config_dir().unwrap();
        let before = std::fs::read(config.join(trust_grants::STORE_FILE)).unwrap();
        // An add that would push the store past its read cap is refused, untouched.
        let big = "x".repeat(4_000);
        let refused = add_value(
            &mut Context::capture().unwrap(),
            "https://mirror.example/new",
            Some("shortened_url"),
            None,
            true,
            false,
            false,
            Some(&big),
            "user",
        )
        .unwrap_err();
        assert!(refused.contains("1 MiB size limit"), "{refused}");
        assert_eq!(
            std::fs::read(config.join(trust_grants::STORE_FILE)).unwrap(),
            before
        );
        // gc keeps every tombstone younger than the retention window except
        // the oldest ones it needs to drop to get back under the compaction mark.
        assert_eq!(gc("all", true), 0);
        let size = std::fs::metadata(config.join(trust_grants::STORE_FILE))
            .unwrap()
            .len() as usize;
        assert!(size <= STORE_COMPACT_BYTES, "{size}");
        let kept = saved();
        let ids: Vec<String> = kept
            .records()
            .into_iter()
            .map(|grant| grant.unwrap().id)
            .collect();
        assert!(ids.contains(&active.id));
        assert!(ids.contains(&grants[1].id), "the newest tombstone is kept");
        assert!(
            !ids.contains(&grants.last().unwrap().id),
            "the oldest tombstone is pruned"
        );
        assert!(ids.len() < grants.len());
        assert_eq!(
            add(
                "https://mirror.example/new",
                Some("shortened_url"),
                None,
                true,
                false,
                false,
                None,
                "user",
                true
            ),
            0
        );
    }
}
