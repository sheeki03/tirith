//! Tier-1 admission is optional; collecting evidence and spending the shared
//! shell-work budget are not. Only the latter can feed the full rule pass.

use super::{collect_nested_executable_inputs, AnalysisContext, Policy, ScanContext, ShellType};
use crate::extract::{self, ExecutableBody};

pub(super) fn patterns(ctx: &AnalysisContext) -> bool {
    let regex = extract::tier1_scan_for_shell(&ctx.input, ctx.scan_context, ctx.shell);
    let sensitive = match ctx.scan_context {
        ScanContext::Exec => crate::sensitive_assets::tier1_sensitive_asset_candidate(&ctx.input),
        ScanContext::Paste | ScanContext::FileScan => {
            crate::sensitive_assets::tier1_sensitive_asset_candidate_deep(&ctx.input)
        }
    };
    regex || sensitive
}

pub(super) fn history_may_spend_work(ctx: &AnalysisContext) -> bool {
    // Both history readings recover heredocs. Deleting zsh's `!"` can
    // join two `<` bytes, so the raw input need not contain `<<`.
    let input = ctx.input.as_str();
    crate::history_expansion::applies(ctx.shell, ctx.scan_context, ctx.interactive)
        && (crate::history_expansion::may_seed_history(input)
            || (input.contains('\n') && (input.contains("<<") || input.contains("!\""))))
}

pub(super) fn body_triggered(nested: &[ExecutableBody], incomplete: bool) -> bool {
    incomplete
        || nested.iter().any(|body| {
            extract::tier1_scan_for_shell(&body.input, ScanContext::Exec, body.shell)
                || crate::sensitive_assets::tier1_sensitive_asset_candidate(&body.input)
        })
}

/// These lookups decide only whether admission is necessary. In particular,
/// they are not the canary, taint, manifest or clipboard checks themselves.
pub(super) fn other_triggers(ctx: &AnalysisContext, policy: &Policy, custom: bool) -> bool {
    // Custom matchers and Web3 aliases need not have any PATTERN_TABLE signal.
    let web3 = !policy.web3_guard.is_default();
    let canary = crate::canary::store_nonempty();
    let context_trigger = match ctx.scan_context {
        ScanContext::Exec => {
            let taint = crate::taint::store_nonempty();
            let card = ctx.card_ref.as_deref().is_some_and(|p| !p.is_empty());
            let manifest =
                crate::commands_manifest::CommandsManifest::exists_for(ctx.cwd.as_deref());
            // A skill's script runs through a plain `node` or `python3`, which
            // no pattern should slow down. Look for the skill instead.
            let skill = || crate::skills::may_apply(&ctx.input, ctx.cwd.as_deref());
            policy.exec_guard_enabled || taint || card || manifest || skill()
        }
        ScanContext::Paste => {
            // A custom seed or an obfuscated built-in can lack every coarse
            // keyword. The full pass still scans both raw and normalized text.
            let seeds = !policy.injection_seeds_custom.is_empty();
            let obfuscated = crate::deobfuscate::has_deobfuscation_candidate(&ctx.input);
            // Never reopen a source the caller already resolved as absent.
            let source = match &ctx.clipboard_source {
                crate::clipboard::ClipboardSourceState::Loaded(_) => true,
                crate::clipboard::ClipboardSourceState::Unread => {
                    crate::clipboard::source_file_nonempty()
                }
                crate::clipboard::ClipboardSourceState::AbsentOrInvalid => false,
            };
            seeds || obfuscated || source
        }
        ScanContext::FileScan => true,
    };
    custom || web3 || canary || context_trigger
}

/// Identity of one complete, required walk. A different reading (including a
/// literal rewrite) has its own backing slice. History's best-effort walks use
/// a different budget and never enter this slot.
struct Walk<'a> {
    input: &'a str,
    shell: ShellType,
    state: extract::ShellStateChange,
    work: usize,
}

/// One slot local to an analysis, including a separate one for a comment probe.
/// A hit saves parsing, not budget: later consumers must still see the same
/// remaining work. If the whole walk cannot fit, run the scanner normally so
/// its prefix findings, gaps and precise point of exhaustion are preserved.
#[derive(Default)]
pub(super) struct NestedInputs<'a, const EAGER: bool> {
    completed: Option<Walk<'a>>,
    bodies: Vec<ExecutableBody>,
}

impl<'a, const EAGER: bool> NestedInputs<'a, EAGER> {
    pub(super) fn scan(&mut self, input: &'a str, shell: ShellType) -> (&[ExecutableBody], bool) {
        let state = extract::enclosing_shell_state();
        let before = extract::remaining_scan_work();
        if let (Some(walk), Some(left)) = (&self.completed, before) {
            if std::ptr::eq(walk.input, input)
                && walk.shell == shell
                && walk.state == state
                && left >= walk.work
                && extract::charge_scan_work(walk.work)
            {
                return (&self.bodies, false);
            }
        }

        // On a view change or a short budget the old bodies cannot contribute
        // even a prefix. Release their strings before parsing the new view.
        self.bodies.clear();
        let (bodies, incomplete) = collect_nested_executable_inputs(input, shell);
        self.bodies = bodies;
        self.completed = if EAGER || incomplete {
            None
        } else {
            before
                .zip(extract::remaining_scan_work())
                .map(|(start, end)| Walk {
                    input,
                    shell,
                    state,
                    work: start - end,
                })
        };
        (&self.bodies, incomplete)
    }
}

/// Independent cold walk for the preview comparison. Keep unredacted
/// observations private to the engine, including in assertion failures.
#[cfg(test)]
impl super::ObservedAnalysis {
    pub(crate) fn capture_eager(ctx: &AnalysisContext, policy: &Policy) -> Self {
        let mut observed = None;
        super::analyze_with_observation::<true>(
            ctx,
            false,
            Some(policy),
            true,
            None,
            false,
            Some(&mut observed),
        );
        observed.expect("the forced, non-bypass pass must collect evidence")
    }

    pub(crate) fn assert_ordered_findings(left: &[super::Finding], right: &[super::Finding]) {
        assert_eq!(left.len(), right.len());
        for (index, (a, b)) in left.iter().zip(right).enumerate() {
            // Probe deduplication intentionally ignores matched command text.
            // Equivalent captures must preserve that text too.
            assert!(
                super::same_finding(a, b)
                    && a.evidence == b.evidence
                    && a.human_view == b.human_view
                    && a.agent_view == b.agent_view
                    && a.mitre_id == b.mitre_id,
                "ordered finding {index} changed"
            );
        }
    }

    pub(crate) fn assert_same_evidence(&self, other: &Self) {
        Self::assert_ordered_findings(&self.findings, &other.findings);
        assert!(self.manifest_allowed_match == other.manifest_allowed_match);
        assert_eq!(self.approval_policy_bound, other.approval_policy_bound);
        assert_eq!(self.extracted.len(), other.extracted.len());
        for (a, b) in self.extracted.iter().zip(&other.extracted) {
            assert!(a.raw == b.raw);
            assert_eq!(a.segment_index, b.segment_index);
            assert_eq!(a.in_sink_context, b.in_sink_context);
            assert!(
                serde_json::to_value(&a.parsed).unwrap()
                    == serde_json::to_value(&b.parsed).unwrap()
            );
        }
        match (&self.web3_decision, &other.web3_decision) {
            (Some(a), Some(b)) => {
                assert_eq!(a.action, b.action);
                assert!(a.approval_cause == b.approval_cause);
                Self::assert_ordered_findings(&a.findings, &b.findings);
            }
            (None, None) => {}
            _ => panic!("Web3 evidence availability changed"),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn inherited_state_and_child_shell_can_withdraw_a_proof() {
        let _budget = extract::ScanWorkScope::enter_for(1024);
        let mut nested = NestedInputs::<false>::default();
        let emitter = r#"eval "$(brew shellenv)""#;
        assert!(!nested.scan(emitter, ShellType::Posix).1);
        {
            let _state = extract::ShellStateScope::enter(extract::ShellStateChange {
                rebinds_commands: true,
                sets_variables: false,
            });
            assert!(nested.scan(emitter, ShellType::Posix).1);
        }
        let wrapper = r#"timeout 60 sh -c "echo $PATH""#;
        assert!(!nested.scan(wrapper, ShellType::Fish).1);
        assert!(nested.scan(wrapper, ShellType::Posix).1);
    }
}
