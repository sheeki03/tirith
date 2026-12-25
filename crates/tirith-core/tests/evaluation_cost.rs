//! Opt-in engine diagnostics shared by the timing and allocation harnesses.
//! Select benign, custom, dsl, policy, policy_parse, nested, budget, raw or alternate:
//! `TIRITH_BENCH_EVALUATION=nested cargo test -p tirith-core --release --test evaluation_cost -- --ignored --exact warm_probe --nocapture`.
//! The probe takes one warm sample per case. Use `--bench perf` for repeated
//! timings or `--bench resource_counts -- --samples 3` for instrumented counts.
//! These are not hook latencies; no command is executed or audit written.

use std::hint::black_box;
use tirith_core::engine::{self, AnalysisContext};
use tirith_core::extract::ScanContext;
use tirith_core::policy::Policy;
use tirith_core::policy_snapshot::EffectivePolicySnapshot;
use tirith_core::rules::custom::compile_rules;
use tirith_core::tokenize::ShellType;
use tirith_core::verdict::{Action, RuleId, Verdict};
use tirith_test_support::GlobalStateGuard;

const REGEX: &str = "custom_rules:
  - id: exact
    title: Exact command
    pattern: '^printf blue$'
    context: [exec]
";

fn with_dsl(base: &str, context: &str, uses_sudo: bool) -> String {
    format!(
        "{base}  - id: semantic
    title: Command control
    when: {{command.uses_sudo: {uses_sudo}}}
    context: [{context}]
"
    )
}

pub(crate) fn selected() -> Option<String> {
    std::env::var_os("TIRITH_BENCH_EVALUATION").map(|s| s.into_string().unwrap_or_default())
}

fn isolated_state() -> GlobalStateGuard {
    let mut state = GlobalStateGuard::new().expect("isolated evaluation fixture");
    for key in [
        "TIRITH",
        "TIRITH_SERVER_URL",
        "TIRITH_API_KEY",
        "TIRITH_ALLOW_HTTP",
        "SUDO_USER",
        "SUDO_UID",
        "SUDO_GID",
        "HTTP_PROXY",
        "http_proxy",
        "HTTPS_PROXY",
        "https_proxy",
        "ALL_PROXY",
        "all_proxy",
    ] {
        state.remove_env(key);
    }
    state.set_env("TIRITH_OFFLINE", "1");
    state.set_env("TIRITH_LOG", "0");
    std::fs::create_dir(state.roots().cwd.join(".git")).unwrap();
    state
}

enum Expected {
    Fast,
    Miss,
    Custom(&'static str),
    RawControl,
    DepthLimit,
}

// Check the intended path outside the timer. A dropped rule, a false fast
// exit or an unexpected gap must not turn into an apparent improvement.
fn pair(
    name: &str,
    ctx: &AnalysisContext,
    expected: Expected,
    measure: &mut impl FnMut(&str, &mut dyn FnMut()),
) {
    type Analyze = fn(&AnalysisContext) -> (Verdict, Policy);
    let (action, custom_id) = match expected {
        Expected::Fast | Expected::Miss => (Action::Allow, None),
        Expected::Custom(id) => (Action::Block, Some(id)),
        Expected::RawControl | Expected::DepthLimit => (Action::Block, None),
    };
    for (mode, analyze) in [
        ("ordinary", engine::analyze_returning_policy as Analyze),
        ("forced", engine::analyze_force_full_returning_policy),
    ] {
        let id = format!("evaluation/{name}/{mode}");
        let fast = mode == "ordinary" && matches!(expected, Expected::Fast);
        let (verdict, _) = analyze(ctx);
        assert_eq!(verdict.tier_reached, if fast { 1 } else { 3 }, "{id}");
        assert_eq!(verdict.action, action, "{id}");
        assert!(!verdict.bypass_honored, "{id}");
        let matched = verdict
            .findings
            .iter()
            .filter(|f| f.rule_id == RuleId::CustomRuleMatch)
            .map(|f| f.custom_rule_id.as_deref().expect("custom rule ID"));
        assert!(matched.eq(custom_id), "{id}");
        let has_rule = |rule| verdict.findings.iter().any(|f| f.rule_id == rule);
        assert_eq!(
            has_rule(RuleId::ControlChars),
            matches!(expected, Expected::RawControl),
            "{id}"
        );
        assert_eq!(
            has_rule(RuleId::AnalysisIncomplete),
            matches!(expected, Expected::DepthLimit),
            "{id}"
        );
        measure(&id, &mut || {
            black_box(analyze(black_box(ctx)));
        });
    }
}

fn exec_context(cwd: &str, input: &str) -> AnalysisContext {
    AnalysisContext {
        input: input.into(),
        shell: ShellType::Posix,
        scan_context: ScanContext::Exec,
        raw_bytes: None,
        interactive: true,
        cwd: Some(cwd.into()),
        file_path: None,
        repo_root: None,
        is_config_override: false,
        clipboard_html: None,
        card_ref: None,
        clipboard_source: tirith_core::clipboard::ClipboardSourceState::AbsentOrInvalid,
        python_inspect_inherited: false,
        cdpath_inherited: false,
        interactive_comments: true,
    }
}

fn install_policy(state: &GlobalStateGuard, yaml: &str) {
    let root = state.roots().policy.join(".tirith");
    std::fs::create_dir_all(&root).unwrap();
    std::fs::write(root.join("policy.yaml"), yaml).unwrap();
}

fn policy_parse_pair(measure: &mut impl FnMut(&str, &mut dyn FnMut())) {
    use std::fmt::Write as _;
    use tirith_core::custom_rule_dsl::WhenClause;

    let mut yaml = String::from("custom_rules:\n");
    for index in 0..128 {
        writeln!(
            yaml,
            "  - id: r{index}\n    title: test\n    context: [exec]\n    when: {{command.uses_sudo: true}}"
        )
        .unwrap();
    }

    // Only parsing and dropping the result belong inside each sample. Warm
    // and check both outcomes independently, including the late diagnostic.
    let mut sample = |name: &str, input: &str| {
        measure(name, &mut || {
            drop(black_box(Policy::try_parse_yaml(black_box(input))));
        });
    };
    {
        let policy = Policy::try_parse_yaml(&yaml).expect("128 valid semantic rules");
        assert_eq!(policy.custom_rules.len(), 128);
        for (index, rule) in policy.custom_rules.iter().enumerate() {
            assert_eq!(rule.id, format!("r{index}"));
            assert_eq!(rule.context, ["exec"]);
            assert_eq!(rule.when, Some(WhenClause::CommandUsesSudo(true)));
        }
    }
    sample("evaluation/policy/parse_128_valid", &yaml);

    yaml.push_str("    pattern: test\n");
    let error = Policy::try_parse_yaml(&yaml).expect_err("last rule has both pattern and when");
    assert!(error.contains("custom_rules[127] (id 'r127')"), "{error}");
    assert!(error.contains("has both"), "{error}");
    sample("evaluation/policy/parse_128_last_error", &yaml);
}

pub(crate) fn run(profile: &str, mut measure: impl FnMut(&str, &mut dyn FnMut())) {
    let state = isolated_state();
    let cwd = state.roots().cwd.to_str().expect("UTF-8 fixture path");
    let mut ctx = exec_context(cwd, "printf safe");
    let install = |yaml: &str| install_policy(&state, yaml);
    match profile {
        "benign" => pair("benign", &ctx, Expected::Fast, &mut measure),
        "custom" => {
            install(REGEX);
            pair("regex_miss", &ctx, Expected::Miss, &mut measure);
            ctx.input = "printf blue".into();
            pair("regex_hit", &ctx, Expected::Custom("exact"), &mut measure);
        }
        "dsl" => {
            // Keep command, context and rule ID fixed while changing only
            // eligibility, then the predicate. Never reuse the prior policy.
            let base = "custom_rules:\n";
            install(&with_dsl(base, "paste", true));
            pair("dsl_out_of_scope", &ctx, Expected::Fast, &mut measure);
            install(&with_dsl(base, "exec", true));
            pair("dsl_miss", &ctx, Expected::Miss, &mut measure);
            install(&with_dsl(base, "exec", false));
            pair("dsl_hit", &ctx, Expected::Custom("semantic"), &mut measure);
        }
        "policy_parse" => policy_parse_pair(&mut measure),
        "policy" => {
            install(&with_dsl(REGEX, "paste", false));
            // Discovery omits read-only overlays. The public runtime snapshot
            // includes them AND provenance capture. Neither is a subtractive
            // estimate of time spent inside the engine's private resolver.
            let policy = Policy::discover(Some(cwd));
            assert_eq!(compile_rules(&policy.custom_rules).len(), 2);
            let snapshot = EffectivePolicySnapshot::resolve_runtime_without_network(Some(cwd));
            assert_eq!(snapshot.policy.custom_rules.len(), 2);
            measure("evaluation/policy/discover", &mut || {
                black_box(Policy::discover(black_box(Some(cwd))));
            });
            measure("evaluation/policy/runtime_snapshot", &mut || {
                black_box(EffectivePolicySnapshot::resolve_runtime_without_network(
                    black_box(Some(cwd)),
                ));
            });
            measure("evaluation/policy/compile", &mut || {
                black_box(compile_rules(black_box(&policy.custom_rules)));
            });
            pair("policy/mixed_miss", &ctx, Expected::Miss, &mut measure);
            ctx.input = "printf blue".into();
            pair(
                "policy/mixed_hit",
                &ctx,
                Expected::Custom("exact"),
                &mut measure,
            );
        }
        "nested" => {
            install(REGEX);
            ctx.input = "sh -c 'printf safe'".into();
            pair("nested_miss", &ctx, Expected::Miss, &mut measure);
            ctx.input = "sh -c 'printf blue'".into();
            pair("nested_hit", &ctx, Expected::Custom("exact"), &mut measure);
        }
        "budget" => {
            install(REGEX);
            // Exercise the nested-body depth budget with a tiny input, not
            // the multi-megabyte shared scan-work exhaustion stress case.
            ctx.input = "echo $(printf safe)".into();
            pair("depth_within", &ctx, Expected::Miss, &mut measure);
            ctx.input = format!("{}printf safe{}", "echo $(".repeat(9), ")".repeat(9));
            pair("depth_limit", &ctx, Expected::DepthLimit, &mut measure);
        }
        "raw" => {
            ctx.input = "whoami".into();
            ctx.scan_context = ScanContext::Paste;
            ctx.raw_bytes = Some(ctx.input.as_bytes().to_vec());
            pair("paste_clean", &ctx, Expected::Fast, &mut measure);
            // Keep the harmless text identical; only the original bytes can
            // account for the control finding.
            ctx.raw_bytes.as_mut().unwrap().push(0xff);
            pair("paste_raw", &ctx, Expected::RawControl, &mut measure);
        }
        "alternate" => {
            install(REGEX);
            ctx.input = "echo ok #; sh -c 'printf blue'".into();
            pair("comments_on", &ctx, Expected::Miss, &mut measure);
            ctx.interactive_comments = false;
            pair(
                "comments_off",
                &ctx,
                Expected::Custom("exact"),
                &mut measure,
            );
        }
        _ => panic!("unknown evaluation diagnostic ID"),
    }
}

#[test]
fn resolved_shell_rechecks_the_nested_body_for_custom_rules() {
    let state = isolated_state();
    install_policy(&state, REGEX);
    let cwd = state.roots().cwd.to_str().unwrap();
    // The anchored rule can only match the body recovered from the literal
    // shell command, not the variable spelling or the whole rewritten line.
    for (input, action, expected) in [
        (r#"S=sh; "$S" -c 'printf safe'"#, Action::Allow, None),
        (
            r#"S=sh; "$S" -c 'printf blue'"#,
            Action::Block,
            Some("exact"),
        ),
    ] {
        let verdict = engine::analyze(&exec_context(cwd, input));
        assert_eq!(verdict.action, action, "{input}: {verdict:?}");
        let matches = verdict
            .findings
            .iter()
            .filter_map(|finding| finding.custom_rule_id.as_deref());
        assert!(matches.eq(expected), "{input}: {verdict:?}");
        assert!(
            verdict
                .findings
                .iter()
                .all(|finding| finding.rule_id != RuleId::AnalysisIncomplete),
            "{input}: {verdict:?}"
        );
    }
}

#[test]
#[ignore = "one-shot diagnostic; use the perf harness for timing comparisons"]
fn warm_probe() {
    run(selected().as_deref().unwrap_or("benign"), |id, work| {
        let start = std::time::Instant::now();
        work();
        println!("{id} warm_probe_ns={}", start.elapsed().as_nanos());
    });
}
