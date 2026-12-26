//! Direct CLI entry to the same personal setup plan used by local control.
pub fn run(
    shell: Option<&str>,
    profile: Option<&str>,
    agents: &[String],
    operation_id: Option<String>,
    dry_run: bool,
    plan_only: bool,
    json: bool,
) -> i32 {
    use super::setup::recommended::RecommendedSetup;
    use super::setup::shell_service::ShellKind;
    use tirith_core::protection_profiles::ProtectionProfile;
    let id = operation_id.unwrap_or_else(|| uuid::Uuid::new_v4().to_string());
    let _capture = tirith_core::policy::PolicyDiagnosticCapture::start();
    let result = (|| -> Result<serde_json::Value, String> {
        let shell = shell.map(ShellKind::parse).transpose()?;
        let profile = ProtectionProfile::parse(profile.unwrap_or("balanced"))
            .ok_or("unknown personal protection profile")?;
        if agents.iter().any(|agent| agent != "claude-code") {
            return Err("unknown selected agent".to_string());
        }
        if agents.len() > 1 {
            return Err(
                "duplicate agent selections are ambiguous; select each supported host once".into(),
            );
        }
        let cwd = std::env::current_dir().map_err(|_| "current project is unavailable")?;
        super::setup::recommended::prepare(
            &id,
            RecommendedSetup {
                shell,
                profile,
                claude_code: !agents.is_empty(),
            },
            cwd.to_str(),
            dry_run,
        )
    })();
    match result {
        Ok(value) => {
            if dry_run || plan_only {
                if json {
                    return if super::write_json_stdout(
                        &value,
                        "tirith setup: cannot write setup review",
                    ) {
                        0
                    } else {
                        1
                    };
                }
                print!("{}", preview_text(&value));
                if plan_only {
                    println!(
                        "To apply this saved plan:  tirith policy operation {id} --action apply"
                    );
                } else {
                    println!("To apply:  {}", apply_command(&value));
                }
                println!("For every detail, add --json.");
                return 0;
            }
            if !json {
                eprintln!("Applying personal setup operation {id}:");
                if let Some(steps) = value["operation"]["steps"].as_array() {
                    for step in steps {
                        eprintln!(
                            "  {}: {}",
                            tirith_core::output::sanitize_human_field(
                                step["description"].as_str().unwrap_or("Owned setup change"),
                                &[]
                            ),
                            tirith_core::output::sanitize_human_field(
                                step["target"]
                                    .as_str()
                                    .unwrap_or("[destination unavailable]"),
                                &[]
                            )
                        );
                    }
                }
            }
            let code = super::profile::operation(&id, "apply", json);
            if code == 0 && !json {
                eprint!("{}", finished_text(&id, &value));
            }
            code
        }
        Err(error) => {
            eprintln!(
                "tirith setup recommended: {}",
                tirith_core::output::sanitize_human_field(
                    &error,
                    &tirith_core::policy::captured_policy_dlp_patterns_or(&[])
                )
            );
            1
        }
    }
}

/// The preview, of a dry run or inside a saved plan.
fn preview(value: &serde_json::Value) -> &serde_json::Value {
    if value["preview"].is_object() {
        &value["preview"]
    } else {
        value
    }
}

fn planned_shell(value: &serde_json::Value) -> Option<&str> {
    preview(value)["shell"]["shell"]["shell"].as_str()
}

/// The preview for a person: what would change, in a few lines.
fn preview_text(value: &serde_json::Value) -> String {
    let value = preview(value);
    let clean = |text: &str| tirith_core::output::sanitize_human_field(text, &[]);
    let mut lines = vec!["Preview. Nothing was changed.".to_string()];
    for profile in value["shell"]["profiles"].as_array().into_iter().flatten() {
        let target = clean(profile["target"].as_str().unwrap_or("your start-up file"));
        lines.push(match profile["action"].as_str() {
            Some("unchanged") | None => format!("  Shell:    {target} already starts Tirith"),
            Some("preserve-manual") => {
                format!("  Shell:    keeps your own Tirith line in {target}")
            }
            Some("repair") => format!("  Shell:    repairs Tirith in {target}"),
            Some(_) => format!("  Shell:    adds Tirith to {target}"),
        });
    }
    let profile = clean(
        value["profile"]["selection"]["name"]
            .as_str()
            .unwrap_or("balanced"),
    );
    lines.push(format!(
        "  Policy:   saves the {profile} profile for your account"
    ));
    lines.push(match value["selected_agents"].as_array() {
        Some(agents) if !agents.is_empty() => {
            "  Agents:   checks the commands that Claude Code runs, in every project".to_string()
        }
        _ => "  Agents:   none (add `--agent claude-code` for Claude Code)".to_string(),
    });
    lines.push(String::new());
    lines.join("\n") + "\n"
}

fn apply_command(value: &serde_json::Value) -> String {
    let value = preview(value);
    let mut command = "tirith setup recommended".to_string();
    if let Some(shell) = planned_shell(value) {
        command.push_str(&format!(" --shell {shell}"));
    }
    if let Some(profile) = value["profile"]["selection"]["name"]
        .as_str()
        .filter(|name| *name != "balanced")
    {
        command.push_str(&format!(" --profile {profile}"));
    }
    for agent in value["selected_agents"].as_array().into_iter().flatten() {
        if let Some(agent) = agent.as_str() {
            command.push_str(&format!(" --agent {agent}"));
        }
    }
    command
}

/// What to do after the setup, and how to take it back.
fn finished_text(id: &str, value: &serde_json::Value) -> String {
    if value["operation"]["no_op"] == true {
        let mut text = "\nNothing changed. Everything was set up already.\n".to_string();
        if let Some(shell) = planned_shell(value) {
            text.push_str(&format!(
                "To take Tirith out of {shell}: `tirith setup shell --shell {shell} --remove`\n"
            ));
        }
        return text;
    }
    let mut text = String::from(
        "\nNext:\n  1. Open a new terminal. This one has not changed.\n  2. Run `tirith status` there.\n",
    );
    if tirith_core::threatdb::ThreatDb::cached().is_none() {
        text.push_str(
            "  3. Download the list of known malicious packages and sites: `tirith threat-db update`\n",
        );
    }
    text.push_str(&format!(
        "To see Tirith block a harmless test command: `tirith doctor --verify-shell`\n\
         To protect your coding agents: `tirith onboard` lists them.\n\
         To take this setup back: `tirith policy operation {id} --action undo`\n",
    ));
    text
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_preview_says_what_happens_to_the_start_up_file() {
        let line = |action: &str| {
            let value = serde_json::json!({"preview": {"shell": {"profiles": [
                {"target": "/home/me/.zshrc", "action": action}
            ]}}});
            preview_text(&value).lines().nth(1).unwrap().to_string()
        };
        assert_eq!(
            line("install"),
            "  Shell:    adds Tirith to /home/me/.zshrc"
        );
        assert_eq!(
            line("repair"),
            "  Shell:    repairs Tirith in /home/me/.zshrc"
        );
        assert_eq!(
            line("unchanged"),
            "  Shell:    /home/me/.zshrc already starts Tirith"
        );
        assert_eq!(
            line("preserve-manual"),
            "  Shell:    keeps your own Tirith line in /home/me/.zshrc"
        );
    }

    #[test]
    fn a_setup_that_changed_nothing_offers_no_undo_that_does_nothing() {
        let _shared_state = tirith_test_support::SharedStateGuard::acquire();
        let value = |no_op: bool| {
            serde_json::json!({
                "operation": {"no_op": no_op},
                "preview": {"shell": {"shell": {"shell": "zsh"}}},
            })
        };
        let nothing = finished_text("some-id", &value(true));
        assert!(nothing.contains("Nothing changed."), "{nothing}");
        assert!(nothing.contains("`tirith setup shell --shell zsh --remove`"));
        assert!(!nothing.contains("some-id"), "{nothing}");
        let done = finished_text("some-id", &value(false));
        assert!(done.contains("`tirith policy operation some-id --action undo`"));
    }
}
