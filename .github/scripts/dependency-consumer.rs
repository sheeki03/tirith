//! Cross-check Cargo's compiler artifacts against the fresh library, CLI or seeded API lock.
//! The CI adapter decodes TOML and JSON, then supplies tab-separated, single-line
//! records. This executable needs only the selected rustc, not a second graph.

use std::collections::HashSet;
use std::env;
use std::fs;
use std::process::ExitCode;

const PUBLIC: &str = "registry+https://github.com/rust-lang/crates.io-index";
const BINS: [&str; 3] = [
    "tirith",
    "tirith-threatdb-compile",
    "tirith-package-approval-authority",
];

const API: &str = "tirith-graph-consumer";
const DOWNSTREAM: &str = "downstream";

fn check(
    input: &str,
    version: &str,
    source: &str,
    checksum: &str,
    graph: Option<&str>,
) -> Result<(), &'static str> {
    let (root, root_version, root_features, targets): (_, _, _, &[&str]) = match graph {
        None | Some("cli-build") => ("tirith", version, r#"["default"]"#, &BINS),
        Some(DOWNSTREAM) => (DOWNSTREAM, "0.0.0", "[]", &[DOWNSTREAM]),
        Some("published") => (API, "0.0.0", r#"["published"]"#, &[API]),
        Some("supported" | "proposed") => (API, "0.0.0", "[]", &[API]),
        _ => return Err("unknown consumer graph"),
    };
    let consumer = format!("path+file://<temp>/consumer#{root}@{root_version}");
    let core = format!("{source}#tirith-core@{version}");
    let mut locked = HashSet::new();
    let root_kind = if root == DOWNSTREAM {
        r#"["lib"]"#
    } else {
        r#"["bin"]"#
    };
    let mut remaining = targets.iter().copied().collect::<HashSet<_>>();
    let mut library = false;
    let mut needs_build_script = graph == Some("cli-build");
    for line in input.lines() {
        let mut fields = line.split('\t');
        let (Some(record), Some(first), Some(second), Some(third), Some(last), None) = (
            fields.next(),
            fields.next(),
            fields.next(),
            fields.next(),
            fields.next(),
            fields.next(),
        ) else {
            return Err("malformed Cargo projection");
        };
        match record {
            "lock" => {
                let (name, resolved, registry, digest) = (first, second, third, last);
                let id = if name == root {
                    if resolved != root_version || !registry.is_empty() || !digest.is_empty() {
                        return Err("wrong consumer root");
                    }
                    consumer.clone()
                } else {
                    if digest.len() != 64
                        || !digest
                            .bytes()
                            .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
                        || digest.bytes().all(|b| b == b'0')
                    {
                        return Err("unchecksummed dependency");
                    }
                    if name == "tirith-core" {
                        if (resolved, registry, digest) != (version, source, checksum) {
                            return Err("wrong core archive");
                        }
                    } else if registry != PUBLIC {
                        return Err("non-registry transitive dependency");
                    }
                    format!("{registry}#{name}@{resolved}")
                };
                if !locked.insert(id) {
                    return Err("duplicate locked package");
                }
            }
            "artifact" => {
                let (id, name, kind, features) = (first, second, third, last);
                if !locked.contains(id) {
                    return Err("compiled package absent from lock");
                }
                if id == consumer {
                    if features != root_features {
                        return Err("unexpected production features");
                    }
                    if needs_build_script
                        && kind == r#"["custom-build"]"#
                        && name == "build-script-build"
                    {
                        needs_build_script = false;
                    } else if kind != root_kind || !remaining.remove(name) {
                        return Err("unexpected consumer target");
                    }
                } else if id == core {
                    if features != r#"["default"]"# {
                        return Err("unexpected production features");
                    }
                    if kind == r#"["lib"]"# && name == "tirith_core" && !library {
                        library = true;
                    } else if kind != r#"["custom-build"]"# {
                        return Err("unexpected core target");
                    }
                }
            }
            _ => return Err("unknown Cargo projection"),
        }
    }
    if !library || needs_build_script || !remaining.is_empty() {
        return Err("missing compiled core or consumer target");
    }
    Ok(())
}

fn main() -> ExitCode {
    let args: Vec<_> = env::args().collect();
    let [_, file, version, source, checksum, rest @ ..] = args.as_slice() else {
        return ExitCode::FAILURE;
    };
    let graph = match rest {
        [] => None,
        [graph] => Some(graph.as_str()),
        _ => return ExitCode::FAILURE,
    };
    let result = fs::read_to_string(file)
        .map_err(|_| "unreadable Cargo projection")
        .and_then(|input| check(&input, version, source, checksum, graph));
    if let Err(error) = result {
        eprintln!("{error}");
        return ExitCode::FAILURE;
    }
    ExitCode::SUCCESS
}

#[cfg(test)]
mod tests {
    use super::*;

    const SOURCE: &str = "registry+https://candidate.example.invalid/index";
    const SUM: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";

    fn graph() -> String {
        let mut input = format!(
            "lock\ttirith\t1.2.3\t\t\nlock\ttirith-core\t1.2.3\t{SOURCE}\t{SUM}\n\
             artifact\t{SOURCE}#tirith-core@1.2.3\ttirith_core\t[\"lib\"]\t[\"default\"]\n"
        );
        for name in BINS {
            input.push_str(&format!(
                "artifact\tpath+file://<temp>/consumer#tirith@1.2.3\t{name}\t[\"bin\"]\t[\"default\"]\n"
            ));
        }
        input
    }

    #[test]
    fn stale_or_unlocked_compiler_input_is_refused() {
        let input = graph();
        assert_eq!(check(&input, "1.2.3", SOURCE, SUM, None), Ok(()));
        let stale = input.replace("#tirith-core@1.2.3", "#tirith-core@1.2.2");
        assert_eq!(
            check(&stale, "1.2.3", SOURCE, SUM, None),
            Err("compiled package absent from lock")
        );
        assert_eq!(
            check(&input, "1.2.3", SOURCE, &"b".repeat(64), None),
            Err("wrong core archive")
        );
        let path = format!("{input}lock\tother\t1.0.0\tpath+file:///other\t{SUM}\n");
        assert_eq!(
            check(&path, "1.2.3", SOURCE, SUM, None),
            Err("non-registry transitive dependency")
        );
    }

    #[test]
    fn all_three_bins_and_only_default_features_are_required() {
        let input = graph();
        for features in [r#"[]"#, r#"["default","test-network-seams"]"#] {
            let changed = input.replacen(r#"["default"]"#, features, 1);
            assert_eq!(
                check(&changed, "1.2.3", SOURCE, SUM, None),
                Err("unexpected production features")
            );
        }
        let missing = input.lines().take(5).collect::<Vec<_>>().join("\n");
        assert_eq!(
            check(&missing, "1.2.3", SOURCE, SUM, None),
            Err("missing compiled core or consumer target")
        );
    }

    #[test]
    fn declared_cli_build_script_is_required_once_and_never_replaces_a_binary() {
        let input = graph();
        let script = "artifact\tpath+file://<temp>/consumer#tirith@1.2.3\tbuild-script-build\t[\"custom-build\"]\t[\"default\"]\n";
        let verify = |text: &str| check(text, "1.2.3", SOURCE, SUM, Some("cli-build"));
        let complete = format!("{input}{script}");
        assert_eq!(verify(&complete), Ok(()));
        assert!(check(&complete, "1.2.3", SOURCE, SUM, None).is_err());
        assert!(verify(&input).is_err());
        assert!(verify(&format!("{complete}{script}")).is_err());
        assert!(verify(&complete.replace("build-script-build", "other")).is_err());
        assert!(verify(&complete.replace("custom-build", "bin")).is_err());
        assert!(
            verify(&complete.replace("tirith-threatdb-compile", "build-script-build")).is_err()
        );
    }

    #[test]
    fn downstream_requires_both_libraries_from_the_selected_graph() {
        let input = format!(
            "lock\tdownstream\t0.0.0\t\t\nlock\ttirith-core\t1.2.3\t{SOURCE}\t{SUM}\n\
             artifact\t{SOURCE}#tirith-core@1.2.3\ttirith_core\t[\"lib\"]\t[\"default\"]\n\
             artifact\tpath+file://<temp>/consumer#downstream@0.0.0\tdownstream\t[\"lib\"]\t[]\n"
        );
        let verify = |text: &str| check(text, "1.2.3", SOURCE, SUM, Some(DOWNSTREAM));
        assert_eq!(verify(&input), Ok(()));
        for line in input.lines().filter(|s| s.starts_with("artifact")) {
            assert!(verify(&input.replace(&format!("{line}\n"), "")).is_err());
            assert!(verify(&format!("{input}{line}\n")).is_err());
        }
        for (from, to) in [
            ("downstream\t[\"lib\"]", "downstream\t[\"bin\"]"),
            ("[\"default\"]", "[]"),
            ("\t[]\n", "\t[\"default\"]\n"),
            (SOURCE, PUBLIC),
            ("#tirith-core@1.2.3", "#tirith-core@1.2.2"),
        ] {
            assert!(verify(&input.replace(from, to)).is_err(), "{from}");
        }
    }

    #[test]
    fn api_binary_and_feature_are_not_interchangeable_with_a_cli_build() {
        let input = format!(
            "lock\t{API}\t0.0.0\t\t\nlock\ttirith-core\t1.2.3\t{SOURCE}\t{SUM}\n\
             artifact\t{SOURCE}#tirith-core@1.2.3\ttirith_core\t[\"lib\"]\t[\"default\"]\n\
             artifact\tpath+file://<temp>/consumer#{API}@0.0.0\t{API}\t[\"bin\"]\t[]\n"
        );
        assert_eq!(
            check(&input, "1.2.3", SOURCE, SUM, Some("supported")),
            Ok(())
        );
        assert_eq!(
            check(&input, "1.2.3", SOURCE, SUM, Some("published")),
            Err("unexpected production features")
        );
        let other = input.replace(&format!("\t{API}\t[\"bin\"]"), "\ttirith\t[\"bin\"]");
        assert_eq!(
            check(&other, "1.2.3", SOURCE, SUM, Some("proposed")),
            Err("unexpected consumer target")
        );
    }
}
