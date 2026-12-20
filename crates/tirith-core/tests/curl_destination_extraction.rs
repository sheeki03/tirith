//! curl's URL operands use URL authority syntax; nc/scp keep their own grammar.

use tirith_core::extract::extract_urls;
use tirith_core::parse::UrlLike;
use tirith_core::rules::command::check_network_policy;
use tirith_core::tokenize::ShellType;
use tirith_core::verdict::{Evidence, RuleId, Severity};

#[test]
fn curl_bare_ipv6_and_numeric_userinfo_are_url_authorities() {
    for (raw, expected) in [
        ("[2001:db8::1]", "[2001:db8::1]"),
        ("[2001:0db8:0000:0000:0000:0000:0000:0001]", "[2001:db8::1]"),
        ("user@134744072:8080/path", "8.8.8.8"),
        ("user@0x08080808:8080/path", "8.8.8.8"),
        ("user@010.010.010.010:8080/path", "8.8.8.8"),
        ("user@8.526344:8080/path", "8.8.8.8"),
        ("user:password@0x08080808:8080/path", "8.8.8.8"),
        ("user@8.8.8.8:8080/path", "8.8.8.8"),
        ("user@host.example:8080/path", "host.example"),
        ("[::1]", "[::1]"),
    ] {
        for option in ["", "--url ", "--url=", "-- "] {
            let input = format!("curl -sv {option}'{raw}'");
            let urls = extract_urls(&input, ShellType::Posix);
            assert_eq!(urls.len(), 1, "{input}: {urls:?}");
            assert_eq!(urls[0].raw, raw, "{input}");
            assert_eq!(urls[0].parsed.host(), Some(expected), "{input}");
            assert!(matches!(urls[0].parsed, UrlLike::SchemelessHostPath { .. }));
            assert!(urls[0].in_sink_context);
        }
    }
}

#[test]
fn curl_option_values_cannot_turn_into_scp_or_schemeless_destinations() {
    for options in [
        "--local-port 8080",
        "--local-port=8080",
        "--output user@134744072:8080/path",
        "--output=user@134744072:8080/path",
        "-ouser@134744072:8080/path",
        "--header user@134744072:8080/path",
        "--data user:password@134744072:8080/path",
        "--data '[2001:db8::1]'",
    ] {
        let input = format!("curl {options} https://example.com/");
        let urls = extract_urls(&input, ShellType::Posix);
        assert_eq!(urls.len(), 1, "{input}: {urls:?}");
        assert_eq!(urls[0].parsed.host(), Some("example.com"));
    }
    // -H is consumed as -d's value; the following word is a real URL operand.
    let urls = extract_urls("curl -d -H user@134744072:8080/path", ShellType::Posix);
    assert_eq!(urls.len(), 1, "{urls:?}");
    assert_eq!(urls[0].parsed.host(), Some("8.8.8.8"));
}

#[test]
fn curl_connection_mappings_are_not_schemeless_url_operands() {
    let input = "curl --resolve example.com:443:192.0.2.10 --connect-to example.com:443:198.51.100.10:8443 https://example.com/";
    let urls = extract_urls(input, ShellType::Posix);
    assert_eq!(urls.len(), 1, "{urls:?}");
    assert_eq!(urls[0].parsed.host(), Some("example.com"));
}

#[test]
fn port_numbers_remain_urls_only_in_curl_url_positions() {
    for input in [
        "nc 203.0.113.10 8080",
        "ncat 203.0.113.10 8082",
        "netcat 2001:db8::1 8080",
        "printf '%s' '[2001:db8::1]'",
        "echo 8080 134744072",
        "cp 8080 8082",
    ] {
        assert!(extract_urls(input, ShellType::Posix).is_empty(), "{input}");
    }
    let urls = extract_urls("curl --local-port 8080 8082", ShellType::Posix);
    assert_eq!(urls.len(), 1, "{urls:?}");
    assert_eq!(urls[0].raw, "8082");
    assert_eq!(urls[0].parsed.host(), Some("0.0.31.146"));
    let urls = extract_urls("curl 203.0.113.10 8080", ShellType::Posix);
    assert_eq!(urls.len(), 2, "{urls:?}");
}

// #255: only a proven value-taking option owns its argument. In particular,
// consuming a numeric value must not hide a later numeric destination.
#[test]
fn git_clone_and_wget_consume_only_their_numeric_option_values() {
    for prefix in [
        "git clone --depth 1",
        "git clone --depth '1'",
        "git clone --depth=1",
        "git clone -j 2",
        "git clone -j2",
        "git clone -qj 2",
        "git -C fixture clone --jobs=2",
        "git -c fixture.key=value clone --depth 1",
        "wget -t 3",
        "wget -t3",
        "wget -t=3",
        "wget -A 3",
        "wget -qt 3",
        "wget -qt3",
        "wget --tries 3",
        "wget --tries=3",
    ] {
        let options_only = extract_urls(prefix, ShellType::Posix);
        assert!(options_only.is_empty(), "{prefix}: {options_only:?}");
        let input = format!("{prefix} https://134744072/repo");
        let urls = extract_urls(&input, ShellType::Posix);
        assert_eq!(urls.len(), 1, "{input}: {urls:?}");
        assert_eq!(urls[0].raw, "https://134744072/repo", "{input}");
        assert_eq!(urls[0].parsed.host(), Some("8.8.8.8"), "{input}");
        assert!(urls[0].in_sink_context, "{input}");
    }
}

#[test]
fn git_sinks_start_after_global_options() {
    for prefix in [
        "git -C 1 fetch",
        "git --git-dir 1 pull",
        "git -C 1 submodule add",
        "git --work-tree 1 remote add origin",
    ] {
        for (operand, expected) in [
            ("origin", None),
            ("https://example.com/repo", Some("example.com")),
            ("134744072", Some("8.8.8.8")),
        ] {
            let input = format!("{prefix} {operand}");
            let urls = extract_urls(&input, ShellType::Posix);
            assert_eq!(
                urls.len(),
                usize::from(expected.is_some()),
                "{input}: {urls:?}"
            );
            if let Some(host) = expected {
                assert_eq!(urls[0].raw, operand, "{input}");
                assert_eq!(urls[0].parsed.host(), Some(host), "{input}");
                assert!(urls[0].in_sink_context, "{input}");
            }
        }
    }
}

#[test]
fn schemeless_destinations_survive_client_options_and_nested_split_strings() {
    for (input, operand) in [
        ("git clone example.com/repo.git", "example.com/repo.git"),
        (
            "git clone --depth 1 example.com/repo.git",
            "example.com/repo.git",
        ),
        ("wget -qO- --timeout 5 example.com/file", "example.com/file"),
        (
            r#"env -S '-S "sh -c \"wget -qO- --timeout 5 example.com/file\""'"#,
            "example.com/file",
        ),
    ] {
        let urls = extract_urls(input, ShellType::Posix);
        assert_eq!(urls.len(), 1, "{input}: {urls:?}");
        assert_eq!(urls[0].raw, operand);
        assert_eq!(urls[0].parsed.host(), Some("example.com"));
        assert!(urls[0].in_sink_context);
    }
}

#[test]
fn git_clone_distinguishes_repository_bundle_and_checkout_directory() {
    for input in [
        "git clone -- --depth 134744072",
        "git clone -- '--depth' report.com",
    ] {
        assert!(extract_urls(input, ShellType::Posix).is_empty(), "{input}");
    }
    for input in [
        "git -C work clone https://example.com/repo 8080",
        "git clone -q --depth 1 https://example.com/repo 'report.com'",
        "git clone --single-branch -- https://example.com/repo 8080",
    ] {
        let urls = extract_urls(input, ShellType::Posix);
        assert_eq!(urls.len(), 1, "{input}: {urls:?}");
        assert_eq!(urls[0].raw, "https://example.com/repo");
        assert!(urls[0].in_sink_context);
    }
    for args in [
        "--bundle-uri '134744072' example.com/repo 8080",
        "example.com/repo 8080 --bundle-uri=134744072",
    ] {
        let input = format!("git -C work clone {args}");
        let urls = extract_urls(&input, ShellType::Posix);
        assert_eq!(urls.len(), 2, "{input}: {urls:?}");
        for raw in ["134744072", "example.com/repo"] {
            assert!(
                urls.iter().any(|url| url.raw == raw && url.in_sink_context),
                "{input}: {urls:?}"
            );
        }
    }
}

#[test]
fn quoted_fetch_operands_keep_their_host_but_wget_output_files_do_not() {
    for prefix in [
        "wget",
        "wget -qO report.com",
        "wget '-qO' 'report.com'",
        "wget -qOreport.com",
        "git clone",
    ] {
        for operand in ["bit.ly/payload", "'bit.ly/payload'"] {
            let input = format!("{prefix} {operand}");
            let urls = extract_urls(&input, ShellType::Posix);
            assert_eq!(urls.len(), 1, "{input}: {urls:?}");
            assert_eq!(urls[0].raw, "bit.ly/payload", "{input}");
            assert_eq!(urls[0].parsed.host(), Some("bit.ly"), "{input}");
            assert!(urls[0].in_sink_context, "{input}");
        }
    }
}

#[test]
fn numeric_operands_survive_option_lookalikes_and_command_boundaries() {
    // Unknown flags are not proof that the next word is data. After `--`,
    // even a recognized option spelling has no authority to consume it.
    for (input, segment) in [
        ("curl -sv 134744072", 0),
        ("curl --url=134744072", 0),
        ("curl -- --local-port 134744072", 0),
        ("git clone --depth-limit 134744072", 0),
        ("git clone --depth-limit value 134744072", 0),
        ("git clone -b $branch topic 134744072", 0),
        ("git clone -- 134744072 checkout", 0),
        ("git clone -b --depth 134744072", 0),
        ("git clone --depth=1 --bundle-uri=134744072", 0),
        ("git clone --depth 1 134744072", 0),
        ("wget --tries-extra 134744072", 0),
        ("wget -Zt 134744072", 0),
        ("wget -A -t 134744072", 0),
        ("env wget -qt3 134744072", 0),
        ("wget -- -t 134744072", 0),
        ("wget -O -t 134744072", 0),
        ("wget -At 134744072", 0),
        ("wget -t 3 134744072", 0),
        ("wget -t3 134744072", 0),
        ("wget --base 134744072 --force-html -i -", 0),
        ("wget --base=134744072 --force-html -i -", 0),
        ("wget --tries=3 134744072", 0),
        (
            "git clone --depth 1 https://example.com/repo; curl 134744072",
            1,
        ),
        ("git clone --depth; curl 134744072", 1),
        ("wget -t\nwget 134744072", 1),
    ] {
        let urls = extract_urls(input, ShellType::Posix);
        assert!(
            urls.iter().any(|url| {
                url.segment_index == segment
                    && url.in_sink_context
                    && url.raw == "134744072"
                    && url.parsed.host() == Some("8.8.8.8")
            }),
            "{input:?}: {urls:?}"
        );
    }
}

#[test]
fn option_termination_is_local_to_one_command() {
    let input = "wget -- -t 134744072 && wget -t 3 8080";
    let urls = extract_urls(input, ShellType::Posix);
    assert_eq!(urls.len(), 2, "{urls:?}");
    for (segment, raw, host) in [(0, "134744072", "8.8.8.8"), (1, "8080", "0.0.31.144")] {
        let url = &urls[segment];
        assert_eq!(url.segment_index, segment, "{urls:?}");
        assert_eq!(url.raw, raw);
        assert_eq!(url.parsed.host(), Some(host));
        assert!(url.in_sink_context);
    }
}

fn assert_denied_destination(input: &str, raw: &str) {
    let findings = check_network_policy(input, ShellType::Posix, &["8.8.8.8".into()], &[]);
    assert_eq!(findings.len(), 1, "{input}: {findings:?}");
    let finding = &findings[0];
    assert_eq!(finding.rule_id, RuleId::CommandNetworkDeny, "{input}");
    assert_eq!(finding.severity, Severity::Critical, "{input}");
    assert!(
        matches!(finding.evidence.as_slice(), [Evidence::Url { raw: url }] if url == raw),
        "{input}: {finding:?}"
    );
}

#[test]
fn wget_short_option_arguments_cannot_swallow_a_denied_host() {
    let deny = ["8.8.8.8".into()];
    for input in [
        "wget -t 134744072 https://example.com/",
        "wget -A 134744072 https://example.com/",
    ] {
        let findings = check_network_policy(input, ShellType::Posix, &deny, &[]);
        assert!(findings.is_empty(), "{input}: {findings:?}");
    }
    // -A takes a list. In -At the list is "t", not another option.
    for input in [
        "wget -At 134744072",
        "wget -qAt 134744072",
        "wget -A t 134744072",
        "wget -Zt 134744072",
        "wget -t 3 -- -t 134744072",
        "wget -t 3 https://example.com/; curl -sv 134744072",
    ] {
        assert_denied_destination(input, "134744072");
    }
}

#[test]
fn wget_base_url_is_visible_to_extraction_and_network_policy() {
    // A relative link in the HTML input resolves against this URL. No input
    // file, shell, downloader or resolver is involved in the test.
    let base = "https://134744072/base/";
    for option in ["--base ", "--base=", "-B ", "-B", "-qB"] {
        let input = format!("wget --force-html -i - {option}{base}");
        let urls = extract_urls(&input, ShellType::Posix);
        assert_eq!(urls.len(), 1, "{input}: {urls:?}");
        assert_eq!(urls[0].raw, base);
        assert_eq!(urls[0].parsed.host(), Some("8.8.8.8"));
        assert!(urls[0].in_sink_context);
        assert_denied_destination(&input, base);
    }
}

#[test]
fn network_denials_keep_distinct_operands_before_url_filtering() {
    let base = "https://base.example.com/base/";
    let file = "https://file.example.com/file";
    for operands in [format!("--base={base} {file}"), format!("{file} -B {base}")] {
        let input = format!("wget --force-html -i - {operands}");
        let urls = extract_urls(&input, ShellType::Posix);
        let findings = check_network_policy(&input, ShellType::Posix, &["example.com".into()], &[]);
        assert_eq!(findings.len(), 2, "{input}: {findings:?}");
        for raw in [base, file] {
            assert!(
                urls.iter().any(|url| url.raw == raw && url.in_sink_context),
                "{input}: {urls:?}"
            );
            assert!(
                findings.iter().any(|finding| {
                    finding.rule_id == RuleId::CommandNetworkDeny
                        && finding.severity == Severity::Critical
                        && matches!(finding.evidence.as_slice(), [Evidence::Url { raw: url }] if url == raw)
                }),
                "{input}: {findings:?}"
            );
        }
    }
}

#[test]
fn repeated_denials_do_not_hide_other_paths_or_later_analysis_gaps() {
    let input = "scp a.example.com:/one b.example.com:/two; \
                 curl --url https://a.example.com/x https://a.example.com/x \
                 'https://{{x}}/a' https://a.example.com/y https://safe.example.com/z";
    let findings = check_network_policy(
        input,
        ShellType::Posix,
        &["example.com".into()],
        &["safe.example.com".into()],
    );
    let mut denied = Vec::new();
    let mut incomplete = false;
    for finding in &findings {
        match (finding.rule_id, finding.evidence.as_slice()) {
            (RuleId::CommandNetworkDeny, [Evidence::Url { raw }]) => denied.push(raw.as_str()),
            (RuleId::AnalysisIncomplete, [Evidence::Text { detail }]) => {
                incomplete |= detail.contains("https://{{x}}/a");
            }
            _ => panic!("{input}: {finding:?}"),
        }
    }
    assert!(incomplete, "{input}: {findings:?}");
    assert_eq!(
        denied,
        [
            "a.example.com:/one",
            "b.example.com:/two",
            "https://a.example.com/x",
            "https://a.example.com/y",
        ]
    );
}

#[test]
fn wget_input_files_and_base_urls_keep_their_own_network_roles() {
    let remote = "https://134744072/list";
    for option in ["-i ", "-qi", "--input-file ", "--input-file="] {
        assert_denied_destination(&format!("wget {option}{remote}"), remote);
        let local = format!("wget {option}134744072");
        let findings = check_network_policy(&local, ShellType::Posix, &["8.8.8.8".into()], &[]);
        assert!(findings.is_empty(), "{local}: {findings:?}");
        assert!(extract_urls(&local, ShellType::Posix).is_empty(), "{local}");
    }

    let input = "wget -qt3 -F -i - -Bhttps://169.254.169.254/base/";
    let findings = tirith_core::rules::command::check(
        input,
        ShellType::Posix,
        None,
        tirith_core::extract::ScanContext::Exec,
    );
    assert!(
        findings.iter().any(|finding| {
            finding.rule_id == RuleId::MetadataEndpoint
                && finding.severity == Severity::Critical
                && matches!(
                    finding.evidence.as_slice(),
                    [Evidence::Url { raw }] if raw == "https://169.254.169.254/base/"
                )
        }),
        "{input}: {findings:?}"
    );
}

#[test]
fn remote_copy_commands_keep_scp_paths() {
    for input in [
        "scp user@134744072:8080/path destination",
        "rsync -av user@134744072:8080/path destination",
        "git clone user@134744072:8080/path",
    ] {
        let urls = extract_urls(input, ShellType::Posix);
        assert_eq!(urls.len(), 1, "{input}: {urls:?}");
        // The generic parser has always left undotted SCP hosts unparsed.
        // Preserve that exact baseline instead of normalizing the integer as
        // curl does or silently broadening SCP parsing in this correction.
        assert_eq!(urls[0].raw, "user@134744072:8080/path");
        assert!(
            matches!(&urls[0].parsed, UrlLike::Unparsed { raw, raw_host, raw_path }
            if raw == "user@134744072:8080/path" && raw_host.is_none() && raw_path.is_none())
        );
    }
    for command in ["scp", "rsync -av", "git clone"] {
        for host in ["8.8.8.8", "host.example"] {
            let input = format!("{command} user@{host}:8080/path destination");
            let urls = extract_urls(&input, ShellType::Posix);
            assert_eq!(urls.len(), 1, "{input}: {urls:?}");
            assert!(
                matches!(&urls[0].parsed, UrlLike::Scp { user, host: actual, path }
                if user.as_deref() == Some("user") && actual == host && path == "8080/path")
            );
        }
    }
    // The same spelling with a nonnumeric "port" is not a curl URL, and curl
    // does not reinterpret it as SCP's remote path shorthand.
    assert!(extract_urls("curl user@host.example:repo/path", ShellType::Posix).is_empty());
}

#[test]
fn curl_explicit_scp_and_sftp_urls_still_expose_their_host() {
    for scheme in ["http", "https", "ftp", "scp", "sftp"] {
        let raw = format!("{scheme}://user@8.8.8.8:22/path");
        for prefix in ["", "--url ", "--url=", "--proxy=", "-x", "-svx"] {
            let input = format!("curl {prefix}'{raw}'");
            let urls = extract_urls(&input, ShellType::Posix);
            assert_eq!(urls.len(), 1, "{input}: {urls:?}");
            assert_eq!(urls[0].raw, raw, "{input}");
            assert_eq!(urls[0].parsed.host(), Some("8.8.8.8"));
            assert_eq!(urls[0].parsed.scheme(), Some(scheme));
            assert!(matches!(urls[0].parsed, UrlLike::Standard { .. }));
        }
    }
}

#[test]
fn wrapped_curl_and_executable_substitutions_keep_destination_context() {
    for input in [
        "env curl 'user@134744072:8080/path'",
        "sh -c 'curl user@134744072:8080/path'",
        "curl --data \"$(curl user@134744072:8080/path)\" https://example.com/",
    ] {
        let urls = extract_urls(input, ShellType::Posix);
        assert!(
            urls.iter().any(|url| url.parsed.host() == Some("8.8.8.8")
                && url.in_sink_context
                && matches!(url.parsed, UrlLike::SchemelessHostPath { .. })),
            "{input}: {urls:?}"
        );
    }
}

#[test]
fn curl_scheme_suffix_filter_preserves_independent_and_embedded_urls() {
    for input in [
        "curl sftp://user@8.8.8.8:22/path ftp://user@8.8.8.8:22/path",
        "curl --url=sftp://user@8.8.8.8:22/path --header 'Location: ftp://user@8.8.8.8:22/path'",
        "curl -xsftp://user@8.8.8.8:22/path --data 'see ftp://user@8.8.8.8:22/path'",
    ] {
        let urls = extract_urls(input, ShellType::Posix);
        assert_eq!(urls.len(), 2, "{input}: {urls:?}");
        for scheme in ["ftp", "sftp"] {
            assert_eq!(
                urls.iter()
                    .filter(|url| url.parsed.scheme() == Some(scheme))
                    .count(),
                1,
                "{input}: {urls:?}"
            );
        }
    }
}

#[test]
fn curl_non_special_schemes_normalize_numeric_hosts_without_changing_components() {
    for scheme in ["sftp", "scp", "ftps", "smtp", "ssh"] {
        for (host, canonical) in [
            ("134744072", "8.8.8.8"),
            ("0x08080808", "8.8.8.8"),
            ("010.010.010.010", "8.8.8.8"),
            ("8.526344", "8.8.8.8"),
            ("8080", "0.0.31.144"),
            ("0x0", "0.0.0.0"),
            ("0x00.1", "0.0.0.1"),
            ("0x", "0x"),
            ("0X", "0X"),
            ("0x.1", "0x.1"),
            ("8.0x", "8.0x"),
            ("0x7f.0x", "0x7f.0x"),
            ("0x.0x.0x.0x", "0x.0x.0x.0x"),
            ("host.example", "host.example"),
            ("4294967296", "4294967296"),
            ("8.8.8.8.", "8.8.8.8."),
        ] {
            let raw = format!("{scheme}://user:password@{host}:8022/path?x=1#part");
            let urls = extract_urls(&format!("curl '{raw}'"), ShellType::Posix);
            assert_eq!(urls.len(), 1, "{raw}: {urls:?}");
            assert_eq!(urls[0].raw, raw);
            assert_eq!(urls[0].parsed.host(), Some(canonical), "{raw}");
            assert_eq!(urls[0].parsed.raw_host(), Some(host));
            let UrlLike::Standard { parsed, .. } = &urls[0].parsed else {
                panic!("{urls:?}")
            };
            assert_eq!(parsed.scheme(), scheme);
            assert_eq!(parsed.username(), "user");
            assert_eq!(parsed.password(), Some("password"));
            assert_eq!(parsed.port(), Some(8022));
            assert_eq!(parsed.path(), "/path");
            assert_eq!(parsed.query(), Some("x=1"));
            assert_eq!(parsed.fragment(), Some("part"));
        }
    }
}

#[test]
fn curl_scheme_slashes_preserve_authority_and_component_boundaries() {
    for scheme in ["http", "HTTP", "https", "ftp", "sftp"] {
        for slashes in ["/", "//", "///"] {
            let raw = format!("{scheme}:{slashes}user:password@134744072:8080/path?x=1#part");
            for option in ["", "--url ", "--url=", "--proxy=", "-x", "-svx", "-- "] {
                let input = format!("curl {option}'{raw}'");
                let urls = extract_urls(&input, ShellType::Posix);
                assert_eq!(urls.len(), 1, "{input}: {urls:?}");
                assert_eq!(urls[0].raw, raw);
                assert_eq!(urls[0].parsed.host(), Some("8.8.8.8"), "{input}");
                assert_eq!(urls[0].parsed.raw_host(), Some("134744072"));
                assert_eq!(
                    urls[0].parsed.scheme(),
                    Some(scheme.to_ascii_lowercase().as_str())
                );
                assert_eq!(urls[0].parsed.userinfo(), Some("user"));
                assert_eq!(urls[0].parsed.port(), Some(8080));
                assert_eq!(urls[0].parsed.path(), Some("/path"));
            }
        }
    }
}

#[test]
fn curl_paths_userinfo_and_non_destination_values_do_not_replace_the_host() {
    for slashes in ["/", "//", "///"] {
        for raw in [
            format!("https:{slashes}169.254.169.254@example.com/path"),
            format!("https:{slashes}example.com:8443/path/http://169.254.169.254/x"),
            format!("https:{slashes}example.com/path?next=http://169.254.169.254/x"),
        ] {
            for input in [
                format!("curl '{raw}'"),
                format!("env -S 'curl {raw}'"),
                format!("sh -c 'curl {raw}'"),
                format!("echo \"$(curl '{raw}')\""),
            ] {
                let urls = extract_urls(&input, ShellType::Posix);
                assert!(
                    urls.iter()
                        .any(|url| url.parsed.host() == Some("example.com")),
                    "{input}: {urls:?}"
                );
                assert!(
                    urls.iter()
                        .all(|url| url.parsed.host() != Some("169.254.169.254")),
                    "{input}: {urls:?}"
                );
            }
        }
        for option in ["--header", "--data", "--output", "--user"] {
            let input =
                format!("curl {option} 'http:{slashes}169.254.169.254/x' https://example.com/");
            let findings = tirith_core::rules::command::check(
                &input,
                ShellType::Posix,
                None,
                tirith_core::extract::ScanContext::Exec,
            );
            assert!(
                findings.iter().all(
                    |finding| finding.rule_id != tirith_core::verdict::RuleId::MetadataEndpoint
                ),
                "{input}: {findings:?}"
            );
            let denied = tirith_core::rules::command::check_network_policy(
                &input,
                ShellType::Posix,
                &["169.254.0.0/16".into()],
                &[],
            );
            assert!(denied.is_empty(), "{input}: {denied:?}");
        }
    }
    let urls = extract_urls("curl http:////169.254.169.254/x", ShellType::Posix);
    assert!(
        urls.iter().all(|url| url.parsed.host().is_none()),
        "{urls:?}"
    );
}

#[test]
fn curl_slash_normalization_is_not_a_generic_url_or_remote_path_rule() {
    let generic = tirith_core::parse::parse_url("sftp:/user@host.example:22/path");
    assert_eq!(generic.host(), None);
    for input in [
        "git clone git@github.com:http://4.1.0.11/repo.git",
        "env -S 'git clone git@github.com:http://4.1.0.11/repo.git'",
        "scp git@github.com:http://4.1.0.11/repo.git destination",
        "rsync -a git@github.com:http://4.1.0.11/repo.git destination",
    ] {
        let urls = extract_urls(input, ShellType::Posix);
        assert!(
            urls.iter().any(|url| {
                url.parsed.host() == Some("github.com")
                    && url.parsed.path() == Some("http://4.1.0.11/repo.git")
                    && matches!(url.parsed, UrlLike::Scp { .. })
            }),
            "{input}: {urls:?}"
        );
        assert!(
            urls.iter().all(|url| url.parsed.host() != Some("4.1.0.11")),
            "{input}: {urls:?}"
        );
    }
}
