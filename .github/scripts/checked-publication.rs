//! Check a bounded projection of an offline publication rehearsal. The caller
//! supplies the reviewed contexts and inventory evidence. Neither mode proves
//! authenticity or authorizes a write; --before-write is for disposable remotes.
//!
//! Tab-separated rows, in this order, with hashes in lowercase hex:
//!   source HEAD, then require CONTEXT for each required context
//!   used RUN JOB (--before-write) for each receipt an earlier phase consumed
//!   proposal PHASE PARENT CANDIDATE OBSERVED (--before-write, one phase), or
//!   noop retire_index HEAD OBSERVED (--before-write, no index to retire), or
//!   change PHASE PARENT CANDIDATE OBSERVED FINAL BEFORE AFTER (every phase)
//!   check PHASE PARENT CANDIDATE CONTEXT APP RUN ATTEMPT JOB STATUS CONCLUSION
//!   refused PHASE REASON PARENT CANDIDATE OBSERVED FINAL BEFORE AFTER WRITES
//!   cleanup BEFORE AFTER between publish_index and rollback_manifest

use std::collections::{HashMap, HashSet};
use std::ffi::OsString;
use std::io::{self, Read};
use std::process::ExitCode;

const MAX_BYTES: usize = 1 << 20;
const PHASES: [&str; 4] = [
    "publish_manifest",
    "publish_index",
    "rollback_manifest",
    "retire_index",
];
// Every phase must report each control. Only the last one moves the head.
const REFUSALS: [&str; 6] = [
    "missing_checks",
    "failed_checks",
    "mixed_checks",
    "ambiguous_checks",
    "stale_checks",
    "moved_head",
];

fn fields<const N: usize>(line: &str) -> Option<[&str; N]> {
    let mut parts = line.split('\t');
    let mut row = [""; N];
    for field in &mut row {
        *field = parts.next().filter(|s| !s.is_empty())?;
    }
    parts.next().is_none().then_some(row)
}

fn digest(value: &str, width: usize) -> bool {
    value.len() == width
        && value
            .bytes()
            .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
        && value.bytes().any(|b| b != b'0')
}

fn positive_id(value: &str) -> bool {
    matches!(value.as_bytes(), [b'1'..=b'9', ..]) && value.parse::<i64>().is_ok()
}

#[derive(Default)]
struct Checks<'a> {
    // Each phase occurs only once. Remember its name rather than copying the
    // required set for every group of receipts.
    last_phase: HashMap<&'a str, Option<&'a str>>,
    runs: HashSet<&'a str>,
    jobs: HashSet<&'a str>,
}

impl<'a> Checks<'a> {
    fn verify_phase(
        &mut self,
        lines: &mut impl Iterator<Item = &'a str>,
        binding: [&str; 3],
    ) -> Option<()> {
        let mut execution = None;
        for _ in 0..self.last_phase.len() {
            let ["check", phase, parent, candidate, name, "15368", run, attempt, job, "completed", "success"] =
                fields::<11>(lines.next()?)?
            else {
                return None;
            };
            if [phase, parent, candidate] != binding
                || self.last_phase.get_mut(name)?.replace(phase) == Some(phase)
                || ![run, attempt, job].into_iter().all(positive_id)
                || !self.jobs.insert(job)
            {
                return None;
            }
            match execution {
                None if self.runs.insert(run) => execution = Some((run, attempt)),
                Some(pair) if pair == (run, attempt) => (),
                _ => return None,
            }
        }
        Some(())
    }
}

fn refused(line: &str, binding: [&str; 3], reason: &str, inventory: &str) -> Option<()> {
    let ["refused", phase, why, parent, candidate, observed, final_head, before, after, "0"] =
        fields::<10>(line)?
    else {
        return None;
    };
    ([phase, parent, candidate] == binding
        && why == reason
        && digest(observed, 40)
        && observed != candidate
        && (observed == parent) == (reason != "moved_head")
        && final_head == observed
        && before == inventory
        && after == inventory)
        .then_some(())
}

fn verify(input: impl Read, mut args: impl Iterator<Item = OsString>) -> Option<()> {
    let before_write = match (args.next(), args.next()) {
        (None, None) => false,
        (Some(arg), None) if arg == "--before-write" => true,
        _ => return None,
    };
    let mut text = String::new();
    input
        .take(MAX_BYTES as u64 + 1)
        .read_to_string(&mut text)
        .ok()?;
    if text.len() > MAX_BYTES
        || text
            .bytes()
            .any(|b| b.is_ascii_control() && !matches!(b, b'\t' | b'\n'))
    {
        return None;
    }
    let mut lines = text.strip_suffix('\n')?.split('\n').peekable();
    let ["source", source] = fields::<2>(lines.next()?)? else {
        return None;
    };
    if !digest(source, 40) {
        return None;
    }
    let mut checks = Checks::default();
    while let Some(line) = lines.next_if(|s| s.starts_with("require\t")) {
        let [_, name] = fields::<2>(line)?;
        if name.trim().is_empty() || checks.last_phase.insert(name, None).is_some() {
            return None;
        }
    }
    if checks.last_phase.is_empty() {
        return None;
    }

    if before_write {
        // One run has one head commit, so it cannot vouch for two phases.
        while let Some(line) = lines.next_if(|s| s.starts_with("used\t")) {
            let [_, run, job] = fields::<3>(line)?;
            if !positive_id(run) || !positive_id(job) || !checks.jobs.insert(job) {
                return None;
            }
            checks.runs.insert(run);
        }
        let row = lines.next()?;
        if let Some(["noop", phase, parent, observed]) = fields::<4>(row) {
            // Without an index the publisher makes no commit, so there is
            // nothing for a check to cover. The head must still be fresh.
            return (phase == "retire_index"
                && parent == source
                && observed == parent
                && lines.next().is_none())
            .then_some(());
        }
        let ["proposal", phase, parent, candidate, observed] = fields::<5>(row)? else {
            return None;
        };
        if !PHASES.contains(&phase)
            || parent != source
            || observed != parent
            || !digest(candidate, 40)
            || candidate == parent
        {
            return None;
        }
        checks.verify_phase(&mut lines, [phase, parent, candidate])?;
    } else {
        let mut commits = HashSet::from([source]);
        let mut head = source;
        let mut inventory = None;
        for expected in PHASES {
            // Cleanup may run only between the two transactions, and must
            // report what it left. Any other fallback change is unreported.
            if expected == "rollback_manifest" {
                let ["cleanup", before, after] = fields::<3>(lines.next()?)? else {
                    return None;
                };
                if inventory != Some(before) || !digest(after, 64) {
                    return None;
                }
                inventory = Some(after);
            }
            let ["change", phase, parent, candidate, observed, final_head, before, after] =
                fields::<8>(lines.next()?)?
            else {
                return None;
            };
            if phase != expected
                || parent != head
                || observed != parent
                || final_head != candidate
                || !digest(candidate, 40)
                || !commits.insert(candidate)
                || !digest(before, 64)
                || !digest(after, 64)
                || before == after
                || inventory.is_some_and(|last| last != before)
            {
                return None;
            }
            let binding = [phase, parent, candidate];
            checks.verify_phase(&mut lines, binding)?;
            for reason in REFUSALS {
                refused(lines.next()?, binding, reason, before)?;
            }
            head = final_head;
            inventory = Some(after);
        }
    }
    lines.next().is_none().then_some(())
}

fn main() -> ExitCode {
    if verify(io::stdin().lock(), std::env::args_os().skip(1)).is_some() {
        ExitCode::SUCCESS
    } else {
        eprintln!("invalid publication projection");
        ExitCode::FAILURE
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fmt::Write;

    const PROPOSAL: &[&str] = &["--before-write"];

    fn valid(text: impl AsRef<[u8]>, args: &[&str]) -> bool {
        verify(text.as_ref(), args.iter().map(OsString::from)).is_some()
    }

    fn projection(only: Option<usize>) -> String {
        let source = only.unwrap_or(0) + 1;
        let mut text = format!("source\t{source:040x}\nrequire\tRust CI\nrequire\tBuild\n");
        for (i, phase) in PHASES.iter().enumerate() {
            if only.is_some_and(|index| index != i) {
                continue;
            }
            let (parent, candidate, moved) = (i + 1, i + 2, i + 50);
            // 10-11-12 and 13-14-15, with a cleanup between transactions.
            let (before, after) = (10 + i + i / 2, 11 + i + i / 2);
            let binding = format!("{phase}\t{parent:040x}\t{candidate:040x}");
            if only.is_none() && *phase == "rollback_manifest" {
                writeln!(text, "cleanup\t{:064x}\t{before:064x}", before - 1).unwrap();
            }
            if only.is_some() {
                writeln!(text, "proposal\t{binding}\t{parent:040x}").unwrap();
            } else {
                writeln!(text, "change\t{binding}\t{parent:040x}\t{candidate:040x}\t{before:064x}\t{after:064x}").unwrap();
            }
            let run = i + 11;
            for (name, job) in [("Build", 101 + 2 * i), ("Rust CI", 102 + 2 * i)] {
                writeln!(
                    text,
                    "check\t{binding}\t{name}\t15368\t{run}\t1\t{job}\tcompleted\tsuccess"
                )
                .unwrap();
            }
            if only.is_none() {
                for reason in REFUSALS {
                    let head = if reason == "moved_head" {
                        moved
                    } else {
                        parent
                    };
                    writeln!(text, "refused\t{phase}\t{reason}\t{parent:040x}\t{candidate:040x}\t{head:040x}\t{head:040x}\t{before:064x}\t{before:064x}\t0").unwrap();
                }
            }
        }
        text
    }

    fn reject_fields(text: &str, args: &[&str], prefix: &str, cases: &[(usize, &str)]) {
        let row = text.lines().find(|s| s.starts_with(prefix)).unwrap();
        for &(index, value) in cases {
            let mut columns: Vec<_> = row.split('\t').collect();
            assert_ne!(columns[index], value);
            columns[index] = value;
            assert!(
                !valid(text.replacen(row, &columns.join("\t"), 1), args),
                "{prefix} field {index}"
            );
        }
    }

    #[test]
    fn accepts_rehearsal_and_individual_proposals_only_in_their_modes() {
        let full = projection(None);
        assert!(valid(&full, &[]));
        assert!(!valid(&full, PROPOSAL));
        // A cleanup that removes nothing leaves the inventory as it was.
        assert!(valid(
            full.replace(&format!("{:064x}", 13), &format!("{:064x}", 12)),
            &[]
        ));
        for i in 0..PHASES.len() {
            let proposal = projection(Some(i));
            assert!(valid(&proposal, PROPOSAL));
            assert!(!valid(&proposal, &[]));
            assert!(!valid(&proposal, &["--before-write", "extra"]));
            assert!(!valid(&proposal, &["--unknown"]));
            let one: String = proposal
                .split_inclusive('\n')
                .filter(|s| !s.contains("Build"))
                .collect();
            assert!(valid(one, PROPOSAL));
        }
    }

    #[test]
    fn a_receipt_consumed_by_an_earlier_phase_is_refused_before_the_write() {
        let proposal = projection(Some(1));
        let with = |rows: &str| proposal.replacen("proposal\t", &format!("{rows}proposal\t"), 1);
        // The first phase used run 11 with jobs 101 and 102; this one has 12, 103 and 104.
        assert!(valid(with("used\t11\t101\nused\t11\t102\n"), PROPOSAL));
        for rows in [
            "used\t12\t101\n",
            "used\t11\t103\n",
            "used\t11\t101\nused\t11\t101\n",
            "used\t0\t101\n",
            "used\t11\t0\n",
            "used\t11\n",
        ] {
            assert!(!valid(with(rows), PROPOSAL), "{rows:?}");
        }
        let full = projection(None);
        assert!(!valid(
            full.replacen("change\t", "used\t9\t9\nchange\t", 1),
            &[]
        ));
    }

    #[test]
    fn a_noop_is_only_an_index_retirement_on_a_fresh_head() {
        let head = format!("{:040x}", 1);
        let stale = "e".repeat(40);
        let noop = |phase: &str, parent: &str, observed: &str| {
            format!("source\t{head}\nrequire\tBuild\nnoop\t{phase}\t{parent}\t{observed}\n")
        };
        let good = noop("retire_index", &head, &head);
        assert!(valid(&good, PROPOSAL));
        assert!(!valid(&good, &[]));
        assert!(!valid(format!("{good}{good}"), PROPOSAL));
        for phase in &PHASES[..3] {
            assert!(!valid(noop(phase, &head, &head), PROPOSAL));
        }
        assert!(!valid(noop("retire_index", &stale, &stale), PROPOSAL));
        assert!(!valid(noop("retire_index", &head, &stale), PROPOSAL));
    }

    #[test]
    fn cleanup_must_connect_the_two_transactions() {
        let full = projection(None);
        let stale = "e".repeat(64);
        reject_fields(&full, &[], "cleanup", &[(1, &stale), (2, &stale)]);
        for bad in ["0".repeat(64), "A".repeat(64), "unknown".into()] {
            assert!(!valid(full.replace(&format!("{:064x}", 13), &bad), &[]));
        }
    }

    #[test]
    fn rejects_missing_duplicate_reordered_and_trailing_records() {
        for (text, args) in [(projection(None), &[][..]), (projection(Some(0)), PROPOSAL)] {
            for row in text.split_inclusive('\n') {
                assert!(!valid(text.replacen(row, "", 1), args));
                assert!(!valid(text.replacen(row, &row.repeat(2), 1), args));
                let wide = format!("{}\textra\n", row.trim_end());
                assert!(!valid(text.replacen(row, &wide, 1), args));
            }
            let unchecked: String = text
                .split_inclusive('\n')
                .filter(|s| !s.starts_with("require\t") && !s.starts_with("check\t"))
                .collect();
            assert!(!valid(unchecked, args));
            assert!(!valid(format!("{text}unexpected\trow\n"), args));
            assert!(!valid(text.replace("publish_manifest", "unknown"), args));
            assert!(!valid(text.replace("Build", "   "), args));
            assert!(!valid(text.replace("Build", "Rust CI"), args));
        }
        let full = projection(None);
        let mut rows: Vec<_> = full.split_inclusive('\n').collect();
        let first = rows.iter().position(|s| s.starts_with("refused")).unwrap();
        rows.swap(first, first + 1);
        assert!(!valid(rows.concat(), &[]));
        assert!(!valid(
            format!("{}{}", projection(Some(0)), rows[first]),
            PROPOSAL
        ));
    }

    #[test]
    fn enforces_fresh_candidates_and_the_observed_parent_chain() {
        let full = projection(None);
        for prior in [1, 2, 3] {
            assert!(!valid(
                full.replace(&format!("{:040x}", 4), &format!("{prior:040x}")),
                &[]
            ));
        }
        let stale = "e".repeat(40);
        reject_fields(
            &full,
            &[],
            "change\tpublish_index",
            &[(2, &stale), (4, &stale), (5, &stale)],
        );
        let proposal = projection(Some(0));
        reject_fields(&proposal, PROPOSAL, "proposal", &[(2, &stale), (4, &stale)]);
        assert!(!valid(
            proposal.replace(&format!("{:040x}", 2), &format!("{:040x}", 1)),
            PROPOSAL
        ));
        // No later row can refuse the last phase on its behalf.
        reject_fields(&full, &[], "change\tretire_index", &[(5, &stale)]);
        for bad in ["0".repeat(40), "A".repeat(40), "a".repeat(39)] {
            assert!(!valid(full.replace(&format!("{:040x}", 5), &bad), &[]));
        }
        for (text, args) in [(full, &[][..]), (proposal, PROPOSAL)] {
            reject_fields(&text, args, "source", &[(1, &stale)]);
            assert!(!valid(text.replace(&format!("{:040x}", 1), "main"), args));
            for bad in ["0".repeat(40), "A".repeat(40), "a".repeat(39)] {
                assert!(!valid(text.replace(&format!("{:040x}", 2), &bad), args));
            }
        }
    }

    #[test]
    fn requires_exact_contexts_and_one_successful_execution_per_phase() {
        let full = projection(None);
        assert!(!valid(full.replace("\t15368\t12\t", "\t15368\t11\t"), &[]));
        reject_fields(&full, &[], "check\tpublish_index", &[(8, "101")]);
        for (text, args) in [(full, &[][..]), (projection(Some(0)), PROPOSAL)] {
            let stale = "d".repeat(40);
            reject_fields(
                &text,
                args,
                "check",
                &[
                    (1, "publish_index"),
                    (2, &stale),
                    (3, &stale),
                    (4, "Build "),
                    (4, "Rust CI"),
                    (5, "15369"),
                    (6, "15"),
                    (7, "2"),
                    (8, "102"),
                    (9, "queued"),
                    (10, "failure"),
                    (10, "skipped"),
                ],
            );
            for id in ["0", "-1", "+1", "01", "9223372036854775808"] {
                assert!(!valid(
                    text.replace("\t11\t1\t", &format!("\t{id}\t1\t")),
                    args
                ));
                assert!(!valid(
                    text.replace("\t11\t1\t", &format!("\t11\t{id}\t")),
                    args
                ));
                reject_fields(&text, args, "check", &[(8, id)]);
            }
        }
    }

    #[test]
    fn controls_bind_both_heads_and_unchanged_fallback_inventory() {
        let full = projection(None);
        let (parent, candidate, moved) = (
            format!("{:040x}", 1),
            format!("{:040x}", 2),
            format!("{:040x}", 50),
        );
        let stale = "e".repeat(64);
        let before = format!("{:064x}", 10);
        reject_fields(
            &full,
            &[],
            "change",
            &[
                (7, &before),
                (7, &"0".repeat(64)),
                (7, &"A".repeat(64)),
                (7, &parent),
            ],
        );
        reject_fields(
            &full,
            &[],
            "change\tretire_index",
            &[
                (7, &format!("{:064x}", 14)),
                (7, &"0".repeat(64)),
                (7, &"A".repeat(64)),
                (7, "unknown"),
            ],
        );
        for bad in ["0".repeat(64), "A".repeat(64), "unknown".into()] {
            assert!(!valid(full.replace(&before, &bad), &[]));
        }
        for reason in REFUSALS {
            let prefix = format!("refused\tpublish_manifest\t{reason}");
            reject_fields(
                &full,
                &[],
                &prefix,
                &[
                    (1, "publish_index"),
                    (3, &candidate),
                    (4, &parent),
                    (6, &candidate),
                    (7, &stale),
                    (8, &stale),
                    (9, "1"),
                    (9, "00"),
                ],
            );
        }
        let pair = |head: &str| format!("\t{head}\t{head}\t");
        for head in [&parent, &candidate, &"0".repeat(40)] {
            assert!(!valid(full.replace(&pair(&moved), &pair(head)), &[]));
        }
        assert!(!valid(full.replace(&pair(&parent), &pair(&moved)), &[]));
        assert!(!valid(full.replace(&pair(&before), &pair(&stale)), &[]));
        // A phase that is consistent in itself must still start from what the
        // previous phase of its transaction left behind.
        for (phase, before) in [("publish_index", 11), ("retire_index", 14)] {
            let rewritten: String = full
                .split_inclusive('\n')
                .map(|row| match row.contains(&format!("\t{phase}\t")) {
                    true => row.replace(&format!("{before:064x}"), &stale),
                    false => row.into(),
                })
                .collect();
            assert_ne!(rewritten, full);
            assert!(!valid(rewritten, &[]), "{phase}");
        }
    }

    #[test]
    fn rejects_malformed_or_oversized_streams() {
        let input = projection(Some(0));
        assert!(!valid(input.trim_end(), PROPOSAL));
        assert!(!valid(format!("{input}\n"), PROPOSAL));
        for name in ["", "a\tb", "a\rb", "a\0b", "a\x7fb"] {
            assert!(!valid(input.replace("Build", name), PROPOSAL));
        }
        let mut bytes = input.as_bytes().to_vec();
        bytes[0] = 0xff;
        assert!(!valid(bytes, PROPOSAL));
        let padding = (MAX_BYTES - input.len()) / 2;
        assert!(valid(
            input.replace("Build", &"x".repeat(padding + 5)),
            PROPOSAL
        ));
        assert!(!valid(
            input.replace("Build", &"x".repeat(padding + 6)),
            PROPOSAL
        ));
    }
}
