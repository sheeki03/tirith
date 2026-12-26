//! The online signals that `package risk`, `install --online` and
//! `ecosystem scan --online` share, and the findings that follow from them.
//!
//! Each command asks the registry in its own way. What is added to that answer
//! is the same for all three: advisories of OSV for an exact version, the
//! change of maintainers since the last look, and dependency confusion.

use std::cell::Cell;

use crate::osv_correlation::{self, OsvLookupResult, OsvLookupState};
use crate::package_risk::{ApiProvenance, ApiSignals, PackageExistence};
use crate::policy::{PackagePolicy, Policy};
use crate::threatdb::Ecosystem;
use crate::verdict::{Evidence, Finding, RuleId, Severity};

/// After this many unanswered questions in a row, OSV is not asked again.
/// Otherwise a large scan waits for the timeout once per package.
const MAX_OSV_FAILURES: u32 = 3;

/// Completes registry answers for one command.
pub struct OnlineSignals<'a> {
    policy: &'a Policy,
    osv: fn(Ecosystem, &str, &str) -> OsvLookupResult,
    osv_failures: Cell<u32>,
}

impl<'a> OnlineSignals<'a> {
    pub fn new(policy: &'a Policy) -> Self {
        Self::with_osv(policy, osv_correlation::for_package_with_state)
    }

    /// The same with another source of advisories, for tests.
    pub fn with_osv(policy: &'a Policy, osv: fn(Ecosystem, &str, &str) -> OsvLookupResult) -> Self {
        Self {
            policy,
            osv,
            osv_failures: Cell::new(0),
        }
    }

    /// Add the shared signals to what the registry said about `name`. A name
    /// the registry does not have becomes an answer of its own, and so do the
    /// advisories of a package the registry said nothing about.
    pub fn complete(
        &self,
        eco: Ecosystem,
        name: &str,
        version: Option<&str>,
        signals: ApiSignals,
        existence: PackageExistence,
    ) -> ApiSignals {
        let mut provenance = match signals {
            ApiSignals::Available { provenance } => provenance,
            _ if existence == PackageExistence::NotFound => ApiProvenance {
                source: eco.to_string(),
                package_name: Some(name.to_string()),
                ..Default::default()
            },
            ApiSignals::Unavailable { reason }
                if version
                    .is_some_and(|version| osv_correlation::is_exact_version(eco, version)) =>
            {
                ApiProvenance {
                    source: eco.to_string(),
                    package_name: Some(name.to_string()),
                    registry_gap: Some(reason),
                    ..Default::default()
                }
            }
            other => return other,
        };
        provenance.package_existence = existence;
        let confusion = crate::dep_confusion::evaluate(eco, name, self.policy);
        if confusion.risk {
            provenance.dep_confusion = Some(confusion);
        }
        if existence != PackageExistence::NotFound {
            let maintainers = provenance.maintainers.as_deref().unwrap_or_default();
            if let Some((history, transfer)) =
                crate::registry_history::change_since(eco, name, maintainers)
            {
                provenance.maintainer_change_history = Some(history);
                if transfer.is_some() {
                    provenance.ownership_transfer = transfer;
                }
            }
            if let Some(version) = version {
                let result = self.advisories(eco, name, version);
                provenance.osv_state = result.state;
                if !result.advisories.is_empty() {
                    provenance.osv_advisories = Some(result.advisories);
                }
            }
        }
        ApiSignals::Available { provenance }
    }

    fn advisories(&self, eco: Ecosystem, name: &str, version: &str) -> OsvLookupResult {
        if !self.policy.threat_intel.osv_enabled {
            return OsvLookupResult::not_applicable(
                "the policy turns OSV off (osv_enabled: false)",
            );
        }
        // OSV answers for exact versions only. An empty answer to `^18.0.0`
        // would look like a clean one.
        if !osv_correlation::is_exact_version(eco, version) {
            return OsvLookupResult::not_applicable("the project names no exact version");
        }
        if self.osv_failures.get() >= MAX_OSV_FAILURES {
            return OsvLookupResult::unavailable("osv.dev did not answer earlier in this run");
        }
        let result = (self.osv)(eco, name, version);
        let failed =
            matches!(result.state, OsvLookupState::Unavailable(_)) && result.advisories.is_empty();
        self.osv_failures.set(if failed {
            self.osv_failures.get() + 1
        } else {
            0
        });
        result
    }
}

/// The findings of the shared signals. `manifest` names the file that declares
/// the package, when a scan found it there.
pub(crate) fn findings(
    eco: Ecosystem,
    name: &str,
    manifest: Option<&str>,
    provenance: &ApiProvenance,
    policy: &PackagePolicy,
) -> Vec<Finding> {
    let subject = match manifest {
        Some(manifest) => format!("Dependency '{name}' declared in {manifest}"),
        None => format!("The {eco} package '{name}'"),
    };
    let place = manifest.map_or_else(String::new, |manifest| format!("manifest={manifest} "));
    let finding = |rule_id, severity, title: String, description: String, facts: String| Finding {
        rule_id,
        severity,
        title,
        description,
        evidence: vec![Evidence::Text {
            detail: format!("{place}package={name} ecosystem={eco} {facts}"),
        }],
        human_view: None,
        agent_view: None,
        mitre_id: None,
        custom_rule_id: None,
    };
    let mut out = Vec::new();

    let advisories = provenance.osv_advisories.as_deref().unwrap_or_default();
    let ids = |malware: bool| {
        advisories
            .iter()
            .filter(|advisory| advisory.malware == malware)
            .take(3)
            .map(|advisory| advisory.id.as_str())
            .collect::<Vec<_>>()
            .join(", ")
    };
    if advisories.iter().any(|advisory| advisory.malware) {
        let malware = ids(true);
        out.push(finding(
            RuleId::PackageOsvAdvisoryActive,
            Severity::Critical,
            format!("Known malware: {eco} package {name}"),
            format!(
                "{subject} is listed as malware in OSV ({malware}). Do not install this version. \
                 If it was installed before, treat the passwords and keys on that computer as \
                 stolen."
            ),
            format!("malware=true advisories={malware}"),
        ));
    } else if !advisories.is_empty() {
        // Severity driven by `block_osv_min_cvss`: a score at or above the
        // threshold elevates to High, else Medium.
        let threshold = policy.block_osv_min_cvss_effective();
        let highest = advisories
            .iter()
            .filter_map(|advisory| advisory.score())
            .reduce(f32::max);
        let severity = match highest {
            Some(score) if score >= threshold => Severity::High,
            _ => Severity::Medium,
        };
        let score = match highest {
            Some(score) => format!(
                "The highest severity score is {score:.1}; from {threshold:.1} on \
                 (`block_osv_min_cvss`) tirith blocks."
            ),
            None => "None of them names a severity score.".to_string(),
        };
        let count = advisories.len();
        let ids = ids(false);
        out.push(finding(
            RuleId::PackageOsvAdvisoryActive,
            severity,
            format!("Active OSV advisory for {eco} package: {name} ({count} advisory)"),
            format!("{subject} matches {count} OSV advisory record(s): {ids}. {score}"),
            format!(
                "max_cvss={} threshold={threshold} advisories={ids}",
                highest.map_or_else(|| "unknown".to_string(), |score| score.to_string()),
            ),
        ));
    }

    // Only a package that the public registry really has can take the place of
    // the internal one. A missing one is the normal state of an internal name.
    if let Some(confusion) = provenance.dep_confusion.as_ref().filter(|confusion| {
        confusion.risk && provenance.package_existence == PackageExistence::Exists
    }) {
        out.push(finding(
            RuleId::PackageDependencyConfusion,
            if policy.block_dependency_confusion {
                Severity::High
            } else {
                Severity::Medium
            },
            format!("Public package with an internal name: {eco} '{name}'"),
            format!(
                "{subject} exists on the public registry: {} Install it from your own registry. \
                 If the public package is the right one, add it to the `allowlist` of your policy.",
                confusion.reason
            ),
            "existence=public".to_string(),
        ));
    }

    if let Some(transfer) = provenance
        .ownership_transfer
        .as_ref()
        .filter(|transfer| !transfer.previous.is_empty() && !transfer.current.is_empty())
    {
        out.push(finding(
            RuleId::PackageOwnershipTransferred,
            Severity::Medium,
            format!("All maintainers of {eco} '{name}' changed"),
            format!(
                "{subject} has none of the {} maintainer(s) it had when tirith looked before. \
                 Check the project's own announcements before you install it.",
                transfer.previous.len()
            ),
            format!(
                "previous_maintainers={} current_maintainers={}",
                transfer.previous.len(),
                transfer.current.len()
            ),
        ));
    }

    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::package_risk::OsvAdvisorySummary;

    fn vulnerable(_: Ecosystem, _: &str, _: &str) -> OsvLookupResult {
        OsvLookupResult::verified(vec![OsvAdvisorySummary {
            id: "GHSA-test".into(),
            cvss: Some(9.8),
            ..Default::default()
        }])
    }

    fn malware(_: Ecosystem, _: &str, _: &str) -> OsvLookupResult {
        OsvLookupResult::verified(vec![OsvAdvisorySummary {
            id: "MAL-test".into(),
            malware: true,
            ..Default::default()
        }])
    }

    fn silent(_: Ecosystem, _: &str, _: &str) -> OsvLookupResult {
        OsvLookupResult::unavailable("osv.dev query failed")
    }

    fn exists() -> ApiSignals {
        ApiSignals::Available {
            provenance: ApiProvenance::default(),
        }
    }

    fn provenance(signals: ApiSignals) -> ApiProvenance {
        match signals {
            ApiSignals::Available { provenance } => provenance,
            other => panic!("{other:?}"),
        }
    }

    fn rules(name: &str, provenance: &ApiProvenance, policy: &Policy) -> Vec<(RuleId, Severity)> {
        findings(
            Ecosystem::Npm,
            name,
            None,
            provenance,
            &policy.package_policy,
        )
        .into_iter()
        .map(|finding| (finding.rule_id, finding.severity))
        .collect()
    }

    #[test]
    fn an_exact_version_gets_its_advisories() {
        let policy = Policy::default();
        let mut online = OnlineSignals::new(&policy);
        online.osv = vulnerable;
        let ask = |version| {
            provenance(online.complete(
                Ecosystem::Npm,
                "online-probe",
                version,
                exists(),
                PackageExistence::Exists,
            ))
        };
        let found = ask(Some("1.2.3"));
        assert_eq!(found.osv_state, OsvLookupState::Verified);
        assert_eq!(
            rules("online-probe", &found, &policy),
            [(RuleId::PackageOsvAdvisoryActive, Severity::High)]
        );
        // A range is not asked, and the answer says so.
        let range = ask(Some("^1.2.3"));
        assert!(matches!(range.osv_state, OsvLookupState::NotApplicable(_)));
        assert!(range.osv_advisories.is_none());
        assert_eq!(ask(None).osv_state, OsvLookupState::NotChecked);
    }

    #[test]
    fn known_malware_blocks_whatever_the_score_limit_is() {
        let mut policy = Policy::default();
        policy.package_policy.block_osv_min_cvss = Some(10.0);
        let online = OnlineSignals::with_osv(&policy, malware);
        // Also when the registry does not answer or has no adapter.
        for signals in [
            exists(),
            ApiSignals::unavailable("no registry adapter for go"),
        ] {
            let found = provenance(online.complete(
                Ecosystem::Npm,
                "online-probe",
                Some("1.2.3"),
                signals,
                PackageExistence::Unknown,
            ));
            assert_eq!(
                rules("online-probe", &found, &policy),
                [(RuleId::PackageOsvAdvisoryActive, Severity::Critical)]
            );
        }
        // Without an exact version nothing is known but the registry's reason.
        let nothing = online.complete(
            Ecosystem::Npm,
            "online-probe",
            Some("^1.2.3"),
            ApiSignals::unavailable("timeout"),
            PackageExistence::Unknown,
        );
        assert_eq!(nothing, ApiSignals::unavailable("timeout"));
    }

    #[test]
    fn a_severity_in_words_counts_like_its_lowest_score() {
        let policy = Policy::default();
        let severity = |word: Option<&str>| {
            let found = ApiProvenance {
                osv_advisories: Some(vec![OsvAdvisorySummary {
                    id: "GHSA-test".into(),
                    severity: word.map(str::to_string),
                    ..Default::default()
                }]),
                ..Default::default()
            };
            rules("online-probe", &found, &policy)[0].1
        };
        assert_eq!(severity(Some("CRITICAL")), Severity::High);
        assert_eq!(severity(Some("MODERATE")), Severity::Medium);
        assert_eq!(severity(None), Severity::Medium);
    }

    #[test]
    fn the_policy_can_turn_osv_off() {
        let mut policy = Policy::default();
        policy.threat_intel.osv_enabled = false;
        let mut online = OnlineSignals::new(&policy);
        online.osv = |_, _, _| panic!("must not be asked");
        let result = online.advisories(Ecosystem::Npm, "online-probe", "1.2.3");
        assert!(matches!(result.state, OsvLookupState::NotApplicable(_)));
    }

    #[test]
    fn a_silent_osv_is_not_asked_for_every_package() {
        let policy = Policy::default();
        let mut online = OnlineSignals::new(&policy);
        online.osv = silent;
        for _ in 0..MAX_OSV_FAILURES {
            online.advisories(Ecosystem::Npm, "online-probe", "1.2.3");
        }
        online.osv = |_, _, _| panic!("must not be asked again");
        let result = online.advisories(Ecosystem::Npm, "online-probe", "1.2.3");
        assert!(matches!(result.state, OsvLookupState::Unavailable(_)));
    }

    #[test]
    fn an_internal_name_is_a_finding_once_the_public_registry_has_it() {
        let mut policy = Policy::try_parse_yaml(
            "package_policy:\n  internal_package_names:\n    - {ecosystem: npm, name: '@acme/*'}\n",
        )
        .unwrap();
        let ask = |policy: &Policy, existence, signals| {
            let online = OnlineSignals::new(policy);
            let found =
                provenance(online.complete(Ecosystem::Npm, "@acme/tool", None, signals, existence));
            rules("@acme/tool", &found, policy)
        };
        assert_eq!(
            ask(&policy, PackageExistence::Exists, exists()),
            [(RuleId::PackageDependencyConfusion, Severity::High)]
        );
        // Not on the public registry: this is how an internal package looks.
        assert!(ask(
            &policy,
            PackageExistence::NotFound,
            ApiSignals::unavailable("404")
        )
        .is_empty());
        policy.package_policy.block_dependency_confusion = false;
        assert_eq!(
            ask(&policy, PackageExistence::Exists, exists()),
            [(RuleId::PackageDependencyConfusion, Severity::Medium)]
        );
    }
}
