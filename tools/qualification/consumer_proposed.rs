//! External caller of the isolated Jiff/yaml_serde API, not a 0.5.x program.
use jiff::{civil::Date, SignedDuration, Timestamp};
use serde_json::json;
use std::fs;
use tirith_core::command_card::{
    generate_keypair, hex_encode, key_id_for_pubkey, Card, VerifyFailure,
};
use tirith_core::history::HistoryReader;
use tirith_core::history_aggregate::summarize;
use tirith_core::policy_migrations::{detect_schema_version, migrate_forward, MigrationError};
use tirith_core::policy_rollout::{ClientImpact, ExceptionImpact};
use tirith_core::trust_grants::{expiry, expiry_from_ttl, expiry_value, Expiry};
use tirith_core::utc;

const LEGACY_ONLY: [&str; 2] = ["2016-12-31T23:59:60Z", "9999-12-31T23:59:59Z"];

fn deadlines() {
    let now: Timestamp = utc::parse_rfc3339("2024-02-29T23:59:00.120Z").unwrap();
    let minute = SignedDuration::from_secs(60);
    let deadline = now.checked_add(minute).unwrap();
    assert_eq!(deadline.duration_since(now), minute);
    let stored = Some("2024-03-01T01:00:00.120+01:00");
    assert_eq!(
        expiry_from_ttl("1m", now).unwrap(),
        "2024-03-01T00:00:00.120+00:00"
    );
    let before = utc::parse_rfc3339("2024-03-01T00:00:00.119999999Z").unwrap();
    let after = utc::parse_rfc3339("2024-03-01T00:00:00.120000001Z").unwrap();
    assert_eq!(expiry(stored, before), Expiry::Active(deadline.into()));
    assert_eq!(expiry(stored, deadline), Expiry::Expired);
    assert_eq!(expiry(stored, after), Expiry::Expired);
    assert_eq!(expiry(None, now), Expiry::Permanent);
    assert_eq!(expiry_value(Some(&json!(null)), now), Expiry::Permanent);
    for bad in [json!(0), json!(""), json!("2024-03-01T00:00:00")] {
        assert_eq!(expiry_value(Some(&bad), now), Expiry::Invalid);
    }
    for bad in ["0m", "9223372036854775807d"] {
        assert!(expiry_from_ttl(bad, now).is_err());
    }
    assert!(expiry_from_ttl("1m", Timestamp::MAX).is_err());
    let early = Timestamp::from_nanosecond(-1).unwrap();
    assert_eq!(
        (utc::unix_seconds(early), utc::unix_millis(early)),
        (-1, -1)
    );
    assert_eq!(utc::seconds(early), "1969-12-31T23:59:59Z");
    assert_eq!(utc::millis(early), "1969-12-31T23:59:59.999Z");
    assert_eq!(utc::nanos(early), "1969-12-31T23:59:59.999999999Z");
    let long = "2024-03-01T01:00:00.12345678999+01:00";
    assert_eq!(
        utc::normalize_rfc3339(long).unwrap(),
        "2024-03-01T01:00:00.123456789+01:00"
    );
    assert_eq!(
        utc::rfc3339_z(utc::parse_rfc3339(long).unwrap()),
        "2024-03-01T00:00:00.123456789Z"
    );
    for original in LEGACY_ONLY {
        assert!(utc::parse_rfc3339(original).is_err());
        let at = original.parse::<utc::GrantDeadline>().unwrap();
        assert_eq!(expiry(Some(original), early), Expiry::Active(at));
        assert_eq!(expiry(Some(original), at), Expiry::Expired);
    }
}

fn calendar() {
    let dir = tempfile::tempdir().unwrap();
    let day: Date = utc::date(utc::parse_rfc3339("2024-03-01T00:30:00+01:00").unwrap());
    assert_eq!(day, Date::new(2024, 2, 29).unwrap());
    let mut card = Card::new(
        "echo example".into(),
        vec![],
        None,
        vec![],
        false,
        "2024-02-29".into(),
    );
    let (secret, public) = generate_keypair().unwrap();
    card.sign(&secret).unwrap();
    let key = dir
        .path()
        .join(format!("{}.pub", key_id_for_pubkey(&public)));
    fs::write(key, hex_encode(&public)).unwrap();
    assert!(card.not_expired(Date::new(2024, 2, 28).unwrap()).unwrap());
    card.verify_against_trusted(dir.path(), day).unwrap();
    let next = Date::new(2024, 3, 1).unwrap();
    assert_eq!(
        card.verify_against_trusted(dir.path(), next),
        Err(VerifyFailure::Expired)
    );
    card.expires = "2023-02-29".into();
    assert_eq!(card.not_expired(day), Err(VerifyFailure::UnparseableExpiry));

    let path = dir.path().join("history.jsonl");
    fs::write(
        &path,
        concat!(
            "{\"timestamp\":\"2024-02-28T23:59:59.999999999Z\",\"action\":\"Allow\"}\n",
            "{\"timestamp\":\"2024-02-28T19:00:00-05:00\",\"action\":\"WarnAck\"}\n",
            "{\"timestamp\":\"2024-03-01T00:00:00Z\",\"action\":\"Block\"}\n",
            "{\"timestamp\":\"2024-03-01T00:00:00.000000001Z\",\"action\":\"Allow\"}\n",
        ),
    )
    .unwrap();
    let reader = HistoryReader::new(path);
    let now = utc::parse_rfc3339("2024-03-01T00:00:00Z").unwrap();
    let report = summarize(&reader, now, 2, true).unwrap();
    let dates: (Date, Date) = (report.window_start, report.window_end);
    assert_eq!(dates, (day, next));
    let wire = serde_json::to_value(&report).unwrap();
    assert_eq!(wire["window_start"], "2024-02-29");
    assert_eq!(wire["window_end"], "2024-03-01");
    assert_eq!(report.counts.recorded_checks, 2);
    assert_eq!(report.counts.acknowledgement_required_checks, 1);
    assert_eq!(report.counts.blocked_checks, 1);
    assert_eq!(report.future_dated_records, 1);
    assert_eq!(
        summarize(&reader, now, 1, true)
            .unwrap()
            .counts
            .recorded_checks,
        1
    );
    assert_eq!(
        summarize(&reader, now, 31, true)
            .unwrap()
            .counts
            .recorded_checks,
        3
    );
    for invalid in [0, 32] {
        assert!(summarize(&reader, now, invalid, true).is_err());
    }
}

fn typed_rollout() {
    let id = "12345678-1234-4234-9234-123456789abc";
    let mut row = json!({"id":id, "scope":"user", "owner":{"kind":"unavailable"},
        "before":"effective", "proposed":"effective", "permanent":false,
        "owner_verified":false, "proposed_eligibility_available":true});
    let mut client = json!({"id":id, "state":"unavailable"});
    for value in [None, Some(json!(null))] {
        if let Some(value) = value {
            row["expires_at"] = value.clone();
            client["observed_at"] = value;
        }
        assert!(serde_json::from_value::<ExceptionImpact>(row.clone())
            .unwrap()
            .expires_at
            .is_none());
        assert!(serde_json::from_value::<ClientImpact>(client.clone())
            .unwrap()
            .observed_at
            .is_none());
    }
    for (text, canonical) in [
        ("2024-2-29 19:0:0-0500", "2024-03-01T00:00:00Z"),
        (
            "2024-03-01T01:00:00.120000+01:00",
            "2024-03-01T00:00:00.120Z",
        ),
        (
            " +2024-3-1T0:0:0.000123 UTC ",
            "2024-03-01T00:00:00.000123Z",
        ),
    ] {
        row["expires_at"] = json!(text);
        client["observed_at"] = json!(text);
        let grant: ExceptionImpact = serde_json::from_value(row.clone()).unwrap();
        let observation: ClientImpact = serde_json::from_value(client.clone()).unwrap();
        let at: utc::GrantDeadline = grant.expires_at.unwrap();
        let observed: Option<Timestamp> = observation.observed_at;
        assert_eq!(observed.map(utc::GrantDeadline::from), Some(at));
        assert_eq!(
            serde_json::to_value(grant).unwrap()["expires_at"],
            canonical
        );
        assert_eq!(
            serde_json::to_value(observation).unwrap()["observed_at"],
            canonical
        );
    }
    // The relaxed grammar is for old Serde fields, not newly supplied grants.
    assert!(utc::parse_rfc3339("2024-2-29 19:0:0-0500").is_err());
    for text in LEGACY_ONLY {
        row["expires_at"] = json!(text);
        client["observed_at"] = json!(text);
        let grant: ExceptionImpact = serde_json::from_value(row.clone()).unwrap();
        assert_eq!(grant.expires_at, Some(text.parse().unwrap()));
        assert_eq!(serde_json::to_value(grant).unwrap(), row);
        assert!(serde_json::from_value::<ClientImpact>(client.clone()).is_err());
    }
    for bad in [
        json!(false),
        json!("2024-03-01T00:00:00"),
        json!("2016-12-31T23:59:61Z"),
        json!(format!("{}2024-03-01T00:00:00Z", " ".repeat(109))),
    ] {
        row["expires_at"] = bad.clone();
        client["observed_at"] = bad;
        assert!(serde_json::from_value::<ExceptionImpact>(row.clone()).is_err());
        assert!(serde_json::from_value::<ClientImpact>(client.clone()).is_err());
    }
}

fn reject(input: &str, field: &str, shape: &str) {
    let mut raw: yaml_serde::Value = yaml_serde::from_str(input).unwrap();
    let original = raw.clone();
    match migrate_forward(&mut raw).unwrap_err() {
        MigrationError::InvalidVersion => assert_eq!(field, "version"),
        MigrationError::FutureVersion {
            policy_version,
            supported_version,
        } => {
            assert_eq!((field, policy_version, supported_version), ("future", 3, 2));
        }
        MigrationError::MissingMigration { from } => panic!("missing migration from {from}"),
        MigrationError::InvalidField {
            field: path,
            expected,
        } => {
            assert_eq!((path.as_str(), expected), (field, shape));
        }
    }
    assert_eq!(raw, original);
}

fn migration() {
    let mut raw: yaml_serde::Value = yaml_serde::from_str(
        "internal_package_names: [shared, new, new]\npackage_policy:\n  internal_package_names: [{name: shared, ecosystem: npm}]\n",
    ).unwrap();
    assert_eq!(detect_schema_version(&raw).unwrap(), 1);
    migrate_forward(&mut raw).unwrap();
    assert_eq!(
        serde_json::to_value(&raw).unwrap(),
        json!({"schema_version":2,
        "package_policy":{"internal_package_names":[{"name":"shared","ecosystem":"npm"}, {"name":"shared"}, {"name":"new"}]}})
    );
    let once = yaml_serde::to_string(&raw).unwrap();
    migrate_forward(&mut raw).unwrap();
    assert_eq!(yaml_serde::to_string(&raw).unwrap(), once);
    reject("schema_version: 0", "version", "");
    reject("schema_version: 3", "future", "");
    reject(
        "internal_package_names: [valid, 4]",
        "internal_package_names[1]",
        "a non-empty string",
    );
    reject("schema_version: 2\npackage_policy: {internal_package_names: [{name: valid, ecosystem: 42}]}",
        "package_policy.internal_package_names[0].ecosystem", "a string or null");
}

fn main() {
    deadlines();
    calendar();
    typed_rollout();
    migration();
    println!("TIRITH_CONSUMER graph=proposed clock=jiff yaml=yaml_serde legacy_deadlines=2");
}
