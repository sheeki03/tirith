//! External Chrono/serde_yaml caller. Enable `published` only for the released
//! 0.5.0 crate: its three-variant migration error predates field validation.
use chrono::{DateTime, Duration, NaiveDate, SecondsFormat, Utc};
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

fn deadlines() {
    let now: DateTime<Utc> = "2024-02-29T23:59:00.120Z".parse().unwrap();
    let deadline = now.checked_add_signed(Duration::minutes(1)).unwrap();
    let stored = Some("2024-03-01T01:00:00.120+01:00");
    assert_eq!(
        expiry_from_ttl("1m", now).unwrap(),
        "2024-03-01T00:00:00.120+00:00"
    );
    assert_eq!(
        expiry(stored, deadline - Duration::nanoseconds(1)),
        Expiry::Active(deadline)
    );
    assert_eq!(expiry(stored, deadline), Expiry::Expired);
    assert_eq!(
        expiry(stored, deadline + Duration::nanoseconds(1)),
        Expiry::Expired
    );
    assert_eq!(expiry(None, now), Expiry::Permanent);
    assert_eq!(expiry_value(Some(&json!(null)), now), Expiry::Permanent);
    for bad in [json!(0), json!(""), json!("2024-03-01T00:00:00")] {
        assert_eq!(expiry_value(Some(&bad), now), Expiry::Invalid);
    }
    for bad in ["0m", "9223372036854775807d"] {
        assert!(expiry_from_ttl(bad, now).is_err());
    }
    let early: DateTime<Utc> = "1969-12-31T23:59:59.999999999Z".parse().unwrap();
    assert_eq!((early.timestamp(), early.timestamp_millis()), (-1, -1));
    assert_eq!(
        early.to_rfc3339_opts(SecondsFormat::Millis, true),
        "1969-12-31T23:59:59.999Z"
    );
    // These are *active* at the injected clock, not permanent or rounded.
    for text in ["2016-12-31T23:59:60Z", "9999-12-31T23:59:59Z"] {
        let Expiry::Active(at) = expiry(Some(text), early) else {
            panic!("lost legacy deadline")
        };
        assert_eq!(at.to_rfc3339_opts(SecondsFormat::AutoSi, true), text);
        assert_eq!(expiry(Some(text), at), Expiry::Expired);
    }
}

fn calendar() {
    let dir = tempfile::tempdir().unwrap();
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
    let day = NaiveDate::from_ymd_opt(2024, 2, 29).unwrap();
    assert!(card.not_expired(day.pred_opt().unwrap()).unwrap());
    card.verify_against_trusted(dir.path(), day).unwrap();
    assert_eq!(
        card.verify_against_trusted(dir.path(), day.succ_opt().unwrap()),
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
    let now: DateTime<Utc> = "2024-03-01T00:00:00Z".parse().unwrap();
    let report = summarize(&reader, now, 2, true).unwrap();
    let dates: (NaiveDate, NaiveDate) = (report.window_start, report.window_end);
    assert_eq!(dates, (day, now.date_naive()));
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
        ("2016-12-31T23:59:60Z", "2016-12-31T23:59:60Z"),
        ("9999-12-31T23:59:59Z", "9999-12-31T23:59:59Z"),
    ] {
        row["expires_at"] = json!(text);
        client["observed_at"] = json!(text);
        let grant: ExceptionImpact = serde_json::from_value(row.clone()).unwrap();
        let observation: ClientImpact = serde_json::from_value(client.clone()).unwrap();
        let at: DateTime<Utc> = grant.expires_at.unwrap();
        let observed: Option<DateTime<Utc>> = observation.observed_at;
        assert_eq!(observed, Some(at));
        assert_eq!(
            serde_json::to_value(grant).unwrap()["expires_at"],
            canonical
        );
        assert_eq!(
            serde_json::to_value(observation).unwrap()["observed_at"],
            canonical
        );
    }
    for bad in [json!(false), json!("2024-03-01T00:00:00")] {
        row["expires_at"] = bad.clone();
        client["observed_at"] = bad;
        assert!(serde_json::from_value::<ExceptionImpact>(row.clone()).is_err());
        assert!(serde_json::from_value::<ClientImpact>(client.clone()).is_err());
    }
}

fn reject(input: &str, field: &str) {
    let mut raw: serde_yaml::Value = serde_yaml::from_str(input).unwrap();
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
        #[cfg(not(feature = "published"))]
        MigrationError::InvalidField {
            field: path,
            expected,
        } => {
            assert_eq!((path.as_str(), expected), (field, "a non-empty string"));
        }
    }
    assert_eq!(raw, original);
}

fn migration() {
    let mut raw: serde_yaml::Value = serde_yaml::from_str(
        "internal_package_names: [shared, new, new]\npackage_policy:\n  internal_package_names: [{name: shared, ecosystem: npm}]\n",
    ).unwrap();
    assert_eq!(detect_schema_version(&raw).unwrap(), 1);
    migrate_forward(&mut raw).unwrap();
    let scoped = json!({"name":"shared", "ecosystem":"npm"});
    // The released reader deduplicated by name alone. Current migration must
    // not let that scoped entry suppress an all-ecosystem declaration.
    #[cfg(feature = "published")]
    let names = json!([scoped, {"name":"new"}]);
    #[cfg(not(feature = "published"))]
    let names = json!([scoped, {"name":"shared"}, {"name":"new"}]);
    assert_eq!(
        serde_json::to_value(&raw).unwrap(),
        json!({"schema_version":2,"package_policy":{"internal_package_names":names}})
    );
    let once = serde_yaml::to_string(&raw).unwrap();
    migrate_forward(&mut raw).unwrap();
    assert_eq!(serde_yaml::to_string(&raw).unwrap(), once);
    reject("schema_version: 0", "version");
    reject("schema_version: 3", "future");
    #[cfg(not(feature = "published"))]
    reject(
        "internal_package_names: [valid, 4]",
        "internal_package_names[1]",
    );
}

fn main() {
    deadlines();
    calendar();
    typed_rollout();
    migration();
    let graph = if cfg!(feature = "published") {
        "published"
    } else {
        "supported"
    };
    println!("TIRITH_CONSUMER graph={graph} clock=chrono yaml=serde_yaml legacy_deadlines=2");
}
