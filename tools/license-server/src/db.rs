use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

use jiff::{civil::Time, tz::Offset, Timestamp};
use rusqlite::{params, types::ValueRef, Connection, OptionalExtension, Row};

use crate::error::AppError;

/// Whether we have already logged a poison recovery (log once, not every call).
static POISON_LOGGED: AtomicBool = AtomicBool::new(false);

/// Acquire the DB mutex and recover from poison (prior panic) to keep serving requests.
fn acquire_db(lock: &Mutex<Connection>) -> std::sync::MutexGuard<'_, Connection> {
    match lock.lock() {
        Ok(guard) => guard,
        Err(poisoned) => {
            if !POISON_LOGGED.swap(true, Ordering::Relaxed) {
                tracing::error!("DB mutex poisoned by prior panic; recovering with inner state");
            }
            poisoned.into_inner()
        }
    }
}

#[derive(Clone)]
pub struct Db {
    conn: Arc<Mutex<Connection>>,
}

const SCHEMA: &str = r#"
PRAGMA journal_mode = WAL;
PRAGMA foreign_keys = ON;

CREATE TABLE IF NOT EXISTS webhook_events (
    event_id     TEXT PRIMARY KEY,
    event_type   TEXT NOT NULL,
    processed_at TEXT NOT NULL DEFAULT (datetime('now'))
);

CREATE TABLE IF NOT EXISTS subscriptions (
    id             TEXT PRIMARY KEY,
    customer_id    TEXT NOT NULL DEFAULT 'unknown',
    email          TEXT NOT NULL DEFAULT 'unknown',
    tier           TEXT NOT NULL DEFAULT 'unknown',
    status         TEXT NOT NULL DEFAULT 'active',
    product_id     TEXT NOT NULL DEFAULT 'unknown',
    last_event_at  TEXT,
    created_at     TEXT NOT NULL DEFAULT (datetime('now')),
    updated_at     TEXT NOT NULL DEFAULT (datetime('now'))
);

CREATE TABLE IF NOT EXISTS tokens (
    id              INTEGER PRIMARY KEY AUTOINCREMENT,
    subscription_id TEXT NOT NULL REFERENCES subscriptions(id),
    token           TEXT NOT NULL,
    expires_at      INTEGER NOT NULL,
    created_at      TEXT NOT NULL DEFAULT (datetime('now'))
);

CREATE TABLE IF NOT EXISTS api_keys (
    key_hash        TEXT PRIMARY KEY,
    subscription_id TEXT NOT NULL UNIQUE REFERENCES subscriptions(id),
    revoked         INTEGER NOT NULL DEFAULT 0,
    created_at      TEXT NOT NULL DEFAULT (datetime('now'))
);

CREATE TABLE IF NOT EXISTS pending_receipts (
    receipt_secret  TEXT PRIMARY KEY,
    subscription_id TEXT NOT NULL REFERENCES subscriptions(id),
    api_key_enc     BLOB NOT NULL,
    api_key_nonce   BLOB NOT NULL,
    token           TEXT,
    checkout_id     TEXT NOT NULL UNIQUE,
    expires_at      TEXT NOT NULL,
    created_at      TEXT NOT NULL DEFAULT (datetime('now'))
);

CREATE TABLE IF NOT EXISTS dead_letter (
    id              INTEGER PRIMARY KEY AUTOINCREMENT,
    event_id        TEXT NOT NULL UNIQUE,
    subscription_id TEXT,
    event_type      TEXT NOT NULL,
    reason          TEXT NOT NULL,
    occurred_at     TEXT,
    payload         TEXT NOT NULL,
    created_at      TEXT NOT NULL DEFAULT (datetime('now'))
);

-- Additive for existing databases and invisible to the previous reader.
-- A provisional event can predate creation of the subscription itself.
CREATE TABLE IF NOT EXISTS subscription_order (
    subscription_id TEXT PRIMARY KEY,
    revision        INTEGER NOT NULL,
    reconciled      INTEGER NOT NULL,
    held_access     INTEGER NOT NULL DEFAULT 0
);

CREATE INDEX IF NOT EXISTS idx_dead_letter_sub ON dead_letter(subscription_id);
CREATE INDEX IF NOT EXISTS idx_receipts_checkout ON pending_receipts(checkout_id);
CREATE INDEX IF NOT EXISTS idx_receipts_expires ON pending_receipts(expires_at);
CREATE INDEX IF NOT EXISTS idx_sub_customer ON subscriptions(customer_id);
CREATE INDEX IF NOT EXISTS idx_tokens_sub ON tokens(subscription_id);
CREATE INDEX IF NOT EXISTS idx_api_keys_sub ON api_keys(subscription_id);
"#;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum EventTimestampError {
    Missing,
    InvalidIncoming,
    UnreadableStored,
    Stale,
}

pub(crate) enum ProviderTimestamp {
    Ordered(Timestamp),
    Unsupported,
}

/// Whether a `subscription.updated` new-status revokes the API key, matching
/// the status side-effect match in `process_subscription_updated`: `active`
/// and `trialing` un-revoke, `canceled` leaves the key until period end, and
/// everything else (`past_due`, `revoked`, and any unknown status handled
/// defensively) revokes.
/// A dropped update of a revoking status keeps paid access open, so those are
/// the ones worth dead-lettering when they cannot be ordered.
pub(crate) fn status_revokes(new_status: &str) -> bool {
    !matches!(new_status, "active" | "trialing" | "canceled")
}

/// Polar and legacy rows require full RFC3339 dates, seconds and offsets.
/// Jiff also accepts shorter forms, annotations and leap seconds (clamped
/// to :59), which must not silently change lifecycle ordering.
pub(crate) fn parse_provider_timestamp(value: &str) -> Option<ProviderTimestamp> {
    let (base, suffix) = value.split_at_checked(19)?;
    let bytes = base.as_bytes();
    if bytes[4] != b'-'
        || bytes[7] != b'-'
        || !matches!(bytes[10], b'T' | b't' | b' ')
        || bytes[13] != b':'
        || bytes[16] != b':'
    {
        return None;
    }

    // Retain the first nine fractional digits without rounding an event up.
    let (local, zone) = if let Some(fraction) = suffix.strip_prefix('.') {
        let zone = fraction.trim_start_matches(|c: char| c.is_ascii_digit());
        let digits = fraction.len() - zone.len();
        if digits == 0 {
            return None;
        }
        (&value[..20 + digits.min(9)], zone)
    } else {
        (base, suffix)
    };
    let offset = if matches!(zone, "Z" | "z") {
        Offset::UTC
    } else {
        // HH:MM has the same 00:00..23:59 range as a civil clock, unlike
        // Jiff's more permissive UTC offsets. Legacy rows also allow U+2212.
        let hm = zone.strip_prefix(['+', '-', '\u{2212}'])?;
        if !matches!(hm.as_bytes(), [_, _, b':', _, _]) {
            return None;
        }
        let delta = Time::MIN.duration_until(hm.parse().ok()?);
        Offset::try_from(if zone.starts_with('+') { delta } else { -delta }).ok()?
    };
    let local = local.parse().ok()?;
    // Only a syntactically valid clock can reach the provisional path.
    // Never order Jiff's clamped leap second or write a signed UTC year
    // that the next delivery could not read.
    if &bytes[17..] == b"60" {
        return Some(ProviderTimestamp::Unsupported);
    }
    match offset.to_timestamp(local) {
        Ok(timestamp) if Offset::UTC.to_datetime(timestamp).year() >= 0 => {
            Some(ProviderTimestamp::Ordered(timestamp))
        }
        _ => Some(ProviderTimestamp::Unsupported),
    }
}

pub(crate) fn parse_event_timestamp(value: &str) -> Option<Timestamp> {
    match parse_provider_timestamp(value)? {
        ProviderTimestamp::Ordered(timestamp) => Some(timestamp),
        ProviderTimestamp::Unsupported => None,
    }
}

/// An unreadable row is a migration hold, not an incoming event failure.
/// Until an explicit repair no delivery can grant access, change the row or
/// consume the provider's event ID. A revoking delivery still closes access:
/// it suspends the key and stays queued for reconciliation.
pub(crate) fn stored_event_timestamp(value: Option<&str>) -> Result<Option<Timestamp>, AppError> {
    value
        .map(|value| {
            parse_event_timestamp(value).ok_or_else(|| {
                AppError::Internal("stored subscription last_event_at requires migration".into())
            })
        })
        .transpose()
}

/// Read `last_event_at` whatever its stored type. A blob or text that is not
/// UTF-8 becomes a value that [`stored_event_timestamp`] cannot read, so it
/// holds the row like any other unreadable time instead of failing the query.
fn stored_clock(row: &Row<'_>, column: usize) -> rusqlite::Result<Option<String>> {
    Ok(match row.get_ref(column)? {
        ValueRef::Null => None,
        ValueRef::Text(text) => Some(String::from_utf8_lossy(text).into_owned()),
        _ => Some(String::new()),
    })
}

struct SubscriptionOrder {
    stored_clock: Option<String>,
    status: Option<String>,
    revision: i64,
    reconciled: bool,
    pending: bool,
}

fn subscription_order(conn: &Connection, sub_id: &str) -> Result<SubscriptionOrder, AppError> {
    let (stored, status, revision, reconciled, pending) = conn
        .query_row(
            "SELECT s.last_event_at, s.status, COALESCE(o.revision, 0), COALESCE(o.reconciled, 0),
                    EXISTS(SELECT 1 FROM dead_letter WHERE subscription_id=?1
                           AND reason LIKE 'unorderable_revocation:%')
             FROM (SELECT ?1 AS id) target
             LEFT JOIN subscriptions s ON s.id=target.id
             LEFT JOIN subscription_order o ON o.subscription_id=target.id",
            params![sub_id],
            |row| {
                Ok((
                    stored_clock(row, 0)?,
                    row.get(1)?,
                    row.get(2)?,
                    row.get(3)?,
                    row.get(4)?,
                ))
            },
        )
        .map_err(|e| AppError::Internal(format!("db read subscription order: {e}")))?;
    Ok(SubscriptionOrder {
        stored_clock: stored,
        status,
        revision,
        reconciled,
        pending,
    })
}

// Local revisions fence in-flight requests, including ties. They are not
// provider timestamps. An unversioned snapshot stays a barrier to conflicting
// deliveries: only another current-state read can establish their effect.
fn advance_revision(
    conn: &Connection,
    sub_id: &str,
    reconciled: bool,
    held_access: bool,
) -> Result<(), AppError> {
    conn.execute(
        "INSERT INTO subscription_order (subscription_id, revision, reconciled, held_access)
         VALUES (?1, 1, ?2, ?3) ON CONFLICT(subscription_id) DO UPDATE SET
           revision=revision+1, reconciled=MAX(reconciled, excluded.reconciled),
           held_access=excluded.held_access",
        params![sub_id, reconciled, held_access],
    )
    .map_err(|e| AppError::Internal(format!("db advance subscription revision: {e}")))?;
    Ok(())
}

// Read before changing the queue or subscription. A previous snapshot may
// already have restored the key. A suspended key counts only while its
// subscription still has live recovery work, not merely a retained log row.
fn cancellation_entitled(conn: &Connection, sub_id: &str) -> Result<bool, AppError> {
    conn.query_row(
        "SELECT EXISTS(
           SELECT 1 FROM api_keys k JOIN subscriptions s ON s.id=k.subscription_id
           LEFT JOIN subscription_order o ON o.subscription_id=s.id
           WHERE s.id=?1 AND s.status IN ('active','trialing','canceled')
             AND ((k.revoked=0 AND s.tier!='unknown') OR
                  (o.held_access=1 AND EXISTS(
                    SELECT 1 FROM dead_letter dl
                    WHERE dl.subscription_id=s.id AND dl.event_type LIKE 'subscription.%'
                      AND ((dl.reason LIKE 'unorderable_revocation:%'
                            AND dl.created_at > datetime('now', '-90 days'))
                        OR (dl.reason='unresolvable_product' AND s.status='canceled'
                            AND s.tier='unknown' AND o.reconciled=1
                            AND dl.created_at > datetime('now', '-1 hour')))
                  )))
         )",
        params![sub_id],
        |row| row.get(0),
    )
    .map_err(|e| AppError::Internal(format!("db read cancellation entitlement: {e}")))
}

impl SubscriptionOrder {
    fn last_event_at(&self) -> Result<Option<Timestamp>, AppError> {
        stored_event_timestamp(self.stored_clock.as_deref())
    }

    /// Order a delivery that takes access away.
    fn order_revocation(&self, incoming: Option<&str>) -> Result<String, EventTimestampError> {
        match self.last_event_at() {
            Ok(previous) => ordered_event_timestamp(incoming, previous, true),
            Err(_) => Err(EventTimestampError::UnreadableStored),
        }
    }

    fn needs_confirmation(
        &self,
        conn: &Connection,
        sub_id: &str,
        status: &str,
        tier: Option<&str>,
        product_id: Option<&str>,
    ) -> Result<bool, AppError> {
        if self.status.as_deref() == Some("revoked") {
            return Ok(false);
        }
        // Before the first reconciliation an ordered revocation (including
        // a corrected redelivery) can still close access immediately.
        if !self.reconciled {
            return Ok(self.pending && !status_revokes(status));
        }
        if self.pending || self.status.as_deref() != Some(status) {
            return Ok(true);
        }
        // No change to the confirmed state, including its product.
        conn.query_row(
            "SELECT NOT EXISTS(SELECT 1 FROM subscriptions
                               WHERE id=?1 AND tier=?2 AND product_id=?3)",
            params![sub_id, tier, product_id],
            |row| row.get(0),
        )
        .map_err(|e| AppError::Internal(format!("db compare reconciled product: {e}")))
    }
}

pub(crate) fn canonical_event_timestamp(timestamp: Timestamp) -> String {
    format!("{timestamp:.9}")
}

/// Only order against a compatible row version read in the same transaction.
/// An unorderable delivery may revoke provisionally but cannot advance it.
fn ordered_event_timestamp(
    incoming: Option<&str>,
    previous: Option<Timestamp>,
    allow_equal: bool,
) -> Result<String, EventTimestampError> {
    let incoming = incoming.ok_or(EventTimestampError::Missing)?;
    let incoming = parse_event_timestamp(incoming).ok_or(EventTimestampError::InvalidIncoming)?;
    if let Some(previous) = previous {
        if incoming < previous || (incoming == previous && !allow_equal) {
            return Err(EventTimestampError::Stale);
        }
    }
    Ok(canonical_event_timestamp(incoming))
}

const INSERT_DEAD_LETTER_SQL: &str = "INSERT INTO dead_letter \
     (event_id, subscription_id, event_type, reason, occurred_at, payload) \
     VALUES (?1, ?2, ?3, ?4, ?5, ?6) \
     ON CONFLICT(event_id) DO UPDATE SET \
       subscription_id=excluded.subscription_id, \
       event_type=excluded.event_type, \
       reason=excluded.reason, \
       occurred_at=excluded.occurred_at, \
       payload=excluded.payload, \
       created_at=datetime('now') \
     WHERE excluded.reason LIKE 'unorderable_revocation:%' \
       AND dead_letter.reason NOT LIKE 'unorderable_revocation:%'";

const SNAPSHOT_RECHECK: &str = "unorderable_revocation:UnversionedSnapshot";

fn queue_subscription_retry(
    conn: &Connection,
    event_id: &str,
    sub_id: &str,
    event_type: &str,
    reason: &str,
    ordered_at: Option<&str>,
    payload: RedactedDeadLetterPayload,
) -> Result<(), AppError> {
    // A new delivery must not make an expired hold look live again.
    let provisional = reason != "unresolvable_product";
    let held_access = provisional && cancellation_entitled(conn, sub_id)?;
    // Never expose an unsupported time as sortable to a rollback reader.
    // Its original spelling survives in the allowlisted payload.
    let written = conn
        .execute(
            INSERT_DEAD_LETTER_SQL,
            params![
                event_id,
                sub_id,
                event_type,
                reason,
                ordered_at,
                payload.into_inner()
            ],
        )
        .map_err(|e| AppError::Internal(format!("db queue subscription retry: {e}")))?;
    if provisional && written != 0 {
        advance_revision(conn, sub_id, false, held_access)?;
        conn.execute(
            "UPDATE api_keys SET revoked=1 WHERE subscription_id=?1",
            params![sub_id],
        )
        .map_err(|e| AppError::Internal(format!("db provisional revoke: {e}")))?;
    }
    Ok(())
}

/// A corrected delivery supersedes its provisional reconciliation, not
/// an unrelated pending product lookup for the same event.
fn record_ordered_event(
    conn: &Connection,
    sub_id: &str,
    event_id: &str,
    event_type: &str,
) -> Result<(), AppError> {
    conn.execute(
        "INSERT INTO webhook_events (event_id, event_type) VALUES (?1, ?2)",
        params![event_id, event_type],
    )
    .map_err(|e| AppError::Internal(format!("db mark event: {e}")))?;
    conn.execute(
        "DELETE FROM dead_letter WHERE event_id=?1 AND reason LIKE 'unorderable_revocation:%'",
        params![event_id],
    )
    .map_err(|e| AppError::Internal(format!("db resolve provisional event: {e}")))?;
    advance_revision(conn, sub_id, false, false)
}

const DEAD_LETTER_REDACTION_MIGRATION: &str = "dead_letter_payload_redaction_v1";

impl Db {
    pub fn open(path: &str) -> Result<Self, AppError> {
        let conn =
            Connection::open(path).map_err(|e| AppError::Internal(format!("db open: {e}")))?;
        conn.execute_batch(SCHEMA)
            .map_err(|e| AppError::Internal(format!("db schema: {e}")))?;
        Self::migrate(&conn)?;
        Ok(Db {
            conn: Arc::new(Mutex::new(conn)),
        })
    }

    /// Run schema migrations. Safe to call repeatedly — each migration is
    /// guarded by column-existence checks.
    fn migrate(conn: &Connection) -> Result<(), AppError> {
        // Rename the legacy `price_id` column to `product_id` when the old
        // column exists but the new one does not.
        let has_price_id = conn
            .prepare("SELECT price_id FROM subscriptions LIMIT 0")
            .is_ok();
        let has_product_id = conn
            .prepare("SELECT product_id FROM subscriptions LIMIT 0")
            .is_ok();

        if has_price_id && !has_product_id {
            conn.execute_batch("ALTER TABLE subscriptions RENAME COLUMN price_id TO product_id")
                .map_err(|e| AppError::Internal(format!("migration price_id→product_id: {e}")))?;
        }

        conn.execute_batch(
            "CREATE TABLE IF NOT EXISTS schema_migrations (
                 name TEXT PRIMARY KEY,
                 applied_at TEXT NOT NULL DEFAULT (datetime('now'))
             );",
        )
        .map_err(|e| AppError::Internal(format!("migration marker schema: {e}")))?;
        let dead_letters_redacted: bool = conn
            .query_row(
                "SELECT EXISTS(SELECT 1 FROM schema_migrations WHERE name=?1)",
                params![DEAD_LETTER_REDACTION_MIGRATION],
                |row| row.get(0),
            )
            .map_err(|e| AppError::Internal(format!("migration marker read: {e}")))?;

        if !dead_letters_redacted {
            // Older releases persisted the complete provider event in
            // dead_letter, including customer email and arbitrary metadata.
            // Rewrite the retained set exactly once. The rows and marker share
            // one transaction so a crash or rejected row cannot publish a
            // partial privacy migration.
            let tx = conn
                .unchecked_transaction()
                .map_err(|e| AppError::Internal(format!("migration redaction tx: {e}")))?;
            let legacy_dead_letters = {
                match tx.prepare(
                    "SELECT id, event_type, occurred_at, subscription_id, payload FROM dead_letter",
                ) {
                    Ok(mut statement) => statement
                        .query_map([], |row| {
                            Ok((
                                row.get::<_, i64>(0)?,
                                row.get::<_, String>(1)?,
                                row.get::<_, Option<String>>(2)?,
                                row.get::<_, Option<String>>(3)?,
                                row.get::<_, String>(4)?,
                            ))
                        })
                        .map_err(|e| {
                            AppError::Internal(format!("migration read dead-letter: {e}"))
                        })?
                        .collect::<Result<Vec<_>, _>>()
                        .map_err(|e| {
                            AppError::Internal(format!("migration collect dead-letter: {e}"))
                        })?,
                    // Direct partial-schema tests may construct only the
                    // subscriptions table. Production creates dead_letter
                    // before migrations, so absence is a safe no-op.
                    Err(_) => Vec::new(),
                }
            };
            for (id, event_type, occurred_at, subscription_id, payload) in legacy_dead_letters {
                let parsed = serde_json::from_str::<serde_json::Value>(&payload).ok();
                let data = parsed.as_ref().and_then(|value| value.get("data"));
                let safe_text = |field: &str| {
                    data.and_then(|value| value.get(field))
                        .and_then(serde_json::Value::as_str)
                };
                let redacted = RedactedDeadLetterPayload::lifecycle(
                    &event_type,
                    occurred_at.as_deref(),
                    subscription_id.as_deref(),
                    safe_text("status"),
                    safe_text("product_id"),
                    safe_text("checkout_id"),
                    safe_text("customer_id"),
                    safe_text("tier"),
                );
                tx.execute(
                    "UPDATE dead_letter SET payload=?1 WHERE id=?2",
                    params![redacted.into_inner(), id],
                )
                .map_err(|e| AppError::Internal(format!("migration redact dead-letter: {e}")))?;
            }
            tx.execute(
                "INSERT INTO schema_migrations (name) VALUES (?1)",
                params![DEAD_LETTER_REDACTION_MIGRATION],
            )
            .map_err(|e| AppError::Internal(format!("migration marker insert: {e}")))?;
            tx.commit()
                .map_err(|e| AppError::Internal(format!("migration redaction commit: {e}")))?;
        }

        Ok(())
    }

    pub fn open_readonly(path: &str) -> Result<Connection, AppError> {
        Connection::open_with_flags(
            path,
            rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY | rusqlite::OpenFlags::SQLITE_OPEN_NO_MUTEX,
        )
        .map_err(|e| AppError::Internal(format!("db open readonly: {e}")))
    }

    pub async fn event_exists(&self, event_id: &str) -> Result<bool, AppError> {
        let conn = self.conn.clone();
        let eid = event_id.to_string();
        tokio::task::spawn_blocking(move || {
            let conn = acquire_db(&conn);
            let exists: bool = conn
                .query_row(
                    "SELECT 1 FROM webhook_events WHERE event_id=?1",
                    params![eid],
                    |_| Ok(true),
                )
                .optional()
                .map_err(|e| AppError::Internal(format!("db idempotency check: {e}")))?
                .unwrap_or(false);
            Ok(exists)
        })
        .await
        .map_err(|e| AppError::Internal(format!("spawn_blocking: {e}")))?
    }

    /// First-time provision path (triggered by `order.paid` or the first
    /// `subscription.active`).
    pub async fn process_subscription_created(
        &self,
        data: CreatedData,
    ) -> Result<CreatedOutcome, AppError> {
        let conn = self.conn.clone();
        tokio::task::spawn_blocking(move || {
            let conn = acquire_db(&conn);
            let tx = conn.unchecked_transaction()
                .map_err(|e| AppError::Internal(format!("db tx: {e}")))?;

            let exists: bool = tx
                .query_row(
                    "SELECT 1 FROM webhook_events WHERE event_id=?1",
                    params![data.event_id],
                    |_| Ok(true),
                )
                .optional()
                .map_err(|e| AppError::Internal(format!("db idem: {e}")))?
                .unwrap_or(false);
            if exists {
                tx.commit().map_err(|e| AppError::Internal(format!("db commit: {e}")))?;
                return Ok(CreatedOutcome::Duplicate);
            }

            let order = subscription_order(&tx, &data.subscription_id)?;
            let occurred_at = match ordered_event_timestamp(
                data.occurred_at.as_deref(),
                order.last_event_at()?,
                false,
            ) {
                Ok(timestamp) => timestamp,
                Err(_) => {
                    tx.execute(
                        "INSERT INTO webhook_events (event_id, event_type) VALUES (?1, ?2)",
                        params![data.event_id, data.event_type],
                    )
                    .map_err(|e| AppError::Internal(format!("db mark stale created: {e}")))?;
                    tx.commit()
                        .map_err(|e| AppError::Internal(format!("db commit: {e}")))?;
                    return Ok(CreatedOutcome::StaleIgnored);
                }
            };

            if order.needs_confirmation(
                &tx,
                &data.subscription_id,
                "active",
                Some(&data.tier),
                Some(&data.product_id),
            )? {
                queue_subscription_retry(
                    &tx,
                    &data.event_id,
                    &data.subscription_id,
                    &data.event_type,
                    SNAPSHOT_RECHECK,
                    Some(&occurred_at),
                    RedactedDeadLetterPayload::lifecycle(
                        &data.event_type,
                        Some(&occurred_at),
                        Some(&data.subscription_id),
                        Some("active"),
                        Some(&data.product_id),
                        data.checkout_id.as_deref(),
                        Some(&data.customer_id),
                        Some(&data.tier),
                    ),
                )?;
                tx.commit().map_err(|e| AppError::Internal(format!("db commit: {e}")))?;
                // Only a full redelivery can safely provision credentials.
                return Err(AppError::Internal("activation awaiting provider confirmation".into()));
            }

            // Reconcile status to 'active' unless the row is already
            // terminal ('revoked'). The CASE preserves 'revoked' so the
            // guard below can detect it.
            tx.execute(
                "INSERT INTO subscriptions (id, customer_id, email, tier, status, product_id, last_event_at)
                 VALUES (?1, ?2, ?3, ?4, 'active', ?5, ?6)
                 ON CONFLICT(id) DO UPDATE SET
                   -- repo-0444: a reordered `created` must not flip a
                   -- payment-failed ('past_due') or terminal ('revoked') row
                   -- back to 'active'; a user-canceled row still reconciles.
                   status=CASE WHEN subscriptions.status IN ('revoked','past_due') THEN subscriptions.status ELSE 'active' END,
                   email=excluded.email, product_id=excluded.product_id, tier=excluded.tier,
                   last_event_at=excluded.last_event_at,
                   updated_at=datetime('now')",
                params![
                    data.subscription_id,
                    data.customer_id,
                    data.email,
                    data.tier,
                    data.product_id,
                    occurred_at,
                ],
            )
            .map_err(|e| AppError::Internal(format!("db upsert sub: {e}")))?;

            // Re-read status — may still be 'revoked' if the row pre-existed.
            let status: String = tx
                .query_row(
                    "SELECT status FROM subscriptions WHERE id=?1",
                    params![data.subscription_id],
                    |row| row.get(0),
                )
                .map_err(|e| AppError::Internal(format!("db read status: {e}")))?;

            record_ordered_event(&tx, &data.subscription_id, &data.event_id, &data.event_type)?;

            // 'revoked' is absorbing — never provision on top of it.
            if status == "revoked" {
                tx.commit().map_err(|e| AppError::Internal(format!("db commit: {e}")))?;
                return Ok(CreatedOutcome::SkippedRevoked);
            }

            let key_exists: bool = tx
                .query_row(
                    "SELECT 1 FROM api_keys WHERE subscription_id=?1",
                    params![data.subscription_id],
                    |_| Ok(true),
                )
                .optional()
                .map_err(|e| AppError::Internal(format!("db key check: {e}")))?
                .unwrap_or(false);

            if key_exists {
                tx.commit().map_err(|e| AppError::Internal(format!("db commit: {e}")))?;
                return Ok(CreatedOutcome::AlreadyProvisioned);
            }

            // past_due starts with the key flagged as revoked — partial
            // provision.
            let revoked = if status == "past_due" { 1 } else { 0 };

            tx.execute(
                "INSERT INTO api_keys (key_hash, subscription_id, revoked) VALUES (?1, ?2, ?3)",
                params![data.key_hash, data.subscription_id, revoked],
            )
            .map_err(|e| AppError::Internal(format!("db insert key: {e}")))?;

            // Tokens are only issued on full (non-past_due) provisioning.
            if revoked == 0 {
                if let Some(ref token) = data.token {
                    tx.execute(
                        "INSERT INTO tokens (subscription_id, token, expires_at) VALUES (?1, ?2, ?3)",
                        params![data.subscription_id, token, data.token_expires_at],
                    )
                    .map_err(|e| AppError::Internal(format!("db insert token: {e}")))?;
                }
            }

            // A pending_receipts row is the one-time browser-delivery vehicle,
            // looked up by checkout_id at /receipt/lookup. Only create it when
            // we have a real checkout_id. For checkout-less subscriptions
            // (checkout_id is None) there is no browser checkout redirect to
            // deliver through, and a row keyed by a guessable placeholder (the
            // old "unknown" value) would be raceable via
            // /receipt/lookup?checkout=unknown. The key/token/subscription are
            // still provisioned above; out-of-band subscribers use the API key
            // with `tirith license refresh`.
            if let Some(ref checkout_id) = data.checkout_id {
                tx.execute(
                    "INSERT INTO pending_receipts (receipt_secret, subscription_id, api_key_enc, api_key_nonce, token, checkout_id, expires_at)
                     VALUES (?1, ?2, ?3, ?4, ?5, ?6, datetime('now', '+1 hour'))",
                    params![
                        data.receipt_secret,
                        data.subscription_id,
                        data.api_key_enc,
                        data.api_key_nonce,
                        if revoked == 0 { data.token.as_deref() } else { None },
                        checkout_id,
                    ],
                )
                .map_err(|e| AppError::Internal(format!("db insert receipt: {e}")))?;
            }

            tx.commit().map_err(|e| AppError::Internal(format!("db commit: {e}")))?;
            if revoked == 1 {
                Ok(CreatedOutcome::PartialProvisioned)
            } else {
                Ok(CreatedOutcome::Provisioned)
            }
        })
        .await
        .map_err(|e| AppError::Internal(format!("spawn_blocking: {e}")))?
    }

    /// `subscription.revoked`: terminal state, revokes the API key.
    pub async fn process_subscription_revoked(&self, data: RevokedData) -> Result<bool, AppError> {
        let conn = self.conn.clone();
        tokio::task::spawn_blocking(move || {
            let conn = acquire_db(&conn);
            let tx = conn.unchecked_transaction()
                .map_err(|e| AppError::Internal(format!("db tx: {e}")))?;

            let exists: bool = tx
                .query_row(
                    "SELECT 1 FROM webhook_events WHERE event_id=?1",
                    params![data.event_id],
                    |_| Ok(true),
                )
                .optional()
                .map_err(|e| AppError::Internal(format!("db idem: {e}")))?
                .unwrap_or(false);
            if exists {
                tx.commit().map_err(|e| AppError::Internal(format!("db commit: {e}")))?;
                return Ok(false);
            }

            let order = subscription_order(&tx, &data.subscription_id)?;
            let defer = |reason: &str, ordered_at: Option<&str>| {
                queue_subscription_retry(
                    &tx,
                    &data.event_id,
                    &data.subscription_id,
                    "subscription.revoked",
                    reason,
                    ordered_at,
                    RedactedDeadLetterPayload::lifecycle(
                        "subscription.revoked",
                        data.occurred_at.as_deref(),
                        Some(&data.subscription_id),
                        Some("revoked"),
                        data.product_id.as_deref(),
                        None,
                        data.customer_id.as_deref(),
                        data.tier.as_deref(),
                    ),
                )
            };
            let occurred_at = match order.order_revocation(data.occurred_at.as_deref()) {
                Ok(timestamp) if order.reconciled && order.status.as_deref() != Some("revoked") => {
                    defer(SNAPSHOT_RECHECK, Some(&timestamp))?;
                    tx.commit().map_err(|e| AppError::Internal(format!("db commit: {e}")))?;
                    return Ok(false);
                }
                Ok(occurred_at) => occurred_at,
                Err(reason) => {
                    tracing::warn!(
                        event_id = %data.event_id,
                        ?reason,
                        "subscription.revoked did not carry an orderable timestamp; timeline unchanged"
                    );
                    if matches!(reason, EventTimestampError::Stale) {
                        tx.execute(
                            "INSERT INTO webhook_events (event_id, event_type) VALUES (?1, 'subscription.revoked')",
                            params![data.event_id],
                        )
                        .map_err(|e| AppError::Internal(format!("db mark stale revoked: {e}")))?;
                    } else {
                        defer(&format!("unorderable_revocation:{reason:?}"), None)?;
                    }
                    tx.commit()
                        .map_err(|e| AppError::Internal(format!("db commit: {e}")))?;
                    return Ok(false);
                }
            };

            tx.execute(
                "INSERT INTO subscriptions (id, customer_id, email, tier, status, product_id, last_event_at)
                 VALUES (?1, ?2, ?3, ?4, 'revoked', ?5, ?6)
                 ON CONFLICT(id) DO UPDATE SET
                   status='revoked',
                   customer_id=COALESCE(NULLIF(excluded.customer_id,'unknown'), subscriptions.customer_id),
                   email=COALESCE(NULLIF(excluded.email,'unknown'), subscriptions.email),
                   tier=COALESCE(NULLIF(excluded.tier,'unknown'), subscriptions.tier),
                   product_id=COALESCE(NULLIF(excluded.product_id,'unknown'), subscriptions.product_id),
                   last_event_at=excluded.last_event_at,
                   updated_at=datetime('now')",
                params![
                    data.subscription_id,
                    data.customer_id.as_deref().unwrap_or("unknown"),
                    data.email.as_deref().unwrap_or("unknown"),
                    data.tier.as_deref().unwrap_or("unknown"),
                    data.product_id.as_deref().unwrap_or("unknown"),
                    occurred_at,
                ],
            )
            .map_err(|e| AppError::Internal(format!("db upsert revoked: {e}")))?;

            tx.execute(
                "UPDATE api_keys SET revoked=1 WHERE subscription_id=?1",
                params![data.subscription_id],
            )
            .map_err(|e| AppError::Internal(format!("db revoke key: {e}")))?;

            record_ordered_event(&tx, &data.subscription_id, &data.event_id, "subscription.revoked")?;

            tx.commit().map_err(|e| AppError::Internal(format!("db commit: {e}")))?;
            Ok(true)
        })
        .await
        .map_err(|e| AppError::Internal(format!("spawn_blocking: {e}")))?
    }

    pub async fn has_api_key(&self, subscription_id: &str) -> Result<bool, AppError> {
        let conn = self.conn.clone();
        let sid = subscription_id.to_string();
        tokio::task::spawn_blocking(move || {
            let conn = acquire_db(&conn);
            let exists: bool = conn
                .query_row(
                    "SELECT 1 FROM api_keys WHERE subscription_id=?1",
                    params![sid],
                    |_| Ok(true),
                )
                .optional()
                .map_err(|e| AppError::Internal(format!("db key exists check: {e}")))?
                .unwrap_or(false);
            Ok(exists)
        })
        .await
        .map_err(|e| AppError::Internal(format!("spawn_blocking: {e}")))?
    }

    /// `subscription.updated`: status transitions with a terminal guard so
    /// a prior `revoked` row absorbs later state changes.
    pub async fn process_subscription_updated(
        &self,
        data: UpdatedData,
    ) -> Result<UpdatedOutcome, AppError> {
        let conn = self.conn.clone();
        tokio::task::spawn_blocking(move || {
            let conn = acquire_db(&conn);
            let tx = conn.unchecked_transaction()
                .map_err(|e| AppError::Internal(format!("db tx: {e}")))?;

            let exists: bool = tx
                .query_row(
                    "SELECT 1 FROM webhook_events WHERE event_id=?1",
                    params![data.event_id],
                    |_| Ok(true),
                )
                .optional()
                .map_err(|e| AppError::Internal(format!("db idem: {e}")))?
                .unwrap_or(false);
            if exists {
                tx.commit().map_err(|e| AppError::Internal(format!("db commit: {e}")))?;
                return Ok(UpdatedOutcome::Duplicate);
            }

            let order = subscription_order(&tx, &data.subscription_id)?;
            let queue = |reason: &str, ordered_at: Option<&str>| {
                queue_subscription_retry(
                    &tx,
                    &data.event_id,
                    &data.subscription_id,
                    &data.event_type,
                    reason,
                    ordered_at,
                    RedactedDeadLetterPayload::lifecycle(
                        &data.event_type,
                        data.occurred_at.as_deref(),
                        Some(&data.subscription_id),
                        Some(&data.new_status),
                        data.product_id.as_deref(),
                        None,
                        data.customer_id.as_deref(),
                        data.tier.as_deref(),
                    ),
                )
            };

            // Missing, malformed, and stale timestamps are all non-advances.
            // This check runs before the terminal-state branch so every update
            // has one ordering contract, including events targeting a revoked
            // row and `revoked` updates routed through this generic seam.
            let ordered = if status_revokes(&data.new_status) {
                order.order_revocation(data.occurred_at.as_deref())
            } else {
                ordered_event_timestamp(data.occurred_at.as_deref(), order.last_event_at()?, false)
            };
            let occurred_at = match ordered {
                Ok(occurred_at) => occurred_at,
                Err(reason) => {
                    tracing::warn!(
                        event_id = %data.event_id,
                        ?reason,
                        "subscription update did not carry an orderable timestamp; timeline unchanged"
                    );
                    if !matches!(reason, EventTimestampError::Stale)
                        && status_revokes(&data.new_status)
                    {
                        queue(&format!("unorderable_revocation:{reason:?}"), None)?;
                    }
                    if matches!(reason, EventTimestampError::Stale)
                        || !status_revokes(&data.new_status)
                    {
                        tx.execute(
                            "INSERT INTO webhook_events (event_id, event_type) VALUES (?1, ?2)",
                            params![data.event_id, data.event_type],
                        )
                        .map_err(|e| {
                            AppError::Internal(format!("db mark rejected update: {e}"))
                        })?;
                    }
                    tx.commit()
                        .map_err(|e| AppError::Internal(format!("db commit: {e}")))?;
                    return Ok(if matches!(reason, EventTimestampError::Stale) {
                        UpdatedOutcome::StaleIgnored
                    } else if status_revokes(&data.new_status) {
                        UpdatedOutcome::ReconciliationPending
                    } else {
                        UpdatedOutcome::UnorderableIgnored
                    });
                }
            };

            // revoked absorbs every non-revoked transition.
            if order.status.as_deref() == Some("revoked") && data.new_status != "revoked" {
                tx.execute(
                    "INSERT INTO webhook_events (event_id, event_type) VALUES (?1, ?2)",
                    params![data.event_id, data.event_type],
                )
                .map_err(|e| AppError::Internal(format!("db mark event: {e}")))?;
                tx.commit().map_err(|e| AppError::Internal(format!("db commit: {e}")))?;
                return Ok(UpdatedOutcome::TerminalIgnored);
            }
            if order.needs_confirmation(
                &tx,
                &data.subscription_id,
                &data.new_status,
                data.resolved_tier.as_deref(),
                data.product_id.as_deref(),
            )? {
                queue(SNAPSHOT_RECHECK, Some(&occurred_at))?;
                tx.commit().map_err(|e| AppError::Internal(format!("db commit: {e}")))?;
                return Ok(UpdatedOutcome::ReconciliationPending);
            }

            tx.execute(
                "INSERT INTO subscriptions (id, customer_id, email, tier, status, product_id, last_event_at)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)
                 ON CONFLICT(id) DO UPDATE SET
                   status=excluded.status,
                   customer_id=COALESCE(NULLIF(excluded.customer_id,'unknown'), subscriptions.customer_id),
                   email=COALESCE(NULLIF(excluded.email,'unknown'), subscriptions.email),
                   last_event_at=excluded.last_event_at,
                   updated_at=datetime('now')",
                params![
                    data.subscription_id,
                    data.customer_id.as_deref().unwrap_or("unknown"),
                    data.email.as_deref().unwrap_or("unknown"),
                    data.tier.as_deref().unwrap_or("unknown"),
                    data.new_status,
                    data.product_id.as_deref().unwrap_or("unknown"),
                    occurred_at,
                ],
            )
            .map_err(|e| AppError::Internal(format!("db upsert updated: {e}")))?;

            if let Some(ref tier) = data.resolved_tier {
                if let Some(ref product_id) = data.product_id {
                    tx.execute(
                        "UPDATE subscriptions SET tier=?1, product_id=?2 WHERE id=?3",
                        params![tier, product_id, data.subscription_id],
                    )
                    .map_err(|e| AppError::Internal(format!("db update tier: {e}")))?;
                }
            } else if data.tier_unknown {
                tx.execute(
                    "UPDATE subscriptions SET tier='unknown', product_id=COALESCE(?2, 'unknown') WHERE id=?1",
                    params![data.subscription_id, data.product_id],
                )
                .map_err(|e| AppError::Internal(format!("db set unknown tier: {e}")))?;
            }

            // Side effects by status. The earlier terminal guard means
            // `prev_status == revoked` never reaches this match, so any
            // remaining prev_status (past_due / canceled / active / trialing /
            // None) is safe to un-revoke when transitioning to a benefit-
            // carrying state.
            let outcome = match data.new_status.as_str() {
                "active" | "trialing" => {
                    let rows = tx
                        .execute(
                            "UPDATE api_keys SET revoked=0 WHERE subscription_id=?1",
                            params![data.subscription_id],
                        )
                        .map_err(|e| AppError::Internal(format!("db unrevoke: {e}")))?;
                    if rows == 0 {
                        UpdatedOutcome::ActiveNoKey
                    } else {
                        UpdatedOutcome::Unrevoked
                    }
                }
                "canceled" => {
                    // Benefits continue until period end, so the key is
                    // left as-is.
                    UpdatedOutcome::StatusUpdated
                }
                "past_due" => {
                    tx.execute(
                        "UPDATE api_keys SET revoked=1 WHERE subscription_id=?1",
                        params![data.subscription_id],
                    )
                    .map_err(|e| AppError::Internal(format!("db revoke: {e}")))?;
                    UpdatedOutcome::Revoked
                }
                "revoked" => {
                    tx.execute(
                        "UPDATE api_keys SET revoked=1 WHERE subscription_id=?1",
                        params![data.subscription_id],
                    )
                    .map_err(|e| AppError::Internal(format!("db revoke: {e}")))?;
                    UpdatedOutcome::Revoked
                }
                _ => {
                    // Unknown status → revoke defensively.
                    tx.execute(
                        "UPDATE api_keys SET revoked=1 WHERE subscription_id=?1",
                        params![data.subscription_id],
                    )
                    .map_err(|e| AppError::Internal(format!("db revoke unknown: {e}")))?;
                    UpdatedOutcome::UnknownStatusRevoked
                }
            };

            record_ordered_event(&tx, &data.subscription_id, &data.event_id, &data.event_type)?;
            if data.tier_unknown {
                // Replace any provisional retry only after the correction
                // has passed ordering and terminal checks, in this same tx.
                queue("unresolvable_product", Some(&occurred_at))?;
            }

            tx.commit().map_err(|e| AppError::Internal(format!("db commit: {e}")))?;
            Ok(outcome)
        })
        .await
        .map_err(|e| AppError::Internal(format!("spawn_blocking: {e}")))?
    }

    pub async fn receipt_lookup(&self, checkout_id: &str) -> Result<Option<String>, AppError> {
        let conn = self.conn.clone();
        let cid = checkout_id.to_string();
        tokio::task::spawn_blocking(move || {
            let conn = acquire_db(&conn);
            let secret: Option<String> = conn
                .query_row(
                    "SELECT receipt_secret FROM pending_receipts WHERE checkout_id=?1 AND expires_at > datetime('now')",
                    params![cid],
                    |row| row.get(0),
                )
                .optional()
                .map_err(|e| AppError::Internal(format!("db receipt lookup: {e}")))?;
            Ok(secret)
        })
        .await
        .map_err(|e| AppError::Internal(format!("spawn_blocking: {e}")))?
    }

    /// Non-destructive availability check for confirmation pages. This avoids
    /// loading encrypted credentials for safe GET/HEAD requests.
    pub async fn receipt_available(&self, receipt_secret: &str) -> Result<bool, AppError> {
        let conn = self.conn.clone();
        let secret = receipt_secret.to_string();
        tokio::task::spawn_blocking(move || {
            let conn = acquire_db(&conn);
            let exists: i64 = conn
                .query_row(
                    "SELECT EXISTS(SELECT 1 FROM pending_receipts WHERE receipt_secret=?1 AND expires_at > datetime('now'))",
                    params![secret],
                    |row| row.get(0),
                )
                .map_err(|e| AppError::Internal(format!("db receipt availability: {e}")))?;
            Ok(exists != 0)
        })
        .await
        .map_err(|e| AppError::Internal(format!("spawn_blocking: {e}")))?
    }

    /// repo-0237: non-destructive read of a pending receipt. `receipt_consume`
    /// peeks, decrypts/validates, and only then calls the atomic consume below
    /// — a decryption/validation failure must not destroy the only recoverable
    /// encrypted API key.
    pub async fn receipt_peek(&self, receipt_secret: &str) -> Result<Option<ReceiptRow>, AppError> {
        let conn = self.conn.clone();
        let secret = receipt_secret.to_string();
        tokio::task::spawn_blocking(move || {
            let conn = acquire_db(&conn);
            let row: Option<ReceiptRow> = conn
                .query_row(
                    "SELECT subscription_id, api_key_enc, api_key_nonce, token, checkout_id FROM pending_receipts WHERE receipt_secret=?1 AND expires_at > datetime('now')",
                    params![secret],
                    |row| {
                        Ok(ReceiptRow {
                            subscription_id: row.get(0)?,
                            api_key_enc: row.get(1)?,
                            api_key_nonce: row.get(2)?,
                            token: row.get(3)?,
                            checkout_id: row.get(4)?,
                        })
                    },
                )
                .optional()
                .map_err(|e| AppError::Internal(format!("db receipt peek: {e}")))?;
            Ok(row)
        })
        .await
        .map_err(|e| AppError::Internal(format!("spawn_blocking: {e}")))?
    }

    /// Atomic consume — DELETE … RETURNING ensures exactly one request
    /// receives the row.
    pub async fn receipt_consume(
        &self,
        receipt_secret: &str,
    ) -> Result<Option<ReceiptRow>, AppError> {
        let conn = self.conn.clone();
        let secret = receipt_secret.to_string();
        tokio::task::spawn_blocking(move || {
            let conn = acquire_db(&conn);
            let row: Option<ReceiptRow> = conn
                .query_row(
                    "DELETE FROM pending_receipts WHERE receipt_secret=?1 AND expires_at > datetime('now') RETURNING subscription_id, api_key_enc, api_key_nonce, token, checkout_id",
                    params![secret],
                    |row| {
                        Ok(ReceiptRow {
                            subscription_id: row.get(0)?,
                            api_key_enc: row.get(1)?,
                            api_key_nonce: row.get(2)?,
                            token: row.get(3)?,
                            checkout_id: row.get(4)?,
                        })
                    },
                )
                .optional()
                .map_err(|e| AppError::Internal(format!("db receipt consume: {e}")))?;
            Ok(row)
        })
        .await
        .map_err(|e| AppError::Internal(format!("spawn_blocking: {e}")))?
    }

    pub async fn lookup_api_key(&self, key_hash: &str) -> Result<Option<String>, AppError> {
        let conn = self.conn.clone();
        let kh = key_hash.to_string();
        tokio::task::spawn_blocking(move || {
            let conn = acquire_db(&conn);
            let sub_id: Option<String> = conn
                .query_row(
                    "SELECT subscription_id FROM api_keys WHERE key_hash=?1 AND revoked=0",
                    params![kh],
                    |row| row.get(0),
                )
                .optional()
                .map_err(|e| AppError::Internal(format!("db key lookup: {e}")))?;
            Ok(sub_id)
        })
        .await
        .map_err(|e| AppError::Internal(format!("spawn_blocking: {e}")))?
    }

    pub async fn get_subscription(&self, sub_id: &str) -> Result<Option<SubRow>, AppError> {
        let conn = self.conn.clone();
        let sid = sub_id.to_string();
        tokio::task::spawn_blocking(move || {
            let conn = acquire_db(&conn);
            let row: Option<SubRow> = conn
                .query_row(
                    "SELECT id, status, tier FROM subscriptions WHERE id=?1",
                    params![sid],
                    |row| {
                        Ok(SubRow {
                            id: row.get(0)?,
                            status: row.get(1)?,
                            tier: row.get(2)?,
                        })
                    },
                )
                .optional()
                .map_err(|e| AppError::Internal(format!("db get sub: {e}")))?;
            Ok(row)
        })
        .await
        .map_err(|e| AppError::Internal(format!("spawn_blocking: {e}")))?
    }

    /// Atomically re-authorize the exact API key/subscription/tier snapshot,
    /// enforce the issuance interval, and publish the token. Revocation or a
    /// lifecycle transition that commits after the route's preliminary read
    /// but before this statement makes the INSERT select zero rows, so no token
    /// can be published after access was withdrawn.
    #[allow(clippy::too_many_arguments)]
    pub async fn publish_refresh_token_if_authorized(
        &self,
        key_hash: &str,
        sub_id: &str,
        expected_tier: &str,
        token: &str,
        expires_at: i64,
        min_interval_secs: i64,
    ) -> Result<RefreshPublishOutcome, AppError> {
        let conn = self.conn.clone();
        let key_hash = key_hash.to_string();
        let sid = sub_id.to_string();
        let tier = expected_tier.to_string();
        let tok = token.to_string();
        tokio::task::spawn_blocking(move || {
            let conn = acquire_db(&conn);
            let inserted = conn
                .execute(
                    // A token whose created_at cannot be parsed (a malformed or
                    // legacy value) makes strftime return NULL. Comparing NULL
                    // would make the row fall OUT of the recency window and let
                    // the rate-limited insert through, which is fail-open. Treat
                    // an unparseable created_at as within the window instead, so
                    // an existing token still blocks a new one: fail closed.
                    "INSERT INTO tokens (subscription_id, token, expires_at)
                     SELECT s.id, ?4, ?5
                     FROM subscriptions s
                     JOIN api_keys k ON k.subscription_id=s.id
                     WHERE k.key_hash=?1
                       AND k.revoked=0
                       AND s.id=?2
                       AND s.tier=?3
                       AND s.status IN ('active','trialing','canceled')
                       AND NOT EXISTS (
                       SELECT 1 FROM tokens
                       WHERE subscription_id=s.id
                         AND (
                           strftime('%s', created_at) IS NULL
                           OR CAST(strftime('%s', created_at) AS INTEGER)
                              > unixepoch('now') - ?6
                         )
                     )",
                    params![key_hash, sid, tier, tok, expires_at, min_interval_secs],
                )
                .map_err(|e| AppError::Internal(format!("db insert refresh token: {e}")))?;
            if inserted == 1 {
                return Ok(RefreshPublishOutcome::Inserted);
            }
            let authorized: bool = conn
                .query_row(
                    "SELECT EXISTS(
                       SELECT 1 FROM subscriptions s
                       JOIN api_keys k ON k.subscription_id=s.id
                       WHERE k.key_hash=?1 AND k.revoked=0 AND s.id=?2
                         AND s.tier=?3 AND s.status IN ('active','trialing','canceled')
                     )",
                    params![key_hash, sid, tier],
                    |row| row.get(0),
                )
                .map_err(|e| AppError::Internal(format!("db refresh reauthorize: {e}")))?;
            Ok(if authorized {
                RefreshPublishOutcome::RateLimited
            } else {
                RefreshPublishOutcome::NotAuthorized
            })
        })
        .await
        .map_err(|e| AppError::Internal(format!("spawn_blocking: {e}")))?
    }

    #[cfg(test)]
    fn count_tokens_for_subscription(&self, sub_id: &str) -> i64 {
        let conn = acquire_db(&self.conn);
        conn.query_row(
            "SELECT COUNT(*) FROM tokens WHERE subscription_id=?1",
            params![sub_id],
            |row| row.get(0),
        )
        .expect("count tokens")
    }

    #[cfg(test)]
    fn delete_tokens_for_subscription(&self, sub_id: &str) {
        let conn = acquire_db(&self.conn);
        conn.execute(
            "DELETE FROM tokens WHERE subscription_id=?1",
            params![sub_id],
        )
        .expect("delete tokens");
    }

    #[cfg(test)]
    pub(crate) fn dead_letter_reason_for_event(&self, event_id: &str) -> Option<String> {
        let conn = acquire_db(&self.conn);
        conn.query_row(
            "SELECT reason FROM dead_letter WHERE event_id=?1",
            params![event_id],
            |row| row.get(0),
        )
        .optional()
        .expect("read dead-letter reason")
    }

    pub async fn insert_dead_letter(&self, dl: DeadLetterData) -> Result<(), AppError> {
        let conn = self.conn.clone();
        tokio::task::spawn_blocking(move || {
            let conn = acquire_db(&conn);
            // Failed initial provisioning must respect the same migration hold.
            let tx = conn
                .unchecked_transaction()
                .map_err(|e| AppError::Internal(format!("db dead letter tx: {e}")))?;
            if let Some(sid) = dl.subscription_id.as_deref() {
                subscription_order(&tx, sid)?.last_event_at()?;
            }
            let written = tx
                .execute(
                    INSERT_DEAD_LETTER_SQL,
                    params![
                        dl.event_id,
                        dl.subscription_id,
                        dl.event_type,
                        dl.reason,
                        dl.occurred_at,
                        dl.payload.into_inner()
                    ],
                )
                .map_err(|e| AppError::Internal(format!("db dead letter: {e}")))?;
            tx.commit()
                .map_err(|e| AppError::Internal(format!("db dead letter commit: {e}")))?;
            if written == 0 {
                tracing::info!(
                    event_id = %dl.event_id,
                    "dead-letter write was superseded by the existing event row"
                );
            }
            Ok(())
        })
        .await
        .map_err(|e| AppError::Internal(format!("spawn_blocking: {e}")))?
    }

    pub async fn cleanup(&self) -> Result<(), AppError> {
        let conn = self.conn.clone();
        tokio::task::spawn_blocking(move || {
            let conn = acquire_db(&conn);
            conn.execute_batch(
                "DELETE FROM pending_receipts WHERE expires_at < datetime('now');
                 DELETE FROM dead_letter WHERE created_at < datetime('now', '-90 days');
                 DELETE FROM tokens WHERE expires_at < (unixepoch('now') - 90*86400);",
            )
            .map_err(|e| AppError::Internal(format!("db cleanup: {e}")))?;
            Ok(())
        })
        .await
        .map_err(|e| AppError::Internal(format!("spawn_blocking: {e}")))?
    }

    /// Returns only subscription-type dead letters — filtered in SQL.
    pub async fn get_retryable_dead_letters(&self) -> Result<Vec<RetryableDeadLetter>, AppError> {
        let conn = self.conn.clone();
        tokio::task::spawn_blocking(move || {
            let conn = acquire_db(&conn);
            let mut stmt = conn
                .prepare(
                    "SELECT dl.id, dl.event_id, dl.subscription_id, dl.event_type, dl.occurred_at, s.tier, s.last_event_at, dl.reason,
                            COALESCE(o.revision, 0), COALESCE(o.reconciled, 0)
                     FROM dead_letter dl
                     LEFT JOIN subscriptions s ON dl.subscription_id = s.id
                     LEFT JOIN subscription_order o ON dl.subscription_id = o.subscription_id
                     WHERE (dl.reason='unresolvable_product'
                            OR dl.reason LIKE 'unorderable_revocation:%')
                       AND dl.event_type LIKE 'subscription.%'
                       AND dl.created_at > CASE
                           WHEN dl.reason='unresolvable_product' THEN datetime('now', '-1 hour')
                           ELSE datetime('now', '-90 days')
                         END
                       AND dl.subscription_id IS NOT NULL",
                )
                .map_err(|e| AppError::Internal(format!("db prepare retry: {e}")))?;
            let rows = stmt
                .query_map([], |row| {
                    Ok(RetryableDeadLetter {
                        id: row.get(0)?,
                        event_id: row.get(1)?,
                        subscription_id: row.get(2)?,
                        event_type: row.get(3)?,
                        occurred_at: row.get(4)?,
                        current_tier: row.get(5)?,
                        last_event_at: stored_clock(row, 6)?,
                        reason: row.get(7)?,
                        revision: row.get(8)?,
                        reconciled: row.get(9)?,
                    })
                })
                .map_err(|e| AppError::Internal(format!("db query retry: {e}")))?
                .collect::<Result<Vec<_>, _>>()
                .map_err(|e| AppError::Internal(format!("db collect retry: {e}")))?;
            Ok(rows)
        })
        .await
        .map_err(|e| AppError::Internal(format!("spawn_blocking: {e}")))?
    }

    pub async fn apply_retry_tier_fix(
        &self,
        entry: RetryableDeadLetter,
        new_tier: &str,
        new_product_id: &str,
    ) -> Result<(), AppError> {
        let conn = self.conn.clone();
        let tier = new_tier.to_string();
        let pid = new_product_id.to_string();
        tokio::task::spawn_blocking(move || {
            let conn = acquire_db(&conn);
            let tx = conn
                .unchecked_transaction()
                .map_err(|e| AppError::Internal(format!("db retry tier tx: {e}")))?;
            if entry.requires_lifecycle() || !entry.claim(&tx, false)? {
                return Ok(());
            }
            let sid = &entry.subscription_id;
            let changed = tx
                .execute(
                    "UPDATE subscriptions SET tier=?1, product_id=?2, updated_at=datetime('now')
                     WHERE id=?3 AND tier='unknown'",
                    params![tier, pid, sid],
                )
                .map_err(|e| AppError::Internal(format!("db retry tier fix: {e}")))?;
            if changed != 0 {
                advance_revision(&tx, sid, false, false)?;
            }
            tx.commit()
                .map_err(|e| AppError::Internal(format!("db retry tier commit: {e}")))
        })
        .await
        .map_err(|e| AppError::Internal(format!("spawn_blocking: {e}")))?
    }

    pub async fn apply_retry_lifecycle_fix(
        &self,
        entry: RetryableDeadLetter,
        current_status: &str,
        current_tier: Option<&str>,
        current_product_id: Option<&str>,
    ) -> Result<bool, AppError> {
        let conn = self.conn.clone();
        let status = current_status.to_string();
        let product_id = current_product_id.map(str::to_string);
        let tier = current_product_id.and(current_tier).map(str::to_string);
        tokio::task::spawn_blocking(move || {
            let conn = acquire_db(&conn);
            let tx = conn
                .unchecked_transaction()
                .map_err(|e| AppError::Internal(format!("db lifecycle retry tx: {e}")))?;
            if !entry.requires_lifecycle() {
                return Ok(false);
            }
            let sid = &entry.subscription_id;
            let continuing = status == "canceled" && cancellation_entitled(&tx, sid)?;
            if !entry.claim(&tx, tier.is_none())? {
                return Ok(false);
            }
            // A keyless activation needs the original signed delivery again:
            // neither credentials nor the full event live in the retry queue.
            let needs_provision = entry.event_type == "subscription.active"
                && status == "active"
                && !tx
                    .query_row(
                        "SELECT EXISTS(SELECT 1 FROM api_keys WHERE subscription_id=?1)",
                        params![sid],
                        |row| row.get::<_, bool>(0),
                    )
                    .map_err(|e| AppError::Internal(format!("db check activation key: {e}")))?;
            // Only a signed, orderable event behind a recheck supplies a
            // provider clock. Never timestamp the snapshot with server time.
            let signed_at = if entry.reason == SNAPSHOT_RECHECK && !needs_provision {
                entry.occurred_at.as_deref()
            } else {
                None
            };
            let changed = tx
                .execute(
                    "INSERT INTO subscriptions (id, tier, status, product_id, last_event_at)
                     VALUES (?1, COALESCE(?2, 'unknown'), ?3, COALESCE(?4, 'unknown'), ?5)
                     ON CONFLICT(id) DO UPDATE SET
                       status=excluded.status, tier=excluded.tier, product_id=excluded.product_id,
                       last_event_at=COALESCE(excluded.last_event_at, subscriptions.last_event_at),
                       updated_at=datetime('now')
                     WHERE subscriptions.status!='revoked' OR excluded.status='revoked'",
                    params![sid, tier, status, product_id, signed_at],
                )
                .map_err(|e| AppError::Internal(format!("db lifecycle reconcile: {e}")))?;

            if changed == 1 {
                let revoked = tier.is_none()
                    || status_revokes(&status)
                    || (status == "canceled" && !continuing);
                tx.execute(
                    "UPDATE api_keys SET revoked=?1 WHERE subscription_id=?2",
                    params![revoked, sid],
                )
                .map_err(|e| AppError::Internal(format!("db reconcile key: {e}")))?;
                // A mapped cancellation carries entitlement on the key itself
                // for any remaining retries. Only an unresolved cancellation
                // still needs the hold; a revoking snapshot extinguishes it.
                advance_revision(&tx, sid, true, tier.is_none() && continuing)?;
                if !needs_provision {
                    tx.execute(
                        "INSERT OR IGNORE INTO webhook_events (event_id, event_type) VALUES (?1, ?2)",
                        params![entry.event_id, entry.event_type],
                    )
                    .map_err(|e| AppError::Internal(format!("db reconcile event: {e}")))?;
                }
            }
            tx.commit()
                .map_err(|e| AppError::Internal(format!("db lifecycle retry commit: {e}")))?;
            Ok(changed == 1)
        })
        .await
        .map_err(|e| AppError::Internal(format!("spawn_blocking: {e}")))?
    }

    pub async fn delete_dead_letter(&self, entry: RetryableDeadLetter) -> Result<(), AppError> {
        let conn = self.conn.clone();
        tokio::task::spawn_blocking(move || {
            let conn = acquire_db(&conn);
            let tx = conn
                .unchecked_transaction()
                .map_err(|e| AppError::Internal(format!("db discard retry tx: {e}")))?;
            entry.claim(&tx, false)?;
            tx.commit()
                .map_err(|e| AppError::Internal(format!("db discard retry commit: {e}")))
        })
        .await
        .map_err(|e| AppError::Internal(format!("spawn_blocking: {e}")))?
    }
}

pub struct CreatedData {
    pub event_id: String,
    pub event_type: String,
    pub subscription_id: String,
    pub customer_id: String,
    pub email: String,
    pub tier: String,
    pub product_id: String,
    pub occurred_at: Option<String>,
    /// Polar checkout id, used as the browser-receipt lookup key. `None` for
    /// checkout-less subscriptions (e.g. admin/API-created), in which case no
    /// `pending_receipts` row is created — there is no browser checkout flow to
    /// deliver one, and a row keyed by a guessable placeholder would let an
    /// attacker race the one-time receipt via `/receipt/lookup`.
    pub checkout_id: Option<String>,
    pub key_hash: String,
    pub token: Option<String>,
    pub token_expires_at: i64,
    pub receipt_secret: String,
    pub api_key_enc: Vec<u8>,
    pub api_key_nonce: Vec<u8>,
}

#[derive(Debug)]
pub enum CreatedOutcome {
    Provisioned,
    PartialProvisioned,
    SkippedRevoked,
    AlreadyProvisioned,
    Duplicate,
    StaleIgnored,
}

pub struct RevokedData {
    pub event_id: String,
    pub subscription_id: String,
    pub customer_id: Option<String>,
    pub email: Option<String>,
    pub tier: Option<String>,
    pub product_id: Option<String>,
    pub occurred_at: Option<String>,
}

pub struct UpdatedData {
    pub event_id: String,
    pub event_type: String,
    pub subscription_id: String,
    pub new_status: String,
    pub customer_id: Option<String>,
    pub email: Option<String>,
    pub tier: Option<String>,
    pub product_id: Option<String>,
    pub occurred_at: Option<String>,
    pub resolved_tier: Option<String>,
    pub tier_unknown: bool,
}

#[derive(Debug, PartialEq)]
pub enum UpdatedOutcome {
    Duplicate,
    Unrevoked,
    Revoked,
    ActiveNoKey,
    StatusUpdated,
    TerminalIgnored,
    /// A genuine event arrived out of order (its `occurred_at` is older than
    /// the row's `last_event_at`). Recorded for idempotency but applied no
    /// status overwrite or `revoked` side-effect, so a stale `active` can
    /// never re-enable a key revoked by a newer `past_due`/`revoked`.
    StaleIgnored,
    /// The event could not be ordered, so a revoking transition was applied
    /// provisionally and queued for current-state reconciliation.
    ReconciliationPending,
    /// A non-revoking event with an invalid timeline was ignored.
    UnorderableIgnored,
    UnknownStatusRevoked,
}

#[allow(dead_code)]
pub struct ReceiptRow {
    pub subscription_id: String,
    pub api_key_enc: Vec<u8>,
    pub api_key_nonce: Vec<u8>,
    pub token: Option<String>,
    pub checkout_id: String,
}

pub struct SubRow {
    pub id: String,
    pub status: String,
    pub tier: String,
}

/// JSON persisted in `dead_letter` can contain identifiers required for
/// reconciliation, but never customer email, credentials, metadata, or
/// arbitrary provider fields. The inner string is private so every insertion
/// seam must use this allowlisted constructor.
#[derive(Debug, Clone)]
pub struct RedactedDeadLetterPayload(String);

impl RedactedDeadLetterPayload {
    #[allow(clippy::too_many_arguments)]
    pub fn lifecycle(
        event_type: &str,
        occurred_at: Option<&str>,
        subscription_id: Option<&str>,
        status: Option<&str>,
        product_id: Option<&str>,
        checkout_id: Option<&str>,
        customer_id: Option<&str>,
        tier: Option<&str>,
    ) -> Self {
        Self(
            serde_json::json!({
                "type": event_type,
                "timestamp": occurred_at,
                "data": {
                    "id": subscription_id,
                    "status": status,
                    "product_id": product_id,
                    "checkout_id": checkout_id,
                    "customer_id": customer_id,
                    "tier": tier,
                }
            })
            .to_string(),
        )
    }

    #[cfg(test)]
    pub fn as_str(&self) -> &str {
        &self.0
    }

    fn into_inner(self) -> String {
        self.0
    }
}

pub struct DeadLetterData {
    pub event_id: String,
    pub subscription_id: Option<String>,
    pub event_type: String,
    pub reason: String,
    pub occurred_at: Option<String>,
    pub payload: RedactedDeadLetterPayload,
}

#[derive(Clone)]
pub struct RetryableDeadLetter {
    pub id: i64,
    pub event_id: String,
    pub subscription_id: String,
    pub event_type: String,
    pub occurred_at: Option<String>,
    pub current_tier: Option<String>,
    pub last_event_at: Option<String>,
    pub reason: String,
    revision: i64,
    reconciled: bool,
}

impl RetryableDeadLetter {
    pub fn requires_lifecycle(&self) -> bool {
        self.reconciled || self.reason.starts_with("unorderable_revocation:")
    }

    // Claim exactly the observed work and subscription version. A stale
    // response cannot remove the next attempt or overwrite an equal-time
    // transition. Failed transactions roll the claim back with the update.
    fn claim(&self, conn: &Connection, keep_product_retry: bool) -> Result<bool, AppError> {
        let order = subscription_order(conn, &self.subscription_id)?;
        if order.revision != self.revision
            || order.last_event_at()? != stored_event_timestamp(self.last_event_at.as_deref())?
        {
            return Ok(false);
        }
        let sql = if keep_product_retry {
            "UPDATE dead_letter SET reason='unresolvable_product',
               created_at=CASE WHEN reason='unresolvable_product' THEN created_at ELSE datetime('now') END
             WHERE id=?1 AND event_id=?2 AND subscription_id=?3 AND reason=?4"
        } else {
            "DELETE FROM dead_letter WHERE id=?1 AND event_id=?2 AND subscription_id=?3 AND reason=?4"
        };
        conn.execute(
            sql,
            params![self.id, self.event_id, self.subscription_id, self.reason],
        )
        .map(|rows| rows == 1)
        .map_err(|e| AppError::Internal(format!("db claim retry: {e}")))
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RefreshPublishOutcome {
    Inserted,
    RateLimited,
    NotAuthorized,
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_db() -> Db {
        Db::open(":memory:").expect("open in-memory db")
    }

    fn make_created(event_id: &str, sub_id: &str, tier: &str) -> CreatedData {
        CreatedData {
            event_id: event_id.to_string(),
            event_type: "subscription.active".to_string(),
            subscription_id: sub_id.to_string(),
            customer_id: "cust_1".to_string(),
            email: "test@example.com".to_string(),
            tier: tier.to_string(),
            product_id: "prod_1".to_string(),
            occurred_at: Some("2024-01-01T00:00:00Z".to_string()),
            checkout_id: Some(format!("checkout_{event_id}")),
            key_hash: format!("keyhash_{sub_id}"),
            token: Some("token_1".to_string()),
            token_expires_at: 9999999999,
            receipt_secret: format!("receipt_{event_id}"),
            api_key_enc: vec![1, 2, 3],
            api_key_nonce: vec![4, 5, 6],
        }
    }

    fn make_revoked(event_id: &str, sub_id: &str) -> RevokedData {
        RevokedData {
            event_id: event_id.to_string(),
            subscription_id: sub_id.to_string(),
            customer_id: Some("cust_1".to_string()),
            email: Some("test@example.com".to_string()),
            tier: Some("team".to_string()),
            product_id: Some("prod_1".to_string()),
            occurred_at: Some("2024-01-03T00:00:00Z".to_string()),
        }
    }

    fn make_updated(event_id: &str, sub_id: &str, status: &str) -> UpdatedData {
        UpdatedData {
            event_id: event_id.to_string(),
            event_type: format!("subscription.{status}"),
            subscription_id: sub_id.to_string(),
            new_status: status.to_string(),
            customer_id: Some("cust_1".to_string()),
            email: Some("test@example.com".to_string()),
            tier: Some("team".to_string()),
            product_id: Some("prod_1".to_string()),
            occurred_at: Some("2024-01-04T00:00:00Z".to_string()),
            resolved_tier: Some("team".to_string()),
            tier_unknown: false,
        }
    }

    /// Helper to read status and key revoked state from DB.
    fn read_state(db: &Db, sub_id: &str) -> (String, Option<bool>) {
        let conn = db.conn.lock().unwrap();
        let status: String = conn
            .query_row(
                "SELECT status FROM subscriptions WHERE id=?1",
                params![sub_id],
                |row| row.get(0),
            )
            .unwrap();
        let revoked: Option<bool> = conn
            .query_row(
                "SELECT revoked FROM api_keys WHERE subscription_id=?1",
                params![sub_id],
                |row| row.get::<_, i32>(0).map(|v| v != 0),
            )
            .optional()
            .unwrap();
        (status, revoked)
    }

    /// Rows in the dead-letter table, as (event_type, reason), for assertions.
    fn dead_letter_rows(db: &Db) -> Vec<(String, String)> {
        let conn = db.conn.lock().unwrap();
        let mut stmt = conn
            .prepare("SELECT event_type, reason FROM dead_letter ORDER BY id")
            .unwrap();
        let rows = stmt
            .query_map([], |row| Ok((row.get(0)?, row.get(1)?)))
            .unwrap()
            .map(|r| r.unwrap())
            .collect();
        rows
    }

    fn dead_letter_payloads(db: &Db) -> Vec<String> {
        let conn = db.conn.lock().unwrap();
        let mut statement = conn
            .prepare("SELECT payload FROM dead_letter ORDER BY id")
            .unwrap();
        statement
            .query_map([], |row| row.get(0))
            .unwrap()
            .map(|row| row.unwrap())
            .collect()
    }

    #[tokio::test]
    async fn unorderable_past_due_update_is_dead_lettered() {
        // `past_due` revokes the API key. An update that cannot be ordered
        // (here a missing timestamp) cannot safely update the timeline, but its
        // revocation is applied provisionally and reconciled from Polar.
        let db = test_db();
        db.process_subscription_created(make_created("evt_1", "sub_1", "team"))
            .await
            .unwrap();

        let mut past_due = make_updated("evt_2", "sub_1", "past_due");
        past_due.occurred_at = None; // Missing -> unorderable, not Stale
        let outcome = db.process_subscription_updated(past_due).await.unwrap();
        assert_eq!(outcome, UpdatedOutcome::ReconciliationPending);

        let rows = dead_letter_rows(&db);
        assert_eq!(
            rows.len(),
            1,
            "a dropped revoking update must be dead-lettered"
        );
        assert_eq!(rows[0].0, "subscription.past_due");
        assert!(rows[0].1.contains("unorderable"), "{}", rows[0].1);
        // Timeline status is unchanged, but access fails closed immediately.
        let (status, revoked) = read_state(&db, "sub_1");
        assert_eq!(status, "active");
        assert_eq!(revoked, Some(true));
    }

    #[tokio::test]
    async fn unorderable_active_update_is_not_dead_lettered() {
        // `active` does not revoke, so a dropped one keeps no paid access open;
        // dead-lettering it would be noise. Only revoking updates are recorded.
        let db = test_db();
        db.process_subscription_created(make_created("evt_1", "sub_1", "team"))
            .await
            .unwrap();
        let mut active = make_updated("evt_2", "sub_1", "active");
        active.occurred_at = Some("not-a-timestamp".to_string()); // InvalidIncoming
        let outcome = db.process_subscription_updated(active).await.unwrap();
        assert_eq!(outcome, UpdatedOutcome::UnorderableIgnored);
        assert!(dead_letter_rows(&db).is_empty());
    }

    #[tokio::test]
    async fn stale_revoking_update_is_not_dead_lettered() {
        // Stale is an ordinary non-advance: the stored state is already at or
        // past this event, so declining it is correct and not a dropped action.
        let db = test_db();
        db.process_subscription_created(make_created("evt_1", "sub_1", "team"))
            .await
            .unwrap();
        let mut past_due = make_updated("evt_2", "sub_1", "past_due");
        // Older than the created event's 2024-01-01 -> Stale, not unorderable.
        past_due.occurred_at = Some("2023-01-01T00:00:00Z".to_string());
        let outcome = db.process_subscription_updated(past_due).await.unwrap();
        assert_eq!(outcome, UpdatedOutcome::StaleIgnored);
        assert!(
            dead_letter_rows(&db).is_empty(),
            "a Stale non-advance must not be dead-lettered"
        );
    }

    #[tokio::test]
    async fn unorderable_revoked_event_is_dead_lettered_but_stale_is_not() {
        // Pins the revoked path the update path now mirrors: Missing/Invalid ->
        // dead-letter, Stale -> not.
        let db = test_db();
        db.process_subscription_created(make_created("evt_1", "sub_1", "team"))
            .await
            .unwrap();

        let mut unorderable = make_revoked("evt_2", "sub_1");
        unorderable.occurred_at = None;
        assert!(!db.process_subscription_revoked(unorderable).await.unwrap());
        assert_eq!(dead_letter_rows(&db).len(), 1);

        let mut stale = make_revoked("evt_3", "sub_1");
        stale.occurred_at = Some("2023-01-01T00:00:00Z".to_string());
        assert!(!db.process_subscription_revoked(stale).await.unwrap());
        assert_eq!(
            dead_letter_rows(&db).len(),
            1,
            "a Stale revoked event must not add a second dead-letter row"
        );
    }

    #[tokio::test]
    async fn revocation_dead_letter_replaces_same_event_tier_failure_and_redacts_email() {
        let db = test_db();
        db.process_subscription_created(make_created("evt_1", "sub_1", "team"))
            .await
            .unwrap();
        db.insert_dead_letter(DeadLetterData {
            event_id: "evt_2".to_string(),
            subscription_id: Some("sub_1".to_string()),
            event_type: "subscription.past_due".to_string(),
            reason: "unresolvable_product".to_string(),
            occurred_at: None,
            payload: RedactedDeadLetterPayload::lifecycle(
                "subscription.past_due",
                None,
                Some("sub_1"),
                Some("past_due"),
                Some("unknown-product"),
                None,
                Some("cust_1"),
                None,
            ),
        })
        .await
        .unwrap();

        let mut past_due = make_updated("evt_2", "sub_1", "past_due");
        past_due.occurred_at = None;
        past_due.email = Some("private@example.com".to_string());
        assert_eq!(
            db.process_subscription_updated(past_due).await.unwrap(),
            UpdatedOutcome::ReconciliationPending
        );
        let rows = dead_letter_rows(&db);
        assert_eq!(rows.len(), 1);
        assert!(rows[0].1.starts_with("unorderable_revocation:"));
        let payloads = dead_letter_payloads(&db);
        assert_eq!(payloads.len(), 1);
        assert!(!payloads[0].contains("private@example.com"));
        assert_eq!(read_state(&db, "sub_1").1, Some(true));
    }

    #[tokio::test]
    async fn lifecycle_reconciliation_restores_only_current_provider_state() {
        let db = test_db();
        db.process_subscription_created(make_created("evt_1", "sub_1", "team"))
            .await
            .unwrap();
        let mut past_due = make_updated("evt_2", "sub_1", "past_due");
        past_due.occurred_at = None;
        assert_eq!(
            db.process_subscription_updated(past_due).await.unwrap(),
            UpdatedOutcome::ReconciliationPending
        );
        let retry = db.get_retryable_dead_letters().await.unwrap().remove(0);
        assert!(db
            .apply_retry_lifecycle_fix(retry, "active", Some("team"), Some("prod_1"))
            .await
            .unwrap());
        assert_eq!(
            read_state(&db, "sub_1"),
            ("active".to_string(), Some(false))
        );
        assert!(dead_letter_rows(&db).is_empty());
        assert!(db.event_exists("evt_2").await.unwrap());
    }

    #[tokio::test]
    async fn unsupported_provisional_rollback_preserves_retry() {
        let temp = tempfile::tempdir().unwrap();
        let dir = std::env::var_os("TIRITH_TEST_EXPORT_ROLLBACK_DIR")
            .map(std::path::PathBuf::from)
            .unwrap_or_else(|| temp.path().to_owned());
        assert!(dir.is_absolute() && dir.read_dir().unwrap().next().is_none());
        let file = dir.join("licenses.db");
        std::fs::File::create_new(&file).unwrap();
        let path = file.to_str().unwrap();
        let db = Db::open(path).unwrap();
        let mut seed = make_created("seed", "sub_1", "team");
        seed.checkout_id = None;
        seed.token = None;
        db.process_subscription_created(seed).await.unwrap();
        let mut delayed = make_revoked("delayed-revoke", "sub_1");
        delayed.occurred_at = Some("2016-12-31T23:59:60Z".into());
        assert!(!db.process_subscription_revoked(delayed).await.unwrap());
        assert_eq!(read_state(&db, "sub_1"), ("active".into(), Some(true)));
        assert!(!db.event_exists("delayed-revoke").await.unwrap());
        drop(db);

        let reader = Db::open_readonly(path).unwrap();
        let (sortable, payload, last): (Option<String>, String, String) = reader
            .query_row(
                "SELECT dl.occurred_at, dl.payload, s.last_event_at FROM dead_letter dl
                 JOIN subscriptions s ON s.id=dl.subscription_id
                 WHERE dl.event_id='delayed-revoke' AND dl.reason LIKE 'unorderable_revocation:%'",
                [],
                |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
            )
            .unwrap();
        assert!(sortable.is_none());
        assert_eq!(last, "2024-01-01T00:00:00.000000000Z");
        assert!(!payload.contains("test@example.com"));
        let payload: serde_json::Value = serde_json::from_str(&payload).unwrap();
        assert_eq!(payload["timestamp"], "2016-12-31T23:59:60Z");
    }

    #[tokio::test]
    async fn reconciliation_guards_delayed_events_across_reopen_and_allows_recovery() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("licenses.db");
        let path = file.to_str().unwrap();
        let db = Db::open(path).unwrap();
        let mut seed = make_created("seed", "sub_1", "team");
        seed.occurred_at = Some("2016-12-31T23:59:58Z".into());
        db.process_subscription_created(seed).await.unwrap();
        let mut due = make_updated("due", "sub_1", "past_due");
        due.occurred_at = Some("2016-12-31T23:59:60Z".into());
        db.process_subscription_updated(due).await.unwrap();
        let retry = db.get_retryable_dead_letters().await.unwrap().remove(0);
        assert!(db
            .apply_retry_lifecycle_fix(retry, "past_due", Some("team"), Some("prod_1"))
            .await
            .unwrap());
        drop(db);

        let db = Db::open(path).unwrap();
        let mut delayed = make_updated("delayed", "sub_1", "active");
        delayed.occurred_at = Some("2016-12-31T23:59:59Z".into());
        assert_eq!(
            db.process_subscription_updated(delayed).await.unwrap(),
            UpdatedOutcome::ReconciliationPending
        );
        assert_eq!(read_stored_clock(&db), "2016-12-31T23:59:58.000000000Z");
        assert_eq!(read_state(&db, "sub_1"), ("past_due".into(), Some(true)));
        assert_eq!(
            db.publish_refresh_token_if_authorized(
                "keyhash_sub_1",
                "sub_1",
                "team",
                "not-issued",
                9_999_999_999,
                0,
            )
            .await
            .unwrap(),
            RefreshPublishOutcome::NotAuthorized
        );
        let retry = db.get_retryable_dead_letters().await.unwrap().remove(0);
        assert!(db
            .apply_retry_lifecycle_fix(retry, "past_due", Some("team"), Some("prod_1"))
            .await
            .unwrap());
        assert_eq!(read_state(&db, "sub_1"), ("past_due".into(), Some(true)));

        let mut recovered = make_updated("recovered", "sub_1", "active");
        recovered.occurred_at = Some("2017-01-01T01:00:00.000000001+01:00".into());
        db.process_subscription_updated(recovered).await.unwrap();
        let retry = db.get_retryable_dead_letters().await.unwrap().remove(0);
        assert!(db
            .apply_retry_lifecycle_fix(retry, "active", Some("team"), Some("prod_1"))
            .await
            .unwrap());
        assert_eq!(read_state(&db, "sub_1"), ("active".into(), Some(false)));
        assert_eq!(read_stored_clock(&db), "2017-01-01T00:00:00.000000001Z");
        assert!(db.event_exists("recovered").await.unwrap());
        let mut stale = make_revoked("stale", "sub_1");
        stale.occurred_at = Some("2017-01-01T00:00:00Z".into());
        assert!(!db.process_subscription_revoked(stale).await.unwrap());
        assert_eq!(read_state(&db, "sub_1"), ("active".into(), Some(false)));
        assert!(dead_letter_rows(&db).is_empty());
    }

    #[tokio::test]
    async fn reconciled_cancellation_only_continues_preexisting_access() {
        for prior in ["active", "past_due"] {
            let db = test_db();
            db.process_subscription_created(make_created("seed", "sub_1", "team"))
                .await
                .unwrap();
            let mut due = make_updated("due", "sub_1", "past_due");
            due.occurred_at = None;
            db.process_subscription_updated(due).await.unwrap();
            let retry = db.get_retryable_dead_letters().await.unwrap().remove(0);
            db.apply_retry_lifecycle_fix(retry, prior, Some("team"), Some("prod_1"))
                .await
                .unwrap();
            db.process_subscription_updated(make_updated("cancel", "sub_1", "canceled"))
                .await
                .unwrap();
            let retry = db.get_retryable_dead_letters().await.unwrap().remove(0);
            db.apply_retry_lifecycle_fix(retry, "canceled", Some("team"), Some("prod_1"))
                .await
                .unwrap();
            assert_eq!(
                read_state(&db, "sub_1"),
                ("canceled".into(), Some(prior == "past_due"))
            );
        }
    }

    async fn queue_provisional_due(db: &Db, event_id: &str) {
        let mut due = make_updated(event_id, "sub_1", "past_due");
        due.occurred_at = Some("2016-12-31T23:59:60Z".into());
        assert_eq!(
            db.process_subscription_updated(due).await.unwrap(),
            UpdatedOutcome::ReconciliationPending
        );
    }

    #[tokio::test]
    async fn reconciled_cancellation_continues_across_overlapping_retries() {
        for (first_status, entitled) in [("canceled", true), ("active", true), ("past_due", false)]
        {
            let db = test_db();
            db.process_subscription_created(make_created("seed", "sub_1", "team"))
                .await
                .unwrap();
            queue_provisional_due(&db, "one").await;
            queue_provisional_due(&db, "two").await;
            assert!(db.lookup_api_key("keyhash_sub_1").await.unwrap().is_none());

            let mut batch = db.get_retryable_dead_letters().await.unwrap();
            let first = batch.pop().unwrap();
            let stale = batch.pop().unwrap();
            assert!(db
                .apply_retry_lifecycle_fix(first, first_status, Some("team"), Some("prod_1"))
                .await
                .unwrap());
            assert!(!db
                .apply_retry_lifecycle_fix(stale, "canceled", Some("team"), Some("prod_1"))
                .await
                .unwrap());
            assert_eq!(
                read_state(&db, "sub_1"),
                (first_status.into(), Some(!entitled))
            );

            let retry = db.get_retryable_dead_letters().await.unwrap().remove(0);
            assert!(db
                .apply_retry_lifecycle_fix(retry, "canceled", Some("team"), Some("prod_1"))
                .await
                .unwrap());
            assert_eq!(
                read_state(&db, "sub_1"),
                ("canceled".into(), Some(!entitled))
            );
            assert_eq!(read_stored_clock(&db), "2024-01-01T00:00:00.000000000Z");
            assert!(dead_letter_rows(&db).is_empty());
        }
    }

    #[tokio::test]
    async fn reconciled_cancellation_rechecks_authority_while_product_is_unmapped() {
        let mut config = crate::config::Config {
            ed25519_seed_hex: String::new(),
            polar_webhook_secret: String::new(),
            polar_api_key: String::new(),
            receipt_encryption_key: [0; 32],
            product_tier_map: Default::default(),
            kid: String::new(),
            token_ttl_days: 0,
            port: 0,
            database_url: String::new(),
            receipt_base_url: None,
            trusted_proxy: false,
            backup_r2_endpoint: None,
            backup_r2_bucket: None,
            backup_r2_access_key_id: None,
            backup_r2_secret_access_key: None,
        };
        let snapshot = |status| serde_json::json!({"status": status, "product_id": "prod_new"});
        for (observed, entitled) in [("canceled", true), ("past_due", false), ("active", false)] {
            let db = test_db();
            db.process_subscription_created(make_created("seed", "sub_1", "team"))
                .await
                .unwrap();
            queue_provisional_due(&db, "due").await;
            config.product_tier_map.clear();
            let retry = db.get_retryable_dead_letters().await.unwrap().remove(0);
            crate::apply_provider_snapshot(&db, &config, retry, &snapshot("canceled"))
                .await
                .unwrap();
            let held = db.get_retryable_dead_letters().await.unwrap().remove(0);
            assert_eq!(held.reason, "unresolvable_product");
            assert_eq!(held.current_tier.as_deref(), Some("unknown"));
            assert!(db.lookup_api_key("keyhash_sub_1").await.unwrap().is_none());

            // Even without a mapping, a subsequent confirmed loss of benefits
            // must invalidate both the hold and any in-flight observation.
            crate::apply_provider_snapshot(&db, &config, held.clone(), &snapshot(observed))
                .await
                .unwrap();
            assert_eq!(read_state(&db, "sub_1"), (observed.into(), Some(true)));
            config
                .product_tier_map
                .insert("prod_new".into(), "pro".into());
            crate::apply_provider_snapshot(&db, &config, held, &snapshot("canceled"))
                .await
                .unwrap();
            assert!(db.lookup_api_key("keyhash_sub_1").await.unwrap().is_none());

            let fresh = db.get_retryable_dead_letters().await.unwrap().remove(0);
            crate::apply_provider_snapshot(&db, &config, fresh, &snapshot("canceled"))
                .await
                .unwrap();
            assert_eq!(
                read_state(&db, "sub_1"),
                ("canceled".into(), Some(!entitled))
            );
            assert_eq!(
                db.get_subscription("sub_1").await.unwrap().unwrap().tier,
                "pro"
            );
            assert_eq!(read_stored_clock(&db), "2024-01-01T00:00:00.000000000Z");
            assert!(dead_letter_rows(&db).is_empty());
        }
    }

    #[tokio::test]
    async fn reconciled_cancellation_does_not_inherit_expired_product_hold() {
        let db = test_db();
        db.process_subscription_created(make_created("seed", "sub_1", "team"))
            .await
            .unwrap();
        queue_provisional_due(&db, "old").await;
        let retry = db.get_retryable_dead_letters().await.unwrap().remove(0);
        assert!(db
            .apply_retry_lifecycle_fix(retry, "canceled", None, Some("prod_new"))
            .await
            .unwrap());
        db.conn
            .lock()
            .unwrap()
            .execute(
                "UPDATE dead_letter SET created_at=datetime('now', '-2 hours') WHERE event_id='old'",
                [],
            )
            .unwrap();
        queue_provisional_due(&db, "new").await;
        let retry = db.get_retryable_dead_letters().await.unwrap().remove(0);
        assert_eq!(retry.event_id, "new");
        assert!(db
            .apply_retry_lifecycle_fix(retry, "canceled", Some("pro"), Some("prod_new"))
            .await
            .unwrap());
        assert!(db.lookup_api_key("keyhash_sub_1").await.unwrap().is_none());
    }

    #[tokio::test]
    async fn keyless_activation_waits_for_authority_and_full_redelivery() {
        let db = test_db();
        let mut paused = make_updated("pause", "sub_1", "paused");
        paused.occurred_at = None;
        db.process_subscription_updated(paused).await.unwrap();
        let retry = db.get_retryable_dead_letters().await.unwrap().remove(0);
        db.apply_retry_lifecycle_fix(retry, "paused", Some("team"), Some("prod_1"))
            .await
            .unwrap();
        let activate = || db.process_subscription_created(make_created("active", "sub_1", "team"));
        assert!(matches!(activate().await, Err(AppError::Internal(_))));
        assert!(!db.has_api_key("sub_1").await.unwrap());
        assert_eq!(count_receipts(&db, "sub_1"), 0);
        assert_eq!(db.count_tokens_for_subscription("sub_1"), 0);
        let retry = db.get_retryable_dead_letters().await.unwrap().remove(0);
        db.apply_retry_lifecycle_fix(retry, "active", Some("team"), Some("prod_1"))
            .await
            .unwrap();
        assert!(!db.event_exists("active").await.unwrap());
        assert!(matches!(
            activate().await.unwrap(),
            CreatedOutcome::Provisioned
        ));
        assert!(matches!(
            activate().await.unwrap(),
            CreatedOutcome::Duplicate
        ));
        assert_eq!(count_receipts(&db, "sub_1"), 1);
        assert_eq!(db.count_tokens_for_subscription("sub_1"), 1);
    }

    #[test]
    fn event_timestamps_keep_legacy_storage_precision_and_ties() {
        for (incoming, stored) in [
            (
                "2024-02-29T23:30:00-01:00",
                "2024-03-01T00:30:00.000000000Z",
            ),
            ("2024-03-01 00:30:00.1z", "2024-03-01T00:30:00.100000000Z"),
            (
                "1969-12-31t23:59:59.9999999998\u{2212}00:00",
                "1969-12-31T23:59:59.999999999Z",
            ),
        ] {
            assert_eq!(
                ordered_event_timestamp(Some(incoming), None, false).unwrap(),
                stored
            );
            assert_eq!(
                ordered_event_timestamp(
                    Some(incoming),
                    stored_event_timestamp(Some(stored)).unwrap(),
                    false,
                ),
                Err(EventTimestampError::Stale)
            );
        }
    }

    #[test]
    fn extended_or_unrepresentable_event_times_cannot_advance_a_row() {
        let valid = stored_event_timestamp(Some("2024-03-01T00:00:00Z")).unwrap();
        for invalid in [
            "20240301T00:00:00Z",
            "2024-03-01T00:00Z",
            "2024-03-01T00:00:00",
            "2024-03-01T00:00:00Z[UTC]",
            "2024-03-01T00:00:00,1Z",
            "2024-03-01T00:00:00+00",
            "2024-03-01T00:00:00+0000",
            "2024-03-01T00:00:00+00:00:01",
            "2024-03-01T00:00:00+24:00",
            "2016-12-31T23:59:60Z",
            "0000-01-01T00:00:00+01:00",
            "9999-12-31T23:59:59Z",
        ] {
            assert_eq!(
                ordered_event_timestamp(Some(invalid), valid, true),
                Err(EventTimestampError::InvalidIncoming),
                "{invalid}"
            );
            assert!(
                matches!(stored_event_timestamp(Some(invalid)), Err(AppError::Internal(message)) if message.contains("migration")),
                "{invalid}"
            );
        }
    }

    fn set_stored_clock(db: &Db, value: &str) {
        let conn = db.conn.lock().unwrap();
        assert_eq!(
            conn.execute(
                "UPDATE subscriptions SET last_event_at=?1 WHERE id='sub_1'",
                params![value],
            )
            .unwrap(),
            1
        );
    }

    fn read_stored_clock(db: &Db) -> String {
        let conn = db.conn.lock().unwrap();
        conn.query_row(
            "SELECT last_event_at FROM subscriptions WHERE id='sub_1'",
            [],
            |row| row.get(0),
        )
        .unwrap()
    }

    #[tokio::test]
    async fn unreadable_stored_clock_holds_grants_but_never_a_revocation() {
        let db = test_db();
        db.process_subscription_created(make_created("seed", "sub_1", "team"))
            .await
            .unwrap();
        let legacy = "2016-12-31T23:59:60.000000000Z";
        set_stored_clock(&db, legacy);
        let mut due = make_updated("due", "sub_1", "past_due");
        due.occurred_at = Some("2016-12-31T23:59:59Z".into());
        let mut unsupported = make_revoked("unsupported", "sub_1");
        unsupported.occurred_at = Some("9999-12-31T23:59:59Z".into());

        for (id, error) in [
            (
                "create",
                db.process_subscription_created(make_created("create", "sub_1", "pro"))
                    .await
                    .unwrap_err(),
            ),
            (
                "active",
                db.process_subscription_updated(make_updated("active", "sub_1", "active"))
                    .await
                    .unwrap_err(),
            ),
        ] {
            assert!(matches!(error, AppError::Internal(message) if message.contains("migration")));
            assert!(!db.event_exists(id).await.unwrap());
        }
        assert_eq!(read_state(&db, "sub_1"), ("active".into(), Some(false)));
        assert!(dead_letter_rows(&db).is_empty());

        // Every revoking delivery closes access and stays queued, whichever
        // comes first. Reset the key each time to observe each one alone.
        let reopen = || {
            let conn = db.conn.lock().unwrap();
            conn.execute("UPDATE api_keys SET revoked=0", []).unwrap();
        };
        assert_eq!(
            db.process_subscription_updated(due).await.unwrap(),
            UpdatedOutcome::ReconciliationPending
        );
        assert_eq!(read_state(&db, "sub_1"), ("active".into(), Some(true)));
        for data in [make_revoked("revoked", "sub_1"), unsupported] {
            reopen();
            assert!(!db.process_subscription_revoked(data).await.unwrap());
            assert_eq!(read_state(&db, "sub_1"), ("active".into(), Some(true)));
        }
        for id in ["due", "revoked", "unsupported"] {
            assert_eq!(
                db.dead_letter_reason_for_event(id).as_deref(),
                Some("unorderable_revocation:UnreadableStored"),
                "{id}"
            );
            assert!(!db.event_exists(id).await.unwrap());
        }
        // The row itself still waits for an explicit repair.
        assert_eq!(read_stored_clock(&db), legacy);
        assert_eq!(
            db.get_subscription("sub_1").await.unwrap().unwrap().tier,
            "team"
        );
    }

    #[tokio::test]
    async fn a_stored_clock_of_another_type_never_stops_a_revocation() {
        for value in [
            "x'00ff'",
            "CAST(x'32ff' AS TEXT)",
            "x'323032342d30332d3031'",
        ] {
            let db = test_db();
            db.process_subscription_created(make_created("seed", "sub_1", "team"))
                .await
                .unwrap();
            db.conn
                .lock()
                .unwrap()
                .execute_batch(&format!("UPDATE subscriptions SET last_event_at={value}"))
                .unwrap();
            assert!(matches!(
                db.process_subscription_updated(make_updated("active", "sub_1", "active")).await,
                Err(AppError::Internal(message)) if message.contains("migration")
            ));
            assert!(!db
                .process_subscription_revoked(make_revoked("revoked", "sub_1"))
                .await
                .unwrap());
            assert_eq!(read_state(&db, "sub_1"), ("active".into(), Some(true)));
            // The queue stays readable, and its entry waits for the repair.
            let queued = db.get_retryable_dead_letters().await.unwrap().remove(0);
            assert!(stored_event_timestamp(queued.last_event_at.as_deref()).is_err());
        }
    }

    #[tokio::test]
    async fn stored_clock_migration_hold_allows_redelivery_after_repair() {
        let db = test_db();
        db.process_subscription_created(make_created("seed", "sub_1", "team"))
            .await
            .unwrap();
        db.process_subscription_updated(make_updated("due", "sub_1", "past_due"))
            .await
            .unwrap();
        let legacy = "2016-12-31T23:59:60.000000000Z";
        set_stored_clock(&db, legacy);
        let active = || {
            let mut data = make_updated("active", "sub_1", "active");
            data.occurred_at = Some("2017-01-01T00:00:00.000000002Z".into());
            data
        };
        assert!(matches!(
            db.process_subscription_updated(active()).await,
            Err(AppError::Internal(message)) if message.contains("migration")
        ));
        assert!(!db.event_exists("active").await.unwrap());
        assert_eq!(read_state(&db, "sub_1"), ("past_due".into(), Some(true)));
        assert_eq!(read_stored_clock(&db), legacy);

        // A compatible offset encoding sorts later as text, but is one
        // nanosecond earlier as an instant. Persist the actual new clock.
        set_stored_clock(&db, "2017-01-01T02:00:00.000000001+02:00");
        assert_eq!(
            db.process_subscription_updated(active()).await.unwrap(),
            UpdatedOutcome::Unrevoked
        );
        assert!(db.event_exists("active").await.unwrap());
        assert_eq!(read_stored_clock(&db), "2017-01-01T00:00:00.000000002Z");
        assert_eq!(read_state(&db, "sub_1"), ("active".into(), Some(false)));
    }

    #[tokio::test]
    async fn reconciliation_holds_an_incompatible_clock_and_never_advances_it() {
        let db = test_db();
        let mut created = make_created("seed", "sub_1", "team");
        let precise = "2016-12-31T23:59:59.999999999Z";
        created.occurred_at = Some(precise.into());
        db.process_subscription_created(created).await.unwrap();
        let mut due = make_updated("due", "sub_1", "past_due");
        due.occurred_at = Some("2016-12-31T23:59:60Z".into());
        assert_eq!(
            db.process_subscription_updated(due).await.unwrap(),
            UpdatedOutcome::ReconciliationPending
        );
        let retry = db.get_retryable_dead_letters().await.unwrap().remove(0);
        let payloads = dead_letter_payloads(&db);
        assert!(!payloads[0].contains("test@example.com"));
        let reconcile =
            || db.apply_retry_lifecycle_fix(retry.clone(), "active", Some("team"), Some("prod_1"));

        // A migration hold discovered after the retry read must not be
        // mistaken for an ordinary superseded event.
        let legacy = "2016-12-31T23:59:60.000000000Z";
        set_stored_clock(&db, legacy);
        assert!(matches!(
            reconcile().await,
            Err(AppError::Internal(message)) if message.contains("migration")
        ));
        assert_eq!(read_stored_clock(&db), legacy);
        assert_eq!(read_state(&db, "sub_1"), ("active".into(), Some(true)));
        assert!(!db.event_exists("due").await.unwrap());
        assert!(db.dead_letter_reason_for_event("due").is_some());

        set_stored_clock(&db, precise);
        assert!(reconcile().await.unwrap());
        assert_eq!(read_stored_clock(&db), precise);
        assert_eq!(read_state(&db, "sub_1"), ("active".into(), Some(false)));
        assert!(db.event_exists("due").await.unwrap());
        assert!(dead_letter_rows(&db).is_empty());
    }

    #[tokio::test]
    async fn stored_clock_migration_hold_keeps_product_retries_pending() {
        let db = test_db();
        db.process_subscription_created(make_created("seed", "sub_1", "unknown"))
            .await
            .unwrap();
        let failure = || DeadLetterData {
            event_id: "product".into(),
            subscription_id: Some("sub_1".into()),
            event_type: "subscription.updated".into(),
            reason: "unresolvable_product".into(),
            occurred_at: None,
            payload: RedactedDeadLetterPayload::lifecycle(
                "subscription.updated",
                None,
                Some("sub_1"),
                None,
                None,
                None,
                None,
                None,
            ),
        };
        db.insert_dead_letter(failure()).await.unwrap();
        let retry = db.get_retryable_dead_letters().await.unwrap().remove(0);
        let legacy = "9999-12-31T23:59:59Z";
        set_stored_clock(&db, legacy);
        assert!(matches!(
            db.apply_retry_tier_fix(retry.clone(), "team", "prod_team")
                .await,
            Err(AppError::Internal(message)) if message.contains("migration")
        ));
        assert!(matches!(
            db.delete_dead_letter(retry).await,
            Err(AppError::Internal(message)) if message.contains("migration")
        ));
        assert!(db.dead_letter_reason_for_event("product").is_some());
        assert_eq!(read_stored_clock(&db), legacy);
        let subscription = db.get_subscription("sub_1").await.unwrap().unwrap();
        assert_eq!(subscription.tier, "unknown");

        let mut other = failure();
        other.event_id = "other".into();
        assert!(matches!(
            db.insert_dead_letter(other).await,
            Err(AppError::Internal(message)) if message.contains("migration")
        ));
        assert!(db.dead_letter_reason_for_event("other").is_none());
    }

    #[tokio::test]
    async fn submillisecond_ordering_and_equal_timestamp_ties_fail_closed() {
        let db = test_db();
        db.process_subscription_created(make_created("evt_1", "sub_1", "team"))
            .await
            .unwrap();

        let mut past_due = make_updated("evt_2", "sub_1", "past_due");
        past_due.occurred_at = Some("2024-03-01T00:00:00.000900Z".to_string());
        assert_eq!(
            db.process_subscription_updated(past_due).await.unwrap(),
            UpdatedOutcome::Revoked
        );
        let mut older_active = make_updated("evt_3", "sub_1", "active");
        older_active.occurred_at = Some("2024-03-01T00:00:00.000100Z".to_string());
        assert_eq!(
            db.process_subscription_updated(older_active).await.unwrap(),
            UpdatedOutcome::StaleIgnored
        );

        let mut equal_active = make_updated("evt_4", "sub_1", "active");
        equal_active.occurred_at = Some("2024-03-01T00:00:00.000900Z".to_string());
        assert_eq!(
            db.process_subscription_updated(equal_active).await.unwrap(),
            UpdatedOutcome::StaleIgnored,
            "an equal timestamp must not weaken a revoking state"
        );
        assert_eq!(read_state(&db, "sub_1").1, Some(true));
    }

    #[tokio::test]
    async fn test_provision_creates_key_and_token() {
        let db = test_db();
        let data = make_created("evt_1", "sub_1", "team");
        let outcome = db.process_subscription_created(data).await.unwrap();
        assert!(matches!(outcome, CreatedOutcome::Provisioned));

        let (status, revoked) = read_state(&db, "sub_1");
        assert_eq!(status, "active");
        assert_eq!(revoked, Some(false));
    }

    #[tokio::test]
    async fn parallel_refreshes_have_exactly_one_atomic_winner() {
        let db = test_db();
        db.process_subscription_created(make_created("evt_1", "sub_1", "team"))
            .await
            .unwrap();
        db.delete_tokens_for_subscription("sub_1");

        let contestants = 16;
        let barrier = Arc::new(tokio::sync::Barrier::new(contestants));
        let mut tasks = Vec::new();
        for index in 0..contestants {
            let db = db.clone();
            let barrier = Arc::clone(&barrier);
            tasks.push(tokio::spawn(async move {
                barrier.wait().await;
                db.publish_refresh_token_if_authorized(
                    "keyhash_sub_1",
                    "sub_1",
                    "team",
                    &format!("refresh-token-{index}"),
                    9_999_999_999,
                    60,
                )
                .await
                .unwrap()
            }));
        }

        let mut winners = 0;
        for task in tasks {
            winners += usize::from(task.await.unwrap() == RefreshPublishOutcome::Inserted);
        }
        assert_eq!(winners, 1, "parallel refreshes must have one winner");
        assert_eq!(db.count_tokens_for_subscription("sub_1"), 1);
    }

    #[tokio::test]
    async fn rate_limiter_fails_closed_on_an_unparseable_created_at() {
        // A token row whose created_at cannot be parsed used to fall out of the
        // recency window and let a second token through (fail-open). It must now
        // count as recent and block the second insert.
        let db = test_db();
        // tokens.subscription_id has a foreign key to subscriptions, so seed one.
        db.process_subscription_created(make_created("evt_1", "sub_1", "team"))
            .await
            .unwrap();
        db.delete_tokens_for_subscription("sub_1"); // start from a clean token slate
        assert!(
            db.publish_refresh_token_if_authorized(
                "keyhash_sub_1",
                "sub_1",
                "team",
                "tok-1",
                9_999_999_999,
                60,
            )
            .await
            .unwrap()
                == RefreshPublishOutcome::Inserted,
            "the first token is inserted"
        );
        // Corrupt the stored created_at so strftime('%s', ...) returns NULL.
        {
            let conn = db.conn.lock().unwrap();
            conn.execute(
                "UPDATE tokens SET created_at='not-a-timestamp' WHERE subscription_id='sub_1'",
                [],
            )
            .unwrap();
        }
        assert!(
            db.publish_refresh_token_if_authorized(
                "keyhash_sub_1",
                "sub_1",
                "team",
                "tok-2",
                9_999_999_999,
                60,
            )
            .await
            .unwrap()
                == RefreshPublishOutcome::RateLimited,
            "an existing token with an unparseable created_at must still rate-limit"
        );
        assert_eq!(db.count_tokens_for_subscription("sub_1"), 1);
    }

    #[tokio::test]
    async fn trialing_keeps_benefits_and_refresh_authorization() {
        let db = test_db();
        db.process_subscription_created(make_created("evt_1", "sub_1", "team"))
            .await
            .unwrap();
        db.delete_tokens_for_subscription("sub_1");

        let mut trialing = make_updated("evt_2", "sub_1", "trialing");
        trialing.occurred_at = Some("2024-02-01T00:00:00Z".to_string());
        assert_eq!(
            db.process_subscription_updated(trialing).await.unwrap(),
            UpdatedOutcome::Unrevoked
        );
        assert_eq!(
            read_state(&db, "sub_1"),
            ("trialing".to_string(), Some(false))
        );

        assert_eq!(
            db.publish_refresh_token_if_authorized(
                "keyhash_sub_1",
                "sub_1",
                "team",
                "trial-refresh-token",
                9_999_999_999,
                60,
            )
            .await
            .unwrap(),
            RefreshPublishOutcome::Inserted
        );
    }

    #[tokio::test]
    async fn refresh_publication_rechecks_revocation_after_preflight() {
        let db = test_db();
        db.process_subscription_created(make_created("evt_1", "sub_1", "team"))
            .await
            .unwrap();
        db.delete_tokens_for_subscription("sub_1");

        // Model the route's preflight succeeding, followed by a webhook
        // revocation before token publication reaches the database.
        {
            let conn = db.conn.lock().unwrap();
            conn.execute(
                "UPDATE api_keys SET revoked=1 WHERE subscription_id='sub_1'",
                [],
            )
            .unwrap();
        }
        assert_eq!(
            db.publish_refresh_token_if_authorized(
                "keyhash_sub_1",
                "sub_1",
                "team",
                "must-not-publish",
                9_999_999_999,
                60,
            )
            .await
            .unwrap(),
            RefreshPublishOutcome::NotAuthorized
        );
        assert_eq!(db.count_tokens_for_subscription("sub_1"), 0);
    }

    #[tokio::test]
    async fn test_provision_duplicate_event() {
        let db = test_db();
        let data1 = make_created("evt_1", "sub_1", "team");
        db.process_subscription_created(data1).await.unwrap();

        let data2 = make_created("evt_1", "sub_1", "team");
        let outcome = db.process_subscription_created(data2).await.unwrap();
        assert!(matches!(outcome, CreatedOutcome::Duplicate));
    }

    #[tokio::test]
    async fn test_provision_already_has_key() {
        let db = test_db();
        let data1 = make_created("evt_1", "sub_1", "team");
        db.process_subscription_created(data1).await.unwrap();

        let mut data2 = make_created("evt_2", "sub_1", "team");
        // This is a later provider event, not a replay at the same logical
        // instant. Equal-timestamp activations intentionally fail closed.
        data2.occurred_at = Some("2024-01-02T00:00:00Z".to_string());
        data2.checkout_id = Some("checkout_2".to_string());
        data2.receipt_secret = "receipt_2".to_string();
        let outcome = db.process_subscription_created(data2).await.unwrap();
        assert!(matches!(outcome, CreatedOutcome::AlreadyProvisioned));
    }

    /// Count pending_receipts rows for a subscription (test helper).
    fn count_receipts(db: &Db, sub_id: &str) -> i64 {
        let conn = db.conn.lock().unwrap();
        conn.query_row(
            "SELECT COUNT(*) FROM pending_receipts WHERE subscription_id=?1",
            params![sub_id],
            |row| row.get(0),
        )
        .unwrap()
    }

    /// F5 regression: a checkout-less subscription (`checkout_id = None`) must
    /// NOT create a `pending_receipts` row keyed by a guessable id, so an
    /// attacker cannot grab the one-time receipt via
    /// `/receipt/lookup?checkout=unknown`. The API key is still provisioned.
    #[tokio::test]
    async fn test_checkout_less_provision_creates_no_lookupable_receipt() {
        let db = test_db();
        let mut data = make_created("evt_1", "sub_1", "team");
        data.checkout_id = None;
        let outcome = db.process_subscription_created(data).await.unwrap();
        assert!(matches!(outcome, CreatedOutcome::Provisioned));

        // The key/token/subscription were still provisioned.
        let (status, revoked) = read_state(&db, "sub_1");
        assert_eq!(status, "active");
        assert_eq!(revoked, Some(false));

        // But NO pending_receipts row exists, so nothing is lookup-able.
        assert_eq!(count_receipts(&db, "sub_1"), 0);

        // The old "unknown" placeholder — and any guess — cannot match.
        assert_eq!(db.receipt_lookup("unknown").await.unwrap(), None);
    }

    /// Happy path stays intact: a real checkout_id yields a lookup-able receipt.
    #[tokio::test]
    async fn test_checkout_provision_receipt_is_lookupable() {
        let db = test_db();
        let mut data = make_created("evt_1", "sub_1", "team");
        data.checkout_id = Some("checkout_real".to_string());
        db.process_subscription_created(data).await.unwrap();

        assert_eq!(count_receipts(&db, "sub_1"), 1);
        let secret = db.receipt_lookup("checkout_real").await.unwrap();
        assert_eq!(secret, Some("receipt_evt_1".to_string()));
        // A different/guessed checkout still does not match.
        assert_eq!(db.receipt_lookup("unknown").await.unwrap(), None);
    }

    #[tokio::test]
    async fn test_receipt_availability_is_non_consuming_until_atomic_consume() {
        let db = test_db();
        let mut data = make_created("evt_1", "sub_1", "team");
        data.checkout_id = Some("checkout_real".to_string());
        db.process_subscription_created(data).await.unwrap();

        assert!(db.receipt_available("receipt_evt_1").await.unwrap());
        assert!(db.receipt_available("receipt_evt_1").await.unwrap());
        assert!(db.receipt_consume("receipt_evt_1").await.unwrap().is_some());
        assert!(!db.receipt_available("receipt_evt_1").await.unwrap());
        assert!(db.receipt_consume("receipt_evt_1").await.unwrap().is_none());
    }

    #[tokio::test]
    async fn test_provision_skipped_if_revoked() {
        let db = test_db();
        {
            let conn = db.conn.lock().unwrap();
            conn.execute(
                "INSERT INTO subscriptions (id, status, tier) VALUES ('sub_1', 'revoked', 'team')",
                [],
            )
            .unwrap();
        }
        let data = make_created("evt_1", "sub_1", "team");
        let outcome = db.process_subscription_created(data).await.unwrap();
        assert!(matches!(outcome, CreatedOutcome::SkippedRevoked));
    }

    #[tokio::test]
    async fn test_canceled_does_not_revoke_key() {
        let db = test_db();
        let created = make_created("evt_1", "sub_1", "team");
        db.process_subscription_created(created).await.unwrap();

        let canceled = make_updated("evt_2", "sub_1", "canceled");
        assert_eq!(
            db.process_subscription_updated(canceled).await.unwrap(),
            UpdatedOutcome::StatusUpdated
        );

        let (status, revoked) = read_state(&db, "sub_1");
        assert_eq!(status, "canceled");
        assert_eq!(revoked, Some(false));
    }

    #[tokio::test]
    async fn test_canceled_absorbed_by_revoked() {
        let db = test_db();
        let created = make_created("evt_1", "sub_1", "team");
        db.process_subscription_created(created).await.unwrap();

        let revoked = make_revoked("evt_2", "sub_1");
        db.process_subscription_revoked(revoked).await.unwrap();

        let mut canceled = make_updated("evt_3", "sub_1", "canceled");
        canceled.occurred_at = Some("2024-01-05T00:00:00Z".to_string());
        assert_eq!(
            db.process_subscription_updated(canceled).await.unwrap(),
            UpdatedOutcome::TerminalIgnored
        );

        let (status, _) = read_state(&db, "sub_1");
        assert_eq!(status, "revoked");
    }

    #[tokio::test]
    async fn test_revoked_revokes_key() {
        let db = test_db();
        let created = make_created("evt_1", "sub_1", "team");
        db.process_subscription_created(created).await.unwrap();

        let revoked = make_revoked("evt_2", "sub_1");
        let processed = db.process_subscription_revoked(revoked).await.unwrap();
        assert!(processed);

        let (status, revoked) = read_state(&db, "sub_1");
        assert_eq!(status, "revoked");
        assert_eq!(revoked, Some(true));
    }

    #[tokio::test]
    async fn stale_revoked_event_cannot_override_newer_active_state() {
        let db = test_db();
        db.process_subscription_created(make_created("evt_1", "sub_1", "team"))
            .await
            .unwrap();

        let mut newer_active = make_updated("evt_2", "sub_1", "active");
        newer_active.occurred_at = Some("2024-03-01T00:00:00Z".to_string());
        assert_eq!(
            db.process_subscription_updated(newer_active).await.unwrap(),
            UpdatedOutcome::Unrevoked
        );

        let mut stale_revoked = make_revoked("evt_3", "sub_1");
        stale_revoked.occurred_at = Some("2024-02-01T00:00:00Z".to_string());
        assert!(!db
            .process_subscription_revoked(stale_revoked)
            .await
            .unwrap());
        let (status, revoked) = read_state(&db, "sub_1");
        assert_eq!(status, "active");
        assert_eq!(revoked, Some(false));

        let mut newer_revoked = make_revoked("evt_4", "sub_1");
        newer_revoked.occurred_at = Some("2024-04-01T00:00:00Z".to_string());
        assert!(db
            .process_subscription_revoked(newer_revoked)
            .await
            .unwrap());
        let (status, revoked) = read_state(&db, "sub_1");
        assert_eq!(status, "revoked");
        assert_eq!(revoked, Some(true));
    }

    #[tokio::test]
    async fn missing_update_timestamp_cannot_reenable_key() {
        let db = test_db();
        db.process_subscription_created(make_created("evt_1", "sub_1", "team"))
            .await
            .unwrap();

        let mut past_due = make_updated("evt_2", "sub_1", "past_due");
        past_due.occurred_at = Some("2024-03-01T00:00:00Z".to_string());
        assert_eq!(
            db.process_subscription_updated(past_due).await.unwrap(),
            UpdatedOutcome::Revoked
        );

        let mut missing_timestamp = make_updated("evt_3", "sub_1", "active");
        missing_timestamp.occurred_at = None;
        assert_eq!(
            db.process_subscription_updated(missing_timestamp)
                .await
                .unwrap(),
            UpdatedOutcome::UnorderableIgnored
        );
        let (status, revoked) = read_state(&db, "sub_1");
        assert_eq!(status, "past_due");
        assert_eq!(revoked, Some(true));
    }

    #[tokio::test]
    async fn missing_revoked_timestamp_provisionally_revokes_access() {
        let db = test_db();
        db.process_subscription_created(make_created("evt_1", "sub_1", "team"))
            .await
            .unwrap();

        let mut revoked_event = make_revoked("evt_2", "sub_1");
        revoked_event.occurred_at = None;
        assert!(!db
            .process_subscription_revoked(revoked_event)
            .await
            .unwrap());
        let (status, revoked) = read_state(&db, "sub_1");
        assert_eq!(status, "active");
        assert_eq!(revoked, Some(true));
    }

    #[tokio::test]
    async fn test_active_after_past_due_unrevokes() {
        let db = test_db();
        let created = make_created("evt_1", "sub_1", "team");
        db.process_subscription_created(created).await.unwrap();

        let past_due = make_updated("evt_2", "sub_1", "past_due");
        let outcome = db.process_subscription_updated(past_due).await.unwrap();
        assert_eq!(outcome, UpdatedOutcome::Revoked);

        let (status, revoked) = read_state(&db, "sub_1");
        assert_eq!(status, "past_due");
        assert_eq!(revoked, Some(true));

        let mut active = make_updated("evt_3", "sub_1", "active");
        active.occurred_at = Some("2024-01-05T00:00:00Z".to_string());
        let outcome = db.process_subscription_updated(active).await.unwrap();
        assert_eq!(outcome, UpdatedOutcome::Unrevoked);

        let (status, revoked) = read_state(&db, "sub_1");
        assert_eq!(status, "active");
        assert_eq!(revoked, Some(false));
    }

    /// F21 regression: a stale/out-of-order `active` (older occurred_at than the
    /// `past_due` that revoked the key) must NOT re-enable the key. It is
    /// recorded for idempotency but applies no status overwrite or unrevoke.
    #[tokio::test]
    async fn test_stale_active_after_past_due_is_ignored() {
        let db = test_db();
        let created = make_created("evt_1", "sub_1", "team");
        db.process_subscription_created(created).await.unwrap();

        // past_due arrives with a NEWER occurred_at — revokes the key and
        // advances last_event_at to 2024-03-01.
        let mut past_due = make_updated("evt_2", "sub_1", "past_due");
        past_due.occurred_at = Some("2024-03-01T00:00:00Z".to_string());
        let outcome = db.process_subscription_updated(past_due).await.unwrap();
        assert_eq!(outcome, UpdatedOutcome::Revoked);

        let (status, revoked) = read_state(&db, "sub_1");
        assert_eq!(status, "past_due");
        assert_eq!(revoked, Some(true));

        // A genuine `active` that was emitted BEFORE the past_due but delivered
        // after it (occurred_at 2024-02-01 < last_event_at 2024-03-01). It must
        // be ignored as stale, leaving the key revoked and status unchanged.
        let mut stale_active = make_updated("evt_3", "sub_1", "active");
        stale_active.occurred_at = Some("2024-02-01T00:00:00Z".to_string());
        let outcome = db.process_subscription_updated(stale_active).await.unwrap();
        assert_eq!(outcome, UpdatedOutcome::StaleIgnored);

        let (status, revoked) = read_state(&db, "sub_1");
        assert_eq!(status, "past_due");
        assert_eq!(revoked, Some(true));

        // The stale event is still recorded so a re-delivery is a no-op
        // duplicate (idempotency preserved).
        let mut redelivered = make_updated("evt_3", "sub_1", "active");
        redelivered.occurred_at = Some("2024-02-01T00:00:00Z".to_string());
        let outcome = db.process_subscription_updated(redelivered).await.unwrap();
        assert_eq!(outcome, UpdatedOutcome::Duplicate);
    }

    /// F21 regression: the stale guard must compare timestamps as instants,
    /// not raw RFC3339 strings. An `active` whose occurred_at is chronologically
    /// OLDER than the stored last_event_at but encoded with a non-`Z` UTC offset
    /// sorts LATER lexicographically (`...T13:30:00+02:00` > `...T12:00:00Z` as
    /// bytes, even though 13:30+02:00 == 11:30Z < 12:00Z). A raw string compare
    /// would treat it as newer and re-enable the revoked key; the instant
    /// compare correctly flags it as stale.
    #[tokio::test]
    async fn test_stale_active_with_offset_encoding_is_ignored() {
        let db = test_db();
        let created = make_created("evt_1", "sub_1", "team");
        db.process_subscription_created(created).await.unwrap();

        // past_due revokes the key and advances last_event_at to a Z-encoded
        // instant of 2024-03-01T12:00:00Z.
        let mut past_due = make_updated("evt_2", "sub_1", "past_due");
        past_due.occurred_at = Some("2024-03-01T12:00:00Z".to_string());
        let outcome = db.process_subscription_updated(past_due).await.unwrap();
        assert_eq!(outcome, UpdatedOutcome::Revoked);

        let (status, revoked) = read_state(&db, "sub_1");
        assert_eq!(status, "past_due");
        assert_eq!(revoked, Some(true));

        // A genuine but stale `active`: 13:30:00+02:00 == 11:30:00Z, which is
        // 30 minutes BEFORE the stored 12:00:00Z. Lexicographically its string
        // sorts after the stored value (the '13' hour), so the old raw-string
        // compare would let it through and un-revoke the key.
        let mut stale_active = make_updated("evt_3", "sub_1", "active");
        stale_active.occurred_at = Some("2024-03-01T13:30:00+02:00".to_string());
        let outcome = db.process_subscription_updated(stale_active).await.unwrap();
        assert_eq!(outcome, UpdatedOutcome::StaleIgnored);

        // Status and key state are untouched — the key stays revoked.
        let (status, revoked) = read_state(&db, "sub_1");
        assert_eq!(status, "past_due");
        assert_eq!(revoked, Some(true));
    }

    #[tokio::test]
    async fn test_active_after_revoked_is_absorbed() {
        let db = test_db();
        let created = make_created("evt_1", "sub_1", "team");
        db.process_subscription_created(created).await.unwrap();

        let revoked = make_revoked("evt_2", "sub_1");
        db.process_subscription_revoked(revoked).await.unwrap();

        let mut active = make_updated("evt_3", "sub_1", "active");
        active.occurred_at = Some("2024-01-05T00:00:00Z".to_string());
        let outcome = db.process_subscription_updated(active).await.unwrap();
        assert_eq!(outcome, UpdatedOutcome::TerminalIgnored);

        let (status, revoked) = read_state(&db, "sub_1");
        assert_eq!(status, "revoked");
        assert_eq!(revoked, Some(true));
    }

    #[tokio::test]
    async fn test_past_due_after_revoked_is_absorbed() {
        let db = test_db();
        let created = make_created("evt_1", "sub_1", "team");
        db.process_subscription_created(created).await.unwrap();

        let revoked = make_revoked("evt_2", "sub_1");
        db.process_subscription_revoked(revoked).await.unwrap();

        let past_due = make_updated("evt_3", "sub_1", "past_due");
        let outcome = db.process_subscription_updated(past_due).await.unwrap();
        assert_eq!(outcome, UpdatedOutcome::TerminalIgnored);

        let (status, _) = read_state(&db, "sub_1");
        assert_eq!(status, "revoked");
    }

    #[tokio::test]
    async fn test_canceled_status_update_no_key_change() {
        let db = test_db();
        let created = make_created("evt_1", "sub_1", "team");
        db.process_subscription_created(created).await.unwrap();

        let canceled = make_updated("evt_2", "sub_1", "canceled");
        let outcome = db.process_subscription_updated(canceled).await.unwrap();
        assert_eq!(outcome, UpdatedOutcome::StatusUpdated);

        let (status, revoked) = read_state(&db, "sub_1");
        assert_eq!(status, "canceled");
        assert_eq!(revoked, Some(false));
    }

    #[tokio::test]
    async fn test_uncanceled_back_to_active() {
        let db = test_db();
        let created = make_created("evt_1", "sub_1", "team");
        db.process_subscription_created(created).await.unwrap();

        let canceled = make_updated("evt_2", "sub_1", "canceled");
        db.process_subscription_updated(canceled).await.unwrap();

        let mut active = make_updated("evt_3", "sub_1", "active");
        active.occurred_at = Some("2024-01-05T00:00:00Z".to_string());
        let outcome = db.process_subscription_updated(active).await.unwrap();
        assert_eq!(outcome, UpdatedOutcome::Unrevoked);

        let (status, revoked) = read_state(&db, "sub_1");
        assert_eq!(status, "active");
        assert_eq!(revoked, Some(false));
    }

    #[tokio::test]
    async fn test_duplicate_updated_event() {
        let db = test_db();
        let created = make_created("evt_1", "sub_1", "team");
        db.process_subscription_created(created).await.unwrap();

        let updated = make_updated("evt_2", "sub_1", "past_due");
        db.process_subscription_updated(updated).await.unwrap();

        let updated_dup = make_updated("evt_2", "sub_1", "past_due");
        let outcome = db.process_subscription_updated(updated_dup).await.unwrap();
        assert_eq!(outcome, UpdatedOutcome::Duplicate);
    }

    #[tokio::test]
    async fn test_provision_after_canceled_reconciles_to_active() {
        let db = test_db();
        // canceled arrives first (creates row with status=canceled) and
        // subscription.active provision arrives second.
        let canceled = make_updated("evt_1", "sub_1", "canceled");
        db.process_subscription_updated(canceled).await.unwrap();

        let (status, _) = read_state(&db, "sub_1");
        assert_eq!(status, "canceled");

        let mut created = make_created("evt_2", "sub_1", "team");
        created.occurred_at = Some("2024-01-05T00:00:00Z".to_string());
        let outcome = db.process_subscription_created(created).await.unwrap();
        assert!(matches!(outcome, CreatedOutcome::Provisioned));

        // Status should be reconciled to active, not stuck at canceled.
        let (status, revoked) = read_state(&db, "sub_1");
        assert_eq!(status, "active");
        assert_eq!(revoked, Some(false));
    }

    #[tokio::test]
    async fn stale_activation_cannot_override_newer_cancellation() {
        let db = test_db();
        let mut canceled = make_updated("evt_1", "sub_1", "canceled");
        canceled.occurred_at = Some("2024-03-01T00:00:00.000900Z".to_string());
        db.process_subscription_updated(canceled).await.unwrap();

        let mut created = make_created("evt_2", "sub_1", "team");
        created.occurred_at = Some("2024-03-01T00:00:00.000100Z".to_string());
        assert!(matches!(
            db.process_subscription_created(created).await.unwrap(),
            CreatedOutcome::StaleIgnored
        ));
        assert_eq!(read_state(&db, "sub_1"), ("canceled".to_string(), None));
    }

    #[tokio::test]
    async fn test_revoked_after_revoked_is_idempotent() {
        let db = test_db();
        let created = make_created("evt_1", "sub_1", "team");
        db.process_subscription_created(created).await.unwrap();

        let revoked1 = make_revoked("evt_2", "sub_1");
        db.process_subscription_revoked(revoked1).await.unwrap();

        let mut revoked2 = make_revoked("evt_3", "sub_1");
        revoked2.occurred_at = Some("2024-01-04T00:00:00Z".to_string());
        let processed = db.process_subscription_revoked(revoked2).await.unwrap();
        // Distinct event_id so not a duplicate; re-revoke is idempotent.
        assert!(processed);

        let (status, revoked) = read_state(&db, "sub_1");
        assert_eq!(status, "revoked");
        assert_eq!(revoked, Some(true));
    }

    #[tokio::test]
    async fn test_migration_renames_price_id_to_product_id() {
        // Seed a DB carrying the legacy `price_id` column.
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("licenses.db");
        let path = file.to_str().unwrap();
        let conn = Connection::open(path).unwrap();
        conn.execute_batch(
            "PRAGMA journal_mode = WAL;
             CREATE TABLE IF NOT EXISTS subscriptions (
                 id TEXT PRIMARY KEY,
                 customer_id TEXT NOT NULL DEFAULT 'unknown',
                 email TEXT NOT NULL DEFAULT 'unknown',
                 tier TEXT NOT NULL DEFAULT 'unknown',
                 status TEXT NOT NULL DEFAULT 'active',
                 price_id TEXT NOT NULL DEFAULT 'unknown',
                 last_event_at TEXT,
                 created_at TEXT NOT NULL DEFAULT (datetime('now')),
                 updated_at TEXT NOT NULL DEFAULT (datetime('now'))
             );
             INSERT INTO subscriptions (id, tier, status, price_id, last_event_at)
             VALUES ('sub_old', 'pro', 'active', 'pri_abc', '2024-03-01T00:15:00.000000001Z');",
        )
        .unwrap();
        drop(conn);

        let db = Db::open(path).unwrap();
        // One nanosecond newer across a leap-day offset. No product change.
        let mut update = make_updated("evt_upgrade", "sub_old", "canceled");
        update.occurred_at = Some("2024-02-29T23:15:00.000000002-01:00".into());
        update.resolved_tier = None;
        assert_eq!(
            db.process_subscription_updated(update).await.unwrap(),
            UpdatedOutcome::StatusUpdated
        );

        // The previous release's read projection must see the committed WAL row.
        let conn = Db::open_readonly(path).unwrap();
        let mode: String = conn
            .pragma_query_value(None, "journal_mode", |row| row.get(0))
            .unwrap();
        assert_eq!(mode, "wal");
        let (product_id, timestamp): (String, String) = conn
            .query_row(
                "SELECT product_id, last_event_at FROM subscriptions WHERE id='sub_old'",
                [],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .unwrap();
        assert_eq!(product_id, "pri_abc");
        assert_eq!(timestamp, "2024-03-01T00:15:00.000000002Z");

        assert!(conn
            .prepare("SELECT price_id FROM subscriptions LIMIT 0")
            .is_err());
        drop(conn);
        drop(db);

        let reopened = Db::open(path).unwrap();
        let sub = reopened.get_subscription("sub_old").await.unwrap().unwrap();
        assert_eq!(sub.tier, "pro");
        assert_eq!(sub.status, "canceled");
        assert!(reopened.event_exists("evt_upgrade").await.unwrap());
    }

    #[test]
    fn migration_redacts_retained_legacy_dead_letter_payloads() {
        let conn = Connection::open(":memory:").unwrap();
        conn.execute_batch(
            "CREATE TABLE dead_letter (
                 id INTEGER PRIMARY KEY AUTOINCREMENT,
                 event_id TEXT NOT NULL UNIQUE,
                 subscription_id TEXT,
                 event_type TEXT NOT NULL,
                 reason TEXT NOT NULL,
                 occurred_at TEXT,
                 payload TEXT NOT NULL,
                 created_at TEXT NOT NULL DEFAULT (datetime('now'))
             );",
        )
        .unwrap();
        let legacy = serde_json::json!({
            "type": "subscription.past_due",
            "timestamp": "2024-01-02T03:04:05.123456Z",
            "data": {
                "id": "payload-substitution-must-not-win",
                "status": "past_due",
                "product_id": "prod_team",
                "checkout_id": "checkout_1",
                "customer_id": "customer_1",
                "tier": "team",
                "customer": {"email": "legacy-private@example.com"},
                "metadata": {"api_key": "legacy-secret-canary"}
            }
        })
        .to_string();
        conn.execute(
            "INSERT INTO dead_letter
             (event_id, subscription_id, event_type, reason, occurred_at, payload)
             VALUES ('evt_legacy', 'sub_trusted', 'subscription.past_due',
                     'unresolvable_product', '2024-01-02T03:04:05.123456Z', ?1)",
            params![legacy],
        )
        .unwrap();

        Db::migrate(&conn).unwrap();

        let payload: String = conn
            .query_row(
                "SELECT payload FROM dead_letter WHERE event_id='evt_legacy'",
                [],
                |row| row.get(0),
            )
            .unwrap();
        assert!(!payload.contains("legacy-private@example.com"));
        assert!(!payload.contains("legacy-secret-canary"));
        assert!(!payload.contains("payload-substitution-must-not-win"));
        let parsed: serde_json::Value = serde_json::from_str(&payload).unwrap();
        assert_eq!(parsed["type"], "subscription.past_due");
        assert_eq!(parsed["timestamp"], "2024-01-02T03:04:05.123456Z");
        assert_eq!(parsed["data"]["id"], "sub_trusted");
        assert_eq!(parsed["data"]["status"], "past_due");
        assert_eq!(parsed["data"]["product_id"], "prod_team");
        assert_eq!(parsed["data"]["tier"], "team");

        let marker_count: i64 = conn
            .query_row(
                "SELECT COUNT(*) FROM schema_migrations WHERE name=?1",
                params![DEAD_LETTER_REDACTION_MIGRATION],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(marker_count, 1);

        // Reopening checks the marker rather than rescanning retained rows.
        Db::migrate(&conn).unwrap();
        let after_second_run: String = conn
            .query_row(
                "SELECT payload FROM dead_letter WHERE event_id='evt_legacy'",
                [],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(after_second_run, payload);
    }

    #[test]
    fn dead_letter_redaction_migration_rolls_back_rows_and_marker_together() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("licenses.db");
        let path = file.to_str().unwrap();
        let conn = Connection::open(path).unwrap();
        conn.execute_batch(
            "CREATE TABLE dead_letter (
                 id INTEGER PRIMARY KEY AUTOINCREMENT,
                 event_id TEXT NOT NULL UNIQUE,
                 subscription_id TEXT,
                 event_type TEXT NOT NULL,
                 reason TEXT NOT NULL,
                 occurred_at TEXT,
                 payload TEXT NOT NULL,
                 created_at TEXT NOT NULL DEFAULT (datetime('now'))
             );
             INSERT INTO dead_letter
             (event_id, subscription_id, event_type, reason, payload)
             VALUES
               ('evt_first', 'sub_1', 'subscription.past_due', 'legacy',
                '{\"data\":{\"metadata\":{\"secret\":\"first-canary\"}}}'),
               ('evt_second', 'sub_2', 'subscription.revoked', 'legacy',
                '{\"data\":{\"metadata\":{\"secret\":\"second-canary\"}}}');
             CREATE TRIGGER reject_second_redaction
             BEFORE UPDATE OF payload ON dead_letter
             WHEN OLD.event_id='evt_second'
             BEGIN
               SELECT RAISE(ABORT, 'injected migration failure');
             END;",
        )
        .unwrap();

        drop(conn);
        assert!(Db::open(path).is_err());
        let conn = Db::open_readonly(path).unwrap();
        let payloads = {
            let mut statement = conn
                .prepare("SELECT payload FROM dead_letter ORDER BY event_id")
                .unwrap();
            statement
                .query_map([], |row| row.get::<_, String>(0))
                .unwrap()
                .collect::<Result<Vec<_>, _>>()
                .unwrap()
        };
        assert!(payloads
            .iter()
            .any(|payload| payload.contains("first-canary")));
        assert!(payloads
            .iter()
            .any(|payload| payload.contains("second-canary")));
        let marker_count: i64 = conn
            .query_row(
                "SELECT COUNT(*) FROM schema_migrations WHERE name=?1",
                params![DEAD_LETTER_REDACTION_MIGRATION],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(marker_count, 0);

        drop(conn);
        Connection::open(path)
            .unwrap()
            .execute_batch("DROP TRIGGER reject_second_redaction;")
            .unwrap();
        drop(Db::open(path).unwrap());
        let conn = Db::open_readonly(path).unwrap();
        let remaining_canaries: i64 = conn
            .query_row(
                "SELECT COUNT(*) FROM dead_letter
                 WHERE payload LIKE '%first-canary%' OR payload LIKE '%second-canary%'",
                [],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(remaining_canaries, 0);
    }

    #[test]
    fn migration_reduces_malformed_dead_letters_to_relational_identity() {
        let conn = Connection::open(":memory:").unwrap();
        conn.execute_batch(
            "CREATE TABLE dead_letter (
                 id INTEGER PRIMARY KEY AUTOINCREMENT,
                 event_id TEXT NOT NULL UNIQUE,
                 subscription_id TEXT,
                 event_type TEXT NOT NULL,
                 reason TEXT NOT NULL,
                 occurred_at TEXT,
                 payload TEXT NOT NULL,
                 created_at TEXT NOT NULL DEFAULT (datetime('now'))
             );
             INSERT INTO dead_letter
             (event_id, subscription_id, event_type, reason, occurred_at, payload)
             VALUES ('evt_bad', 'sub_safe', 'subscription.revoked',
                     'unorderable_revocation:InvalidStored', NULL,
                     'not-json legacy-secret-canary');",
        )
        .unwrap();

        Db::migrate(&conn).unwrap();
        let payload: String = conn
            .query_row(
                "SELECT payload FROM dead_letter WHERE event_id='evt_bad'",
                [],
                |row| row.get(0),
            )
            .unwrap();
        assert!(!payload.contains("legacy-secret-canary"));
        let parsed: serde_json::Value = serde_json::from_str(&payload).unwrap();
        assert_eq!(parsed["type"], "subscription.revoked");
        assert_eq!(parsed["data"]["id"], "sub_safe");
    }
}
