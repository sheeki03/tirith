mod config;
mod db;
mod error;
mod routes;
mod sign;
mod state;
mod webhook_verify;

use std::sync::Arc;
use std::time::Duration;

use jiff::{civil::time, tz::Offset, SignedDuration, Timestamp};
use tower_http::trace::TraceLayer;
use tracing::{error, info, warn};

use config::Config;
use db::{parse_event_timestamp, Db};
use error::AppError;
use sign::TokenSigner;
use state::AppState;

#[tokio::main]
async fn main() {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_env("LOG_LEVEL")
                .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info")),
        )
        .init();

    // Fail-fast: Config::from_env panics if any required var is missing.
    let config = Config::from_env();
    let port = config.port;

    let db = Db::open(&config.database_url).expect("failed to open database");

    let signer = TokenSigner::from_hex_seed(&config.ed25519_seed_hex, config.kid.clone())
        .expect("failed to init token signer");

    let http_client = reqwest::Client::builder()
        .connect_timeout(Duration::from_secs(1))
        .timeout(Duration::from_secs(3))
        .build()
        .expect("failed to build HTTP client");

    let state = AppState {
        db: db.clone(),
        signer: Arc::new(signer),
        config: Arc::new(config.clone()),
        http_client: http_client.clone(),
    };

    spawn_cleanup_task(db.clone());
    spawn_dead_letter_retry_task(db.clone(), Arc::new(config.clone()), http_client);
    spawn_backup_task(config.clone());

    // No permissive CORS. Receipts (`/receipt/lookup`, `/receipt/{secret}`)
    // deliver one-time license tokens / API keys and are viewed same-origin in
    // a browser. The previous global `CorsLayer::permissive()` reflected any
    // Origin and set `Access-Control-Allow-Origin: *`, which would have let a
    // malicious cross-origin page read a victim's receipt via fetch(). With no
    // CORS layer the browser default — same-origin only — applies to every
    // route, blocking cross-origin reads. None of the other endpoints need
    // cross-origin access: the Polar webhook is server-to-server and license
    // refresh is called by the CLI (neither is subject to browser CORS), and
    // health is trivial.
    let app = routes::router()
        .with_state(state)
        // repo-0447: the default request span records the full URI, which
        // leaks the one-time receipt secret (`/receipt/{secret}`) and the
        // checkout capability (`/receipt/lookup?checkout=...`) into logs.
        // Trace only method + path template, never the raw URI.
        .layer(
            TraceLayer::new_for_http().make_span_with(|request: &axum::http::Request<_>| {
                // The path alone can carry the one-time receipt secret; the
                // query can carry the checkout capability. Both are replaced
                // with a static label.
                let path = request.uri().path();
                let safe_path = if path.starts_with("/receipt/") && path.len() > "/receipt/".len() {
                    "/receipt/[redacted]"
                } else if path == "/receipt/lookup" {
                    "/receipt/lookup"
                } else {
                    path
                };
                tracing::info_span!(
                    "http",
                    method = %request.method(),
                    route = %safe_path,
                )
            }),
        );

    let addr = format!("0.0.0.0:{port}");
    info!("listening on {addr}");

    let listener = tokio::net::TcpListener::bind(&addr)
        .await
        .expect("failed to bind");
    axum::serve(listener, app).await.expect("server error");
}

fn unix_seconds(now: Timestamp) -> i64 {
    // Epoch seconds floor rather than truncate fractional pre-epoch times.
    now.as_second() - i64::from(now.subsec_nanosecond() < 0)
}

fn token_expiration(now: Timestamp, ttl_days: i64) -> Result<i64, AppError> {
    ttl_days
        .checked_mul(86_400)
        .and_then(|ttl| unix_seconds(now).checked_add(ttl))
        .ok_or_else(|| AppError::Internal("TOKEN_TTL_DAYS exceeds token timestamp range".into()))
}

/// Cleanup expired receipts, old dead letters, old tokens — every 10 minutes.
fn spawn_cleanup_task(db: Db) {
    tokio::spawn(async move {
        let mut interval = tokio::time::interval(Duration::from_secs(600));
        loop {
            interval.tick().await;
            if let Err(e) = db.cleanup().await {
                error!("cleanup task failed: {e}");
            }
        }
    });
}

/// Dead-letter auto-retry: re-fetch unresolvable products and provisionally
/// revoked, unorderable lifecycle events from the Polar API every five minutes.
///
/// Only subscription-type dead letters are retried here. `order.paid` with
/// an unknown product returns 500 so Polar retries the full event, and
/// those never land in the dead-letter table.
fn spawn_dead_letter_retry_task(db: Db, config: Arc<Config>, http_client: reqwest::Client) {
    tokio::spawn(async move {
        let mut interval = tokio::time::interval(Duration::from_secs(300));
        loop {
            interval.tick().await;
            if let Err(e) = retry_dead_letters(&db, &config, &http_client).await {
                error!("dead-letter retry task failed: {e}");
            }
        }
    });
}

async fn retry_dead_letters(
    db: &Db,
    config: &Config,
    http_client: &reqwest::Client,
) -> Result<(), String> {
    let entries = db
        .get_retryable_dead_letters()
        .await
        .map_err(|e| format!("query: {e}"))?;

    for entry in entries {
        let sub_id = &entry.subscription_id;

        // A local migration hold takes precedence even over dropping stale
        // product retries. Keep this entry and continue with unrelated rows.
        let sub_last = match db::stored_event_timestamp(entry.last_event_at.as_deref()) {
            Ok(timestamp) => timestamp,
            Err(error) => {
                error!(dead_letter_id = entry.id, %error, "holding dead-letter retry");
                continue;
            }
        };
        let lifecycle_reconciliation = entry.reason.starts_with("unorderable_revocation:");

        // Product-resolution rows are stale once the tier is fixed. Lifecycle
        // reconciliation rows are about access state and must still run even
        // when the tier is already known.
        if !lifecycle_reconciliation && entry.current_tier.as_deref() != Some("unknown") {
            info!(
                dead_letter_id = entry.id,
                sub_id = %sub_id,
                "tier already resolved, removing stale dead letter"
            );
            if let Err(error) = db.delete_dead_letter(entry).await {
                error!(%error, "failed to discard resolved product retry");
            }
            continue;
        }

        // Only an orderable delivery can be discarded as older. An
        // unsupported incoming instant still needs provider reconciliation.
        if let (Some(dl_ts), Some(sub_ts)) = (
            entry.occurred_at.as_deref().and_then(parse_event_timestamp),
            sub_last,
        ) {
            if dl_ts < sub_ts {
                info!(
                    dead_letter_id = entry.id,
                    sub_id = %sub_id,
                    "dead letter older than latest event, removing stale entry"
                );
                if let Err(error) = db.delete_dead_letter(entry).await {
                    error!(%error, "failed to discard stale retry");
                }
                continue;
            }
        }

        let url = format!("https://api.polar.sh/v1/subscriptions/{sub_id}");
        let resp = http_client
            .get(&url)
            .header("Authorization", format!("Bearer {}", config.polar_api_key))
            .send()
            .await;

        let resp = match resp {
            Ok(r) if r.status().is_success() => r,
            Ok(r) => {
                warn!(
                    dead_letter_id = entry.id,
                    sub_id = %sub_id,
                    status = %r.status(),
                    "Polar API returned non-success for retry"
                );
                continue;
            }
            Err(e) => {
                warn!(
                    dead_letter_id = entry.id,
                    sub_id = %sub_id,
                    "Polar API request failed for retry: {e}"
                );
                continue;
            }
        };

        let body: serde_json::Value = match resp.json().await {
            Ok(v) => v,
            Err(e) => {
                warn!(
                    dead_letter_id = entry.id,
                    "failed to parse Polar API response: {e}"
                );
                continue;
            }
        };

        let dead_letter_id = entry.id;
        if let Err(error) = apply_provider_snapshot(db, config, entry, &body).await {
            error!(dead_letter_id, %error, "failed to apply subscription retry");
        }
    }

    Ok(())
}

async fn apply_provider_snapshot(
    db: &Db,
    config: &Config,
    entry: db::RetryableDeadLetter,
    body: &serde_json::Value,
) -> Result<(), AppError> {
    let dead_letter_id = entry.id;
    let product_id = body.get("product_id").and_then(|v| v.as_str());
    let tier = product_id.and_then(|pid| config.tier_for_product(pid));
    if tier.is_none() {
        warn!(
            dead_letter_id,
            "Polar subscription product still has no tier mapping"
        );
    }

    if entry.requires_lifecycle() {
        // Even while the product remains unmapped, a confirmed revocation
        // must invalidate any entitlement held for a canceled subscription.
        let Some(status) = body.get("status").and_then(|value| value.as_str()) else {
            warn!(
                dead_letter_id,
                "Polar subscription status missing; retaining retry"
            );
            return Ok(());
        };
        if db
            .apply_retry_lifecycle_fix(entry, status, tier, product_id)
            .await?
        {
            info!(dead_letter_id, %status, "reconciled subscription from current Polar state");
        } else {
            info!(dead_letter_id, "discarded superseded lifecycle response");
        }
    } else if let (Some(pid), Some(tier)) = (product_id, tier) {
        db.apply_retry_tier_fix(entry, tier, pid).await?;
        info!(dead_letter_id, %tier, "processed product resolution retry");
    }
    Ok(())
}

fn backup_delay(now: Timestamp) -> Duration {
    let current = Offset::UTC.to_datetime(now).time();
    let mut delay = current.duration_until(time(3, 0, 0, 0));
    if !delay.is_positive() {
        delay += SignedDuration::from_hours(24);
    }
    delay.unsigned_abs()
}

/// Daily SQLite backup at 03:00 UTC — runs local .backup, optionally uploads to R2.
fn spawn_backup_task(config: Config) {
    tokio::spawn(async move {
        loop {
            tokio::time::sleep(backup_delay(Timestamp::now())).await;

            let db_path = config.database_url.clone();
            let date_str = Offset::UTC.to_datetime(Timestamp::now()).date().to_string();

            let db_dir = std::path::Path::new(&db_path)
                .parent()
                .unwrap_or(std::path::Path::new("/data"));
            let backup_dir = db_dir.join("backup");
            if let Err(e) = std::fs::create_dir_all(&backup_dir) {
                error!("failed to create backup dir: {e}");
                continue;
            }

            let backup_path = backup_dir.join(format!("tirith-license-{date_str}.db"));
            let backup_path_str = backup_path.display().to_string();

            // VACUUM INTO is run on a separate read-only handle so writers
            // are never blocked by the backup.
            let result = tokio::task::spawn_blocking({
                let db_path = db_path.clone();
                let backup_path_str = backup_path_str.clone();
                move || -> Result<(), String> {
                    let src =
                        Db::open_readonly(&db_path).map_err(|e| format!("open readonly: {e}"))?;
                    let safe_path = backup_path_str.replace('\'', "''");
                    src.execute_batch(&format!("VACUUM INTO '{safe_path}'"))
                        .map_err(|e| format!("VACUUM INTO: {e}"))?;
                    Ok(())
                }
            })
            .await;

            match result {
                Ok(Ok(())) => {
                    info!(path = %backup_path_str, "daily backup completed");

                    if let Ok(data) = tokio::fs::read(&backup_path).await {
                        use sha2::{Digest, Sha256};
                        let hash = hex::encode(Sha256::digest(&data));
                        let checksum_path = format!("{backup_path_str}.sha256");
                        let content = format!("{hash}  tirith-license-{date_str}.db\n");
                        if let Err(e) = tokio::fs::write(&checksum_path, &content).await {
                            error!("failed to write checksum: {e}");
                        }
                    }

                    cleanup_old_backups(&backup_dir, 7).await;

                    if let (
                        Some(ref endpoint),
                        Some(ref bucket),
                        Some(ref key_id),
                        Some(ref secret),
                    ) = (
                        config.backup_r2_endpoint.clone(),
                        config.backup_r2_bucket.clone(),
                        config.backup_r2_access_key_id.clone(),
                        config.backup_r2_secret_access_key.clone(),
                    ) {
                        upload_to_r2(
                            endpoint,
                            bucket,
                            key_id,
                            secret,
                            &backup_path_str,
                            &date_str,
                        )
                        .await;
                    }
                }
                Ok(Err(e)) => error!("backup failed: {e}"),
                Err(e) => error!("backup task panicked: {e}"),
            }
        }
    });
}

async fn cleanup_old_backups(backup_dir: &std::path::Path, keep: usize) {
    let mut entries: Vec<_> = match std::fs::read_dir(backup_dir) {
        Ok(rd) => rd
            .filter_map(|e| e.ok())
            .filter(|e| {
                e.file_name()
                    .to_str()
                    .map(|n| n.starts_with("tirith-license-") && n.ends_with(".db"))
                    .unwrap_or(false)
            })
            .collect(),
        Err(e) => {
            error!("failed to read backup dir: {e}");
            return;
        }
    };

    entries.sort_by_key(|e| e.file_name());
    entries.reverse();

    for old in entries.into_iter().skip(keep) {
        let path = old.path();
        let _ = std::fs::remove_file(&path);
        let sha_path = format!("{}.sha256", path.display());
        let _ = std::fs::remove_file(sha_path);
    }
}

async fn upload_to_r2(
    endpoint: &str,
    bucket_name: &str,
    access_key: &str,
    secret_key: &str,
    backup_path: &str,
    date_str: &str,
) {
    use std::time::Duration;

    use rusty_s3::{Bucket, Credentials, S3Action as _, UrlStyle};

    let endpoint = match endpoint.parse() {
        Ok(endpoint) => endpoint,
        Err(e) => {
            error!("R2 endpoint error: {e}");
            return;
        }
    };
    let bucket = match Bucket::new(endpoint, UrlStyle::Path, bucket_name.to_owned(), "auto") {
        Ok(bucket) => bucket,
        Err(e) => {
            error!("R2 bucket init error: {e}");
            return;
        }
    };
    let credentials = Credentials::new(access_key, secret_key);
    let client = match r2_http_client() {
        Ok(client) => client,
        Err(_) => {
            error!("R2 HTTP client initialization failed");
            return;
        }
    };

    let data = match tokio::fs::read(backup_path).await {
        Ok(d) => d,
        Err(e) => {
            error!("failed to read backup for R2 upload: {e}");
            return;
        }
    };

    let key = format!("backups/tirith-license-{date_str}.db");
    let upload = bucket
        .put_object(Some(&credentials), &key)
        .sign(Duration::from_secs(300));
    let database_uploaded = match client.put(upload).body(data).send().await {
        Ok(response) if response.status().is_success() => {
            info!(key = %key, "backup uploaded to R2");
            true
        }
        Ok(response) => {
            error!(status = %response.status(), "R2 upload returned error");
            false
        }
        Err(_) => {
            // reqwest errors can retain the presigned bearer URL. Never render
            // them into durable logs.
            error!("R2 upload request failed");
            false
        }
    };

    // A `.sha256` object with no `.db` beside it is not a partial success: a
    // restore or verification job reads a digest it cannot resolve.
    if !database_uploaded {
        return;
    }

    let checksum_path = format!("{backup_path}.sha256");
    if let Ok(checksum_data) = tokio::fs::read(&checksum_path).await {
        let checksum_key = format!("backups/tirith-license-{date_str}.db.sha256");
        let checksum_upload = bucket
            .put_object(Some(&credentials), &checksum_key)
            .sign(Duration::from_secs(300));
        match client.put(checksum_upload).body(checksum_data).send().await {
            Ok(response) if response.status().is_success() => {}
            Ok(response) => {
                error!(status = %response.status(), "R2 checksum upload returned error");
            }
            Err(_) => {
                error!("R2 checksum upload request failed");
            }
        }
    }
}

/// Matches the tirith-core runner download client so a stalled R2 PUT cannot
/// hang the sequential backup loop forever.
const R2_HTTP_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(30);

fn r2_http_client() -> Result<reqwest::Client, reqwest::Error> {
    r2_http_client_with_timeout(R2_HTTP_TIMEOUT)
}

fn r2_http_client_with_timeout(
    timeout: std::time::Duration,
) -> Result<reqwest::Client, reqwest::Error> {
    // A presigned URL is a bearer credential and PUT bodies are the private
    // database backup. Never replay either to a redirect-selected origin.
    reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .timeout(timeout)
        .build()
}

#[cfg(test)]
mod clock_tests {
    use super::*;

    #[test]
    fn token_expiration_floors_epoch_seconds_and_rejects_overflow() {
        let before_epoch = Timestamp::from_nanosecond(-1).unwrap();
        assert_eq!(token_expiration(before_epoch, 30).unwrap(), 2_591_999);
        let now = Timestamp::from_second(86_400).unwrap();
        for days in [i64::MAX, i64::MIN, i64::MAX / 86_400] {
            assert!(matches!(
                token_expiration(now, days),
                Err(AppError::Internal(_))
            ));
        }
    }

    #[test]
    fn backup_waits_until_the_next_three_utc() {
        for (now, delay) in [
            ("2024-01-01T02:59:59.999999999Z", Duration::from_nanos(1)),
            ("2024-01-01T03:00:00Z", Duration::from_secs(86_400)),
            (
                "2024-01-01T05:00:00.5+02:00",
                Duration::new(86_399, 500_000_000),
            ),
        ] {
            assert_eq!(backup_delay(now.parse().unwrap()), delay);
        }
    }
}

#[cfg(test)]
mod r2_tests {
    use std::io::{Read, Write};
    use std::net::TcpListener;
    use std::sync::mpsc;
    use std::time::Duration;

    #[tokio::test]
    async fn backup_client_never_replays_a_presigned_put_across_redirects() {
        let redirect_target = TcpListener::bind("127.0.0.1:0").expect("bind redirect target");
        redirect_target
            .set_nonblocking(true)
            .expect("make redirect target observable");
        let target_address = redirect_target.local_addr().expect("target address");
        let (observed_sender, observed_receiver) = mpsc::channel();
        let target_thread = std::thread::spawn(move || {
            let deadline = std::time::Instant::now() + Duration::from_millis(500);
            while std::time::Instant::now() < deadline {
                match redirect_target.accept() {
                    Ok(_) => {
                        let _ = observed_sender.send(true);
                        return;
                    }
                    Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                        std::thread::sleep(Duration::from_millis(10));
                    }
                    Err(_) => return,
                }
            }
            let _ = observed_sender.send(false);
        });

        let origin = TcpListener::bind("127.0.0.1:0").expect("bind origin");
        let origin_address = origin.local_addr().expect("origin address");
        let origin_thread = std::thread::spawn(move || {
            let (mut stream, _) = origin.accept().expect("accept initial PUT");
            let mut request = [0u8; 4096];
            let _ = stream.read(&mut request).expect("read initial PUT");
            write!(
                stream,
                "HTTP/1.1 307 Temporary Redirect\r\nLocation: http://{target_address}/leak\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
            )
            .expect("write redirect");
        });

        let response = super::r2_http_client()
            .expect("build R2 client")
            .put(format!(
                "http://{origin_address}/backup?X-Amz-Signature=secret"
            ))
            .body("private database bytes")
            .send()
            .await
            .expect("receive the redirect response");
        assert_eq!(response.status(), reqwest::StatusCode::TEMPORARY_REDIRECT);
        assert!(!observed_receiver
            .recv_timeout(Duration::from_secs(1))
            .expect("redirect observer result"));
        origin_thread.join().expect("origin thread");
        target_thread.join().expect("target thread");
    }

    #[tokio::test]
    async fn backup_client_times_out_instead_of_hanging() {
        assert_eq!(super::R2_HTTP_TIMEOUT, Duration::from_secs(30));

        let stall = TcpListener::bind("127.0.0.1:0").expect("bind stall listener");
        let stall_address = stall.local_addr().expect("stall address");
        let stall_thread = std::thread::spawn(move || {
            if let Ok((mut stream, _)) = stall.accept() {
                let mut buf = [0u8; 64];
                let _ = stream.read(&mut buf);
                std::thread::sleep(Duration::from_secs(2));
            }
        });

        let error = super::r2_http_client_with_timeout(Duration::from_millis(200))
            .expect("build R2 client")
            .put(format!("http://{stall_address}/backup"))
            .body("private database bytes")
            .send()
            .await
            .expect_err("a stalled R2 PUT must time out");
        assert!(
            error.is_timeout(),
            "expected a request timeout, got: {error:?}"
        );
        let _ = stall_thread.join();
    }
}
