//! tirith-sign — Internal license token signing tool.
//!
//! NOT distributed to end users. Used by the operator to:
//! 1. Generate Ed25519 keypairs for the compile-time KEYRING
//! 2. Sign license tokens for customers after purchase
//! 3. Inspect tokens (decode payload without signature verification)

use std::io::Read;
use std::path::{Path, PathBuf};

use base64::Engine;
use clap::{Parser, Subcommand};
use ed25519_dalek::{Signer, SigningKey};
use jiff::{civil, SignedDuration, Timestamp};

#[cfg(windows)]
mod secure_file_windows;

const B64URL: base64::engine::GeneralPurpose = base64::engine::general_purpose::URL_SAFE_NO_PAD;

/// Maximum accepted token size for `inspect`. A real license token is a few
/// hundred bytes; anything near 64 KiB is junk or a resource-exhaustion
/// attempt, so it is rejected before base64/JSON decoding (repo-0451).
const MAX_INSPECT_TOKEN_BYTES: usize = 64 * 1024;

#[derive(Parser)]
#[command(name = "tirith-sign", about = "Sign tirith license tokens")]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand)]
enum Commands {
    /// Generate a new Ed25519 keypair.
    ///
    /// Writes the 32-byte private seed to a private file (mode 0600 or a
    /// protected user-only ACL).
    /// Prints the public key as a Rust byte-array literal for KEYRING.
    Keygen {
        /// Output file for the private key seed (32 bytes, hex-encoded).
        #[arg(short, long, default_value = "tirith-sign.key")]
        output: PathBuf,

        /// Key ID to assign (e.g. "k1", "k2").
        #[arg(long, default_value = "k1")]
        kid: String,
    },

    /// Sign a license token.
    ///
    /// Reads the private key seed from a file and produces a signed token
    /// in the format: base64url(payload_json).base64url(ed25519_sig)
    Sign {
        /// Path to the private key seed file (hex-encoded, from keygen).
        #[arg(short, long)]
        key: PathBuf,

        /// Key ID matching the public key in the KEYRING (e.g. "k1").
        #[arg(long, default_value = "k1")]
        kid: String,

        /// License tier: community, pro, team, enterprise.
        #[arg(short, long)]
        tier: String,

        /// Expiry date (YYYY-MM-DD) or Unix timestamp.
        #[arg(short, long)]
        expires: String,

        /// Organization ID (Team/Enterprise).
        #[arg(long)]
        org_id: Option<String>,

        /// SSO provider (e.g. "okta", "azure-ad").
        #[arg(long)]
        sso_provider: Option<String>,

        /// Seat count (Team/Enterprise).
        #[arg(long)]
        seat_count: Option<u32>,

        /// Not-before date (YYYY-MM-DD) or Unix timestamp.
        #[arg(long)]
        nbf: Option<String>,
    },

    /// Inspect a token (decode payload without verifying signature).
    ///
    /// Reads token from argument or stdin.
    Inspect {
        /// The token to inspect (or pass via stdin).
        token: Option<String>,
    },
}

fn main() {
    let cli = Cli::parse();

    let result = match cli.command {
        Commands::Keygen { output, kid } => cmd_keygen(&output, &kid),
        Commands::Sign {
            key,
            kid,
            tier,
            expires,
            org_id,
            sso_provider,
            seat_count,
            nbf,
        } => cmd_sign(
            &key,
            &kid,
            &tier,
            &expires,
            org_id,
            sso_provider,
            seat_count,
            nbf,
        ),
        Commands::Inspect { token } => cmd_inspect(token),
    };

    if let Err(e) = result {
        eprintln!("error: {e}");
        std::process::exit(1);
    }
}

fn generate_signing_key() -> Result<SigningKey, String> {
    use rand_core::{OsRng, RngCore};

    let mut seed = ed25519_dalek::SecretKey::default();
    OsRng
        .try_fill_bytes(&mut seed)
        .map_err(|e| format!("cannot obtain OS randomness for a signing key: {e}"))?;
    Ok(SigningKey::from_bytes(&seed))
}

fn cmd_keygen(output: &Path, kid: &str) -> Result<(), String> {
    let sk = generate_signing_key()?;
    let pk = sk.verifying_key();
    let hex_seed = bytes_to_hex(sk.as_bytes());

    // The private key is a signing trust root. Every supported platform must
    // establish restrictive access at creation time; there is no permissive
    // fallback and no post-creation window with inherited access.
    #[cfg(unix)]
    {
        use std::io::Write;
        use std::os::unix::fs::OpenOptionsExt;
        let mut f = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(output)
            .map_err(|e| {
                if e.kind() == std::io::ErrorKind::AlreadyExists {
                    format!(
                        "{} already exists — refusing to overwrite private key",
                        output.display()
                    )
                } else {
                    format!("cannot create {}: {e}", output.display())
                }
            })?;
        f.write_all(hex_seed.as_bytes())
            .map_err(|e| format!("write failed: {e}"))?;
        f.sync_all().map_err(|e| format!("sync failed: {e}"))?;
    }

    #[cfg(windows)]
    {
        secure_file_windows::write_private_file(output, hex_seed.as_bytes())?;
    }

    #[cfg(not(any(unix, windows)))]
    {
        return Err(format!(
            "secure private-key creation is not implemented on this platform; refusing to create {}",
            output.display()
        ));
    }

    eprintln!("Private key seed written to: {}", output.display());
    eprintln!("KEEP THIS FILE SECRET. Do not commit it to version control.\n");

    let pk_bytes = pk.to_bytes();
    println!("// Add this to KEYRING in crates/tirith-core/src/license.rs:");
    println!("KeyEntry {{");
    println!("    kid: \"{kid}\",");
    print!("    key: [");
    for (i, b) in pk_bytes.iter().enumerate() {
        if i % 20 == 0 {
            print!("\n        ");
        }
        print!("{b}");
        if i < 31 {
            print!(", ");
        }
    }
    println!("\n    ],");
    println!("}}\n");

    let pk_hex: String = bytes_to_hex(&pk_bytes);
    eprintln!("Public key (hex): {pk_hex}");

    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn cmd_sign(
    key_path: &Path,
    kid: &str,
    tier: &str,
    expires: &str,
    org_id: Option<String>,
    sso_provider: Option<String>,
    seat_count: Option<u32>,
    nbf: Option<String>,
) -> Result<(), String> {
    let tier_lower = tier.to_lowercase();
    match tier_lower.as_str() {
        "community" | "pro" | "team" | "enterprise" => {}
        _ => {
            return Err(format!(
                "invalid tier '{tier}' — use: community, pro, team, enterprise"
            ))
        }
    }

    let exp_ts = parse_timestamp(expires)?;

    let nbf_ts = match &nbf {
        Some(s) => Some(parse_timestamp(s)?),
        None => None,
    };

    let hex_seed = std::fs::read_to_string(key_path)
        .map_err(|e| format!("cannot read key file {}: {e}", key_path.display()))?;
    let seed_bytes = hex_to_bytes(hex_seed.trim())?;
    if seed_bytes.len() != 32 {
        return Err(format!(
            "invalid key: expected 32 bytes, got {}",
            seed_bytes.len()
        ));
    }
    let mut seed_arr = [0u8; 32];
    seed_arr.copy_from_slice(&seed_bytes);
    let sk = SigningKey::from_bytes(&seed_arr);

    let mut payload = serde_json::json!({
        "iss": "tirith.dev",
        "aud": "tirith-cli",
        "kid": kid,
        "tier": tier_lower,
        "exp": exp_ts,
    });

    if let Some(ref org) = org_id {
        payload["org_id"] = serde_json::json!(org);
    }
    if let Some(ref sso) = sso_provider {
        payload["sso_provider"] = serde_json::json!(sso);
    }
    if let Some(seats) = seat_count {
        payload["seat_count"] = serde_json::json!(seats);
    }
    if let Some(nbf) = nbf_ts {
        payload["nbf"] = serde_json::json!(nbf);
    }

    let payload_json = serde_json::to_string(&payload).map_err(|e| format!("serialize: {e}"))?;
    let payload_bytes = payload_json.as_bytes();

    let sig = sk.sign(payload_bytes);

    let payload_b64 = B64URL.encode(payload_bytes);
    let sig_b64 = B64URL.encode(sig.to_bytes());
    let token = format!("{payload_b64}.{sig_b64}");

    println!("{token}");

    // Summary printed to stderr so stdout stays machine-parseable.
    let exp_dt = format_timestamp(exp_ts, false);
    eprintln!("\nToken issued:");
    eprintln!("  tier:    {tier_lower}");
    eprintln!("  kid:     {kid}");
    // repo-0238: `kid` is an independent caller string while the signature is
    // made by THIS seed's key. Print the signing key's public fingerprint so
    // the operator can verify it is the key registered under `kid` in the
    // production keyring — a mismatch means decoders will reject the token.
    eprintln!(
        "  signing pubkey (hex): {}",
        bytes_to_hex(&sk.verifying_key().to_bytes())
    );
    eprintln!("  expires: {exp_dt} (ts: {exp_ts})");
    if let Some(ref org) = org_id {
        eprintln!("  org_id:  {org}");
    }
    if let Some(ref sso) = sso_provider {
        eprintln!("  sso:     {sso}");
    }
    if let Some(seats) = seat_count {
        eprintln!("  seats:   {seats}");
    }
    eprintln!("\nActivate with: tirith activate <token>");

    // Re-verify the token we just produced. A failure here indicates the
    // signing path itself is broken; refusing to print is safer than
    // shipping an unverifiable token.
    let vk = sk.verifying_key();
    let (p_b64, s_b64) = token.split_once('.').unwrap();
    let p_bytes = B64URL.decode(p_b64).unwrap();
    let s_bytes = B64URL.decode(s_b64).unwrap();
    let sig_check = ed25519_dalek::Signature::try_from(s_bytes.as_slice()).unwrap();
    if vk.verify_strict(&p_bytes, &sig_check).is_ok() {
        eprintln!("Signature verified (round-trip OK)");
    } else {
        return Err("FATAL: round-trip signature verification failed".to_string());
    }

    Ok(())
}

fn cmd_inspect(token_arg: Option<String>) -> Result<(), String> {
    let token = match token_arg {
        Some(t) => t,
        None => {
            // Bounded read: never buffer more than the limit + 1 from stdin.
            let mut buf = Vec::new();
            std::io::stdin()
                .take((MAX_INSPECT_TOKEN_BYTES + 1) as u64)
                .read_to_end(&mut buf)
                .map_err(|e| format!("failed to read stdin: {e}"))?;
            String::from_utf8(buf).map_err(|_| "token from stdin is not valid UTF-8")?
        }
    };
    let token = token.trim();

    if token.is_empty() {
        return Err("no token provided".to_string());
    }
    if token.len() > MAX_INSPECT_TOKEN_BYTES {
        return Err(format!(
            "token is too large ({} bytes; max {MAX_INSPECT_TOKEN_BYTES}) — refusing to inspect",
            token.len()
        ));
    }

    let (payload_b64, sig_b64) = token
        .split_once('.')
        .ok_or("not a signed token (no '.' separator)")?;

    if payload_b64.is_empty() || sig_b64.is_empty() {
        return Err("malformed token (empty segment)".to_string());
    }

    let payload_bytes = B64URL
        .decode(payload_b64)
        .or_else(|_| base64::engine::general_purpose::URL_SAFE.decode(payload_b64))
        .map_err(|_| "invalid base64url in payload segment")?;

    let sig_bytes = B64URL
        .decode(sig_b64)
        .or_else(|_| base64::engine::general_purpose::URL_SAFE.decode(sig_b64))
        .map_err(|_| "invalid base64url in signature segment")?;

    let payload: serde_json::Value =
        serde_json::from_slice(&payload_bytes).map_err(|e| format!("invalid JSON payload: {e}"))?;

    println!(
        "{}",
        serde_json::to_string_pretty(&payload).unwrap_or_else(|_| format!("{payload:?}"))
    );

    // `inspect` performs NO signature verification. Every decoded field may be
    // attacker-controlled, so strings are JSON-escaped before they reach the
    // operator's terminal (raw ESC/OSC sequences could spoof output or drive
    // terminal features such as OSC 52 clipboard writes) and the summary is
    // explicitly labelled unverified (repo-0451).
    println!(
        "\n--- Summary (UNVERIFIED — signature NOT checked; fields may be attacker-controlled) ---"
    );
    if let Some(tier) = payload.get("tier").and_then(|v| v.as_str()) {
        println!("Tier:    {}", escape_decoded(tier));
    }
    if let Some(kid) = payload.get("kid").and_then(|v| v.as_str()) {
        println!("Key ID:  {}", escape_decoded(kid));
    }
    if let Some(exp) = payload.get("exp").and_then(|v| v.as_i64()) {
        let exp_dt = format_timestamp(exp, true);
        let now = Timestamp::now().as_nanosecond().div_euclid(1_000_000_000) as i64;
        let status = if now >= exp { "EXPIRED" } else { "valid" };
        println!("Expires: {exp_dt} ({status})");
    }
    if let Some(nbf) = payload.get("nbf").and_then(|v| v.as_i64()) {
        let nbf_dt = format_timestamp(nbf, true);
        println!("Not before: {nbf_dt}");
    }
    if let Some(org) = payload.get("org_id").and_then(|v| v.as_str()) {
        println!("Org ID:  {}", escape_decoded(org));
    }
    if let Some(sso) = payload.get("sso_provider").and_then(|v| v.as_str()) {
        println!("SSO:     {}", escape_decoded(sso));
    }
    if let Some(seats) = payload.get("seat_count").and_then(|v| v.as_u64()) {
        println!("Seats:   {seats}");
    }

    println!("Sig len: {} bytes", sig_bytes.len());
    if sig_bytes.len() == 64 {
        println!("Sig fmt: Ed25519 (64 bytes, correct)");
    } else {
        println!(
            "Sig fmt: UNEXPECTED ({} bytes, expected 64)",
            sig_bytes.len()
        );
    }

    Ok(())
}

// UTC civil arithmetic includes 9999-12-31 23:59:59, beyond Timestamp's
// upper bound (which reserves room for time zone offsets).
const UNIX_EPOCH: civil::DateTime = civil::datetime(1970, 1, 1, 0, 0, 0, 0);

fn format_timestamp(seconds: i64, with_time: bool) -> String {
    let Ok(dt) = UNIX_EPOCH.checked_add(SignedDuration::from_secs(seconds)) else {
        return seconds.to_string();
    };
    // Keep four year digits even when the field also contains a minus sign.
    let date = dt.strftime(if dt.year() < 0 { "%05Y-%m-%d" } else { "%F" });
    if with_time {
        format!("{date} {} UTC", dt.time())
    } else {
        date.to_string()
    }
}

// Preserve the date-only grammar: leading whitespace per field, up to two
// unsigned month/day digits and up to four year digits unless signed.
fn parse_date(s: &str) -> Option<civil::Date> {
    let (year_month, day) = s.rsplit_once('-')?;
    let (year, month) = year_month.rsplit_once('-')?;
    let year = year.trim_start();
    if year.len() > 4 && !year.starts_with(['+', '-']) {
        return None;
    }
    let field = |part: &str| {
        let digits = part.trim_start();
        if digits.len() > 2 || digits.starts_with('+') {
            return None;
        }
        digits.parse().ok()
    };
    civil::Date::new(year.parse().ok()?, field(month)?, field(day)?).ok()
}

/// Parse a date string (YYYY-MM-DD) or Unix timestamp into i64. Dates
/// resolve to 23:59:59 UTC on the given day so tokens stay valid through
/// the stated expiry day.
fn parse_timestamp(s: &str) -> Result<i64, String> {
    if let Ok(ts) = s.parse::<i64>() {
        return Ok(ts);
    }

    let date = parse_date(s).ok_or_else(|| {
        format!("invalid date/timestamp '{s}' — use YYYY-MM-DD or Unix timestamp")
    })?;
    Ok(date.at(23, 59, 59, 0).duration_since(UNIX_EPOCH).as_secs())
}

/// Lowercase hex-encode a byte slice. A tiny local helper so the three call
/// sites do not each `format!`-collect (which clippy's `format_collect` flags).
fn bytes_to_hex(bytes: &[u8]) -> String {
    use std::fmt::Write as _;
    bytes
        .iter()
        .fold(String::with_capacity(bytes.len() * 2), |mut s, b| {
            let _ = write!(s, "{b:02x}");
            s
        })
}

/// JSON-encode a decoded payload string so terminal control characters
/// (ESC/OSC/CSI, CR, LF) can never reach the operator's terminal raw when an
/// unverified token is inspected. The surrounding quotes also make leading or
/// trailing whitespace visible.
fn escape_decoded(value: &str) -> String {
    serde_json::to_string(value).unwrap_or_else(|_| "\"<unencodable>\"".to_string())
}

fn hex_to_bytes(hex: &str) -> Result<Vec<u8>, String> {
    if !hex.len().is_multiple_of(2) {
        return Err("hex string has odd length".to_string());
    }
    (0..hex.len())
        .step_by(2)
        .map(|i| {
            u8::from_str_radix(&hex[i..i + 2], 16)
                .map_err(|_| format!("invalid hex at position {i}"))
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_parse_timestamp_unix() {
        assert_eq!(parse_timestamp("1735689599").unwrap(), 1735689599);
        for seconds in [i64::MIN, i64::MAX] {
            let raw = seconds.to_string();
            assert_eq!(parse_timestamp(&raw).unwrap(), seconds);
            assert_eq!(format_timestamp(seconds, true), raw);
        }
    }

    #[test]
    fn test_parse_timestamp_date() {
        let ts = parse_timestamp("2025-12-31").unwrap();
        assert_eq!(ts, 1_767_225_599);
        assert_eq!(format_timestamp(ts, false), "2025-12-31");
        assert_eq!(parse_timestamp("1969-12-31").unwrap(), -1);
        let last = parse_timestamp("9999-12-31").unwrap();
        assert_eq!(last, 253_402_300_799);
        assert_eq!(format_timestamp(last, true), "9999-12-31 23:59:59 UTC");
    }

    #[test]
    fn test_parse_timestamp_invalid() {
        for input in [
            "not-a-date",
            "2025-02-29",
            "2025-01-01T00:00:00Z",
            "2025-+1-01",
            "9223372036854775808",
        ] {
            assert!(parse_timestamp(input).is_err(), "accepted {input}");
        }
    }

    #[test]
    fn test_hex_roundtrip() {
        let bytes = vec![0u8, 255, 128, 1];
        let hex: String = bytes_to_hex(&bytes);
        assert_eq!(hex_to_bytes(&hex).unwrap(), bytes);
    }

    #[test]
    fn test_sign_and_verify_roundtrip() {
        let sk = generate_signing_key().unwrap();
        let vk = sk.verifying_key();

        let payload = serde_json::json!({
            "iss": "tirith.dev",
            "aud": "tirith-cli",
            "kid": "k1",
            "tier": "pro",
            "exp": 4070908800_i64,
        });
        let payload_json = serde_json::to_string(&payload).unwrap();
        let payload_bytes = payload_json.as_bytes();

        let sig = sk.sign(payload_bytes);
        let payload_b64 = B64URL.encode(payload_bytes);
        let sig_b64 = B64URL.encode(sig.to_bytes());
        let token = format!("{payload_b64}.{sig_b64}");

        let (p, s) = token.split_once('.').unwrap();
        let p_bytes = B64URL.decode(p).unwrap();
        let s_bytes = B64URL.decode(s).unwrap();
        let sig_check = ed25519_dalek::Signature::try_from(s_bytes.as_slice()).unwrap();
        assert!(vk.verify_strict(&p_bytes, &sig_check).is_ok());
    }

    /// Guards the token wire format expected by `license.rs`:
    /// `base64url(payload_json).base64url(ed25519_sig)`.
    #[test]
    fn test_token_matches_license_rs_format() {
        let sk = generate_signing_key().unwrap();

        let payload =
            r#"{"iss":"tirith.dev","aud":"tirith-cli","kid":"k1","tier":"pro","exp":4070908800}"#;
        let payload_bytes = payload.as_bytes();
        let sig = sk.sign(payload_bytes);

        let payload_b64 = B64URL.encode(payload_bytes);
        let sig_b64 = B64URL.encode(sig.to_bytes());
        let token = format!("{payload_b64}.{sig_b64}");

        assert_eq!(token.matches('.').count(), 1);

        let (left, right) = token.split_once('.').unwrap();
        assert!(!left.is_empty());
        assert!(!right.is_empty());

        let sig_decoded = B64URL.decode(right).unwrap();
        assert_eq!(sig_decoded.len(), 64);
    }

    /// repo-0451: decoded payload strings must be JSON-escaped before they
    /// reach the terminal, so ANSI/OSC sequences in an unverified token are
    /// displayed inertly instead of being interpreted by the terminal.
    #[test]
    fn test_escape_decoded_neutralizes_control_sequences() {
        let escaped = escape_decoded("pro\u{1b}]52;c;YXR0YWNr\u{7}\r\nFAKE");
        assert_eq!(escaped, "\"pro\\u001b]52;c;YXR0YWNr\\u0007\\r\\nFAKE\"");
        assert!(!escaped.contains('\u{1b}'));
        assert!(!escaped.contains('\r'));
        assert!(!escaped.contains('\n'));
    }

    /// repo-0451: inspect must reject oversized tokens before decoding.
    #[test]
    fn test_inspect_rejects_oversized_token() {
        let oversized = "a".repeat(MAX_INSPECT_TOKEN_BYTES + 1);
        let err = cmd_inspect(Some(oversized)).unwrap_err();
        assert!(err.contains("too large"), "unexpected error: {err}");
    }

    /// repo-0451: a token at the size limit still fails cleanly (not a valid
    /// token), but with a decode error rather than the size guard.
    #[test]
    fn test_inspect_size_limit_boundary() {
        let at_limit = "a".repeat(MAX_INSPECT_TOKEN_BYTES);
        let err = cmd_inspect(Some(at_limit)).unwrap_err();
        assert!(
            !err.contains("too large"),
            "boundary token wrongly rejected"
        );
    }
}
