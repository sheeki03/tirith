//! UTC instants at the boundaries of Tirith's on-disk and wire formats.

use jiff::civil::{Date, DateTime};
use jiff::fmt::{strtime, temporal::DateTimePrinter};
use jiff::tz::Offset;
use jiff::Timestamp;

mod grant_deadline;
pub use grant_deadline::GrantDeadline;

/// Unix seconds, floored rather than truncated toward zero before the epoch.
pub fn unix_seconds(ts: Timestamp) -> i64 {
    ts.as_second() - i64::from(ts.subsec_nanosecond() < 0)
}

/// Unix milliseconds, including the millisecond containing a negative instant.
pub fn unix_millis(ts: Timestamp) -> i64 {
    ts.as_second() * 1_000 + i64::from(ts.subsec_nanosecond().div_euclid(1_000_000))
}

/// The calendar day in UTC, independent of the system time zone.
pub fn date(ts: Timestamp) -> Date {
    Offset::UTC.to_datetime(ts).date()
}

// Stored fractions use complete groups of three digits, not the shortest
// decimal representation. Divisibility works on either side of the epoch.
fn precision(nanos: i32) -> u8 {
    match nanos {
        0 => 0,
        n if n % 1_000_000 == 0 => 3,
        n if n % 1_000 == 0 => 6,
        _ => 9,
    }
}

fn render(ts: Timestamp, offset: Option<Offset>, digits: u8) -> String {
    let printer = DateTimePrinter::new().precision(Some(digits));
    let mut text = match offset {
        Some(offset) => printer.timestamp_with_offset_to_string(&ts, offset),
        None => printer.timestamp_to_string(&ts),
    };
    // An offset near year zero can project into a negative UTC year. The
    // stored form uses four digits after the sign, not ISO's expanded six.
    if text.starts_with("-00") {
        text.replace_range(1..3, "");
    }
    text
}

/// RFC 3339 with an explicit `+00:00` offset and lossless grouped fractions.
pub fn rfc3339(ts: Timestamp) -> String {
    render(ts, Some(Offset::UTC), precision(ts.subsec_nanosecond()))
}

/// The grouped-fraction `Z` format of serialized UTC fields.
pub fn rfc3339_z(ts: Timestamp) -> String {
    render(ts, None, precision(ts.subsec_nanosecond()))
}

/// Whole UTC seconds with a `Z` suffix.
pub fn seconds(ts: Timestamp) -> String {
    render(ts, None, 0)
}

/// UTC with exactly three fractional digits and a `Z` suffix.
pub fn millis(ts: Timestamp) -> String {
    render(ts, None, 3)
}

/// UTC with exactly nine fractional digits and a `Z` suffix.
pub fn nanos(ts: Timestamp) -> String {
    render(ts, None, 9)
}

/// Parse a date only. The default civil date parser would discard a time.
pub fn parse_date(s: &str) -> Result<Date, &'static str> {
    const INVALID_DATE: &str = "invalid calendar date";
    // The stored %Y-%m-%d grammar permits leading whitespace on each
    // number, unpadded month/day, and extra year digits only with a sign.
    let mut fields = s.rsplitn(3, '-').map(str::trim_start);
    let mut component = || {
        let text = fields.next().ok_or(INVALID_DATE)?;
        if text.len() > 2 || !text.as_bytes().first().is_some_and(u8::is_ascii_digit) {
            return Err(INVALID_DATE);
        }
        text.parse::<i8>().map_err(|_| INVALID_DATE)
    };
    let day = component()?;
    let month = component()?;
    let year = fields.next().ok_or(INVALID_DATE)?;
    if year.len() > 4 && !year.starts_with(['+', '-']) {
        return Err(INVALID_DATE);
    }
    let year = year.parse().map_err(|_| INVALID_DATE)?;
    Date::new(year, month, day).map_err(|_| INVALID_DATE)
}

const INVALID: &str = "invalid RFC 3339 timestamp";

fn parse_offset(zone: &str) -> Result<Offset, &'static str> {
    if zone.eq_ignore_ascii_case("Z") {
        return Ok(Offset::UTC);
    }
    // Accept the historical Unicode minus, but not sub-minute offsets,
    // abbreviated offsets or the extended offset range of ISO 8601.
    let mut chars = zone.chars();
    let sign = match chars.next() {
        Some('+') => b'+',
        Some('-' | '\u{2212}') => b'-',
        _ => return Err(INVALID),
    };
    let &[h1, h2, b':', m1, m2] = chars.as_str().as_bytes() else {
        return Err(INVALID);
    };
    strtime::parse("%:z", [sign, h1, h2, b':', m1, m2])
        .ok()
        .and_then(|tm| tm.offset())
        .filter(|offset| offset.seconds().unsigned_abs() < 86_400)
        .ok_or(INVALID)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Rfc3339Error {
    Malformed,
    /// The historical reader accepted this instant, but Jiff cannot represent it.
    Unsupported,
}

struct Fields {
    local: DateTime,
    offset: Offset,
    // Jiff parses :60 as :59. Preserve the original component until the
    // destination decides whether it can represent a leap second.
    leap_second: bool,
}

impl Fields {
    fn timestamp(&self) -> Result<Timestamp, Rfc3339Error> {
        if self.leap_second {
            return Err(Rfc3339Error::Unsupported);
        }
        self.offset
            .to_timestamp(self.local)
            .map_err(|_| Rfc3339Error::Unsupported)
    }
}

fn parse_fields(s: &str) -> Result<Fields, Rfc3339Error> {
    use Rfc3339Error::Malformed;

    // Restrict Jiff's broader Temporal grammar to the stored syntax.
    let (whole, tail) = s.split_at_checked(19).ok_or(Malformed)?;
    let b = whole.as_bytes();
    let leap_second = &b[17..] == b"60";
    if b[4] != b'-'
        || b[7] != b'-'
        || !matches!(b[10], b'T' | b't' | b' ')
        || b[13] != b':'
        || b[16] != b':'
        || (b[17] > b'5' && !leap_second)
    {
        return Err(Malformed);
    }

    // Validate the entire fractional run and the following offset, but give
    // Jiff only the first nine digits. Never copy an unbounded audit field.
    let zone = match tail.strip_prefix('.') {
        Some(digits) => digits.trim_start_matches(|c: char| c.is_ascii_digit()),
        None => tail,
    };
    let offset = parse_offset(zone).map_err(|_| Malformed)?;
    let end = (s.len() - zone.len()).min(19 + 1 + 9);
    let local = s[..end].parse().map_err(|_| Malformed)?;
    Ok(Fields {
        local,
        offset,
        leap_second,
    })
}

/// Distinguish unsupported legacy evidence from syntax errors without
/// broadening the accepted RFC 3339 grammar.
pub(crate) fn parse_rfc3339_detailed(s: &str) -> Result<Timestamp, Rfc3339Error> {
    parse_fields(s)?.timestamp()
}

/// Parse an offset-required timestamp. Unrepresentable instants, including
/// leap seconds, are refused rather than mapped to a different instant.
pub fn parse_rfc3339(s: &str) -> Result<Timestamp, &'static str> {
    parse_rfc3339_detailed(s).map_err(|_| INVALID)
}

/// Canonicalize an existing timestamp without changing its local offset.
pub fn normalize_rfc3339(s: &str) -> Result<String, &'static str> {
    let fields = parse_fields(s).map_err(|_| INVALID)?;
    let ts = fields.timestamp().map_err(|_| INVALID)?;
    let offset = fields.offset;
    Ok(render(ts, Some(offset), precision(ts.subsec_nanosecond())))
}

/// Serde adapters for stored, typed UTC timestamps.
pub mod wire {
    use super::{
        parse_fields, parse_offset, rfc3339_z, DateTime, Fields, Offset, Timestamp, INVALID,
    };
    use serde::{de, Deserializer, Serializer};

    pub fn serialize<S: Serializer>(ts: &Timestamp, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&rfc3339_z(*ts))
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(de: D) -> Result<Timestamp, D::Error> {
        de.deserialize_str(Reader)?
            .ok_or_else(|| de::Error::custom(INVALID))
    }

    fn digits(s: &str) -> (&str, &str) {
        let rest = s.trim_start_matches(|c: char| c.is_ascii_digit());
        s.split_at(s.len() - rest.len())
    }

    fn component(s: &str) -> Result<(i8, &str), &'static str> {
        let (field, rest) = digits(s.trim_start());
        if field.len() > 2 {
            return Err(INVALID);
        }
        Ok((field.parse().map_err(|_| INVALID)?, rest))
    }

    fn stored_offset(zone: &str) -> Result<Offset, &'static str> {
        if zone.eq_ignore_ascii_case("UTC") {
            return Ok(Offset::UTC);
        }
        // Expand only ±HHMM, then apply the same minute and day bounds as
        // ±HH:MM. Never pass an abbreviation or an extended offset to Jiff.
        let body = zone.strip_prefix(['+', '-', '\u{2212}']);
        if let Some(&[h1, h2, m1, m2]) = body.map(str::as_bytes) {
            let sign = if zone.starts_with('+') { b'+' } else { b'-' };
            let extended = [sign, h1, h2, b':', m1, m2];
            return parse_offset(std::str::from_utf8(&extended).map_err(|_| INVALID)?);
        }
        parse_offset(zone)
    }

    pub(super) fn stored_fields(value: &str) -> Result<Fields, &'static str> {
        if let Ok(fields) = parse_fields(value) {
            return Ok(fields);
        }
        // Only historical typed fields used the relaxed grammar. Bound this
        // extra pass (including padding) without restricting strict RFC 3339.
        if value.len() > 128 {
            return Err(INVALID);
        }
        let s = value.trim();
        let (year, rest) = digits(s.strip_prefix(['+', '-']).unwrap_or(s));
        if year.len() > 4 && !s.starts_with(['+', '-']) {
            return Err(INVALID);
        }
        let year = s[..s.len() - rest.len()].parse().map_err(|_| INVALID)?;
        let (month, rest) = component(rest.trim_start().strip_prefix('-').ok_or(INVALID)?)?;
        let (day, rest) = component(rest.trim_start().strip_prefix('-').ok_or(INVALID)?)?;
        let (hour, rest) = component(rest.strip_prefix(['T', 't', ' ']).ok_or(INVALID)?)?;
        let (minute, rest) = component(rest.trim_start().strip_prefix(':').ok_or(INVALID)?)?;
        let (second, rest) = component(rest.trim_start().strip_prefix(':').ok_or(INVALID)?)?;
        let (nanos, zone) = if let Some(tail) = rest.strip_prefix('.') {
            let (fraction, zone) = digits(tail);
            let len = fraction.len().min(9);
            let n = fraction[..len].parse::<i32>().map_err(|_| INVALID)?;
            (n * 10_i32.pow(9 - len as u32), zone)
        } else {
            (0, rest)
        };

        let leap_second = second == 60;
        let local = DateTime::new(
            year,
            month,
            day,
            hour,
            minute,
            if leap_second { 59 } else { second },
            nanos,
        )
        .map_err(|_| INVALID)?;
        Ok(Fields {
            local,
            offset: stored_offset(zone.trim_start())?,
            leap_second,
        })
    }

    // Borrow input from the deserializer when possible, including for optional
    // fields. A missing offset or invalid string must never become `None`.
    struct Reader;

    impl<'de> de::Visitor<'de> for Reader {
        type Value = Option<Timestamp>;

        fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.write_str("a timestamp with seconds and an explicit UTC offset")
        }

        fn visit_str<E: de::Error>(self, value: &str) -> Result<Self::Value, E> {
            stored_fields(value)
                .and_then(|fields| fields.timestamp().map_err(|_| INVALID))
                .map(Some)
                .map_err(E::custom)
        }

        fn visit_none<E: de::Error>(self) -> Result<Self::Value, E> {
            Ok(None)
        }

        fn visit_unit<E: de::Error>(self) -> Result<Self::Value, E> {
            Ok(None)
        }

        fn visit_some<D: Deserializer<'de>>(self, de: D) -> Result<Self::Value, D::Error> {
            deserialize(de).map(Some)
        }
    }

    /// Use `#[serde(default, with = "crate::utc::wire::option")]` for fields
    /// that may be absent as well as explicitly null.
    pub mod option {
        use super::{rfc3339_z, Deserializer, Reader, Serializer, Timestamp};
        use serde::Serialize;

        pub fn serialize<S: Serializer>(
            ts: &Option<Timestamp>,
            serializer: S,
        ) -> Result<S::Ok, S::Error> {
            ts.map(rfc3339_z).serialize(serializer)
        }

        pub fn deserialize<'de, D: Deserializer<'de>>(
            de: D,
        ) -> Result<Option<Timestamp>, D::Error> {
            de.deserialize_option(Reader)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::trust_grants::{expiry, Expiry};
    use serde::{Deserialize, Serialize};
    use serde_json::json;

    #[test]
    fn epoch_units_and_fixed_widths_floor_negative_instants() {
        for (ns, sec, ms) in [
            (-1_000_000_001, -2, -1_001),
            (-1_000_000, -1, -1),
            (-1, -1, -1),
            (0, 0, 0),
            (1_999_999, 0, 1),
        ] {
            let ts = Timestamp::from_nanosecond(ns).unwrap();
            assert_eq!((unix_seconds(ts), unix_millis(ts)), (sec, ms));
        }
        let ts = Timestamp::from_nanosecond(-1).unwrap();
        assert_eq!(seconds(ts), "1969-12-31T23:59:59Z");
        assert_eq!(millis(ts), "1969-12-31T23:59:59.999Z");
        assert_eq!(nanos(ts), "1969-12-31T23:59:59.999999999Z");
        assert_eq!(
            nanos(Timestamp::UNIX_EPOCH),
            "1970-01-01T00:00:00.000000000Z"
        );
    }

    #[test]
    fn offsets_preserve_local_time_but_compare_by_instant() {
        for text in [
            "1970-01-01t00:00:00z",
            "1970-01-01 23:59:00+23:59",
            "1969-12-31T18:30:00\u{2212}05:30",
        ] {
            assert_eq!(parse_rfc3339(text), Ok(Timestamp::UNIX_EPOCH));
        }
        let local = "2024-03-01 00:15:00.1234567899999+05:30";
        let ts = parse_rfc3339(local).unwrap();
        assert_eq!(rfc3339(ts), "2024-02-29T18:45:00.123456789+00:00");
        assert_eq!(
            normalize_rfc3339(local).unwrap(),
            "2024-03-01T00:15:00.123456789+05:30"
        );
        assert_eq!(date(ts), parse_date("2024-2-29").unwrap());
        assert_eq!(date(ts), parse_date("+002024-\u{a0}2-29").unwrap());
        assert_eq!(expiry(Some(local), ts), Expiry::Expired);
        let later = "2024-02-29T18:45:00.123456790Z";
        assert_eq!(
            expiry(Some(later), ts),
            Expiry::Active(parse_rfc3339(later).unwrap().into())
        );
    }

    #[test]
    fn readers_reject_invalid_or_more_permissive_temporal_forms() {
        for text in [
            "2024-01-01",
            "2024-01-01T00:00:00",
            "2024-01-01T00:00Z",
            "20240101T000000Z",
            "2023-02-29T00:00:00Z",
            "2024-01-01T24:00:00Z",
            "2016-12-31T23:59:60Z",
            "2024-01-01T00:00:00.Z",
            "2024-01-01T00:00:00,1Z",
            "2024-01-01T00:00:00.1234567890xZ",
            "2024-01-01T00:00:00+01",
            "2024-01-01T00:00:00+0100",
            "2024-01-01T00:00:00+24:00",
            "2024-01-01T00:00:00+00:60",
            "2024-01-01T00:00:00-04:00:30",
            "2024-01-01T00:00:00Z[UTC]",
            "2024-01-01T00:00:00Z\n",
            "2024-01-01T00:00:0éZ",
            "9999-12-31T23:59:59Z",
        ] {
            assert!(parse_rfc3339(text).is_err(), "{text:?}");
        }
        for text in [
            "2023-02-29",
            "2024-02-29T01:00:00",
            "2024-02-29 ",
            "+ 2024-02-29",
            "002024-02-29",
            "2024-+2-29",
        ] {
            assert!(parse_date(text).is_err(), "{text:?}");
        }
    }

    #[derive(Serialize, Deserialize)]
    struct Record {
        #[serde(with = "wire")]
        at: Timestamp,
        #[serde(default, with = "wire::option")]
        until: Option<Timestamp>,
    }

    #[test]
    fn stored_fields_replay_legacy_spellings_without_relaxing_external_input() {
        // Pre-migration Serde output and offset-preserving RFC 3339 output.
        let utc = "2020-02-29T23:58:00Z";
        let explicit = Some("2020-02-29T23:58:00+00:00");
        for (input, typed, strict) in [
            (utc, utc, explicit),
            ("2020-02-29T23:58:00+0000", utc, None),
            ("2020-02-29 23:58:00 UTC", utc, None),
            ("2020-02-29T23:58:00UTC", utc, None),
            ("2020-2-9T3:4:5Z", "2020-02-09T03:04:05Z", None),
            (" 2020-02-29 23:58:00Z  ", utc, None),
            ("2020-02-29T23:58:00+0100", "2020-02-29T22:58:00Z", None),
            (
                "2020-02-29 23:58:00.1000-02:30",
                "2020-03-01T02:28:00.100Z",
                Some("2020-02-29T23:58:00.100-02:30"),
            ),
            (
                "2020-02-29T23:58:00.10000000001111+00:00",
                "2020-02-29T23:58:00.100Z",
                Some("2020-02-29T23:58:00.100+00:00"),
            ),
            (
                "2020-02-29T23:58:00.0+23:59",
                "2020-02-28T23:59:00Z",
                Some("2020-02-29T23:58:00+23:59"),
            ),
            ("-0001-02-03T00:00:00Z", "-0001-02-03T00:00:00Z", None),
            ("2020-02-29 23:58:00-0000", utc, None),
            ("2020-02-29 23:58:00z", utc, explicit),
            ("+2020-2-29t23:58:0 utc", utc, None),
            (
                "2020-3-1 0:4:5.12345678999+0530",
                "2020-02-29T18:34:05.123456789Z",
                None,
            ),
        ] {
            let record = Record::deserialize(json!({"at": input, "until": input})).unwrap();
            assert_eq!(
                serde_json::to_value(&record).unwrap(),
                json!({"at": typed, "until": typed}),
                "{input:?}"
            );
            let parsed = parse_rfc3339(input).ok();
            assert_eq!(parsed, strict.map(|_| record.at), "{input:?}");
            let normalized = normalize_rfc3339(input);
            assert_eq!(normalized.as_deref().ok(), strict, "{input:?}");
        }
    }

    #[test]
    fn invalid_stored_fields_never_become_missing_or_different_instants() {
        let oversized = format!("{:>129}", "2020-2-9T3:4:5Z");
        for input in [
            "2020-02-29T23:58:00",
            "2020-02-29T23:58:00+01",
            "2020-02-29T23:58:00+00:00[UTC]",
            "2020-02-30T12:00:00Z",
            "2020-02-29T23:58:00+24:00",
            "2020-02-29T23:58:00+00:01:00",
            // Both were once representable, but not as Jiff timestamps.
            "2016-12-31T23:59:60Z",
            "9999-12-31T23:59:59Z",
            "2016-12-31 23:59:60.5 UTC",
            "2020-2-9 3:4:5+2400",
            "2020-2-9 3:4:5-0060",
            "2020-2-9 3:4:5+010000",
            "2020-2-9 3:4:5[UTC]",
            "2020-2-9 3:4:5 PST",
            "2020-2-9 3:4:5. UTC",
            "2020-2-9 3:4:5.123456789xZ",
            "2020-2-9 3:4 UTC",
            "2020-2-9 24:0:0 UTC",
            "2020-2-9 3:60:0 UTC",
            "2020-2-9 3:4:005 UTC",
            "20200209T030405Z",
            "UTC",
            &oversized,
        ] {
            assert!(parse_rfc3339(input).is_err(), "{input:?}");
            assert!(normalize_rfc3339(input).is_err(), "{input:?}");
            let required = json!({"at": input});
            assert!(Record::deserialize(required).is_err(), "{input:?}");
            let optional = json!({"at": "2020-02-29T23:58:00Z", "until": input});
            assert!(Record::deserialize(optional).is_err(), "{input:?}");
        }
    }

    #[test]
    fn typed_fields_keep_grouped_z_fractions_and_null_semantics() {
        for (ns, suffix) in [
            (0, ""),
            (100_000_000, ".100"),
            (100_100_000, ".100100"),
            (100_100_100, ".100100100"),
        ] {
            let ts = Timestamp::from_nanosecond(ns).unwrap();
            let base = format!("1970-01-01T00:00:00{suffix}");
            let z = format!("{base}Z");
            assert_eq!(rfc3339(ts), format!("{base}+00:00"));
            assert_eq!(normalize_rfc3339(&z).unwrap(), format!("{base}+00:00"));
            let value = json!({"at": z, "until": z});
            let record = Record::deserialize(&value).unwrap();
            assert_eq!((record.at, record.until), (ts, Some(ts)));
            assert_eq!(serde_json::to_value(record).unwrap(), value);
        }
        let record: Record = serde_json::from_str(r#"{"at":"0000-01-01T00:00:00+00:30"}"#).unwrap();
        let stored = serde_json::to_value(&record).unwrap();
        assert_eq!(stored, json!({"at":"-0001-12-31T23:30:00Z", "until":null}));
        let restored: Record = serde_json::from_value(stored).unwrap();
        assert_eq!((restored.at, restored.until), (record.at, None));
        assert!(serde_json::from_str::<Record>(
            r#"{"at":"2024-01-01T00:00:00Z","until":"2025-01-01"}"#
        )
        .is_err());
    }
}
