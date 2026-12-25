use super::{parse_fields, precision, wire, Fields, INVALID};
use jiff::civil::{Date, DateTime};
use jiff::{tz::Offset, SignedDuration, Timestamp};
use serde::{de, Deserialize, Deserializer, Serialize, Serializer};
use std::fmt;
use std::str::FromStr;

/// UTC grant record time. Unlike a system clock, a stored grant can name
/// second 60 or the end of the last civil year. Compare the second before
/// the fraction so that :59.999999999 < :60 < the following minute.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct GrantDeadline {
    date: Date,
    hour: i8,
    minute: i8,
    second: i8,
    nanos: i32,
}

impl GrantDeadline {
    fn at_utc(utc: DateTime, leap_second: bool) -> Self {
        Self {
            date: utc.date(),
            hour: utc.hour(),
            minute: utc.minute(),
            second: if leap_second { 60 } else { utc.second() },
            nanos: utc.subsec_nanosecond(),
        }
    }

    fn from_fields(fields: Fields) -> Result<Self, &'static str> {
        // Both grammars require a whole-minute offset. Shift the civil
        // minute without carrying a leap second into the next minute.
        let offset = SignedDuration::from_secs(i64::from(fields.offset.seconds()));
        let utc = fields.local.checked_sub(offset).map_err(|_| INVALID)?;
        Ok(Self::at_utc(utc, fields.leap_second))
    }

    /// End of a retention interval of `days` × 86,400 elapsed seconds.
    /// As in the original reader, the only inserted second counted is the
    /// starting one, if present. Its fraction survives: 23:59:60.125 plus
    /// one elapsed day ends at 23:59:59.125 on the next date.
    pub fn checked_add_elapsed_days(self, days: u32) -> Option<Self> {
        // A duration is bounded as a distance from 1970. A day span
        // permits longer valid intervals starting before the epoch.
        let span = jiff::Span::new().try_days(i64::from(days)).ok()?;
        let date = self.date.checked_add(span).ok()?;
        let second = if days > 0 && self.second == 60 {
            59
        } else {
            self.second
        };
        Some(Self {
            date,
            second,
            ..self
        })
    }

    /// Explicit UTC offset used in policy snapshots and replay commitments.
    pub fn to_rfc3339(self) -> String {
        Render(self, "+00:00").to_string()
    }
}

impl From<Timestamp> for GrantDeadline {
    fn from(ts: Timestamp) -> Self {
        Self::at_utc(Offset::UTC.to_datetime(ts), false)
    }
}

impl FromStr for GrantDeadline {
    type Err = &'static str;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::from_fields(parse_fields(s).map_err(|_| INVALID)?)
    }
}

struct Render(GrantDeadline, &'static str);

impl fmt::Display for Render {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let at = self.0;
        let year = at.date.year();
        if year < 0 {
            f.write_str("-")?;
        }
        write!(
            f,
            "{:04}-{:02}-{:02}T{:02}:{:02}:{:02}",
            year.unsigned_abs(),
            at.date.month(),
            at.date.day(),
            at.hour,
            at.minute,
            at.second
        )?;
        let digits = precision(at.nanos);
        if digits != 0 {
            let fraction = at.nanos / 10_i32.pow(9 - u32::from(digits));
            write!(f, ".{fraction:0width$}", width = usize::from(digits))?;
        }
        f.write_str(self.1)
    }
}

impl Serialize for GrantDeadline {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.collect_str(&Render(*self, "Z"))
    }
}

impl<'de> Deserialize<'de> for GrantDeadline {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct Reader;
        impl de::Visitor<'_> for Reader {
            type Value = GrantDeadline;

            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("a grant deadline with seconds and an explicit offset")
            }

            fn visit_str<E: de::Error>(self, value: &str) -> Result<Self::Value, E> {
                wire::stored_fields(value)
                    .and_then(GrantDeadline::from_fields)
                    .map_err(E::custom)
            }
        }
        deserializer.deserialize_str(Reader)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::trust_grants::{expiry, Expiry};
    use serde_json::json;

    #[test]
    fn deadline_order_preserves_leap_fractions_and_terminal_year() {
        for (before, text, same, after) in [
            (
                "2016-12-31T23:59:59.999999999Z",
                "2016-12-31T23:59:60Z",
                "2017-01-01T05:29:60+05:30",
                "2016-12-31T23:59:60.000000001Z",
            ),
            (
                "2016-12-31T23:59:60.999999998Z",
                "2016-12-31T23:59:60.999999999Z",
                "2016-12-31T18:59:60.9999999999−05:00",
                "2017-01-01T00:00:00Z",
            ),
            (
                "9999-12-31T23:59:58.999999999Z",
                "9999-12-31T23:59:59Z",
                "9999-12-31T00:00:59-23:59",
                "9999-12-31T23:59:59.000000001Z",
            ),
        ] {
            let parse = |v: &str| v.parse::<GrantDeadline>().unwrap();
            let at = parse(text);
            assert_eq!(at, parse(same));
            assert_eq!(expiry(Some(same), parse(before)), Expiry::Active(at));
            assert_eq!(expiry(Some(same), at), Expiry::Expired);
            assert_eq!(expiry(Some(same), parse(after)), Expiry::Expired);
            assert_eq!(serde_json::to_value(at).unwrap(), text);
            assert_eq!(at.to_rfc3339(), text.replace('Z', "+00:00"));
        }
    }

    #[test]
    fn elapsed_days_cover_the_whole_civil_range_without_rounding() {
        let parse = |text: &str| text.parse::<GrantDeadline>().unwrap();
        let leap = parse("2016-12-31T23:59:60.125Z");
        assert_eq!(leap.checked_add_elapsed_days(0), Some(leap));
        assert_eq!(
            leap.checked_add_elapsed_days(1),
            Some(parse("2017-01-01T23:59:59.125Z"))
        );
        assert_eq!(
            parse("2024-02-29T23:59:00.000000001Z").checked_add_elapsed_days(30),
            Some(parse("2024-03-30T23:59:00.000000001Z"))
        );
        let before_epoch = parse("1969-12-31T00:00:00Z");
        assert_eq!(
            before_epoch.checked_add_elapsed_days(2_932_897),
            Some(parse("9999-12-31T00:00:00Z"))
        );
        assert_eq!(before_epoch.checked_add_elapsed_days(2_932_898), None);
        assert_eq!(before_epoch.checked_add_elapsed_days(u32::MAX), None);
    }

    #[test]
    fn typed_legacy_spelling_does_not_broaden_grant_input() {
        for (legacy, expected) in [
            ("2017-1-1 1:59:60.12+0200", "2016-12-31T23:59:60.120Z"),
            (
                "9999-12-31 23:59:59.000123 UTC",
                "9999-12-31T23:59:59.000123Z",
            ),
            ("0000-1-1 0:0:0+0030", "-0001-12-31T23:30:00Z"),
        ] {
            assert!(legacy.parse::<GrantDeadline>().is_err());
            let at: GrantDeadline = serde_json::from_value(json!(legacy)).unwrap();
            assert_eq!(serde_json::to_value(at).unwrap(), expected);
            assert_eq!(
                serde_json::from_value::<GrantDeadline>(json!(expected)).unwrap(),
                at
            );
        }
        for bad in [
            "2016-12-31T23:59:61Z",
            "2016-12-31T23:59:60.Z",
            "2016-12-31T23:59:60+24:00",
            "2016-02-30T23:59:60Z",
            "2016-12-31T23:59:60",
            "9999-12-31T23:59:59-00:01",
        ] {
            assert_eq!(expiry(Some(bad), Timestamp::UNIX_EPOCH), Expiry::Invalid);
            assert!(serde_json::from_value::<Option<GrantDeadline>>(json!(bad)).is_err());
        }
    }
}
