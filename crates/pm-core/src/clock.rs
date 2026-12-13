//! Wall-clock time in the forms the vault and Duo exchange.
//!
//! Stored timestamps keep the exact RFC 3339 shape earlier releases wrote
//! (`+00:00`, with 0, 3, 6, or 9 fraction digits): they are compared and
//! ordered as text, and older clients read them.
use jiff::{SignedDuration, Timestamp, tz::TimeZone};

pub fn now() -> Timestamp {
    Timestamp::now()
}

/// Whole seconds since the Unix epoch, clamped at zero.
pub fn unix_seconds() -> u64 {
    u64::try_from(now().as_second()).unwrap_or(0)
}

/// The canonical stored form of `at`.
pub(crate) fn rfc3339(at: Timestamp) -> String {
    use std::fmt::Write;
    let civil = TimeZone::UTC.to_datetime(at);
    let year = civil.year();
    // One final allocation, without a strftime parser or temporary fraction.
    let mut text = String::with_capacity(35 + usize::from(year < 0));
    // Every field is a fixed number of ASCII digits.
    fn digits(text: &mut String, value: u32, width: u32) {
        for place in (0..width).rev() {
            text.push(char::from(b'0' + (value / 10u32.pow(place) % 10) as u8));
        }
    }
    if let Ok(year) = u32::try_from(year) {
        digits(&mut text, year, 4);
        for (separator, value) in [
            ('-', civil.month()),
            ('-', civil.day()),
            ('T', civil.hour()),
            (':', civil.minute()),
            (':', civil.second()),
        ] {
            text.push(separator);
            digits(&mut text, value as u32, 2);
        }
    } else {
        // Numeric padding includes the sign, matching strftime's %Y exactly.
        write!(
            text,
            "{:04}-{:02}-{:02}T{:02}:{:02}:{:02}",
            year,
            civil.month(),
            civil.day(),
            civil.hour(),
            civil.minute(),
            civil.second()
        )
        .expect("writing a timestamp to String");
    }
    let nanos = civil.subsec_nanosecond() as u32;
    if nanos != 0 {
        text.push('.');
        if nanos.is_multiple_of(1_000_000) {
            digits(&mut text, nanos / 1_000_000, 3);
        } else if nanos.is_multiple_of(1_000) {
            digits(&mut text, nanos / 1_000, 6);
        } else {
            digits(&mut text, nanos, 9);
        }
    }
    text.push_str("+00:00");
    text
}

/// Reads RFC 3339, or the `YYYY-MM-DD HH:MM:SS[.f] +HH:MM` form some imports use.
pub fn parse(value: &str) -> Option<Timestamp> {
    value.parse::<Timestamp>().ok().or_else(|| {
        jiff::fmt::strtime::parse("%Y-%m-%d %H:%M:%S%.f %:z", value)
            .ok()?
            .to_timestamp()
            .ok()
    })
}

/// `days` as a duration, or `None` when it cannot be represented.
pub(crate) fn days(days: u64) -> Option<SignedDuration> {
    i64::try_from(days)
        .ok()?
        .checked_mul(86_400)
        .map(SignedDuration::from_secs)
}

/// The `Date` header form Duo signs, such as `Wed, 18 Nov 2026 19:42:33 +0000`.
pub(crate) fn rfc2822(at: Timestamp) -> String {
    jiff::fmt::rfc2822::to_string(&at.to_zoned(TimeZone::UTC))
        .expect("UTC timestamps are always representable in RFC 2822")
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Captured from the `chrono` calls earlier releases used
    /// (`to_rfc3339`, `to_rfc2822`, and its two parsers).
    #[test]
    fn stored_and_signed_forms_match_earlier_releases() {
        for (seconds, nanos, stored, signed) in [
            (
                0,
                0,
                "1970-01-01T00:00:00+00:00",
                "Thu, 1 Jan 1970 00:00:00 +0000",
            ),
            (
                1_779_000_000,
                120_000_000,
                "2026-05-17T06:40:00.120+00:00",
                "Sun, 17 May 2026 06:40:00 +0000",
            ),
            (
                1_779_000_000,
                123_456_000,
                "2026-05-17T06:40:00.123456+00:00",
                "Sun, 17 May 2026 06:40:00 +0000",
            ),
            (
                4_102_444_799,
                123_456_789,
                "2099-12-31T23:59:59.123456789+00:00",
                "Thu, 31 Dec 2099 23:59:59 +0000",
            ),
            (
                1_700_000_000,
                1,
                "2023-11-14T22:13:20.000000001+00:00",
                "Tue, 14 Nov 2023 22:13:20 +0000",
            ),
        ] {
            let at = Timestamp::new(seconds, nanos).unwrap();
            assert_eq!(rfc3339(at), stored);
            assert_eq!(rfc2822(at), signed);
            assert_eq!(parse(stored), Some(at), "stored values round-trip");
        }
    }

    #[test]
    fn parsing_accepts_what_earlier_releases_accepted() {
        for (value, stored) in [
            ("2020-01-01T00:00:00Z", "2020-01-01T00:00:00+00:00"),
            ("2020-01-01T01:00:00+01:00", "2020-01-01T00:00:00+00:00"),
            ("2020-01-01t00:00:00z", "2020-01-01T00:00:00+00:00"),
            (
                "2026-11-18T19:42:33.964119200+00:00",
                "2026-11-18T19:42:33.964119200+00:00",
            ),
            (
                "2026-11-18T19:42:33.9+05:30",
                "2026-11-18T14:12:33.900+00:00",
            ),
            ("2020-01-01 00:00:00 +00:00", "2020-01-01T00:00:00+00:00"),
            (
                "2020-01-01 00:00:00.25 -07:00",
                "2020-01-01T07:00:00.250+00:00",
            ),
        ] {
            assert_eq!(
                parse(value).map(rfc3339).as_deref(),
                Some(stored),
                "{value}"
            );
        }
        for invalid in ["", "yesterday", "2020-13-01T00:00:00Z", "2020-01-01"] {
            assert!(parse(invalid).is_none(), "{invalid}");
        }
        assert_eq!(days(2), Some(SignedDuration::from_hours(48)));
        assert_eq!(days(u64::MAX), None);
    }
}

#[cfg(test)]
mod formatter_differential_tests {
    use super::*;

    #[test]
    fn direct_formatter_matches_strftime_across_years_and_fraction_precisions() {
        // jiff's whole range: year -9999 through 9999, including the year
        // 0/1 boundary, negative years (where %Y pads after the sign), and
        // four-digit edges.
        for seconds in [
            -377_705_023_201,
            -377_705_023_200,
            -63_000_000_000,
            -62_198_755_200,
            -62_167_219_201,
            -62_167_219_200,
            -62_135_596_800,
            -30_610_224_000,
            -1,
            0,
            1,
            1_700_000_000,
            253_402_207_199,
        ] {
            for nanos in [
                0,
                1,
                1000,
                1_000_000,
                120_000_000,
                123_456_000,
                123_456_789,
                999_999_999,
            ] {
                let at = Timestamp::new(seconds, nanos).unwrap();
                let civil = TimeZone::UTC.to_datetime(at);
                let nanos = civil.subsec_nanosecond();
                let fraction = if nanos == 0 {
                    String::new()
                } else if nanos % 1_000_000 == 0 {
                    format!(".{:03}", nanos / 1_000_000)
                } else if nanos % 1_000 == 0 {
                    format!(".{:06}", nanos / 1_000)
                } else {
                    format!(".{nanos:09}")
                };
                let expected = format!("{}{fraction}+00:00", civil.strftime("%Y-%m-%dT%H:%M:%S"));
                assert_eq!(
                    rfc3339(at),
                    expected,
                    "{seconds} seconds, {nanos} nanoseconds"
                );
            }
        }
    }
}
