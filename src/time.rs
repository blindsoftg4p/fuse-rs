//! UTC time helpers.
//!
//! The server only ever needs UTC instants: an upload session's `createdAt`
//! stamp and the `YYYY-MM-DD HH:MM:SS` expiry strings SQLite stores. That is a
//! handful of call sites, so `chrono` (whose `clock` feature is flagged
//! unmaintained on the RustSec database) is not worth carrying for the full
//! date/time surface. The date conversions are Howard Hinnant's civil-date
//! algorithms.

use std::time::{SystemTime, UNIX_EPOCH};

const SECONDS_PER_DAY: i64 = 86_400;
const MILLIS_PER_SECOND: i64 = 1_000;
const MILLIS_PER_DAY: i64 = SECONDS_PER_DAY * MILLIS_PER_SECOND;

/// Seconds since the Unix epoch.
pub fn now_unix() -> i64 {
    millis_to_seconds(system_time_to_millis(SystemTime::now()))
}

/// The `Date#toISOString` format (`2026-01-02T03:04:05.006Z`), which is what
/// the Node server wrote for an upload session's `createdAt`.
pub fn now_rfc3339_millis() -> String {
    format_rfc3339_millis(system_time_to_millis(SystemTime::now()))
}

fn millis_to_seconds(millis: i64) -> i64 {
    millis.div_euclid(MILLIS_PER_SECOND)
}

fn system_time_to_millis(time: SystemTime) -> i64 {
    match time.duration_since(UNIX_EPOCH) {
        Ok(elapsed) => i64::try_from(elapsed.as_millis()).unwrap_or(i64::MAX),
        Err(before) => -i64::try_from(before.duration().as_millis()).unwrap_or(i64::MAX),
    }
}

fn format_rfc3339_millis(millis: i64) -> String {
    let days = millis.div_euclid(MILLIS_PER_DAY);
    let of_day = millis.rem_euclid(MILLIS_PER_DAY);
    let (year, month, day) = civil_from_days(days);
    let seconds = of_day / MILLIS_PER_SECOND;
    let milliseconds = of_day % MILLIS_PER_SECOND;

    format!(
        "{year:04}-{month:02}-{day:02}T{:02}:{:02}:{:02}.{milliseconds:03}Z",
        seconds / 3_600,
        (seconds / 60) % 60,
        seconds % 60,
    )
}

/// Parses SQLite's UTC `YYYY-MM-DD HH:MM:SS` format into Unix seconds.
///
/// The parse is exact: the separators, digit count, field ranges and the
/// calendar itself must all agree, so `2026-02-29 00:00:00` is rejected rather
/// than rolled forward into March. Anything SQLite itself cannot parse is
/// rejected here too, which keeps the two expiry checks in agreement.
pub fn parse_sqlite_datetime(value: &str) -> Option<i64> {
    let bytes = value.as_bytes();
    if bytes.len() != 19
        || bytes[4] != b'-'
        || bytes[7] != b'-'
        || bytes[10] != b' '
        || bytes[13] != b':'
        || bytes[16] != b':'
    {
        return None;
    }

    let year = number(bytes, 0, 4)?;
    let month = number(bytes, 5, 7)?;
    let day = number(bytes, 8, 10)?;
    let hour = number(bytes, 11, 13)?;
    let minute = number(bytes, 14, 16)?;
    let second = number(bytes, 17, 19)?;

    if !(1..=12).contains(&month) || !(1..=31).contains(&day) {
        return None;
    }
    if hour > 23 || minute > 59 || second > 59 {
        return None;
    }

    let days = days_from_civil(year, month, day);
    if civil_from_days(days) != (year, month, day) {
        return None;
    }

    Some(days * SECONDS_PER_DAY + hour * 3_600 + minute * 60 + second)
}

fn number(bytes: &[u8], start: usize, end: usize) -> Option<i64> {
    let mut value = 0i64;
    for byte in bytes.get(start..end)? {
        if !byte.is_ascii_digit() {
            return None;
        }
        value = value.checked_mul(10)?.checked_add(i64::from(*byte - b'0'))?;
    }
    Some(value)
}

/// Days since 1970-01-01 for a proleptic Gregorian date.
fn days_from_civil(year: i64, month: i64, day: i64) -> i64 {
    let year = if month <= 2 { year - 1 } else { year };
    let era = if year >= 0 { year } else { year - 399 } / 400;
    let year_of_era = year - era * 400;
    let day_of_year = (153 * (month + if month > 2 { -3 } else { 9 }) + 2) / 5 + day - 1;
    let day_of_era = year_of_era * 365 + year_of_era / 4 - year_of_era / 100 + day_of_year;

    era * 146_097 + day_of_era - 719_468
}

/// Inverse of [`days_from_civil`].
fn civil_from_days(days: i64) -> (i64, i64, i64) {
    let days = days + 719_468;
    let era = if days >= 0 { days } else { days - 146_096 } / 146_097;
    let day_of_era = days - era * 146_097;
    let year_of_era =
        (day_of_era - day_of_era / 1_460 + day_of_era / 36_524 - day_of_era / 146_096) / 365;
    let year = year_of_era + era * 400;
    let day_of_year = day_of_era - (365 * year_of_era + year_of_era / 4 - year_of_era / 100);
    let month_prime = (5 * day_of_year + 2) / 153;
    let day = day_of_year - (153 * month_prime + 2) / 5 + 1;
    let month = month_prime + if month_prime < 10 { 3 } else { -9 };

    (year + i64::from(month <= 2), month, day)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_sqlite_datetimes_exactly() {
        assert_eq!(parse_sqlite_datetime("1970-01-01 00:00:00"), Some(0));
        assert_eq!(
            parse_sqlite_datetime("2020-01-01 00:00:00"),
            Some(1_577_836_800)
        );
        assert_eq!(
            parse_sqlite_datetime("2024-02-29 23:59:59"),
            Some(1_709_251_199)
        );

        assert_eq!(parse_sqlite_datetime("not a date"), None);
        assert_eq!(parse_sqlite_datetime(""), None);
        assert_eq!(parse_sqlite_datetime("2020-01-01T00:00:00"), None);
        assert_eq!(parse_sqlite_datetime("2020-01-01T00:00:00Z"), None);
        assert_eq!(parse_sqlite_datetime("2020-1-01 00:00:00"), None);
        assert_eq!(parse_sqlite_datetime(" 2020-01-01 00:00:00"), None);
        assert_eq!(parse_sqlite_datetime("2020-13-01 00:00:00"), None);
        assert_eq!(parse_sqlite_datetime("2023-02-29 00:00:00"), None);
        assert_eq!(parse_sqlite_datetime("2020-01-01 24:00:00"), None);
        assert_eq!(parse_sqlite_datetime("2020-01-01 00:60:00"), None);
    }

    #[test]
    fn formats_rfc3339_millis_like_javascript() {
        assert_eq!(format_rfc3339_millis(0), "1970-01-01T00:00:00.000Z");
        assert_eq!(
            format_rfc3339_millis(1_709_251_199_123),
            "2024-02-29T23:59:59.123Z"
        );
        assert_eq!(format_rfc3339_millis(-1), "1969-12-31T23:59:59.999Z");
    }

    #[test]
    fn round_trips_sqlite_datetimes() {
        for (year, month, day) in [
            (1970, 1, 1),
            (2000, 2, 29),
            (2026, 12, 5),
            (2100, 3, 1),
            (1969, 12, 31),
        ] {
            assert_eq!(civil_from_days(days_from_civil(year, month, day)), (year, month, day));
        }
    }
}
