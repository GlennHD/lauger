//! Moments in milliseconds since 1970, which is how Elasticsearch counts them too. All
//! of it is in UTC, from the year 0 to 9999. Days are `jiff::civil::Date`.

use anyhow::{Context, Result, ensure};
use jiff::civil::{Date, DateTime, Time as Clock};
use jiff::fmt::temporal::Pieces;
use std::time::{Duration, SystemTime};

const DAY: i64 = 24 * 60 * 60 * 1000;
/// 0000-01-01 and the end of 9999-12-31
const FIRST: i64 = -62_167_219_200_000;
const LAST: i64 = 253_402_300_799_999;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct Time(i64);

impl Time {
    pub fn now() -> Self {
        SystemTime::now().into()
    }

    /// None if the year does not have four digits.
    pub fn from_millis(millis: i64) -> Option<Self> {
        (FIRST..=LAST).contains(&millis).then_some(Self(millis))
    }

    /// Read a time such as 2026-07-01T00:00:00Z or 2026-07-01T02:00:00.5+02:00 (RFC 3339).
    /// Anything shorter than a millisecond is cut off.
    pub fn parse(text: &str) -> Result<Self> {
        // jiff also takes shorter forms, and times with the name of a time zone
        let has_seconds = text.as_bytes().get(16) == Some(&b':');
        ensure!(has_seconds && !text.contains('['), "{text:?} is not a time such as 2026-07-01T00:00:00Z");
        let parts = Pieces::parse(text)?;
        let clock = parts.time().context("no time of day")?;
        let offset = parts.to_numeric_offset().context("no time zone")?;
        // jiff reads a leap second as the one before it
        let leap = if text.as_bytes().get(17..19) == Some(b"60") { 1000 } else { 0 };
        let millis = start_of(parts.date()) + since_midnight(clock) + leap - i64::from(offset.seconds()) * 1000;
        Self::from_millis(millis).context("the year must have four digits")
    }

    pub fn millis(self) -> i64 {
        self.0
    }

    pub fn plus(self, millis: i64) -> Self {
        Self(self.0.saturating_add(millis).clamp(FIRST, LAST))
    }

    pub fn plus_days(self, days: i64) -> Self {
        self.plus(days.saturating_mul(DAY))
    }

    pub fn minus_days(self, days: i64) -> Self {
        self.plus_days(-days)
    }

    /// Such a time ago
    pub fn ago(time: Duration) -> Self {
        Self::now().plus(-i64::try_from(time.as_millis()).unwrap_or(i64::MAX))
    }

    /// See jiff's `fmt::strtime` for what `format` can hold.
    pub fn format(self, format: &str) -> String {
        self.civil().strftime(format).to_string()
    }

    /// As results files have it. Milliseconds are left out if they are 0.
    pub fn iso(self) -> String {
        self.format(if self.0 % 1000 == 0 { "%Y-%m-%dT%H:%M:%S+00:00" } else { "%Y-%m-%dT%H:%M:%S.%3f+00:00" })
    }

    pub fn date(self) -> Date {
        self.civil().date()
    }

    /// The hour of the day, in UTC
    pub fn hour(self) -> u32 {
        (self.0.rem_euclid(DAY) / (DAY / 24)) as u32
    }

    /// Not a `jiff::Timestamp`, because that ends a day before the year 9999 does
    fn civil(self) -> DateTime {
        let (days, millis) = (self.0.div_euclid(DAY), self.0.rem_euclid(DAY));
        let part = |unit: i64, most: i64| (millis / unit % most) as i8;
        let clock =
            Clock::constant(part(3_600_000, 24), part(60_000, 60), part(1000, 60), (millis % 1000) as i32 * 1_000_000);
        (Date::constant(1970, 1, 1) + jiff::Span::new().days(days)).to_datetime(clock)
    }
}

impl From<SystemTime> for Time {
    fn from(time: SystemTime) -> Self {
        // A clock set to before 1970 counts as 1970
        let since = time.duration_since(SystemTime::UNIX_EPOCH).unwrap_or_default();
        Self((since.as_millis() as i64).min(LAST))
    }
}

/// When a day starts, in milliseconds since 1970
pub fn start_of(day: Date) -> i64 {
    let days = day.duration_since(Date::constant(1970, 1, 1)).as_hours() / 24;
    days * DAY
}

fn since_midnight(clock: Clock) -> i64 {
    let [hour, minute, second] = [clock.hour(), clock.minute(), clock.second()].map(i64::from);
    ((hour * 60 + minute) * 60 + second) * 1000 + i64::from(clock.millisecond())
}

/// The range of "last N days". It starts at midnight UTC, so that searches made on the
/// same day start at the same moment and add up in an investigation.
pub fn last_days(days: i64, now: Time) -> (Time, Time) {
    let start = now.minus_days(days);
    (Time::from_millis(start_of(start.date())).unwrap_or(start), now)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn times_are_read_and_written_as_before() {
        for (text, millis, written) in [
            ("1970-01-01T00:00:00Z", 0, "1970-01-01T00:00:00+00:00"),
            ("2026-07-01T00:00:00Z", 1_782_864_000_000, "2026-07-01T00:00:00+00:00"),
            ("2026-07-01T02:00:00.5+02:00", 1_782_864_000_500, "2026-07-01T00:00:00.500+00:00"),
            ("2026-06-30 23:59:59.007-00:00", 1_782_863_999_007, "2026-06-30T23:59:59.007+00:00"),
            ("2024-02-29t23:59:59.999999999z", 1_709_251_199_999, "2024-02-29T23:59:59.999+00:00"),
            ("2016-12-31T23:59:60Z", 1_483_228_800_000, "2017-01-01T00:00:00+00:00"),
            // Before 1970, cutting off must still go back in time
            ("1969-12-31T23:59:59.9999Z", -1, "1969-12-31T23:59:59.999+00:00"),
            ("0000-01-01T00:00:00Z", FIRST, "0000-01-01T00:00:00+00:00"),
            // Often used for "never"
            ("9999-12-31T23:59:59.999Z", LAST, "9999-12-31T23:59:59.999+00:00"),
        ] {
            let time = Time::parse(text).unwrap();
            assert_eq!((time.millis(), time.iso().as_str()), (millis, written), "{text}");
            assert_eq!(Time::parse(written).unwrap(), time);
        }
    }

    #[test]
    fn unclear_times_are_refused() {
        for text in [
            "",
            "2026-07-01",
            "2026-07-01T00Z",
            "2026-07-01T00:00Z",
            "2026-07-01T00:00:00",
            "2026-02-29T00:00:00Z",
            "2026-07-01T24:00:00Z",
            "2026-07-01T00:00:00Z[UTC]",
            "+010000-01-01T00:00:00Z",
            "1782864000000",
        ] {
            assert!(Time::parse(text).is_err(), "{text}");
        }
        assert_eq!(Time::from_millis(LAST + 1), None);
        assert_eq!(Time::from_millis(FIRST - 1), None);
        assert_eq!(Time::from_millis(i64::MAX), None);
    }

    #[test]
    fn days_and_hours_are_in_utc() {
        let time = Time::parse("2024-03-01T01:30:00+02:00").unwrap();
        assert_eq!((time.date().to_string().as_str(), time.hour()), ("2024-02-29", 23));
        assert_eq!(start_of(time.date()), Time::parse("2024-02-29T00:00:00Z").unwrap().millis());
        assert_eq!(time.minus_days(366).iso(), "2023-02-28T23:30:00+00:00");
        let old = Time::from_millis(-1).unwrap();
        assert_eq!((old.date().to_string().as_str(), old.hour()), ("1969-12-31", 23));
        assert_eq!(start_of(old.date()), -DAY);
    }

    #[test]
    fn last_days_start_at_midnight() {
        let range = |now: &str| last_days(180, Time::parse(now).unwrap());
        let (start, end) = range("2026-12-22T10:44:54.123Z");
        assert_eq!(start, Time::parse("2026-06-25T00:00:00Z").unwrap());
        assert_eq!(end, Time::parse("2026-12-22T10:44:54.123Z").unwrap());
        assert_eq!(range("2026-12-22T00:00:00Z").0, start);
        assert_eq!(range("2026-12-22T23:59:59.999Z").0, start);
        assert_ne!(range("2026-12-23T00:00:00Z").0, start);
    }
}
