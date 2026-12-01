//! Civil-time conversions for formats that store calendar dates: as UTC
//! ([`to_system_time`], [`from_system_time`]) or as local wall-clock time, the way DOS-era
//! formats such as zip store them ([`local_to_system_time`], [`to_local`]).

use std::time::{Duration, SystemTime, UNIX_EPOCH};

use jiff::{Timestamp, civil, tz::TimeZone};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Civil {
    pub year: i64,
    pub month: u8,
    pub day: u8,
    pub hour: u8,
    pub minute: u8,
    pub second: u8,
}

#[must_use]
pub fn to_system_time(c: Civil) -> Option<SystemTime> {
    let days = days_from_civil(c.year, c.month.into(), c.day.into());
    let secs =
        days * 86_400 + i64::from(c.hour) * 3600 + i64::from(c.minute) * 60 + i64::from(c.second);
    let secs = u64::try_from(secs).ok()?;
    UNIX_EPOCH.checked_add(Duration::from_secs(secs))
}

#[must_use]
pub fn from_system_time(t: SystemTime) -> Civil {
    let secs = t
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs().cast_signed());
    let (days, rem) = (secs.div_euclid(86_400), secs.rem_euclid(86_400));
    let (year, month, day) = civil_from_days(days);
    Civil {
        year,
        month: month as u8,
        day: day as u8,
        hour: (rem / 3600) as u8,
        minute: (rem % 3600 / 60) as u8,
        second: (rem % 60) as u8,
    }
}

/// Reads `c` as wall-clock time in the system time zone (`TZ`, else `/etc/localtime`).
/// A time skipped by a DST change maps past the gap and a repeated one to its first
/// occurrence, like `mktime`. Seconds past 59 (DOS times allow up to 62) carry over.
#[must_use]
pub fn local_to_system_time(c: Civil) -> Option<SystemTime> {
    local_in(c, &TimeZone::system())
}

/// The wall-clock time `t` shows in the system time zone.
#[must_use]
pub fn to_local(t: SystemTime) -> Civil {
    local_civil_in(t, &TimeZone::system())
}

fn local_in(c: Civil, tz: &TimeZone) -> Option<SystemTime> {
    let small = |v: u8| i8::try_from(v).ok();
    let dt = civil::DateTime::new(
        i16::try_from(c.year).ok()?,
        small(c.month)?,
        small(c.day)?,
        small(c.hour)?,
        small(c.minute)?,
        0,
        0,
    )
    .ok()?;
    let at = tz.to_ambiguous_timestamp(dt).compatible().ok()?;
    SystemTime::from(at).checked_add(Duration::from_secs(c.second.into()))
}

fn local_civil_in(t: SystemTime, tz: &TimeZone) -> Civil {
    let Ok(at) = Timestamp::try_from(t) else {
        return from_system_time(t);
    };
    let dt = tz.to_datetime(at);
    Civil {
        year: dt.year().into(),
        month: dt.month() as u8,
        day: dt.day() as u8,
        hour: dt.hour() as u8,
        minute: dt.minute() as u8,
        second: dt.second() as u8,
    }
}

/// Unix seconds, clamped at the epoch.
#[must_use]
pub fn unix_secs(t: SystemTime) -> u64 {
    t.duration_since(UNIX_EPOCH).map_or(0, |d| d.as_secs())
}

// Howard Hinnant's algorithms: http://howardhinnant.github.io/date_algorithms.html
fn days_from_civil(y: i64, m: i64, d: i64) -> i64 {
    let y = if m <= 2 { y - 1 } else { y };
    let era = y.div_euclid(400);
    let yoe = y - era * 400;
    let doy = (153 * (m + if m > 2 { -3 } else { 9 }) + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

fn civil_from_days(z: i64) -> (i64, i64, i64) {
    let z = z + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    (yoe + era * 400 + i64::from(m <= 2), m, d)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trip() {
        for secs in [0u64, 951_782_400, 1_700_000_000, 4_102_444_799] {
            let t = UNIX_EPOCH + Duration::from_secs(secs);
            assert_eq!(to_system_time(from_system_time(t)), Some(t));
        }
        let c = from_system_time(UNIX_EPOCH + Duration::from_hours(264_384));
        assert_eq!((c.year, c.month, c.day), (2000, 2, 29));
    }

    fn civil(year: i64, month: u8, day: u8, hour: u8, minute: u8, second: u8) -> Civil {
        Civil {
            year,
            month,
            day,
            hour,
            minute,
            second,
        }
    }

    #[test]
    fn local_time_follows_the_zone() {
        let utc = |c| to_system_time(c).unwrap();
        let tz = TimeZone::posix("CET-1CEST,M3.5.0,M10.5.0/3").unwrap();
        // Winter is UTC+1, summer UTC+2.
        let winter = civil(2026, 1, 15, 12, 0, 0);
        let summer = civil(2026, 7, 15, 12, 0, 58);
        assert_eq!(
            local_in(winter, &tz),
            Some(utc(civil(2026, 1, 15, 11, 0, 0)))
        );
        assert_eq!(
            local_in(summer, &tz),
            Some(utc(civil(2026, 7, 15, 10, 0, 58)))
        );
        for c in [winter, summer] {
            assert_eq!(local_civil_in(local_in(c, &tz).unwrap(), &tz), c);
        }
        // DOS seconds go up to 62; invalid dates have no time.
        assert_eq!(
            local_in(civil(2026, 1, 15, 12, 0, 62), &tz),
            Some(utc(civil(2026, 1, 15, 11, 1, 2)))
        );
        assert_eq!(local_in(civil(2026, 0, 0, 0, 0, 0), &tz), None);
        // 02:30 on the spring-forward day does not exist; it lands after the gap.
        assert_eq!(
            local_in(civil(2026, 3, 29, 2, 30, 0), &tz),
            Some(utc(civil(2026, 3, 29, 1, 30, 0)))
        );
        let utc_tz = TimeZone::UTC;
        let t = utc(civil(2024, 2, 29, 23, 59, 59));
        assert_eq!(local_civil_in(t, &utc_tz), from_system_time(t));
    }
}
