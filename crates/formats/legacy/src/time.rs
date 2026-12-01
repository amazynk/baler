//! Timestamp conversions. DOS timestamps are local wall-clock time, read in the system time
//! zone as baler does for zip (and as 7-Zip and libarchive do).

use std::time::{Duration, SystemTime, UNIX_EPOCH};

use baler_core::time::{Civil, local_to_system_time};

/// MS-DOS packed date (high word) and time (low word), in local time.
#[must_use]
pub fn dos(datetime: u32) -> Option<SystemTime> {
    dos_parts((datetime >> 16) as u16, datetime as u16)
}

#[must_use]
pub fn dos_parts(date: u16, time: u16) -> Option<SystemTime> {
    if date == 0 {
        return None;
    }
    let month = ((date >> 5) & 0xf) as u8;
    let day = (date & 0x1f) as u8;
    let hour = (time >> 11) as u8;
    let minute = ((time >> 5) & 0x3f) as u8;
    let second = ((time & 0x1f) * 2) as u8;
    if !(1..=12).contains(&month) || day == 0 || hour > 23 || minute > 59 || second > 59 {
        return None;
    }
    local_to_system_time(Civil {
        year: 1980 + i64::from(date >> 9),
        month,
        day,
        hour,
        minute,
        second,
    })
}

/// Seconds since 1904-01-01 (classic Mac OS), local time treated as UTC.
#[must_use]
pub fn mac(secs: u32) -> Option<SystemTime> {
    const MAC_TO_UNIX: u64 = 2_082_844_800;
    if secs == 0 {
        return None;
    }
    let secs = u64::from(secs).checked_sub(MAC_TO_UNIX)?;
    UNIX_EPOCH.checked_add(Duration::from_secs(secs))
}

#[must_use]
pub fn unix(secs: i64) -> Option<SystemTime> {
    let secs = u64::try_from(secs).ok()?;
    UNIX_EPOCH.checked_add(Duration::from_secs(secs))
}

/// 100 ns ticks since 1601 (Windows `FILETIME`).
#[must_use]
pub fn filetime(ticks: u64) -> Option<SystemTime> {
    const EPOCH_DIFF: u64 = 11_644_473_600;
    if ticks == 0 {
        return None;
    }
    let secs = (ticks / 10_000_000).checked_sub(EPOCH_DIFF)?;
    UNIX_EPOCH.checked_add(Duration::new(secs, (ticks % 10_000_000) as u32 * 100))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dos_epoch() {
        // 1980-01-01 00:00:00, local time.
        let t = dos_parts(0x21, 0).unwrap();
        assert_eq!(
            baler_core::time::to_local(t),
            Civil {
                year: 1980,
                month: 1,
                day: 1,
                hour: 0,
                minute: 0,
                second: 0
            }
        );
        assert!(dos_parts(0x21 | 0xf << 5, 0).is_none());
        assert_eq!(
            mac(2_082_844_800 + 5),
            Some(UNIX_EPOCH + Duration::from_secs(5))
        );
    }
}
