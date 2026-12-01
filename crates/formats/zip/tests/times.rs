//! Zip modification times: DOS fields hold local time, the extended timestamp (0x5455) and
//! NTFS (0x000a) extra fields UTC. Checked in two time zones against Python's zipfile,
//! Info-ZIP's zipinfo and 7-Zip. The time zone comes from `TZ`, which a running test cannot
//! safely change, so the test runs itself again in a child process per zone.

use std::{
    io::Cursor,
    num::NonZeroUsize,
    path::{Path, PathBuf},
    process::Command,
    sync::Arc,
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use baler_core::{
    ArchivePath, ArchiveWriter, Data, Entry, EntryKind, IndexedArchive, Level, NoProgress,
    SourceEntry, io::Blob, time,
};
use baler_format_zip::{ZipIndex, ZipOut};

/// 2024-07-01 12:34:56 UTC, in summer time in both zones.
const SUMMER: u64 = 1_719_837_296;
/// 2024-01-15 12:34:56 UTC, in winter time.
const WINTER: u64 = 1_705_322_096;

/// (zone, local wall-clock hour of 12:34:56 UTC in summer, in winter)
const ZONES: [(&str, u8, u8); 2] = [("Europe/Amsterdam", 14, 13), ("America/New_York", 8, 7)];

fn data(name: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/data")
        .join(name)
}

fn tool(name: &str) -> bool {
    Command::new(name).arg("-h").output().is_ok()
}

#[test]
fn zip_times_are_local_with_utc_extra_fields() {
    if let Ok(zone) = std::env::var("BALER_TZ_CHILD") {
        check_in_zone(&zone);
        return;
    }
    for (zone, ..) in ZONES {
        let out = Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "zip_times_are_local_with_utc_extra_fields",
                "--test-threads=1",
                "--nocapture",
            ])
            .env("TZ", zone)
            .env("BALER_TZ_CHILD", zone)
            .output()
            .unwrap();
        assert!(
            out.status.success() && String::from_utf8_lossy(&out.stdout).contains("1 passed"),
            "{zone}: {}{}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
    }
}

fn mtimes(bytes: Vec<u8>) -> Vec<(String, Option<SystemTime>)> {
    let index = ZipIndex::open(Blob::from_vec(bytes).reader(), None).unwrap();
    (0..index.len())
        .map(|i| {
            let e = index.entry(i).unwrap();
            (e.path.to_string(), e.mtime)
        })
        .collect()
}

#[allow(clippy::unnecessary_wraps)] // compared with `Entry::mtime`
fn at(secs: u64) -> Option<SystemTime> {
    Some(UNIX_EPOCH + Duration::from_secs(secs))
}

fn check_in_zone(zone: &str) {
    let (_, summer_hour, winter_hour) = ZONES.iter().find(|z| z.0 == zone).copied().unwrap();

    // Writing: DOS fields in local time, extended timestamp in UTC.
    let sources: Vec<SourceEntry> = [("summer.txt", SUMMER), ("winter.txt", WINTER)]
        .into_iter()
        .map(|(name, secs)| {
            let mut entry = Entry::new(ArchivePath::new(name).unwrap(), EntryKind::File);
            entry.size = 2;
            entry.mtime = at(secs);
            SourceEntry {
                entry,
                data: Data::Bytes(Arc::from(&b"hi"[..])),
            }
        })
        .collect();
    let mut out = Cursor::new(Vec::new());
    let mut w = Box::new(ZipOut::new(&mut out, Level::Default, NonZeroUsize::MIN));
    w.add_all(&sources, &NoProgress).unwrap();
    w.finish().unwrap();
    let bytes = out.into_inner();
    assert_eq!(
        mtimes(bytes.clone()),
        [
            ("summer.txt".to_owned(), at(SUMMER)),
            ("winter.txt".to_owned(), at(WINTER))
        ]
    );
    let dir = tempfile::tempdir().unwrap();
    let ours = dir.path().join("ours.zip");
    std::fs::write(&ours, &bytes).unwrap();

    let python = Command::new("python3")
        .args([
            "-I",
            "-c",
            "import sys, zipfile\nfor i in zipfile.ZipFile(sys.argv[1]).infolist(): \
             print(i.filename, *i.date_time)",
        ])
        .arg(&ours)
        .output();
    if let Some(python) = python.ok().filter(|o| o.status.success()) {
        assert_eq!(
            String::from_utf8_lossy(&python.stdout),
            format!(
                "summer.txt 2024 7 1 {summer_hour} 34 56\nwinter.txt 2024 1 15 {winter_hour} 34 \
                 56\n"
            ),
            "{zone}: Python reads the DOS fields"
        );
    }
    if tool("zipinfo") {
        // zipinfo prefers the UTC field and shows it in local time.
        let listing = Command::new("zipinfo")
            .arg("-T")
            .arg(&ours)
            .output()
            .unwrap();
        let listing = String::from_utf8_lossy(&listing.stdout);
        for want in [
            format!("20240701.{summer_hour:02}3456 summer.txt"),
            format!("20240115.{winter_hour:02}3456 winter.txt"),
        ] {
            assert!(listing.contains(&want), "{zone}: {want} in {listing}");
        }
    }
    if tool("7z") {
        // 7-Zip shows the UTC field in local time, but with today's UTC offset.
        let now = SystemTime::now();
        let offset = time::to_system_time(time::to_local(now)).unwrap();
        let utc = time::to_system_time(time::from_system_time(now)).unwrap();
        let shown = |secs: u64| {
            let t = at(secs).unwrap();
            let t = match offset.duration_since(utc) {
                Ok(ahead) => t + ahead,
                Err(behind) => t - behind.duration(),
            };
            let c = time::from_system_time(t);
            format!(
                "Modified = {}-{:02}-{:02} {:02}:{:02}:{:02}",
                c.year, c.month, c.day, c.hour, c.minute, c.second
            )
        };
        let listing = Command::new("7z")
            .args(["l", "-slt"])
            .arg(&ours)
            .output()
            .unwrap();
        let listing = String::from_utf8_lossy(&listing.stdout);
        for want in [shown(SUMMER), shown(WINTER)] {
            assert!(listing.contains(&want), "{zone}: {want} in {listing}");
        }
    }

    check_reading(zone, winter_hour);
}

/// Reading other tools' archives: the UTC fields win; DOS time alone is local time.
fn check_reading(zone: &str, winter_hour: u8) {
    let read = |name: &str| mtimes(std::fs::read(data(name)).unwrap());
    // bsdtar wrote an extended timestamp, 7-Zip an NTFS time (and its DOS time with the
    // offset of the day it ran, an hour off in summer).
    for (archive, entry) in [
        ("bsdtar-zstd-aes256.zip", "notes.txt"),
        ("aes256-7zip.zip", "notes.txt"),
    ] {
        let times = read(archive);
        let got = times.iter().find(|(p, _)| p == entry).unwrap().1;
        assert_eq!(got, at(SUMMER), "{zone}: {archive}");
    }
    // Info-ZIP's zip, run in Central European time, added an extended timestamp to the file
    // it read from disk, but only a DOS time (local 2026-11-11 19:41:52) to the entry it read
    // from stdin.
    let times = read("zipcrypto-infozip-stream.zip");
    let find = |name: &str| times.iter().find(|(p, _)| p == name).unwrap().1;
    assert_eq!(find("small.txt"), at(SUMMER), "{zone}: Info-ZIP's UT field");
    let wall = time::to_system_time(time::Civil {
        year: 2026,
        month: 11,
        day: 11,
        hour: 19,
        minute: 41,
        second: 52,
    })
    .unwrap();
    // `winter_hour - 12` is the zone's offset from UTC in winter.
    let want = wall + Duration::from_hours(12) - Duration::from_hours(winter_hour.into());
    assert_eq!(find("-"), Some(want), "{zone}: DOS time is local");
}
