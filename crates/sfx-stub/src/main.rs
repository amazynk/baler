//! `baler-sfx`: the extractor at the front of a baler self-extracting archive. It opens its
//! own executable, finds the 7z or zip archive appended to it through the trailer at the end
//! (`BalerSFX` and the archive's offset, as baler's engine writes them) and extracts it
//! with baler-io's safety rules: names that leave the destination and links that point out
//! of it are refused, nothing is overwritten unless asked, and on Windows the files inherit
//! the executable's Mark-of-the-Web.
//!
//! ```text
//! name.exe [-o DIR] [-y] [-p PASSWORD]   extract into DIR (default: ./name)
//! name.exe --list | -l                   list the contents
//! name.exe --test | -t                   decode everything, write nothing
//! ```

use std::{
    env,
    fs::File,
    io::{self, Read},
    num::NonZeroUsize,
    path::{Path, PathBuf},
    process::ExitCode,
};

use baler_core::{Entry, Error, IndexedArchive, Result, io::Blob};
use baler_io::{ExtractOptions, Overwrite, Sink};

const MAGIC: &[u8; 8] = b"BalerSFX";

#[derive(Default)]
struct Args {
    out: Option<PathBuf>,
    list: bool,
    test: bool,
    overwrite: bool,
    password: Option<String>,
}

const USAGE: &str = "usage: {exe} [-o DIR] [-y] [-p PASSWORD] | --list | --test
  -o DIR       extract into DIR (default: a folder named after this program)
  -y           replace existing files
  -p PASSWORD  password for encrypted archives
  -l, --list   list the contents
  -t, --test   check the archive without writing anything";

fn parse() -> std::result::Result<Args, String> {
    let mut args = Args::default();
    let mut it = env::args_os().skip(1);
    while let Some(a) = it.next() {
        match a.to_str() {
            Some("-o" | "--output") => {
                args.out = Some(it.next().ok_or("-o needs a directory")?.into());
            }
            Some("-p" | "--password") => {
                let p = it.next().ok_or("-p needs a password")?;
                args.password = Some(p.into_string().map_err(|_| "the password is not UTF-8")?);
            }
            Some("-l" | "--list") => args.list = true,
            Some("-t" | "--test") => args.test = true,
            Some("-y" | "--overwrite") => args.overwrite = true,
            Some("-h" | "--help") => return Err(String::new()),
            _ => return Err(format!("unknown argument `{}`", a.to_string_lossy())),
        }
    }
    Ok(args)
}

/// The archive appended to `exe`.
fn payload(exe: &Path) -> Result<Blob> {
    let blob = Blob::from_file(File::open(exe)?)?;
    let len = blob.len();
    let mut trailer = [0u8; 16];
    let at = len
        .checked_sub(16)
        .and_then(|t| blob.read_exact_at(&mut trailer, t).ok())
        .filter(|()| &trailer[..8] == MAGIC)
        .map(|()| u64::from_le_bytes(trailer[8..].try_into().expect("8 bytes")))
        .filter(|&at| at < len - 16)
        .ok_or_else(|| Error::Invalid("no archive is attached to this program".into()))?;
    Ok(blob.slice_from(at))
}

fn open(blob: &Blob, password: Option<&[u8]>) -> Result<Box<dyn IndexedArchive>> {
    let mut head = [0u8; 6];
    blob.read_exact_at(&mut head, 0)?;
    if head == *b"7z\xbc\xaf\x27\x1c" {
        let threads = std::thread::available_parallelism().unwrap_or(NonZeroUsize::MIN);
        Ok(Box::new(baler_format_sevenz::SevenZIndex::open(
            blob.reader(),
            password,
            threads,
        )?))
    } else if head.starts_with(b"PK") {
        Ok(Box::new(baler_format_zip::ZipIndex::open_with(
            blob.reader(),
            password,
            None,
        )?))
    } else {
        Err(Error::UnknownFormat)
    }
}

/// Visits every entry, solid runs once each; unsafe names are reported and skipped.
fn each(
    index: &dyn IndexedArchive,
    refused: &mut Vec<String>,
    visit: &mut dyn FnMut(Entry, &mut dyn Read) -> Result<()>,
) -> Result<()> {
    for i in 0..index.len() {
        if let Some(e) = index.name_error(i) {
            refused.push(e.to_string());
        }
    }
    let mut cursor = index.cursor()?;
    let mut visitor = |entry: Entry, data: &mut dyn Read| match visit(entry, data) {
        Err(e) if e.is_unsafe_name() => {
            refused.push(e.to_string());
            Ok(())
        }
        other => other,
    };
    match index.runs() {
        Some(runs) => runs
            .into_iter()
            .try_for_each(|r| cursor.visit_run(r, &mut visitor)),
        None => (0..index.len())
            .filter(|&i| index.name_error(i).is_none())
            .try_for_each(|i| cursor.visit(i, &mut visitor)),
    }
}

fn run(args: &Args, exe: &Path) -> Result<usize> {
    let blob = payload(exe)?;
    let index = open(&blob, args.password.as_deref().map(str::as_bytes))?;
    let mut refused = Vec::new();
    if args.list {
        for i in 0..index.len() {
            match index.entry(i) {
                Ok(e) if e.kind == baler_core::EntryKind::Dir => {
                    println!("{:>14}  {}/", "", e.path);
                }
                Ok(e) => println!("{:>14}  {}", e.size, e.path),
                Err(e) => refused.push(e.to_string()),
            }
        }
    } else if args.test {
        let mut files = 0u64;
        each(&*index, &mut refused, &mut |_, data| {
            io::copy(data, &mut io::sink())?;
            files += 1;
            Ok(())
        })?;
        eprintln!("OK: {files} entries");
    } else {
        let out = match &args.out {
            Some(dir) => dir.clone(),
            None => default_dir(exe)?,
        };
        let opts = ExtractOptions {
            overwrite: if args.overwrite {
                Overwrite::Replace
            } else {
                Overwrite::Error
            },
            ..ExtractOptions::default()
        };
        let sink = Sink::new(&out, opts)?;
        let zone = motw::zone(exe);
        each(&*index, &mut refused, &mut |entry, data| {
            let placed = sink.accept(&entry, data)?;
            if let Some(zone) = &zone
                && placed
                && entry.is_file()
                && let Ok(path) = entry.path.to_native(&out)
            {
                motw::mark(&path, zone);
            }
            Ok(())
        })?;
        let report = sink.finish()?;
        for w in &report.warnings {
            eprintln!("warning: {w}");
        }
        eprintln!(
            "extracted {} files, {} folders into {}",
            report.files,
            report.dirs,
            out.display()
        );
    }
    for r in &refused {
        eprintln!("skipped: {r}");
    }
    Ok(refused.len())
}

/// `./name` for `name.exe`.
fn default_dir(exe: &Path) -> Result<PathBuf> {
    let stem = exe
        .file_stem()
        .filter(|s| !s.is_empty())
        .ok_or_else(|| Error::Invalid("cannot name the output folder; use -o".into()))?;
    Ok(env::current_dir()?.join(stem))
}

fn main() -> ExitCode {
    let exe = env::current_exe().unwrap_or_else(|_| PathBuf::from("baler-sfx"));
    let args = match parse() {
        Ok(a) => a,
        Err(msg) => {
            if !msg.is_empty() {
                eprintln!("{msg}");
            }
            let name = exe
                .file_name()
                .map_or_else(String::new, |n| n.to_string_lossy().into_owned());
            eprintln!("{}", USAGE.replace("{exe}", &name));
            return ExitCode::from(2);
        }
    };
    match run(&args, &exe) {
        Ok(0) => ExitCode::SUCCESS,
        Ok(_) => ExitCode::FAILURE,
        Err(e) => {
            eprintln!("error: {e}");
            ExitCode::FAILURE
        }
    }
}

/// Mark-of-the-Web: files extracted from a downloaded self-extractor carry its zone, as
/// baler's own extractor does (zone 3 and up: Internet, Restricted).
mod motw {
    use std::path::Path;

    #[cfg(windows)]
    fn stream(path: &Path) -> std::path::PathBuf {
        let mut s = path.as_os_str().to_owned();
        s.push(":Zone.Identifier");
        s.into()
    }

    /// The executable's `Zone.Identifier` text, when it marks an untrusted zone.
    #[cfg(windows)]
    pub(crate) fn zone(exe: &Path) -> Option<String> {
        let text = String::from_utf8_lossy(&std::fs::read(stream(exe)).ok()?).into_owned();
        let id = text
            .lines()
            .find_map(|l| l.trim().strip_prefix("ZoneId="))
            .and_then(|v| v.trim().parse::<u32>().ok())?;
        (id >= 3).then_some(text)
    }

    #[cfg(windows)]
    pub(crate) fn mark(path: &Path, zone: &str) {
        if let Err(e) = std::fs::write(stream(path), zone) {
            eprintln!("warning: Mark-of-the-Web on `{}`: {e}", path.display());
        }
    }

    #[cfg(not(windows))]
    #[allow(clippy::unnecessary_wraps)]
    pub(crate) fn zone(_exe: &Path) -> Option<String> {
        None
    }

    #[cfg(not(windows))]
    pub(crate) fn mark(_path: &Path, _zone: &str) {}
}
