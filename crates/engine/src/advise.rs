//! The format advisor: predicts output size and time for each writable format by
//! compressing a small, deterministic sample of the inputs with the real encoders.

use std::{
    fs::File,
    io::{Cursor, Read, Seek, SeekFrom},
    num::NonZeroUsize,
    path::PathBuf,
    sync::Arc,
    thread,
    time::{Duration, Instant},
};

use baler_core::{Data, Entry, EntryKind, Error, Format, Level, NoProgress, Result, SourceEntry};

use crate::{
    Engine,
    create::{gather, plan},
};

/// Bytes sampled: about 4% of the input, within these bounds.
const SAMPLE_MIN: u64 = 2 << 20;
const SAMPLE_MAX: u64 = 8 << 20;
/// Contiguous bytes per sample piece: long enough for matches to be found as in the real run.
const PIECE: u64 = 256 << 10;
/// Entries encoded without data to measure per-entry overhead.
const HEADER_PROBE: usize = 256;

/// One candidate format and what it is predicted to produce.
#[derive(Debug, Clone, PartialEq)]
pub struct Advice {
    /// Innermost first, e.g. `[Tar, Zstd]`, as `CreateOptions::layers` takes it.
    pub layers: Vec<Format>,
    /// The usual file extension, e.g. `tar.zst`.
    pub extension: &'static str,
    /// Predicted archive size in bytes.
    pub size: u64,
    /// Predicted wall-clock time to create the whole archive with this engine's threads.
    pub time: Duration,
    /// `create` can encrypt this format with [`crate::CreateOptions::password`] (zip, 7z).
    pub encryption: bool,
}

/// The advisor's verdict for a set of inputs.
#[derive(Debug, Clone, Default)]
pub struct Advised {
    /// Entries (files, directories, links) that would be archived.
    pub entries: u64,
    /// Bytes of file data that would be archived.
    pub bytes: u64,
    /// Bytes actually compressed to make the predictions.
    pub sampled: u64,
    /// Every writable format that fits the inputs, smallest predicted output first.
    pub formats: Vec<Advice>,
    pub warnings: Vec<String>,
}

/// How each candidate is sampled, with factors calibrated against full `baler c` runs
/// (they absorb what a sample cannot show: file I/O and how well the real pipeline spreads
/// one stream over all threads).
///
/// Calibration: `cargo run --release -p baler-engine --example advise_calibrate -- <out>
/// <set>...` asks for advice on each input set, creates every candidate for real and prints
/// predicted against actual size and time. `time_factor` is the median actual/predicted
/// time ratio over the sets; size predictions should stay within the bounds the
/// `advisor_is_sane` test checks. Run it on tmpfs on a quiet machine, with a text-heavy
/// tree, incompressible media and a mix. Last run (2026-11-12, load 25-55, so times are
/// rough): sizes within 3% for lz4/zstd/gzip/zip/tar/bz2 on large sets, xz/lzip/7z +9..+12%
/// on text, -2% on mixed and media; the factors below are the medians of xz 1.6, lzip 2.4,
/// 7z 1.8 (rounded down), 1.0 where the ratios straddled 1.
struct Candidate {
    layers: &'static [Format],
    extension: &'static str,
    /// Slow codecs see every n-th sample piece, keeping the advisor quick.
    thin: usize,
    time_factor: f64,
    /// The real writer spreads work over all threads (everything but plain tar).
    parallel: bool,
    /// Size is derived from this earlier candidate of the same codec family, measured on
    /// more data, so this one can be timed on less.
    size_like: Option<&'static [Format]>,
}

const CONTAINERS: &[Candidate] = &[
    Candidate {
        layers: &[Format::Tar],
        extension: "tar",
        thin: 1,
        time_factor: 1.0,
        parallel: false,
        size_like: None,
    },
    Candidate {
        layers: &[Format::Tar, Format::Lz4],
        extension: "tar.lz4",
        thin: 1,
        time_factor: 1.0,
        parallel: true,
        size_like: None,
    },
    Candidate {
        layers: &[Format::Tar, Format::Zstd],
        extension: "tar.zst",
        thin: 1,
        time_factor: 1.0,
        parallel: true,
        size_like: None,
    },
    Candidate {
        layers: &[Format::Tar, Format::Gzip],
        extension: "tar.gz",
        thin: 1,
        time_factor: 1.0,
        parallel: true,
        size_like: None,
    },
    Candidate {
        layers: &[Format::Zip],
        extension: "zip",
        thin: 1,
        time_factor: 1.0,
        parallel: true,
        size_like: None,
    },
    Candidate {
        layers: &[Format::Tar, Format::Bzip2],
        extension: "tar.bz2",
        thin: 2,
        time_factor: 1.0,
        parallel: true,
        size_like: None,
    },
    Candidate {
        layers: &[Format::Tar, Format::Xz],
        extension: "tar.xz",
        thin: 1,
        time_factor: 1.5,
        parallel: true,
        size_like: None,
    },
    Candidate {
        layers: &[Format::Tar, Format::Lzip],
        extension: "tar.lz",
        thin: 8,
        time_factor: 2.0,
        parallel: true,
        size_like: Some(&[Format::Tar, Format::Xz]),
    },
    Candidate {
        layers: &[Format::SevenZ],
        extension: "7z",
        thin: 8,
        time_factor: 1.8,
        parallel: true,
        size_like: Some(&[Format::Tar, Format::Xz]),
    },
];

/// Extra candidates when the input is a single file, which can be compressed bare.
const SINGLE: &[Candidate] = &[
    Candidate {
        layers: &[Format::Lz4],
        extension: "lz4",
        thin: 1,
        time_factor: 1.0,
        parallel: true,
        size_like: None,
    },
    Candidate {
        layers: &[Format::Zstd],
        extension: "zst",
        thin: 1,
        time_factor: 1.0,
        parallel: true,
        size_like: None,
    },
    Candidate {
        layers: &[Format::Gzip],
        extension: "gz",
        thin: 1,
        time_factor: 1.0,
        parallel: true,
        size_like: None,
    },
    Candidate {
        layers: &[Format::Bzip2],
        extension: "bz2",
        thin: 2,
        time_factor: 1.0,
        parallel: true,
        size_like: None,
    },
    Candidate {
        layers: &[Format::Xz],
        extension: "xz",
        thin: 1,
        time_factor: 1.5,
        parallel: true,
        size_like: None,
    },
    Candidate {
        layers: &[Format::Lzip],
        extension: "lz",
        thin: 8,
        time_factor: 2.0,
        parallel: true,
        size_like: Some(&[Format::Xz]),
    },
];

impl Engine {
    /// Predicts, for every writable format, how big an archive of `inputs` would be and how
    /// long `create` would take at `level`, by compressing a deterministic ~4% sample (2 to
    /// 16 MiB, spread evenly over the input bytes) with the real encoders, one shard per
    /// thread. Takes a fraction of a second; honours [`Engine::cancel`].
    pub fn advise(&self, inputs: &[PathBuf], level: Level) -> Result<Advised> {
        self.cancel.outcome(self.advise_inner(inputs, level))
    }

    fn advise_inner(&self, inputs: &[PathBuf], level: Level) -> Result<Advised> {
        let mut sources = Vec::new();
        let mut warnings = Vec::new();
        gather(inputs, &[], false, &mut warnings, &mut |e| {
            self.cancel.check()?;
            sources.push(e);
            Ok(())
        })?;
        let bytes: u64 = sources
            .iter()
            .filter(|s| s.entry.is_file())
            .map(|s| s.entry.size)
            .sum();
        let entries = sources.len() as u64;
        let pieces = self.sample(&sources, bytes)?;
        let sampled: u64 = pieces.iter().flatten().map(|p| p.entry.size).sum();
        let probe = header_probe(&sources);

        let single = matches!(&sources[..], [s] if s.entry.is_file());
        let candidates = CONTAINERS.iter().chain(if single { SINGLE } else { &[] });
        let sample = Sample {
            windows: &pieces,
            probe: &probe,
            bytes,
            entries,
            level,
        };
        let mut formats: Vec<Advice> = Vec::new();
        for c in candidates {
            self.cancel.check()?;
            let (mut size, time) = self.predict(&sample, c.layers, c.thin, c.parallel)?;
            if let Some(proxy) = c.size_like {
                // Same codec family: the proxy's size, measured on more data, scaled by how
                // the two compare on this candidate's smaller sample.
                let reference = formats
                    .iter()
                    .find(|a| a.layers == proxy)
                    .expect("proxies come first");
                let (proxy_here, _) = self.predict(&sample, proxy, c.thin, c.parallel)?;
                if proxy_here > 0.0 {
                    size = reference.size as f64 * size / proxy_here;
                }
            }
            // xz and lzip compress one dictionary-sized block per thread: inputs of fewer
            // blocks than threads leave threads idle, which the sample cannot show.
            let mut time = time;
            if c.layers
                .iter()
                .any(|f| matches!(f, Format::Xz | Format::Lzip))
            {
                let block = baler_codec_xz::level_block_size(level) as u64;
                let threads = self.threads.get() as u64;
                let busy = bytes.div_ceil(block.max(1)).clamp(1, threads);
                time *= threads as f64 / busy as f64;
            }
            formats.push(Advice {
                layers: c.layers.to_vec(),
                extension: c.extension,
                size: size as u64,
                time: Duration::from_secs_f64(time * c.time_factor),
                encryption: crate::create::can_encrypt(c.layers),
            });
        }
        formats.sort_by_key(|a| a.size);
        Ok(Advised {
            entries,
            bytes,
            sampled,
            formats,
            warnings,
        })
    }

    /// Predicted (size, seconds) for the whole input from compressing the sample, each
    /// window cut to `1 / thin` of its length, one shard per thread.
    fn predict(
        &self,
        sample: &Sample<'_>,
        layers: &[Format],
        thin: usize,
        parallel: bool,
    ) -> Result<(f64, f64)> {
        let bare = !matches!(layers[0], Format::Tar | Format::Zip | Format::SevenZ);
        // Thinning keeps every window (spatial coverage) but only its first part.
        let windows: Vec<Vec<SourceEntry>> = sample
            .windows
            .iter()
            .map(|w| truncate(w, PIECE / thin as u64))
            .collect();
        let thin_bytes: u64 = windows.iter().flatten().map(|p| p.entry.size).sum();
        if thin_bytes == 0 {
            return Ok((0.0, 0.0));
        }
        let thin_entries: usize = windows.iter().map(Vec::len).sum();
        let threads = self.threads.get();
        let shards = if parallel {
            threads.min(windows.len()).max(1)
        } else {
            1
        };
        let mut split: Vec<Vec<SourceEntry>> = vec![Vec::new(); shards];
        for (i, w) in windows.into_iter().enumerate() {
            split[i % shards].extend(w);
        }
        let (out, wall) = self.compress_shards(layers, split, sample.level, bare)?;
        let scale = sample.bytes as f64 / thin_bytes as f64;
        // Parallel shards ran one per thread, as the real run spreads over all of them.
        let mut time = wall.as_secs_f64() * scale;
        if parallel {
            time *= shards as f64 / threads as f64;
        }
        if bare {
            return Ok((out as f64 * scale, time));
        }
        // Per-entry overhead (headers, names) measured on its own; the data part scales.
        let (empty, _) = self.compress_shards(layers, vec![Vec::new()], sample.level, false)?;
        let (with, _) =
            self.compress_shards(layers, vec![sample.probe.to_vec()], sample.level, false)?;
        let per_entry = with.saturating_sub(empty) as f64 / sample.probe.len().max(1) as f64;
        let fixed = empty as f64 * shards as f64 + per_entry * thin_entries as f64;
        let data = (out as f64 - fixed).max(0.0);
        let size = data * scale + per_entry * sample.entries as f64 + empty as f64;
        Ok((size, time))
    }

    /// Reads windows of [`PIECE`] bytes of the concatenated input, evenly spaced, so the
    /// sample is proportional to bytes and keeps runs of small files together as in the
    /// real archive. Each window is a list of entries (whole small files, file slices).
    fn sample(&self, sources: &[SourceEntry], total: u64) -> Result<Vec<Vec<SourceEntry>>> {
        let target = (total / 25).clamp(SAMPLE_MIN, SAMPLE_MAX).min(total);
        let count = target.div_ceil(PIECE).max(1);
        let stride = (total / count).max(1);
        let files: Vec<&SourceEntry> = sources.iter().filter(|s| s.entry.is_file()).collect();
        let mut windows = Vec::new();
        let (mut file, mut file_start) = (0, 0u64);
        let mut at = stride.saturating_sub(PIECE) / 2;
        while at < total {
            self.cancel.check()?;
            let end = (at + PIECE).min(total);
            let mut window = Vec::new();
            // Skip to the file holding `at`, then take everything up to `end`.
            while file < files.len() && file_start + files[file].entry.size <= at {
                file_start += files[file].entry.size;
                file += 1;
            }
            let (mut f, mut start) = (file, file_start);
            while f < files.len() && start < end {
                let size = files[f].entry.size;
                let from = at.max(start) - start;
                let to = end.min(start + size) - start;
                if to > from || size == 0 {
                    window.push(read_piece(files[f], from, to - from, windows.len())?);
                }
                start += size;
                f += 1;
            }
            windows.push(window);
            at += stride;
        }
        Ok(windows)
    }

    /// Compresses each shard with a single-threaded encoder, all at once. Returns total
    /// output bytes and the wall-clock time.
    fn compress_shards(
        &self,
        layers: &[Format],
        mut split: Vec<Vec<SourceEntry>>,
        level: Level,
        bare: bool,
    ) -> Result<(u64, Duration)> {
        let plan = plan(layers, "advice")?;
        let one = Engine {
            threads: NonZeroUsize::MIN,
            ..self.clone()
        };
        if bare {
            split = split.into_iter().map(|s| vec![concat(&s)]).collect();
        }
        let started = Instant::now();
        let outs: Vec<Result<u64>> = thread::scope(|s| {
            let handles: Vec<_> = split
                .into_iter()
                .map(|shard| {
                    let (one, plan) = (&one, &plan);
                    s.spawn(move || {
                        let mut out = Cursor::new(Vec::new());
                        one.write(
                            &mut out,
                            plan,
                            std::iter::once(shard),
                            level,
                            None,
                            &NoProgress,
                        )?;
                        Ok(out.get_ref().len() as u64)
                    })
                })
                .collect();
            handles
                .into_iter()
                .map(|h| h.join().expect("advisor shard panicked"))
                .collect()
        });
        let wall = started.elapsed();
        let mut total = 0;
        for o in outs {
            total += o?;
        }
        Ok((total, wall))
    }
}

fn read_piece(source: &SourceEntry, at: u64, len: u64, n: usize) -> Result<SourceEntry> {
    let Data::Path(path) = &source.data else {
        return Err(Error::Invalid("advisor input is not a file".into()));
    };
    let mut file = File::open(path)?;
    file.seek(SeekFrom::Start(at))?;
    let mut buf = Vec::with_capacity(len as usize);
    file.take(len).read_to_end(&mut buf)?;
    let name = format!("{}.{n}", source.entry.path.as_str());
    let mut entry = Entry::file(baler_core::ArchivePath::new(&name)?, buf.len() as u64);
    entry.mode = source.entry.mode;
    entry.mtime = source.entry.mtime;
    Ok(SourceEntry {
        entry,
        data: Data::Bytes(Arc::from(buf)),
    })
}

/// What the advisor learned about the inputs.
struct Sample<'s> {
    windows: &'s [Vec<SourceEntry>],
    probe: &'s [SourceEntry],
    bytes: u64,
    entries: u64,
    level: Level,
}

/// The first `limit` bytes of a window.
fn truncate(window: &[SourceEntry], limit: u64) -> Vec<SourceEntry> {
    let mut left = limit;
    let mut out = Vec::new();
    for s in window {
        if left == 0 {
            break;
        }
        let mut s = s.clone();
        if s.entry.size > left
            && let Data::Bytes(b) = &s.data
        {
            s.data = Data::Bytes(Arc::from(&b[..left as usize]));
            s.entry.size = left;
        }
        left -= s.entry.size;
        out.push(s);
    }
    out
}

/// Up to [`HEADER_PROBE`] of the real entries, evenly spread, emptied of data: what each
/// entry costs in the archive beyond its contents.
fn header_probe(sources: &[SourceEntry]) -> Vec<SourceEntry> {
    let step = sources.len().div_ceil(HEADER_PROBE).max(1);
    sources
        .iter()
        .step_by(step)
        .map(|s| {
            let mut entry = s.entry.clone();
            if entry.is_file() {
                entry.size = 0;
            }
            if let EntryKind::Hardlink(_) = entry.kind {
                entry.kind = EntryKind::File;
            }
            SourceEntry {
                entry,
                data: Data::None,
            }
        })
        .collect()
}

/// One entry holding a whole shard, for single-stream formats.
fn concat(shard: &[SourceEntry]) -> SourceEntry {
    let mut data = Vec::new();
    for s in shard {
        if let Data::Bytes(b) = &s.data {
            data.extend_from_slice(b);
        }
    }
    let entry = Entry::file(
        baler_core::ArchivePath::new("advice").expect("valid name"),
        data.len() as u64,
    );
    SourceEntry {
        entry,
        data: Data::Bytes(Arc::from(data)),
    }
}
