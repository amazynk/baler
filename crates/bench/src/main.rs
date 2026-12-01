//! Head-to-head benchmarks: baler vs the archivers installed on this machine.
//!
//! `cargo run -p baler-bench --release -- --scale 1`
//! Results are warm-cache wall-clock medians; every tool sees identical inputs.

use std::{
    fs,
    io::Write,
    path::{Path, PathBuf},
    process::{Command, Stdio},
    time::{Duration, Instant},
};

use anyhow::{Context, Result, bail};
use clap::Parser;

#[derive(Parser)]
struct Args {
    /// Working directory for the corpus and outputs.
    #[arg(long, default_value = "bench-data")]
    data: PathBuf,
    /// Corpus size multiplier (1.0 is roughly 480 MiB).
    #[arg(long, default_value_t = 1.0)]
    scale: f64,
    #[arg(long, default_value_t = 3)]
    runs: usize,
    /// baler binary to measure.
    #[arg(long, default_value = "target/release/baler")]
    baler: PathBuf,
    /// Only run scenarios whose name contains this.
    #[arg(long)]
    only: Option<String>,
}

struct Case {
    scenario: &'static str,
    tool: &'static str,
    needs: &'static [&'static str],
    /// Run by `sh -c` inside the data dir; `$B` is baler.
    cmd: &'static str,
    /// File whose size is reported, if any.
    output: Option<&'static str>,
}

const fn case(
    scenario: &'static str,
    tool: &'static str,
    needs: &'static [&'static str],
    cmd: &'static str,
    output: Option<&'static str>,
) -> Case {
    Case {
        scenario,
        tool,
        needs,
        cmd,
        output,
    }
}

const CASES: &[Case] = &[
    case(
        "create tar.gz",
        "baler",
        &[],
        "$B -q c out.tar.gz corpus",
        Some("out.tar.gz"),
    ),
    case(
        "create tar.gz",
        "tar+gzip",
        &["tar", "gzip"],
        "tar -czf out.tar.gz corpus",
        Some("out.tar.gz"),
    ),
    case(
        "create tar.gz",
        "tar+pigz",
        &["tar", "pigz"],
        "tar -I pigz -cf out.tar.gz corpus",
        Some("out.tar.gz"),
    ),
    case(
        "extract tar.gz",
        "baler",
        &[],
        "$B -q x ref.tar.gz -o out",
        None,
    ),
    case(
        "extract tar.gz",
        "tar+gzip",
        &["tar", "gzip"],
        "mkdir out && tar -xzf ref.tar.gz -C out",
        None,
    ),
    case(
        "extract tar.gz",
        "pigz|tar",
        &["tar", "pigz"],
        "mkdir out && pigz -dc ref.tar.gz | tar -x -C out",
        None,
    ),
    case(
        "extract tar.gz",
        "bsdtar",
        &["bsdtar"],
        "mkdir out && bsdtar -xf ref.tar.gz -C out",
        None,
    ),
    case(
        "create tar.zst",
        "baler -l 1",
        &[],
        "$B -q c -l 1 out.tar.zst corpus",
        Some("out.tar.zst"),
    ),
    case(
        "create tar.zst",
        "tar+zstd -1 -T0",
        &["tar", "zstd"],
        "tar -I 'zstd -1 -T0' -cf out.tar.zst corpus",
        Some("out.tar.zst"),
    ),
    case(
        "create tar.zst",
        "baler (level 3)",
        &[],
        "$B -q c out.tar.zst corpus",
        Some("out.tar.zst"),
    ),
    case(
        "create tar.zst",
        "tar+zstd -3 -T0",
        &["tar", "zstd"],
        "tar -I 'zstd -3 -T0' -cf out.tar.zst corpus",
        Some("out.tar.zst"),
    ),
    case(
        "extract tar.zst",
        "baler",
        &[],
        "$B -q x ref.tar.zst -o out",
        None,
    ),
    case(
        "extract tar.zst",
        "tar+zstd",
        &["tar", "zstd"],
        "mkdir out && tar -I zstd -xf ref.tar.zst -C out",
        None,
    ),
    case(
        "extract tar.zst",
        "bsdtar",
        &["bsdtar"],
        "mkdir out && bsdtar -xf ref.tar.zst -C out",
        None,
    ),
    case(
        "create zip",
        "baler",
        &[],
        "$B -q c out.zip corpus",
        Some("out.zip"),
    ),
    case(
        "create zip",
        "7z -mx5 -mmt",
        &["7z"],
        "7z a -tzip -mx=5 -mmt=on out.zip corpus >/dev/null",
        Some("out.zip"),
    ),
    case("extract zip", "baler", &[], "$B -q x ref.zip -o out", None),
    case(
        "extract zip",
        "7z",
        &["7z"],
        "7z x -y -oout ref.zip >/dev/null",
        None,
    ),
    case(
        "extract zip",
        "bsdtar",
        &["bsdtar"],
        "mkdir out && bsdtar -xf ref.zip -C out",
        None,
    ),
    case(
        "extract zip",
        "unzip",
        &["unzip"],
        "unzip -q ref.zip -d out",
        None,
    ),
    case(
        "create tar.lz4",
        "baler",
        &[],
        "$B -q c out.tar.lz4 corpus",
        Some("out.tar.lz4"),
    ),
    case(
        "create tar.lz4",
        "tar+lz4 -T0",
        &["tar", "lz4"],
        "tar -I 'lz4 -T0' -cf out.tar.lz4 corpus",
        Some("out.tar.lz4"),
    ),
    case(
        "extract tar.lz4",
        "baler",
        &[],
        "$B -q x ref.tar.lz4 -o out",
        None,
    ),
    case(
        "extract tar.lz4",
        "lz4|tar",
        &["tar", "lz4"],
        "mkdir out && lz4 -dc ref.tar.lz4 | tar -x -C out",
        None,
    ),
    case(
        "extract tar.lz4",
        "bsdtar",
        &["bsdtar"],
        "mkdir out && bsdtar -xf ref.tar.lz4 -C out",
        None,
    ),
    case(
        "create tar.bz2",
        "baler",
        &[],
        "$B -q c out.tar.bz2 corpus",
        Some("out.tar.bz2"),
    ),
    case(
        "create tar.bz2",
        "tar+bzip2",
        &["tar", "bzip2"],
        "tar -cjf out.tar.bz2 corpus",
        Some("out.tar.bz2"),
    ),
    case(
        "create tar.bz2",
        "tar+pbzip2",
        &["tar", "pbzip2"],
        "tar -I pbzip2 -cf out.tar.bz2 corpus",
        Some("out.tar.bz2"),
    ),
    case(
        "create tar.bz2",
        "tar+lbzip2",
        &["tar", "lbzip2"],
        "tar -I lbzip2 -cf out.tar.bz2 corpus",
        Some("out.tar.bz2"),
    ),
    case(
        "extract tar.bz2",
        "baler",
        &[],
        "$B -q x ref.tar.bz2 -o out",
        None,
    ),
    case(
        "extract tar.bz2",
        "tar+bzip2",
        &["tar", "bzip2"],
        "mkdir out && tar -xjf ref.tar.bz2 -C out",
        None,
    ),
    case(
        "extract tar.bz2",
        "pbzip2|tar",
        &["tar", "pbzip2"],
        "mkdir out && pbzip2 -dc ref.tar.bz2 | tar -x -C out",
        None,
    ),
    case(
        "extract tar.bz2",
        "lbzip2|tar",
        &["tar", "lbzip2"],
        "mkdir out && lbzip2 -dc ref.tar.bz2 | tar -x -C out",
        None,
    ),
    case(
        "extract tar.bz2",
        "bsdtar",
        &["bsdtar"],
        "mkdir out && bsdtar -xf ref.tar.bz2 -C out",
        None,
    ),
    case(
        "create tar.xz",
        "baler",
        &[],
        "$B -q c out.tar.xz corpus",
        Some("out.tar.xz"),
    ),
    case(
        "create tar.xz",
        "tar+xz -6 -T0",
        &["tar", "xz"],
        "tar -I 'xz -6 -T0' -cf out.tar.xz corpus",
        Some("out.tar.xz"),
    ),
    case(
        "extract tar.xz",
        "baler",
        &[],
        "$B -q x ref.tar.xz -o out",
        None,
    ),
    case(
        "extract tar.xz",
        "xz -T0|tar",
        &["tar", "xz"],
        "mkdir out && xz -T0 -dc ref.tar.xz | tar -x -C out",
        None,
    ),
    case(
        "extract tar.xz",
        "bsdtar",
        &["bsdtar"],
        "mkdir out && bsdtar -xf ref.tar.xz -C out",
        None,
    ),
    case(
        "create 7z",
        "baler",
        &[],
        "$B -q c out.7z corpus",
        Some("out.7z"),
    ),
    case(
        "create 7z",
        "7z -mx5",
        &["7z"],
        "7z a -mx=5 -mmt=on out.7z corpus >/dev/null",
        Some("out.7z"),
    ),
    case("extract 7z", "baler", &[], "$B -q x ref.7z -o out", None),
    case(
        "extract 7z",
        "7z",
        &["7z"],
        "7z x -y -oout ref.7z >/dev/null",
        None,
    ),
    case(
        "extract 7z",
        "bsdtar",
        &["bsdtar"],
        "mkdir out && bsdtar -xf ref.7z -C out",
        None,
    ),
    case("extract rar", "baler", &[], "$B -q x ref.rar -o out", None),
    case(
        "extract rar",
        "unrar",
        &["unrar"],
        "mkdir out && unrar x -idq ref.rar out/",
        None,
    ),
    case(
        "extract rar",
        "bsdtar",
        &["bsdtar"],
        "mkdir out && bsdtar -xf ref.rar -C out",
        None,
    ),
    case(
        "extract solid rar",
        "baler",
        &[],
        "$B -q x ref.solid.rar -o out",
        None,
    ),
    case(
        "extract solid rar",
        "unrar",
        &["unrar"],
        "mkdir out && unrar x -idq ref.solid.rar out/",
        None,
    ),
    case(
        "extract solid rar",
        "bsdtar",
        &["bsdtar"],
        "mkdir out && bsdtar -xf ref.solid.rar -C out",
        None,
    ),
];

/// Reference archives made by the standard tools, so extraction is apples to apples.
const REFERENCES: &[(&str, &[&str], &str)] = &[
    ("ref.tar.gz", &["tar", "gzip"], "tar -czf ref.tar.gz corpus"),
    (
        "ref.tar.zst",
        &["tar", "zstd"],
        "tar -I 'zstd -3 -T0' -cf ref.tar.zst corpus",
    ),
    (
        "ref.zip",
        &["7z"],
        "7z a -tzip -mx=5 -mmt=on ref.zip corpus >/dev/null",
    ),
    (
        "ref.tar.lz4",
        &["tar", "lz4"],
        "tar -I lz4 -cf ref.tar.lz4 corpus",
    ),
    (
        "ref.tar.bz2",
        &["tar", "bzip2"],
        "tar -cjf ref.tar.bz2 corpus",
    ),
    (
        "ref.tar.xz",
        &["tar", "xz"],
        "tar -I 'xz -6 -T0' -cf ref.tar.xz corpus",
    ),
    (
        "ref.7z",
        &["7z"],
        "7z a -mx=5 -mmt=on ref.7z corpus >/dev/null",
    ),
    ("ref.rar", &["rar"], "rar a -idq -m3 ref.rar corpus"),
    (
        "ref.solid.rar",
        &["rar"],
        "rar a -idq -m3 -s ref.solid.rar corpus",
    ),
];

fn main() -> Result<()> {
    let args = Args::parse();
    let baler = fs::canonicalize(&args.baler)
        .context("baler binary not found; run `cargo build --release` first")?;
    fs::create_dir_all(&args.data)?;
    let data = fs::canonicalize(&args.data)?;
    let corpus_bytes = corpus(&data.join("corpus"), args.scale)?;
    eprintln!(
        "corpus: {:.1} MiB",
        corpus_bytes as f64 / f64::from(1 << 20)
    );

    for (name, needs, cmd) in REFERENCES {
        if !data.join(name).exists() && needs.iter().all(|t| have(t)) {
            sh(&data, &baler, cmd)?;
        }
    }

    println!("| scenario | tool | median | throughput | output |");
    println!("|---|---|---:|---:|---:|");
    for c in CASES {
        if args
            .only
            .as_ref()
            .is_some_and(|o| !c.scenario.contains(o.as_str()))
        {
            continue;
        }
        if !c.needs.iter().all(|t| have(t)) {
            continue;
        }
        if c.scenario.starts_with("extract") && !data.join(reference_for(c.scenario)).exists() {
            continue;
        }
        let mut times = Vec::new();
        for _ in 0..args.runs {
            clean(&data)?;
            let started = Instant::now();
            sh(&data, &baler, c.cmd).with_context(|| format!("{} / {}", c.scenario, c.tool))?;
            times.push(started.elapsed());
        }
        times.sort();
        let median = times[times.len() / 2];
        let size = c.output.map_or_else(String::new, |o| {
            mib(fs::metadata(data.join(o)).map_or(0, |m| m.len()))
        });
        println!(
            "| {} | {} | {:.2}s | {:.0} MiB/s | {} |",
            c.scenario,
            c.tool,
            median.as_secs_f64(),
            throughput(corpus_bytes, median),
            size
        );
    }
    clean(&data)
}

fn reference_for(scenario: &str) -> &'static str {
    match scenario {
        s if s.ends_with("tar.gz") => "ref.tar.gz",
        s if s.ends_with("tar.zst") => "ref.tar.zst",
        s if s.ends_with("tar.lz4") => "ref.tar.lz4",
        s if s.ends_with("tar.bz2") => "ref.tar.bz2",
        s if s.ends_with("tar.xz") => "ref.tar.xz",
        s if s.ends_with("7z") => "ref.7z",
        s if s.ends_with("solid rar") => "ref.solid.rar",
        s if s.ends_with("rar") => "ref.rar",
        _ => "ref.zip",
    }
}

fn sh(dir: &Path, baler: &Path, cmd: &str) -> Result<()> {
    let status = Command::new("sh")
        .arg("-c")
        .arg(cmd)
        .env("B", baler)
        .current_dir(dir)
        .stdout(Stdio::null())
        .status()?;
    if !status.success() {
        bail!("`{cmd}` failed with {status}");
    }
    Ok(())
}

fn have(tool: &str) -> bool {
    Command::new("sh")
        .arg("-c")
        .arg(format!("command -v {tool}"))
        .stdout(Stdio::null())
        .status()
        .is_ok_and(|s| s.success())
}

/// Removes every scenario output: `out` and `out.*`.
fn clean(data: &Path) -> Result<()> {
    for e in fs::read_dir(data)? {
        let name = e?.file_name();
        let name = name.to_string_lossy();
        if name != "out" && !name.starts_with("out.") {
            continue;
        }
        let p = data.join(&*name);
        if p.is_dir() {
            fs::remove_dir_all(&p)?;
        } else if p.exists() {
            fs::remove_file(&p)?;
        }
    }
    Ok(())
}

fn throughput(bytes: u64, t: Duration) -> f64 {
    bytes as f64 / f64::from(1 << 20) / t.as_secs_f64()
}

fn mib(bytes: u64) -> String {
    format!("{:.1} MiB", bytes as f64 / f64::from(1 << 20))
}

/// Deterministic corpus: many small source-like files, one large log, incompressible media.
fn corpus(root: &Path, scale: f64) -> Result<u64> {
    let marker = root.join(".complete");
    let scaled = |n: f64| (n * scale).max(1.0) as usize;
    if !marker.exists() {
        if root.exists() {
            fs::remove_dir_all(root)?;
        }
        let mut rng = Rng(0x5eed);
        let words = [
            "fn", "let", "mut", "impl", "struct", "self", "match", "Some", "None", "Ok", "Err",
            "return", "archive", "entry", "stream", "buffer", "parallel", "=>", "{", "}", "(", ")",
            ";", "&",
        ];
        for i in 0..scaled(20_000.0) {
            let dir = root.join(format!("tree/mod{:03}/sub{}", i % 200, i % 7));
            fs::create_dir_all(&dir)?;
            let target = 512 + rng.below(32 * 1024);
            let mut text = String::with_capacity(target + 16);
            while text.len() < target {
                text.push_str(words[rng.below(words.len())]);
                text.push(if rng.below(12) == 0 { '\n' } else { ' ' });
            }
            fs::write(dir.join(format!("file{i}.rs")), text)?;
        }
        fs::create_dir_all(root.join("logs"))?;
        let mut log = std::io::BufWriter::new(fs::File::create(root.join("logs/big.log"))?);
        let levels = ["INFO", "DEBUG", "WARN", "ERROR"];
        let mut written = 0;
        let mut t = 1_700_000_000u64;
        while written < scaled(256.0 * 1_048_576.0) {
            t += rng.below(5) as u64;
            let line = format!(
                "{t} {} worker-{} request id={} path=/api/v1/items/{} took={}ms\n",
                levels[rng.below(4)],
                rng.below(32),
                rng.next(),
                rng.below(10_000),
                rng.below(900)
            );
            log.write_all(line.as_bytes())?;
            written += line.len();
        }
        log.flush()?;
        fs::create_dir_all(root.join("media"))?;
        let mut media = std::io::BufWriter::new(fs::File::create(root.join("media/random.bin"))?);
        for _ in 0..scaled(64.0 * 131_072.0) {
            media.write_all(&rng.next().to_le_bytes())?;
        }
        media.flush()?;
        fs::write(&marker, "")?;
    }
    Ok(dir_size(root)?)
}

fn dir_size(p: &Path) -> std::io::Result<u64> {
    let mut total = 0;
    for e in fs::read_dir(p)? {
        let e = e?;
        let m = e.metadata()?;
        total += if m.is_dir() {
            dir_size(&e.path())?
        } else {
            m.len()
        };
    }
    Ok(total)
}

struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }

    fn below(&mut self, n: usize) -> usize {
        (self.next() % n as u64) as usize
    }
}
