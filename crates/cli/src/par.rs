//! `baler par`: PAR2 recovery data (create, verify, repair).

use std::{path::PathBuf, time::Instant};

use anyhow::{Context, Result, bail};
use baler_engine::{Engine, RecoveryFileState, RecoveryOptions, RecoveryReport, Redundancy};
use clap::{Args, Subcommand};
use indicatif::HumanBytes;

use crate::{Bar, parse_size, rate};

#[derive(Args)]
pub(crate) struct ParArgs {
    #[command(subcommand)]
    command: ParCommand,
}

#[derive(Subcommand)]
enum ParCommand {
    /// Write `FILE.par2` and `FILE.vol000+NN.par2` protecting the files (PAR2 2.0, which
    /// `par2cmdline`, `MultiPar` and `QuickPar` read).
    #[command(visible_alias = "c")]
    Create(ParCreateArgs),
    /// Check the files of a recovery set against it.
    #[command(visible_alias = "v")]
    Verify(ParFileArgs),
    /// Rebuild damaged or missing files of a recovery set.
    #[command(visible_alias = "r")]
    Repair(ParFileArgs),
}

#[derive(Args)]
struct ParCreateArgs {
    #[arg(required = true)]
    files: Vec<PathBuf>,
    /// Recovery data: a percentage of the input (`10%`) or a number of recovery slices.
    #[arg(short, long, default_value = "10%", value_parser = parse_redundancy)]
    redundancy: Redundancy,
    /// Slice (block) size, a multiple of 4 (e.g. 64K); about 2000 slices by default.
    #[arg(short, long, value_parser = parse_size)]
    slice_size: Option<u64>,
    /// The index file to write (default: `<first file>.par2`).
    #[arg(short, long)]
    output: Option<PathBuf>,
    /// Replace existing recovery files.
    #[arg(short, long)]
    force: bool,
}

#[derive(Args)]
struct ParFileArgs {
    /// Any `.par2` file of the set; the others next to it are read too.
    par2: PathBuf,
}

/// `10%` (also `2.5%`) or a slice count.
pub(crate) fn parse_redundancy(s: &str) -> Result<Redundancy, String> {
    let s = s.trim();
    if let Some(p) = s.strip_suffix('%') {
        let p: f64 = p
            .trim()
            .parse()
            .map_err(|_| format!("invalid percentage `{s}`"))?;
        if !(p > 0.0 && p <= 1000.0) {
            return Err(format!(
                "the percentage must be above 0 and at most 1000, not `{s}`"
            ));
        }
        Ok(Redundancy::Percent(p))
    } else {
        let n: u32 = s
            .parse()
            .map_err(|_| format!("`{s}` is neither a percentage (10%) nor a slice count"))?;
        if n == 0 {
            return Err("at least one recovery slice".into());
        }
        Ok(Redundancy::Blocks(n))
    }
}

pub(crate) fn par(engine: &Engine, quiet: bool, a: ParArgs) -> Result<()> {
    match a.command {
        ParCommand::Create(c) => {
            let opts = RecoveryOptions {
                redundancy: c.redundancy,
                slice_size: c.slice_size,
                output: c.output,
                overwrite: c.force,
            };
            let bar = Bar::new(quiet, "recovery data");
            let started = Instant::now();
            let done = engine
                .create_recovery(&c.files, &opts, &*bar)
                .context("creating recovery data")?;
            bar.finish();
            if !quiet {
                let bytes_in: u64 = c
                    .files
                    .iter()
                    .filter_map(|f| std::fs::metadata(f).ok())
                    .map(|m| m.len())
                    .sum();
                print_created(&done);
                eprintln!("  {}", rate(bytes_in, started.elapsed()).trim_start());
            }
            Ok(())
        }
        ParCommand::Verify(f) => {
            let bar = Bar::new(quiet, &f.par2.display().to_string());
            let report = engine
                .verify_recovery(&f.par2, &*bar)
                .with_context(|| format!("verifying `{}`", f.par2.display()))?;
            bar.finish();
            print_report(&report, quiet);
            if report.is_complete() {
                Ok(())
            } else if report.is_repairable() {
                bail!(
                    "damaged; repair with `baler par repair {}`",
                    f.par2.display()
                )
            } else {
                bail!(
                    "damaged beyond repair: {} slices are bad and only {} recovery slices are intact",
                    report.bad_slices,
                    report.recovery_slices
                )
            }
        }
        ParCommand::Repair(f) => {
            let bar = Bar::new(quiet, &f.par2.display().to_string());
            let report = engine
                .repair(&f.par2, &*bar)
                .with_context(|| format!("repairing `{}`", f.par2.display()))?;
            bar.finish();
            print_report(&report, quiet);
            if !quiet {
                let repaired = report
                    .files
                    .iter()
                    .filter(|f| f.state == RecoveryFileState::Repaired)
                    .count();
                if repaired == 0 {
                    eprintln!("nothing to repair");
                } else {
                    eprintln!("repaired {repaired} file(s)");
                }
            }
            Ok(())
        }
    }
}

pub(crate) fn print_created(done: &baler_engine::RecoveryCreated) {
    eprintln!(
        "{} + {}  {} recovery slices of {} for {} slices ({})",
        done.index.display(),
        done.volumes
            .iter()
            .map(|v| v
                .file_name()
                .unwrap_or_default()
                .to_string_lossy()
                .into_owned())
            .collect::<Vec<_>>()
            .join(", "),
        done.recovery_slices,
        HumanBytes(done.slice_size),
        done.source_slices,
        HumanBytes(done.bytes_out),
    );
}

fn print_report(r: &RecoveryReport, quiet: bool) {
    if quiet {
        return;
    }
    for f in &r.files {
        let state = match f.state {
            RecoveryFileState::Complete => "ok".to_owned(),
            RecoveryFileState::Missing => "MISSING".to_owned(),
            RecoveryFileState::Damaged if f.found_slices > 0 => format!(
                "DAMAGED ({} of {} slices, {} moved)",
                f.bad_slices, f.slices, f.found_slices
            ),
            RecoveryFileState::Damaged => {
                format!("DAMAGED ({} of {} slices)", f.bad_slices, f.slices)
            }
            RecoveryFileState::Repaired => "repaired".to_owned(),
        };
        println!("{state:>28}  {}", f.name);
    }
    let found = if r.found_slices > 0 {
        format!(" ({} more found at other offsets)", r.found_slices)
    } else {
        String::new()
    };
    eprintln!(
        "{} files, {} slices of {}; {} bad{found}, {} recovery slices available",
        r.files.len(),
        r.source_slices,
        HumanBytes(r.slice_size),
        r.bad_slices,
        r.recovery_slices
    );
}
