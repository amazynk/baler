//! Calibrates the format advisor: for each input set, asks for advice, then creates every
//! advised format for real and prints predicted against measured size and time.
//!
//! `cargo run --release -p baler-engine --example advise_calibrate -- <out-dir> <input>...`
//!
//! Each `<input>` is one input set (a file or directory). Run it on a quiet machine with the
//! inputs and `<out-dir>` on tmpfs: times are wall clock, best of `BALER_RUNS` (default 1)
//! for the real runs. The `time ratio` column is what `time_factor` in `advise.rs` should
//! absorb; `size err` is the prediction error.

use std::{
    path::PathBuf,
    time::{Duration, Instant},
};

use baler_core::{Level, NoProgress};
use baler_engine::{CreateOptions, Engine};

fn main() {
    let mut args = std::env::args_os().skip(1).map(PathBuf::from);
    let out_dir = args
        .next()
        .expect("usage: advise_calibrate <out-dir> <input>...");
    let runs: u32 = std::env::var("BALER_RUNS")
        .ok()
        .and_then(|r| r.parse().ok())
        .unwrap_or(1);
    let engine = Engine::default();
    std::fs::create_dir_all(&out_dir).expect("output directory");
    println!(
        "{:<12} {:<8} {:>12} {:>12} {:>8} {:>9} {:>9} {:>7}",
        "set", "format", "predicted", "actual", "size err", "pred s", "real s", "ratio"
    );
    for input in args {
        let set = input
            .file_name()
            .map_or_else(String::new, |n| n.to_string_lossy().into_owned());
        let started = Instant::now();
        let advised = engine
            .advise(std::slice::from_ref(&input), Level::Default)
            .expect("advice");
        let advice_took = started.elapsed();
        for advice in &advised.formats {
            let out = out_dir.join(format!("calibrate.{}", advice.extension));
            let mut best = Duration::MAX;
            let mut size = 0;
            for _ in 0..runs {
                let _ = std::fs::remove_file(&out);
                let started = Instant::now();
                let created = engine
                    .create(
                        &out,
                        std::slice::from_ref(&input),
                        &CreateOptions {
                            layers: Some(advice.layers.clone()),
                            ..CreateOptions::default()
                        },
                        &NoProgress,
                    )
                    .expect("create");
                best = best.min(started.elapsed());
                size = created.bytes_out;
            }
            let _ = std::fs::remove_file(&out);
            println!(
                "{:<12} {:<8} {:>12} {:>12} {:>+7.1}% {:>9.3} {:>9.3} {:>7.2}",
                set,
                advice.extension,
                advice.size,
                size,
                (advice.size as f64 / size as f64 - 1.0) * 100.0,
                advice.time.as_secs_f64(),
                best.as_secs_f64(),
                best.as_secs_f64() / advice.time.as_secs_f64().max(1e-9),
            );
        }
        println!(
            "{set}: {} bytes in {} entries, {} sampled, advice took {:.3}s",
            advised.bytes,
            advised.entries,
            advised.sampled,
            advice_took.as_secs_f64()
        );
    }
}
