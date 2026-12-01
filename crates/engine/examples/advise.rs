//! Prints the format advisor's predictions: `cargo run --release --example advise -- PATH...`

use std::{path::PathBuf, time::Instant};

use baler_core::Level;
use baler_engine::Engine;

fn main() {
    let inputs: Vec<PathBuf> = std::env::args_os().skip(1).map(PathBuf::from).collect();
    let started = Instant::now();
    let advised = Engine::default()
        .advise(&inputs, Level::Default)
        .expect("advise");
    println!(
        "{} entries, {} bytes, sampled {} in {:.3}s",
        advised.entries,
        advised.bytes,
        advised.sampled,
        started.elapsed().as_secs_f64()
    );
    for a in &advised.formats {
        println!(
            "{:<8} {:>12} {:>8.3}s enc={}",
            a.extension,
            a.size,
            a.time.as_secs_f64(),
            a.encryption
        );
    }
}
