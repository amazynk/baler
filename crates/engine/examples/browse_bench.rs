//! Times the browse API as the GUI uses it: open an archive (or one nested in it), index
//! it, and list the top level.
//!
//! `cargo run --release -p baler-engine --example browse_bench -- <archive> [nested-entry]...`
//!
//! Prints wall-clock times per step; for stable numbers run it under
//! `perf stat -e instructions:u` with the archive on tmpfs.

use std::{sync::Arc, time::Instant};

use baler_core::{ArchivePath, NoProgress, Progress};
use baler_engine::{Engine, Location};

fn main() {
    let mut args = std::env::args().skip(1);
    let file = args
        .next()
        .expect("usage: browse_bench <archive> [nested]...");
    let mut location = Location::new(file);
    for nested in args {
        location = location.join(ArchivePath::new(&nested).expect("a valid entry path"));
    }
    let progress: Arc<dyn Progress> = Arc::new(NoProgress);
    let engine = Engine::default();
    let started = Instant::now();
    let archive = engine
        .open_location(&location, &progress)
        .expect("open the location");
    let opened = started.elapsed();
    let mut seen = 0u64;
    let index = archive
        .index(&progress, &mut |_| seen += 1)
        .expect("index the archive");
    let indexed = started.elapsed();
    let top = index.children(None).len();
    println!(
        "open {:.1} ms, index {:.1} ms ({} entries, {seen} reported, {top} at the top), layers {:?}",
        opened.as_secs_f64() * 1e3,
        indexed.saturating_sub(opened).as_secs_f64() * 1e3,
        index.entries.len(),
        archive.layers(),
    );
}
