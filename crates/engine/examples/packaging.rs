//! Regenerates the desktop-integration files under `packaging/` from the engine's file-type
//! table (`baler_engine::platform::filetypes`).
//!
//! ```text
//! cargo run -p baler-engine --example packaging            # rewrite the files
//! cargo run -p baler-engine --example packaging -- --check # fail if any is stale
//! ```

use std::{fs, path::Path, process::ExitCode};

use baler_engine::platform::filetypes;

fn main() -> ExitCode {
    let check = std::env::args().any(|a| a == "--check");
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    let mut stale = Vec::new();
    for (rel, content) in filetypes::packaging_files(&root) {
        let path = root.join(&rel);
        let current = fs::read_to_string(&path).unwrap_or_default();
        if current == content {
            continue;
        }
        if check {
            stale.push(rel);
        } else if let Err(e) = fs::write(&path, content) {
            eprintln!("packaging: writing {rel}: {e}");
            return ExitCode::FAILURE;
        } else {
            eprintln!("packaging: wrote {rel}");
        }
    }
    if stale.is_empty() {
        ExitCode::SUCCESS
    } else {
        eprintln!(
            "packaging: out of date: {}; run `cargo run -p baler-engine --example packaging`",
            stale.join(", ")
        );
        ExitCode::FAILURE
    }
}
