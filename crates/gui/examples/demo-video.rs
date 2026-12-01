//! Renders the demo video's frames: see `baler_gui::demo` and `scripts/demo-video.sh`.

use std::process::ExitCode;

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match baler_gui::demo::run(&args) {
        Ok(_) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("demo-video: {e}");
            ExitCode::FAILURE
        }
    }
}
