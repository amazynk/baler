//! The `baler` binary: the command line, or the GUI with `--gui` (see `baler_cli::main`).

fn main() -> std::process::ExitCode {
    baler_cli::main(baler_cli::Start::Auto)
}
