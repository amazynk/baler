//! The windowed Windows build, shipped as `baler.exe` beside the console build renamed
//! `baler.com` (a command prompt runs `baler.com` for `baler`; Explorer, file associations
//! and shortcuts run `baler.exe`). It opens the GUI unless `--cli` comes first.

// No console window behind the GUI (release builds; debug keeps it for logs).
#![cfg_attr(all(windows, not(debug_assertions)), windows_subsystem = "windows")]

fn main() -> std::process::ExitCode {
    baler_cli::main(baler_cli::Start::Gui)
}
