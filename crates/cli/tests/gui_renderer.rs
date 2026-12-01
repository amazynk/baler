//! The GPU renderer falls back to software drawing when it can't be used. These start the
//! real binary, so they need an X display (e.g. `Xvfb :99 &` and `DISPLAY=:99`); without
//! one they are skipped. GPU failures are forced through wgpu's own environment: a backend
//! the platform does not have (`WGPU_BACKEND=dx12` on Linux), with `SLINT_WGPU_CPU=1` so
//! Slint's adapter check passes and the failure only shows once the window opens.

#![cfg(all(feature = "gui", unix, not(target_os = "macos")))]

use std::{
    io::Read,
    process::{Command, Stdio},
    time::{Duration, Instant},
};

/// Runs `baler --gui --mock` until its first frame (`BALER_TRACE_STARTUP=quit`); returns
/// whether it exited successfully, and its stderr. `None` without a display.
fn run(envs: &[(&str, &str)]) -> Option<(bool, String)> {
    if std::env::var_os("DISPLAY").is_none() {
        eprintln!("skipped: no DISPLAY (run under Xvfb)");
        return None;
    }
    let home = tempfile::tempdir().unwrap();
    let mut child = Command::new(env!("CARGO_BIN_EXE_baler"))
        .args(["--gui", "--mock"])
        .env("BALER_TRACE_STARTUP", "quit")
        .env("XDG_CONFIG_HOME", home.path())
        .env("XDG_DATA_HOME", home.path())
        .env_remove("WAYLAND_DISPLAY")
        .env_remove("SLINT_BACKEND")
        .env_remove("BALER_RENDERER")
        .env_remove("WGPU_BACKEND")
        .env_remove("SLINT_WGPU_CPU")
        .envs(envs.iter().copied())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let mut stderr = child.stderr.take().unwrap();
    let reader = std::thread::spawn(move || {
        let mut text = String::new();
        let _ = stderr.read_to_string(&mut text);
        text
    });
    let deadline = Instant::now() + Duration::from_secs(180);
    let status = loop {
        if let Some(status) = child.try_wait().unwrap() {
            break status;
        }
        if Instant::now() > deadline {
            let _ = child.kill();
            panic!("baler --gui did not show a frame within 3 minutes");
        }
        std::thread::sleep(Duration::from_millis(50));
    };
    Some((status.success(), reader.join().unwrap()))
}

#[test]
fn late_gpu_failure_restarts_with_software() {
    let Some((ok, log)) = run(&[("SLINT_WGPU_CPU", "1"), ("WGPU_BACKEND", "dx12")]) else {
        return;
    };
    assert!(ok, "{log}");
    assert!(
        log.contains("restarting with the software renderer"),
        "{log}"
    );
    assert!(log.contains("first frame rendered (software)"), "{log}");
}

#[test]
fn no_gpu_adapter_uses_software() {
    let Some((ok, log)) = run(&[("WGPU_BACKEND", "dx12")]) else {
        return;
    };
    assert!(ok, "{log}");
    assert!(!log.contains("restarting"), "{log}");
    assert!(log.contains("first frame rendered (software)"), "{log}");
}

#[test]
fn software_on_request() {
    let Some((ok, log)) = run(&[("BALER_RENDERER", "software")]) else {
        return;
    };
    assert!(ok, "{log}");
    assert!(log.contains("first frame rendered (software)"), "{log}");
    assert!(!log.contains("graphics context ready"), "{log}");
}

#[test]
fn gpu_mode_reports_instead_of_falling_back() {
    let Some((ok, log)) = run(&[
        ("BALER_RENDERER", "gpu"),
        ("SLINT_WGPU_CPU", "1"),
        ("WGPU_BACKEND", "dx12"),
    ]) else {
        return;
    };
    assert!(!ok, "{log}");
    assert!(!log.contains("restarting"), "{log}");
    assert!(log.contains("BALER_RENDERER=software"), "{log}");
}
