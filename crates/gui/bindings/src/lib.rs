//! The Slint UI of baler-gui, compiled from `crates/gui/ui` by the build script.
//!
//! This crate holds only generated code, so `baler-gui` itself keeps the
//! workspace-wide `forbid(unsafe_code)`.

#[allow(
    missing_debug_implementations,
    unreachable_pub,
    clippy::all,
    clippy::pedantic
)]
mod generated {
    slint::include_modules!();
}

pub use generated::*;

/// The `.po` translations as a table for strings built on the Rust side (see `build.rs`).
pub mod catalog {
    /// One catalogue entry: the msgid and its forms.
    pub type Entry = (&'static str, &'static [&'static str]);
    include!(concat!(env!("OUT_DIR"), "/catalog.rs"));
}
