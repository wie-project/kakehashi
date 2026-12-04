//! `kh` — Kakehashi CLI.
//!
//! On Linux aarch64 it is the full tool (run guests, manage the bottle,
//! `kh import`). On macOS only `kh pack` exists; it bundles the system tree the
//! Linux side needs. [`pack`] is shared by both.

mod pack;

#[cfg(target_os = "linux")]
mod full;
#[cfg(target_os = "macos")]
mod mac;

use std::process::ExitCode;

fn main() -> ExitCode {
    #[cfg(target_os = "linux")]
    return full::main();
    #[cfg(target_os = "macos")]
    return mac::main();
    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    {
        eprintln!("kh runs on Linux aarch64 (run guests) and macOS (kh pack) only");
        ExitCode::FAILURE
    }
}
