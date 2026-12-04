//! The macOS build of `kh`: it only packs the system tree for the Linux side.
//!
//! `cargo install kakehashi` on a Mac gives this binary. Running guests needs
//! Linux aarch64, so none of the runtime is compiled here.

use std::path::{Path, PathBuf};
use std::process::{Command as Process, ExitCode};

use anyhow::{Context, Result, bail};
use clap::{Parser, Subcommand};

use crate::pack::{self, Manifest};

/// Oldest macOS whose system tree the runtime is built against.
const MIN_MACOS_MAJOR: u32 = 26;

#[derive(Debug, Parser)]
#[command(name = "kh")]
#[command(
    about = "Kakehashi — on macOS this packs the system files that the Linux side needs",
    long_about = "Kakehashi runs macOS ARM64 binaries on Linux aarch64. This is the macOS build: \
        it only has `kh pack`, which bundles /bin, /sbin, /usr/bin and /usr/lib/zsh into one \
        archive to copy to the Linux machine, where `kh import <archive>` installs it."
)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Debug, Subcommand)]
enum Command {
    /// Bundle /bin, /sbin, /usr/bin and /usr/lib/zsh into one archive.
    ///
    /// The archive goes to ~/Downloads unless `--output` says otherwise. Copy it
    /// to the Linux machine and run `kh import <archive>` there.
    Pack {
        /// File or directory to write to (default: ~/Downloads).
        #[arg(short, long)]
        output: Option<PathBuf>,

        /// Pack even when macOS is older than 26.
        #[arg(long)]
        force: bool,

        /// Read the trees from this directory instead of `/` (for testing).
        #[arg(long, hide = true, default_value = "/")]
        source: PathBuf,
    },
}

pub(crate) fn main() -> ExitCode {
    let cli = Cli::parse();
    let result = match cli.command {
        Command::Pack {
            output,
            force,
            source,
        } => pack_cmd(output.as_deref(), force, &source),
    };
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            eprintln!("error: {err:#}");
            ExitCode::FAILURE
        }
    }
}

fn sw_vers(flag: &str) -> Result<String> {
    let out = Process::new("sw_vers")
        .arg(flag)
        .output()
        .context("run sw_vers")?;
    if !out.status.success() {
        bail!("sw_vers {flag} failed");
    }
    Ok(String::from_utf8_lossy(&out.stdout).trim().to_owned())
}

fn major_of(version: &str) -> Option<u32> {
    version.split('.').next()?.parse().ok()
}

/// Where the archive goes: `output` as given, or a named file in a directory.
fn archive_path(output: Option<&Path>, macos: &str) -> Result<PathBuf> {
    let name = format!("kakehashi-prefix-macos{macos}-arm64.tar.gz");
    let dir = match output {
        Some(p) if !p.is_dir() => return Ok(p.to_path_buf()),
        Some(p) => p.to_path_buf(),
        None => {
            let home = std::env::var_os("HOME").context("HOME is not set; pass --output")?;
            Path::new(&home).join("Downloads")
        }
    };
    if !dir.is_dir() {
        bail!("{} is not a directory; pass --output", dir.display());
    }
    Ok(dir.join(name))
}

fn pack_cmd(output: Option<&Path>, force: bool, source: &Path) -> Result<()> {
    if std::env::consts::ARCH != "aarch64" {
        bail!(
            "this Mac reports {}; Kakehashi needs an Apple Silicon Mac (and this tool \
             built for it, not run under Rosetta)",
            std::env::consts::ARCH
        );
    }
    let macos = sw_vers("-productVersion")?;
    let build = sw_vers("-buildVersion").unwrap_or_else(|_| "unknown".to_owned());
    match major_of(&macos) {
        Some(m) if m >= MIN_MACOS_MAJOR => {}
        _ if force => {
            eprintln!("warning: macOS {macos} is older than {MIN_MACOS_MAJOR}; continuing");
        }
        _ => bail!(
            "macOS {macos} is older than {MIN_MACOS_MAJOR}; the runtime targets macOS \
             {MIN_MACOS_MAJOR}+ system files (--force to pack anyway)"
        ),
    }

    let out = archive_path(output, &macos)?;
    eprintln!("packing macOS {macos} ({build}) → {}", out.display());
    let host = Manifest {
        macos,
        build,
        arch: "arm64".to_owned(),
    };
    let stats = pack::create_archive(source, &out, &host, |m| eprintln!("  {m}"))?;

    for line in stats.skipped.iter().take(10) {
        eprintln!("  skipped {line}");
    }
    if stats.skipped.len() > 10 {
        eprintln!(
            "  … and {} more skipped",
            stats.skipped.len().saturating_sub(10)
        );
    }
    let size = std::fs::metadata(&out).map_or(0, |m| m.len());
    println!(
        "{}\n  {} files, {} symlinks, {} of data → {} on disk",
        out.display(),
        stats.files,
        stats.links,
        pack::human_bytes(stats.bytes),
        pack::human_bytes(size)
    );
    println!();
    println!("Next: copy that file to the Linux aarch64 machine and run");
    println!(
        "  kh import {}",
        out.file_name().map_or_else(
            || "<archive>".to_owned(),
            |n| n.to_string_lossy().into_owned()
        )
    );
    println!();
    println!("The archive holds Apple's own binaries: keep it for your own machines and");
    println!("do not share it.");
    Ok(())
}
