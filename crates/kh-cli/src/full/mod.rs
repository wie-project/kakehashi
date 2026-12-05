//! The Linux build of `kh`: run guests, manage the bottle, install tools.

mod commands;

use std::path::PathBuf;
use std::process::ExitCode;

use anyhow::Result;
use clap::{Parser, Subcommand};
use tracing_subscriber::EnvFilter;

#[derive(Debug, Parser)]
#[command(name = "kh")]
#[command(about = "Kakehashi — run macOS ARM64 binaries on Linux aarch64")]
#[command(long_about = "\
Userspace macOS translation layer for Linux ARM64 (no JIT).\n\
\n\
Commands: run | bottle | import | install | env.\n\
Env: KAKEHASHI_LOG, KAKEHASHI_ROOT, KAKEHASHI_CONFIG_DIR, KAKEHASHI_DATA_DIR,\n\
     KAKEHASHI_CACHE_DIR, KAKEHASHI_FORCE_DOWNLOAD,\n\
     KAKEHASHI_LIBSYSTEM,\n\
     KAKEHASHI_XCODE_TOOLS_VERSION.\
")]
struct Cli {
    /// Increase log verbosity (repeatable). Overrides `KAKEHASHI_LOG` when set.
    #[arg(short, long, action = clap::ArgAction::Count, global = true)]
    verbose: u8,

    /// Emit JSON where supported.
    #[arg(long, global = true)]
    json: bool,

    #[command(subcommand)]
    command: Command,
}

#[derive(Debug, Subcommand)]
enum Command {
    /// Run a guest program (Mach-O under the translator; host ELF bridges natively).
    Run {
        /// Guest or host path (bare names search the bottle PATH).
        path: PathBuf,

        /// Bottle root (also `KAKEHASHI_ROOT`).
        #[arg(long)]
        root: Option<PathBuf>,

        /// Cap translated syscalls (micro default 65536).
        #[arg(long)]
        max_syscalls: Option<usize>,

        /// Expected process exit code (micro gate; default 0).
        #[arg(long, default_value_t = 0)]
        expect_code: i32,

        /// Guest page size (4096 or 16384; default 16384).
        #[arg(long, value_name = "BYTES")]
        guest_page_size: Option<u32>,

        /// Map and plan only; do not jump to entry.
        #[arg(long)]
        dry_load: bool,

        /// Exit with the guest's own status (used by nested spawns; ignores --expect-code).
        #[arg(long, hide = true)]
        passthrough_exit: bool,

        /// Guest argv after the program name.
        #[arg(trailing_var_arg = true, allow_hyphen_values = true)]
        guest_args: Vec<String>,
    },

    /// Manage the single macOS-like bottle (create / ensure / destroy / status).
    Bottle {
        #[command(subcommand)]
        action: BottleAction,
    },

    /// Optional: put bottle `sh`/`bash`/`zsh`/`git`/… in front of the host ones.
    ///
    /// Creates `host-bin` wrappers and prints the `export PATH=…` line. Nothing
    /// else touches your PATH or shell files unless you pass `--profile`.
    Env {
        /// Also wrap `cc`, `clang`, `make`, `cargo` and `rustc`. These shadow the
        /// host toolchain, so Linux builds (`cargo install`) can break.
        #[arg(long)]
        build_tools: bool,

        /// Add the PATH line to `~/.profile`, `~/.bashrc` and `~/.zshrc`.
        #[arg(long)]
        profile: bool,

        /// Remove the wrappers and the PATH lines an earlier `kh` added.
        #[arg(long, conflicts_with_all = ["build_tools", "profile"])]
        remove: bool,
    },

    /// Install the macOS system files made by `kh pack` into the bottle.
    ///
    /// On a Mac: `kh pack` writes an archive to ~/Downloads. Copy it here and
    /// run `kh import <archive>`; the bottle is created first if there is none.
    Import {
        /// The archive from `kh pack`, or a directory that already holds
        /// `bin`, `sbin`, `usr/bin` (and `usr/lib/zsh`).
        path: PathBuf,

        /// Create the bottle without asking when there is none.
        #[arg(long, short = 'y')]
        yes: bool,
    },

    /// Install an optional guest tool into the bottle at a real macOS path.
    ///
    /// `kh install xcode-tools` → Apple CLT (public swscan) → Apple `git`.
    Install {
        /// Package name (`xcode-tools` / `clt` / `git`) or `list`.
        package: String,
    },
}

#[derive(Debug, Subcommand)]
enum BottleAction {
    /// Create the bottle (fails if one is already registered).
    Create {
        /// Bottle directory (default: `$XDG_DATA_HOME/kakehashi/bottle`).
        ///
        /// The directory name is arbitrary — rename freely; the registry stores
        /// the absolute path.
        #[arg(long, short = 'p')]
        path: Option<PathBuf>,
        /// Guest `libSystem.B.dylib` (or `libkh_libsystem.dylib`) to install under
        /// `usr/lib/`. When omitted: `KAKEHASHI_LIBSYSTEM` → next to `kh` →
        /// Cargo `target/` / crate `resources/` → freestanding dylib embedded in
        /// `kh-runtime` (crates.io / `cargo install` path).
        #[arg(long)]
        libsystem: Option<PathBuf>,
        /// Create the skeleton only (no libSystem install).
        #[arg(long)]
        skip_libsystem: bool,
    },
    /// Create the bottle if missing; otherwise refresh libSystem in place.
    ///
    /// Preferred for Docker/dev loops (no hand-made `.tmp-bottle`, no destroy
    /// between libSystem rebuilds). Discovery order matches `create`.
    Ensure {
        /// Bottle directory when none is registered yet (same default as create).
        #[arg(long, short = 'p')]
        path: Option<PathBuf>,
        /// Guest dylib to install / refresh (see `create --libsystem`).
        #[arg(long)]
        libsystem: Option<PathBuf>,
        /// Do not install or refresh libSystem.
        #[arg(long)]
        skip_libsystem: bool,
    },
    /// Delete the registered bottle (prompts for y/N unless `--yes`).
    Destroy {
        /// Skip interactive confirmation.
        #[arg(long, short = 'y')]
        yes: bool,
    },
    /// Print the registered bottle path.
    Path,
    /// Show bottle registration status.
    Status,
}

fn init_tracing(verbose: u8) {
    let filter = match verbose {
        0 => EnvFilter::try_from_env("KAKEHASHI_LOG").unwrap_or_else(|_| EnvFilter::new("warn")),
        1 => EnvFilter::new("info"),
        2 => EnvFilter::new("debug"),
        _ => EnvFilter::new("trace"),
    };
    drop(
        tracing_subscriber::fmt()
            .with_env_filter(filter)
            .with_writer(std::io::stderr)
            .try_init(),
    );
}

pub(crate) fn main() -> ExitCode {
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            let code = commands::util::exit_code_for(&err);
            eprintln!("error: {err:#}");
            ExitCode::from(code)
        }
    }
}

fn run() -> Result<()> {
    if let Some(name) = commands::env::invoked_wrapper_name() {
        init_tracing(0);
        return commands::run::run_wrapper(&name);
    }

    let cli = Cli::parse();
    init_tracing(cli.verbose);

    match cli.command {
        Command::Run {
            path,
            root,
            max_syscalls,
            expect_code,
            guest_page_size,
            dry_load,
            passthrough_exit,
            guest_args,
        } => commands::run::run(&commands::run::RunArgs {
            path: &path,
            root: root.as_deref(),
            // Large trees (tens of thousands of files) need multi-million traps;
            // 65k was only enough for micro fixtures / single-file 7zz.
            max_syscalls: max_syscalls.unwrap_or(50_000_000),
            expect_code,
            guest_page_size,
            dry_load,
            guest_args: &guest_args,
            json: cli.json,
            passthrough_exit,
        }),
        Command::Env {
            build_tools,
            profile,
            remove,
        } => {
            if remove {
                commands::env::remove(cli.json)
            } else {
                commands::env::run(&commands::env::EnvArgs {
                    build_tools,
                    profile,
                    json: cli.json,
                })
            }
        }
        Command::Import { path, yes } => commands::import::run(&commands::import::ImportArgs {
            path: &path,
            yes,
            json: cli.json,
        }),
        Command::Install { package } => {
            commands::install::require_package(&package)?;
            commands::install::run(&commands::install::InstallArgs {
                package: &package,
                json: cli.json,
            })
        }
        Command::Bottle { action } => {
            let cmd = match &action {
                BottleAction::Create {
                    path,
                    libsystem,
                    skip_libsystem,
                } => commands::bottle::BottleCmd::Create {
                    path: path.as_deref(),
                    libsystem: libsystem.as_deref(),
                    skip_libsystem: *skip_libsystem,
                },
                BottleAction::Ensure {
                    path,
                    libsystem,
                    skip_libsystem,
                } => commands::bottle::BottleCmd::Ensure {
                    path: path.as_deref(),
                    libsystem: libsystem.as_deref(),
                    skip_libsystem: *skip_libsystem,
                },
                BottleAction::Destroy { yes } => commands::bottle::BottleCmd::Destroy { yes: *yes },
                BottleAction::Path => commands::bottle::BottleCmd::Path,
                BottleAction::Status => commands::bottle::BottleCmd::Status,
            };
            commands::bottle::run(&cmd, cli.json)
        }
    }
}
