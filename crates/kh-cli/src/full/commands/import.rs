//! `kh import` — install the system tree packed by `kh pack` on a Mac.

use std::io::{self, IsTerminal, Write};
use std::path::{Path, PathBuf};

use anyhow::{Context, Result, bail};
use kh_runtime::bottle::{self, CreateOptions};
use serde_json::json;

use crate::pack::{self, Manifest, Stats};

/// Arguments for `kh import <path>`.
pub(crate) struct ImportArgs<'a> {
    /// The archive from `kh pack`, or a directory that already holds the trees.
    pub path: &'a Path,
    /// Create the bottle without asking when there is none.
    pub yes: bool,
    pub json: bool,
}

/// Installs the prefix into the bottle, offering to create the bottle first.
pub(crate) fn run(args: &ImportArgs<'_>) -> Result<()> {
    if !args.path.exists() {
        bail!("{} does not exist", args.path.display());
    }
    let from_dir = args.path.is_dir();
    // Check the archive before touching the bottle.
    let manifest = if from_dir {
        None
    } else {
        let m = pack::read_manifest(args.path)?;
        if m.arch != "arm64" {
            bail!(
                "the archive is for {}, but the runtime needs the arm64 system files of an \
                 Apple Silicon Mac",
                m.arch
            );
        }
        Some(m)
    };

    let root = locate_bottle(args)?;
    let say = |m: &str| {
        if !args.json {
            eprintln!("  {m}");
        }
    };
    if !args.json {
        match &manifest {
            Some(Manifest { macos, build, .. }) => {
                eprintln!("importing macOS {macos} ({build}) into {}", root.display());
            }
            None => eprintln!("importing {} into {}", args.path.display(), root.display()),
        }
    }
    let stats = if from_dir {
        pack::import_dir(args.path, &root, say)?
    } else {
        pack::extract_archive(args.path, &root, say)?.1
    };

    // Refresh the aliases that sit next to the system files (libpcre, libiconv, …).
    bottle::ensure(&CreateOptions {
        path: None,
        libsystem: None,
        skip_libsystem: false,
    })
    .context("refresh the bottle after import")?;

    report(args, &root, manifest.as_ref(), &stats);
    Ok(())
}

/// The registered bottle, or a new one when the user agrees.
fn locate_bottle(args: &ImportArgs<'_>) -> Result<PathBuf> {
    if let Some(root) = bottle::active_root().ok().flatten()
        && bottle::is_bottle_root(&root)
    {
        return Ok(root);
    }
    let default = bottle::default_bottle_path().map_or_else(
        |_| "the default location".to_owned(),
        |p| p.display().to_string(),
    );
    if !args.yes {
        if !io::stdin().is_terminal() {
            bail!(
                "there is no bottle yet; create one with `kh bottle ensure`, or rerun with \
                 --yes to create it at {default}"
            );
        }
        eprint!("There is no bottle yet. Create one at {default}? [Y/n] ");
        io::stderr().flush()?;
        let mut line = String::new();
        io::stdin().read_line(&mut line)?;
        let answer = line.trim();
        if !(answer.is_empty()
            || answer.eq_ignore_ascii_case("y")
            || answer.eq_ignore_ascii_case("yes"))
        {
            bail!("cancelled: no bottle to import into");
        }
    }
    let created = bottle::ensure(&CreateOptions {
        path: None,
        libsystem: None,
        skip_libsystem: false,
    })
    .context("create the bottle")?;
    Ok(created.path)
}

fn report(args: &ImportArgs<'_>, root: &Path, manifest: Option<&Manifest>, stats: &Stats) {
    let prefix = bottle::bottle_has_macos_prefix(root);
    let zsh = bottle::bottle_has_zsh_modules(root);
    if args.json {
        println!(
            "{}",
            json!({
                "bottle": root.display().to_string(),
                "macos": manifest.map(|m| m.macos.as_str()),
                "files": stats.files,
                "symlinks": stats.links,
                "bytes": stats.bytes,
                "skipped": stats.skipped,
                "prefix_ok": prefix,
                "zsh_modules_ok": zsh,
            })
        );
        return;
    }
    for line in stats.skipped.iter().take(10) {
        eprintln!("  skipped {line}");
    }
    println!(
        "imported {} files and {} symlinks ({}) into {}",
        stats.files,
        stats.links,
        pack::human_bytes(stats.bytes),
        root.display()
    );
    println!("  macOS prefix (bin, sbin, usr/bin): {}", yes_no(prefix));
    println!("  zsh modules (usr/lib/zsh):        {}", yes_no(zsh));
    if !prefix {
        println!("{}", bottle::macos_prefix_hint(root));
    }
    println!();
    println!("Next: kh install xcode-tools   # clang, git and the SDK");
}

fn yes_no(ok: bool) -> &'static str {
    if ok { "ok" } else { "missing" }
}
