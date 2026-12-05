//! Optional host PATH wrappers (`sh`, `git`, … → `kh`) so `| sh` stays in the bottle.
//!
//! Nothing here runs unless the user asks (`kh env`): the wrappers shadow host
//! tools, so they are never created, and the shell rc files never edited, as a
//! side effect of another command.

use std::fs;
use std::io::{self, Write};
use std::path::{Path, PathBuf};

use anyhow::{Context, Result};
use serde_json::json;

/// Bottle tools that are safe to put in front of the host ones.
pub(crate) const SHELL_TOOLS: &[&str] =
    &["sh", "bash", "zsh", "dash", "git", "rustup", "rustup-init"];

/// Build tools. In front of the host ones they break Linux builds (`cc` answers
/// as Apple clang, `make`/`cargo`/`rustc` are the Darwin ones), so they are
/// only created with `--build-tools`.
pub(crate) const BUILD_TOOLS: &[&str] = &["cargo", "rustc", "clang", "cc", "make"];

const RC_MARK: &str = "# kakehashi host-bin";

/// Directory under the data dir that holds `sh` → `kh` symlinks.
pub(crate) fn host_bin_dir() -> Result<PathBuf> {
    Ok(kh_runtime::bottle::data_dir()
        .context("resolve KAKEHASHI_DATA_DIR")?
        .join("host-bin"))
}

/// True when `argv0` basename is a published wrapper (not `kh` itself).
#[must_use]
pub(crate) fn invoked_wrapper_name() -> Option<String> {
    let arg0 = std::env::args_os().next()?;
    let name = Path::new(&arg0).file_name()?.to_str()?.to_owned();
    if name == "kh" || name == "kh.exe" {
        return None;
    }
    SHELL_TOOLS
        .iter()
        .chain(BUILD_TOOLS)
        .any(|n| *n == name)
        .then_some(name)
}

/// What `kh env` was asked to do.
pub(crate) struct EnvArgs {
    /// Also add the build-tool wrappers.
    pub build_tools: bool,
    /// Put `host-bin` on `PATH` in `~/.profile`, `~/.bashrc` and `~/.zshrc`.
    pub profile: bool,
    pub json: bool,
}

/// `kh env`: create the wrappers and print the `export PATH=…` line.
pub(crate) fn run(args: &EnvArgs) -> Result<()> {
    let dir = host_bin_dir()?;
    ensure_host_bin(&dir, args.build_tools)?;
    if args.profile {
        install_shell_path(&dir);
    }
    if args.json {
        let names: Vec<&str> = SHELL_TOOLS
            .iter()
            .chain(
                args.build_tools
                    .then_some(BUILD_TOOLS)
                    .into_iter()
                    .flatten(),
            )
            .copied()
            .collect();
        println!(
            "{}",
            json!({ "path": dir.display().to_string(), "names": names, "profile": args.profile })
        );
        return Ok(());
    }
    println!("export PATH=\"{}:${{PATH}}\"", dir.display());
    if !args.profile {
        eprintln!("(add --profile to put that line in ~/.profile ~/.bashrc ~/.zshrc)");
    }
    Ok(())
}

/// `kh env --remove`: delete the wrappers and the PATH lines an earlier `kh` added.
pub(crate) fn remove(json: bool) -> Result<()> {
    let dir = host_bin_dir()?;
    remove_all(&dir);
    if json {
        println!("{}", json!({ "removed": dir.display().to_string() }));
    } else {
        println!(
            "removed {} and the PATH entries in ~/.profile ~/.bashrc ~/.zshrc",
            dir.display()
        );
    }
    Ok(())
}

/// Materialize `dir/<name>` → current `kh`; without `build_tools`, drop the
/// build-tool links an older `kh` may have left.
pub(crate) fn ensure_host_bin(dir: &Path, build_tools: bool) -> Result<()> {
    fs::create_dir_all(dir).with_context(|| format!("create {}", dir.display()))?;
    let kh = std::env::current_exe().context("current kh executable")?;
    link_wrappers(dir, &kh, SHELL_TOOLS)?;
    if build_tools {
        link_wrappers(dir, &kh, BUILD_TOOLS)?;
    } else {
        for name in BUILD_TOOLS {
            let link = dir.join(name);
            if fs::symlink_metadata(&link).is_ok_and(|m| m.file_type().is_symlink()) {
                drop(fs::remove_file(&link));
            }
        }
    }
    Ok(())
}

fn link_wrappers(dir: &Path, kh: &Path, names: &[&str]) -> Result<()> {
    for name in names {
        let link = dir.join(name);
        match fs::symlink_metadata(&link) {
            Ok(meta) if meta.file_type().is_symlink() => {
                if fs::read_link(&link).ok().as_deref() == Some(kh) {
                    continue;
                }
                fs::remove_file(&link).with_context(|| format!("replace {}", link.display()))?;
            }
            Ok(_) => {
                fs::remove_file(&link).with_context(|| format!("replace {}", link.display()))?;
            }
            Err(e) if e.kind() == io::ErrorKind::NotFound => {}
            Err(e) => return Err(e).with_context(|| format!("stat {}", link.display())),
        }
        std::os::unix::fs::symlink(kh, &link)
            .with_context(|| format!("symlink {} → {}", link.display(), kh.display()))?;
    }
    Ok(())
}

/// Remove the wrapper links (only symlinks), the directory if it is then
/// empty, and the rc entries.
fn remove_all(dir: &Path) {
    for name in SHELL_TOOLS.iter().chain(BUILD_TOOLS) {
        let link = dir.join(name);
        if fs::symlink_metadata(&link).is_ok_and(|m| m.file_type().is_symlink()) {
            drop(fs::remove_file(&link));
        }
    }
    drop(fs::remove_dir(dir));
    if let Ok(home) = std::env::var("HOME") {
        for name in [".profile", ".bashrc", ".zshrc"] {
            drop(remove_rc_block(&Path::new(&home).join(name)));
        }
    }
}

/// Append a one-time `export PATH=host-bin:…` to common shell rc files.
fn install_shell_path(host_bin: &Path) {
    let Ok(home) = std::env::var("HOME") else {
        return;
    };
    let home = PathBuf::from(home);
    let line = format!("export PATH=\"{}:${{PATH}}\"", host_bin.display());
    let block = format!("\n{RC_MARK}\n{line}\n");
    for name in [".profile", ".bashrc", ".zshrc"] {
        drop(append_rc_once(&home.join(name), &block));
    }
}

fn append_rc_once(path: &Path, block: &str) -> io::Result<()> {
    if let Ok(existing) = fs::read_to_string(path)
        && existing.contains(RC_MARK)
    {
        return Ok(());
    }
    let mut f = fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(path)?;
    f.write_all(block.as_bytes())
}

/// Drop the marker line and the `export` line after it (and the blank line
/// `append_rc_once` put before them); other content is kept.
fn remove_rc_block(path: &Path) -> io::Result<()> {
    let Ok(text) = fs::read_to_string(path) else {
        return Ok(());
    };
    if !text.contains(RC_MARK) {
        return Ok(());
    }
    let mut out: Vec<&str> = Vec::new();
    let mut lines = text.lines().peekable();
    while let Some(line) = lines.next() {
        if line.trim() == RC_MARK {
            if lines.peek().is_some_and(|n| n.contains("host-bin")) {
                lines.next();
            }
            if out.last().is_some_and(|l| l.is_empty()) {
                out.pop();
            }
            continue;
        }
        out.push(line);
    }
    let mut joined = out.join("\n");
    joined.push('\n');
    fs::write(path, joined)
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    fn scratch(tag: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("kh-env-{tag}-{}", std::process::id()));
        drop(fs::remove_dir_all(&dir));
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn shells_and_git_are_wrapped_build_tools_are_separate() {
        assert!(SHELL_TOOLS.contains(&"sh"));
        assert!(SHELL_TOOLS.contains(&"git"));
        for tool in ["cc", "clang", "make", "cargo", "rustc"] {
            assert!(BUILD_TOOLS.contains(&tool));
            assert!(!SHELL_TOOLS.contains(&tool));
        }
    }

    #[test]
    fn append_rc_is_idempotent() {
        let dir = scratch("rc");
        let rc = dir.join(".bashrc");
        let block = format!("\n{RC_MARK}\nexport PATH=\"/tmp/host-bin:${{PATH}}\"\n");
        append_rc_once(&rc, &block).unwrap();
        append_rc_once(&rc, &block).unwrap();
        let text = fs::read_to_string(&rc).unwrap();
        assert_eq!(text.matches(RC_MARK).count(), 1);
        drop(fs::remove_dir_all(&dir));
    }

    #[test]
    fn rc_block_removal_keeps_the_rest() {
        let dir = scratch("rm");
        let rc = dir.join(".profile");
        fs::write(
            &rc,
            format!(
                "alias a=b\n\n{RC_MARK}\nexport PATH=\"/x/host-bin:${{PATH}}\"\nexport KEEP=1\n"
            ),
        )
        .unwrap();
        remove_rc_block(&rc).unwrap();
        assert_eq!(
            fs::read_to_string(&rc).unwrap(),
            "alias a=b\nexport KEEP=1\n"
        );
        drop(fs::remove_dir_all(&dir));
    }

    #[test]
    fn build_tool_links_are_only_made_on_request_and_pruned_otherwise() {
        let dir = scratch("links");
        ensure_host_bin(&dir, true).unwrap();
        assert!(fs::symlink_metadata(dir.join("cc")).is_ok());
        assert!(fs::symlink_metadata(dir.join("sh")).is_ok());
        ensure_host_bin(&dir, false).unwrap();
        assert!(fs::symlink_metadata(dir.join("cc")).is_err(), "pruned");
        assert!(fs::symlink_metadata(dir.join("sh")).is_ok());
        remove_all(&dir);
        assert!(!dir.exists());
    }
}
