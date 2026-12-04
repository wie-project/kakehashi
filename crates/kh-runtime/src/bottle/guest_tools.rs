//! Optional guest tools installed **into the bottle** at real macOS paths.
//!
//! The only installable package is Apple Command Line Tools (`kh install
//! xcode-tools`, see [`super::xcode_tools`]); this module holds the package
//! names, the report/error types and the guest program resolution helpers.

use std::io;
use std::path::{Path, PathBuf};

use super::xcode_tools;

/// Known installable package ids (`kh install <name>`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum InstallPackage {
    /// Apple Command Line Tools (includes Apple `git`; see `docs/utilities.md`).
    XcodeTools,
}

impl InstallPackage {
    /// Parse CLI package name (case-insensitive).
    #[must_use]
    pub fn parse(name: &str) -> Option<Self> {
        match name.to_ascii_lowercase().as_str() {
            "xcode-tools" | "xcodetools" | "clt" | "command-line-tools" | "commandlinetools"
            | "git" => Some(Self::XcodeTools),
            _ => None,
        }
    }

    /// Canonical name for messages.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::XcodeTools => "xcode-tools",
        }
    }

    /// Guest absolute path after install (with leading `/`).
    #[must_use]
    pub const fn guest_path(self) -> &'static str {
        match self {
            Self::XcodeTools => xcode_tools::GUEST_GIT_PATH,
        }
    }
}

/// Errors from package install / download.
#[derive(Debug, thiserror::Error)]
pub enum ToolError {
    /// Bottle lifecycle / registry.
    #[error("{0}")]
    Bottle(String),
    /// I/O while creating dirs or writing the binary.
    #[error("tool I/O: {0}")]
    Io(#[from] io::Error),
    /// `curl` / `tar` missing or failed.
    #[error("{0}")]
    Command(String),
    /// Downloaded archive did not contain the expected binary.
    #[error("expected binary not found in downloaded archive")]
    MissingBinary,
    /// Unknown package name.
    #[error("unknown package `{0}` (known: xcode-tools)")]
    UnknownPackage(String),
}

/// Host path of an installed package inside a bottle, if present.
#[must_use]
pub fn package_host_path(bottle: &Path, package: InstallPackage) -> PathBuf {
    match package {
        InstallPackage::XcodeTools => bottle.join(xcode_tools::GUEST_GIT_REL),
    }
}

/// Install a named package into the active bottle (creating the bottle if needed).
pub fn install_package(name: &str) -> Result<InstallReport, ToolError> {
    let package =
        InstallPackage::parse(name).ok_or_else(|| ToolError::UnknownPackage(name.to_owned()))?;
    match package {
        InstallPackage::XcodeTools => xcode_tools::install_xcode_tools(),
    }
}

/// Result of a successful [`install_package`].
#[derive(Debug, Clone)]
pub struct InstallReport {
    /// Package id.
    pub package: &'static str,
    /// Absolute host path of the installed binary.
    pub host_path: PathBuf,
    /// Guest absolute path (macOS layout).
    pub guest_path: &'static str,
    /// Bottle root used.
    pub bottle: PathBuf,
}

/// Default guest `PATH` components (macOS-like) used when resolving bare names.
pub const GUEST_PATH_DIRS: &[&str] = &[
    "/usr/local/bin",
    "/Library/Developer/CommandLineTools/usr/bin",
    "/usr/bin",
    "/bin",
    "/usr/sbin",
    "/sbin",
];

/// Resolve a program path for `kh run`.
///
/// * Absolute or relative with `/` → unchanged (host path or guest path string).
/// * Bare name → search bottle under [`GUEST_PATH_DIRS`] (host files that exist).
#[must_use]
pub fn resolve_guest_program(spec: &Path, bottle: Option<&Path>) -> PathBuf {
    let s = spec.as_os_str();
    // Has path separator → user gave an explicit path.
    if spec.components().count() > 1 || s.to_string_lossy().contains('/') {
        return spec.to_path_buf();
    }
    let name = spec.file_name().unwrap_or(s);
    let Some(root) = bottle else {
        return spec.to_path_buf();
    };
    for dir in GUEST_PATH_DIRS {
        // dir is "/usr/local/bin" → relative "usr/local/bin"
        let rel = dir.trim_start_matches('/');
        let candidate = root.join(rel).join(name);
        if candidate.is_file() {
            // Return guest absolute path so loader + path translation stay consistent.
            return PathBuf::from(dir).join(name);
        }
    }
    spec.to_path_buf()
}

/// Map guest absolute path to host under bottle (for opening the Mach-O file).
#[must_use]
pub fn guest_path_to_host(bottle: &Path, guest: &Path) -> PathBuf {
    let g = guest.to_string_lossy();
    if g.starts_with('/') {
        bottle.join(g.trim_start_matches('/'))
    } else {
        guest.to_path_buf()
    }
}

#[cfg(test)]
#[allow(clippy::expect_used, clippy::panic, unsafe_code)]
mod tests {
    use super::*;
    use std::fs;
    use std::sync::atomic::{AtomicU64, Ordering};

    fn unique(prefix: &str) -> PathBuf {
        static N: AtomicU64 = AtomicU64::new(0);
        let n = N.fetch_add(1, Ordering::Relaxed);
        std::env::temp_dir().join(format!("kh-guest-{}-{}-{n}", prefix, std::process::id()))
    }

    #[test]
    fn parse_package_names() {
        assert!(InstallPackage::parse("7zip").is_none());
        assert!(InstallPackage::parse("curl").is_none());
        assert_eq!(
            InstallPackage::parse("xcode-tools"),
            Some(InstallPackage::XcodeTools)
        );
        assert_eq!(
            InstallPackage::parse("clt"),
            Some(InstallPackage::XcodeTools)
        );
        assert_eq!(
            InstallPackage::parse("git"),
            Some(InstallPackage::XcodeTools)
        );
        assert!(InstallPackage::parse("foo").is_none());
    }

    #[test]
    fn resolve_bare_name_in_bottle() {
        let root = unique("path");
        let bin = root.join("usr/local/bin");
        fs::create_dir_all(&bin).expect("dirs");
        let tool = bin.join("tool");
        fs::write(&tool, b"x").expect("write");
        let resolved = resolve_guest_program(Path::new("tool"), Some(&root));
        assert_eq!(resolved, PathBuf::from("/usr/local/bin/tool"));
        drop(fs::remove_dir_all(&root));
    }
}
