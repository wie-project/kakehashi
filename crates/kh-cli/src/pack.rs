//! The prefix archive: the macOS system tree the bottle needs, packed on a Mac
//! (`kh pack`) and unpacked on Linux (`kh import`).
//!
//! The archive is a gzip-compressed tar. Its first entry is a small text
//! manifest ([`MANIFEST_NAME`]) that names the macOS release it came from;
//! everything after it lives under one of [`ROOTS`]. Only plain files,
//! directories and symlinks are stored. Set-user-id and sticky bits are not
//! kept, and extraction refuses anything outside the known roots.
//!
//! This module has no platform-specific code, so the same logic is tested on
//! both hosts.

// Each platform uses half of this module: macOS packs, Linux unpacks.
#![cfg_attr(not(test), allow(dead_code))]

use std::fs::{self, File};
use std::io::{self, Read};
use std::os::unix::fs::{MetadataExt, PermissionsExt, symlink};
use std::path::{Component, Path, PathBuf};

use anyhow::{Context, Result, bail};
use flate2::Compression;
use flate2::read::GzDecoder;
use flate2::write::GzEncoder;

/// Name of the manifest entry (always first in the archive).
pub(crate) const MANIFEST_NAME: &str = "kakehashi-prefix.txt";

/// Archive layout version written to and required from the manifest.
pub(crate) const FORMAT: u32 = 1;

/// Trees (and single files) copied from the Mac, relative to `/`.
///
/// Beyond the programs: locale data (`setlocale` and collation read it), the
/// `file` magic database, terminfo, zsh's functions, and the few generic
/// `/etc` tables (`services`, `protocols`). Nothing that identifies the machine or
/// its users (`hosts`, `passwd`, keys, `sudoers`) is taken.
pub(crate) const ROOTS: [&str; 11] = [
    "bin",
    "sbin",
    "usr/bin",
    "usr/lib/zsh",
    "usr/share/locale",
    "usr/share/file",
    "usr/share/terminfo",
    "usr/share/misc",
    "usr/share/zsh",
    "private/etc/services",
    "private/etc/protocols",
];

/// Trees without which the bottle cannot run anything.
pub(crate) const REQUIRED_ROOTS: [&str; 3] = ["bin", "sbin", "usr/bin"];

/// Where a prefix came from, as recorded in the manifest.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Manifest {
    pub(crate) macos: String,
    pub(crate) build: String,
    pub(crate) arch: String,
}

impl Manifest {
    fn render(&self, files: u64, bytes: u64) -> String {
        format!(
            "kakehashi-prefix {FORMAT}\nmacos {}\nbuild {}\narch {}\nfiles {files}\nbytes {bytes}\n",
            self.macos, self.build, self.arch
        )
    }

    fn parse(text: &str) -> Result<Self> {
        let mut lines = text.lines();
        let head = lines.next().unwrap_or_default();
        let version = head
            .strip_prefix("kakehashi-prefix ")
            .and_then(|v| v.trim().parse::<u32>().ok());
        match version {
            Some(FORMAT) => {}
            Some(other) => bail!(
                "prefix archive format {other} is newer than this kh understands ({FORMAT}); \
                 update kakehashi"
            ),
            None => bail!("not a kakehashi prefix archive (bad manifest)"),
        }
        let field = |key: &str| -> String {
            text.lines()
                .find_map(|l| l.strip_prefix(key).and_then(|r| r.strip_prefix(' ')))
                .unwrap_or("unknown")
                .trim()
                .to_owned()
        };
        Ok(Self {
            macos: field("macos"),
            build: field("build"),
            arch: field("arch"),
        })
    }
}

/// What a pack or import run handled.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub(crate) struct Stats {
    pub(crate) files: u64,
    pub(crate) dirs: u64,
    pub(crate) links: u64,
    pub(crate) bytes: u64,
    /// Entries left out (unreadable, or not a file / directory / symlink).
    pub(crate) skipped: Vec<String>,
}

#[derive(Debug)]
enum Kind {
    Dir,
    File,
    Link(PathBuf),
}

#[derive(Debug)]
struct Item {
    rel: PathBuf,
    abs: PathBuf,
    kind: Kind,
    mode: u32,
    mtime: u64,
    size: u64,
}

/// Walks `root/rel` (depth first, sorted) and appends what it finds to `out`.
fn collect(root: &Path, rel: &Path, out: &mut Vec<Item>, stats: &mut Stats) {
    let abs = root.join(rel);
    let Ok(meta) = fs::symlink_metadata(&abs) else {
        stats
            .skipped
            .push(format!("{}: cannot stat", rel.display()));
        return;
    };
    let mtime = u64::try_from(meta.mtime()).unwrap_or(0);
    let mode = meta.mode() & 0o777;
    let ft = meta.file_type();
    if ft.is_dir() {
        out.push(Item {
            rel: rel.to_path_buf(),
            abs: abs.clone(),
            kind: Kind::Dir,
            mode: mode | 0o700,
            mtime,
            size: 0,
        });
        let Ok(rd) = fs::read_dir(&abs) else {
            stats
                .skipped
                .push(format!("{}: cannot read directory", rel.display()));
            return;
        };
        let mut names: Vec<_> = rd.flatten().map(|e| e.file_name()).collect();
        names.sort();
        for name in names {
            collect(root, &rel.join(name), out, stats);
        }
    } else if ft.is_file() {
        out.push(Item {
            rel: rel.to_path_buf(),
            abs,
            kind: Kind::File,
            mode,
            mtime,
            size: meta.len(),
        });
    } else if ft.is_symlink() {
        match fs::read_link(&abs) {
            Ok(target) => out.push(Item {
                rel: rel.to_path_buf(),
                abs,
                kind: Kind::Link(target),
                mode: 0o777,
                mtime,
                size: 0,
            }),
            Err(_) => stats
                .skipped
                .push(format!("{}: unreadable symlink", rel.display())),
        }
    } else {
        stats.skipped.push(format!(
            "{}: not a file, directory or symlink",
            rel.display()
        ));
    }
}

/// Lists the items of every [`ROOTS`] tree under `src`; the required trees must
/// exist and hold at least one file.
fn gather(src: &Path, stats: &mut Stats) -> Result<Vec<Item>> {
    let mut items = Vec::new();
    for root in ROOTS {
        let before = items.len();
        if src.join(root).exists() {
            collect(src, Path::new(root), &mut items, stats);
        }
        let has_file = items
            .get(before..)
            .is_some_and(|new| new.iter().any(|i| matches!(i.kind, Kind::File)));
        if !has_file && REQUIRED_ROOTS.contains(&root) {
            bail!(
                "{} has no /{root} directory with files in it",
                src.display()
            );
        }
    }
    Ok(items)
}

/// Packs the trees under `src` (`/` on a Mac) into the archive `out`.
///
/// The archive is written next to `out` and renamed when complete, so an
/// interrupted run never leaves a truncated file under the final name.
pub(crate) fn create_archive(
    src: &Path,
    out: &Path,
    host: &Manifest,
    mut say: impl FnMut(&str),
) -> Result<Stats> {
    let mut stats = Stats::default();
    say("scanning");
    let items = gather(src, &mut stats)?;
    let total_bytes: u64 = items.iter().map(|i| i.size).sum();

    let part = out.with_extension("part");
    let file = File::create(&part).with_context(|| format!("create {}", part.display()))?;
    let mut builder = tar::Builder::new(GzEncoder::new(file, Compression::default()));

    let files = u64::try_from(
        items
            .iter()
            .filter(|i| matches!(i.kind, Kind::File))
            .count(),
    )
    .unwrap_or(0);
    let text = host.render(files, total_bytes);
    let mut head = tar::Header::new_gnu();
    head.set_size(u64::try_from(text.len()).unwrap_or(0));
    head.set_mode(0o644);
    head.set_mtime(0);
    builder
        .append_data(&mut head, MANIFEST_NAME, text.as_bytes())
        .context("write manifest")?;

    let mut done: u64 = 0;
    for item in &items {
        let mut header = tar::Header::new_gnu();
        header.set_uid(0);
        header.set_gid(0);
        header.set_mtime(item.mtime);
        header.set_mode(item.mode);
        match &item.kind {
            Kind::Dir => {
                header.set_entry_type(tar::EntryType::Directory);
                header.set_size(0);
                builder
                    .append_data(&mut header, &item.rel, io::empty())
                    .with_context(|| format!("add {}", item.rel.display()))?;
                stats.dirs = stats.dirs.saturating_add(1);
            }
            Kind::File => {
                let Ok(reader) = File::open(&item.abs) else {
                    stats
                        .skipped
                        .push(format!("{}: cannot open", item.rel.display()));
                    continue;
                };
                header.set_entry_type(tar::EntryType::Regular);
                header.set_size(item.size);
                builder
                    .append_data(&mut header, &item.rel, reader.take(item.size))
                    .with_context(|| format!("add {}", item.rel.display()))?;
                stats.files = stats.files.saturating_add(1);
                stats.bytes = stats.bytes.saturating_add(item.size);
                done = done.saturating_add(1);
                if done.is_multiple_of(500) {
                    say(&format!("packed {done} of {files} files"));
                }
            }
            Kind::Link(target) => {
                header.set_entry_type(tar::EntryType::Symlink);
                header.set_size(0);
                builder
                    .append_link(&mut header, &item.rel, target)
                    .with_context(|| format!("add {}", item.rel.display()))?;
                stats.links = stats.links.saturating_add(1);
            }
        }
    }
    let encoder = builder.into_inner().context("finish tar")?;
    encoder.finish().context("finish gzip")?;
    fs::rename(&part, out).with_context(|| format!("rename to {}", out.display()))?;
    Ok(stats)
}

/// A path that stays inside its root: only normal components, under a known tree.
fn safe_entry_path(path: &Path) -> bool {
    path.components().all(|c| matches!(c, Component::Normal(_)))
        && ROOTS.iter().any(|root| path.starts_with(root))
}

/// Reads only the manifest of an archive.
pub(crate) fn read_manifest(archive: &Path) -> Result<Manifest> {
    let mut tar = open_archive(archive)?;
    let mut entries = tar.entries().context("read archive")?;
    let Some(first) = entries.next() else {
        bail!("{} is empty", archive.display());
    };
    manifest_of(first.context("read archive")?)
}

fn open_archive(archive: &Path) -> Result<tar::Archive<GzDecoder<File>>> {
    let mut file = File::open(archive).with_context(|| format!("open {}", archive.display()))?;
    let mut magic = [0_u8; 2];
    let n = file.read(&mut magic).context("read archive")?;
    if n < 2 || magic != [0x1f, 0x8b] {
        bail!(
            "{} is not a kakehashi prefix archive (expected the .tar.gz that `kh pack` writes)",
            archive.display()
        );
    }
    drop(io::Seek::rewind(&mut file));
    Ok(tar::Archive::new(GzDecoder::new(file)))
}

fn manifest_of<R: Read>(mut entry: tar::Entry<'_, R>) -> Result<Manifest> {
    let named = entry
        .path()
        .is_ok_and(|p| p.as_ref() == Path::new(MANIFEST_NAME));
    if !named {
        bail!("not a kakehashi prefix archive (no manifest first)");
    }
    let mut text = String::new();
    entry
        .by_ref()
        .take(4096)
        .read_to_string(&mut text)
        .context("read manifest")?;
    Manifest::parse(&text)
}

/// Unpacks `archive` into `dest`, replacing files that are already there.
pub(crate) fn extract_archive(
    archive: &Path,
    dest: &Path,
    mut say: impl FnMut(&str),
) -> Result<(Manifest, Stats)> {
    let mut tar = open_archive(archive)?;
    let mut entries = tar.entries().context("read archive")?;
    let Some(first) = entries.next() else {
        bail!("{} is empty", archive.display());
    };
    let manifest = manifest_of(first.context("read archive")?)?;

    let mut stats = Stats::default();
    for entry in entries {
        let mut entry = entry.context("read archive")?;
        let path = entry.path().context("entry path")?.into_owned();
        if !safe_entry_path(&path) {
            bail!(
                "archive entry {} is outside the allowed trees",
                path.display()
            );
        }
        match entry.header().entry_type() {
            tar::EntryType::Directory => {
                let dir = dest.join(&path);
                fs::create_dir_all(&dir).with_context(|| format!("mkdir {}", dir.display()))?;
                fs::set_permissions(&dir, fs::Permissions::from_mode(0o755))?;
                stats.dirs = stats.dirs.saturating_add(1);
            }
            kind @ (tar::EntryType::Regular | tar::EntryType::Symlink) => {
                entry.set_preserve_permissions(true);
                // Bits set in the mask are cleared: drop set-id and sticky.
                entry.set_mask(0o7000);
                let size = entry.header().size().unwrap_or(0);
                let unpacked = entry
                    .unpack_in(dest)
                    .with_context(|| format!("extract {}", path.display()))?;
                if !unpacked {
                    bail!("archive entry {} escapes the bottle", path.display());
                }
                if kind == tar::EntryType::Symlink {
                    stats.links = stats.links.saturating_add(1);
                } else {
                    stats.files = stats.files.saturating_add(1);
                    stats.bytes = stats.bytes.saturating_add(size);
                    if stats.files.is_multiple_of(500) {
                        say(&format!("extracted {} files", stats.files));
                    }
                }
            }
            _ => stats
                .skipped
                .push(format!("{}: unsupported entry type", path.display())),
        }
    }
    Ok((manifest, stats))
}

/// Copies the [`ROOTS`] trees from an already unpacked directory into `dest`.
pub(crate) fn import_dir(src: &Path, dest: &Path, mut say: impl FnMut(&str)) -> Result<Stats> {
    let mut stats = Stats::default();
    let items = gather(src, &mut stats)?;
    let mut copied = Stats {
        skipped: std::mem::take(&mut stats.skipped),
        ..Stats::default()
    };
    for item in &items {
        let to = dest.join(&item.rel);
        match &item.kind {
            Kind::Dir => {
                fs::create_dir_all(&to).with_context(|| format!("mkdir {}", to.display()))?;
                fs::set_permissions(&to, fs::Permissions::from_mode(0o755))?;
                copied.dirs = copied.dirs.saturating_add(1);
            }
            Kind::File => {
                drop(fs::remove_file(&to));
                fs::copy(&item.abs, &to).with_context(|| format!("copy {}", item.rel.display()))?;
                fs::set_permissions(&to, fs::Permissions::from_mode(item.mode))?;
                copied.files = copied.files.saturating_add(1);
                copied.bytes = copied.bytes.saturating_add(item.size);
                if copied.files.is_multiple_of(500) {
                    say(&format!("copied {} files", copied.files));
                }
            }
            Kind::Link(target) => {
                drop(fs::remove_file(&to));
                symlink(target, &to).with_context(|| format!("symlink {}", item.rel.display()))?;
                copied.links = copied.links.saturating_add(1);
            }
        }
    }
    Ok(copied)
}

/// `1.5 GiB` style size.
pub(crate) fn human_bytes(n: u64) -> String {
    const UNITS: [&str; 4] = ["B", "KiB", "MiB", "GiB"];
    let mut value = n;
    let mut unit: usize = 0;
    while value >= 1024 * 10 && unit.saturating_add(1) < UNITS.len() {
        value /= 1024;
        unit = unit.saturating_add(1);
    }
    format!("{value} {}", UNITS.get(unit).copied().unwrap_or("B"))
}

#[cfg(test)]
#[allow(clippy::expect_used, clippy::panic)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicU64, Ordering};

    fn scratch(tag: &str) -> PathBuf {
        static N: AtomicU64 = AtomicU64::new(0);
        let dir = std::env::temp_dir().join(format!(
            "kh-pack-{tag}-{}-{}",
            std::process::id(),
            N.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir_all(&dir).expect("scratch");
        dir
    }

    fn host() -> Manifest {
        Manifest {
            macos: "26.1".into(),
            build: "25B1".into(),
            arch: "arm64".into(),
        }
    }

    /// A miniature macOS tree.
    fn fake_mac(root: &Path) {
        for d in ["bin", "sbin", "usr/bin", "usr/lib/zsh/5.9/zsh"] {
            fs::create_dir_all(root.join(d)).expect("dirs");
        }
        fs::write(root.join("bin/sh"), b"\xcf\xfa\xed\xfeshell").expect("sh");
        fs::write(root.join("sbin/mount"), b"\xcf\xfa\xed\xfemount").expect("mount");
        fs::write(root.join("usr/bin/env"), b"\xcf\xfa\xed\xfeenv").expect("env");
        fs::write(root.join("usr/lib/zsh/5.9/zsh/zle.so"), b"zle").expect("zle");
        fs::write(root.join("usr/bin/su"), b"su").expect("su");
        fs::set_permissions(root.join("bin/sh"), fs::Permissions::from_mode(0o755)).expect("m");
        fs::set_permissions(root.join("usr/bin/su"), fs::Permissions::from_mode(0o4755))
            .expect("suid");
        symlink("sh", root.join("bin/bash")).expect("link");
        symlink("/etc/passwd", root.join("usr/bin/abs")).expect("abs link");
        fs::create_dir_all(root.join("etc")).expect("etc");
        fs::write(root.join("etc/hosts"), b"not packed").expect("hosts");
    }

    #[test]
    fn round_trip_keeps_files_links_and_modes() {
        let mac = scratch("mac");
        let out = scratch("out");
        let linux = scratch("linux");
        fake_mac(&mac);
        let archive = out.join("p.tar.gz");
        let stats = create_archive(&mac, &archive, &host(), |_| {}).expect("pack");
        assert_eq!(stats.files, 5);
        assert_eq!(stats.links, 2);
        assert!(!out.join("p.part").exists());
        assert_eq!(read_manifest(&archive).expect("manifest"), host());

        let (manifest, got) = extract_archive(&archive, &linux, |_| {}).expect("extract");
        assert_eq!(manifest, host());
        assert_eq!(got.files, 5);
        assert_eq!(
            fs::read(linux.join("bin/sh")).expect("sh"),
            b"\xcf\xfa\xed\xfeshell"
        );
        assert_eq!(
            fs::read_link(linux.join("bin/bash")).expect("link"),
            Path::new("sh")
        );
        assert_eq!(
            fs::read_link(linux.join("usr/bin/abs")).expect("abs"),
            Path::new("/etc/passwd")
        );
        let mode = |p: &str| fs::metadata(linux.join(p)).expect("meta").mode() & 0o7777;
        assert_eq!(mode("bin/sh"), 0o755);
        assert_eq!(mode("usr/bin/su"), 0o755, "set-user-id is dropped");
        assert!(linux.join("usr/lib/zsh/5.9/zsh/zle.so").is_file());
        assert!(!linux.join("etc").exists(), "only the known trees travel");
    }

    #[test]
    fn extraction_replaces_existing_files() {
        let mac = scratch("mac");
        let linux = scratch("linux");
        fake_mac(&mac);
        let archive = scratch("out").join("p.tar.gz");
        create_archive(&mac, &archive, &host(), |_| {}).expect("pack");
        fs::create_dir_all(linux.join("bin")).expect("bin");
        fs::write(linux.join("bin/sh"), b"old").expect("old");
        symlink("old", linux.join("bin/bash")).expect("old link");
        extract_archive(&archive, &linux, |_| {}).expect("extract");
        assert_eq!(
            fs::read(linux.join("bin/sh")).expect("sh"),
            b"\xcf\xfa\xed\xfeshell"
        );
        assert_eq!(
            fs::read_link(linux.join("bin/bash")).expect("link"),
            Path::new("sh")
        );
    }

    #[test]
    fn missing_required_tree_is_an_error() {
        let mac = scratch("mac");
        fs::create_dir_all(mac.join("bin")).expect("bin");
        fs::write(mac.join("bin/sh"), b"x").expect("sh");
        let err = create_archive(&mac, &scratch("out").join("p.tar.gz"), &host(), |_| {})
            .expect_err("sbin missing");
        assert!(err.to_string().contains("/sbin"), "{err}");
    }

    #[test]
    fn directory_import_copies_the_same_trees() {
        let mac = scratch("mac");
        let linux = scratch("linux");
        fake_mac(&mac);
        let stats = import_dir(&mac, &linux, |_| {}).expect("import");
        assert_eq!(stats.files, 5);
        assert_eq!(stats.links, 2);
        assert!(linux.join("sbin/mount").is_file());
        assert!(!linux.join("etc").exists());
    }

    /// Writes a tar.gz with a manifest and the given raw entries.
    fn evil_archive(entries: &[(&str, &[u8])]) -> PathBuf {
        let path = scratch("evil").join("e.tar.gz");
        let mut b = tar::Builder::new(GzEncoder::new(
            File::create(&path).expect("file"),
            Compression::default(),
        ));
        let text = host().render(0, 0);
        let mut h = tar::Header::new_gnu();
        h.set_size(u64::try_from(text.len()).expect("len"));
        h.set_mode(0o644);
        b.append_data(&mut h, MANIFEST_NAME, text.as_bytes())
            .expect("manifest");
        for (name, body) in entries {
            let mut h = tar::Header::new_gnu();
            h.set_size(u64::try_from(body.len()).expect("len"));
            h.set_mode(0o644);
            h.set_cksum();
            // Bypass the builder's own path checks to forge the name.
            let raw = h.as_old_mut();
            raw.name.fill(0);
            raw.name
                .get_mut(..name.len())
                .expect("short name")
                .copy_from_slice(name.as_bytes());
            h.set_cksum();
            b.append(&h, *body).expect("entry");
        }
        b.into_inner().expect("tar").finish().expect("gz");
        path
    }

    #[test]
    fn hostile_paths_are_rejected() {
        for name in ["../escape", "/abs/path", "etc/passwd", "bin/../../x"] {
            let archive = evil_archive(&[(name, b"x")]);
            let dest = scratch("dest");
            let err = extract_archive(&archive, &dest, |_| {}).expect_err(name);
            assert!(err.to_string().contains("outside"), "{name}: {err}");
        }
    }

    #[test]
    fn files_cannot_be_written_through_a_symlink_out_of_the_bottle() {
        let dest = scratch("dest");
        let outside = scratch("outside");
        fs::create_dir_all(dest.join("bin")).expect("bin");
        symlink(&outside, dest.join("bin/out")).expect("link");
        let archive = evil_archive(&[("bin/out/pwned", b"x")]);
        assert!(extract_archive(&archive, &dest, |_| {}).is_err());
        assert!(!outside.join("pwned").exists());
    }

    #[test]
    fn foreign_files_are_refused() {
        let dir = scratch("plain");
        let plain = dir.join("x.tar.gz");
        fs::write(&plain, b"hello").expect("write");
        assert!(read_manifest(&plain).is_err());
        let no_manifest = {
            let p = dir.join("n.tar.gz");
            let mut b = tar::Builder::new(GzEncoder::new(
                File::create(&p).expect("file"),
                Compression::default(),
            ));
            let mut h = tar::Header::new_gnu();
            h.set_size(1);
            b.append_data(&mut h, "bin/sh", &b"x"[..]).expect("entry");
            b.into_inner().expect("tar").finish().expect("gz");
            p
        };
        assert!(read_manifest(&no_manifest).is_err());
    }

    #[test]
    fn newer_format_is_refused() {
        assert!(Manifest::parse("kakehashi-prefix 99\n").is_err());
        assert!(Manifest::parse("hello").is_err());
        let m = Manifest::parse("kakehashi-prefix 1\nmacos 27.2\nbuild X\narch arm64\n")
            .expect("parse");
        assert_eq!(m.macos, "27.2");
    }

    #[test]
    fn sizes_read_naturally() {
        assert_eq!(human_bytes(512), "512 B");
        assert_eq!(human_bytes(256 * 1024 * 1024), "256 MiB");
    }
}
