//! Collecting file-system metadata when creating archives: owner, extended attributes,
//! POSIX ACLs (as `system.posix_acl_*` attributes) and sparse-file layout. Only formats
//! that can store it (tar, via PAX records) ask for it, so zip and 7z creation pays nothing.

use std::{fs, path::Path, sync::Arc};

use baler_core::{Entry, EntryKind, Meta, meta::is_acl};

/// What to record when creating.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[allow(clippy::struct_excessive_bools)] // independent switches
pub struct MetaOptions {
    /// Extended attributes (except POSIX ACLs and `security.selinux` labels, which only make
    /// sense on the machine that set them).
    pub xattrs: bool,
    /// POSIX ACLs.
    pub acls: bool,
    /// Store holes of sparse files as holes (PAX sparse 1.0), not as runs of zeros.
    pub sparse: bool,
    /// Owner and group ids.
    pub owner: bool,
    /// Zip and 7z: extended attributes and resource forks as `AppleDouble` `._name` files
    /// under `__MACOSX/`, the way macOS Archive Utility stores them.
    pub apple_double: bool,
}

impl Default for MetaOptions {
    /// Like GNU tar: sparse files detected (it costs nothing for files that are not), no
    /// xattrs or ACLs unless asked; owners recorded.
    fn default() -> Self {
        Self {
            xattrs: false,
            acls: false,
            sparse: true,
            owner: true,
            apple_double: false,
        }
    }
}

impl MetaOptions {
    /// Records nothing.
    #[must_use]
    pub const fn none() -> Self {
        Self {
            xattrs: false,
            acls: false,
            sparse: false,
            owner: false,
            apple_double: false,
        }
    }

    #[must_use]
    pub fn any(self) -> bool {
        self != Self::none()
    }
}

/// Labels the system itself puts on files, which mean nothing on another machine: the
/// `SELinux` context, and macOS's record of which app last wrote the file (on every file a
/// recent macOS app touches; the kernel ignores attempts to set or remove it).
const SYSTEM_LABELS: [&str; 2] = ["security.selinux", "com.apple.provenance"];

/// Whether an attribute is worth carrying to another machine under `opts`.
#[must_use]
pub fn keep_xattr(name: &str, opts: MetaOptions) -> bool {
    if is_acl(name) {
        opts.acls
    } else {
        opts.xattrs && !SYSTEM_LABELS.contains(&name)
    }
}

/// Fills `entry.meta` for the file at `path` (already `lstat`ed as `stat`). Problems
/// reading attributes become warnings; the entry is archived regardless.
pub(crate) fn collect(
    path: &Path,
    stat: &fs::Metadata,
    entry: &mut Entry,
    opts: MetaOptions,
    warnings: &mut Vec<String>,
) {
    let mut meta = Meta::default();
    if opts.owner {
        (meta.uid, meta.gid) = owner(stat);
    }
    if (opts.xattrs || opts.acls) && !matches!(entry.kind, EntryKind::Symlink(_)) {
        match read_xattrs(path, opts) {
            Ok(x) => meta.xattrs = x,
            Err(e) if e.kind() == std::io::ErrorKind::Unsupported => {}
            Err(e) => warnings.push(format!("xattrs of `{}`: {e}", path.display())),
        }
    }
    if opts.sparse && entry.kind == EntryKind::File && maybe_sparse(stat) {
        match data_regions(path, stat.len()) {
            Ok(Some(regions)) => meta.sparse = Some(regions),
            Ok(None) => {}
            Err(e) => warnings.push(format!("holes of `{}`: {e}", path.display())),
        }
    }
    if !meta.is_empty() {
        entry.meta = Some(Arc::new(meta));
    }
}

/// The `AppleDouble` file (`._name`) for the file or folder at `path`: its extended
/// attributes, which on macOS include the Finder info and resource fork. `None` when it
/// has none (or the platform has no attributes).
pub(crate) fn apple_double(path: &Path, warnings: &mut Vec<String>) -> Option<Vec<u8>> {
    let all = MetaOptions {
        xattrs: true,
        ..MetaOptions::none()
    };
    match read_xattrs(path, all) {
        Ok(xattrs) => baler_core::appledouble::encode(&xattrs),
        Err(e) if e.kind() == std::io::ErrorKind::Unsupported => None,
        Err(e) => {
            warnings.push(format!("xattrs of `{}`: {e}", path.display()));
            None
        }
    }
}

#[cfg(unix)]
fn owner(stat: &fs::Metadata) -> (Option<u64>, Option<u64>) {
    use std::os::unix::fs::MetadataExt;
    (
        Some(u64::from(stat.uid())).filter(|&u| u != 0),
        Some(u64::from(stat.gid())).filter(|&g| g != 0),
    )
}

#[cfg(not(unix))]
fn owner(_stat: &fs::Metadata) -> (Option<u64>, Option<u64>) {
    (None, None)
}

#[cfg(any(target_os = "linux", target_os = "android", target_os = "macos"))]
fn read_xattrs(path: &Path, opts: MetaOptions) -> std::io::Result<Vec<(String, Vec<u8>)>> {
    let mut out = Vec::new();
    for name in xattr::list(path)? {
        let Some(name) = name.to_str() else { continue };
        if !keep_xattr(name, opts) {
            continue;
        }
        if let Some(value) = xattr::get(path, name)? {
            out.push((name.to_owned(), value));
        }
    }
    out.sort();
    Ok(out)
}

#[cfg(not(any(target_os = "linux", target_os = "android", target_os = "macos")))]
fn read_xattrs(_path: &Path, _opts: MetaOptions) -> std::io::Result<Vec<(String, Vec<u8>)>> {
    Err(std::io::ErrorKind::Unsupported.into())
}

/// Fewer blocks allocated than the size needs: the file may have holes. Free to ask, since
/// the walk already has the metadata.
#[cfg(unix)]
fn maybe_sparse(stat: &fs::Metadata) -> bool {
    use std::os::unix::fs::MetadataExt;
    stat.len() >= 4096 && stat.blocks().saturating_mul(512) < stat.len()
}

#[cfg(not(unix))]
fn maybe_sparse(_stat: &fs::Metadata) -> bool {
    false
}

/// The data regions of a file with holes, via `SEEK_DATA`/`SEEK_HOLE`; `None` when the
/// file system reports none (or cannot tell).
#[cfg(any(target_os = "linux", target_os = "android", target_os = "macos"))]
fn data_regions(path: &Path, len: u64) -> std::io::Result<Option<Vec<(u64, u64)>>> {
    use rustix::{fs::SeekFrom, io::Errno};
    let file = fs::File::open(path)?;
    let mut regions = Vec::new();
    let mut pos = 0u64;
    while pos < len {
        let start = match rustix::fs::seek(&file, SeekFrom::Data(pos)) {
            Ok(s) => s,
            Err(Errno::NXIO) => break,
            Err(Errno::INVAL | Errno::NOTSUP) => return Ok(None),
            Err(e) => return Err(e.into()),
        };
        let end = rustix::fs::seek(&file, SeekFrom::Hole(start))?.min(len);
        if end > start {
            regions.push((start, end - start));
        }
        pos = end.max(start + 1);
    }
    let stored: u64 = regions.iter().map(|r| r.1).sum();
    Ok((stored < len).then_some(regions))
}

#[cfg(not(any(target_os = "linux", target_os = "android", target_os = "macos")))]
#[allow(clippy::unnecessary_wraps)] // the Unix twin can fail
fn data_regions(_path: &Path, _len: u64) -> std::io::Result<Option<Vec<(u64, u64)>>> {
    Ok(None)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn xattr_selection() {
        let opts = MetaOptions {
            xattrs: true,
            ..MetaOptions::none()
        };
        assert!(keep_xattr("user.comment", opts));
        assert!(keep_xattr("com.apple.FinderInfo", opts));
        assert!(!keep_xattr("security.selinux", opts));
        assert!(keep_xattr("com.apple.quarantine", opts));
        assert!(!keep_xattr("com.apple.provenance", opts));
        assert!(!keep_xattr("system.posix_acl_access", opts));
        let acls = MetaOptions {
            acls: true,
            ..MetaOptions::none()
        };
        assert!(keep_xattr("system.posix_acl_default", acls));
        assert!(!keep_xattr("user.comment", acls));
        assert!(!MetaOptions::none().any());
        assert!(MetaOptions::default().any());
    }

    #[cfg(any(target_os = "linux", target_os = "macos"))]
    #[test]
    fn collects_xattrs_and_holes() {
        use std::io::{Seek, SeekFrom, Write};

        use baler_core::ArchivePath;
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("f");
        let mut f = fs::File::create(&path).unwrap();
        f.write_all(b"head").unwrap();
        f.seek(SeekFrom::Start(8 << 20)).unwrap();
        f.write_all(b"tail").unwrap();
        drop(f);
        let xattrs_ok = xattr::set(&path, "user.baler", b"v").is_ok();
        let stat = fs::symlink_metadata(&path).unwrap();
        let mut entry = Entry::file(ArchivePath::new("f").unwrap(), stat.len());
        let opts = MetaOptions {
            xattrs: true,
            ..MetaOptions::default()
        };
        let mut warnings = Vec::new();
        collect(&path, &stat, &mut entry, opts, &mut warnings);
        assert!(warnings.is_empty(), "{warnings:?}");
        let meta = entry.meta.unwrap_or_default();
        if xattrs_ok {
            assert_eq!(meta.xattrs, [("user.baler".to_owned(), b"v".to_vec())]);
        }
        // File systems without hole support (or that fill holes) report none.
        if let Some(regions) = &meta.sparse {
            assert!(regions.iter().map(|r| r.1).sum::<u64>() < stat.len());
            assert_eq!(regions[0].0, 0);
        }
    }
}
