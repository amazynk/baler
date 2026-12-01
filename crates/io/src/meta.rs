//! Restoring metadata beyond mode and time: owner, extended attributes, POSIX ACLs (which
//! travel as `system.posix_acl_*` xattrs), setuid/setgid/sticky bits, and sparse files.
//! Kept out of the main write path: [`Sink`](crate::Sink) calls in here only for entries
//! that carry [`Meta`] or when an option asks for it.

use std::{
    fs::File,
    io::{self, Seek, SeekFrom, Write},
};

use baler_core::{Entry, Meta, meta::is_acl};

use crate::ExtractOptions;

/// Mode bits to restore: setuid/setgid/sticky only with `special`.
#[cfg_attr(not(unix), allow(dead_code))] // no mode bits on Windows
pub(crate) fn restorable_mode(mode: u32, default: u32, special: bool) -> u32 {
    let perms = mode & 0o777;
    let perms = if perms == 0 { default } else { perms };
    if special {
        perms | (mode & 0o7000)
    } else {
        perms
    }
}

/// Which xattrs of `meta` to restore under `opts`.
pub(crate) fn wanted_xattrs<'m>(
    meta: &'m Meta,
    opts: &ExtractOptions,
) -> impl Iterator<Item = &'m (String, Vec<u8>)> + use<'m> {
    let (xattrs, acls) = (opts.xattrs, opts.acls);
    meta.xattrs
        .iter()
        .filter(move |(name, _)| if is_acl(name) { acls } else { xattrs })
}

/// Applies owner and xattrs to a freshly written file or directory; failures become
/// warnings (one per kind, so a file system without xattrs does not flood the report).
pub(crate) fn apply(file: &File, entry: &Entry, opts: &ExtractOptions, warn: &dyn Fn(String)) {
    let Some(meta) = entry.meta.as_deref() else {
        return;
    };
    if opts.owner {
        set_owner(file, meta).unwrap_or_else(|e| warn(format!("owner of `{}`: {e}", entry.path)));
    }
    for (name, value) in wanted_xattrs(meta, opts) {
        if let Err(e) = set_xattr(file, name, value) {
            warn(format!("xattr `{name}` of `{}`: {e}", entry.path));
        }
    }
}

#[cfg(unix)]
fn set_owner(file: &File, meta: &Meta) -> io::Result<()> {
    let id = |v: Option<u64>| v.and_then(|v| u32::try_from(v).ok());
    match (id(meta.uid), id(meta.gid)) {
        (None, None) => Ok(()),
        (uid, gid) => std::os::unix::fs::fchown(file, uid, gid),
    }
}

#[cfg(not(unix))]
#[allow(clippy::unnecessary_wraps)] // the Unix twin can fail
fn set_owner(_file: &File, _meta: &Meta) -> io::Result<()> {
    Ok(())
}

#[cfg(any(target_os = "linux", target_os = "android", target_os = "macos"))]
fn set_xattr(file: &File, name: &str, value: &[u8]) -> io::Result<()> {
    xattr::FileExt::set_xattr(file, name, value)
}

#[cfg(not(any(target_os = "linux", target_os = "android", target_os = "macos")))]
fn set_xattr(_file: &File, _name: &str, _value: &[u8]) -> io::Result<()> {
    Err(io::Error::new(
        io::ErrorKind::Unsupported,
        "extended attributes are not supported on this platform",
    ))
}

/// Whether this process runs as root, so it may give files away (restore owners).
/// `dir` is writable scratch space for the probe where `/proc` is unavailable.
#[cfg(unix)]
pub(crate) fn is_root(dir: &std::path::Path) -> bool {
    use std::os::unix::fs::MetadataExt;
    // `/proc/self` is owned by the effective uid on Linux; elsewhere a new file is.
    if let Ok(m) = std::fs::metadata("/proc/self") {
        return m.uid() == 0;
    }
    let probe = dir.join(format!(".baler-owner-{}", std::process::id()));
    let Ok(file) = File::create(&probe) else {
        return false;
    };
    let uid = file.metadata().map(|m| m.uid());
    drop(file);
    let _ = std::fs::remove_file(&probe);
    uid.is_ok_and(|u| u == 0)
}

#[cfg(not(unix))]
pub(crate) fn is_root(_dir: &std::path::Path) -> bool {
    false
}

/// Block size for hole detection: runs of zeros this long and aligned are skipped.
const HOLE_BLOCK: usize = 4096;

/// Writes data with all-zero blocks turned into holes (seeks), then sets the final length,
/// so sparse files stay sparse on file systems that support it (others just get zeros).
pub(crate) struct SparseWriter<W: Write + Seek> {
    inner: W,
    /// Logical position, ahead of the inner position while skipping zeros.
    pos: u64,
    written_to: u64,
    /// Partial block carried between writes so detection stays block-aligned.
    pending: Vec<u8>,
}

impl<W: Write + Seek> SparseWriter<W> {
    pub(crate) fn new(inner: W) -> Self {
        Self {
            inner,
            pos: 0,
            written_to: 0,
            pending: Vec::with_capacity(HOLE_BLOCK),
        }
    }

    fn emit(&mut self, block: &[u8]) -> io::Result<()> {
        if block.len() == HOLE_BLOCK && block.iter().all(|&b| b == 0) {
            self.pos += block.len() as u64;
            return Ok(());
        }
        if self.written_to != self.pos {
            self.inner.seek(SeekFrom::Start(self.pos))?;
        }
        self.inner.write_all(block)?;
        self.pos += block.len() as u64;
        self.written_to = self.pos;
        Ok(())
    }

    /// Flushes the tail and extends the file over a trailing hole (`set_len`); returns the
    /// inner writer.
    pub(crate) fn finish(
        mut self,
        set_len: impl FnOnce(&mut W, u64) -> io::Result<()>,
    ) -> io::Result<W> {
        let tail = std::mem::take(&mut self.pending);
        if !tail.is_empty() {
            self.emit(&tail)?;
        }
        if self.written_to != self.pos {
            set_len(&mut self.inner, self.pos)?;
        }
        Ok(self.inner)
    }
}

impl<W: Write + Seek> Write for SparseWriter<W> {
    fn write(&mut self, mut buf: &[u8]) -> io::Result<usize> {
        let n = buf.len();
        if !self.pending.is_empty() {
            let take = (HOLE_BLOCK - self.pending.len()).min(buf.len());
            self.pending.extend_from_slice(&buf[..take]);
            buf = &buf[take..];
            if self.pending.len() == HOLE_BLOCK {
                let block = std::mem::take(&mut self.pending);
                self.emit(&block)?;
                self.pending = block;
                self.pending.clear();
            }
        }
        while buf.len() >= HOLE_BLOCK {
            let (block, rest) = buf.split_at(HOLE_BLOCK);
            self.emit(block)?;
            buf = rest;
        }
        self.pending.extend_from_slice(buf);
        Ok(n)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.inner.flush()
    }
}

#[cfg(test)]
mod tests {
    use std::io::Cursor;

    use super::*;

    #[test]
    fn modes() {
        assert_eq!(restorable_mode(0o4755, 0o644, false), 0o755);
        assert_eq!(restorable_mode(0o4755, 0o644, true), 0o4755);
        assert_eq!(restorable_mode(0o1777, 0o755, true), 0o1777);
        assert_eq!(restorable_mode(0o2000, 0o644, true), 0o2644);
        assert_eq!(restorable_mode(0, 0o644, false), 0o644);
    }

    #[test]
    fn xattr_filter() {
        let meta = Meta {
            xattrs: vec![
                ("user.a".into(), b"1".to_vec()),
                ("system.posix_acl_access".into(), vec![2]),
            ],
            ..Meta::default()
        };
        let names = |xattrs, acls| {
            let opts = ExtractOptions {
                xattrs,
                acls,
                ..ExtractOptions::default()
            };
            wanted_xattrs(&meta, &opts)
                .map(|(n, _)| n.as_str())
                .collect::<Vec<_>>()
        };
        assert_eq!(names(true, false), ["user.a"]);
        assert_eq!(names(false, true), ["system.posix_acl_access"]);
        assert_eq!(names(true, true).len(), 2);
        assert_eq!(names(false, false), [] as [&str; 0]);
    }

    #[test]
    fn sparse_writer_output_matches_input() {
        let mut data = vec![0u8; HOLE_BLOCK * 10 + 123];
        data[HOLE_BLOCK * 3 + 5] = 7;
        data[HOLE_BLOCK * 10 + 100] = 9;
        for chunk in [1usize, 100, HOLE_BLOCK - 1, HOLE_BLOCK, 3 * HOLE_BLOCK + 17] {
            let mut w = SparseWriter::new(Cursor::new(Vec::new()));
            for piece in data.chunks(chunk) {
                w.write_all(piece).unwrap();
            }
            let out = w
                .finish(|c, len| {
                    c.get_mut().resize(len as usize, 0);
                    Ok(())
                })
                .unwrap()
                .into_inner();
            assert_eq!(out, data, "chunk {chunk}");
        }
        // All zeros: nothing written, only the length set.
        let mut w = SparseWriter::new(Cursor::new(Vec::new()));
        w.write_all(&[0; HOLE_BLOCK * 2]).unwrap();
        let mut set = None;
        w.finish(|_, len| {
            set = Some(len);
            Ok(())
        })
        .unwrap();
        assert_eq!(set, Some(HOLE_BLOCK as u64 * 2));
    }
}
