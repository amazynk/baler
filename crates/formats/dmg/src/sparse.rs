//! Growable Apple disk images: sparse images (`.sparseimage`, one file starting `sprs`)
//! and sparse bundles (`.sparsebundle`, a directory of band files). Both store the disk in
//! fixed-size bands, only those ever written; the rest reads as zeros. An encrypted sparse
//! bundle keeps its `encrcdsa` header in the `token` file and encrypted bands.
//!
//! Layout per libmodi's notes on Mac OS disk image types.

use std::{
    fs::File,
    io,
    path::{Path, PathBuf},
    sync::{Arc, Mutex},
};

use baler_core::{Error, Result, io::Blob};
use baler_format_volume::{BlobVolume, ReadAt, Volume, be32, read_exact_at, read_vec};

const NAME: &str = "sparse image";
const HEADER: u64 = 4096;
/// Band table entries that fit in the 4 KiB header.
const MAX_BANDS: u64 = (HEADER - 64) / 4;

fn bad(what: impl std::fmt::Display) -> Error {
    Error::corrupt(NAME, what)
}

/// Whether `vol` starts with a sparse image header.
#[must_use]
pub fn probe(vol: &dyn ReadAt) -> bool {
    let mut b = [0u8; 12];
    read_exact_at(vol, 0, &mut b, NAME).is_ok() && &b[..4] == b"sprs" && be32(&b, 8) != 0
}

/// A disk made of bands, some stored (at a byte offset of `vol`), the rest zeros.
struct Banded {
    vol: Volume,
    band: u64,
    size: u64,
    bands: Vec<Option<u64>>,
}

impl ReadAt for Banded {
    fn read_at(&self, offset: u64, buf: &mut [u8]) -> io::Result<usize> {
        if offset >= self.size || buf.is_empty() {
            return Ok(0);
        }
        let index = offset / self.band;
        let within = offset % self.band;
        let n = buf
            .len()
            .min(usize::try_from(self.band - within).unwrap_or(usize::MAX))
            .min(usize::try_from(self.size - offset).unwrap_or(usize::MAX));
        match self.bands.get(index as usize).copied().flatten() {
            None => buf[..n].fill(0),
            Some(at) => {
                read_exact_at(&*self.vol, at + within, &mut buf[..n], NAME)
                    .map_err(io::Error::other)?;
            }
        }
        Ok(n)
    }

    fn size(&self) -> u64 {
        self.size
    }
}

/// Opens a sparse image's disk.
pub fn open(vol: Volume) -> Result<Volume> {
    let h = read_vec(&*vol, 0, HEADER, NAME)?;
    if &h[..4] != b"sprs" {
        return Err(bad("no sparse image header"));
    }
    let per_band = u64::from(be32(&h, 8));
    let sectors = u64::from(be32(&h, 16));
    if per_band == 0 || per_band > 1 << 24 {
        return Err(bad("bad band size"));
    }
    let band = per_band * 512;
    let size = sectors * 512;
    let count = sectors.div_ceil(per_band);
    if count > MAX_BANDS {
        return Err(Error::Unsupported(format!(
            "sparse images of more than {MAX_BANDS} bands"
        )));
    }
    let mut bands = vec![None; count as usize];
    // Entry `i` names which band of the disk the i-th band stored in the file is.
    for i in 0..MAX_BANDS {
        let id = u64::from(be32(&h, 64 + i as usize * 4));
        if id == 0 {
            continue;
        }
        let slot = bands
            .get_mut((id - 1) as usize)
            .ok_or_else(|| bad("band outside the disk"))?;
        if slot.is_some() {
            return Err(bad("a band is stored twice"));
        }
        *slot = Some(HEADER + i * band);
    }
    Ok(Arc::new(Banded {
        vol,
        band,
        size,
        bands,
    }))
}

/// Whether `dir` is a sparse bundle: a directory with an `Info.plist` naming the type.
#[must_use]
pub fn is_bundle(dir: &Path) -> bool {
    dir.is_dir()
        && std::fs::read(dir.join("Info.plist"))
            .is_ok_and(|p| String::from_utf8_lossy(&p).contains("sparsebundle"))
}

/// One integer value of a property list (`<key>name</key><integer>N</integer>`).
fn plist_integer(plist: &str, key: &str) -> Option<u64> {
    let at = plist.find(&format!("<key>{key}</key>"))?;
    let rest = &plist[at..];
    let open = rest.find("<integer>")? + 9;
    let close = rest[open..].find("</integer>")? + open;
    rest[open..close].trim().parse().ok()
}

/// A sparse bundle's bands as one volume: band `i` is the file `bands/<i in hex>`;
/// missing bands, and the part of a band past its file's end, read as zeros.
struct Bundle {
    dir: PathBuf,
    band: u64,
    size: u64,
    /// Band files, opened on first use.
    open: Mutex<Vec<BandFile>>,
}

#[derive(Clone)]
enum BandFile {
    Unopened,
    Missing,
    Open(Arc<BlobVolume>),
}

impl Bundle {
    fn band_file(&self, index: u64) -> io::Result<Option<Arc<BlobVolume>>> {
        let mut open = self
            .open
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let slot = open
            .get_mut(index as usize)
            .ok_or_else(|| io::Error::other("band out of range"))?;
        match slot {
            BandFile::Missing => return Ok(None),
            BandFile::Open(v) => return Ok(Some(v.clone())),
            BandFile::Unopened => {}
        }
        let path = self.dir.join("bands").join(format!("{index:x}"));
        let vol = match File::open(&path) {
            Ok(f) => Some(Arc::new(
                BlobVolume::new(Blob::from_file(f)?.reader()).map_err(io::Error::other)?,
            )),
            Err(e) if e.kind() == io::ErrorKind::NotFound => None,
            Err(e) => return Err(e),
        };
        *slot = vol.clone().map_or(BandFile::Missing, BandFile::Open);
        Ok(vol)
    }
}

impl ReadAt for Bundle {
    fn read_at(&self, offset: u64, buf: &mut [u8]) -> io::Result<usize> {
        if offset >= self.size || buf.is_empty() {
            return Ok(0);
        }
        let index = offset / self.band;
        let within = offset % self.band;
        let n = buf
            .len()
            .min(usize::try_from(self.band - within).unwrap_or(usize::MAX))
            .min(usize::try_from(self.size - offset).unwrap_or(usize::MAX));
        let buf = &mut buf[..n];
        match self.band_file(index)? {
            None => buf.fill(0),
            Some(v) => {
                let have = usize::try_from(v.size().saturating_sub(within))
                    .unwrap_or(usize::MAX)
                    .min(n);
                read_exact_at(&*v, within, &mut buf[..have], NAME).map_err(io::Error::other)?;
                buf[have..].fill(0);
            }
        }
        Ok(n)
    }

    fn size(&self) -> u64 {
        self.size
    }
}

impl std::fmt::Debug for Bundle {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Bundle")
            .field("dir", &self.dir)
            .finish_non_exhaustive()
    }
}

/// Opens a sparse bundle directory's disk (decrypting it with `password` if its `token`
/// holds an encryption header).
pub fn open_bundle(dir: &Path, password: Option<&[u8]>) -> Result<Volume> {
    let plist =
        std::fs::read(dir.join("Info.plist")).or_else(|_| std::fs::read(dir.join("Info.bckup")))?;
    if plist.len() > 1 << 20 {
        return Err(bad("Info.plist too large"));
    }
    let plist = String::from_utf8_lossy(&plist);
    if !plist.contains("com.apple.diskimage.sparsebundle") {
        return Err(bad("not a sparse bundle"));
    }
    let band = plist_integer(&plist, "band-size").ok_or_else(|| bad("no band-size"))?;
    let size = plist_integer(&plist, "size").ok_or_else(|| bad("no size"))?;
    if band == 0 || band > 1 << 32 {
        return Err(bad("bad band size"));
    }
    let count = size.div_ceil(band);
    if count > 1 << 24 {
        return Err(bad("too many bands"));
    }
    let bands: Volume = Arc::new(Bundle {
        dir: dir.to_path_buf(),
        band,
        size,
        open: Mutex::new(vec![BandFile::Unopened; count as usize]),
    });
    let token = std::fs::read(dir.join("token")).unwrap_or_default();
    if token.starts_with(b"encrcdsa") {
        let header = baler_format_volume::MemVolume(token);
        return crate::encrypted::open_parts(&header, bands, password);
    }
    Ok(bands)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn plist_integers() {
        let p = "<dict><key>band-size</key>\n\t<integer>8388608</integer><key>size</key><integer>42</integer>";
        assert_eq!(plist_integer(p, "band-size"), Some(8_388_608));
        assert_eq!(plist_integer(p, "size"), Some(42));
        assert_eq!(plist_integer(p, "nope"), None);
    }
}
