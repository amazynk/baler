//! Disk images for baler: what an image is, and everything in it as one archive.
//!
//! An image may be a container that stores a virtual disk (DMG, VHD, VHDX), a partitioned
//! disk (MBR with extended partitions, GPT, Apple partition map), or a file system
//! directly (ISO 9660, UDF, `SquashFS`, FAT, exFAT, NTFS, ext2/3/4, HFS+, APFS). They are peeled in
//! that order. A disk with one usable partition shows that file system's files at the top;
//! with several, each partition becomes a folder named like 7-Zip names them (`0.ntfs`,
//! `1.EFI.fat` when the partition table names it), and a partition whose file system is unknown (or unreadable) becomes a plain
//! file (`2.img`) holding its bytes.

mod partitions;

use std::{path::PathBuf, sync::Arc};

use baler_core::{Error, Format, Result, io::BlobReader, text::Charset};
use baler_format_legacy::MemberIndex;
use baler_format_volume::{
    BlobVolume, Disk, DiskBuilder, Listing, ReadAt, Slice, Volume, component, join,
};

/// The archive an image opens to.
pub type DiskIndex = MemberIndex<Disk>;

/// Nested partition tables followed (a partition holding another partitioned disk).
const MAX_NESTING: usize = 4;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Fs {
    Iso,
    Udf,
    Squash,
    Ntfs,
    ExFat,
    Fat,
    Ext,
    Hfs,
    Apfs,
}

/// The folder below a volume that holds its snapshots, one folder each.
const SNAPSHOTS: &str = "@snapshots";

/// What a file system contributes: one listing, or (APFS) one per volume.
enum Part {
    /// A listing, named when it is one of several volumes, with its snapshots (name and
    /// listing) shown read-only below [`SNAPSHOTS`].
    Listing(String, Listing, Vec<(String, Listing)>),
    /// A volume that is listed but cannot be read, and why.
    Locked(String, String),
}

/// Places a file system's parts below `prefix`: one at the prefix itself, several as
/// folders named after them.
fn place(disk: &mut DiskBuilder, prefix: &str, parts: Vec<Part>) -> Result<()> {
    if let Some(Part::Locked(_, why)) = parts.iter().find(|p| matches!(p, Part::Locked(..)))
        && parts.iter().all(|p| matches!(p, Part::Locked(..)))
    {
        return Err(Error::Unsupported(why.clone()));
    }
    let single = parts.len() == 1;
    let mut used = std::collections::HashSet::new();
    for (i, part) in parts.into_iter().enumerate() {
        let name = match &part {
            Part::Listing(n, ..) | Part::Locked(n, _) => n.clone(),
        };
        let mut name = component(&name).unwrap_or_else(|| i.to_string());
        if !used.insert(name.clone()) {
            name = format!("{name}.{i}");
            used.insert(name.clone());
        }
        match part {
            Part::Listing(_, listing, snapshots) => {
                let at = if single {
                    prefix.to_owned()
                } else {
                    join(prefix, &name)
                };
                mount_with_snapshots(disk, &at, listing, snapshots)?;
            }
            // Listed as an empty folder marked encrypted (extracting it warns), so the
            // other volumes still extract.
            Part::Locked(_, why) => disk.locked_because(&join(prefix, &name), &why),
        }
    }
    Ok(())
}

/// Mounts a volume at `at`, its snapshots below `at/@snapshots/<name>` (a name the volume
/// itself uses at its top gets a `~`).
fn mount_with_snapshots(
    disk: &mut DiskBuilder,
    at: &str,
    listing: Listing,
    snapshots: Vec<(String, Listing)>,
) -> Result<()> {
    let mut folder = SNAPSHOTS.to_owned();
    while listing
        .members
        .iter()
        .any(|m| m.name == folder || m.name.starts_with(&format!("{folder}/")))
    {
        folder.push('~');
    }
    disk.mount(at, listing)?;
    if !snapshots.is_empty() {
        disk.dir(&join(at, &folder));
    }
    let mut used = std::collections::HashSet::new();
    for (i, (name, snap)) in snapshots.into_iter().enumerate() {
        let mut name = component(&name).unwrap_or_else(|| i.to_string());
        if !used.insert(name.clone()) {
            name = format!("{name}.{i}");
            used.insert(name.clone());
        }
        disk.mount(&join(&join(at, &folder), &name), snap)?;
    }
    Ok(())
}

impl Fs {
    fn format(self) -> Format {
        match self {
            Self::Iso => Format::Iso,
            Self::Udf => Format::Udf,
            Self::Squash => Format::SquashFs,
            Self::Ntfs => Format::Ntfs,
            Self::ExFat => Format::ExFat,
            Self::Fat => Format::Fat,
            Self::Ext => Format::Ext,
            Self::Hfs => Format::Hfs,
            Self::Apfs => Format::Apfs,
        }
    }

    fn parts(self, vol: Volume, opts: &Options) -> Result<Vec<Part>> {
        if self == Self::Apfs {
            return Ok(baler_format_apfs::open(vol)?
                .into_iter()
                .map(|v| {
                    if v.encrypted {
                        Part::Locked(
                            v.name,
                            "encrypted APFS volumes (the volume's keys live in the \
                             keybag, unlocked by the Mac)"
                                .into(),
                        )
                    } else {
                        let snapshots = v
                            .snapshots
                            .into_iter()
                            .map(|s| (s.name, s.listing))
                            .collect();
                        Part::Listing(v.name, v.listing, snapshots)
                    }
                })
                .collect());
        }
        Ok(vec![Part::Listing(
            String::new(),
            self.open(vol, opts)?,
            Vec::new(),
        )])
    }

    fn open(self, vol: Volume, opts: &Options) -> Result<Listing> {
        match self {
            Self::Iso => baler_format_iso::open(vol),
            Self::Udf => {
                let mut listing = baler_format_udf::open(vol.clone())?;
                // UDF bridge images keep their El Torito boot catalog on the ISO side.
                listing
                    .members
                    .extend(baler_format_iso::boot_entries(&*vol));
                Ok(listing)
            }
            Self::Squash => baler_format_squashfs::open(vol),
            Self::Ntfs => baler_format_ntfs::open(vol),
            Self::ExFat => baler_format_fat::exfat::open(vol),
            Self::Fat => baler_format_fat::open_with(vol, opts.charset),
            Self::Ext => baler_format_ext::open(vol),
            Self::Hfs => baler_format_hfs::open(vol),
            Self::Apfs => unreachable!("APFS opens through `parts`"),
        }
    }
}

/// The file system at the start of `vol`, if any.
fn file_system(vol: &dyn ReadAt) -> Option<Fs> {
    // UDF first: Windows and video discs keep a token ISO 9660 side.
    if baler_format_udf::probe(vol) {
        Some(Fs::Udf)
    } else if baler_format_iso::probe(vol) {
        Some(Fs::Iso)
    } else if baler_format_squashfs::probe(vol) {
        Some(Fs::Squash)
    } else if baler_format_ntfs::probe(vol) {
        Some(Fs::Ntfs)
    } else if baler_format_fat::exfat::probe(vol) {
        Some(Fs::ExFat)
    } else if baler_format_fat::probe(vol).is_some() {
        Some(Fs::Fat)
    } else if baler_format_ext::probe(vol) {
        Some(Fs::Ext)
    } else if baler_format_hfs::probe(vol) {
        Some(Fs::Hfs)
    } else if baler_format_apfs::probe(vol) {
        Some(Fs::Apfs)
    } else {
        None
    }
}

/// The partition table of `vol`, if any.
fn table(vol: &dyn ReadAt) -> Option<Format> {
    if partitions::gpt_header(vol).is_some() {
        Some(Format::Gpt)
    } else if partitions::is_apm(vol) {
        Some(Format::Apm)
    } else if partitions::is_mbr(vol) {
        Some(Format::Mbr)
    } else {
        None
    }
}

/// A container storing a virtual disk.
fn container(vol: &dyn ReadAt) -> Option<Format> {
    if baler_format_vhd::probe_vhdx(vol) {
        Some(Format::Vhdx)
    } else if baler_format_vhd::probe(vol) {
        Some(Format::Vhd)
    } else if baler_format_dmg::probe_any(vol) {
        Some(Format::Dmg)
    } else {
        baler_format_vdisk::probe(vol)
    }
}

/// What `src` holds, if it is a disk image or file system baler can read.
pub fn detect(src: &BlobReader) -> Result<Option<Format>> {
    let vol = BlobVolume::new(src.clone())?;
    Ok(container(&vol)
        .or_else(|| file_system(&vol).map(Fs::format))
        .or_else(|| table(&vol)))
}

/// Only the containers recognised by their trailer (DMG, fixed VHD): what to check when the
/// start of a file looked like compressed data (a DMG's first chunk often does).
pub fn detect_container(src: &BlobReader) -> Result<Option<Format>> {
    Ok(container(&BlobVolume::new(src.clone())?))
}

/// How to open an image: what the engine knows beyond its bytes.
#[derive(Debug, Clone, Default)]
pub struct Options {
    /// The image's own file, when it is one on disk (not inside an archive): differencing
    /// VHD/VHDX disks look for their parent beside it.
    pub path: Option<PathBuf>,
    /// For encrypted DMGs.
    pub password: Option<Arc<[u8]>>,
    /// Decodes names stored in an unknown OEM code page (FAT short names) with this.
    pub charset: Option<Charset>,
}

/// Opens an image: the layers found (innermost first, e.g. `[Ntfs, Mbr, Vhd]`) and its
/// contents.
pub fn open(src: BlobReader) -> Result<(Vec<Format>, DiskIndex)> {
    open_with(src, &Options::default())
}

/// Like [`open`], with what the engine knows beyond the image's bytes.
pub fn open_with(src: BlobReader, opts: &Options) -> Result<(Vec<Format>, DiskIndex)> {
    let base: Volume = Arc::new(BlobVolume::new(src.clone())?);
    let path = opts.path.as_deref();
    let (layers, vol) = match container(&*base) {
        Some(Format::Vhdx) => (
            vec![Format::Vhdx],
            baler_format_vhd::open_vhdx_at(base, path)?,
        ),
        Some(Format::Vhd) => (vec![Format::Vhd], baler_format_vhd::open_at(base, path)?),
        Some(f @ (Format::Vmdk | Format::Vdi | Format::Qcow2)) => {
            (vec![f], baler_format_vdisk::open_at(base, path)?)
        }
        Some(Format::Dmg) => (
            vec![Format::Dmg],
            baler_format_dmg::open_at(base, path, opts.password.as_deref())?,
        ),
        _ => (Vec::new(), base),
    };
    contents(layers, &vol, src, opts)
}

/// Whether `path` is a disk image stored as a directory (a `.sparsebundle`), which
/// [`open_bundle`] opens.
#[must_use]
pub fn is_bundle(path: &std::path::Path) -> bool {
    baler_format_dmg::sparse::is_bundle(path)
}

/// Opens a sparse bundle directory (decrypted with the password in `opts` if encrypted).
pub fn open_bundle(dir: &std::path::Path, opts: &Options) -> Result<(Vec<Format>, DiskIndex)> {
    let vol = baler_format_dmg::sparse::open_bundle(dir, opts.password.as_deref())?;
    let vol = baler_format_dmg::inner(vol)?;
    let src = baler_core::io::Blob::from_vec(Vec::new()).reader();
    contents(vec![Format::Dmg], &vol, src, opts)
}

/// The archive of everything on `vol`, a virtual disk found inside `layers`.
fn contents(
    mut layers: Vec<Format>,
    vol: &Volume,
    src: BlobReader,
    opts: &Options,
) -> Result<(Vec<Format>, DiskIndex)> {
    let mut disk = DiskBuilder::new();
    let found = assemble(&mut disk, vol, "", 0, opts)?;
    if found.is_empty() {
        if layers.is_empty() {
            return Err(Error::UnknownFormat);
        }
        // A virtual disk with nothing baler recognises: its raw bytes.
        disk.raw("disk.img", vol.clone());
    }
    layers.splice(0..0, found);
    Ok((layers, disk.finish(src)))
}

/// Adds what `vol` holds below `prefix`; returns the layers found (innermost first).
fn assemble(
    disk: &mut DiskBuilder,
    vol: &Volume,
    prefix: &str,
    depth: usize,
    opts: &Options,
) -> Result<Vec<Format>> {
    if let Some(fs) = file_system(&**vol) {
        place(disk, prefix, fs.parts(vol.clone(), opts)?)?;
        return Ok(vec![fs.format()]);
    }
    if depth >= MAX_NESTING {
        return Ok(Vec::new());
    }
    let Some(kind) = table(&**vol) else {
        return Ok(Vec::new());
    };
    let parts = match kind {
        Format::Gpt => partitions::gpt(&**vol)?,
        Format::Apm => partitions::apm(&**vol)?,
        _ => partitions::mbr(&**vol)?,
    };
    let size = vol.size();
    let slices: Vec<Volume> = parts
        .iter()
        .filter(|p| p.len > 0 && p.start < size)
        .map(|p| Slice::volume(vol.clone(), p.start, p.len))
        .collect();
    let typed_apfs: Vec<bool> = parts
        .iter()
        .filter(|p| p.len > 0 && p.start < size)
        .map(|p| p.apfs)
        .collect();
    let kinds: Vec<Option<Fs>> = slices
        .iter()
        .zip(&typed_apfs)
        .map(|(s, &apfs)| {
            if apfs && baler_format_apfs::probe(&**s) {
                Some(Fs::Apfs)
            } else {
                file_system(&**s)
            }
        })
        .collect();
    if let [only] = slices.as_slice()
        && kinds[0].is_some()
    {
        let mut inner = assemble(disk, only, prefix, depth + 1, opts)?;
        inner.push(kind);
        return Ok(inner);
    }
    let names: Vec<&str> = parts
        .iter()
        .filter(|p| p.len > 0 && p.start < size)
        .map(|p| p.name.as_str())
        .collect();
    for (i, ((slice, fs), label)) in slices.iter().zip(&kinds).zip(names).enumerate() {
        let ext = fs.map_or("img", |f| f.format().name());
        // 7-Zip's names: `0.ntfs`, or `0.EFI.fat` when the table names the partition.
        let name = match component(label) {
            Some(label) => format!("{i}.{label}.{ext}"),
            None => format!("{i}.{ext}"),
        };
        let path = join(prefix, &name);
        let listed = fs.and_then(|f| f.parts(slice.clone(), opts).ok());
        if let Some(parts) = listed {
            place(disk, &path, parts)?;
            continue;
        }
        // A partitioned disk inside a partition, or something unknown: the raw bytes (or
        // their contents, if they hold another partition table).
        if table(&**slice).is_some() && depth + 1 < MAX_NESTING {
            let found = assemble(disk, slice, &path, depth + 1, opts)?;
            if !found.is_empty() {
                continue;
            }
        }
        disk.raw(&path, slice.clone());
    }
    Ok(vec![kind])
}
