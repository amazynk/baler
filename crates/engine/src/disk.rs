//! Disk images and the file systems inside them (read-only): ISO 9660, UDF, DMG, VHD, VHDX,
//! VMDK, VDI, QCOW2, `SquashFS`, MBR/GPT/APM partition tables, FAT, exFAT, NTFS, ext2/3/4,
//! HFS+ and APFS. Each opens to one indexed archive holding every partition's files.

use std::path::Path;

use baler_core::{
    Format, IndexedArchive, Result,
    io::{Blob, BlobReader},
};

use crate::{
    Engine,
    open::{Content, Opened},
};

/// Every disk-image format this build can read.
pub(crate) const FORMATS: &[Format] = &[
    Format::Iso,
    Format::Udf,
    Format::Dmg,
    Format::Vhd,
    Format::Vhdx,
    Format::Vmdk,
    Format::Vdi,
    Format::Qcow2,
    Format::SquashFs,
    Format::Mbr,
    Format::Gpt,
    Format::Apm,
    Format::Fat,
    Format::ExFat,
    Format::Ntfs,
    Format::Ext,
    Format::Hfs,
    Format::Apfs,
];

/// Checks what the first 512 bytes (and the name) suggested against the whole image:
/// disk-image signatures lie beyond the head (ISO and UDF at 32 KiB, ext and HFS+ at
/// 1 KiB, DMG and fixed VHD at the end), and a hybrid ISO also starts with an MBR. A DMG's
/// first chunk often looks like compressed data, so those get their trailer checked.
pub(crate) fn confirm(blob: &Blob, sniffed: Option<Format>) -> Result<Option<Format>> {
    match sniffed {
        None => baler_format_disk::detect(&blob.reader()),
        Some(f) if f.is_disk_image() => baler_format_disk::detect(&blob.reader()),
        Some(f) if f.is_compression() => {
            Ok(baler_format_disk::detect_container(&blob.reader())?.or(sniffed))
        }
        other => Ok(other),
    }
}

impl Engine {
    fn disk_options(&self, path: Option<&Path>) -> baler_format_disk::Options {
        baler_format_disk::Options {
            path: path.map(Path::to_path_buf),
            password: self.password.clone(),
            charset: self.name_charset,
        }
    }

    /// Opens a disk image stored as a directory (see [`baler_format_disk::is_bundle`]).
    pub(crate) fn open_bundle(&self, dir: &Path) -> Result<Opened> {
        let (layers, index) = baler_format_disk::open_bundle(dir, &self.disk_options(Some(dir)))?;
        let index: Box<dyn IndexedArchive> = Box::new(index);
        Ok(Opened {
            layers,
            content: Content::Indexed(index),
        })
    }

    /// `path` is the image's own file, when it is one (not inside an archive).
    pub(crate) fn open_disk(&self, src: BlobReader, path: Option<&Path>) -> Result<Opened> {
        let (layers, index) = baler_format_disk::open_with(src, &self.disk_options(path))?;
        let index: Box<dyn IndexedArchive> = Box::new(index);
        Ok(Opened {
            layers,
            content: Content::Indexed(index),
        })
    }
}
