//! Archives inside executables: self-extractors (7-Zip, RAR, zip, CAB SFX) and installers
//! (NSIS), found in the overlay of a Windows PE, Linux ELF or macOS Mach-O stub — the bytes
//! after the image — or, for zip, through the end-of-central-directory record at the end
//! of the file.

use std::sync::Arc;

use baler_core::{Error, Format, IndexedArchive, Progress, Result, format::SNIFF_LEN, io::Blob};
use baler_format_zip::ZipIndex;

use crate::{
    Engine,
    open::{Content, Opened},
};

/// How far into the overlay signatures are searched for (stubs pad, signers append).
const SCAN_LIMIT: u64 = 16 << 20;
const MAX_SECTIONS: usize = 96;

/// A Mach-O image for one architecture, little-endian (every Mac since 2006): 32-bit and
/// 64-bit. A universal binary starts like a Java class file and is not looked into; the
/// stubs baler ships are one per architecture.
const MACHO: [&[u8; 4]; 2] = [b"\xce\xfa\xed\xfe", b"\xcf\xfa\xed\xfe"];
/// More load commands than this is not a stub (a large app has a few hundred KiB).
const MAX_LOAD_COMMANDS: usize = 4 << 20;

/// Whether `head` starts an executable this module looks inside.
pub(crate) fn is_executable(head: &[u8]) -> bool {
    head.starts_with(b"MZ")
        || head.starts_with(b"\x7fELF")
        || MACHO.iter().any(|m| head.starts_with(*m))
}

/// Where the executable image ends, `None` if it is not PE, ELF or Mach-O.
fn overlay_start(blob: &Blob) -> Option<u64> {
    let mut dos = [0u8; 64];
    blob.read_exact_at(&mut dos, 0).ok()?;
    if dos.starts_with(b"\x7fELF") {
        return elf_end(blob, &dos);
    }
    if MACHO.iter().any(|m| dos.starts_with(*m)) {
        return macho_end(blob, &dos);
    }
    if &dos[..2] != b"MZ" {
        return None;
    }
    let pe = u64::from(u32::from_le_bytes(dos[60..64].try_into().ok()?));
    let mut coff = [0u8; 24];
    blob.read_exact_at(&mut coff, pe).ok()?;
    if &coff[..4] != b"PE\0\0" {
        return None;
    }
    let sections = usize::from(u16::from_le_bytes([coff[6], coff[7]])).min(MAX_SECTIONS);
    let optional = u64::from(u16::from_le_bytes([coff[20], coff[21]]));
    let mut table = vec![0u8; sections * 40];
    blob.read_exact_at(&mut table, pe + 24 + optional).ok()?;
    let end = table
        .as_chunks::<40>()
        .0
        .iter()
        .map(|s| {
            let size = u64::from(u32::from_le_bytes(s[16..20].try_into().expect("4 bytes")));
            let at = u64::from(u32::from_le_bytes(s[20..24].try_into().expect("4 bytes")));
            at + size
        })
        .max()
        .unwrap_or(0);
    Some(end.max(pe + 24 + optional + table.len() as u64))
}

/// The end of an ELF image: its section header table or its furthest segment.
fn elf_end(blob: &Blob, h: &[u8; 64]) -> Option<u64> {
    if h[5] != 1 {
        return None; // big-endian
    }
    let u16_at = |at: usize| u64::from(u16::from_le_bytes([h[at], h[at + 1]]));
    let u32_at = |b: &[u8], at: usize| {
        u64::from(u32::from_le_bytes(
            b[at..at + 4].try_into().expect("4 bytes"),
        ))
    };
    let u64_at = |b: &[u8], at: usize| Some(u64::from_le_bytes(b[at..at + 8].try_into().ok()?));
    let wide = match h[4] {
        1 => false,
        2 => true,
        _ => return None,
    };
    let (phoff, shoff, phent, phnum, shent, shnum) = if wide {
        (
            u64_at(h, 0x20)?,
            u64_at(h, 0x28)?,
            u16_at(0x36),
            u16_at(0x38),
            u16_at(0x3a),
            u16_at(0x3c),
        )
    } else {
        (
            u32_at(h, 0x1c),
            u32_at(h, 0x20),
            u16_at(0x2a),
            u16_at(0x2c),
            u16_at(0x2e),
            u16_at(0x30),
        )
    };
    let mut end = shoff.checked_add(shent * shnum)?;
    let entry = if wide { 56 } else { 32 };
    if phent >= entry && phnum <= 256 {
        let mut table = vec![0u8; usize::try_from(phent * phnum).ok()?];
        blob.read_exact_at(&mut table, phoff).ok()?;
        for p in table.chunks_exact(usize::try_from(phent).ok()?) {
            let (offset, size) = if wide {
                (u64_at(p, 8)?, u64_at(p, 32)?)
            } else {
                (u32_at(p, 4), u32_at(p, 16))
            };
            end = end.max(offset.saturating_add(size));
        }
    }
    Some(end)
}

/// The end of a Mach-O image: its furthest segment (the last, `__LINKEDIT`, holds the code
/// signature too).
fn macho_end(blob: &Blob, h: &[u8; 64]) -> Option<u64> {
    const LC_SEGMENT: u32 = 0x1;
    const LC_SEGMENT_64: u32 = 0x19;
    let u32_at = |b: &[u8], at: usize| {
        let bytes = b.get(at..at.checked_add(4)?)?;
        Some(u32::from_le_bytes(bytes.try_into().ok()?))
    };
    let u64_at = |b: &[u8], at: usize| {
        let bytes = b.get(at..at.checked_add(8)?)?;
        Some(u64::from_le_bytes(bytes.try_into().ok()?))
    };
    let header: u64 = if h[0] == 0xcf { 32 } else { 28 };
    let count = u32_at(h, 16)?;
    let size = usize::try_from(u32_at(h, 20)?).ok()?;
    if size > MAX_LOAD_COMMANDS {
        return None;
    }
    let mut commands = vec![0u8; size];
    blob.read_exact_at(&mut commands, header).ok()?;
    let mut end = header + size as u64;
    let mut at = 0usize;
    for _ in 0..count {
        let kind = u32_at(&commands, at)?;
        let len = usize::try_from(u32_at(&commands, at + 4)?).ok()?;
        if len < 8 || len > commands.len() - at {
            return None;
        }
        // After the command's kind and size and the segment's 16-byte name: address and
        // size in memory, then offset and size in the file.
        let segment = match kind {
            LC_SEGMENT_64 => Some((u64_at(&commands, at + 40)?, u64_at(&commands, at + 48)?)),
            LC_SEGMENT => Some((
                u64::from(u32_at(&commands, at + 32)?),
                u64::from(u32_at(&commands, at + 36)?),
            )),
            _ => None,
        };
        if let Some((offset, size)) = segment {
            end = end.max(offset.saturating_add(size));
        }
        at += len;
    }
    Some(end)
}

/// A baler self-extractor's payload, named by the trailer at the end of the file
/// (`sfx_write`): 7z or zip.
fn trailer(blob: &Blob) -> Option<(Format, u64)> {
    let len = blob.len();
    let mut t = [0u8; 16];
    blob.read_exact_at(&mut t, len.checked_sub(16)?).ok()?;
    if &t[..8] != crate::sfx_write::SFX_MAGIC {
        return None;
    }
    let at = u64::from_le_bytes(t[8..].try_into().ok()?);
    let mut head = [0u8; 6];
    blob.read_exact_at(&mut head, at).ok()?;
    let format = if head == *b"7z\xbc\xaf\x27\x1c" {
        Format::SevenZ
    } else if head.starts_with(b"PK\x03\x04") {
        Format::Zip
    } else {
        return None;
    };
    (at < len - 16).then_some((format, at))
}

/// The embedded archive's format and where it starts.
fn find(blob: &Blob) -> Option<(Format, u64)> {
    let start = overlay_start(blob)?;
    if let Some(found) = trailer(blob) {
        return Some(found);
    }
    if let Some(at) = baler_format_nsis::find(&blob.reader()) {
        return Some((Format::Nsis, at));
    }
    let len = blob.len().saturating_sub(start).min(SCAN_LIMIT);
    let mut window = vec![0u8; usize::try_from(len).ok()?];
    blob.read_exact_at(&mut window, start).ok()?;
    let known = |at: usize| {
        let head = &window[at..];
        let format = if head.starts_with(b"7z\xbc\xaf\x27\x1c") {
            Format::SevenZ
        } else if head.starts_with(b"Rar!\x1a\x07") {
            Format::Rar
        } else if head.starts_with(b"MSCF\0\0\0\0") {
            Format::Cab
        } else {
            return None;
        };
        Some((format, start + at as u64))
    };
    // Most stubs put the archive right after the image; some align or pad it.
    (0..window.len()).find_map(known)
}

impl Engine {
    /// Opens the archive embedded in an executable, or fails with `UnknownFormat`.
    pub(crate) fn open_sfx(
        &self,
        blob: &Blob,
        progress: Option<&Arc<dyn Progress>>,
        depth: usize,
    ) -> Result<Opened> {
        if let Some((format, at)) = find(blob) {
            if format == Format::Nsis {
                // The installer reader wants the whole executable (for the uninstaller stub).
                let reader = blob.reader().with_cancel(self.cancel.clone());
                return self.open_legacy(format, reader);
            }
            let inner = blob.slice_from(at);
            let mut head = vec![0u8; SNIFF_LEN.min(usize::try_from(inner.len()).unwrap_or(0))];
            inner.read_exact_at(&mut head, 0)?;
            if Format::sniff(&head) == Some(format) {
                return self.open(&inner, progress, depth);
            }
        }
        // A zip self-extractor: the zip reader finds the archive from its end.
        if overlay_start(blob).is_some() {
            let reader = blob.reader().with_cancel(self.cancel.clone());
            let reader = match progress {
                Some(p) => reader.with_progress(Arc::clone(p)),
                None => reader,
            };
            if let Ok(index) =
                ZipIndex::open_with(reader, self.password.as_deref(), self.name_charset)
                && index.len() > 0
            {
                return Ok(Opened {
                    layers: vec![Format::Zip],
                    content: Content::Indexed(Box::new(index)),
                });
            }
        }
        Err(Error::UnknownFormat)
    }
}
