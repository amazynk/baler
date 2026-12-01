//! Legacy and other multi-entry archives (LHA, ARJ, ARC, ZOO, ACE, CAB, CHM, ALZ, EGG, Apple
//! Archive, ar, cpio, RPM, xar, WIM, `StuffIt`, `PackIt`, Amiga LZX/DMS, game containers).
//! Read-only.
//!
//! Most are opened from random-access bytes into an [`IndexedArchive`]; cpio streams like
//! tar, and RPM is a layer: its header is skipped and the compressed cpio payload behind it
//! is peeled like any other stream.

use std::io::{BufRead, BufReader};

use baler_core::{
    Format, IndexedArchive, Result,
    format::SNIFF_LEN,
    io::{BUF_SIZE, BlobReader, peek},
};

use crate::{
    Engine,
    open::{Content, Opened},
};

/// Every legacy archive format this build can read.
pub(crate) const FORMATS: &[Format] = &[
    Format::Lha,
    Format::Arj,
    Format::Arc,
    Format::Zoo,
    Format::Ace,
    Format::Cab,
    Format::Chm,
    Format::Alz,
    Format::Egg,
    Format::AppleArchive,
    Format::Ar,
    Format::Cpio,
    Format::Rpm,
    Format::Xar,
    Format::Wim,
    Format::StuffIt,
    Format::PackIt,
    Format::AmigaLzx,
    Format::Dms,
    Format::Grp,
    Format::Pak,
    Format::Wad,
    Format::Nsis,
    Format::Msi,
    Format::Mpq,
    Format::Zpaq,
];

/// Opened from random-access bytes (buffered first when found inside a stream).
pub(crate) fn indexed(format: Format) -> bool {
    FORMATS.contains(&format) && !streamed(format)
}

/// Read front to back in the peeling loop.
pub(crate) fn streamed(format: Format) -> bool {
    FORMATS.contains(&format) && matches!(format, Format::Cpio | Format::Rpm)
}

/// What a streamed legacy format turned into.
pub(crate) enum Peeled {
    /// The content, and the layers it was found under (innermost first, ending with the
    /// format itself).
    Content(Vec<Format>, Content),
    /// One more layer peeled off; keep sniffing what is left.
    Layer(Box<dyn BufRead + Send>),
}

impl Engine {
    pub(crate) fn open_legacy(&self, format: Format, src: BlobReader) -> Result<Opened> {
        self.open_legacy_at(format, src, None)
    }

    /// Like [`Engine::open_legacy`], for a file at `path` on disk (a cabinet set and an
    /// installer's external cabinets are looked up beside it).
    pub(crate) fn open_legacy_at(
        &self,
        format: Format,
        src: BlobReader,
        path: Option<&std::path::Path>,
    ) -> Result<Opened> {
        let index: Box<dyn IndexedArchive> = match format {
            Format::Lha => Box::new(baler_format_lha::open_with(src, self.name_charset)?),
            Format::Arj => Box::new(baler_format_arj::open_with(src, self.name_charset)?),
            Format::Arc => Box::new(baler_format_arc::open(src)?),
            Format::Zoo => Box::new(baler_format_zoo::open(src)?),
            Format::Ace => Box::new(baler_format_ace::open(src)?),
            Format::Cab => Box::new(baler_format_cab::open_at(src, path)?),
            Format::Chm => Box::new(baler_format_chm::open(src)?),
            Format::Alz => Box::new(baler_format_alz::open_with(
                src,
                self.password.clone(),
                self.name_charset,
            )?),
            Format::AppleArchive => Box::new(baler_format_aar::open(src)?),
            Format::Egg => Box::new(baler_format_egg::open_with(
                src,
                self.password.clone(),
                self.name_charset,
            )?),
            Format::Ar => Box::new(baler_format_ar::open(src)?),
            Format::Xar => Box::new(baler_format_xar::open(src)?),
            Format::Wim => Box::new(baler_format_wim::open(src)?),
            Format::StuffIt | Format::PackIt => Box::new(baler_format_stuffit::open(src)?),
            Format::AmigaLzx => Box::new(baler_format_amiga::open(src)?),
            Format::Grp => Box::new(baler_format_game::open_grp(src)?),
            Format::Pak => Box::new(baler_format_game::open_pak(src)?),
            Format::Wad => Box::new(baler_format_game::open_wad(src)?),
            Format::Nsis => Box::new(baler_format_nsis::open(src)?),
            Format::Msi => baler_format_msi::open_at(src, path)?,
            // The base chain applies to the MPQ named on the command line, not nested ones
            // (one found by its header at the start goes through `open_mpq_at` instead).
            Format::Mpq if path.is_some() && !self.mpq_bases.is_empty() => {
                let bases = self
                    .mpq_bases
                    .iter()
                    .map(|p| Ok(baler_core::io::Blob::from_file(std::fs::File::open(p)?)?.reader()))
                    .collect::<Result<Vec<_>>>()?;
                Box::new(baler_format_mpq::open_with_bases(src, bases)?)
            }
            Format::Mpq => Box::new(baler_format_mpq::open(src)?),
            Format::Zpaq => Box::new(baler_format_zpaq::open_with_password(
                src,
                self.password.as_deref(),
            )?),
            Format::Dms => {
                // A disk image: one stream of plain data, like a compressed file.
                let adf = baler_format_amiga::dms::unpack(src)?;
                let size = adf.len() as u64;
                return Ok(Opened {
                    layers: vec![format],
                    content: Content::Single(Box::new(std::io::Cursor::new(adf)), Some(size)),
                });
            }
            _ => return Err(baler_core::Error::Unsupported(format!("reading {format}"))),
        };
        Ok(Opened {
            layers: vec![format],
            content: Content::Indexed(index),
        })
    }

    /// An MPQ archive opened from the file at `path`: over [`Engine::mpq_bases`], or else the
    /// base chain found beside it. Also returns the bases used and what to tell the user.
    pub(crate) fn open_mpq_at(
        &self,
        blob: &baler_core::io::Blob,
        path: &std::path::Path,
        progress: Option<&std::sync::Arc<dyn baler_core::Progress>>,
    ) -> Result<(Opened, Vec<std::path::PathBuf>, Option<String>)> {
        let mut src = blob.reader().with_cancel(self.cancel.clone());
        if let Some(p) = progress {
            src = src.with_progress(std::sync::Arc::clone(p));
        }
        let found = baler_format_mpq::open_at(src, path, &self.mpq_bases)?;
        let opened = Opened {
            layers: vec![Format::Mpq],
            content: Content::Indexed(Box::new(found.index)),
        };
        Ok((opened, found.bases, found.note))
    }

    pub(crate) fn open_legacy_stream(
        &self,
        format: Format,
        mut stream: Box<dyn BufRead + Send>,
    ) -> Result<Peeled> {
        match format {
            Format::Cpio => Ok(Peeled::Content(
                vec![Format::Cpio],
                Content::Stream(Box::new(baler_format_cpio::CpioReader::new(stream))),
            )),
            Format::Rpm => {
                let files = baler_format_cpio::rpm::read_headers(&mut stream)?;
                // The payload's compression, then (usually stripped) cpio, which needs the
                // header's file list.
                let mut layers = vec![Format::Rpm];
                let (head, rest) = peek(stream, SNIFF_LEN)?;
                stream = rest;
                if let Some(codec) = Format::sniff(&head)
                    .filter(|f| f.is_compression())
                    .and_then(|f| crate::open::codec(f).map(|c| (f, c)))
                {
                    layers.insert(0, codec.0);
                    let decoder = codec.1.parallel_decoder(stream, self.threads)?;
                    stream = Box::new(BufReader::with_capacity(BUF_SIZE, decoder));
                }
                let (head, rest) = peek(stream, SNIFF_LEN)?;
                if !head.starts_with(b"07070") {
                    // Not cpio: let the caller sniff what it is.
                    return Ok(Peeled::Layer(rest));
                }
                layers.insert(0, Format::Cpio);
                let reader = baler_format_cpio::CpioReader::with_rpm_files(rest, files);
                Ok(Peeled::Content(layers, Content::Stream(Box::new(reader))))
            }
            _ => Err(baler_core::Error::Unsupported(format!("reading {format}"))),
        }
    }
}
