//! Turns raw bytes into something walkable by peeling compression layers until a container
//! (or plain data) is reached.

use std::{
    io::{BufRead, BufReader, Read},
    num::NonZeroUsize,
    sync::Arc,
};

use baler_codec_bzip2::Bzip2;
use baler_codec_gzip::Gzip;
use baler_codec_lz4::Lz4;
use baler_codec_lzip::Lzip;
use baler_codec_xz::Xz;
use baler_codec_zstd::Zstd;
use baler_core::{
    ArchiveReader, Codec, Error, Format, IndexedArchive, Progress, Result, StreamArchive,
    format::{DEEP_SNIFF_LEN, SNIFF_LEN},
    io::{BUF_SIZE, Blob, BlobReader, ThreadedReader, peek, read_head},
};
use baler_format_sevenz::SevenZIndex;
use baler_format_tar::TarReader;
use baler_format_zip::ZipIndex;

use crate::Engine;

/// Compressed inputs smaller than this decode on the calling thread: worker threads would
/// cost more to start than they save.
const PARALLEL_INPUT: u64 = 256 << 10;

pub(crate) enum Content {
    Indexed(Box<dyn IndexedArchive>),
    Stream(Box<dyn StreamArchive>),
    /// Plain data under one or more compression layers, with its size when recorded.
    Single(Box<dyn Read + Send>, Option<u64>),
}

pub(crate) struct Opened {
    /// Innermost first, like file extensions read right to left.
    pub layers: Vec<Format>,
    pub content: Content,
}

pub(crate) fn codec(format: Format) -> Option<&'static dyn Codec> {
    match format {
        Format::Gzip => Some(&Gzip),
        Format::Bzip2 => Some(&Bzip2),
        Format::Lz4 => Some(&Lz4),
        Format::Zstd => Some(&Zstd),
        Format::Xz => Some(&Xz),
        Format::Lzip => Some(&Lzip),
        _ => crate::hints::codec(format),
    }
}

pub(crate) fn can_open(format: Format) -> bool {
    matches!(
        format,
        Format::Tar | Format::Zip | Format::SevenZ | Format::Rar
    ) || codec(format).is_some()
        || crate::legacy::FORMATS.contains(&format)
        || crate::disk::FORMATS.contains(&format)
}

/// Whether baler reads `format` (as an archive or a compression layer).
#[must_use]
pub fn can_read(format: Format) -> bool {
    can_open(format)
}

/// `(format, read, write)` for every known format.
#[must_use]
pub fn supported() -> Vec<(Format, bool, bool)> {
    use Format::{Bzip2, Gzip, Lz4, Lzip, Rar, SevenZ, Tar, Xz, Zip, Zstd};
    [Tar, Zip, Gzip, Zstd, SevenZ, Rar, Xz, Bzip2, Lz4, Lzip]
        .into_iter()
        .chain(crate::legacy::FORMATS.iter().copied())
        .chain(crate::hints::FORMATS.iter().copied())
        .chain(crate::disk::FORMATS.iter().copied())
        .map(|f| {
            (
                f,
                can_open(f),
                matches!(f, Tar | Zip | SevenZ) || codec(f).is_some_and(Codec::can_encode),
            )
        })
        .collect()
}

impl Engine {
    pub(crate) fn open(
        &self,
        blob: &Blob,
        progress: Option<&Arc<dyn Progress>>,
        depth: usize,
    ) -> Result<Opened> {
        self.open_named(blob, None, progress, depth)
    }

    /// Like [`Engine::open`], with the file name to recognise formats that have no magic
    /// number (`.lzma`, `.br`, `.zz`).
    pub(crate) fn open_named(
        &self,
        blob: &Blob,
        name: Option<&str>,
        progress: Option<&Arc<dyn Progress>>,
        depth: usize,
    ) -> Result<Opened> {
        self.open_named_at(blob, name, None, progress, depth)
    }

    /// Like [`Engine::open_named`], for a file at `path` on disk (a differencing disk image
    /// finds its parent beside it, a cabinet the rest of its set).
    #[allow(clippy::too_many_lines)] // one match over every kind of input
    pub(crate) fn open_named_at(
        &self,
        blob: &Blob,
        name: Option<&str>,
        path: Option<&std::path::Path>,
        progress: Option<&Arc<dyn Progress>>,
        depth: usize,
    ) -> Result<Opened> {
        let hints = crate::hints::from_name(name);
        let reader = || {
            let r = blob.reader().with_cancel(self.cancel.clone());
            match progress {
                Some(p) => r.with_progress(Arc::clone(p)),
                None => r,
            }
        };
        let sniffed = crate::hints::sniff(&read_head(&mut blob.reader(), SNIFF_LEN)?, &hints, &[]);
        match crate::disk::confirm(blob, sniffed)? {
            Some(Format::Zip) => {
                let index =
                    ZipIndex::open_with(reader(), self.password.as_deref(), self.name_charset)?;
                return Ok(Opened {
                    layers: vec![Format::Zip],
                    content: Content::Indexed(Box::new(index)),
                });
            }
            Some(Format::SevenZ) => {
                let index = SevenZIndex::open(reader(), self.password.as_deref(), self.threads)?;
                return Ok(Opened {
                    layers: vec![Format::SevenZ],
                    content: Content::Indexed(Box::new(index)),
                });
            }
            Some(Format::Rar) => return self.open_rar(reader(), || Ok(Vec::new())),
            Some(f) if crate::legacy::indexed(f) => return self.open_legacy_at(f, reader(), path),
            Some(f) if f.is_disk_image() => return self.open_disk(reader(), path),
            Some(f) if f == Format::Tar || codec(f).is_some() || crate::legacy::streamed(f) => {}
            Some(f) => return Err(Error::Unsupported(format!("reading {f}"))),
            // An executable: maybe a self-extractor or an installer with an archive inside.
            None if blob.len() > 64
                && crate::sfx::is_executable(&read_head(&mut blob.reader(), 4)?) =>
            {
                return self.open_sfx(blob, progress, depth);
            }
            None => return Err(Error::UnknownFormat),
        }

        // Outermost first while peeling; reported innermost first.
        let mut peeled: Vec<Format> = Vec::new();
        let inner_first = |peeled: &[Format], inner: &[Format]| {
            inner.iter().chain(peeled.iter().rev()).copied().collect()
        };
        let small = blob.len() < PARALLEL_INPUT;
        let threads = if small {
            NonZeroUsize::MIN
        } else {
            self.threads
        };
        let mut stream: Box<dyn BufRead + Send> =
            Box::new(BufReader::with_capacity(BUF_SIZE, reader()));
        // Whether the innermost decoder already runs on threads of its own.
        let mut threaded = false;
        loop {
            let (head, rest) = peek(stream, SNIFF_LEN)?;
            stream = rest;
            let mut sniffed = crate::hints::sniff(&head, &hints, &peeled);
            // A bare ext or HFS+ image under compression: its superblock is past the head.
            if sniffed.is_none() && !peeled.is_empty() && Format::wants_deep_sniff(&head) {
                let (deep, rest) = peek(stream, DEEP_SNIFF_LEN)?;
                stream = rest;
                sniffed = Format::sniff_deep(&deep);
            }
            match sniffed {
                Some(Format::Tar) => {
                    let input = self.decouple(stream, !peeled.is_empty() && !small && !threaded);
                    return Ok(Opened {
                        layers: inner_first(&peeled, &[Format::Tar]),
                        content: Content::Stream(Box::new(
                            TarReader::new(input).with_charset(self.name_charset),
                        )),
                    });
                }
                Some(f) if crate::legacy::streamed(f) => {
                    match self.open_legacy_stream(f, stream)? {
                        crate::legacy::Peeled::Content(inner, content) => {
                            return Ok(Opened {
                                layers: inner_first(&peeled, &inner),
                                content,
                            });
                        }
                        crate::legacy::Peeled::Layer(rest) => {
                            peeled.push(f);
                            stream = rest;
                            threaded = false;
                        }
                    }
                }
                Some(f) if f.is_compression() && codec(f).is_some() => {
                    if depth + peeled.len() >= self.nested.max_depth {
                        return Err(Error::Invalid(format!(
                            "more than {} stacked layers (self-replicating archive?)",
                            self.nested.max_depth
                        )));
                    }
                    let (decoder, own_threads) = codec(f)
                        .expect("checked above")
                        .parallel_buf_decoder(stream, threads)?;
                    peeled.push(f);
                    stream = decoder;
                    threaded = own_threads;
                }
                // A seekable container under compression (e.g. `.zip.gz`): buffer, then open.
                Some(f)
                    if (matches!(f, Format::Zip | Format::SevenZ | Format::Rar)
                        || crate::legacy::indexed(f)
                        || f.is_disk_image())
                        && !peeled.is_empty() =>
                {
                    let inner_blob = Blob::spill(stream, self.spill_limit)?;
                    let mut inner = self.open(&inner_blob, None, depth + peeled.len())?;
                    inner.layers = inner_first(&peeled, &inner.layers);
                    return Ok(inner);
                }
                _ if !peeled.is_empty() => {
                    // Only a single layer's records describe the plain data.
                    let size = match peeled[..] {
                        [only] => codec(only).and_then(|c| c.decoded_size(blob)),
                        _ => None,
                    };
                    return Ok(Opened {
                        content: Content::Single(self.decouple(stream, !small && !threaded), size),
                        layers: inner_first(&peeled, &[]),
                    });
                }
                Some(f) => return Err(Error::Unsupported(format!("reading {f}"))),
                None => return Err(Error::UnknownFormat),
            }
        }
    }

    /// `more_volumes` supplies the rest of a multi-volume set, when there is one.
    pub(crate) fn open_rar(
        &self,
        first: BlobReader,
        more_volumes: impl FnOnce() -> Result<Vec<BlobReader>>,
    ) -> Result<Opened> {
        let content = match baler_format_rar::open_with(
            first,
            self.password.as_deref(),
            more_volumes,
            self.name_charset,
        )? {
            ArchiveReader::Indexed(index) => Content::Indexed(index),
            ArchiveReader::Stream(stream) => Content::Stream(stream),
        };
        Ok(Opened {
            layers: vec![Format::Rar],
            content,
        })
    }

    /// Moves decompression onto its own thread so it overlaps with parsing and writing.
    fn decouple(&self, stream: Box<dyn BufRead + Send>, decoded: bool) -> Box<dyn Read + Send> {
        if decoded && self.threads.get() > 1 {
            Box::new(ThreadedReader::spawn(stream, BUF_SIZE, 4))
        } else {
            stream
        }
    }
}
