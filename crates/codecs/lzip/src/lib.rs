//! lzip for baler, on top of `lzma-rust2`.
//!
//! Compression writes independent members on all cores, like `plzip`. Members only record
//! their size in the trailer, so decompression finds boundaries by checking, at every `LZIP`
//! magic, whether the preceding eight bytes give exactly the length of the member so far;
//! members are then decoded in parallel. A member too large to buffer streams sequentially.

use std::{
    io::{self, BufRead, Cursor, Read, Write},
    num::NonZeroUsize,
    sync::Arc,
};

use baler_codec_xz::{block_size, encoder_threads, preset};
use baler_core::{
    Codec, EncodeOptions, Encoder, Format, Result,
    chunked::{BlockSink, Chunk, ChunkCodec, ChunkedEncoder, Pool},
    io::Blob,
    ordered::{OrderedReader, Splitter},
};
use lzma_rust2::{LzipOptions, LzipReader, LzipWriter, LzmaOptions};

const MAGIC: &[u8; 4] = b"LZIP";
const HEADER: usize = 6;
const TRAILER: usize = 20;
/// Members are buffered up to this compressed size while looking for their end.
const MAX_MEMBER: usize = 64 << 20;
/// Members declaring more output than this are decoded inline, not buffered whole.
const MAX_OUTPUT: u64 = 256 << 20;
const PIECE: usize = 1 << 20;

/// See [`Codec::decoded_size`]: walks a whole `.lz` file's members backwards by the sizes
/// their trailers record.
fn members_size(data: &Blob) -> Option<u64> {
    let (mut end, mut total) = (data.len(), 0u64);
    if end == 0 {
        return None;
    }
    while end > 0 {
        let mut trailer = [0u8; TRAILER];
        data.read_exact_at(&mut trailer, end.checked_sub(TRAILER as u64)?)
            .ok()?;
        let size = u64::from_le_bytes(trailer[4..12].try_into().ok()?);
        let member = u64::from_le_bytes(trailer[12..20].try_into().ok()?);
        if member < (HEADER + TRAILER) as u64 {
            return None;
        }
        end = end.checked_sub(member)?;
        let mut magic = [0u8; 4];
        data.read_exact_at(&mut magic, end).ok()?;
        if &magic != MAGIC {
            return None;
        }
        total = total.checked_add(size)?;
    }
    Some(total)
}

#[derive(Debug, Clone, Copy, Default)]
pub struct Lzip;

impl Codec for Lzip {
    fn format(&self) -> Format {
        Format::Lzip
    }

    fn decoder<'a>(
        &self,
        input: Box<dyn BufRead + Send + 'a>,
    ) -> Result<Box<dyn Read + Send + 'a>> {
        Ok(Box::new(LzipReader::new(input)))
    }

    fn parallel_decoder(
        &self,
        input: Box<dyn BufRead + Send>,
        threads: NonZeroUsize,
    ) -> Result<Box<dyn Read + Send>> {
        if threads.get() == 1 {
            return self.decoder(input);
        }
        Ok(Box::new(OrderedReader::spawn(
            threads,
            |m: Vec<u8>| decode_member(&m),
            |s| split(input, s),
        )))
    }

    /// The sum of every member's data size, walking member trailers from the end.
    fn decoded_size(&self, data: &Blob) -> Option<u64> {
        members_size(data)
    }

    fn encoder<'a>(
        &self,
        output: Box<dyn Encoder + 'a>,
        opts: &EncodeOptions,
    ) -> Result<Box<dyn Encoder + 'a>> {
        let lzma = LzmaOptions::with_preset(preset(opts.level));
        let chunk = block_size(lzma.dict_size);
        let threads = encoder_threads(
            opts.threads,
            u64::from(lzma.get_memory_usage()) + 2 * chunk as u64 / 1024,
        );
        let pool = Arc::new(Pool::default());
        let sink = MemberSink(output, pool.clone());
        Ok(Box::new(ChunkedEncoder::new(
            MemberCodec { lzma, pool },
            sink,
            chunk,
            threads,
        )))
    }
}

struct MemberCodec {
    lzma: LzmaOptions,
    pool: Arc<Pool>,
}

impl ChunkCodec for MemberCodec {
    type Block = Vec<u8>;

    fn encode(&self, chunk: &Chunk<'_>) -> io::Result<Vec<u8>> {
        let out = self.pool.take(chunk.data.len() / 3 + 64);
        // The trailing empty chunk only needs a member if it is the whole stream.
        if chunk.data.is_empty() && chunk.seq > 0 {
            return Ok(out);
        }
        let mut lzma = self.lzma.clone();
        let fit = chunk.data.len().max(4096).next_power_of_two().min(1 << 29) as u32;
        lzma.dict_size = lzma.dict_size.min(fit);
        let mut w = LzipWriter::new(
            out,
            LzipOptions {
                lzma_options: lzma,
                member_size: None,
            },
        );
        w.write_all(chunk.data)?;
        w.finish()
    }
}

struct MemberSink<'a>(Box<dyn Encoder + 'a>, Arc<Pool>);

impl BlockSink<Vec<u8>> for MemberSink<'_> {
    type Output = ();

    fn push(&mut self, member: Vec<u8>) -> io::Result<()> {
        self.0.write_all(&member)?;
        self.1.give(member);
        Ok(())
    }

    fn finish(self) -> io::Result<()> {
        self.0.finish()
    }
}

fn trailer_u64(member: &[u8], from_end: usize) -> u64 {
    let at = member.len() - from_end;
    u64::from_le_bytes(member[at..at + 8].try_into().expect("8 bytes"))
}

fn decode_member(member: &[u8]) -> io::Result<Vec<u8>> {
    let declared = if member.len() >= HEADER + TRAILER {
        trailer_u64(member, 16)
    } else {
        0
    };
    let mut out = Vec::with_capacity(declared.min(MAX_OUTPUT) as usize);
    LzipReader::new(member).read_to_end(&mut out)?;
    Ok(out)
}

/// The length of the first complete member in `buf`: the offset of an `LZIP` magic at or
/// after `from` whose preceding trailer declares exactly that member size.
fn boundary(buf: &[u8], from: usize) -> Option<usize> {
    let mut at = from.max(HEADER + TRAILER);
    while at + MAGIC.len() <= buf.len() {
        at += buf[at..].windows(MAGIC.len()).position(|w| w == MAGIC)?;
        if trailer_u64(&buf[..at], 8) == at as u64 {
            return Some(at);
        }
        at += 1;
    }
    None
}

/// Splitter thread: cuts members out of the input and hands them to workers.
fn split(mut src: Box<dyn BufRead + Send>, s: &Splitter<Vec<u8>>) -> io::Result<()> {
    let mut member: Vec<u8> = Vec::new();
    let mut scanned = 0usize;
    loop {
        let buf = src.fill_buf()?;
        if buf.is_empty() {
            break;
        }
        let n = buf.len().min(MAX_MEMBER + PIECE - member.len());
        member.extend_from_slice(&buf[..n]);
        src.consume(n);
        while let Some(end) = boundary(&member, scanned.saturating_sub(MAGIC.len())) {
            let rest = member.split_off(end);
            emit(std::mem::replace(&mut member, rest), s)?;
            scanned = 0;
        }
        scanned = member.len();
        if member.len() > MAX_MEMBER {
            // A huge member (plain `lzip` writes one for the whole file): stream the rest.
            let mut rest = LzipReader::new(Cursor::new(member).chain(src));
            return s.inline()?.copy(&mut rest, PIECE);
        }
    }
    if member.is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "corrupt lzip data: empty input",
        ));
    }
    emit(member, s)
}

fn emit(member: Vec<u8>, s: &Splitter<Vec<u8>>) -> io::Result<()> {
    if member.len() >= HEADER + TRAILER && trailer_u64(&member, 16) > MAX_OUTPUT {
        return s.inline()?.copy(&mut LzipReader::new(&member[..]), PIECE);
    }
    s.job(member)
}

#[cfg(test)]
mod tests;
