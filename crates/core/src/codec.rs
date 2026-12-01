use std::{
    io::{self, BufRead, BufReader, BufWriter, Read, Write},
    num::NonZeroUsize,
};

use crate::{
    Format, Result,
    io::{BUF_SIZE, Blob},
};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Level {
    Fastest,
    #[default]
    Default,
    Best,
    /// Codec-native level; clamped to the codec's range.
    Exact(i32),
}

#[derive(Debug, Clone, Copy)]
pub struct EncodeOptions {
    pub level: Level,
    pub threads: NonZeroUsize,
}

impl Default for EncodeOptions {
    fn default() -> Self {
        Self {
            level: Level::Default,
            threads: std::thread::available_parallelism().unwrap_or(NonZeroUsize::MIN),
        }
    }
}

/// A writer that must be explicitly finished to emit trailers and finish its inner writer.
pub trait Encoder: Write + Send {
    fn finish(self: Box<Self>) -> io::Result<()>;
}

/// Adapts any plain writer (e.g. a file) into the bottom of an encoder chain.
#[derive(Debug)]
pub struct Plain<W: Write + Send>(pub W);

impl<W: Write + Send> Write for Plain<W> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.0.write(buf)
    }
    fn write_all(&mut self, buf: &[u8]) -> io::Result<()> {
        self.0.write_all(buf)
    }
    fn flush(&mut self) -> io::Result<()> {
        self.0.flush()
    }
}

impl<W: Write + Send> Encoder for Plain<W> {
    fn finish(mut self: Box<Self>) -> io::Result<()> {
        self.0.flush()
    }
}

impl<W: Write + Send> Encoder for BufWriter<W> {
    fn finish(mut self: Box<Self>) -> io::Result<()> {
        self.flush()
    }
}

/// A single-stream compressor.
pub trait Codec: Send + Sync {
    fn format(&self) -> Format;

    fn decoder<'a>(&self, input: Box<dyn BufRead + Send + 'a>)
    -> Result<Box<dyn Read + Send + 'a>>;

    /// A decoder that may use worker threads; only possible for `'static` inputs.
    fn parallel_decoder(
        &self,
        input: Box<dyn BufRead + Send>,
        _threads: NonZeroUsize,
    ) -> Result<Box<dyn Read + Send>> {
        self.decoder(input)
    }

    /// [`Codec::parallel_decoder`] as a buffered reader, and whether it already decodes on
    /// threads of its own, so a caller need not move it to another thread. A codec whose
    /// decoder keeps its output in a buffer hands that out here instead of having it copied
    /// into a [`BufReader`].
    fn parallel_buf_decoder(
        &self,
        input: Box<dyn BufRead + Send>,
        threads: NonZeroUsize,
    ) -> Result<(Box<dyn BufRead + Send>, bool)> {
        let decoder = self.parallel_decoder(input, threads)?;
        Ok((Box::new(BufReader::with_capacity(BUF_SIZE, decoder)), false))
    }

    fn encoder<'a>(
        &self,
        output: Box<dyn Encoder + 'a>,
        opts: &EncodeOptions,
    ) -> Result<Box<dyn Encoder + 'a>>;

    /// The decoded size `data` (a whole compressed file) records in its headers or trailers,
    /// found without decoding. `None` when the format does not record it, or the records
    /// could be misleading (several gzip members, say). Shown in listings only, never trusted
    /// for allocation or limits.
    fn decoded_size(&self, _data: &Blob) -> Option<u64> {
        None
    }

    /// False for read-only codecs, whose [`Codec::encoder`] always fails.
    fn can_encode(&self) -> bool {
        true
    }
}
