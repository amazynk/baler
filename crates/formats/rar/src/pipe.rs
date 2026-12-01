//! A bounded in-process pipe that turns `rars`' push-style writers into readers.

use std::{
    io::{self, Read, Write},
    sync::mpsc::{Receiver, SyncSender, sync_channel},
};

use baler_core::{Error, Result};

pub(crate) const CHUNK: usize = 256 << 10;
const DEPTH: usize = 8;

pub(crate) enum Chunk {
    Data(Vec<u8>),
    /// End of the member; `Ok` only once its checksum has been verified.
    Done(Result<()>),
}

#[derive(Clone)]
pub(crate) struct PipeWriter(SyncSender<Chunk>);

pub(crate) struct PipeReader {
    rx: Receiver<Chunk>,
    buf: Vec<u8>,
    pos: usize,
    done: bool,
    failed: bool,
    /// Bytes still owed according to the header.
    remaining: u64,
}

/// A pipe for one member of `size` bytes; any other length is an error.
pub(crate) fn pipe(size: u64) -> (PipeWriter, PipeReader) {
    let (tx, rx) = sync_channel(DEPTH);
    (
        PipeWriter(tx),
        PipeReader {
            rx,
            buf: Vec::new(),
            pos: 0,
            done: false,
            failed: false,
            remaining: size,
        },
    )
}

impl PipeWriter {
    pub(crate) fn finish(self, result: Result<()>) {
        // A reader that went away has no use for the outcome.
        let _ = self.0.send(Chunk::Done(result));
    }
}

impl Write for PipeWriter {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        for piece in buf.chunks(CHUNK) {
            self.0
                .send(Chunk::Data(piece.to_vec()))
                .map_err(|_| io::Error::from(io::ErrorKind::BrokenPipe))?;
        }
        Ok(buf.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

impl Read for PipeReader {
    fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
        loop {
            if self.pos < self.buf.len() {
                let n = out.len().min(self.buf.len() - self.pos);
                out[..n].copy_from_slice(&self.buf[self.pos..self.pos + n]);
                self.pos += n;
                return Ok(n);
            }
            if self.failed {
                return Err(Error::corrupt("rar", "member failed to decode").into());
            }
            if self.done {
                return Ok(0);
            }
            let mismatch = || Error::corrupt("rar", "member size differs from its header");
            match self.rx.recv() {
                Ok(Chunk::Data(data)) => {
                    let Some(left) = self.remaining.checked_sub(data.len() as u64) else {
                        self.failed = true;
                        return Err(mismatch().into());
                    };
                    self.remaining = left;
                    (self.buf, self.pos) = (data, 0);
                }
                Ok(Chunk::Done(Ok(()))) if self.remaining != 0 => {
                    self.failed = true;
                    return Err(mismatch().into());
                }
                Ok(Chunk::Done(Ok(()))) => self.done = true,
                Ok(Chunk::Done(Err(e))) => {
                    self.failed = true;
                    return Err(e.into());
                }
                Err(_) => {
                    self.failed = true;
                    return Err(Error::corrupt("rar", "decoder stopped early").into());
                }
            }
        }
    }
}
