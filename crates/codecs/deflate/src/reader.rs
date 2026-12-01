//! A streaming `Read` adapter over our inflater, for raw deflate data (zip entries).

use std::{
    cell::RefCell,
    io::{self, Read},
};

use crate::inflate::{Inflater, Status, WINDOW};

const MIN_READ: usize = 64 << 10;
const OUT: usize = 1 << 20;

thread_local! {
    /// Inflaters and input buffers are reused per thread: small zip entries would otherwise
    /// pay more for allocating (and zeroing) buffers than for decoding.
    static SPARE: RefCell<Option<(Inflater<u8>, Vec<u8>)>> = const { RefCell::new(None) };
}

/// Decodes one raw deflate stream from `src`.
pub struct InflateReader<R> {
    src: R,
    /// `input[..end]` holds compressed bytes; the rest is room to read into, kept
    /// initialised so refills never clear it again.
    input: Vec<u8>,
    end: usize,
    eof: bool,
    bitpos: usize,
    inf: Option<Inflater<u8>>,
    drained: usize,
    full: bool,
    done: bool,
    /// An error met with decoded bytes still to hand out: reported once they are.
    failed: Option<io::Error>,
}

impl<R> std::fmt::Debug for InflateReader<R> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("InflateReader").finish_non_exhaustive()
    }
}

impl<R: Read> InflateReader<R> {
    /// `size_hint` (the expected output size, if known) bounds the buffers allocated.
    pub fn new(src: R, size_hint: Option<u64>) -> Self {
        let (mut inf, input) = SPARE.take().unwrap_or_else(|| {
            // Room for more than the window it keeps when sliding, or a stored block that
            // starts with exactly one window of history could never make progress.
            let cap = size_hint.map_or(OUT, |n| (n as usize).clamp(2 * WINDOW, OUT));
            (Inflater::new(cap), Vec::new())
        });
        inf.reset(&[]);
        Self {
            src,
            input,
            end: 0,
            eof: false,
            bitpos: 0,
            inf: Some(inf),
            drained: 0,
            full: false,
            done: false,
            failed: None,
        }
    }

    fn fill(&mut self) -> io::Result<()> {
        let used = self.bitpos / 8;
        self.input.copy_within(used..self.end, 0);
        self.end -= used;
        self.bitpos -= used * 8;
        if self.input.len() < self.end + MIN_READ {
            self.input.resize(self.end + MIN_READ, 0);
        }
        let n = self
            .src
            .read(&mut self.input[self.end..self.end + MIN_READ])?;
        self.end += n;
        self.eof = n == 0;
        Ok(())
    }
}

impl<R: Read> Read for InflateReader<R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        loop {
            let inf = self.inf.as_mut().expect("present until drop");
            let out = inf.output();
            if self.drained < out.len() {
                let n = buf.len().min(out.len() - self.drained);
                buf[..n].copy_from_slice(&out[self.drained..self.drained + n]);
                self.drained += n;
                return Ok(n);
            }
            if let Some(e) = self.failed.take() {
                return Err(e);
            }
            if self.done || buf.is_empty() {
                return Ok(0);
            }
            if self.full {
                self.drained = inf.slide();
                self.full = false;
            }
            let status = match inf.inflate(&self.input[..self.end], &mut self.bitpos, self.eof) {
                Ok(s) => s,
                // What was decoded before the damage (a stream cut off, say) is handed out
                // first, so a reader salvaging the data keeps it; the error comes next.
                Err(e) if inf.output().len() > self.drained => {
                    self.failed = Some(e);
                    self.done = true;
                    continue;
                }
                Err(e) => return Err(e),
            };
            match status {
                Status::NeedInput => self.fill()?,
                Status::OutputFull => self.full = true,
                Status::Done => self.done = true,
                Status::BlockEnd => {}
            }
        }
    }
}

impl<R> Drop for InflateReader<R> {
    fn drop(&mut self) {
        if let Some(inf) = self.inf.take() {
            SPARE.set(Some((inf, std::mem::take(&mut self.input))));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A small size hint must not leave the output buffer too small to slide: a stored block
    /// reached with exactly one window of history used to make no progress, forever.
    #[test]
    fn small_size_hint_still_inflates_stored_blocks() {
        let mut x = 0x2545_f491_4f6c_dd1du64;
        let noise: Vec<u8> = (0..200_000)
            .map(|_| {
                x ^= x << 13;
                x ^= x >> 7;
                x ^= x << 17;
                x as u8
            })
            .collect();
        let packed = crate::compress(&noise, 6).unwrap();
        for hint in [Some(1), Some(WINDOW as u64), None] {
            let mut out = Vec::new();
            InflateReader::new(&packed[..], hint)
                .read_to_end(&mut out)
                .unwrap();
            assert!(out == noise, "{hint:?}");
        }
    }

    /// A stream cut off inside its first block still yields what was decoded before the
    /// cut, then the error.
    #[test]
    fn cut_stream_yields_its_start_then_fails() {
        let text: Vec<u8> = (0..300_000u32)
            .map(|i| b"abcdefghij"[(i * 7 % 10) as usize] ^ (i % 3) as u8)
            .collect();
        let packed = crate::compress(&text, 6).unwrap();
        let cut = &packed[..packed.len() / 2];
        let mut r = InflateReader::new(cut, None);
        let mut out = Vec::new();
        let err = r.read_to_end(&mut out).unwrap_err();
        assert!(!out.is_empty(), "{err}");
        assert!(out[..] == text[..out.len()]);
    }
}
