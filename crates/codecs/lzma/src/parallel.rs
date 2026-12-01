//! Multi-threaded decoding of one LZMA2 stream: every dictionary reset starts a segment that
//! decodes independently (multi-threaded 7-Zip and xz encoders emit them). The caller's
//! thread reads ahead and hands segments to workers, then returns their output in order.
//! Workers pass output on in pieces as they go, so the caller can start on a segment long
//! before it is complete.

use std::{
    collections::VecDeque,
    io::{self, Read},
    num::NonZeroUsize,
    sync::{Arc, mpmc, mpsc},
    thread,
};

use baler_core::chunked::Pool;

use crate::{Header, Window, corrupt, read_data, read_header, truncated};

/// Segments larger than this stream through a window on the reading thread instead.
const SEGMENT_MAX: usize = 512 << 20;
/// Decoded bytes allowed to be in flight ahead of the reader.
const BUDGET: usize = 2 << 30;
/// Output handed over at a time by workers.
const PIECE: usize = 1 << 20;

type Piece = io::Result<Vec<u8>>;
type Job = (Vec<u8>, usize, mpsc::Sender<Piece>);

enum Slot {
    /// A segment on a worker: its pieces, size and bytes received so far.
    Job(mpsc::Receiver<Piece>, usize, usize),
    /// A segment too large to buffer: its chunks so far, then the rest from the input.
    Stream(Vec<u8>),
}

struct Streaming {
    window: Window,
    head: Vec<u8>,
    at: usize,
    data: Vec<u8>,
}

pub struct ParallelReader<R> {
    input: R,
    dict: u32,
    threads: NonZeroUsize,
    jobs: Option<mpmc::Sender<Job>>,
    pool: Arc<Pool>,
    queue: VecDeque<Slot>,
    queued: usize,
    /// Header of the next segment's first chunk, already read.
    carry: Option<(Header, [u8; 6])>,
    eof: bool,
    current: Vec<u8>,
    at: usize,
    streaming: Option<Streaming>,
    failed: bool,
    segment_max: usize,
}

impl<R> std::fmt::Debug for ParallelReader<R> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ParallelReader")
            .field("threads", &self.threads)
            .finish_non_exhaustive()
    }
}

impl<R: Read> ParallelReader<R> {
    pub fn new(input: R, dict: u32, threads: NonZeroUsize) -> Self {
        Self {
            input,
            dict,
            threads,
            jobs: None,
            pool: Arc::default(),
            queue: VecDeque::new(),
            queued: 0,
            carry: None,
            eof: false,
            current: Vec::new(),
            at: 0,
            streaming: None,
            failed: false,
            segment_max: SEGMENT_MAX,
        }
    }

    #[cfg(test)]
    pub(crate) fn with_segment_max(mut self, max: usize) -> Self {
        self.segment_max = max;
        self
    }

    fn next_header(&mut self) -> io::Result<Option<(Header, [u8; 6])>> {
        if let Some(c) = self.carry.take() {
            return Ok(Some(c));
        }
        read_header(&mut self.input)
    }

    /// Reads the next segment and queues it.
    fn read_segment(&mut self) -> io::Result<()> {
        let mut seg = Vec::new();
        let mut unpacked = 0usize;
        loop {
            let Some((h, raw)) = self.next_header()? else {
                self.eof = true;
                break;
            };
            if h.is_end() {
                self.eof = true;
                break;
            }
            if h.resets_dict() && !seg.is_empty() {
                self.carry = Some((h, raw));
                break;
            }
            seg.extend_from_slice(&raw[..h.len]);
            let at = seg.len();
            seg.resize(at + h.data, 0);
            self.input.read_exact(&mut seg[at..]).map_err(truncated)?;
            unpacked += h.unpacked;
            if unpacked > self.segment_max {
                self.queue.push_back(Slot::Stream(seg));
                return Ok(());
            }
        }
        if seg.is_empty() {
            return Ok(());
        }
        seg.push(0);
        let jobs = self
            .jobs
            .get_or_insert_with(|| spawn(self.dict, self.threads, &self.pool));
        let (tx, rx) = mpsc::channel();
        jobs.send((seg, unpacked, tx))
            .map_err(|_| io::Error::other("LZMA2 workers stopped"))?;
        self.queue.push_back(Slot::Job(rx, unpacked, 0));
        self.queued += unpacked;
        Ok(())
    }

    fn read_ahead(&mut self) -> io::Result<()> {
        while !self.eof
            && self.streaming.is_none()
            && !matches!(self.queue.back(), Some(Slot::Stream(_)))
            && (self.queue.is_empty()
                || (self.queue.len() <= self.threads.get() && self.queued < BUDGET))
        {
            self.read_segment()?;
        }
        Ok(())
    }

    /// Decodes the next chunk of the streaming segment; `false` once it is over.
    fn stream_step(&mut self) -> io::Result<bool> {
        let s = self.streaming.as_mut().expect("streaming");
        if s.at < s.head.len() {
            let h = Header::parse(&s.head[s.at..])?;
            let start = s.at + h.len;
            s.at = start + h.data;
            return s.window.push(&h, &s.head[start..s.at]).map(|()| true);
        }
        let Some((h, raw)) = self.next_header()? else {
            self.eof = true;
            return Ok(false);
        };
        if h.is_end() {
            self.eof = true;
            return Ok(false);
        }
        if h.resets_dict() {
            self.carry = Some((h, raw));
            return Ok(false);
        }
        let s = self.streaming.as_mut().expect("streaming");
        read_data(&mut self.input, &h, &mut s.data)?;
        s.window.push(&h, &s.data).map(|()| true)
    }

    fn fill(&mut self, out: &mut [u8]) -> io::Result<usize> {
        loop {
            if self.at < self.current.len() {
                let n = out.len().min(self.current.len() - self.at);
                out[..n].copy_from_slice(&self.current[self.at..self.at + n]);
                self.at += n;
                return Ok(n);
            }
            if let Some(s) = &mut self.streaming {
                let n = s.window.take(out);
                if n > 0 {
                    return Ok(n);
                }
                if !self.stream_step()? {
                    self.streaming = None;
                }
                continue;
            }
            self.read_ahead()?;
            match self.queue.front_mut() {
                None => return Ok(0),
                Some(Slot::Job(rx, size, got)) => {
                    if let Ok(piece) = rx.recv() {
                        let piece = piece?;
                        *got += piece.len();
                        let old = std::mem::replace(&mut self.current, piece);
                        self.pool.give(old);
                        self.at = 0;
                    } else {
                        // The worker is done with this segment.
                        if got != size {
                            return Err(corrupt("segment ended early"));
                        }
                        self.queued -= *size;
                        self.queue.pop_front();
                    }
                }
                Some(Slot::Stream(_)) => {
                    let Some(Slot::Stream(head)) = self.queue.pop_front() else {
                        unreachable!()
                    };
                    self.streaming = Some(Streaming {
                        window: Window::new(self.dict),
                        head,
                        at: 0,
                        data: Vec::new(),
                    });
                }
            }
        }
    }
}

impl<R: Read> Read for ParallelReader<R> {
    fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
        if self.failed {
            return Err(io::Error::other("LZMA2 decoding failed earlier"));
        }
        if out.is_empty() {
            return Ok(0);
        }
        let r = self.fill(out);
        if r.is_err() {
            self.failed = true;
            self.queue.clear();
            self.streaming = None;
        }
        r
    }
}

fn spawn(dict: u32, threads: NonZeroUsize, pool: &Arc<Pool>) -> mpmc::Sender<Job> {
    let (tx, rx) = mpmc::sync_channel::<Job>(threads.get());
    for _ in 0..threads.get() {
        let (rx, pool) = (rx.clone(), Arc::clone(pool));
        thread::spawn(move || {
            for (seg, size, tx) in rx {
                if let Err(e) = segment(&seg, dict, size, &tx, &pool) {
                    let _ = tx.send(Err(e));
                }
            }
        });
    }
    tx
}

/// Decodes one segment (chunks plus an end marker), sending its output in pieces.
fn segment(
    seg: &[u8],
    dict: u32,
    size: usize,
    tx: &mpsc::Sender<Piece>,
    pool: &Pool,
) -> io::Result<()> {
    let mut w = Window::new(dict);
    let (mut ip, mut sent) = (0, 0);
    let mut flush = |w: &mut Window| {
        let mut piece = pool.take(PIECE);
        piece.extend_from_slice(w.output());
        w.start = w.pos;
        sent += piece.len();
        // A closed channel means the reader is gone; stop quietly.
        tx.send(Ok(piece)).is_ok()
    };
    loop {
        let h = Header::parse(&seg[ip.min(seg.len())..])?;
        ip += h.len;
        if h.is_end() {
            break;
        }
        let data = seg
            .get(ip..ip + h.data)
            .ok_or_else(|| corrupt("truncated chunk"))?;
        ip += h.data;
        w.push(&h, data)?;
        if w.output().len() >= PIECE && !flush(&mut w) {
            return Ok(());
        }
    }
    if !w.output().is_empty() && !flush(&mut w) {
        return Ok(());
    }
    if ip != seg.len() || sent != size {
        return Err(corrupt("segment size mismatch"));
    }
    Ok(())
}
