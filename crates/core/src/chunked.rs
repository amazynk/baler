//! Parallel, order-preserving block compression shared by the stream codecs.
//!
//! Input is cut into fixed-size chunks that worker threads compress independently (optionally
//! seeing the tail of the previous chunk as history, pigz-style). Blocks are handed to a
//! sequential [`BlockSink`] strictly in input order, so output is deterministic.

use std::{
    collections::BTreeMap,
    io::{self, Write},
    mem,
    num::NonZeroUsize,
    sync::{Arc, mpmc, mpsc},
    thread::{self, JoinHandle},
    time::Duration,
};

use crate::{Cancel, Encoder};

#[derive(Debug)]
pub struct Chunk<'a> {
    pub seq: u64,
    pub data: &'a [u8],
    /// Up to [`ChunkCodec::history`] bytes immediately preceding `data`.
    pub history: &'a [u8],
    pub last: bool,
}

pub trait ChunkCodec: Send + Sync + 'static {
    type Block: Send + 'static;

    /// Bytes of preceding input each chunk may reference.
    fn history(&self) -> usize {
        0
    }

    fn encode(&self, chunk: &Chunk<'_>) -> io::Result<Self::Block>;
}

/// Receives blocks in input order and writes the framed output.
pub trait BlockSink<B>: Send {
    /// Whatever the sink reports once the stream is complete (sizes, checksums...).
    type Output;
    fn push(&mut self, block: B) -> io::Result<()>;
    fn finish(self) -> io::Result<Self::Output>;
}

/// Recycles large buffers between threads. Freeing multi-megabyte buffers returns them to
/// the OS, and refaulting them on many threads at once is far slower than reuse.
#[derive(Debug, Default)]
pub struct Pool(std::sync::Mutex<Vec<Vec<u8>>>);

impl Pool {
    const KEEP: usize = 64;

    /// An empty buffer with at least `capacity` bytes reserved.
    pub fn take(&self, capacity: usize) -> Vec<u8> {
        let mut v = self
            .0
            .lock()
            .ok()
            .and_then(|mut p| p.pop())
            .unwrap_or_default();
        v.clear();
        v.reserve(capacity);
        v
    }

    /// A buffer of exactly `len` bytes with unspecified contents, for callers that overwrite
    /// all of it: reused buffers skip both page faults and zeroing.
    pub fn take_len(&self, len: usize) -> Vec<u8> {
        let mut v = self
            .0
            .lock()
            .ok()
            .and_then(|mut p| p.pop())
            .unwrap_or_default();
        if v.len() >= len {
            v.truncate(len);
        } else if v.capacity() >= len {
            v.resize(len, 0);
        } else {
            v = vec![0; len];
        }
        v
    }

    pub fn give(&self, v: Vec<u8>) {
        if let Ok(mut p) = self.0.lock()
            && p.len() < Self::KEEP
        {
            p.push(v);
        }
    }
}

struct Job {
    seq: u64,
    data: Arc<Vec<u8>>,
    prev: Arc<Vec<u8>>,
    last: bool,
}

/// A finished block, plus the input buffers the worker held, for recycling.
type Done<B> = (u64, io::Result<B>, [Arc<Vec<u8>>; 2]);

pub struct ChunkedEncoder<C: ChunkCodec, S> {
    chunk_size: usize,
    buf: Vec<u8>,
    prev: Arc<Vec<u8>>,
    seq: u64,
    jobs: Option<mpmc::Sender<Job>>,
    done: mpsc::Receiver<Done<C::Block>>,
    pending: BTreeMap<u64, C::Block>,
    next_out: u64,
    in_flight: usize,
    max_in_flight: usize,
    workers: Vec<JoinHandle<()>>,
    spare: Vec<Vec<u8>>,
    sink: S,
    /// The ambient token at construction: waits for blocks give up once it fires.
    cancel: Option<Cancel>,
}

impl<C: ChunkCodec, S: BlockSink<C::Block>> ChunkedEncoder<C, S> {
    pub fn new(codec: C, sink: S, chunk_size: usize, threads: NonZeroUsize) -> Self {
        let codec = Arc::new(codec);
        let (jobs_tx, jobs_rx) = mpmc::sync_channel::<Job>(threads.get());
        let (done_tx, done_rx) = mpsc::channel();
        let workers = (0..threads.get())
            .map(|_| {
                let (codec, jobs, done) = (codec.clone(), jobs_rx.clone(), done_tx.clone());
                thread::spawn(move || worker(&*codec, &jobs, &done))
            })
            .collect();
        Self {
            chunk_size,
            buf: Vec::with_capacity(chunk_size),
            prev: Arc::default(),
            seq: 0,
            jobs: Some(jobs_tx),
            done: done_rx,
            pending: BTreeMap::new(),
            next_out: 0,
            in_flight: 0,
            max_in_flight: threads.get() * 2,
            workers,
            spare: Vec::new(),
            sink,
            cancel: Cancel::current(),
        }
    }

    /// Waits for the next finished block, giving up promptly if cancelled (workers then
    /// finish their current block in the background and exit).
    fn next_done(&self) -> io::Result<Done<C::Block>> {
        let Some(cancel) = &self.cancel else {
            return self.done.recv().map_err(|_| worker_lost());
        };
        loop {
            cancel.check()?;
            match self.done.recv_timeout(Duration::from_millis(20)) {
                Ok(done) => return Ok(done),
                Err(mpsc::RecvTimeoutError::Timeout) => {}
                Err(mpsc::RecvTimeoutError::Disconnected) => return Err(worker_lost()),
            }
        }
    }

    fn dispatch(&mut self, last: bool) -> io::Result<()> {
        let next = self
            .spare
            .pop()
            .unwrap_or_else(|| Vec::with_capacity(self.chunk_size));
        let data = Arc::new(mem::replace(&mut self.buf, next));
        let job = Job {
            seq: self.seq,
            prev: mem::replace(&mut self.prev, data.clone()),
            data,
            last,
        };
        self.jobs
            .as_ref()
            .expect("dispatch after finish")
            .send(job)
            .map_err(|_| worker_lost())?;
        self.seq += 1;
        self.in_flight += 1;
        while self.in_flight >= self.max_in_flight {
            self.collect_one()?;
        }
        Ok(())
    }

    fn collect_one(&mut self) -> io::Result<()> {
        let (seq, block, inputs) = self.next_done()?;
        self.in_flight -= 1;
        // Whoever drops the last reference to an input buffer gets to keep it.
        for input in inputs {
            if let Ok(mut v) = Arc::try_unwrap(input)
                && self.spare.len() < 4
            {
                v.clear();
                self.spare.push(v);
            }
        }
        self.pending.insert(seq, block?);
        while let Some(block) = self.pending.remove(&self.next_out) {
            self.sink.push(block)?;
            self.next_out += 1;
        }
        Ok(())
    }

    pub fn finish(mut self) -> io::Result<S::Output> {
        self.dispatch(true)?;
        self.jobs = None;
        while self.in_flight > 0 {
            self.collect_one()?;
        }
        for w in self.workers.drain(..) {
            w.join().map_err(|_| worker_lost())?;
        }
        self.sink.finish()
    }
}

fn worker<C: ChunkCodec>(
    codec: &C,
    jobs: &mpmc::Receiver<Job>,
    done: &mpsc::Sender<Done<C::Block>>,
) {
    for job in jobs {
        let keep = codec.history().min(job.prev.len());
        let chunk = Chunk {
            seq: job.seq,
            data: &job.data,
            history: &job.prev[job.prev.len() - keep..],
            last: job.last,
        };
        let block = codec.encode(&chunk);
        if done.send((job.seq, block, [job.data, job.prev])).is_err() {
            break;
        }
    }
}

fn worker_lost() -> io::Error {
    io::Error::other("compression worker exited unexpectedly")
}

impl<C: ChunkCodec, S: BlockSink<C::Block>> Write for ChunkedEncoder<C, S> {
    fn write(&mut self, data: &[u8]) -> io::Result<usize> {
        let n = (self.chunk_size - self.buf.len()).min(data.len());
        self.buf.extend_from_slice(&data[..n]);
        if self.buf.len() == self.chunk_size {
            self.dispatch(false)?;
        }
        Ok(n)
    }

    /// Chunk boundaries are fixed by size, so a flush does not force one.
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

impl<C: ChunkCodec, S: BlockSink<C::Block, Output = ()>> Encoder for ChunkedEncoder<C, S> {
    fn finish(self: Box<Self>) -> io::Result<()> {
        (*self).finish()
    }
}

impl<C: ChunkCodec, S> std::fmt::Debug for ChunkedEncoder<C, S> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ChunkedEncoder")
            .field("chunk_size", &self.chunk_size)
            .field("seq", &self.seq)
            .field("in_flight", &self.in_flight)
            .finish_non_exhaustive()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    type Echoed = (Vec<u8>, usize, bool);

    /// Echoes chunks back so ordering and history can be checked.
    struct Echo;
    impl ChunkCodec for Echo {
        type Block = Echoed;
        fn history(&self) -> usize {
            3
        }
        fn encode(&self, c: &Chunk<'_>) -> io::Result<Self::Block> {
            Ok((c.data.to_vec(), c.history.len(), c.last))
        }
    }

    struct Collect(Arc<std::sync::Mutex<Vec<Echoed>>>);
    impl BlockSink<Echoed> for Collect {
        type Output = ();
        fn push(&mut self, b: Echoed) -> io::Result<()> {
            self.0.lock().unwrap().push(b);
            Ok(())
        }
        fn finish(self) -> io::Result<()> {
            Ok(())
        }
    }

    #[test]
    fn preserves_order() {
        let out = Arc::default();
        let mut enc = ChunkedEncoder::new(
            Echo,
            Collect(Arc::clone(&out)),
            4,
            NonZeroUsize::new(3).unwrap(),
        );
        let input: Vec<u8> = (0..=255).collect();
        enc.write_all(&input).unwrap();
        enc.finish().unwrap();
        let blocks = out.lock().unwrap();
        let joined: Vec<u8> = blocks.iter().flat_map(|b| b.0.clone()).collect();
        assert_eq!(joined, input);
        assert_eq!(blocks[0].1, 0);
        assert!(blocks[1..].iter().all(|b| b.1 == 3 || b.0.is_empty()));
        assert!(blocks.last().unwrap().2);
        assert_eq!(blocks.iter().filter(|b| b.2).count(), 1);
    }
}
