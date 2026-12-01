//! Order-preserving parallel decoding for stream codecs made of independent pieces (xz
//! blocks, lzip members...): a splitter thread cuts the input and either farms a piece out to
//! a worker or decodes it itself, and the reader returns output strictly in input order.

use std::{
    io::{self, Cursor, Read},
    num::NonZeroUsize,
    sync::{Arc, mpmc, mpsc},
    thread,
};

use crate::chunked::Pool;

type Promise = mpsc::Receiver<io::Result<Vec<u8>>>;

/// Hands work out in input order; given to the splitter.
#[derive(Debug)]
pub struct Splitter<J> {
    order: mpsc::SyncSender<Promise>,
    jobs: mpmc::Sender<(J, mpsc::SyncSender<io::Result<Vec<u8>>>)>,
}

fn stopped() -> io::Error {
    io::Error::other("decoder output dropped")
}

impl<J> Splitter<J> {
    /// Queues a piece for a worker.
    pub fn job(&self, job: J) -> io::Result<()> {
        let (tx, rx) = mpsc::sync_channel(1);
        self.order.send(rx).map_err(|_| stopped())?;
        self.jobs.send((job, tx)).map_err(|_| stopped())
    }

    /// Decodes a piece on the calling thread: whatever is sent to the returned sender is
    /// output, in order, at this point of the stream.
    pub fn inline(&self) -> io::Result<Inline> {
        let (tx, rx) = mpsc::sync_channel(4);
        self.order.send(rx).map_err(|_| stopped())?;
        Ok(Inline(tx))
    }
}

/// Output of a piece decoded by the splitter itself.
#[derive(Debug)]
pub struct Inline(mpsc::SyncSender<io::Result<Vec<u8>>>);

impl Inline {
    pub fn send(&self, data: Vec<u8>) -> io::Result<()> {
        self.0.send(Ok(data)).map_err(|_| stopped())
    }

    /// Streams `reader` out in pieces of `piece` bytes.
    pub fn copy(&self, reader: &mut dyn Read, piece: usize) -> io::Result<()> {
        loop {
            let mut buf = Vec::with_capacity(piece);
            reader.take(piece as u64).read_to_end(&mut buf)?;
            if buf.is_empty() {
                return Ok(());
            }
            self.send(buf)?;
        }
    }
}

/// Reads the in-order output of a [`Splitter`] and its workers.
#[derive(Debug)]
pub struct OrderedReader {
    order: mpsc::Receiver<Promise>,
    promise: Option<Promise>,
    current: Cursor<Vec<u8>>,
    pool: Option<Arc<Pool>>,
}

impl OrderedReader {
    /// Runs `split` on its own thread and `work` on `threads` workers.
    pub fn spawn<J, W, S>(threads: NonZeroUsize, work: W, split: S) -> Self
    where
        J: Send + 'static,
        W: Fn(J) -> io::Result<Vec<u8>> + Send + Sync + 'static,
        S: FnOnce(&Splitter<J>) -> io::Result<()> + Send + 'static,
    {
        let (order_tx, order) = mpsc::sync_channel::<Promise>(threads.get() * 2);
        let (jobs_tx, jobs_rx) =
            mpmc::sync_channel::<(J, mpsc::SyncSender<io::Result<Vec<u8>>>)>(threads.get());
        let work = Arc::new(work);
        for _ in 0..threads.get() {
            let (jobs, work) = (jobs_rx.clone(), Arc::clone(&work));
            thread::spawn(move || {
                for (job, reply) in jobs {
                    let _ = reply.send(work(job));
                }
            });
        }
        thread::spawn(move || {
            let splitter = Splitter {
                order: order_tx,
                jobs: jobs_tx,
            };
            if let Err(e) = split(&splitter) {
                let (tx, rx) = mpsc::sync_channel(1);
                let _ = tx.send(Err(e));
                let _ = splitter.order.send(rx);
            }
        });
        Self {
            order,
            promise: None,
            current: Cursor::new(Vec::new()),
            pool: None,
        }
    }

    /// Hands every piece back to `pool` once read, for workers to reuse.
    #[must_use]
    pub fn recycling(mut self, pool: Arc<Pool>) -> Self {
        self.pool = Some(pool);
        self
    }
}

impl Read for OrderedReader {
    fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
        loop {
            let n = self.current.read(out)?;
            if n > 0 || out.is_empty() {
                return Ok(n);
            }
            if let Some(promise) = &self.promise
                && let Ok(data) = promise.recv()
            {
                let done = std::mem::replace(&mut self.current, Cursor::new(data?));
                if let Some(pool) = &self.pool {
                    pool.give(done.into_inner());
                }
                continue;
            }
            match self.order.recv() {
                Ok(next) => self.promise = Some(next),
                Err(_) => return Ok(0),
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn keeps_order_across_jobs_and_inline() {
        let mut r = OrderedReader::spawn(
            NonZeroUsize::new(4).unwrap(),
            |n: u8| {
                thread::sleep(std::time::Duration::from_millis(u64::from(10 - n % 10)));
                Ok(vec![n; 3])
            },
            |s| {
                for n in 0..20u8 {
                    if n % 7 == 3 {
                        s.inline()?.copy(&mut &[n; 3][..], 2)?;
                    } else {
                        s.job(n)?;
                    }
                }
                Ok(())
            },
        );
        let mut out = Vec::new();
        r.read_to_end(&mut out).unwrap();
        let want: Vec<u8> = (0..20u8).flat_map(|n| [n; 3]).collect();
        assert_eq!(out, want);
    }

    #[test]
    fn reports_splitter_errors_in_place() {
        let mut r = OrderedReader::spawn(
            NonZeroUsize::new(2).unwrap(),
            |n: u8| Ok(vec![n]),
            |s| {
                s.job(1)?;
                Err(io::Error::new(io::ErrorKind::InvalidData, "bad"))
            },
        );
        let mut out = Vec::new();
        assert!(r.read_to_end(&mut out).is_err());
        assert_eq!(out, [1]);
    }
}
