//! Parallel decoding of a single deflate or gzip stream (the rapidgzip technique).
//!
//! The compressed input is cut into pieces. A worker per piece searches for the first
//! deflate block header in it and decodes from there with an unknown window: references into
//! the 32 KiB before its start come out as markers. Results are stitched in order: a chunk is
//! accepted only if it starts exactly where the previous one ended, then its markers are
//! resolved from the real window. Any gap or false start is decoded sequentially, so the
//! output is always exactly what a sequential decoder produces.

use std::{
    collections::{HashMap, VecDeque},
    io::{self, BufRead, Read},
    num::NonZeroUsize,
    ops::Range,
    sync::{Arc, Condvar, LazyLock, Mutex, mpmc, mpsc},
    thread,
};

use crc32fast::Hasher;

use crate::{
    gzip_header::{corrupt, parse_header},
    inflate::{self, Inflater, Status, Sym, WINDOW},
};

/// Compressed bytes per parallel chunk.
pub const PIECE: usize = 2 << 20;
/// A chunk stops early once it has produced this much, bounding memory on extreme ratios.
const MAX_CHUNK_OUTPUT: usize = 128 << 20;
const OUT_START: usize = 5 << 20;

/// Recycled output buffers: reusing them avoids page faults (and the TLB shootdowns of
/// unmapping) on every chunk.
#[derive(Default)]
struct Pools {
    bytes: Mutex<Vec<Vec<u8>>>,
    input: Mutex<Vec<Vec<u8>>>,
    syms: Mutex<Vec<Vec<u16>>>,
}

/// A buffer of at least `len` elements; its contents are arbitrary.
fn take<T: Copy + Default>(pool: &Mutex<Vec<Vec<T>>>, len: usize) -> Vec<T> {
    let mut v = pool.lock().expect("pool").pop().unwrap_or_default();
    if v.len() < len {
        v.resize(len, T::default());
    }
    v
}

fn give<T>(pool: &Mutex<Vec<Vec<T>>>, v: Vec<T>) {
    let mut p = pool.lock().expect("pool");
    if p.len() < 24 {
        p.push(v);
    }
}

static MARKERS: LazyLock<Vec<u16>> = LazyLock::new(inflate::marker_window);

/// Compressed input pieces shared between the reader thread and the stitcher.
type PieceMap = HashMap<usize, Arc<Vec<u8>>>;

struct Pieces {
    /// Bytes per piece.
    size: usize,
    /// Pieces by index, and the total count once the input has ended.
    map: Mutex<(PieceMap, Option<usize>)>,
    ready: Condvar,
    /// Why the reader thread stopped early.
    error: Mutex<Option<io::Error>>,
    /// Buffers of forgotten pieces, for the reader to refill.
    spare: Mutex<Vec<Vec<u8>>>,
}

impl Pieces {
    fn new(size: usize) -> Self {
        Self {
            size,
            map: Mutex::default(),
            ready: Condvar::new(),
            error: Mutex::default(),
            spare: Mutex::default(),
        }
    }

    fn put(&self, index: usize, piece: Arc<Vec<u8>>) {
        self.map.lock().expect("pieces").0.insert(index, piece);
        self.ready.notify_all();
    }

    fn finish(&self, count: usize) {
        self.map.lock().expect("pieces").1 = Some(count);
        self.ready.notify_all();
    }

    /// Waits for piece `index`; `None` past the end of input.
    fn get(&self, index: usize) -> Option<Arc<Vec<u8>>> {
        let mut g = self.map.lock().expect("pieces");
        loop {
            if let Some(p) = g.0.get(&index) {
                return Some(p.clone());
            }
            if g.1.is_some_and(|n| index >= n) {
                return None;
            }
            g = self.ready.wait(g).expect("pieces");
        }
    }

    fn fail(&self, e: io::Error, count: usize) {
        *self.error.lock().expect("pieces") = Some(e);
        self.finish(count);
    }

    fn take_error(&self) -> Option<io::Error> {
        self.error.lock().expect("pieces").take()
    }

    /// Whether every byte from global offset `at` to the end of input is zero.
    fn zero_from(&self, at: u64) -> bool {
        let mut index = at as usize / self.size;
        let mut off = at as usize % self.size;
        while let Some(p) = self.get(index) {
            if p.get(off..).is_some_and(|r| r.iter().any(|&b| b != 0)) {
                return false;
            }
            index += 1;
            off = 0;
        }
        true
    }

    fn forget_before(&self, index: usize) {
        let mut gone = Vec::new();
        self.map.lock().expect("pieces").0.retain(|&i, p| {
            if i < index {
                gone.push(p.clone());
            }
            i >= index
        });
        let mut spare = self.spare.lock().expect("pieces");
        for p in gone {
            if let Ok(v) = Arc::try_unwrap(p)
                && spare.len() < 16
            {
                spare.push(v);
            }
        }
    }

    fn reuse(&self) -> Vec<u8> {
        let mut v = self.spare.lock().expect("pieces").pop().unwrap_or_default();
        v.clear();
        v
    }

    /// Copies up to `len` bytes starting at global offset `at`.
    fn bytes(&self, at: u64, len: usize) -> Vec<u8> {
        let mut out = Vec::with_capacity(len);
        let mut pos = at as usize;
        while out.len() < len {
            let Some(p) = self.get(pos / self.size) else {
                break;
            };
            let off = pos % self.size;
            if off >= p.len() {
                break;
            }
            let n = (len - out.len()).min(p.len() - off);
            out.extend_from_slice(&p[off..off + n]);
            pos += n;
        }
        out
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Start {
    /// Decoding began at this exact block boundary (global bit offset).
    At(u64),
    /// A stored block whose header was assumed to sit just before this bit; the real
    /// boundary may lie up to 7 padding bits earlier.
    Stored(u64),
}

impl Start {
    fn bit(self) -> u64 {
        match self {
            Self::At(b) | Self::Stored(b) => b,
        }
    }
}

struct Job {
    index: usize,
    piece: Arc<Vec<u8>>,
    /// The following piece, of which only the start is used.
    next: Arc<Vec<u8>>,
    /// Known start (the first piece only).
    start: Option<u64>,
}

struct Chunk {
    index: usize,
    /// Where the first member's deflate data begins (first chunk only).
    header_end: Option<u64>,
    start: Option<Start>,
    end: u64,
    done: bool,
    markers: Vec<u16>,
    marker_range: Range<usize>,
    bytes: Vec<u8>,
    byte_range: Range<usize>,
    crc: Crc,
}

type Promise = mpsc::Receiver<Chunk>;
type Resolved = io::Result<(Vec<u8>, usize, Crc)>;

/// CRC and length (mod 2^32, as gzip records it) of a piece of output.
#[derive(Clone)]
struct Crc(Hasher, u32);

impl Crc {
    fn of(data: &[u8]) -> Self {
        let mut h = Hasher::new();
        h.update(data);
        Self(h, data.len() as u32)
    }
}
type Resolve = (
    Vec<u16>,
    Range<usize>,
    Arc<Vec<u8>>,
    mpsc::SyncSender<Resolved>,
);

/// Output waiting to be read, in order.
enum Item {
    /// Bytes still to be read, and the CRC of the whole range as created.
    Data(Vec<u8>, Range<usize>, Crc),
    /// Markers being resolved on a worker.
    Resolving(mpsc::Receiver<Resolved>),
    /// A member ended: the output so far must match this CRC and length.
    Check(u32, u32),
}

/// How the deflate data is framed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Framing {
    /// One raw stream; its integrity is the caller's to check.
    Raw,
    /// gzip members, with header and CRC/length trailers checked.
    Gzip,
}

/// Decodes a deflate stream on many threads; see the module docs.
pub struct ParallelInflate {
    framing: Framing,
    order: mpsc::Receiver<Promise>,
    pieces: Arc<Pieces>,
    pending: VecDeque<Item>,
    resolver: mpmc::Sender<Resolve>,
    pools: Arc<Pools>,
    window: Vec<u8>,
    /// Next block boundary (global bit offset) still to be decoded.
    expected: Option<u64>,
    member_crc: Hasher,
    member_len: u32,
    /// The last member has ended.
    finished: bool,
    /// Nothing more will be produced.
    ended: bool,
    /// Index of the next chunk to receive.
    next_index: usize,
    /// How many output items to keep queued, so marker resolution overlaps.
    depth: usize,
}

impl std::fmt::Debug for ParallelInflate {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ParallelInflate").finish_non_exhaustive()
    }
}

impl ParallelInflate {
    #[must_use]
    pub fn spawn(src: Box<dyn BufRead + Send>, threads: NonZeroUsize, framing: Framing) -> Self {
        Self::with_piece_size(src, threads, framing, PIECE)
    }

    /// Like [`Self::spawn`] with a custom piece size (small sizes exercise chunking in tests).
    #[doc(hidden)]
    #[must_use]
    pub fn with_piece_size(
        src: Box<dyn BufRead + Send>,
        threads: NonZeroUsize,
        framing: Framing,
        piece: usize,
    ) -> Self {
        let pieces = Arc::new(Pieces::new(piece));
        let pools = Arc::new(Pools::default());
        let (order_tx, order) = mpsc::sync_channel::<Promise>(threads.get() + 2);
        let (jobs_tx, jobs_rx) = mpmc::sync_channel::<(Job, mpsc::SyncSender<Chunk>)>(1);
        for _ in 0..threads.get() {
            let jobs = jobs_rx.clone();
            let pools = pools.clone();
            thread::spawn(move || {
                for (job, reply) in jobs {
                    let _ = reply.send(decode_job(job, piece, &pools));
                }
            });
        }
        let (resolver, resolve_rx) = mpmc::sync_channel::<Resolve>(threads.get());
        for _ in 0..threads.get() {
            let jobs = resolve_rx.clone();
            let pools = pools.clone();
            thread::spawn(move || {
                for (markers, range, window, reply) in jobs {
                    let len = range.len();
                    let mut out = take(&pools.bytes, len);
                    let done = inflate::resolve(&markers[range], &window, &mut out).map(|()| {
                        let crc = Crc::of(&out[..len]);
                        (out, len, crc)
                    });
                    give(&pools.syms, markers);
                    let _ = reply.send(done);
                }
            });
        }
        let reader_pieces = pieces.clone();
        thread::spawn(move || split(src, framing, &reader_pieces, &order_tx, &jobs_tx));
        Self {
            framing,
            order,
            pieces,
            pending: VecDeque::new(),
            resolver,
            pools,
            window: Vec::new(),
            expected: None,
            member_crc: Hasher::new(),
            member_len: 0,
            finished: false,
            ended: false,
            next_index: 0,
            depth: threads.get() + 1,
        }
    }

    fn emit_from(&mut self, out: &[u8], from: usize) {
        self.emit(&out[from..]);
    }

    fn emit(&mut self, data: &[u8]) {
        if data.is_empty() {
            return;
        }
        let mut buf = take(&self.pools.bytes, data.len());
        buf[..data.len()].copy_from_slice(data);
        push_window(&mut self.window, data);
        self.pending
            .push_back(Item::Data(buf, 0..data.len(), Crc::of(data)));
    }

    fn next_chunk(&mut self) -> Option<Chunk> {
        let chunk = self.order.recv().ok().and_then(|p| p.recv().ok());
        self.next_index += 1;
        chunk
    }

    /// Drops chunks for pieces before `index - 1`, which sequential decoding has already
    /// passed. This also lets the reader thread run ahead to the pieces we wait on.
    fn skip_chunks_before(&mut self, index: usize) {
        while self.next_index + 1 < index && self.next_chunk().is_some() {}
    }

    /// Consumes the next chunk, decoding sequentially wherever it does not line up.
    fn step(&mut self) -> io::Result<()> {
        let Some(chunk) = self.next_chunk() else {
            if let Some(e) = self.pieces.take_error() {
                return Err(e);
            }
            // Whatever remains after the last chunk is decoded sequentially.
            while !self.finished {
                let at = self.expected.ok_or_else(|| corrupt("truncated header"))?;
                self.sequential(at, None, u64::MAX)?;
            }
            self.ended = true;
            return Ok(());
        };
        if chunk.index == 0 {
            self.expected = chunk.header_end;
        }
        if self.finished {
            return Ok(());
        }
        let at = self.expected.ok_or_else(|| corrupt("truncated header"))?;
        if chunk.start.is_some_and(|s| self.matches(at, s)) {
            return self.accept(chunk);
        }
        let piece_end = ((chunk.index + 1) * self.pieces.size * 8) as u64;
        let target = chunk.start.filter(|s| s.bit() > at);
        if at < piece_end && self.sequential(at, target, piece_end)?.is_some() {
            return self.accept(chunk);
        }
        Ok(())
    }

    /// Does a chunk starting at `start` continue a stream whose next block begins at `at`?
    fn matches(&self, at: u64, start: Start) -> bool {
        match start {
            Start::At(s) => s == at,
            // Same stored block if a non-final stored header at `at` pads out to where the
            // chunk assumed its header ended.
            Start::Stored(s) => {
                at == s
                    || (at < s && s - at <= 7 && {
                        let b = self.pieces.bytes(at / 8, 2);
                        b.len() == 2
                            && (u16::from_le_bytes([b[0], b[1]]) >> (at % 8)).trailing_zeros() >= 3
                    })
            }
        }
    }

    fn accept(&mut self, chunk: Chunk) -> io::Result<()> {
        if chunk.marker_range.is_empty() {
            give(&self.pools.syms, chunk.markers);
        } else {
            // Only the tail is resolved here, to carry the window forward; the bulk is
            // resolved on a worker.
            let r = &chunk.marker_range;
            let tail = &chunk.markers[r.end - r.len().min(WINDOW)..r.end];
            let mut resolved = vec![0; tail.len()];
            inflate::resolve(tail, &self.window, &mut resolved)?;
            let window = Arc::new(self.window.clone());
            push_window(&mut self.window, &resolved);
            let (tx, rx) = mpsc::sync_channel(1);
            self.resolver
                .send((chunk.markers, chunk.marker_range, window, tx))
                .map_err(|_| io::Error::other("gzip resolver stopped"))?;
            self.pending.push_back(Item::Resolving(rx));
        }
        if chunk.byte_range.is_empty() {
            give(&self.pools.bytes, chunk.bytes);
        } else {
            push_window(&mut self.window, &chunk.bytes[chunk.byte_range.clone()]);
            self.pending
                .push_back(Item::Data(chunk.bytes, chunk.byte_range, chunk.crc));
        }
        self.expected = Some(chunk.end);
        if chunk.done {
            self.end_member(chunk.end)?;
        }
        Ok(())
    }

    /// Decodes from block boundary `at` until reaching `target` (returned as `Some`), the
    /// first boundary at or past `stop`, or the end of the member (`None`).
    fn sequential(&mut self, at: u64, target: Option<Start>, stop: u64) -> io::Result<Option<u64>> {
        let mut inf = Inflater::<u8>::new(4 << 20);
        inf.reset(&self.window);
        inf.pause_at_blocks = true;
        let mut drained = inf.output().len();
        let mut base = at / 8;
        let size = self.pieces.size;
        let mut index = base as usize / size;
        let mut input = match self.pieces.get(index) {
            Some(p) => p[(base as usize % size).min(p.len())..].to_vec(),
            None => Vec::new(),
        };
        let mut eof = false;
        let mut bitpos = (at % 8) as usize;
        loop {
            let status = inf.inflate(&input, &mut bitpos, eof)?;
            match status {
                Status::NeedInput => {
                    let used = bitpos / 8;
                    input.drain(..used);
                    base += used as u64;
                    bitpos -= used * 8;
                    index += 1;
                    self.skip_chunks_before(index);
                    match self.pieces.get(index) {
                        Some(p) => input.extend_from_slice(&p),
                        None => eof = true,
                    }
                    continue;
                }
                Status::OutputFull => {
                    let (out, from) = (inf.output(), drained);
                    self.emit_from(out, from);
                    drained = inf.slide();
                    continue;
                }
                Status::BlockEnd | Status::Done => {}
            }
            let global = base * 8 + bitpos as u64;
            self.emit_from(inf.output(), drained);
            drained = inf.output().len();
            self.expected = Some(global);
            if status == Status::Done {
                self.end_member(global)?;
                return Ok(None);
            }
            if let Some(t) = target
                && self.matches(global, t)
            {
                return Ok(Some(global));
            }
            if global >= stop {
                return Ok(None);
            }
        }
    }

    /// Checks the trailer of a member whose deflate data ends at bit `end`, then starts the
    /// next member, if any.
    fn end_member(&mut self, end: u64) -> io::Result<()> {
        if self.framing == Framing::Raw {
            self.finished = true;
            return Ok(());
        }
        let at = end.div_ceil(8);
        let trailer = self.pieces.bytes(at, 8);
        if trailer.len() < 8 {
            return Err(corrupt("truncated trailer"));
        }
        let crc = u32::from_le_bytes(trailer[..4].try_into().expect("4 bytes"));
        let len = u32::from_le_bytes(trailer[4..].try_into().expect("4 bytes"));
        self.pending.push_back(Item::Check(crc, len));
        self.window.clear();
        let next = at + 8;
        let mut want = 1 << 16;
        loop {
            let head = self.pieces.bytes(next, want);
            if !head.starts_with(&[0x1f, 0x8b]) {
                // The end, tolerating zero padding like gzip does.
                if !self.pieces.zero_from(next) {
                    return Err(corrupt("trailing garbage"));
                }
                self.finished = true;
                return Ok(());
            }
            match parse_header(&head)? {
                Some(n) => {
                    self.expected = Some((next + n as u64) * 8);
                    return Ok(());
                }
                None if head.len() < want => return Err(corrupt("truncated header")),
                None => want *= 4,
            }
        }
    }
}

fn push_window(window: &mut Vec<u8>, new: &[u8]) {
    if new.len() >= WINDOW {
        window.clear();
        window.extend_from_slice(&new[new.len() - WINDOW..]);
    } else {
        window.extend_from_slice(new);
        if window.len() > 2 * WINDOW {
            window.drain(..window.len() - WINDOW);
        }
    }
}

impl Read for ParallelInflate {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        loop {
            let room = self.pending.len() < self.depth && !self.ended;
            match self.pending.front_mut() {
                Some(Item::Data(data, range, _)) => {
                    let n = buf.len().min(range.end - range.start);
                    buf[..n].copy_from_slice(&data[range.start..range.start + n]);
                    range.start += n;
                    if range.start == range.end
                        && let Some(Item::Data(data, _, crc)) = self.pending.pop_front()
                    {
                        self.member_crc.combine(&crc.0);
                        self.member_len = self.member_len.wrapping_add(crc.1);
                        give(&self.pools.bytes, data);
                    }
                    return Ok(n);
                }
                Some(Item::Resolving(_)) if room => {}
                Some(Item::Resolving(rx)) => {
                    let done = rx
                        .recv()
                        .map_err(|_| io::Error::other("gzip resolver stopped"))
                        .and_then(|r| r);
                    match done {
                        Ok((data, len, crc)) => self.pending[0] = Item::Data(data, 0..len, crc),
                        Err(e) => return Err(self.fail(e)),
                    }
                    continue;
                }
                Some(&mut Item::Check(crc, len)) => {
                    self.pending.pop_front();
                    if crc != std::mem::take(&mut self.member_crc).finalize() {
                        return Err(self.fail(corrupt("CRC mismatch")));
                    }
                    if len != std::mem::take(&mut self.member_len) {
                        return Err(self.fail(corrupt("length mismatch")));
                    }
                    continue;
                }
                None => {}
            }
            if self.ended || buf.is_empty() {
                return Ok(0);
            }
            if let Err(e) = self.step() {
                return Err(self.fail(e));
            }
            if let Some(e) = self.expected {
                self.pieces
                    .forget_before((e / 8) as usize / self.pieces.size);
            }
        }
    }
}

impl ParallelInflate {
    fn fail(&mut self, e: io::Error) -> io::Error {
        self.ended = true;
        self.pending.clear();
        e
    }
}

/// Reader thread: reads pieces, parses the first header, hands out decode jobs in order.
fn split(
    mut src: Box<dyn BufRead + Send>,
    framing: Framing,
    pieces: &Pieces,
    order: &mpsc::SyncSender<Promise>,
    jobs: &mpmc::Sender<(Job, mpsc::SyncSender<Chunk>)>,
) {
    let read_piece = |src: &mut Box<dyn BufRead + Send>| -> io::Result<Arc<Vec<u8>>> {
        let mut piece = pieces.reuse();
        piece.reserve(pieces.size);
        src.by_ref()
            .take(pieces.size as u64)
            .read_to_end(&mut piece)?;
        Ok(Arc::new(piece))
    };
    let mut current = match read_piece(&mut src) {
        Ok(p) => p,
        Err(e) => return pieces.fail(e, 0),
    };
    pieces.put(0, current.clone());
    let header = match framing {
        Framing::Raw => Ok(Some(0)),
        Framing::Gzip => parse_header(&current),
    };
    let header_end = match header {
        Ok(Some(n)) => n,
        Ok(None) => return pieces.fail(corrupt("truncated header"), 1),
        Err(e) => return pieces.fail(e, 1),
    };
    let mut count = 0;
    loop {
        let next = match read_piece(&mut src) {
            Ok(p) => p,
            Err(e) => return pieces.fail(e, count + 1),
        };
        if !next.is_empty() {
            // Published before this job is queued so fallback decoding never waits on us.
            pieces.put(count + 1, next.clone());
        }
        let job = Job {
            index: count,
            piece: current.clone(),
            next: next.clone(),
            start: (count == 0).then_some((header_end * 8) as u64),
        };
        let (tx, rx) = mpsc::sync_channel(1);
        if order.send(rx).is_err() || jobs.send((job, tx)).is_err() {
            return;
        }
        count += 1;
        if next.is_empty() {
            break;
        }
        current = next;
    }
    pieces.finish(count);
}

fn decode_job(job: Job, piece_size: usize, pools: &Pools) -> Chunk {
    let mut data = take(&pools.input, 0);
    data.clear();
    data.extend_from_slice(&job.piece);
    // Enough of the next piece to finish the block that straddles the boundary.
    data.extend_from_slice(&job.next[..job.next.len().min(piece_size / 4)]);
    let piece_len = job.piece.len();
    // Drop our references so the stitcher can recycle the pieces.
    drop((job.piece, job.next));
    let chunk = decode_piece(job.index, job.start, &data, piece_len, piece_size, pools);
    give(&pools.input, data);
    chunk
}

fn decode_piece(
    index: usize,
    known: Option<u64>,
    data: &[u8],
    piece_len: usize,
    piece_size: usize,
    pools: &Pools,
) -> Chunk {
    let job = (index, known);
    let base = (index * piece_size * 8) as u64;
    let stop = piece_len * 8;
    let failed = |start| Chunk {
        index: job.0,
        header_end: job.1,
        start,
        end: 0,
        done: false,
        markers: Vec::new(),
        marker_range: 0..0,
        bytes: Vec::new(),
        byte_range: 0..0,
        crc: Crc::of(&[]),
    };
    if let Some(s) = job.1 {
        return decode_known(data, (s - base) as usize, stop, pools).map_or_else(
            |_| failed(None),
            |c| {
                let mut c = c.at(job.0, base, Start::At(s));
                c.header_end = Some(s);
                c
            },
        );
    }
    let mut probe = Inflater::<u8>::new(0);
    let mut from = 0;
    while let Some((bit, stored)) = find_block(data, from, stop, &mut probe) {
        if let Ok(c) = decode_unknown(data, bit, stop, pools) {
            let start = if stored {
                Start::Stored(base + bit as u64)
            } else {
                Start::At(base + bit as u64)
            };
            return c.at(job.0, base, start);
        }
        from = bit + 1;
    }
    failed(None)
}

/// A decoded chunk with positions relative to its piece.
struct Local {
    end: usize,
    done: bool,
    markers: Vec<u16>,
    marker_range: Range<usize>,
    bytes: Vec<u8>,
    byte_range: Range<usize>,
}

impl Local {
    fn at(self, index: usize, base: u64, start: Start) -> Chunk {
        let crc = Crc::of(&self.bytes[self.byte_range.clone()]);
        Chunk {
            crc,
            index,
            header_end: None,
            start: Some(start),
            end: base + self.end as u64,
            done: self.done,
            markers: self.markers,
            marker_range: self.marker_range,
            bytes: self.bytes,
            byte_range: self.byte_range,
        }
    }
}

enum Outcome {
    /// Reached a boundary at or past the stop, the end of the stream, or the end of data.
    Stop { done: bool },
    /// The last 32 KiB hold no markers: continue with plain bytes.
    Clean,
}

/// Runs `inf` from `bitpos`, recording the last block boundary and the output length there.
fn run<T: Sym>(
    inf: &mut Inflater<T>,
    data: &[u8],
    bitpos: &mut usize,
    stop: usize,
    boundary: &mut (usize, usize),
    watch_markers: bool,
) -> io::Result<Outcome> {
    loop {
        match inf.inflate(data, bitpos, false)? {
            Status::BlockEnd => {
                let len = inf.output().len();
                *boundary = (*bitpos, len);
                if *bitpos >= stop || len > MAX_CHUNK_OUTPUT {
                    return Ok(Outcome::Stop { done: false });
                }
                if watch_markers && !inf.output()[len - WINDOW..].iter().any(|v| v.is_marker()) {
                    return Ok(Outcome::Clean);
                }
            }
            Status::Done => {
                *boundary = (*bitpos, inf.output().len());
                return Ok(Outcome::Stop { done: true });
            }
            Status::OutputFull => inf.grow(inf.output().len()),
            Status::NeedInput => return Ok(Outcome::Stop { done: false }),
        }
    }
}

fn decode_known(data: &[u8], start: usize, stop: usize, pools: &Pools) -> io::Result<Local> {
    let mut inf = Inflater::<u8>::with_buffer(take(&pools.bytes, OUT_START));
    inf.pause_at_blocks = true;
    let mut bitpos = start;
    let mut boundary = (start, 0);
    let outcome = run(&mut inf, data, &mut bitpos, stop, &mut boundary, false);
    let (bytes, _) = inf.into_output();
    let Ok(outcome) = outcome else {
        give(&pools.bytes, bytes);
        return outcome.map(|_| unreachable!());
    };
    Ok(Local {
        end: boundary.0,
        done: matches!(outcome, Outcome::Stop { done: true }),
        markers: Vec::new(),
        marker_range: 0..0,
        bytes,
        byte_range: 0..boundary.1,
    })
}

fn decode_unknown(data: &[u8], start: usize, stop: usize, pools: &Pools) -> io::Result<Local> {
    let mut inf = Inflater::<u16>::with_buffer(take(&pools.syms, OUT_START));
    inf.reset(&MARKERS);
    inf.pause_at_blocks = true;
    let mut bitpos = start;
    let mut boundary = (start, WINDOW);
    let outcome = run(&mut inf, data, &mut bitpos, stop, &mut boundary, true);
    let (markers, _) = inf.into_output();
    let outcome = match outcome {
        Ok(_) if boundary.0 == start => Err(corrupt("no complete block")),
        other => other,
    };
    let Ok(outcome) = outcome else {
        give(&pools.syms, markers);
        return outcome.map(|_| unreachable!());
    };
    let marker_range = WINDOW..boundary.1;
    let Outcome::Clean = outcome else {
        return Ok(Local {
            end: boundary.0,
            done: matches!(outcome, Outcome::Stop { done: true }),
            markers,
            marker_range,
            bytes: Vec::new(),
            byte_range: 0..0,
        });
    };
    // Continue on bytes, seeded with the marker-free tail as history.
    let tail: Vec<u8> = markers[boundary.1 - WINDOW..boundary.1]
        .iter()
        .map(|&v| v as u8)
        .collect();
    let mut inf8 = Inflater::<u8>::with_buffer(take(&pools.bytes, OUT_START));
    inf8.reset(&tail);
    inf8.pause_at_blocks = true;
    let mut boundary8 = (bitpos, WINDOW);
    let outcome = run(&mut inf8, data, &mut bitpos, stop, &mut boundary8, false);
    let (bytes, _) = inf8.into_output();
    let Ok(outcome) = outcome else {
        give(&pools.syms, markers);
        give(&pools.bytes, bytes);
        return outcome.map(|_| unreachable!());
    };
    Ok(Local {
        end: boundary8.0,
        done: matches!(outcome, Outcome::Stop { done: true }),
        markers,
        marker_range,
        bytes,
        byte_range: WINDOW..boundary8.1,
    })
}

/// Finds the first plausible block start at or after bit `from` in `piece`: a dynamic
/// Huffman header that fully validates, or a stored block with matching length fields.
/// Returns the bit offset and whether it is a stored block.
fn find_block(
    piece: &[u8],
    from: usize,
    limit: usize,
    probe: &mut Inflater<u8>,
) -> Option<(usize, bool)> {
    let limit = limit.min(piece.len() * 8).saturating_sub(64);
    let mut p = from;
    while p < limit {
        // Stored: LEN/NLEN at a byte boundary 3 bits after the (assumed) header.
        if (p + 3) % 8 == 0 {
            let q = (p + 3) / 8;
            if q + 4 <= piece.len() {
                let len = u16::from_le_bytes([piece[q], piece[q + 1]]);
                let nlen = u16::from_le_bytes([piece[q + 2], piece[q + 3]]);
                if len == !nlen && peek(piece, p).trailing_zeros() >= 3 {
                    return Some((p, true));
                }
            }
        }
        if plausible_dynamic(peek(piece, p)) && probe.dynamic_header_at(piece, p) {
            return Some((p, false));
        }
        p += 1;
    }
    None
}

fn peek(piece: &[u8], p: usize) -> u64 {
    let i = p / 8;
    let mut w = [0u8; 8];
    let n = (piece.len() - i).min(8);
    w[..n].copy_from_slice(&piece[i..i + n]);
    u64::from_le_bytes(w) >> (p % 8)
}

/// Cheap filter on the first header bits: dynamic type, sane counts, and a complete
/// code-length code.
fn plausible_dynamic(b: u64) -> bool {
    if (b >> 1) & 3 != 2 || (b >> 3) & 31 > 29 || (b >> 8) & 31 > 29 {
        return false;
    }
    let nclen = ((b >> 13) & 15) as u32 + 4;
    // `peek` guarantees 57 valid bits: 13 lengths after the 17 header bits.
    let avail = 13.min(nclen);
    let mut kraft = 0u32;
    for i in 0..avail {
        let l = (b >> (17 + 3 * i)) & 7;
        if l > 0 {
            kraft += 128 >> l;
        }
    }
    kraft <= 128 && (avail < nclen || kraft == 128)
}
