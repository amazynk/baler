//! Streaming RAR5 LZ77+Huffman decoder.
//!
//! ## Wire format
//!
//! Compressed input is a series of *blocks*. Every block starts with a
//! two-byte header:
//!
//! ```text
//! byte 0: block_flags
//!   bits 0..2  : codec_byte — valid bit count of the *final* compressed
//!                byte, minus 1. (i.e. the bitstream ends after
//!                `codec_byte + 1` bits of the last data byte.)
//!   bits 3..5  : byte_count — the block_size field below is
//!                `byte_count + 1` bytes long (1, 2 or 3 bytes).
//!   bit  6     : last_block — set on the final block of the stream.
//!   bit  7     : table_present — set when the block carries a fresh set
//!                of Huffman tables (otherwise the previous block's tables
//!                are reused).
//! byte 1: block_cksum — 0x5A ^ block_flags ^ size_b0 ^ size_b1 ^ size_b2
//! bytes 2..2+(byte_count+1): block_size (little-endian), number of
//!   compressed-data bytes that follow.
//! bytes 2+(byte_count+1) ..: the compressed bitstream proper.
//! ```
//!
//! The bitstream uses big-endian bit order (most-significant bit of each
//! byte first). When `table_present` is set, the very first bits of the
//! block carry a *pre-code* — 20 lengths in 4-bit nibbles (with an escape
//! sequence for runs of zeros) — followed by the canonical lengths of the
//! five main Huffman tables packed via the pre-code's RLE. The base profile
//! uses table sizes (306, 64, 16, 44); algorithm version 1 uses (306, 80,
//! 16, 44).
//!
//! ## Calling convention
//!
//! Construct with [`Decoder::with_unpack_size`], specifying the expected
//! uncompressed byte count. Feed compressed input through [`decode`]; the
//! decoder buffers internally and emits the uncompressed bytes through
//! `output`. When the unpack-size has been emitted the decoder transitions
//! to a Done state.
//!
//! Window size is supplied via [`Decoder::with_window_size`] — the RAR5
//! container header carries it; for stand-alone fuzz / integration use a
//! 1 MiB default is reasonable.
//!
//! ## Limitations
//!
//! The decoder does **not** parse the RAR5 archive container. Callers that
//! need to extract files from a `.rar` are expected to peel off the
//! container framing themselves (header blocks, file headers, multi-volume
//! continuations, etc.) and hand the inner compressed-data run to this
//! decoder.
//!
//! When the run is a **solid group** (several files sharing one LZ
//! stream), the container should also register each member's starting
//! offset via [`Decoder::add_file_boundary`] so the x86 filters can
//! compute file-relative addresses, as unrar does.

use alloc::{boxed::Box, collections::VecDeque, vec, vec::Vec};

use super::{
    bits::BitBuf,
    filters::{Filter, FilterKind},
    huffman::Huffman,
};
use crate::{
    error::Error,
    traits::{RawDecoder, RawProgress},
};

// Huffman alphabet sizes per the RAR5 algorithm.
pub(crate) const HUFF_BC: usize = 20;
pub(crate) const HUFF_NC: usize = 306;
pub(crate) const HUFF_DC: usize = 64;
pub(crate) const HUFF_DCX: usize = 80;
pub(crate) const HUFF_LDC: usize = 16;
pub(crate) const HUFF_RC: usize = 44;

const MIN_WINDOW_SIZE: usize = 0x20000; // 128 KiB
const MAX_WINDOW_SIZE: usize = 0x4000_0000; // 1 GiB
const DEFAULT_WINDOW_SIZE: usize = 0x10_0000; // 1 MiB

/// Streaming RAR5 LZ77+Huffman decoder. See module docs for framing.
pub struct Decoder {
    state: State,
    poisoned: bool,
    /// Reusable input buffer. We append every byte of `input` here and
    /// process blocks lazily.
    input: VecDeque<u8>,
    unpack_total: u64,
    unpack_so_far: u64,
    window_size: usize,
    /// Cached `window_size - 1` for power-of-two dictionary profiles.
    window_mask: usize,
    /// LZ77 sliding window. RAR7 can use a fractional, non-power-of-two size.
    window: Vec<u8>,
    window_pos: usize,
    extended_distances: bool,
    /// 4-deep distance LRU. Entry 0 is the most recent.
    dist_cache: [u32; 4],
    /// Last decoded match length, for the "repeat last match" main code.
    last_len: u32,
    /// Cached tables across blocks (RAR5 lets a block opt out of carrying
    /// new tables).
    tables: Option<Box<Tables>>,
    /// Output bytes that have been emitted to the window but not yet handed
    /// back to the caller.
    out_queue: VecDeque<u8>,
    /// Pending filters waiting on their target byte range to be produced.
    pending_filters: Vec<Filter>,
    /// Output we've finalised (filters applied if applicable) and that is
    /// ready to flow to the caller. Always emitted from the front.
    ready: VecDeque<u8>,
    /// Absolute offset (in the unpacked stream) of the first byte still in
    /// `out_queue`. Used to identify which pending filters fire when.
    out_queue_start: u64,
    /// Sorted starting offsets (in the unpacked stream) of the files a
    /// solid group concatenates, registered via
    /// [`Decoder::add_file_boundary`]. Position-dependent filters (x86)
    /// compute their addresses relative to the containing file, matching
    /// unrar/libarchive. An implicit boundary at 0 always exists.
    file_boundaries: Vec<u64>,
}

#[derive(Debug)]
struct Tables {
    nc: Huffman,  // main code, 306 symbols
    dc: Huffman,  // distance code, 64 symbols
    ldc: Huffman, // low-distance code, 16 symbols
    rc: Huffman,  // repeat-distance / length code, 44 symbols
}

enum State {
    /// Awaiting the next block header.
    BlockHeader,
    /// Inside a block. The block has been fully buffered into `bits`.
    InBlock { bits: Box<BitBuf>, last_block: bool },
    /// Stream finished — we've emitted `unpack_total` bytes.
    Done,
}

impl Decoder {
    /// Construct a decoder with a default 1 MiB window and no declared
    /// unpack size. The decoder will continue producing output until it
    /// sees a block with the `last_block` flag set.
    pub fn new() -> Self {
        Self::with_unpack_size_and_window(u64::MAX, DEFAULT_WINDOW_SIZE)
    }

    /// Construct a decoder declaring the total uncompressed byte count.
    /// The decoder stops once it has emitted exactly `n` bytes, even if
    /// more compressed input is available.
    pub fn with_unpack_size(n: u64) -> Self {
        Self::with_unpack_size_and_window(n, DEFAULT_WINDOW_SIZE)
    }

    /// Construct a decoder with an explicit window size (must be a power
    /// of two in `MIN_WINDOW_SIZE..=MAX_WINDOW_SIZE`).
    pub fn with_window_size(window_size: usize) -> Self {
        Self::with_unpack_size_and_window(u64::MAX, window_size)
    }

    /// Combined constructor with both an unpack size and an explicit
    /// window size.
    pub fn with_unpack_size_and_window(unpack: u64, window_size: usize) -> Self {
        Self::with_unpack_size_window_and_version(unpack, window_size, 0)
    }

    /// Construct a decoder for a declared RAR compression algorithm version.
    /// Version 1 uses an 80-symbol distance alphabet and may use fractional,
    /// non-power-of-two windows. Callers must enforce their own resource cap.
    pub fn with_unpack_size_window_and_version(
        unpack: u64,
        window_size: usize,
        algorithm_version: u8,
    ) -> Self {
        let mut ws = window_size.clamp(MIN_WINDOW_SIZE, MAX_WINDOW_SIZE);
        if algorithm_version != 1 {
            ws = ws.next_power_of_two();
        }
        Self {
            state: State::BlockHeader,
            poisoned: false,
            input: VecDeque::new(),
            unpack_total: unpack,
            unpack_so_far: 0,
            window_size: ws,
            window_mask: ws - 1,
            window: vec![0u8; ws],
            window_pos: 0,
            extended_distances: algorithm_version == 1,
            dist_cache: [0; 4],
            last_len: 0,
            tables: None,
            out_queue: VecDeque::new(),
            pending_filters: Vec::new(),
            ready: VecDeque::new(),
            out_queue_start: 0,
            file_boundaries: Vec::new(),
        }
    }

    /// Declare that a new file starts at absolute unpacked-stream offset
    /// `pos` — needed when this decoder runs over a **solid group** (one
    /// continuous LZ stream concatenating several files).
    ///
    /// The x86 E8/E8E9 filters rewrite call targets relative to the start
    /// of the *containing file*, not the solid stream (unrar resets its
    /// position base per extracted file; libarchive tracks the same value
    /// as `solid_offset`). A container driving a solid group should
    /// register each member's starting offset (the cumulative unpacked
    /// sizes of the members before it) before decoding; boundaries may be
    /// registered ahead of time and in any order. Without registrations
    /// every filter is file-relative to offset 0, which is correct for the
    /// single-file (non-solid) case.
    ///
    /// Like the unpack size, boundaries are treated as stream-shape
    /// configuration: they survive [`reset`](crate::Decoder::reset).
    pub fn add_file_boundary(&mut self, pos: u64) {
        if let Err(idx) = self.file_boundaries.binary_search(&pos) {
            self.file_boundaries.insert(idx, pos);
        }
    }

    /// Starting offset of the file containing unpacked-stream position
    /// `pos` (0 when no boundary at or before `pos` is registered).
    fn file_start_for(&self, pos: u64) -> u64 {
        match self.file_boundaries.binary_search(&pos) {
            Ok(_) => pos,
            Err(0) => 0,
            Err(idx) => self.file_boundaries[idx - 1],
        }
    }

    fn poison(&mut self, e: Error) -> Error {
        self.poisoned = true;
        e
    }
}

impl Default for Decoder {
    fn default() -> Self {
        Self::new()
    }
}

impl RawDecoder for Decoder {
    fn raw_decode(&mut self, input: &[u8], output: &mut [u8]) -> Result<RawProgress, Error> {
        if self.poisoned {
            return Err(Error::Corrupt);
        }
        // We accept all of `input` and buffer it. (RAR5 block sizes are
        // self-described in the header so we need random access to bytes
        // within a single block.)
        let mut consumed = 0usize;
        let mut written = 0usize;

        loop {
            // Drain whatever's ready into the caller's output.
            written += pop_into(&mut self.ready, &mut output[written..]);
            if self.unpack_so_far == self.unpack_total
                && self.ready.is_empty()
                && self.out_queue.is_empty()
            {
                self.state = State::Done;
            }
            if matches!(self.state, State::Done) {
                // Terminal: report completion so the bridge yields StreamEnd.
                // This returns before the "accept more bytes" block below, so
                // reporting `false` left a container that passes trailing
                // bytes (the next header) getting OutputFull with nothing
                // consumed and nothing written — an unbreakable caller loop.
                return Ok(RawProgress {
                    consumed,
                    written,
                    done: true,
                });
            }
            if written == output.len() && !self.ready.is_empty() {
                return Ok(RawProgress {
                    consumed,
                    written,
                    done: false,
                });
            }

            // Accept more bytes from the caller.
            self.input.extend(&input[consumed..]);
            consumed = input.len();

            // Try to make progress.
            let progressed = match self.step() {
                Ok(p) => p,
                Err(e) => return Err(self.poison(e)),
            };
            if !progressed {
                return Ok(RawProgress {
                    consumed,
                    written,
                    done: false,
                });
            }
        }
    }

    fn raw_finish(&mut self, output: &mut [u8]) -> Result<RawProgress, Error> {
        if self.poisoned {
            return Err(Error::Corrupt);
        }
        let mut written = 0usize;
        written += pop_into(&mut self.ready, &mut output[written..]);
        if self.unpack_so_far == self.unpack_total
            && self.ready.is_empty()
            && self.out_queue.is_empty()
        {
            self.state = State::Done;
        }
        match &self.state {
            State::Done => Ok(RawProgress {
                consumed: 0,
                written,
                done: true,
            }),
            State::BlockHeader if self.input.is_empty() && self.unpack_total == 0 => {
                self.state = State::Done;
                Ok(RawProgress {
                    consumed: 0,
                    written,
                    done: true,
                })
            }
            _ => {
                if written == 0 {
                    Err(self.poison(Error::UnexpectedEnd))
                } else {
                    Ok(RawProgress {
                        consumed: 0,
                        written,
                        done: false,
                    })
                }
            }
        }
    }

    fn raw_reset(&mut self) {
        self.state = State::BlockHeader;
        self.poisoned = false;
        self.input.clear();
        self.unpack_so_far = 0;
        self.window.fill(0);
        self.window_pos = 0;
        self.dist_cache = [0; 4];
        self.last_len = 0;
        self.tables = None;
        self.out_queue.clear();
        self.pending_filters.clear();
        self.ready.clear();
        self.out_queue_start = 0;
        // A reset starts an unrelated stream: stale solid-group boundaries
        // would skew every later x86 filter's position base.
        self.file_boundaries.clear();
    }
}

impl Decoder {
    /// Single attempt to advance the state machine. Returns true if we made
    /// progress (consumed input, produced output, or transitioned state).
    fn step(&mut self) -> Result<bool, Error> {
        match &mut self.state {
            State::Done => Ok(false),
            State::BlockHeader => {
                if self.input.len() < 2 {
                    return Ok(false);
                }
                // We need block_flags + cksum + size field. Peek the flags
                // to learn byte_count and refuse to consume anything until
                // the whole header has arrived.
                let flags = self.input[0];
                let byte_count = ((flags >> 3) & 7) as usize;
                if byte_count > 2 {
                    return Err(Error::Corrupt);
                }
                let header_len = 2 + byte_count + 1;
                if self.input.len() < header_len {
                    return Ok(false);
                }
                let bit_size = (flags & 7) + 1; // valid bits in last byte
                let last_block = (flags & 0x40) != 0;
                let table_present = (flags & 0x80) != 0;
                let cksum_byte = self.input[1];
                let mut size_bytes = [0u8; 3];
                for (i, sb) in size_bytes.iter_mut().enumerate().take(byte_count + 1) {
                    *sb = self.input[2 + i];
                }
                let computed_cksum = 0x5A ^ flags ^ size_bytes[0] ^ size_bytes[1] ^ size_bytes[2];
                if computed_cksum != cksum_byte {
                    return Err(Error::BadHeader);
                }
                let block_size =
                    u32::from_le_bytes([size_bytes[0], size_bytes[1], size_bytes[2], 0]) as usize;
                if block_size == 0 {
                    return Err(Error::Corrupt);
                }
                if self.input.len() < header_len + block_size {
                    return Ok(false);
                }
                // We have a whole block. Consume the header bytes…
                self.input.drain(..header_len);
                // …and copy the block body into a BitBuf.
                let mut block_bytes = vec![0; block_size];
                pop_into(&mut self.input, &mut block_bytes);
                let mut bits = Box::new(BitBuf::new());
                bits.reset(&block_bytes, bit_size);
                if table_present {
                    let tables = self.read_tables(&mut bits)?;
                    self.tables = Some(Box::new(tables));
                }
                if self.tables.is_none() {
                    // First block must carry tables.
                    return Err(Error::Corrupt);
                }
                self.state = State::InBlock { bits, last_block };
                Ok(true)
            }
            State::InBlock { bits, last_block } => {
                let last_block = *last_block;
                let mut bits_owned = core::mem::replace(bits, Box::new(BitBuf::new()));
                let res = self.decode_in_block(&mut bits_owned);
                // Restore the bits buffer for any subsequent re-entry,
                // unless we transitioned away.
                if let State::InBlock { bits: slot, .. } = &mut self.state {
                    *slot = bits_owned;
                }
                let made_progress = res?;
                // End-of-block: pull current BitBuf back out, advance state.
                let at_end = match &self.state {
                    State::InBlock { bits, .. } => bits.at_end(),
                    _ => true,
                };
                if at_end {
                    if last_block {
                        // Mark the stream as terminated; any extra input is
                        // surplus.
                        self.state = State::BlockHeader;
                        if self.unpack_total == u64::MAX {
                            self.unpack_total = self.unpack_so_far + self.out_queue.len() as u64;
                        }
                    } else {
                        self.state = State::BlockHeader;
                    }
                    // Flush the output queue / apply filters that became
                    // ready as a result of finishing the block.
                    self.flush_ready_through_filters()?;
                    return Ok(true);
                }
                Ok(made_progress)
            }
        }
    }

    /// Decode commands from the current block until either the block ends
    /// or the unpack-size cap is reached. Returns true if any forward
    /// progress was made.
    fn decode_in_block(&mut self, bits: &mut BitBuf) -> Result<bool, Error> {
        let mut progressed = false;
        loop {
            if bits.at_end() {
                return Ok(progressed);
            }
            if self.unpack_so_far + self.out_queue.len() as u64 >= self.unpack_total {
                return Ok(progressed);
            }
            // Cap the in-flight out_queue to avoid unbounded growth. We
            // flush it through filters at every iteration so this only
            // matters when filters are pending.
            if self.out_queue.len() > 1 << 20 {
                self.flush_ready_through_filters()?;
            }
            let t = self.tables.as_ref().ok_or(Error::Corrupt)?;
            let num = t.nc.decode(bits)?;
            progressed = true;
            match num {
                0..=255 => {
                    self.emit_literal(num as u8);
                }
                256 => {
                    // Filter descriptor.
                    let filter = read_filter(bits, self.window_size, self.cur_out_pos())?;
                    self.pending_filters.push(filter);
                }
                257 => {
                    // Repeat the *previous* match — last_len from dist_cache[0].
                    if self.last_len == 0 {
                        return Err(Error::Corrupt);
                    }
                    let dist = self.dist_cache[0];
                    self.emit_match(self.last_len, dist)?;
                }
                258..=261 => {
                    let idx = (num - 258) as usize;
                    let dist = self.dist_cache[idx];
                    // Touch: move dist to front.
                    for j in (1..=idx).rev() {
                        self.dist_cache[j] = self.dist_cache[j - 1];
                    }
                    self.dist_cache[0] = dist;
                    let len_sym = t.rc.decode(bits)?;
                    let length = decode_length(bits, len_sym)?;
                    self.emit_match(length, dist)?;
                }
                262..=305 => {
                    let len_sym = (num - 262) as u32;
                    let length = decode_length(bits, len_sym as u16)?;
                    // New distance.
                    let dist_slot = t.dc.decode(bits)?;
                    let dist = decode_distance(
                        bits,
                        dist_slot,
                        &t.ldc,
                        self.extended_distances,
                        self.window_size,
                    )?;
                    // Length is adjusted by distance per RAR5 spec.
                    let adj_len = adjust_length(length, dist);
                    self.dist_cache[3] = self.dist_cache[2];
                    self.dist_cache[2] = self.dist_cache[1];
                    self.dist_cache[1] = self.dist_cache[0];
                    self.dist_cache[0] = dist;
                    self.emit_match(adj_len, dist)?;
                }
                _ => return Err(Error::Corrupt),
            }
            // Periodically push the head of out_queue through filters.
            if self.out_queue.len() >= 4096 {
                self.flush_ready_through_filters()?;
            }
        }
    }

    fn emit_literal(&mut self, b: u8) {
        self.window[self.window_pos] = b;
        self.window_pos = self.wrap_window(self.window_pos + 1);
        self.out_queue.push_back(b);
    }

    #[inline]
    fn wrap_window(&self, pos: usize) -> usize {
        if self.extended_distances {
            pos % self.window_size
        } else {
            pos & self.window_mask
        }
    }

    fn emit_match(&mut self, length: u32, dist: u32) -> Result<(), Error> {
        if dist == 0 || dist as usize > self.window_size {
            return Err(Error::InvalidDistance);
        }
        if length < 2 {
            return Err(Error::Corrupt);
        }
        let ws = self.window_size;
        let off = dist as usize;
        // Clamp the run to the declared unpack total (the old loop broke per
        // byte once it was reached — produce exactly the same byte count).
        let produced = self.unpack_so_far + self.out_queue.len() as u64;
        let remaining = self.unpack_total.saturating_sub(produced);
        let length_n = (length as u64).min(remaining) as usize;
        let mut src = self.wrap_window(self.window_pos + ws - off);

        if off == 1 {
            // Distance-1 run: one repeated byte.
            let b = self.window[src];
            for _ in 0..length_n {
                self.window[self.window_pos] = b;
                self.window_pos = self.wrap_window(self.window_pos + 1);
                self.out_queue.push_back(b);
            }
        } else if off >= length_n {
            // Non-overlapping: copy in contiguous window segments.
            let mut done = 0usize;
            while done < length_n {
                let run = (length_n - done).min(ws - src).min(ws - self.window_pos);
                let sp = self.window_pos;
                // off >= length_n >= run and the run is capped to avoid a ring
                // wrap, so source and destination never overlap: bulk-copy the
                // disjoint window segment, matching the per-byte writes exactly.
                self.out_queue
                    .extend(self.window[src..src + run].iter().copied());
                self.window.copy_within(src..src + run, sp);
                src = self.wrap_window(src + run);
                self.window_pos = self.wrap_window(self.window_pos + run);
                done += run;
            }
        } else {
            // Overlapping match: each written byte feeds a later read.
            for _ in 0..length_n {
                let b = self.window[src];
                self.window[self.window_pos] = b;
                src = self.wrap_window(src + 1);
                self.window_pos = self.wrap_window(self.window_pos + 1);
                self.out_queue.push_back(b);
            }
        }
        self.last_len = length;
        Ok(())
    }

    /// Current absolute offset of the next byte we *would* emit if we
    /// added one to `out_queue`.
    fn cur_out_pos(&self) -> u64 {
        self.out_queue_start + self.out_queue.len() as u64
    }

    /// Pull bytes out of `out_queue` into `ready`, applying any filters
    /// whose target range is fully produced. Filters that aren't yet fully
    /// covered stay in `pending_filters`.
    fn flush_ready_through_filters(&mut self) -> Result<(), Error> {
        // First, push bytes out of out_queue into ready until we hit a
        // pending filter's start (in absolute coordinates) — those bytes
        // can flow without modification.
        let mut pos = self.out_queue_start;
        // Pending filters sorted by start so we serve them in order.
        self.pending_filters.sort_by_key(|f| f.start);

        loop {
            // Find the first pending filter whose start lies at or before
            // the head of out_queue.
            let next_filter_start = self.pending_filters.first().map(|f| f.start);

            match next_filter_start {
                None => {
                    // No filters — drain everything in out_queue to ready.
                    let drained = self.out_queue.len() as u64;
                    move_front(&mut self.out_queue, &mut self.ready, usize::MAX);
                    self.out_queue_start += drained;
                    self.unpack_so_far += drained;
                    return Ok(());
                }
                Some(s) if s > pos => {
                    // Drain up to `s` from out_queue into ready.
                    let n = (s - pos) as usize;
                    let avail = self.out_queue.len();
                    let take = n.min(avail);
                    move_front(&mut self.out_queue, &mut self.ready, take);
                    pos += take as u64;
                    self.out_queue_start = pos;
                    self.unpack_so_far += take as u64;
                    if (take as u64) < n as u64 {
                        // out_queue is empty before reaching the filter.
                        return Ok(());
                    }
                }
                Some(_) => {
                    // Filter starts at or before `pos`. Check if its full
                    // range is covered by what's in out_queue.
                    let f = self.pending_filters[0];
                    let end = f.start + f.length as u64;
                    let buf_end = pos + self.out_queue.len() as u64;
                    if end > buf_end {
                        // Not enough bytes yet — wait.
                        return Ok(());
                    }
                    // We have the whole filter range. Extract it into a
                    // contiguous Vec, apply the filter, then push back to
                    // ready.
                    if f.start < pos {
                        // The filter wants to reach into bytes we've
                        // already emitted. Unsupported in our streaming
                        // model — refuse.
                        // (This shouldn't happen with normal RAR5 streams.)
                        return Ok(());
                    }
                    let leading = (f.start - pos) as usize;
                    move_front(&mut self.out_queue, &mut self.ready, leading);
                    pos += leading as u64;
                    self.unpack_so_far += leading as u64;
                    self.out_queue_start = pos;

                    // Collect the filter region.
                    let length = f.length as usize;
                    let mut region = vec![0; length.min(self.out_queue.len())];
                    pop_into(&mut self.out_queue, &mut region);
                    // Propagate filter failures instead of silently emitting
                    // the raw, unfiltered bytes. An unsupported or corrupt
                    // filter would otherwise yield wrong output with no error.
                    //
                    // The transform's position base is relative to the
                    // *containing file*, not the solid stream (see
                    // `add_file_boundary`); identical to `f.start` in the
                    // single-file case.
                    let file_rel = super::filters::Filter {
                        start: f.start - self.file_start_for(f.start),
                        ..f
                    };
                    super::filters::apply(&file_rel, &mut region)?;
                    self.ready.extend(&region);
                    pos += length as u64;
                    self.unpack_so_far += length as u64;
                    self.out_queue_start = pos;
                    self.pending_filters.remove(0);
                }
            }
        }
    }

    /// Read the five Huffman tables (BC pre-code + NC + DC + LDC + RC) at
    /// the start of a `table_present` block.
    fn read_tables(&mut self, bits: &mut BitBuf) -> Result<Tables, Error> {
        // Phase A: 20 nibbles for the bit-length pre-code, with an escape.
        let mut bc_lens = [0u8; HUFF_BC];
        let mut i = 0;
        while i < HUFF_BC {
            let n = bits.read(4)? as u8;
            if n < 15 {
                bc_lens[i] = n;
                i += 1;
            } else {
                // Escape: read another nibble.
                let m = bits.read(4)? as u8;
                if m == 0 {
                    bc_lens[i] = 15;
                    i += 1;
                } else {
                    let run = (m as usize) + 2;
                    let end = (i + run).min(HUFF_BC);
                    while i < end {
                        bc_lens[i] = 0;
                        i += 1;
                    }
                }
            }
        }
        let bc = Huffman::from_lengths(&bc_lens)?;
        if bc.is_empty() {
            return Err(Error::InvalidHuffmanTree);
        }

        // Phase B: decode the version-specific Huffman table using `bc`,
        // with the RLE codes 16..=19.
        let distance_count = if self.extended_distances {
            HUFF_DCX
        } else {
            HUFF_DC
        };
        let table_size = HUFF_NC + distance_count + HUFF_LDC + HUFF_RC;
        let mut table = vec![0u8; table_size];
        let mut idx = 0;
        while idx < table_size {
            let sym = bc.decode(bits)?;
            match sym {
                0..=15 => {
                    table[idx] = sym as u8;
                    idx += 1;
                }
                16 => {
                    // Repeat previous code (idx-1) for (read 3 bits) + 3 times.
                    if idx == 0 {
                        return Err(Error::Corrupt);
                    }
                    let n = bits.read(3)? as usize + 3;
                    let prev = table[idx - 1];
                    let end = (idx + n).min(table_size);
                    while idx < end {
                        table[idx] = prev;
                        idx += 1;
                    }
                }
                17 => {
                    if idx == 0 {
                        return Err(Error::Corrupt);
                    }
                    let n = bits.read(7)? as usize + 11;
                    let prev = table[idx - 1];
                    let end = (idx + n).min(table_size);
                    while idx < end {
                        table[idx] = prev;
                        idx += 1;
                    }
                }
                18 => {
                    let n = bits.read(3)? as usize + 3;
                    let end = (idx + n).min(table_size);
                    while idx < end {
                        table[idx] = 0;
                        idx += 1;
                    }
                }
                _ => {
                    // 19 or higher: run of zeros (variable size).
                    let n = bits.read(7)? as usize + 11;
                    let end = (idx + n).min(table_size);
                    while idx < end {
                        table[idx] = 0;
                        idx += 1;
                    }
                }
            }
        }

        let nc = Huffman::from_lengths(&table[0..HUFF_NC])?;
        let dc_end = HUFF_NC + distance_count;
        let ldc_end = dc_end + HUFF_LDC;
        let dc = Huffman::from_lengths(&table[HUFF_NC..dc_end])?;
        let ldc = Huffman::from_lengths(&table[dc_end..ldc_end])?;
        let rc = Huffman::from_lengths(&table[ldc_end..table_size])?;
        if nc.is_empty() {
            return Err(Error::InvalidHuffmanTree);
        }
        Ok(Tables { nc, dc, ldc, rc })
    }
}

/// Decode an RAR5 length value from the bitstream given a length symbol
/// `code` (the value read out of either the main code minus 262, or the
/// length-code table RC). Returns the *unadjusted* length.
fn decode_length(bits: &mut BitBuf, code: u16) -> Result<u32, Error> {
    let mut length: u32 = 2;
    let lbits: u32;
    if code < 8 {
        lbits = 0;
        length += code as u32;
    } else {
        lbits = (code as u32 / 4) - 1;
        length += (4 | (code as u32 & 3)) << lbits;
    }
    if lbits > 0 {
        length += bits.read(lbits)?;
    }
    Ok(length)
}

/// Distance adjustment: per RAR5, larger distances imply a "small length
/// bonus" because they're statistically used for longer copies.
fn adjust_length(length: u32, dist: u32) -> u32 {
    let mut len = length;
    if dist > 0x100 {
        len += 1;
    }
    if dist > 0x2000 {
        len += 1;
    }
    if dist > 0x40000 {
        len += 1;
    }
    len
}

/// Decode a distance given the distance slot. For slots with extra bits
/// >= 4, the lower 4 bits come from the low-distance Huffman table `ldc`.
fn decode_distance(
    bits: &mut BitBuf,
    dist_slot: u16,
    ldc: &Huffman,
    extended: bool,
    window_size: usize,
) -> Result<u32, Error> {
    let alphabet_size = if extended { HUFF_DCX } else { HUFF_DC };
    if dist_slot as usize >= alphabet_size {
        return Err(Error::Corrupt);
    }
    // RAR7 extends the alphabet through slot 79 (distances up to 1 TiB).
    // Compute in u64 and compare against the already budgeted dictionary
    // before narrowing to the decoder's u32 distance cache.
    let mut dist: u64;
    let dbits: u32;
    if dist_slot < 4 {
        dbits = 0;
        dist = 1 + dist_slot as u64;
    } else {
        dbits = (dist_slot as u32 / 2) - 1;
        dist = 1 + ((2 | (dist_slot as u64 & 1)) << dbits);
    }
    if dbits > 0 {
        if dbits >= 4 {
            // `high_extra = dbits - 4` can be as large as 34 for slot 79,
            // which exceeds BitBuf::read's documented 1..=16-bit limit (it
            // debug-asserts n <= 16). Read it in <=16-bit chunks so debug
            // builds don't panic and the value is assembled MSB-first
            // exactly as a single wide read would have produced it.
            let high_extra = dbits - 4;
            if high_extra > 0 {
                let mut high: u64 = 0;
                let mut remaining = high_extra;
                while remaining > 0 {
                    let chunk = remaining.min(16);
                    let part = bits.read(chunk)?;
                    high = (high << chunk) | u64::from(part);
                    remaining -= chunk;
                }
                dist += high << 4;
            }
            let low = ldc.decode(bits)? as u64;
            dist += low;
        } else {
            let extra = bits.read(dbits)? as u64;
            dist += extra;
        }
    }
    if dist == 0 || dist > window_size as u64 || dist > u32::MAX as u64 {
        return Err(Error::InvalidDistance);
    }
    Ok(dist as u32)
}

/// Read a filter descriptor immediately after the main code emits 256.
/// `cur_pos` is the absolute offset in the unpacked stream of the next
/// byte the decoder *would* emit.
fn read_filter(bits: &mut BitBuf, window_size: usize, cur_pos: u64) -> Result<Filter, Error> {
    let block_start = read_filter_uint(bits)?;
    let block_length = read_filter_uint(bits)?;
    if !(4..=0x40_0000).contains(&block_length) {
        return Err(Error::Corrupt);
    }
    if block_length as usize > window_size / 2 {
        return Err(Error::Corrupt);
    }
    let ftype_raw = bits.read(3)?;
    let kind = match ftype_raw {
        1 => FilterKind::X86Call,
        2 => FilterKind::X86CallJmp,
        0 => {
            let channels = bits.read(5)? as u8 + 1;
            FilterKind::Delta { channels }
        }
        3 => FilterKind::Arm,
        _ => return Err(Error::Unsupported),
    };
    Ok(Filter {
        start: cur_pos + block_start as u64,
        length: block_length,
        kind,
    })
}

/// Parse an RAR5 "filter uint" — 2 bits encode the byte count `n`, then
/// `n + 1` 8-bit values combine little-endian.
fn read_filter_uint(bits: &mut BitBuf) -> Result<u32, Error> {
    let bc = bits.read(2)?;
    let mut v: u32 = 0;
    for i in 0..=bc {
        let b = bits.read(8)?;
        v |= b << (i * 8);
    }
    Ok(v)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn length_decoding_small_codes() {
        // For code < 8, length = 2 + code with no extra bits.
        let mut br = BitBuf::new();
        br.reset(&[0; 4], 8);
        assert_eq!(decode_length(&mut br, 0).unwrap(), 2);
        assert_eq!(decode_length(&mut br, 7).unwrap(), 9);
    }

    #[test]
    fn length_decoding_large_codes_consume_extra_bits() {
        // For code = 8, lbits = 1, base = 2 + (4 << 1) = 10. Reading a
        // single 1-bit adds 1 to give 11.
        let mut br = BitBuf::new();
        // bit 0 = 1, rest don't matter.
        br.reset(&[0b1000_0000], 8);
        assert_eq!(decode_length(&mut br, 8).unwrap(), 11);
    }

    #[test]
    fn distance_adjustment_rules() {
        assert_eq!(adjust_length(3, 0x10), 3);
        assert_eq!(adjust_length(3, 0x101), 4);
        assert_eq!(adjust_length(3, 0x2001), 5);
        assert_eq!(adjust_length(3, 0x4_0001), 6);
    }

    /// Regression: slot 63 with maximal attacker-supplied extra/low bits used
    /// to overflow the u32 distance accumulator. Its computed distance is
    /// above both u32::MAX and the supplied window; u64 arithmetic must reject
    /// it before narrowing, instead of panicking in debug or wrapping in
    /// release.
    #[test]
    fn slot_63_max_bits_does_not_overflow() {
        // Complete 16-symbol LDC code, every symbol length 4. Canonical
        // assignment gives symbol 15 the all-ones code 0b1111, so an
        // all-ones bitstream decodes the low nibble to 15 (the maximum).
        let ldc = Huffman::from_lengths(&[4u8; HUFF_LDC]).unwrap();
        let mut br = BitBuf::new();
        // 26 high bits + 4 LDC bits = 30 bits; supply 8 bytes of 1s so the
        // 16-bit peeks never run dry.
        br.reset(&[0xFF; 8], 8);
        // Must return an error rather than panicking or wrapping.
        assert_eq!(
            decode_distance(&mut br, 63, &ldc, false, 1 << 30),
            Err(Error::InvalidDistance)
        );
    }

    #[test]
    fn extended_slot_79_is_bounded_before_narrowing() {
        let ldc = Huffman::from_lengths(&[4u8; HUFF_LDC]).unwrap();
        let mut br = BitBuf::new();
        // Slot 79 consumes 34 high extra bits and four LDC bits. An all-ones
        // stream describes a distance above the caller's 1 MiB window; it
        // must be rejected before narrowing to the u32 history cache.
        br.reset(&[0xFF; 8], 8);
        assert_eq!(
            decode_distance(&mut br, 79, &ldc, true, 1 << 20),
            Err(Error::InvalidDistance)
        );
        assert_eq!(
            decode_distance(&mut br, 64, &ldc, false, 1 << 30),
            Err(Error::Corrupt)
        );
    }

    #[test]
    fn extended_decoder_keeps_fractional_window_size() {
        let decoder = Decoder::with_unpack_size_window_and_version(64, 768 * 1024, 1);
        assert_eq!(decoder.window_size, 768 * 1024);
        assert!(decoder.extended_distances);
        assert_eq!(decoder.wrap_window(768 * 1024), 0);
        assert_eq!(decoder.wrap_window(768 * 1024 + 7), 7);
        let legacy = Decoder::with_unpack_size_and_window(64, 768 * 1024);
        assert_eq!(legacy.window_size, 1024 * 1024);
        assert!(!legacy.extended_distances);
    }
}

// compde patch: bulk moves between the byte queues instead of per-byte pops.

/// Moves up to `n` bytes from the front of `from` to the back of `to`.
fn move_front(from: &mut VecDeque<u8>, to: &mut VecDeque<u8>, n: usize) {
    let n = n.min(from.len());
    let (a, b) = from.as_slices();
    let first = n.min(a.len());
    to.extend(&a[..first]);
    to.extend(&b[..n - first]);
    from.drain(..n);
}

/// Moves up to `out.len()` bytes from the front of `from` into `out`.
fn pop_into(from: &mut VecDeque<u8>, out: &mut [u8]) -> usize {
    let n = out.len().min(from.len());
    let (a, b) = from.as_slices();
    let first = n.min(a.len());
    out[..first].copy_from_slice(&a[..first]);
    out[first..n].copy_from_slice(&b[..n - first]);
    from.drain(..n);
    n
}
